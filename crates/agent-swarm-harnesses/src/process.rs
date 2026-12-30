//! Process-group managed child processes with graceful escalation and zombie reaping.

use agent_swarm_core::{ProcessSpec, Result, SwarmError, encode_guest_env_stdin};
use agent_swarm_sandbox::{ProcessGroupGuard, TrackedChildGuard};
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

/// Number of stderr lines retained for diagnostics.
const STDERR_TAIL_LINES: usize = 64;
/// Timeout for writing the initial `guest_env_stdin` preamble to a child process.
const GUEST_ENV_STDIN_TIMEOUT: Duration = Duration::from_secs(10);

/// Sends `SIGKILL` to a process group when dropped unless disarmed.
///
/// Guarantees that no agent process tree outlives its owner, even on panic.
#[derive(Debug)]
pub struct ZombieReaperGuard {
    inner: ProcessGroupGuard,
}

impl ZombieReaperGuard {
    /// Guard the process group `pgid`.
    pub fn new(pgid: i32) -> Self {
        Self { inner: ProcessGroupGuard::new(u32::try_from(pgid).ok().filter(|&g| g > 1)) }
    }

    /// Disarm (the group was already reaped).
    pub fn disarm(&mut self) {
        self.inner.disarm();
    }

    /// Process group being guarded.
    pub fn pgid(&self) -> Option<i32> {
        self.inner.pgid()
    }
}

/// Send `signal` to process group `pgid` (best effort; ignores `ESRCH`, rejects `pgid <= 1`).
pub fn signal_group(pgid: i32, signal: i32) -> bool {
    agent_swarm_sandbox::signal_process_group(pgid, signal).is_ok()
}

/// Piped stdio of a spawned child.
#[derive(Debug)]
pub struct ChildIo {
    /// Child stdin.
    pub stdin: ChildStdin,
    /// Buffered child stdout.
    pub stdout: BufReader<ChildStdout>,
}

/// A child process running in its own process group.
#[derive(Debug)]
pub struct ManagedChild {
    child: Child,
    exit: Option<tokio::sync::watch::Sender<Option<agent_swarm_core::LivenessProof>>>,
    pgid: i32,
    guard: ZombieReaperGuard,
    child_guard: TrackedChildGuard,
    stderr_tail: Arc<Mutex<VecDeque<String>>>,
    stderr_seq: Arc<std::sync::atomic::AtomicU64>,
    stderr_task: Option<tokio::task::JoinHandle<()>>,
}

impl ManagedChild {
    /// Spawn `spec` with a cleared environment in a new process group, writing
    /// any `guest_env_stdin` preamble before returning stdin/stdout handles.
    pub async fn spawn(spec: &ProcessSpec) -> Result<(Self, ChildIo)> {
        Self::spawn_with_attention(spec, None).await
    }

    pub(crate) async fn spawn_with_attention(
        spec: &ProcessSpec,
        attention: Option<crate::managed_attention::ManagedAttention>,
    ) -> Result<(Self, ChildIo)> {
        if spec.program.is_empty() {
            return Err(SwarmError::InvalidRequest("empty program".into()));
        }
        let stdin_env_payload =
            if spec.guest_env_stdin.is_empty() { None } else { Some(encode_guest_env_stdin(&spec.guest_env_stdin)?) };
        let exit = attention.as_ref().map(|status| {
            status.exit.send_replace(None);
            status.exit.clone()
        });
        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args)
            .env_clear()
            .envs(&spec.env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .kill_on_drop(true);
        if let Some(cwd) = &spec.cwd {
            cmd.current_dir(cwd);
        }
        let mut child =
            cmd.spawn().map_err(|e| SwarmError::Harness(format!("failed to spawn `{}`: {e}", spec.program)))?;
        let pid = child.id().ok_or_else(|| SwarmError::Harness("child exited before pid was known".into()))?;
        let pgid = i32::try_from(pid).map_err(|_| SwarmError::Harness("pid overflow".into()))?;
        let mut stdin = child.stdin.take().ok_or_else(|| SwarmError::Harness("missing stdin pipe".into()))?;
        let stdout = child.stdout.take().ok_or_else(|| SwarmError::Harness("missing stdout pipe".into()))?;
        let stderr_tail = Arc::new(Mutex::new(VecDeque::with_capacity(STDERR_TAIL_LINES)));
        let stderr_seq = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let mut stderr_task = None;
        if let Some(stderr) = child.stderr.take() {
            let tail = Arc::clone(&stderr_tail);
            let seq = Arc::clone(&stderr_seq);
            stderr_task = Some(tokio::spawn(async move {
                let mut reader = BufReader::new(stderr);
                while let Ok(Some(line)) = crate::framing::read_diagnostic_line(
                    &mut reader,
                    crate::framing::DEFAULT_MAX_STDERR_LINE_BYTES,
                    |bytes| {
                        if let Some(status) = &attention {
                            status.terminal_bytes(bytes);
                        }
                    },
                )
                .await
                {
                    if let Some(status) = &attention {
                        status.diagnostic(&line);
                    }
                    let mut t = tail.lock();
                    if t.len() == STDERR_TAIL_LINES {
                        t.pop_front();
                    }
                    t.push_back(line);
                    seq.fetch_add(1, std::sync::atomic::Ordering::Release);
                }
            }));
        }
        let managed = Self {
            child,
            exit,
            pgid,
            guard: ZombieReaperGuard::new(pgid),
            child_guard: TrackedChildGuard::new(Some(pid)),
            stderr_tail,
            stderr_seq,
            stderr_task,
        };
        if let Some(payload) = stdin_env_payload {
            tokio::time::timeout(GUEST_ENV_STDIN_TIMEOUT, async {
                stdin.write_all(&payload).await?;
                stdin.flush().await
            })
            .await
            .map_err(|_| SwarmError::Timeout(u64::try_from(GUEST_ENV_STDIN_TIMEOUT.as_millis()).unwrap_or(u64::MAX)))?
            .map_err(|e| SwarmError::Harness(format!("failed to deliver guest env over stdin: {e}")))?;
        }
        Ok((managed, ChildIo { stdin, stdout: BufReader::new(stdout) }))
    }

    /// OS process id (also the process group id).
    pub fn pid(&self) -> i32 {
        self.pgid
    }

    /// `true` while the child has not exited.
    pub fn is_alive(&mut self) -> bool {
        match self.child.try_wait() {
            Ok(None) => true,
            Ok(Some(status)) => {
                self.record_exit(status);
                false
            }
            Err(_) => false,
        }
    }

    fn record_exit(&mut self, status: std::process::ExitStatus) {
        self.child_guard.disarm();
        if let Some(tx) = self.exit.take() {
            #[cfg(unix)]
            let signal = std::os::unix::process::ExitStatusExt::signal(&status);
            #[cfg(not(unix))]
            let signal = None;
            tx.send_replace(Some(agent_swarm_core::LivenessProof::ExitConfirmed {
                exit_code: status.code(),
                signal,
                source: "child_wait".into(),
                observed_at_ms: agent_swarm_core::now_ms(),
            }));
        }
    }

    /// Last captured stderr lines.
    pub fn stderr_tail(&self) -> Vec<String> {
        self.stderr_tail.lock().iter().cloned().collect()
    }

    /// Monotonic count of stderr lines captured so far (pair with [`Self::stderr_since`]).
    pub fn stderr_cursor(&self) -> u64 {
        self.stderr_seq.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Stderr lines captured after `cursor` (bounded by the ring buffer length).
    pub fn stderr_since(&self, cursor: u64) -> Vec<String> {
        let t = self.stderr_tail.lock();
        let total = self.stderr_seq.load(std::sync::atomic::Ordering::Acquire);
        let added = usize::try_from(total.saturating_sub(cursor)).unwrap_or(t.len());
        let take = added.min(t.len());
        t.iter().skip(t.len() - take).cloned().collect()
    }

    /// Wait (up to `timeout`) for the stderr pipe to reach EOF, then return the tail.
    ///
    /// Use after the child exited so diagnostics (e.g. quota errors printed to
    /// stderr) are fully captured before being inspected.
    pub async fn stderr_drained(&mut self, timeout: Duration) -> Vec<String> {
        if let Some(mut task) = self.stderr_task.take() {
            if tokio::time::timeout(timeout, &mut task).await.is_err() {
                task.abort();
            }
        }
        self.stderr_tail()
    }

    /// Wait for natural exit up to `timeout`; returns the exit code if it exited.
    pub async fn wait_timeout(&mut self, timeout: Duration) -> Option<i32> {
        match tokio::time::timeout(timeout, self.child.wait()).await {
            Ok(Ok(status)) => {
                self.record_exit(status);
                Some(status.code().unwrap_or(-1))
            }
            _ => None,
        }
    }

    /// Graceful escalation: `SIGTERM` to the group, wait `grace`, then `SIGKILL`.
    pub async fn terminate(&mut self, grace: Duration) {
        if self.is_alive() {
            signal_group(self.pgid, libc::SIGTERM);
            if self.wait_timeout(grace).await.is_none() {
                signal_group(self.pgid, libc::SIGKILL);
                let _ = self.child.start_kill();
                let _ = self.wait_timeout(Duration::from_secs(5)).await;
            }
        }
        // Reap any stragglers left in the group (e.g. grandchildren).
        signal_group(self.pgid, libc::SIGKILL);
        if self.child.id().is_some() {
            let _ = self.child.start_kill();
            let _ = self.wait_timeout(Duration::from_secs(1)).await;
        }
        self.child_guard.disarm();
        self.guard.disarm();
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        if let Some(task) = self.stderr_task.take() {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncBufReadExt;

    #[tokio::test]
    async fn spawn_echo_and_env_is_cleared() {
        let spec = ProcessSpec::new("/bin/sh")
            .args(["-c", "read x; echo \"got=$x home=${HOME:-unset} secret=${SECRET:-unset}\""])
            .env("HOME", "/nowhere");
        // SAFETY-free: we only set the variable in the parent to prove it does not leak.
        let (mut child, mut io) = ManagedChild::spawn(&spec).await.unwrap();
        io.stdin.write_all(b"hello\n").await.unwrap();
        let mut line = String::new();
        io.stdout.read_line(&mut line).await.unwrap();
        assert_eq!(line.trim(), "got=hello home=/nowhere secret=unset");
        assert!(child.wait_timeout(Duration::from_secs(5)).await.is_some());
    }

    #[tokio::test]
    async fn terminate_kills_process_group() {
        let spec = ProcessSpec::new("/bin/sh").args(["-c", "trap '' TERM; sleep 30 & wait"]);
        let (mut child, _io) = ManagedChild::spawn(&spec).await.unwrap();
        assert!(child.is_alive());
        child.terminate(Duration::from_millis(200)).await;
        assert!(!child.is_alive());
    }

    #[tokio::test]
    async fn stderr_truncates_oversized_single_line_without_oom() {
        // Emit > 64 KiB on a single stderr line without newlines, followed by a second line.
        let spec = ProcessSpec::new("/bin/sh").args([
            "-c",
            "dd if=/dev/zero bs=1024 count=96 2>/dev/null | tr '\\0' 'x' >&2; printf '\\nafter-overflow\\n' >&2",
        ]);
        let (mut child, _io) = ManagedChild::spawn(&spec).await.unwrap();
        assert!(child.wait_timeout(Duration::from_secs(10)).await.is_some());
        let tail = child.stderr_drained(Duration::from_secs(5)).await;
        assert_eq!(tail.len(), 2);
        assert!(tail[0].ends_with("…[truncated]"));
        assert!(tail[0].len() <= crate::framing::DEFAULT_MAX_STDERR_LINE_BYTES + 32);
        assert_eq!(tail[1], "after-overflow");
    }

    #[tokio::test]
    async fn spawn_registers_tracked_child_guard_and_terminate_disarms_it() {
        let spec = ProcessSpec::new("/bin/sh").args(["-c", "sleep 30"]);
        let (mut child, _io) = ManagedChild::spawn(&spec).await.unwrap();
        let pid = u32::try_from(child.pid()).expect("positive pid");
        assert!(
            agent_swarm_sandbox::tracked_child_pids().contains(&pid),
            "ManagedChild::spawn must register pid {pid} with TrackedChildGuard"
        );
        child.terminate(Duration::from_millis(200)).await;
        assert!(
            !agent_swarm_sandbox::tracked_child_pids().contains(&pid),
            "ManagedChild::terminate must disarm TrackedChildGuard for pid {pid}"
        );
    }

    #[test]
    fn signal_group_rejects_init_and_non_positive_pgids() {
        for bad in [i32::MIN, -1, 0, 1] {
            assert!(!signal_group(bad, libc::SIGTERM), "pgid={bad} must be rejected");
        }
    }
}
