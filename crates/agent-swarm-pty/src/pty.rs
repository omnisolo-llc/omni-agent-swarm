// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC and agent-swarm contributors.

//! Native PTY spawning, resizing, output capture, and kernel-checked
//! foreground process-group fencing (`tcgetpgrp` on Unix; ConPTY/Job-object
//! abstraction on Windows).

use crate::error::{PtyError, PtyResult};
use crate::handover::PtyId;
use crate::ring::{DEFAULT_RING_CAPACITY_BYTES, PtyRingBuffer};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Terminal window dimensions in character cells.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtySize {
    /// Number of character rows.
    pub rows: u16,
    /// Number of character columns.
    pub cols: u16,
}

impl Default for PtySize {
    fn default() -> Self {
        Self { rows: 24, cols: 80 }
    }
}

/// Configuration for spawning a child process attached to a native PTY.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtySpawnConfig {
    /// Executable path or name resolved via `PATH`.
    pub program: String,
    /// Command-line arguments.
    pub args: Vec<String>,
    /// Optional working directory.
    pub cwd: Option<PathBuf>,
    /// Environment variables merged onto the child environment.
    pub env: BTreeMap<String, String>,
    /// Initial terminal dimensions.
    pub size: PtySize,
    /// Bounded output ring capacity in bytes.
    pub ring_capacity_bytes: usize,
}

impl PtySpawnConfig {
    /// Minimal spawn config for `program` with `args`.
    pub fn new(program: impl Into<String>, args: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            program: program.into(),
            args: args.into_iter().map(Into::into).collect(),
            cwd: None,
            env: BTreeMap::new(),
            size: PtySize::default(),
            ring_capacity_bytes: DEFAULT_RING_CAPACITY_BYTES,
        }
    }

    /// Set the working directory.
    #[must_use]
    pub fn with_cwd(mut self, cwd: impl Into<PathBuf>) -> Self {
        self.cwd = Some(cwd.into());
        self
    }

    /// Insert one environment variable.
    #[must_use]
    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }

    /// Override initial PTY dimensions.
    #[must_use]
    pub fn with_size(mut self, size: PtySize) -> Self {
        self.size = size;
        self
    }

    /// Override ring buffer capacity.
    #[must_use]
    pub fn with_ring_capacity(mut self, capacity_bytes: usize) -> Self {
        self.ring_capacity_bytes = capacity_bytes.max(1);
        self
    }
}

/// Abstraction for querying the active foreground process group (Unix `tcgetpgrp`
/// or Windows ConPTY/Job-object foreground process tracker).
pub trait ForegroundFenceInspector: Send + Sync + std::fmt::Debug {
    /// Return the current foreground process-group / job-group id for the PTY.
    fn foreground_pgid(&self) -> PtyResult<i32>;
}

/// Windows ConPTY + Job-object fence adapter contract.
///
/// On Windows, foreground process-group fencing maps to the active console
/// process list (`GetConsoleProcessList`) / Job Object leader PID attached
/// to the pseudo-console (`HPCON`). Exposed cross-platform so callers and
/// tests can exercise the exact fencing contract on any host OS.
pub trait WindowsConPtyFenceBackend: Send + Sync + std::fmt::Debug {
    /// Query the current foreground job/process leader PID attached to `pty_id`.
    fn query_foreground_job_pid(&self, pty_id: PtyId) -> PtyResult<i32>;
    /// Write bytes into the ConPTY input pipe after fence verification succeeds.
    fn write_bytes(&self, pty_id: PtyId, bytes: &[u8]) -> PtyResult<usize>;
    /// Resize the pseudo-console (`ResizePseudoConsole`).
    fn resize(&self, _pty_id: PtyId, _size: PtySize) -> PtyResult<()> {
        Ok(())
    }
}

/// Execute `CMD_FENCED_WRITE` against a [`WindowsConPtyFenceBackend`], enforcing
/// non-positive fence rejection and exact foreground job PID matching before
/// writing a single byte.
pub fn fenced_write_via_backend(
    pty_id: PtyId,
    expected_fg_pgid: i32,
    bytes: &[u8],
    backend: &dyn WindowsConPtyFenceBackend,
) -> PtyResult<usize> {
    if expected_fg_pgid <= 0 {
        return Err(PtyError::InvalidFencePgid(expected_fg_pgid));
    }
    let actual = backend.query_foreground_job_pid(pty_id)?;
    if actual != expected_fg_pgid {
        return Err(PtyError::ForegroundPgidMismatch { pty_id, expected: expected_fg_pgid, actual });
    }
    backend.write_bytes(pty_id, bytes)
}

/// A live native PTY owning a child process, a bounded output ring buffer, and
/// kernel foreground process-group write fencing.
pub struct NativePty {
    pty_id: PtyId,
    child_pid: u32,
    size: Mutex<PtySize>,
    ring: PtyRingBuffer,
    alive: Arc<AtomicBool>,
    #[cfg(unix)]
    stop_reader: Arc<AtomicBool>,
    #[cfg(unix)]
    master_write: Mutex<Option<std::os::fd::OwnedFd>>,
    #[cfg(unix)]
    child: Mutex<Option<std::process::Child>>,
    #[cfg(unix)]
    reader_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    #[cfg(not(unix))]
    backend: Mutex<Option<Arc<dyn WindowsConPtyFenceBackend>>>,
}

impl std::fmt::Debug for NativePty {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativePty")
            .field("pty_id", &self.pty_id)
            .field("child_pid", &self.child_pid)
            .field("alive", &self.alive.load(Ordering::Acquire))
            .finish()
    }
}

impl NativePty {
    /// Logical PTY identifier.
    #[must_use]
    pub fn pty_id(&self) -> PtyId {
        self.pty_id
    }

    /// OS PID of the spawned child session leader.
    #[must_use]
    pub fn child_pid(&self) -> u32 {
        self.child_pid
    }

    /// Current terminal dimensions.
    #[must_use]
    pub fn size(&self) -> PtySize {
        *self.size.lock()
    }

    /// Shared bounded output ring buffer.
    #[must_use]
    pub fn ring(&self) -> &PtyRingBuffer {
        &self.ring
    }

    /// Whether the child process has not yet exited.
    #[must_use]
    pub fn is_alive(&self) -> bool {
        #[cfg(unix)]
        {
            if !self.alive.load(Ordering::Acquire) {
                return false;
            }
            let mut guard = self.child.lock();
            if let Some(child) = guard.as_mut() {
                if let Ok(Some(_)) = child.try_wait() {
                    self.alive.store(false, Ordering::Release);
                    return false;
                }
            }
            self.alive.load(Ordering::Acquire)
        }
        #[cfg(not(unix))]
        {
            self.alive.load(Ordering::Acquire)
        }
    }
}

#[cfg(unix)]
mod unix_impl {
    use super::*;
    use std::ffi::CStr;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    fn set_winsize(fd: libc::c_int, size: PtySize) -> io::Result<()> {
        let ws = libc::winsize { ws_row: size.rows.max(1), ws_col: size.cols.max(1), ws_xpixel: 0, ws_ypixel: 0 };
        let rc = unsafe { libc::ioctl(fd, libc::TIOCSWINSZ, &ws) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn set_cloexec(fd: libc::c_int) -> io::Result<()> {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn set_nonblock(fd: libc::c_int) -> io::Result<()> {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn open_pty_pair(size: PtySize) -> io::Result<(OwnedFd, OwnedFd)> {
        let master_raw = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY) };
        if master_raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let master = unsafe { OwnedFd::from_raw_fd(master_raw) };
        set_cloexec(master.as_raw_fd())?;
        set_nonblock(master.as_raw_fd())?;

        if unsafe { libc::grantpt(master.as_raw_fd()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::unlockpt(master.as_raw_fd()) } != 0 {
            return Err(io::Error::last_os_error());
        }

        let slave_path = pts_name(master.as_raw_fd())?;
        let slave_raw = unsafe { libc::open(slave_path.as_ptr(), libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
        if slave_raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let slave = unsafe { OwnedFd::from_raw_fd(slave_raw) };
        set_winsize(master.as_raw_fd(), size)?;
        Ok((master, slave))
    }

    #[cfg(target_os = "linux")]
    fn pts_name(master_fd: libc::c_int) -> io::Result<std::ffi::CString> {
        let mut buf = [0 as libc::c_char; 256];
        let rc = unsafe { libc::ptsname_r(master_fd, buf.as_mut_ptr(), buf.len()) };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        let cstr = unsafe { CStr::from_ptr(buf.as_ptr()) };
        Ok(cstr.to_owned())
    }

    #[cfg(not(target_os = "linux"))]
    fn pts_name(master_fd: libc::c_int) -> io::Result<std::ffi::CString> {
        static PTSNAME_LOCK: Mutex<()> = Mutex::new(());
        let _guard = PTSNAME_LOCK.lock();
        let ptr = unsafe { libc::ptsname(master_fd) };
        if ptr.is_null() {
            return Err(io::Error::last_os_error());
        }
        let cstr = unsafe { CStr::from_ptr(ptr) };
        Ok(cstr.to_owned())
    }

    fn dup_cloexec(fd: libc::c_int) -> io::Result<OwnedFd> {
        let duped = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
        if duped < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { OwnedFd::from_raw_fd(duped) })
    }

    const PTY_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

    fn write_all_fd(fd: libc::c_int, mut bytes: &[u8]) -> io::Result<()> {
        let deadline = std::time::Instant::now() + PTY_WRITE_TIMEOUT;
        while !bytes.is_empty() {
            let n = unsafe { libc::write(fd, bytes.as_ptr().cast::<libc::c_void>(), bytes.len()) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if err.kind() == io::ErrorKind::WouldBlock {
                    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                    if remaining.is_zero() {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "PTY master write timed out (child not draining input)",
                        ));
                    }
                    let timeout_ms = i32::try_from(remaining.as_millis().min(50)).unwrap_or(50).max(1);
                    let mut pfd = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
                    let ready = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
                    if ready < 0 {
                        let poll_err = io::Error::last_os_error();
                        if poll_err.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        return Err(poll_err);
                    }
                    if ready > 0 && (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
                        return Err(io::Error::new(io::ErrorKind::BrokenPipe, "PTY master closed during write"));
                    }
                    continue;
                }
                return Err(err);
            }
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "short write to PTY master"));
            }
            bytes = &bytes[n as usize..];
        }
        Ok(())
    }

    impl NativePty {
        /// Spawn a child process attached to a fresh Unix PTY and start its
        /// background ring-buffer capture thread immediately.
        pub fn spawn(pty_id: PtyId, cfg: &PtySpawnConfig) -> PtyResult<Self> {
            let (master, slave) = open_pty_pair(cfg.size)?;
            let master_read = dup_cloexec(master.as_raw_fd())?;
            let slave_fd = slave.as_raw_fd();

            let mut cmd = Command::new(&cfg.program);
            cmd.args(&cfg.args);
            if let Some(cwd) = &cfg.cwd {
                cmd.current_dir(cwd);
            }
            for (k, v) in &cfg.env {
                cmd.env(k, v);
            }
            if !cfg.env.contains_key("TERM") {
                cmd.env("TERM", "xterm-256color");
            }
            cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());

            // SAFETY: Called in the child right before `exec`. Only async-signal-safe
            // libc functions (`setsid`, `ioctl`, `dup2`, `close`, `signal`) are invoked.
            unsafe {
                cmd.pre_exec(move || {
                    if libc::setsid() < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::ioctl(slave_fd, libc::TIOCSCTTY as _, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    for target in [0, 1, 2] {
                        if libc::dup2(slave_fd, target) < 0 {
                            return Err(io::Error::last_os_error());
                        }
                        // `dup2(fd, fd)` is a no-op and preserves `FD_CLOEXEC`; clear it explicitly.
                        if libc::fcntl(target, libc::F_SETFD, 0) < 0 {
                            return Err(io::Error::last_os_error());
                        }
                    }
                    if slave_fd > 2 {
                        libc::close(slave_fd);
                    }
                    for sig in [libc::SIGPIPE, libc::SIGINT, libc::SIGQUIT, libc::SIGTSTP, libc::SIGTTIN, libc::SIGTTOU]
                    {
                        libc::signal(sig, libc::SIG_DFL);
                    }
                    Ok(())
                });
            }

            let child = cmd.spawn()?;
            let child_pid = child.id();
            // Parent must close the slave FD so EOF propagates when the child exits.
            drop(slave);

            let ring = PtyRingBuffer::new(cfg.ring_capacity_bytes);
            let alive = Arc::new(AtomicBool::new(true));
            let stop_reader = Arc::new(AtomicBool::new(false));
            let reader_ring = ring.clone();
            let reader_alive = Arc::clone(&alive);
            let reader_stop = Arc::clone(&stop_reader);

            let reader_thread = std::thread::Builder::new()
                .name(format!("agent-swarm-pty-{pty_id}"))
                .spawn(move || {
                    let fd = master_read.as_raw_fd();
                    let mut buf = [0u8; 16 * 1024];
                    loop {
                        let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
                        let ready = unsafe { libc::poll(&mut pfd, 1, 25) };
                        if ready < 0 {
                            let err = io::Error::last_os_error();
                            if err.kind() == io::ErrorKind::Interrupted {
                                continue;
                            }
                            break;
                        }
                        if ready == 0 {
                            if reader_stop.load(Ordering::Acquire) {
                                break;
                            }
                            continue;
                        }
                        if (pfd.revents & libc::POLLIN) != 0 {
                            let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
                            if n > 0 {
                                reader_ring.push(&buf[..n as usize]);
                                continue;
                            } else if n == 0 {
                                break;
                            } else {
                                let err = io::Error::last_os_error();
                                if err.kind() == io::ErrorKind::Interrupted || err.kind() == io::ErrorKind::WouldBlock {
                                    continue;
                                }
                                // On Linux, `EIO` indicates all slave descriptors have closed.
                                break;
                            }
                        }
                        if (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
                            break;
                        }
                        if reader_stop.load(Ordering::Acquire) {
                            break;
                        }
                    }
                    reader_alive.store(false, Ordering::Release);
                    reader_ring.close();
                    drop(master_read);
                })
                .map_err(PtyError::Io)?;

            Ok(Self {
                pty_id,
                child_pid,
                size: Mutex::new(cfg.size),
                ring,
                alive,
                stop_reader,
                master_write: Mutex::new(Some(master)),
                child: Mutex::new(Some(child)),
                reader_thread: Mutex::new(Some(reader_thread)),
            })
        }

        /// Query the kernel foreground process group id (`tcgetpgrp(master_fd)`).
        pub fn foreground_pgid(&self) -> PtyResult<i32> {
            let guard = self.master_write.lock();
            let fd = guard.as_ref().ok_or(PtyError::AlreadyClosed(self.pty_id))?.as_raw_fd();
            let pgid = unsafe { libc::tcgetpgrp(fd) };
            if pgid < 0 {
                return Err(PtyError::Io(io::Error::last_os_error()));
            }
            Ok(pgid)
        }

        /// Kernel-checked foreground process-group fenced write (`CMD_FENCED_WRITE`).
        ///
        /// Serializes against concurrent writes on the PTY master, inspects
        /// `tcgetpgrp(master_fd)`, and rejects the write without sending a single
        /// byte if `actual_pgid != expected_fg_pgid`.
        pub fn fenced_write(&self, expected_fg_pgid: i32, bytes: &[u8]) -> PtyResult<usize> {
            if expected_fg_pgid <= 0 {
                return Err(PtyError::InvalidFencePgid(expected_fg_pgid));
            }
            let guard = self.master_write.lock();
            let fd = guard.as_ref().ok_or(PtyError::AlreadyClosed(self.pty_id))?.as_raw_fd();
            let actual = unsafe { libc::tcgetpgrp(fd) };
            if actual < 0 {
                return Err(PtyError::Io(io::Error::last_os_error()));
            }
            if actual != expected_fg_pgid {
                return Err(PtyError::ForegroundPgidMismatch {
                    pty_id: self.pty_id,
                    expected: expected_fg_pgid,
                    actual,
                });
            }
            write_all_fd(fd, bytes)?;
            Ok(bytes.len())
        }

        /// Unfenced write (for interactive human keystrokes where no fg-pgid fence applies).
        pub fn write_raw(&self, bytes: &[u8]) -> PtyResult<usize> {
            let guard = self.master_write.lock();
            let fd = guard.as_ref().ok_or(PtyError::AlreadyClosed(self.pty_id))?.as_raw_fd();
            write_all_fd(fd, bytes)?;
            Ok(bytes.len())
        }

        /// Resize the PTY (`TIOCSWINSZ`).
        pub fn resize(&self, size: PtySize) -> PtyResult<()> {
            let guard = self.master_write.lock();
            let fd = guard.as_ref().ok_or(PtyError::AlreadyClosed(self.pty_id))?.as_raw_fd();
            set_winsize(fd, size)?;
            *self.size.lock() = size;
            Ok(())
        }

        /// Terminate the child's process group and wait for cleanup.
        pub fn terminate(&self) {
            self.alive.store(false, Ordering::Release);
            if let Some(mut child) = self.child.lock().take() {
                // Only signal the child's process group if the child has NOT already
                // been reaped (prevents sending SIGTERM/SIGKILL to a recycled PGID).
                let already_exited = matches!(child.try_wait(), Ok(Some(_)));
                if !already_exited {
                    let pgid = -(self.child_pid as libc::pid_t);
                    if pgid < 0 {
                        unsafe {
                            libc::kill(pgid, libc::SIGTERM);
                        }
                    }
                    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(250);
                    loop {
                        match child.try_wait() {
                            Ok(Some(_)) => break,
                            Ok(None) if std::time::Instant::now() < deadline => {
                                std::thread::sleep(std::time::Duration::from_millis(10));
                            }
                            _ => {
                                if pgid < 0 {
                                    unsafe {
                                        libc::kill(pgid, libc::SIGKILL);
                                    }
                                }
                                let _ = child.kill();
                                let _ = child.wait();
                                break;
                            }
                        }
                    }
                }
            }
            let _ = self.master_write.lock().take();
            self.stop_reader.store(true, Ordering::Release);
            if let Some(handle) = self.reader_thread.lock().take() {
                let _ = handle.join();
            }
            self.ring.close();
        }
    }

    impl ForegroundFenceInspector for NativePty {
        fn foreground_pgid(&self) -> PtyResult<i32> {
            NativePty::foreground_pgid(self)
        }
    }

    impl Drop for NativePty {
        fn drop(&mut self) {
            self.terminate();
        }
    }
}

#[cfg(not(unix))]
mod non_unix_impl {
    use super::*;

    impl NativePty {
        /// Attach an explicit Windows ConPTY/Job-object backend to a [`NativePty`].
        #[must_use]
        pub fn from_windows_backend(
            pty_id: PtyId,
            child_pid: u32,
            size: PtySize,
            ring_capacity_bytes: usize,
            backend: Arc<dyn WindowsConPtyFenceBackend>,
        ) -> Self {
            Self {
                pty_id,
                child_pid,
                size: Mutex::new(size),
                ring: PtyRingBuffer::new(ring_capacity_bytes),
                alive: Arc::new(AtomicBool::new(true)),
                backend: Mutex::new(Some(backend)),
            }
        }

        pub fn spawn(_pty_id: PtyId, _cfg: &PtySpawnConfig) -> PtyResult<Self> {
            Err(PtyError::UnsupportedPlatform("native Unix PTY spawn requires a Unix target or ConPTY backend"))
        }

        pub fn foreground_pgid(&self) -> PtyResult<i32> {
            let guard = self.backend.lock();
            let backend = guard.as_ref().ok_or(PtyError::AlreadyClosed(self.pty_id))?;
            backend.query_foreground_job_pid(self.pty_id)
        }

        pub fn fenced_write(&self, expected_fg_pgid: i32, bytes: &[u8]) -> PtyResult<usize> {
            let guard = self.backend.lock();
            let backend = guard.as_ref().ok_or(PtyError::AlreadyClosed(self.pty_id))?;
            fenced_write_via_backend(self.pty_id, expected_fg_pgid, bytes, backend.as_ref())
        }

        pub fn write_raw(&self, bytes: &[u8]) -> PtyResult<usize> {
            let guard = self.backend.lock();
            let backend = guard.as_ref().ok_or(PtyError::AlreadyClosed(self.pty_id))?;
            backend.write_bytes(self.pty_id, bytes)
        }

        pub fn resize(&self, size: PtySize) -> PtyResult<()> {
            let guard = self.backend.lock();
            let backend = guard.as_ref().ok_or(PtyError::AlreadyClosed(self.pty_id))?;
            backend.resize(self.pty_id, size)?;
            *self.size.lock() = size;
            Ok(())
        }

        pub fn terminate(&self) {
            self.alive.store(false, Ordering::Release);
            let _ = self.backend.lock().take();
            self.ring.close();
        }
    }

    impl ForegroundFenceInspector for NativePty {
        fn foreground_pgid(&self) -> PtyResult<i32> {
            NativePty::foreground_pgid(self)
        }
    }

    impl Drop for NativePty {
        fn drop(&mut self) {
            self.terminate();
        }
    }
}
