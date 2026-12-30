//! Operator-configurable CLI harness plus a deterministic mock agent for tests.
//!
//! Two protocols are supported:
//!
//! * [`CustomProtocol::LineDelimited`] — one persistent process per session.
//!   The driver writes the prompt as a single line (newlines escaped as `\n`)
//!   and reads output lines until the configured done-marker line. Context
//!   lives in the process, so consecutive prompts share memory.
//! * [`CustomProtocol::OneShot`] — one process per prompt. Arguments may use
//!   the placeholders `{prompt}`, `{session_id}` and `{workdir}`; stdout is the
//!   answer.

use crate::driver::{AgentHarnessDriver, LiveSession, SessionContext, TurnOutcome};
use crate::process::{ChildIo, ManagedChild};
use crate::redact::scrub_error;
use agent_swarm_core::{
    HarnessCapabilities, HarnessKind, ProcessSpec, RedactedMap, Result, SessionId, SwarmError, SwarmEventKind,
};
use agent_swarm_sandbox::{LeakRedactor, StreamingLeakRedactor};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

/// Default done marker for the line-delimited protocol.
pub const DEFAULT_DONE_MARKER: &str = "@@AGENT_SWARM_DONE@@";

/// Deterministic POSIX-sh mock agent implementing the line-delimited protocol.
///
/// Commands (one per line):
/// * `remember <text>` — store `<text>` in process memory, reply `stored`.
/// * `recall` — reply `memory=<text>` (or `memory=<empty>`).
/// * `whoami` — reply `pid=<pid> turns=<n>`.
/// * `write <text>` — write `<text>` to `$HOME/note.txt`, reply `wrote`.
/// * `read-home` — reply `note=<content>` or `note=<none>`.
/// * `printenv <VAR>` — reply `<VAR>=<value>` or `<VAR>=<unset>`.
/// * `sleep <secs>` — sleep, then reply `slept`.
/// * anything else — reply `echo: <line>`.
pub const MOCK_AGENT_SH: &str = r#"#!/bin/sh
# agent-swarm deterministic mock agent (line-delimited protocol).
turns=0
memory=""
while IFS= read -r line; do
  turns=$((turns + 1))
  case "$line" in
    "remember "*) memory="${line#remember }"; echo "stored" ;;
    recall) printf 'memory=%s\n' "${memory:-<empty>}" ;;
    whoami) echo "pid=$$ turns=$turns" ;;
    "write "*) printf '%s\n' "${line#write }" > "$HOME/note.txt"; echo "wrote" ;;
    read-home)
      if [ -f "$HOME/note.txt" ]; then printf 'note=%s\n' "$(cat "$HOME/note.txt")"; else echo "note=<none>"; fi ;;
    "printenv "*)
      var="${line#printenv }"
      val="$(printenv -- "$var" 2>/dev/null)"
      printf '%s=%s\n' "$var" "${val:-<unset>}" ;;
    "sleep "*)
      case "${line#sleep }" in
        ''|*[!0-9.]*) echo "invalid-sleep" ;;
        *) sleep -- "${line#sleep }"; echo "slept" ;;
      esac ;;
    *) printf 'echo: %s\n' "$line" ;;
  esac
  echo "@@AGENT_SWARM_DONE@@"
done
"#;

/// Wire protocol spoken by a custom CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CustomProtocol {
    /// Persistent process, prompt per line, output until `done_marker`.
    LineDelimited {
        /// Line that terminates a turn.
        done_marker: String,
    },
    /// One process per prompt; stdout is the answer.
    OneShot,
}

/// Configuration of a custom CLI harness.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomCliConfig {
    /// Harness name (`custom:<name>`).
    pub name: String,
    /// Program to execute.
    pub program: String,
    /// Arguments (placeholders allowed for one-shot).
    pub args: Vec<String>,
    /// Protocol.
    pub protocol: CustomProtocol,
    /// Extra environment (redacted from `Debug` and omitted from serialization).
    #[serde(default, skip_serializing)]
    pub env: BTreeMap<String, String>,
    /// Per-turn timeout.
    pub turn_timeout_ms: u64,
    /// Grace period between cooperative cancel / SIGTERM / SIGKILL.
    pub cancel_grace_ms: u64,
}

impl fmt::Debug for CustomCliConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustomCliConfig")
            .field("name", &self.name)
            .field("program", &self.program)
            .field("args", &self.args)
            .field("protocol", &self.protocol)
            .field("env", &RedactedMap(&self.env))
            .field("turn_timeout_ms", &self.turn_timeout_ms)
            .field("cancel_grace_ms", &self.cancel_grace_ms)
            .finish()
    }
}

impl CustomCliConfig {
    /// Line-delimited persistent harness running `program args...`.
    pub fn line_delimited(name: impl Into<String>, program: impl Into<String>, args: Vec<String>) -> Self {
        Self {
            name: name.into(),
            program: program.into(),
            args,
            protocol: CustomProtocol::LineDelimited { done_marker: DEFAULT_DONE_MARKER.into() },
            env: BTreeMap::new(),
            turn_timeout_ms: 120_000,
            cancel_grace_ms: 1_000,
        }
    }

    /// One-shot harness running `program args...` per prompt.
    pub fn one_shot(name: impl Into<String>, program: impl Into<String>, args: Vec<String>) -> Self {
        Self { protocol: CustomProtocol::OneShot, ..Self::line_delimited(name, program, args) }
    }
}

/// Driver for operator-configured CLIs.
#[derive(Debug, Clone)]
pub struct CustomCliDriver {
    cfg: CustomCliConfig,
}

impl CustomCliDriver {
    /// Create from configuration.
    pub fn new(cfg: CustomCliConfig) -> Self {
        Self { cfg }
    }

    /// Mock agent driver (`custom:<name>`) running `/bin/sh <script_path>`.
    pub fn mock_agent(name: impl Into<String>, script_path: impl AsRef<Path>) -> Self {
        Self::new(CustomCliConfig::line_delimited(
            name,
            "/bin/sh",
            vec![script_path.as_ref().to_string_lossy().into_owned()],
        ))
    }

    /// Write [`MOCK_AGENT_SH`] into `dir/mock-agent.sh` and return its path.
    pub fn write_mock_script(dir: impl AsRef<Path>) -> std::io::Result<PathBuf> {
        let path = dir.as_ref().join("mock-agent.sh");
        std::fs::write(&path, MOCK_AGENT_SH)?;
        Ok(path)
    }

    /// Configuration.
    pub fn config(&self) -> &CustomCliConfig {
        &self.cfg
    }

    fn base_spec(&self, ctx: &SessionContext, args: Vec<String>) -> Result<ProcessSpec> {
        let mut env = self.cfg.env.clone();
        env.extend(ctx.env.clone());
        env.insert("AGENT_SWARM_SESSION_ID".into(), ctx.session_id.to_string());
        let spec = ProcessSpec {
            program: self.cfg.program.clone(),
            args,
            env,
            guest_env_stdin: BTreeMap::new(),
            cwd: Some(ctx.workdir.clone()),
        };
        ctx.wrapper.wrap(spec)
    }
}

const MAX_EMITTED_BYTES: usize = 16 << 20;

fn substitute(arg: &str, prompt: &str, ctx: &SessionContext) -> String {
    let workdir = ctx.workdir.to_string_lossy();
    let mut out = String::with_capacity(arg.len());
    let mut rest = arg;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open..];
        if let Some(tail) = after.strip_prefix("{session_id}") {
            out.push_str(ctx.session_id.as_str());
            rest = tail;
        } else if let Some(tail) = after.strip_prefix("{workdir}") {
            out.push_str(&workdir);
            rest = tail;
        } else if let Some(tail) = after.strip_prefix("{prompt}") {
            out.push_str(prompt);
            rest = tail;
        } else {
            out.push('{');
            rest = &after[1..];
        }
    }
    out.push_str(rest);
    out
}

fn push_capped(buf: &mut String, chunk: &str) {
    if buf.len() >= MAX_EMITTED_BYTES {
        return;
    }
    let rem = MAX_EMITTED_BYTES - buf.len();
    if chunk.len() <= rem {
        buf.push_str(chunk);
    } else {
        let mut end = rem;
        while !chunk.is_char_boundary(end) {
            end -= 1;
        }
        buf.push_str(&chunk[..end]);
    }
}

#[async_trait]
impl AgentHarnessDriver for CustomCliDriver {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Custom(self.cfg.name.clone())
    }

    fn capabilities(&self) -> HarnessCapabilities {
        HarnessCapabilities {
            streaming: true,
            native_resume: false,
            persistent_process: matches!(self.cfg.protocol, CustomProtocol::LineDelimited { .. }),
            cooperative_cancel: false,
            permission_requests: false,
            mcp_servers: false,
            native_capsule_import: false,
        }
    }

    async fn start_session(&self, ctx: SessionContext) -> Result<Box<dyn LiveSession>> {
        let redactor = ctx.effective_redactor(Some(&self.cfg.env));
        let (events, _) = broadcast::channel(256);
        let attention = crate::managed_attention::ManagedAttention::default();
        let process = match &self.cfg.protocol {
            CustomProtocol::LineDelimited { .. } => {
                let spec = self.base_spec(&ctx, self.cfg.args.clone())?;
                Some(
                    ManagedChild::spawn_with_attention(&spec, Some(attention.clone()))
                        .await
                        .map_err(|e| scrub_error(&redactor, e))?,
                )
            }
            CustomProtocol::OneShot => None,
        };
        Ok(Box::new(CustomSession {
            attention,
            driver: self.clone(),
            ctx,
            redactor,
            process,
            events,
            cancel: CancellationToken::new(),
        }))
    }

    async fn resume_session(&self, _ctx: SessionContext, _native_handle: &str) -> Result<Box<dyn LiveSession>> {
        Err(SwarmError::Unsupported("custom CLI harness has no native resume".into()))
    }
}

struct CustomSession {
    attention: crate::managed_attention::ManagedAttention,
    driver: CustomCliDriver,
    ctx: SessionContext,
    redactor: LeakRedactor,
    process: Option<(ManagedChild, ChildIo)>,
    events: broadcast::Sender<SwarmEventKind>,
    cancel: CancellationToken,
}

impl CustomSession {
    fn grace(&self) -> Duration {
        Duration::from_millis(self.driver.cfg.cancel_grace_ms)
    }

    async fn line_turn(&mut self, text: &str, done_marker: &str) -> Result<TurnOutcome> {
        let timeout = Duration::from_millis(self.driver.cfg.turn_timeout_ms);
        let cancel = self.cancel.clone();
        if cancel.is_cancelled() {
            self.cancel = CancellationToken::new();
            return Err(SwarmError::Cancelled);
        }
        let events = self.events.clone();
        let redactor = self.redactor.clone();
        let (child, io) = self.process.as_mut().ok_or_else(|| SwarmError::Harness("session process is gone".into()))?;
        if !child.is_alive() {
            let stderr = child.stderr_drained(Duration::from_secs(1)).await;
            return Err(scrub_error(
                &redactor,
                SwarmError::Harness(format!("agent process exited; stderr: {}", stderr.join(" | "))),
            ));
        }
        let escaped = text.replace('\\', "\\\\").replace('\r', "\\r").replace('\n', "\\n");
        let mut stream_redactor = StreamingLeakRedactor::from_redactor(redactor.clone());
        let io_turn = async {
            io.stdin.write_all(escaped.as_bytes()).await?;
            io.stdin.write_all(b"\n").await?;
            io.stdin.flush().await?;

            let mut emitted = String::new();
            let mut has_lines = false;
            let mut scratch = Vec::new();
            loop {
                let Some(line) = crate::framing::read_bounded_line_into(
                    &mut io.stdout,
                    &mut scratch,
                    crate::framing::DEFAULT_MAX_LINE_BYTES,
                )
                .await
                .map_err(SwarmError::from)?
                else {
                    return Err(SwarmError::Harness("agent closed stdout mid-turn".into()));
                };
                let line = line.trim_end_matches(['\r', '\n']).to_owned();
                if line == done_marker {
                    let tail = stream_redactor.finish();
                    if !tail.is_empty() {
                        let _ = events.send(SwarmEventKind::AgentMessageChunk { text: tail.clone() });
                        push_capped(&mut emitted, &tail);
                    }
                    let text_out = if has_lines { emitted.trim_end_matches('\n').to_owned() } else { String::new() };
                    return Ok(redactor.redact(&text_out));
                }
                has_lines = true;
                let chunk = stream_redactor.push(&format!("{line}\n"));
                if !chunk.is_empty() {
                    let _ = events.send(SwarmEventKind::AgentMessageChunk { text: chunk.clone() });
                    push_capped(&mut emitted, &chunk);
                }
            }
        };
        let outcome = tokio::select! {
            r = io_turn => r,
            () = cancel.cancelled() => Err(SwarmError::Cancelled),
            () = tokio::time::sleep(timeout) => Err(SwarmError::Timeout(self.driver.cfg.turn_timeout_ms)),
        };
        match outcome {
            Ok(text) => Ok(TurnOutcome { text, stop_reason: "end_turn".into(), ..Default::default() }),
            Err(e) => {
                let grace = self.grace();
                if let Some((mut child, _io)) = self.process.take() {
                    child.terminate(grace).await;
                }
                self.cancel = CancellationToken::new();
                Err(scrub_error(&self.redactor, e))
            }
        }
    }

    async fn one_shot_turn(&mut self, text: &str) -> Result<TurnOutcome> {
        if text.contains('\0') {
            return Err(SwarmError::InvalidRequest("prompt must not contain NUL bytes".into()));
        }
        let cancel = self.cancel.clone();
        if cancel.is_cancelled() {
            self.cancel = CancellationToken::new();
            return Err(SwarmError::Cancelled);
        }
        let args = self.driver.cfg.args.iter().map(|a| substitute(a, text, &self.ctx)).collect();
        let spec = self.driver.base_spec(&self.ctx, args)?;
        let (mut child, mut io) = ManagedChild::spawn_with_attention(&spec, Some(self.attention.clone()))
            .await
            .map_err(|e| scrub_error(&self.redactor, e))?;
        drop(io.stdin);
        let events = self.events.clone();
        let redactor = self.redactor.clone();
        let mut stream_redactor = StreamingLeakRedactor::from_redactor(redactor.clone());
        let read = async {
            let mut emitted = String::new();
            let mut scratch = Vec::new();
            loop {
                let Some(line) = crate::framing::read_bounded_line_into(
                    &mut io.stdout,
                    &mut scratch,
                    crate::framing::DEFAULT_MAX_LINE_BYTES,
                )
                .await
                .map_err(SwarmError::from)?
                else {
                    break;
                };
                let chunk = stream_redactor.push(&line);
                if !chunk.is_empty() {
                    let _ = events.send(SwarmEventKind::AgentMessageChunk { text: chunk.clone() });
                    push_capped(&mut emitted, &chunk);
                }
            }
            let tail = stream_redactor.finish();
            if !tail.is_empty() {
                let _ = events.send(SwarmEventKind::AgentMessageChunk { text: tail.clone() });
                push_capped(&mut emitted, &tail);
            }
            Ok::<_, SwarmError>(redactor.redact(emitted.trim_end_matches(['\r', '\n'])))
        };
        let timeout = Duration::from_millis(self.driver.cfg.turn_timeout_ms);
        let result = tokio::select! {
            r = read => r,
            () = cancel.cancelled() => Err(SwarmError::Cancelled),
            () = tokio::time::sleep(timeout) => Err(SwarmError::Timeout(self.driver.cfg.turn_timeout_ms)),
        };
        match result {
            Ok(text) => {
                let code = child.wait_timeout(Duration::from_secs(10)).await;
                child.terminate(Duration::from_millis(100)).await;
                let stderr = child.stderr_drained(Duration::from_secs(2)).await;
                match code {
                    Some(0) => Ok(TurnOutcome { text, stop_reason: "end_turn".into(), ..Default::default() }),
                    other => {
                        let label = other.map_or_else(|| "signal/timeout".to_owned(), |c| c.to_string());
                        Err(scrub_error(
                            &self.redactor,
                            SwarmError::Harness(format!("one-shot agent exited with {label}: {}", stderr.join(" | "))),
                        ))
                    }
                }
            }
            Err(e) => {
                child.terminate(self.grace()).await;
                self.cancel = CancellationToken::new();
                Err(scrub_error(&self.redactor, e))
            }
        }
    }
}

#[async_trait]
impl LiveSession for CustomSession {
    fn subscribe_exit(&self) -> Option<tokio::sync::watch::Receiver<Option<agent_swarm_core::LivenessProof>>> {
        Some(self.attention.exit.subscribe())
    }

    fn subscribe_attention(&self) -> Option<tokio::sync::watch::Receiver<Option<crate::AttentionUpdate>>> {
        Some(self.attention.subscribe())
    }

    fn session_id(&self) -> &SessionId {
        &self.ctx.session_id
    }

    fn kind(&self) -> HarnessKind {
        self.driver.kind()
    }

    fn native_handle(&self) -> Option<String> {
        None
    }

    async fn prompt(&mut self, text: &str) -> Result<TurnOutcome> {
        match self.driver.cfg.protocol.clone() {
            CustomProtocol::LineDelimited { done_marker } => self.line_turn(text, &done_marker).await,
            CustomProtocol::OneShot => self.one_shot_turn(text).await,
        }
    }

    fn cancel_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    fn events(&self) -> broadcast::Receiver<SwarmEventKind> {
        self.events.subscribe()
    }

    fn is_alive(&mut self) -> bool {
        match (&self.driver.cfg.protocol, self.process.as_mut()) {
            (CustomProtocol::OneShot, _) => true,
            (_, Some((child, _))) => child.is_alive(),
            (_, None) => false,
        }
    }

    async fn close(mut self: Box<Self>) -> Result<()> {
        let grace = self.grace();
        let cancelled = self.cancel.is_cancelled();
        if let Some((mut child, io)) = self.process.take() {
            drop(io.stdin); // EOF lets well-behaved agents exit on their own.
            if cancelled {
                child.terminate(Duration::from_millis(100)).await;
            } else {
                let eof_wait = grace.min(Duration::from_millis(500));
                if child.wait_timeout(eof_wait).await.is_none() {
                    child.terminate(grace).await;
                } else {
                    child.terminate(Duration::from_millis(10)).await;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(dir: &Path) -> SessionContext {
        SessionContext::new(SessionId::random(), dir)
            .with_env("PATH", "/usr/local/bin:/usr/bin:/bin")
            .with_env("HOME", dir.to_string_lossy())
    }

    #[tokio::test]
    async fn mock_agent_keeps_context_in_process() {
        let dir = tempfile::tempdir().unwrap();
        let script = CustomCliDriver::write_mock_script(dir.path()).unwrap();
        let driver = CustomCliDriver::mock_agent("mock", &script);
        assert_eq!(driver.kind(), HarnessKind::Custom("mock".into()));
        let mut s = driver.start_session(ctx(dir.path())).await.unwrap();
        let mut rx = s.events();
        assert_eq!(s.prompt("remember kiwi").await.unwrap().text, "stored");
        assert_eq!(s.prompt("recall").await.unwrap().text, "memory=kiwi");
        assert_eq!(s.prompt("multi\nline").await.unwrap().text, "echo: multi\\nline");
        assert!(matches!(rx.try_recv().unwrap(), SwarmEventKind::AgentMessageChunk { .. }));
        assert!(s.is_alive());
        s.close().await.unwrap();
    }

    #[tokio::test]
    async fn cancel_terminates_turn() {
        let dir = tempfile::tempdir().unwrap();
        let script = CustomCliDriver::write_mock_script(dir.path()).unwrap();
        let driver = CustomCliDriver::mock_agent("mock", &script);
        let mut s = driver.start_session(ctx(dir.path())).await.unwrap();
        let token = s.cancel_token();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            token.cancel();
        });
        let err = s.prompt("sleep 30").await.unwrap_err();
        assert!(matches!(err, SwarmError::Cancelled));
        assert!(!s.is_alive());
        assert!(!s.cancel_token().is_cancelled());
    }

    #[tokio::test]
    async fn one_shot_substitutes_prompt() {
        let dir = tempfile::tempdir().unwrap();
        let driver = CustomCliDriver::new(CustomCliConfig::one_shot(
            "oneshot",
            "/bin/sh",
            vec!["-c".into(), "printf 'answer:%s\\n' \"$1\"".into(), "sh".into(), "{prompt}".into()],
        ));
        let mut s = driver.start_session(ctx(dir.path())).await.unwrap();
        assert_eq!(s.prompt("42").await.unwrap().text, "answer:42");
    }
}
