//! Claude Code CLI driver (`claude -p --output-format stream-json --verbose`).
//!
//! Each turn launches one print-mode process that reads the prompt from
//! stdin and streams JSON events: `system`/`init` (session id), `assistant`
//! messages (text, thinking and tool-use blocks), `user` messages (tool
//! results) and a final `result` (answer text, usage, cost, error flag).
//! Later turns pass `--resume <session_id>` so context persists.
//!
//! **Bring your own key only.** The driver forwards exactly the environment
//! of the [`SessionContext`] (plus the configured extras): operators supply
//! `ANTHROPIC_API_KEY` (or their own provider configuration) themselves, and
//! install the CLI themselves — nothing is bundled or downloaded.

use crate::acp::{McpTransport, classify_agent_failure, parse_mcp_servers};
use crate::codex::{JsonlTurnContext, run_jsonl_turn};
use crate::driver::{AgentHarnessDriver, LiveSession, SessionContext, TurnOutcome};
use crate::read_policy::bounded_target_summary;
use crate::redact::{allocate_mcp_env_var, scrub_error, scrub_event_kind};
use agent_swarm_core::{
    HarnessCapabilities, HarnessKind, ProcessSpec, RedactedMap, Result, SessionId, SwarmError, SwarmEventKind, Usage,
};
use agent_swarm_sandbox::{LeakRedactor, StreamingLeakRedactor};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::time::Duration;
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

const EVENT_CAPACITY: usize = 1024;

fn default_turn_timeout_ms() -> u64 {
    30 * 60 * 1000
}

fn default_cancel_grace_ms() -> u64 {
    2_000
}

/// Configuration of the Claude Code CLI harness.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaudeCodeConfig {
    /// Program to execute (default `claude`).
    pub program: String,
    /// Arguments placed before the generated print-mode flags.
    #[serde(default)]
    pub args: Vec<String>,
    /// Extra flags placed after the generated ones (e.g.
    /// `["--permission-mode", "acceptEdits"]` or `["--allowedTools", "Read"]`).
    #[serde(default)]
    pub extra_args: Vec<String>,
    /// Extra environment merged under the session environment (redacted from
    /// `Debug` and omitted from serialization).
    #[serde(default, skip_serializing)]
    pub env: BTreeMap<String, String>,
    /// Per-turn timeout.
    #[serde(default = "default_turn_timeout_ms")]
    pub turn_timeout_ms: u64,
    /// Grace period between `SIGTERM` and `SIGKILL` on cancellation.
    #[serde(default = "default_cancel_grace_ms")]
    pub cancel_grace_ms: u64,
}

impl fmt::Debug for ClaudeCodeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaudeCodeConfig")
            .field("program", &self.program)
            .field("args", &self.args)
            .field("extra_args", &self.extra_args)
            .field("env", &RedactedMap(&self.env))
            .field("turn_timeout_ms", &self.turn_timeout_ms)
            .field("cancel_grace_ms", &self.cancel_grace_ms)
            .finish()
    }
}

impl Default for ClaudeCodeConfig {
    fn default() -> Self {
        Self::new("claude")
    }
}

impl ClaudeCodeConfig {
    /// Configuration running `program` with default options.
    pub fn new(program: impl Into<String>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            extra_args: Vec::new(),
            env: BTreeMap::new(),
            turn_timeout_ms: default_turn_timeout_ms(),
            cancel_grace_ms: default_cancel_grace_ms(),
        }
    }

    /// Set the arguments placed before the generated flags.
    #[must_use]
    pub fn with_args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args = args.into_iter().map(Into::into).collect();
        self
    }

    /// Set the extra flags.
    #[must_use]
    pub fn with_extra_args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.extra_args = args.into_iter().map(Into::into).collect();
        self
    }

    /// Set the cancellation grace period.
    #[must_use]
    pub fn with_cancel_grace(mut self, grace: Duration) -> Self {
        self.cancel_grace_ms = u64::try_from(grace.as_millis()).unwrap_or(u64::MAX);
        self
    }
}

/// Driver for the Claude Code CLI (BYOK only).
#[derive(Debug, Clone, Default)]
pub struct ClaudeCodeDriver {
    cfg: ClaudeCodeConfig,
}

impl ClaudeCodeDriver {
    /// Create from configuration.
    pub fn new(cfg: ClaudeCodeConfig) -> Self {
        Self { cfg }
    }

    /// Configuration.
    pub fn config(&self) -> &ClaudeCodeConfig {
        &self.cfg
    }

    /// Command-line arguments for one turn (`resume` continues a session).
    ///
    /// MCP env variables and HTTP headers are referenced via `${VAR}` env
    /// indirection so no secret literal is embedded in `argv`.
    pub fn build_args(&self, ctx: &SessionContext, resume: Option<&str>) -> Result<Vec<String>> {
        let (args, _) = self.build_args_and_mcp_env(ctx, resume)?;
        Ok(args)
    }

    fn build_args_and_mcp_env(
        &self,
        ctx: &SessionContext,
        resume: Option<&str>,
    ) -> Result<(Vec<String>, BTreeMap<String, String>)> {
        let mut args = self.cfg.args.clone();
        args.extend(["-p", "--output-format", "stream-json", "--verbose"].map(String::from));
        if let Some(model) = ctx.model.as_deref().filter(|m| !m.is_empty()) {
            crate::codex::validate_cli_token("model", model)?;
            args.push("--model".into());
            args.push(model.into());
        }
        if let Some(id) = resume {
            crate::codex::validate_cli_token("session id", id)?;
            args.push("--resume".into());
            args.push(id.into());
        }
        if matches!(
            ctx.permission_mode,
            agent_swarm_core::PermissionMode::ReadOnlyAndMcp | agent_swarm_core::PermissionMode::WorkdirWriteAndMcp
        ) {
            let allow_write = ctx.permission_mode == agent_swarm_core::PermissionMode::WorkdirWriteAndMcp;
            validate_claude_restricted_args(&self.cfg.args, allow_write)?;
            validate_claude_restricted_args(&self.cfg.extra_args, allow_write)?;
            args.extend([
                "--permission-mode".into(),
                if allow_write { "acceptEdits".into() } else { "plan".into() },
                "--disallowedTools".into(),
                if allow_write { "Bash".into() } else { "Bash,Edit,Write,MultiEdit,NotebookEdit".into() },
                "--strict-mcp-config".into(),
            ]);
        }
        let (config, mcp_env) = claude_mcp_config_with_env(&ctx.mcp_servers)?;
        if let Some(config) = config {
            args.push("--mcp-config".into());
            args.push(config);
        }
        args.extend(self.cfg.extra_args.iter().cloned());
        Ok((args, mcp_env))
    }
}

fn validate_claude_restricted_args(args: &[String], allow_write: bool) -> Result<()> {
    let mode_label = if allow_write { "WorkdirWriteAndMcp" } else { "ReadOnlyAndMcp" };
    const FORBIDDEN_FLAGS: &[&str] = &[
        "--dangerously-skip-permissions",
        "--allow-dangerously-skip-permissions",
        "--permission-mode",
        "--allowedtools",
        "--allowed-tools",
        "--tools",
        "--disallowedtools",
        "--disallowed-tools",
        "--add-dir",
        "--mcp-config",
        "--strict-mcp-config",
        "--settings",
        "--setting-sources",
        "--plugin-dir",
    ];
    for arg in args {
        let lower = arg.to_ascii_lowercase();
        if lower.starts_with("--dangerously-")
            || FORBIDDEN_FLAGS.iter().any(|f| lower == *f || lower.starts_with(&format!("{f}=")))
        {
            return Err(SwarmError::InvalidRequest(format!("`{arg}` is forbidden under {mode_label}")));
        }
    }
    Ok(())
}

fn string_map(map: &BTreeMap<String, String>) -> Value {
    Value::Object(map.iter().map(|(k, v)| (k.clone(), Value::String(v.clone()))).collect())
}

/// Translate ACP-shaped MCP descriptors into an inline `--mcp-config` JSON document
/// using `${VAR}` env-var indirection for secret values, returning `(json, env_vars)`.
fn claude_mcp_config_with_env(values: &[Value]) -> Result<(Option<String>, BTreeMap<String, String>)> {
    if values.is_empty() {
        return Ok((None, BTreeMap::new()));
    }
    let mut servers = BTreeMap::new();
    let mut mcp_env = BTreeMap::new();
    for (srv_idx, server) in parse_mcp_servers(values)?.into_iter().enumerate() {
        let entry = match server.transport {
            McpTransport::Stdio { command, args, env } => {
                let mut env_refs = BTreeMap::new();
                for (k, v) in env {
                    let var = allocate_mcp_env_var(&mut mcp_env, srv_idx, "ENV", &k, v);
                    env_refs.insert(k, format!("${{{var}}}"));
                }
                json!({ "command": command, "args": args, "env": string_map(&env_refs) })
            }
            McpTransport::Remote { url, headers, sse } => {
                let mut header_refs = BTreeMap::new();
                for (k, v) in headers {
                    let var = allocate_mcp_env_var(&mut mcp_env, srv_idx, "HDR", &k, v);
                    header_refs.insert(k, format!("${{{var}}}"));
                }
                json!({ "type": if sse { "sse" } else { "http" }, "url": url, "headers": string_map(&header_refs) })
            }
        };
        servers.insert(server.name, entry);
    }
    Ok((Some(json!({ "mcpServers": servers }).to_string()), mcp_env))
}

/// Convert a USD amount to whole micro-USD (rounded, clamped at zero).
fn usd_to_micro(usd: f64) -> u64 {
    if usd.is_finite() && usd > 0.0 {
        let micro = (usd * 1_000_000.0).round();
        if micro >= u64::MAX as f64 { u64::MAX } else { micro as u64 }
    } else {
        0
    }
}

/// Parse a `result` usage block. `input_tokens` reports the full prompt size
/// (fresh + cache writes + cache reads); `cached_input_tokens` the cache reads.
fn claude_usage(result: &Value) -> Usage {
    let usage = result.get("usage").unwrap_or(&Value::Null);
    let get = |k: &str| usage.get(k).and_then(Value::as_u64).unwrap_or(0);
    let cached = get("cache_read_input_tokens");
    Usage {
        input_tokens: get("input_tokens").saturating_add(get("cache_creation_input_tokens")).saturating_add(cached),
        output_tokens: get("output_tokens"),
        cached_input_tokens: cached,
        cost_micro_usd: result.get("total_cost_usd").and_then(Value::as_f64).map_or(0, usd_to_micro),
    }
}

/// Accumulated state of one Claude Code turn.
struct ClaudeTurn {
    session_id: Option<String>,
    chunks: String,
    tool_titles: HashMap<String, String>,
    result: Option<Value>,
    redactor: LeakRedactor,
    msg_stream: StreamingLeakRedactor,
    thought_stream: StreamingLeakRedactor,
}

impl ClaudeTurn {
    fn new(redactor: LeakRedactor) -> Self {
        Self {
            session_id: None,
            chunks: String::new(),
            tool_titles: HashMap::new(),
            result: None,
            msg_stream: StreamingLeakRedactor::from_redactor(redactor.clone()),
            thought_stream: StreamingLeakRedactor::from_redactor(redactor.clone()),
            redactor,
        }
    }

    fn apply(&mut self, event: &Value, events: &broadcast::Sender<SwarmEventKind>) {
        if let Some(id) = event.get("session_id").and_then(Value::as_str).filter(|s| !s.is_empty())
            && crate::codex::validate_cli_token("session id", id).is_ok()
        {
            self.session_id = Some(id.to_owned());
        }
        let blocks =
            || event.pointer("/message/content").and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
        match event.get("type").and_then(Value::as_str).unwrap_or_default() {
            "assistant" => {
                for block in blocks() {
                    match block.get("type").and_then(Value::as_str).unwrap_or_default() {
                        "text" => {
                            if let Some(text) = block.get("text").and_then(Value::as_str) {
                                let clean = self.msg_stream.push(text);
                                if !clean.is_empty() {
                                    if self.chunks.len().saturating_add(clean.len()) <= (16 << 20) {
                                        self.chunks.push_str(&clean);
                                    }
                                    let _ = events.send(SwarmEventKind::AgentMessageChunk { text: clean });
                                }
                            }
                        }
                        "thinking" => {
                            if let Some(text) = block.get("thinking").and_then(Value::as_str) {
                                let clean = self.thought_stream.push(text);
                                if !clean.is_empty() {
                                    let _ = events.send(SwarmEventKind::AgentThoughtChunk { text: clean });
                                }
                            }
                        }
                        "tool_use" => {
                            let id = block.get("id").and_then(Value::as_str).unwrap_or_default().to_owned();
                            let title =
                                self.redactor.redact(block.get("name").and_then(Value::as_str).unwrap_or("tool"));
                            let target = bounded_target_summary(&title);
                            if self.tool_titles.len() < 4096 {
                                self.tool_titles.insert(id.clone(), title.clone());
                            }
                            let _ = events.send(SwarmEventKind::ToolCall {
                                id,
                                title,
                                status: "in_progress".into(),
                                kind: None,
                                target,
                            });
                        }
                        _ => {}
                    }
                }
            }
            "user" => {
                for block in blocks() {
                    if block.get("type").and_then(Value::as_str) != Some("tool_result") {
                        continue;
                    }
                    let id = block.get("tool_use_id").and_then(Value::as_str).unwrap_or_default().to_owned();
                    let failed = block.get("is_error").and_then(Value::as_bool).unwrap_or(false);
                    let title = self.tool_titles.get(&id).cloned().unwrap_or_default();
                    let target = bounded_target_summary(&title);
                    let status = if failed { "failed" } else { "completed" };
                    let _ =
                        events.send(SwarmEventKind::ToolCall { id, title, status: status.into(), kind: None, target });
                }
            }
            "result" => self.result = Some(event.clone()),
            _ => {}
        }
    }

    fn finish_streams(&mut self, events: &broadcast::Sender<SwarmEventKind>) {
        let msg_tail = self.msg_stream.finish();
        if !msg_tail.is_empty() {
            self.chunks.push_str(&msg_tail);
            let _ = events.send(SwarmEventKind::AgentMessageChunk { text: msg_tail });
        }
        let thought_tail = self.thought_stream.finish();
        if !thought_tail.is_empty() {
            let _ = events.send(SwarmEventKind::AgentThoughtChunk { text: thought_tail });
        }
    }
}

#[async_trait]
impl AgentHarnessDriver for ClaudeCodeDriver {
    fn kind(&self) -> HarnessKind {
        HarnessKind::ClaudeCode
    }

    fn capabilities(&self) -> HarnessCapabilities {
        HarnessCapabilities {
            streaming: true,
            native_resume: true,
            persistent_process: false,
            cooperative_cancel: false,
            permission_requests: false,
            mcp_servers: true,
            native_capsule_import: false,
        }
    }

    async fn start_session(&self, ctx: SessionContext) -> Result<Box<dyn LiveSession>> {
        self.build_args_and_mcp_env(&ctx, None)?;
        Ok(Box::new(ClaudeSession::new(self.cfg.clone(), ctx, None)))
    }

    async fn resume_session(&self, ctx: SessionContext, native_handle: &str) -> Result<Box<dyn LiveSession>> {
        crate::codex::validate_cli_token("Claude Code session id", native_handle)?;
        self.build_args_and_mcp_env(&ctx, Some(native_handle))?;
        Ok(Box::new(ClaudeSession::new(self.cfg.clone(), ctx, Some(native_handle.to_owned()))))
    }
}

struct ClaudeSession {
    attention: crate::managed_attention::ManagedAttention,
    cfg: ClaudeCodeConfig,
    ctx: SessionContext,
    native_id: Option<String>,
    redactor: LeakRedactor,
    events: broadcast::Sender<SwarmEventKind>,
    cancel: CancellationToken,
}

impl ClaudeSession {
    fn new(cfg: ClaudeCodeConfig, ctx: SessionContext, native_id: Option<String>) -> Self {
        let redactor = ctx.effective_redactor(Some(&cfg.env));
        let (events, _) = broadcast::channel(EVENT_CAPACITY);
        Self {
            attention: crate::managed_attention::ManagedAttention::default(),
            cfg,
            ctx,
            native_id,
            redactor,
            events,
            cancel: CancellationToken::new(),
        }
    }

    fn spec(&self) -> Result<ProcessSpec> {
        let driver = ClaudeCodeDriver::new(self.cfg.clone());
        let (args, mcp_env) = driver.build_args_and_mcp_env(&self.ctx, self.native_id.as_deref())?;
        let mut env = self.cfg.env.clone();
        env.extend(self.ctx.env.clone());
        env.extend(mcp_env);
        self.ctx.wrapper.wrap(ProcessSpec {
            program: self.cfg.program.clone(),
            args,
            env,
            guest_env_stdin: BTreeMap::new(),
            cwd: Some(self.ctx.workdir.clone()),
        })
    }
}

#[async_trait]
impl LiveSession for ClaudeSession {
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
        HarnessKind::ClaudeCode
    }

    fn native_handle(&self) -> Option<String> {
        self.native_id.clone()
    }

    async fn prompt(&mut self, text: &str) -> Result<TurnOutcome> {
        let cancel = self.cancel.clone();
        if cancel.is_cancelled() {
            self.cancel = CancellationToken::new();
            return Err(SwarmError::Cancelled);
        }
        let spec = self.spec()?;
        let events = self.events.clone();
        let mut turn = ClaudeTurn::new(self.redactor.clone());
        let exit = run_jsonl_turn(
            &spec,
            text.to_owned(),
            JsonlTurnContext {
                attention: &self.attention,
                cancel: &cancel,
                timeout_ms: self.cfg.turn_timeout_ms,
                grace: Duration::from_millis(self.cfg.cancel_grace_ms),
                events: &self.events,
                redactor: &self.redactor,
            },
            |event| turn.apply(event, &events),
        )
        .await;
        turn.finish_streams(&events);
        let exit = match exit {
            Ok(exit) => exit,
            Err(err) => {
                if matches!(err, SwarmError::Cancelled | SwarmError::Timeout(_)) {
                    self.cancel = CancellationToken::new();
                }
                return Err(scrub_error(&self.redactor, err));
            }
        };
        let Some(result) = turn.result else {
            return Err(scrub_error(
                &self.redactor,
                SwarmError::Harness(format!(
                    "claude exited ({}) without a result; stderr: {}",
                    exit.code.map_or_else(|| "signal".to_owned(), |c| c.to_string()),
                    exit.stderr.join(" | ")
                )),
            ));
        };
        let result_text = result.get("result").and_then(Value::as_str);
        if result.get("is_error").and_then(Value::as_bool).unwrap_or(false) {
            let message = result_text
                .or_else(|| result.get("subtype").and_then(Value::as_str))
                .unwrap_or("claude reported an error");
            return Err(scrub_error(&self.redactor, classify_agent_failure(message)));
        }
        if let Some(id) = turn.session_id {
            self.native_id = Some(id);
        }
        let usage = claude_usage(&result);
        let _ = self.events.send(scrub_event_kind(&self.redactor, SwarmEventKind::UsageUpdate { usage }));
        let stop_reason =
            match (result.get("stop_reason").and_then(Value::as_str), result.get("subtype").and_then(Value::as_str)) {
                (Some(reason), _) => reason.to_owned(),
                (None, Some("success") | None) => "end_turn".to_owned(),
                (None, Some(other)) => other.to_owned(),
            };
        let text = match result_text {
            Some(t) => self.redactor.redact(t),
            None => self.redactor.redact(&turn.chunks),
        };
        Ok(TurnOutcome { text, stop_reason: self.redactor.redact(&stop_reason), usage, ..Default::default() })
    }

    fn cancel_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    fn events(&self) -> broadcast::Receiver<SwarmEventKind> {
        self.events.subscribe()
    }

    fn is_alive(&mut self) -> bool {
        true
    }

    async fn close(self: Box<Self>) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn micro_usd_rounding() {
        assert_eq!(usd_to_micro(0.0125), 12_500);
        assert_eq!(usd_to_micro(1.2345674), 1_234_567);
        assert_eq!(usd_to_micro(-1.0), 0);
        assert_eq!(usd_to_micro(f64::NAN), 0);
    }

    #[test]
    fn usage_sums_cache_tokens() {
        let u = claude_usage(&json!({
            "total_cost_usd": 0.5,
            "usage": { "input_tokens": 3, "cache_creation_input_tokens": 5, "cache_read_input_tokens": 40, "output_tokens": 12 }
        }));
        assert_eq!(u, Usage { input_tokens: 48, output_tokens: 12, cached_input_tokens: 40, cost_micro_usd: 500_000 });
    }

    #[test]
    fn builds_args_with_resume_and_mcp() {
        let d = ClaudeCodeDriver::default();
        let mut ctx = SessionContext::new(SessionId::new("s"), "/w");
        ctx.model = Some("m1".into());
        ctx.mcp_servers = vec![json!({ "name": "fs", "command": "mcp-fs", "args": [] })];
        let args = d.build_args(&ctx, Some("abc")).unwrap();
        assert_eq!(
            &args[..8],
            ["-p", "--output-format", "stream-json", "--verbose", "--model", "m1", "--resume", "abc"]
        );
        assert_eq!(args[8], "--mcp-config");
        let cfg: Value = serde_json::from_str(&args[9]).unwrap();
        assert_eq!(cfg["mcpServers"]["fs"]["command"], "mcp-fs");
        assert_eq!(d.config().program, "claude");
    }

    #[test]
    fn mcp_config_keeps_secrets_out_of_argv_and_into_env() {
        let canary_env = "sk-canary-claude-mcp-env-1234";
        let canary_hdr = "Bearer claude-mcp-header-token-5678";
        let mut cfg = ClaudeCodeConfig::new("claude");
        cfg.env.insert("ANTHROPIC_API_KEY".into(), canary_env.into());
        assert!(!format!("{cfg:?}").contains(canary_env));
        assert!(!serde_json::to_string(&cfg).unwrap().contains(canary_env));
        let d = ClaudeCodeDriver::new(cfg);
        let mut ctx = SessionContext::new(SessionId::new("s"), "/w");
        ctx.mcp_servers = vec![
            json!({ "name": "fs", "command": "mcp-fs", "args": [], "env": [{ "name": "API_KEY", "value": canary_env }] }),
            json!({ "type": "http", "name": "api", "url": "https://mcp.example/a", "headers": [{ "name": "Authorization", "value": canary_hdr }] }),
        ];
        let (args, mcp_env) = d.build_args_and_mcp_env(&ctx, None).unwrap();
        let joined = args.join(" ");
        assert!(!joined.contains(canary_env));
        assert!(!joined.contains(canary_hdr));
        assert!(joined.contains("${SWARM_MCP_0_ENV_API_KEY}"));
        assert!(joined.contains("${SWARM_MCP_1_HDR_AUTHORIZATION}"));
        assert_eq!(mcp_env.get("SWARM_MCP_0_ENV_API_KEY").map(String::as_str), Some(canary_env));
        assert_eq!(mcp_env.get("SWARM_MCP_1_HDR_AUTHORIZATION").map(String::as_str), Some(canary_hdr));
    }
}
