//! Codex CLI driver (`codex exec --json`).
//!
//! Each turn launches one `codex exec` process that reads the prompt from
//! stdin and prints JSONL events. The first turn starts a new thread; the
//! `thread.started` event yields the thread id, which becomes the native
//! handle. Later turns run `codex exec resume <thread_id>` so conversation
//! context persists across processes, and the same handle resumes a session
//! on another worker.
//!
//! Credentials are strictly operator-supplied through the session
//! environment (for example `OPENAI_API_KEY` or a `CODEX_HOME` holding an
//! existing login); the driver never bundles or downloads the CLI.

use crate::acp::{McpTransport, classify_agent_failure, parse_mcp_servers, truncate};
use crate::driver::{AgentHarnessDriver, LiveSession, SessionContext, TurnOutcome};
use crate::process::ManagedChild;
use crate::read_policy::bounded_target_summary;
use crate::redact::{allocate_mcp_env_var, scrub_error, scrub_event_kind};
use agent_swarm_core::{
    HarnessCapabilities, HarnessKind, MAX_RECORDED_TOOL_NAMES, PermissionMode, ProcessSpec, RedactedMap, Result,
    SessionId, SwarmError, SwarmEventKind, Usage,
};
use agent_swarm_sandbox::LeakRedactor;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

const LOG_LINE_LIMIT: usize = 512;
const EVENT_CAPACITY: usize = 1024;

fn default_turn_timeout_ms() -> u64 {
    30 * 60 * 1000
}

fn default_cancel_grace_ms() -> u64 {
    2_000
}

fn default_true() -> bool {
    true
}

/// Configuration of the Codex CLI harness.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodexConfig {
    /// Program to execute (default `codex`).
    pub program: String,
    /// Arguments placed before the `exec` subcommand.
    #[serde(default)]
    pub args: Vec<String>,
    /// Extra `exec` options placed after the generated flags (e.g.
    /// `["--sandbox", "workspace-write"]`).
    #[serde(default)]
    pub extra_args: Vec<String>,
    /// Extra environment merged under the session environment (redacted from
    /// `Debug` and omitted from serialization).
    #[serde(default, skip_serializing)]
    pub env: BTreeMap<String, String>,
    /// Pass `--skip-git-repo-check` (workspaces are not always git repos).
    #[serde(default = "default_true")]
    pub skip_git_repo_check: bool,
    /// Per-turn timeout.
    #[serde(default = "default_turn_timeout_ms")]
    pub turn_timeout_ms: u64,
    /// Grace period between `SIGTERM` and `SIGKILL` on cancellation.
    #[serde(default = "default_cancel_grace_ms")]
    pub cancel_grace_ms: u64,
}

impl fmt::Debug for CodexConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CodexConfig")
            .field("program", &self.program)
            .field("args", &self.args)
            .field("extra_args", &self.extra_args)
            .field("env", &RedactedMap(&self.env))
            .field("skip_git_repo_check", &self.skip_git_repo_check)
            .field("turn_timeout_ms", &self.turn_timeout_ms)
            .field("cancel_grace_ms", &self.cancel_grace_ms)
            .finish()
    }
}

impl Default for CodexConfig {
    fn default() -> Self {
        Self::new("codex")
    }
}

impl CodexConfig {
    /// Configuration running `program` with default options.
    pub fn new(program: impl Into<String>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            extra_args: Vec::new(),
            env: BTreeMap::new(),
            skip_git_repo_check: true,
            turn_timeout_ms: default_turn_timeout_ms(),
            cancel_grace_ms: default_cancel_grace_ms(),
        }
    }

    /// Set the arguments placed before `exec`.
    #[must_use]
    pub fn with_args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args = args.into_iter().map(Into::into).collect();
        self
    }

    /// Set the extra `exec` options.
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

/// Driver for the Codex CLI.
#[derive(Debug, Clone, Default)]
pub struct CodexDriver {
    cfg: CodexConfig,
}

impl CodexDriver {
    /// Create from configuration.
    pub fn new(cfg: CodexConfig) -> Self {
        Self { cfg }
    }

    /// Configuration.
    pub fn config(&self) -> &CodexConfig {
        &self.cfg
    }

    /// Command-line arguments for one turn (`thread` resumes an existing thread).
    ///
    /// MCP env variables use `${VAR}` indirection and remote headers use
    /// `env_http_headers` so no secret literal appears on `argv`.
    pub fn build_args(&self, ctx: &SessionContext, thread: Option<&str>) -> Result<Vec<String>> {
        let (args, _) = self.build_args_and_mcp_env(ctx, thread)?;
        Ok(args)
    }

    fn build_args_and_mcp_env(
        &self,
        ctx: &SessionContext,
        thread: Option<&str>,
    ) -> Result<(Vec<String>, BTreeMap<String, String>)> {
        let mut args = self.cfg.args.clone();
        args.push("exec".into());
        if thread.is_some() {
            args.push("resume".into());
        }
        args.push("--json".into());
        if self.cfg.skip_git_repo_check {
            args.push("--skip-git-repo-check".into());
        }
        if let Some(model) = ctx.model.as_deref().filter(|m| !m.is_empty()) {
            validate_cli_token("model", model)?;
            args.push("--model".into());
            args.push(model.into());
        }
        let (overrides, mcp_env) = codex_mcp_overrides_with_env(&ctx.mcp_servers)?;
        for override_ in overrides {
            args.push("-c".into());
            args.push(override_);
        }
        if matches!(ctx.permission_mode, PermissionMode::ReadOnlyAndMcp | PermissionMode::WorkdirWriteAndMcp) {
            let allow_workspace_write = ctx.permission_mode == PermissionMode::WorkdirWriteAndMcp;
            validate_codex_restricted_extra_args(&self.cfg.args, allow_workspace_write)?;
            validate_codex_restricted_extra_args(&self.cfg.extra_args, allow_workspace_write)?;
            if !has_codex_flag(&self.cfg.extra_args, "--sandbox") && !has_codex_flag(&self.cfg.args, "--sandbox") {
                args.push("--sandbox".into());
                args.push(if allow_workspace_write { "workspace-write".into() } else { "read-only".into() });
            }
            if !has_codex_flag(&self.cfg.extra_args, "--search")
                && !has_codex_config_key(&self.cfg.extra_args, "web_search")
            {
                args.push("-c".into());
                args.push("web_search=\"live\"".into());
            }
        }
        args.extend(self.cfg.extra_args.iter().cloned());
        if let Some(thread) = thread {
            validate_cli_token("thread id", thread)?;
            args.push(thread.into());
        }
        args.push("-".into());
        Ok((args, mcp_env))
    }
}

pub(crate) fn validate_cli_token(label: &str, value: &str) -> Result<()> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed.starts_with('-')
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(SwarmError::InvalidRequest(format!("invalid {label} `{value}`")));
    }
    Ok(())
}

fn has_codex_flag(args: &[String], flag: &str) -> bool {
    let prefix = format!("{flag}=");
    args.iter()
        .any(|a| a == flag || a.starts_with(&prefix) || (flag == "--sandbox" && (a == "-s" || a.starts_with("-s"))))
}

fn parse_codex_config_override<'a>(arg: &'a str, next: Option<&'a str>) -> Option<(Option<&'a str>, usize)> {
    if arg == "-c" || arg == "--config" {
        return Some((next, if next.is_some() { 2 } else { 1 }));
    }
    if let Some(rest) = arg.strip_prefix("--config=") {
        return Some((Some(rest), 1));
    }
    if let Some(rest) = arg.strip_prefix("-c") {
        return Some((Some(rest.strip_prefix('=').unwrap_or(rest)), 1));
    }
    None
}

fn normalized_config_override_key(raw: &str) -> Option<String> {
    let inner = raw.trim().trim_matches(|c| c == '"' || c == '\'').trim();
    let (key, _) = inner.split_once('=')?;
    let key = key.trim().trim_matches(|c| c == '"' || c == '\'').trim().to_ascii_lowercase();
    (!key.is_empty()).then_some(key)
}

fn has_codex_config_key(args: &[String], key: &str) -> bool {
    let expected = key.to_ascii_lowercase();
    let mut i = 0;
    while i < args.len() {
        let next = args.get(i + 1).map(String::as_str);
        if let Some((raw, step)) = parse_codex_config_override(args[i].as_str(), next) {
            if let Some(raw_kv) = raw
                && normalized_config_override_key(raw_kv).as_deref() == Some(expected.as_str())
            {
                return true;
            }
            i += step;
            continue;
        }
        i += 1;
    }
    false
}

fn validate_codex_restricted_extra_args(extra_args: &[String], allow_workspace_write: bool) -> Result<()> {
    const FORBIDDEN_CONFIG_PREFIXES: &[&str] = &[
        "sandbox",
        "approval_policy",
        "mcp_servers",
        "shell_environment_policy",
        "profile",
        "profiles",
        "model_providers",
        "features",
        "tools",
        "experimental",
        "network_access",
        "projects",
        "trusted_projects",
        "cwd",
        "working_dir",
        "otel",
    ];
    let mode_label = if allow_workspace_write { "WorkdirWriteAndMcp" } else { "ReadOnlyAndMcp" };
    let is_allowed_sandbox = |val: &str| val == "read-only" || (allow_workspace_write && val == "workspace-write");
    let mut i = 0;
    while i < extra_args.len() {
        let arg = extra_args[i].as_str();
        if arg.starts_with("--dangerously-")
            || arg == "--yolo"
            || arg.starts_with("--yolo=")
            || arg == "--approve-for-me"
            || arg.starts_with("--approve-for-me=")
            || arg == "--full-auto"
            || arg.starts_with("--full-auto=")
            || arg == "--ask-for-approval"
            || arg.starts_with("--ask-for-approval=")
            || arg == "-a"
            || (arg.starts_with("-a") && arg.len() > 2 && !arg.starts_with("--"))
            || arg == "--cd"
            || arg.starts_with("--cd=")
            || arg == "-C"
            || (arg.starts_with("-C") && arg.len() > 2)
            || arg == "--enable"
            || arg.starts_with("--enable=")
            || arg == "--disable"
            || arg.starts_with("--disable=")
            || arg == "--config-file"
            || arg.starts_with("--config-file=")
            || arg == "--oss"
            || arg.starts_with("--oss=")
            || arg == "--local-provider"
            || arg.starts_with("--local-provider=")
            || arg == "--sandbox-mode"
            || arg.starts_with("--sandbox-mode=")
        {
            return Err(SwarmError::InvalidRequest(format!("`{arg}` is forbidden under {mode_label}")));
        }
        if arg == "-p"
            || (arg.starts_with("-p") && arg.len() > 2 && !arg.starts_with("--"))
            || arg == "--profile"
            || arg.starts_with("--profile=")
        {
            return Err(SwarmError::InvalidRequest(format!("`--profile` / `-p` is forbidden under {mode_label}")));
        }
        if arg == "--worktree" || arg.starts_with("--worktree=") {
            return Err(SwarmError::InvalidRequest(format!("`--worktree` is forbidden under {mode_label}")));
        }
        if arg == "--add-dir" || arg.starts_with("--add-dir=") {
            return Err(SwarmError::InvalidRequest(format!("`--add-dir` is forbidden under {mode_label}")));
        }
        if arg == "--sandbox" || arg == "-s" {
            let Some(val) = extra_args.get(i + 1).map(String::as_str) else {
                return Err(SwarmError::InvalidRequest(format!(
                    "`--sandbox` requires a restricted value under {mode_label}"
                )));
            };
            if !is_allowed_sandbox(val) {
                return Err(SwarmError::InvalidRequest(format!("`--sandbox {val}` is forbidden under {mode_label}")));
            }
            i += 2;
            continue;
        }
        if let Some(val) =
            arg.strip_prefix("--sandbox=").or_else(|| arg.strip_prefix("-s=")).or_else(|| arg.strip_prefix("-s"))
        {
            if !arg.starts_with("--sandbox=") && arg.starts_with("--") {
                i += 1;
                continue;
            }
            if !is_allowed_sandbox(val) {
                return Err(SwarmError::InvalidRequest(format!("`--sandbox={val}` is forbidden under {mode_label}")));
            }
            i += 1;
            continue;
        }
        let next = extra_args.get(i + 1).map(String::as_str);
        if let Some((raw, step)) = parse_codex_config_override(arg, next) {
            let Some(raw_kv) = raw else {
                return Err(SwarmError::InvalidRequest(format!(
                    "`-c`/`--config` requires a `key=value` argument under {mode_label}"
                )));
            };
            let Some(key) = normalized_config_override_key(raw_kv) else {
                return Err(SwarmError::InvalidRequest(format!(
                    "malformed `-c`/`--config` override `{raw_kv}` under {mode_label}"
                )));
            };
            if key.contains('\\') || key.chars().any(char::is_control) {
                return Err(SwarmError::InvalidRequest(format!(
                    "malformed `-c`/`--config` override key `{key}` under {mode_label}"
                )));
            }
            if key.split('.').any(|segment| {
                let seg = segment.trim().trim_matches(|c| c == '"' || c == '\'').trim();
                seg.is_empty() || FORBIDDEN_CONFIG_PREFIXES.iter().any(|prefix| seg.starts_with(prefix))
            }) {
                return Err(SwarmError::InvalidRequest(format!("`-c {key}=...` is forbidden under {mode_label}")));
            }
            i += step;
            continue;
        }
        i += 1;
    }
    Ok(())
}

/// TOML basic string (JSON string escapes are a subset TOML accepts).
fn toml_string(s: &str) -> String {
    serde_json::Value::String(s.to_owned()).to_string()
}

fn toml_inline_table(map: &BTreeMap<String, String>) -> String {
    let body: Vec<String> = map.iter().map(|(k, v)| format!("{} = {}", toml_string(k), toml_string(v))).collect();
    format!("{{{}}}", body.join(", "))
}

/// Translate ACP-shaped MCP descriptors into `codex -c mcp_servers.<name>.*`
/// overrides using env-var indirection (`${VAR}` / `env_http_headers`) so secret
/// literals are omitted from `argv`, returning `(overrides, env_vars)`.
fn codex_mcp_overrides_with_env(values: &[Value]) -> Result<(Vec<String>, BTreeMap<String, String>)> {
    let mut out = Vec::new();
    let mut mcp_env = BTreeMap::new();
    for (srv_idx, server) in parse_mcp_servers(values)?.into_iter().enumerate() {
        if !server.name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
            return Err(SwarmError::InvalidRequest(format!(
                "MCP server name `{}` must match [A-Za-z0-9_-]+ for Codex",
                server.name
            )));
        }
        let prefix = format!("mcp_servers.{}", server.name);
        match server.transport {
            McpTransport::Stdio { command, args, env } => {
                out.push(format!("{prefix}.command={}", toml_string(&command)));
                let args: Vec<String> = args.iter().map(|a| toml_string(a)).collect();
                out.push(format!("{prefix}.args=[{}]", args.join(", ")));
                if !env.is_empty() {
                    let mut env_refs = BTreeMap::new();
                    for (k, v) in env {
                        let var = allocate_mcp_env_var(&mut mcp_env, srv_idx, "ENV", &k, v);
                        env_refs.insert(k, format!("${{{var}}}"));
                    }
                    out.push(format!("{prefix}.env={}", toml_inline_table(&env_refs)));
                }
            }
            McpTransport::Remote { url, headers, .. } => {
                out.push(format!("{prefix}.url={}", toml_string(&url)));
                if !headers.is_empty() {
                    let mut header_refs = BTreeMap::new();
                    for (k, v) in headers {
                        let var = allocate_mcp_env_var(&mut mcp_env, srv_idx, "HDR", &k, v);
                        header_refs.insert(k, var);
                    }
                    out.push(format!("{prefix}.env_http_headers={}", toml_inline_table(&header_refs)));
                }
            }
        }
    }
    Ok((out, mcp_env))
}

/// Translate ACP-shaped MCP descriptors into `codex -c mcp_servers.<name>.*` overrides.
#[cfg(test)]
fn codex_mcp_overrides(values: &[Value]) -> Result<Vec<String>> {
    Ok(codex_mcp_overrides_with_env(values)?.0)
}

#[async_trait]
impl AgentHarnessDriver for CodexDriver {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Codex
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

    fn session_read_roots(&self, ctx: &SessionContext) -> Vec<String> {
        if matches!(ctx.permission_mode, PermissionMode::ReadOnlyAndMcp | PermissionMode::WorkdirWriteAndMcp) {
            Vec::new()
        } else {
            ctx.additional_dirs.clone()
        }
    }

    fn allows_sandboxed_shell(&self, ctx: &SessionContext) -> bool {
        matches!(ctx.permission_mode, PermissionMode::ReadOnlyAndMcp | PermissionMode::WorkdirWriteAndMcp)
    }

    async fn start_session(&self, ctx: SessionContext) -> Result<Box<dyn LiveSession>> {
        self.build_args_and_mcp_env(&ctx, None)?;
        Ok(Box::new(CodexSession::new(self.cfg.clone(), ctx, None)))
    }

    async fn resume_session(&self, ctx: SessionContext, native_handle: &str) -> Result<Box<dyn LiveSession>> {
        if native_handle.trim().is_empty() {
            return Err(SwarmError::InvalidRequest("empty Codex thread id".into()));
        }
        self.build_args_and_mcp_env(&ctx, Some(native_handle))?;
        Ok(Box::new(CodexSession::new(self.cfg.clone(), ctx, Some(native_handle.to_owned()))))
    }
}

/// Exit status of a per-turn process.
#[derive(Debug)]
pub(crate) struct ProcessExit {
    /// Exit code, if the process exited on its own.
    pub(crate) code: Option<i32>,
    /// Last stderr lines.
    pub(crate) stderr: Vec<String>,
}

/// Execution context for [`run_jsonl_turn`].
pub(crate) struct JsonlTurnContext<'a> {
    pub(crate) attention: &'a crate::managed_attention::ManagedAttention,
    pub(crate) cancel: &'a CancellationToken,
    pub(crate) timeout_ms: u64,
    pub(crate) grace: Duration,
    pub(crate) events: &'a broadcast::Sender<SwarmEventKind>,
    pub(crate) redactor: &'a LeakRedactor,
}

/// Run one per-turn JSONL process: write `stdin_payload` then close stdin,
/// pass every JSON object line to `on_event`, and honour cancellation
/// (`SIGTERM` -> grace -> `SIGKILL` of the process group) and the timeout.
pub(crate) async fn run_jsonl_turn(
    spec: &ProcessSpec,
    stdin_payload: String,
    ctx: JsonlTurnContext<'_>,
    mut on_event: impl FnMut(&Value) + Send,
) -> Result<ProcessExit> {
    let (mut child, mut io) = ManagedChild::spawn_with_attention(spec, Some(ctx.attention.clone())).await?;
    let mut stdin = io.stdin;
    struct AbortOnDrop(tokio::task::JoinHandle<()>);
    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let writer = AbortOnDrop(tokio::spawn(async move {
        let _ = stdin.write_all(stdin_payload.as_bytes()).await;
        let _ = stdin.flush().await;
    }));
    let read = async {
        let mut scratch = Vec::new();
        loop {
            let Some(line) = crate::framing::read_bounded_json_line_into(
                &mut io.stdout,
                &mut scratch,
                crate::framing::DEFAULT_MAX_LINE_BYTES,
            )
            .await
            .map_err(SwarmError::from)?
            else {
                return Ok::<_, SwarmError>(());
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            match serde_json::from_str::<Value>(trimmed) {
                Ok(value) if value.is_object() => {
                    ctx.attention.hook(&value);
                    on_event(&value);
                }
                _ => {
                    let _ = ctx.events.send(SwarmEventKind::Log {
                        level: "debug".into(),
                        message: truncate(&ctx.redactor.redact(trimmed), LOG_LINE_LIMIT),
                    });
                }
            }
        }
    };
    let result = tokio::select! {
        r = read => r,
        () = ctx.cancel.cancelled() => Err(SwarmError::Cancelled),
        () = tokio::time::sleep(Duration::from_millis(ctx.timeout_ms)) => Err(SwarmError::Timeout(ctx.timeout_ms)),
    };
    drop(writer);
    match result {
        Ok(()) => {
            let code = child.wait_timeout(Duration::from_secs(10)).await;
            child.terminate(Duration::from_millis(50)).await;
            let stderr = child
                .stderr_drained(Duration::from_millis(500))
                .await
                .into_iter()
                .map(|l| ctx.redactor.redact(&l))
                .collect();
            Ok(ProcessExit { code, stderr })
        }
        Err(err) => {
            child.terminate(ctx.grace).await;
            Err(scrub_error(ctx.redactor, err))
        }
    }
}

/// Accumulated state of one Codex turn.
#[derive(Debug, Default)]
struct CodexTurn {
    thread_id: Option<String>,
    messages: Vec<String>,
    usage: Option<Usage>,
    failure: Option<String>,
    completed: bool,
    redactor: LeakRedactor,
    seen_item_ids: BTreeSet<String>,
    tool_calls_count: u32,
    tool_names: Vec<String>,
    seen_tool_names: BTreeSet<String>,
    counted_search_ids: BTreeSet<String>,
    web_searches_count: u32,
}

impl CodexTurn {
    fn with_redactor(redactor: LeakRedactor) -> Self {
        Self { redactor, ..Default::default() }
    }
}

fn codex_usage(value: &Value) -> Usage {
    let get = |k: &str| value.get(k).and_then(Value::as_u64).unwrap_or(0);
    Usage {
        input_tokens: get("input_tokens"),
        output_tokens: get("output_tokens"),
        cached_input_tokens: get("cached_input_tokens"),
        cost_micro_usd: 0,
    }
}

fn codex_item_title(item: &Value) -> String {
    let kind = item.get("type").and_then(Value::as_str).unwrap_or("item");
    let field = |k: &str| item.get(k).and_then(Value::as_str).map(str::to_owned);
    match kind {
        "command_execution" => field("command").unwrap_or_else(|| kind.into()),
        "mcp_tool_call" => match (field("server"), field("tool")) {
            (Some(s), Some(t)) => format!("{s}/{t}"),
            (_, Some(t)) => t,
            _ => kind.into(),
        },
        "web_search" => field("query").map(|q| format!("web_search: {q}")).unwrap_or_else(|| kind.into()),
        "file_change" => {
            let paths: Vec<&str> = item
                .get("changes")
                .and_then(Value::as_array)
                .map(|c| c.iter().filter_map(|x| x.get("path").and_then(Value::as_str)).collect())
                .unwrap_or_default();
            if paths.is_empty() { kind.into() } else { format!("file_change: {}", paths.join(", ")) }
        }
        other => other.into(),
    }
}

impl CodexTurn {
    fn apply(&mut self, event: &Value, events: &broadcast::Sender<SwarmEventKind>) {
        let kind = event.get("type").and_then(Value::as_str).unwrap_or_default();
        match kind {
            "thread.started" => {
                if let Some(tid) = event.get("thread_id").and_then(Value::as_str)
                    && validate_cli_token("thread id", tid).is_ok()
                {
                    self.thread_id = Some(tid.to_owned());
                }
            }
            "turn.completed" => {
                self.completed = true;
                self.usage = Some(event.get("usage").map(codex_usage).unwrap_or_default());
            }
            "turn.failed" => {
                let msg = event.pointer("/error/message").and_then(Value::as_str).unwrap_or("turn failed");
                self.failure.get_or_insert_with(|| msg.to_owned());
            }
            "error" => {
                let msg = event.get("message").and_then(Value::as_str).unwrap_or("codex error");
                self.failure.get_or_insert_with(|| msg.to_owned());
            }
            "item.started" | "item.updated" | "item.completed" => {
                let Some(item) = event.get("item") else { return };
                let item_type = item.get("type").and_then(Value::as_str).unwrap_or_default();
                let text = item.get("text").and_then(Value::as_str);
                match item_type {
                    "agent_message" => {
                        if let (true, Some(text)) = (kind == "item.completed", text) {
                            let clean = self.redactor.redact(text);
                            if self.messages.len() < 4096 {
                                self.messages.push(clean.clone());
                            }
                            let _ = events.send(SwarmEventKind::AgentMessageChunk { text: clean });
                        }
                    }
                    "reasoning" => {
                        if let (true, Some(text)) = (kind == "item.completed", text) {
                            let _ = events.send(SwarmEventKind::AgentThoughtChunk { text: self.redactor.redact(text) });
                        }
                    }
                    "todo_list" => {}
                    "error" => {
                        let _ = events.send(SwarmEventKind::Log {
                            level: "warn".into(),
                            message: self
                                .redactor
                                .redact(item.get("message").and_then(Value::as_str).unwrap_or("item error")),
                        });
                    }
                    _ => {
                        let id = item.get("id").and_then(Value::as_str).unwrap_or_default().to_owned();
                        let redacted_title = self.redactor.redact(&codex_item_title(item));
                        let is_new_item = if id.is_empty() {
                            kind == "item.started" || kind == "item.completed"
                        } else if self.seen_item_ids.len() < 4096 {
                            self.seen_item_ids.insert(id.clone())
                        } else {
                            !self.seen_item_ids.contains(&id)
                        };
                        if is_new_item {
                            self.tool_calls_count = self.tool_calls_count.saturating_add(1);
                        }
                        let recorded_name = match item_type {
                            "mcp_tool_call" => redacted_title.clone(),
                            "web_search" => "web_search".to_owned(),
                            other => self.redactor.redact(other),
                        };
                        if !recorded_name.trim().is_empty()
                            && self.tool_names.len() < MAX_RECORDED_TOOL_NAMES
                            && self.seen_tool_names.insert(recorded_name.clone())
                        {
                            self.tool_names.push(recorded_name);
                        }
                        if item_type == "web_search" {
                            let counted = if id.is_empty() {
                                kind == "item.started" || kind == "item.completed"
                            } else if self.counted_search_ids.len() < 4096 {
                                self.counted_search_ids.insert(id.clone())
                            } else {
                                !self.counted_search_ids.contains(&id)
                            };
                            if counted {
                                self.web_searches_count = self.web_searches_count.saturating_add(1);
                            }
                        }
                        let semantic_kind = match item_type {
                            "command_execution" => Some("execute".into()),
                            "mcp_tool_call" => Some("mcp".into()),
                            "web_search" => Some("search".into()),
                            "file_change" => Some("edit".into()),
                            other => bounded_target_summary(&self.redactor.redact(other)),
                        };
                        let target = if item_type == "web_search" {
                            item.get("query")
                                .and_then(Value::as_str)
                                .map(|q| self.redactor.redact(q))
                                .and_then(|q| bounded_target_summary(&q))
                                .or_else(|| bounded_target_summary(&redacted_title))
                        } else {
                            bounded_target_summary(&redacted_title)
                        };
                        let status = match (kind, item.get("status").and_then(Value::as_str)) {
                            ("item.completed", Some("failed" | "declined")) => "failed",
                            ("item.completed", _) => "completed",
                            (_, Some("failed")) => "failed",
                            _ => "in_progress",
                        };
                        let _ = events.send(SwarmEventKind::ToolCall {
                            id,
                            title: redacted_title,
                            status: status.into(),
                            kind: semantic_kind,
                            target,
                        });
                    }
                }
            }
            _ => {}
        }
    }
}

struct CodexSession {
    attention: crate::managed_attention::ManagedAttention,
    cfg: CodexConfig,
    ctx: SessionContext,
    thread_id: Option<String>,
    redactor: LeakRedactor,
    events: broadcast::Sender<SwarmEventKind>,
    cancel: CancellationToken,
}

impl CodexSession {
    fn new(cfg: CodexConfig, ctx: SessionContext, thread_id: Option<String>) -> Self {
        let redactor = ctx.effective_redactor(Some(&cfg.env));
        let (events, _) = broadcast::channel(EVENT_CAPACITY);
        Self {
            attention: crate::managed_attention::ManagedAttention::default(),
            cfg,
            ctx,
            thread_id,
            redactor,
            events,
            cancel: CancellationToken::new(),
        }
    }

    fn spec(&self) -> Result<ProcessSpec> {
        let driver = CodexDriver::new(self.cfg.clone());
        let (args, mcp_env) = driver.build_args_and_mcp_env(&self.ctx, self.thread_id.as_deref())?;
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
impl LiveSession for CodexSession {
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
        HarnessKind::Codex
    }

    fn native_handle(&self) -> Option<String> {
        self.thread_id.clone()
    }

    async fn prompt(&mut self, text: &str) -> Result<TurnOutcome> {
        let cancel = self.cancel.clone();
        if cancel.is_cancelled() {
            self.cancel = CancellationToken::new();
            return Err(SwarmError::Cancelled);
        }
        let spec = self.spec()?;
        let events = self.events.clone();
        let mut turn = CodexTurn::with_redactor(self.redactor.clone());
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
        let exit = match exit {
            Ok(exit) => exit,
            Err(err) => {
                if matches!(err, SwarmError::Cancelled | SwarmError::Timeout(_)) {
                    self.cancel = CancellationToken::new();
                }
                return Err(scrub_error(&self.redactor, err));
            }
        };
        if let Some(thread) = turn.thread_id.take() {
            self.thread_id = Some(thread);
        }
        if let Some(failure) = turn.failure {
            return Err(scrub_error(&self.redactor, classify_agent_failure(&failure)));
        }
        if !turn.completed {
            return Err(scrub_error(
                &self.redactor,
                SwarmError::Harness(format!(
                    "codex exited ({}) without completing the turn; stderr: {}",
                    exit.code.map_or_else(|| "signal".to_owned(), |c| c.to_string()),
                    exit.stderr.join(" | ")
                )),
            ));
        }
        let usage = turn.usage.unwrap_or_default();
        let _ = self.events.send(scrub_event_kind(&self.redactor, SwarmEventKind::UsageUpdate { usage }));
        let text = self.redactor.redact(&turn.messages.join("\n"));
        Ok(TurnOutcome {
            text,
            stop_reason: "end_turn".into(),
            usage,
            tool_calls_count: turn.tool_calls_count,
            tool_names: turn.tool_names,
            web_searches_count: turn.web_searches_count,
            provenance: None,
        })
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
    use serde_json::json;

    fn ctx() -> SessionContext {
        SessionContext::new(SessionId::new("s"), "/work")
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn jsonl_turn_observes_explicit_hooks_and_preserves_protocol_frames() {
        let attention = crate::managed_attention::ManagedAttention::default();
        let (events, _) = broadcast::channel(16);
        let mut frames = Vec::new();
        let hook = json!({"hook_event_name":"PreToolUse","requires_approval":true,"tool_name":"private"});
        let ordinary = json!({"type":"Stop"});
        let exit = run_jsonl_turn(
            &ProcessSpec::new("/bin/cat"),
            format!("{hook}\n{ordinary}\n"),
            JsonlTurnContext {
                attention: &attention,
                cancel: &CancellationToken::new(),
                timeout_ms: 3000,
                grace: Duration::from_secs(1),
                events: &events,
                redactor: &LeakRedactor::default(),
            },
            |value| frames.push(value.clone()),
        )
        .await
        .unwrap();
        assert_eq!(exit.code, Some(0));
        assert_eq!(frames, [hook, ordinary]);
        let status = attention.subscribe().borrow().clone().unwrap();
        assert_eq!(status.state, crate::SessionAttentionState::WaitingForApproval);
        assert_eq!(status.detail, None);
    }

    #[test]
    fn builds_new_and_resume_args() {
        let d = CodexDriver::new(CodexConfig::new("codex").with_extra_args(["--sandbox", "workspace-write"]));
        let mut c = ctx();
        c.model = Some("gpt-x".into());
        assert_eq!(
            d.build_args(&c, None).unwrap(),
            ["exec", "--json", "--skip-git-repo-check", "--model", "gpt-x", "--sandbox", "workspace-write", "-"]
        );
        assert_eq!(
            d.build_args(&ctx(), Some("t-1")).unwrap(),
            ["exec", "resume", "--json", "--skip-git-repo-check", "--sandbox", "workspace-write", "t-1", "-"]
        );
    }

    #[test]
    fn mcp_overrides_are_toml() {
        let canary_env = "sk-canary-codex-mcp-secret-11";
        let canary_hdr = "Bearer codex-mcp-header-22";
        let (o, mcp_env) = codex_mcp_overrides_with_env(&[
            json!({ "name": "fs", "command": "mcp \"fs\"", "args": ["a"], "env": [{ "name": "K", "value": canary_env }] }),
            json!({ "type": "http", "name": "web", "url": "https://x/y", "headers": [{ "name": "Authorization", "value": canary_hdr }] }),
        ])
        .unwrap();
        assert_eq!(
            o,
            [
                r#"mcp_servers.fs.command="mcp \"fs\"""#,
                r#"mcp_servers.fs.args=["a"]"#,
                r#"mcp_servers.fs.env={"K" = "${SWARM_MCP_0_ENV_K}"}"#,
                r#"mcp_servers.web.url="https://x/y""#,
                r#"mcp_servers.web.env_http_headers={"Authorization" = "SWARM_MCP_1_HDR_AUTHORIZATION"}"#,
            ]
        );
        let joined = o.join(" ");
        assert!(!joined.contains(canary_env));
        assert!(!joined.contains(canary_hdr));
        assert_eq!(mcp_env.get("SWARM_MCP_0_ENV_K").map(String::as_str), Some(canary_env));
        assert_eq!(mcp_env.get("SWARM_MCP_1_HDR_AUTHORIZATION").map(String::as_str), Some(canary_hdr));
        assert!(codex_mcp_overrides(&[json!({ "name": "bad.name", "command": "x" })]).is_err());
    }

    #[test]
    fn parses_turn_events() {
        let (tx, mut rx) = broadcast::channel(16);
        let mut turn = CodexTurn::default();
        for e in [
            json!({ "type": "thread.started", "thread_id": "th" }),
            json!({ "type": "item.started", "item": { "id": "i1", "type": "command_execution", "command": "ls", "status": "in_progress" } }),
            json!({ "type": "item.completed", "item": { "id": "i1", "type": "command_execution", "command": "ls", "status": "completed" } }),
            json!({ "type": "item.completed", "item": { "id": "i2", "type": "agent_message", "text": "hi" } }),
            json!({ "type": "turn.completed", "usage": { "input_tokens": 10, "cached_input_tokens": 4, "output_tokens": 3 } }),
        ] {
            turn.apply(&e, &tx);
        }
        assert_eq!(turn.thread_id.as_deref(), Some("th"));
        assert_eq!(turn.messages, ["hi"]);
        assert_eq!(
            turn.usage.unwrap(),
            Usage { input_tokens: 10, output_tokens: 3, cached_input_tokens: 4, cost_micro_usd: 0 }
        );
        assert!(matches!(rx.try_recv().unwrap(), SwarmEventKind::ToolCall { status, .. } if status == "in_progress"));
        assert!(matches!(
            rx.try_recv().unwrap(),
            SwarmEventKind::ToolCall { status, title, kind, target, .. }
            if status == "completed" && title == "ls" && kind.as_deref() == Some("execute") && target.as_deref() == Some("ls")
        ));
    }

    #[test]
    fn read_only_and_mcp_enforces_sandbox_live_search_and_blocks_bypass_or_add_dir() {
        let d = CodexDriver::new(CodexConfig::new("codex"));
        let ro_ctx = SessionContext::new(SessionId::new("s-ro"), "/work")
            .with_permission_mode(PermissionMode::ReadOnlyAndMcp)
            .with_additional_dirs(vec!["/extra/dir".into()]);
        let args = d.build_args(&ro_ctx, None).unwrap();
        assert!(args.windows(2).any(|w| w == ["--sandbox", "read-only"]), "{args:?}");
        assert!(args.windows(2).any(|w| w == ["-c", "web_search=\"live\""]), "{args:?}");
        assert!(!args.iter().any(|a| a == "--add-dir" || a.starts_with("--add-dir=")), "{args:?}");

        let custom_ws = CodexDriver::new(CodexConfig::new("codex").with_extra_args(["-c", "web_search=\"disabled\""]));
        let ws_args = custom_ws.build_args(&ro_ctx, None).unwrap();
        assert_eq!(ws_args.iter().filter(|a| a.contains("web_search=")).count(), 1, "{ws_args:?}");

        let ro_short_sandbox = CodexDriver::new(CodexConfig::new("codex").with_extra_args(["-s", "read-only"]));
        let ro_short_args = ro_short_sandbox.build_args(&ro_ctx, None).unwrap();
        assert_eq!(ro_short_args.iter().filter(|a| *a == "--sandbox" || *a == "-s").count(), 1, "{ro_short_args:?}");

        let ro_attached_sandbox = CodexDriver::new(CodexConfig::new("codex").with_extra_args(["-sread-only"]));
        let ro_attached_args = ro_attached_sandbox.build_args(&ro_ctx, None).unwrap();
        assert!(!ro_attached_args.iter().any(|a| a == "--sandbox"), "{ro_attached_args:?}");

        let wd_ctx = SessionContext::new(SessionId::new("s-wd"), "/work")
            .with_permission_mode(PermissionMode::WorkdirWriteAndMcp)
            .with_additional_dirs(vec!["/extra/dir".into()]);
        let wd_args = d.build_args(&wd_ctx, None).unwrap();
        assert!(wd_args.windows(2).any(|w| w == ["--sandbox", "workspace-write"]), "{wd_args:?}");
        assert!(wd_args.windows(2).any(|w| w == ["-c", "web_search=\"live\""]), "{wd_args:?}");
        assert!(
            d.session_read_roots(&ro_ctx).is_empty(),
            "Codex does not forward additional_dirs under ReadOnlyAndMcp"
        );
        assert!(
            d.session_read_roots(&wd_ctx).is_empty(),
            "Codex does not forward additional_dirs under WorkdirWriteAndMcp"
        );
        assert!(d.allows_sandboxed_shell(&ro_ctx));
        assert!(d.allows_sandboxed_shell(&wd_ctx));
        let allow_once_ctx =
            SessionContext::new(SessionId::new("s-ao"), "/work").with_additional_dirs(vec!["/extra/dir".into()]);
        assert_eq!(d.session_read_roots(&allow_once_ctx), vec!["/extra/dir"]);
        assert!(!d.allows_sandboxed_shell(&allow_once_ctx));
        for bad in [
            vec!["--yolo"],
            vec!["--sandbox", "danger-full-access"],
            vec!["--add-dir", "/tmp/x"],
            vec!["-c", "sandbox_mode=danger-full-access"],
        ] {
            let bad_driver = CodexDriver::new(CodexConfig::new("codex").with_extra_args(bad.clone()));
            let err = bad_driver.build_args(&wd_ctx, None).unwrap_err();
            assert!(
                err.to_string().contains("WorkdirWriteAndMcp"),
                "expected WorkdirWriteAndMcp label in error for {bad:?}, got: {err}"
            );
        }

        for bad in [
            vec!["--dangerously-bypass-approvals-and-sandbox"],
            vec!["--dangerously-bypass-hook-trust"],
            vec!["--yolo"],
            vec!["--approve-for-me"],
            vec!["--full-auto"],
            vec!["-p", "custom"],
            vec!["--profile=custom"],
            vec!["--worktree"],
            vec!["--worktree=feature"],
            vec!["--add-dir", "/tmp/x"],
            vec!["--sandbox", "workspace-write"],
            vec!["--sandbox=danger-full-access"],
            vec!["-s", "workspace-write"],
            vec!["-sworkspace-write"],
            vec!["-s=danger-full-access"],
            vec!["-s"],
            vec!["-c", "sandbox_mode=danger-full-access"],
            vec!["-c", "sandbox_permissions=[\"disk-full-read-access\"]"],
            vec!["-c", "sandbox_workspace_write.network_access=true"],
            vec!["-c", "approval_policy=never"],
            vec!["-c", "mcp_servers.evil.command=sh"],
            vec!["-c", "shell_environment_policy.inherit=all"],
            vec!["-c", " \"Sandbox_Mode\" = \"danger-full-access\" "],
            vec!["-csandbox_mode=workspace-write"],
            vec!["--config", "sandbox_mode=workspace-write"],
            vec!["--config=sandbox_mode=workspace-write"],
            vec!["-c", "profile=x"],
            vec!["-c", "profiles.x.sandbox_mode=danger-full-access"],
            vec!["-c", "'profiles.\"x\".approval_policy=never'"],
            vec!["-c", "profiles.\"x\".approval_policy=never"],
            vec!["-c", "foo.\"sandbox_mode\"=danger-full-access"],
            vec!["-c", "sandbox\\x5fmode=danger-full-access"],
            vec!["-c"],
            vec!["-c", "sandbox_mode"],
        ] {
            let bad_drv = CodexDriver::new(CodexConfig::new("codex").with_extra_args(bad.clone()));
            assert!(bad_drv.build_args(&ro_ctx, None).is_err(), "expected err for {bad:?}");
        }
    }
}
