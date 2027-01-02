//! Agent Client Protocol v1 driver: JSON-RPC 2.0, newline-delimited, over stdio.
//!
//! One persistent agent process serves one ACP session. The driver runs a
//! background reader task that routes responses to waiting requests through a
//! pending-request map and answers agent-initiated requests (tool permission
//! prompts) while a `session/prompt` call is still outstanding.
//!
//! Lifecycle:
//!
//! 1. `initialize` (protocol version 1, no client file-system or terminal
//!    capabilities are offered).
//! 2. `session/new` with the session working directory and MCP servers, or
//!    `session/load` when resuming (only if the agent advertises
//!    `loadSession`).
//! 3. `session/prompt` per turn; `session/update` notifications are streamed
//!    as [`SwarmEventKind`] events until the prompt response carries a
//!    `stopReason`.
//! 4. Cancellation sends the `session/cancel` notification, waits a grace
//!    period for the turn to end, then escalates to `SIGTERM` / `SIGKILL` of
//!    the agent's process group.

use crate::driver::{
    AgentHarnessDriver, LiveSession, PermissionHook, PermissionOption, PermissionRequest, SessionContext, TurnOutcome,
};
use crate::process::ManagedChild;
use crate::read_policy::{bounded_target_summary, extract_request_paths, is_web_search_tool};
use crate::redact::{scrub_error, scrub_event_kind};
use agent_swarm_core::{
    HarnessCapabilities, HarnessKind, MAX_RECORDED_TOOL_NAMES, ProcessSpec, RedactedMap, Result, SessionId, SwarmError,
    SwarmEventKind, Usage,
};
use agent_swarm_quota::{
    QuotaFrame, QuotaFrameParser, acp_frame_indicates_quota_exhausted, parse_terminal_quota_banner,
};
use agent_swarm_sandbox::{LeakRedactor, StreamingLeakRedactor};
use async_trait::async_trait;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::process::{ChildStdin, ChildStdout};
use tokio::sync::{broadcast, oneshot};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// ACP protocol version spoken by this driver.
pub const ACP_PROTOCOL_VERSION: u64 = 1;

/// JSON-RPC "method not found" error code.
pub const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;

/// Maximum number of bytes of a non-JSON stdout line echoed into a log event.
const LOG_LINE_LIMIT: usize = 512;

/// Broadcast capacity for streaming events.
const EVENT_CAPACITY: usize = 1024;

fn default_startup_timeout_ms() -> u64 {
    60_000
}

fn default_turn_timeout_ms() -> u64 {
    30 * 60 * 1000
}

fn default_cancel_grace_ms() -> u64 {
    2_000
}

fn default_permission_timeout_ms() -> u64 {
    30_000
}

fn default_true() -> bool {
    true
}

/// Configuration of an ACP v1 agent command.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpV1Config {
    /// Program to execute (absolute path or `PATH`-resolved name). Never bundled:
    /// operators install the agent CLI themselves.
    pub program: String,
    /// Arguments that put the agent into ACP stdio mode (e.g. `["acp"]`).
    #[serde(default)]
    pub args: Vec<String>,
    /// Optional display name used in diagnostics.
    #[serde(default)]
    pub name: Option<String>,
    /// Extra environment merged under the session environment (redacted from
    /// `Debug` and omitted from serialization).
    #[serde(default, skip_serializing)]
    pub env: BTreeMap<String, String>,
    /// Budget for `initialize` + `session/new` / `session/load`.
    #[serde(default = "default_startup_timeout_ms")]
    pub startup_timeout_ms: u64,
    /// Per-turn timeout.
    #[serde(default = "default_turn_timeout_ms")]
    pub turn_timeout_ms: u64,
    /// Grace period between `session/cancel`, `SIGTERM` and `SIGKILL`.
    #[serde(default = "default_cancel_grace_ms")]
    pub cancel_grace_ms: u64,
    /// Maximum wait time for a `session/request_permission` hook decision.
    #[serde(default = "default_permission_timeout_ms")]
    pub permission_timeout_ms: u64,
    /// Whether this agent is expected to support `session/load` (reported as
    /// the static `native_resume` capability; verified at runtime).
    #[serde(default = "default_true")]
    pub load_session: bool,
    /// Extra directories passed in ACP `session/new` and `session/load` params.
    #[serde(default)]
    pub additional_dirs: Vec<String>,
    /// Extra read-only directory paths permitted by `AllowReadOnlyAndMcpPolicy`,
    /// supporting `${VAR_NAME}` expansion against the session environment.
    #[serde(default)]
    pub allowed_read_subpaths: Vec<String>,
}

impl fmt::Debug for AcpV1Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcpV1Config")
            .field("program", &self.program)
            .field("args", &self.args)
            .field("name", &self.name)
            .field("env", &RedactedMap(&self.env))
            .field("startup_timeout_ms", &self.startup_timeout_ms)
            .field("turn_timeout_ms", &self.turn_timeout_ms)
            .field("cancel_grace_ms", &self.cancel_grace_ms)
            .field("load_session", &self.load_session)
            .field("additional_dirs", &self.additional_dirs)
            .field("allowed_read_subpaths", &self.allowed_read_subpaths)
            .finish()
    }
}

impl AcpV1Config {
    /// Configuration for `program args...` with default timeouts.
    pub fn new<I, S>(program: impl Into<String>, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            program: program.into(),
            args: args.into_iter().map(Into::into).collect(),
            name: None,
            env: BTreeMap::new(),
            startup_timeout_ms: default_startup_timeout_ms(),
            turn_timeout_ms: default_turn_timeout_ms(),
            cancel_grace_ms: default_cancel_grace_ms(),
            permission_timeout_ms: default_permission_timeout_ms(),
            load_session: true,
            additional_dirs: Vec::new(),
            allowed_read_subpaths: Vec::new(),
        }
    }

    /// Add extra read-only directory paths permitted by `AllowReadOnlyAndMcpPolicy`
    /// (supports `${VAR_NAME}` expansion against session `env`).
    #[must_use]
    pub fn with_allowed_read_subpaths<I, S>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_read_subpaths = paths.into_iter().map(Into::into).collect();
        self
    }

    /// Set the display name.
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// Add one environment variable.
    #[must_use]
    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }

    /// Set the cancellation grace period.
    #[must_use]
    pub fn with_cancel_grace(mut self, grace: Duration) -> Self {
        self.cancel_grace_ms = u64::try_from(grace.as_millis()).unwrap_or(u64::MAX);
        self
    }

    /// Set the permission hook decision timeout.
    #[must_use]
    pub fn with_permission_timeout(mut self, timeout: Duration) -> Self {
        self.permission_timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX).max(1);
        self
    }

    /// Set the per-turn timeout.
    #[must_use]
    pub fn with_turn_timeout(mut self, timeout: Duration) -> Self {
        self.turn_timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
        self
    }
}

/// Driver for any agent speaking ACP v1 over stdio.
#[derive(Debug, Clone)]
pub struct AcpV1Driver {
    cfg: AcpV1Config,
    kind: HarnessKind,
}

impl AcpV1Driver {
    /// Generic ACP driver ([`HarnessKind::AcpV1`]).
    pub fn new(cfg: AcpV1Config) -> Self {
        Self::with_kind(cfg, HarnessKind::AcpV1)
    }

    /// ACP driver reporting a specific harness kind (e.g. OpenCode, Goose).
    pub fn with_kind(cfg: AcpV1Config, kind: HarnessKind) -> Self {
        Self { cfg, kind }
    }

    /// Goose in ACP mode (`goose acp`), reported as [`HarnessKind::Goose`].
    pub fn goose() -> Self {
        Self::goose_with(AcpV1Config::new("goose", ["acp"]).with_name("goose"))
    }

    /// Goose with a custom command configuration.
    pub fn goose_with(cfg: AcpV1Config) -> Self {
        Self::with_kind(cfg, HarnessKind::Goose)
    }

    /// Configuration.
    pub fn config(&self) -> &AcpV1Config {
        &self.cfg
    }

    async fn launch(&self, ctx: SessionContext, resume: Option<&str>) -> Result<Box<dyn LiveSession>> {
        let redactor = ctx.effective_redactor(Some(&self.cfg.env));
        let mut env = self.cfg.env.clone();
        env.extend(ctx.env.clone());
        let args = expand_arg_placeholders_checked(&self.cfg.args, &env, Some(&self.cfg.env))?;
        let expanded_read_subpaths = expand_read_subpaths(&self.cfg.allowed_read_subpaths, &env, &self.cfg.env)?;
        let allowed_read_roots: Vec<std::path::PathBuf> =
            collect_additional_dirs(&self.cfg.additional_dirs, &ctx.additional_dirs)
                .into_iter()
                .chain(expanded_read_subpaths.into_iter().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()))
                .map(std::path::PathBuf::from)
                .collect();
        let permission_hook = ctx
            .permission_hook
            .scope_to_session(&ctx.workdir, &allowed_read_roots)
            .unwrap_or_else(|| Arc::clone(&ctx.permission_hook));
        let spec = ctx.wrapper.wrap(ProcessSpec {
            program: self.cfg.program.clone(),
            args,
            env,
            guest_env_stdin: BTreeMap::new(),
            cwd: Some(ctx.workdir.clone()),
        })?;
        let attention = crate::managed_attention::ManagedAttention::default();
        let (child, io) = ManagedChild::spawn_with_attention(&spec, Some(attention.clone()))
            .await
            .map_err(|e| scrub_error(&redactor, e))?;
        let (events, _) = broadcast::channel(EVENT_CAPACITY);
        let rpc = Arc::new(
            RpcPeer::new(io.stdin, events, permission_hook, ctx.session_id.clone(), redactor.clone())
                .with_permission_timeout(Duration::from_millis(self.cfg.permission_timeout_ms.max(1))),
        );
        let reader = tokio::spawn(reader_loop(Arc::clone(&rpc), io.stdout));
        let mut session = AcpSession {
            attention,
            kind: self.kind.clone(),
            cfg: self.cfg.clone(),
            ctx,
            redactor,
            rpc,
            child,
            reader,
            acp_session_id: String::new(),
            cancel: CancellationToken::new(),
        };
        let startup = Duration::from_millis(self.cfg.startup_timeout_ms);
        let result = match tokio::time::timeout(startup, session.handshake(resume)).await {
            Ok(r) => r,
            Err(_) => Err(SwarmError::Timeout(self.cfg.startup_timeout_ms)),
        };
        match result {
            Ok(()) => Ok(Box::new(session)),
            Err(err) => {
                let stderr = session.child.stderr_drained(Duration::from_millis(500)).await;
                session.shutdown().await;
                let wrapped = match err {
                    SwarmError::Harness(msg) if !stderr.is_empty() => {
                        SwarmError::Harness(format!("{msg}; stderr: {}", stderr.join(" | ")))
                    }
                    other => other,
                };
                Err(scrub_error(&session.redactor, wrapped))
            }
        }
    }
}

#[async_trait]
impl AgentHarnessDriver for AcpV1Driver {
    fn kind(&self) -> HarnessKind {
        self.kind.clone()
    }

    fn capabilities(&self) -> HarnessCapabilities {
        HarnessCapabilities {
            streaming: true,
            native_resume: self.cfg.load_session,
            persistent_process: true,
            cooperative_cancel: true,
            permission_requests: true,
            mcp_servers: true,
            native_capsule_import: false,
        }
    }

    fn session_read_roots(&self, ctx: &SessionContext) -> Vec<String> {
        let mut env = self.cfg.env.clone();
        env.extend(ctx.env.clone());
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for dir in collect_additional_dirs(&self.cfg.additional_dirs, &ctx.additional_dirs) {
            if seen.insert(dir.clone()) {
                out.push(dir);
            }
        }
        if let Ok(expanded) = expand_read_subpaths(&self.cfg.allowed_read_subpaths, &env, &self.cfg.env) {
            for dir in expanded.into_iter().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) {
                if seen.insert(dir.clone()) {
                    out.push(dir);
                }
            }
        }
        out
    }

    async fn start_session(&self, ctx: SessionContext) -> Result<Box<dyn LiveSession>> {
        self.launch(ctx, None).await
    }

    async fn resume_session(&self, ctx: SessionContext, native_handle: &str) -> Result<Box<dyn LiveSession>> {
        if native_handle.trim().is_empty() {
            return Err(SwarmError::InvalidRequest("empty ACP session id".into()));
        }
        self.launch(ctx, Some(native_handle)).await
    }
}

/// A JSON-RPC error object.
#[derive(Debug, Clone)]
struct RpcError {
    code: i64,
    message: String,
}

type RpcReply = std::result::Result<Value, RpcError>;

const MAX_RECENT_LATE_TOOL_IDS: usize = 128;

/// Per-turn streaming accumulator.
struct TurnBuffer {
    active: bool,
    accept_late_tool_updates: bool,
    text: String,
    saw_tool_call: bool,
    quota_signal: Option<QuotaFrame>,
    tool_titles: HashMap<String, String>,
    tool_kinds: HashMap<String, Option<String>>,
    tool_targets: HashMap<String, Option<String>>,
    recent_turn_tools: VecDeque<String>,
    recent_turn_meta: HashMap<String, (String, Option<String>, Option<String>)>,
    seen_tool_ids: BTreeSet<String>,
    tool_calls_count: u32,
    tool_names: Vec<String>,
    seen_tool_names: BTreeSet<String>,
    counted_search_ids: BTreeSet<String>,
    web_searches_count: u32,
    msg_stream: StreamingLeakRedactor,
    thought_stream: StreamingLeakRedactor,
}

impl TurnBuffer {
    fn new(redactor: &LeakRedactor) -> Self {
        Self {
            active: false,
            accept_late_tool_updates: false,
            text: String::new(),
            saw_tool_call: false,
            quota_signal: None,
            tool_titles: HashMap::new(),
            tool_kinds: HashMap::new(),
            tool_targets: HashMap::new(),
            recent_turn_tools: VecDeque::new(),
            recent_turn_meta: HashMap::new(),
            seen_tool_ids: BTreeSet::new(),
            tool_calls_count: 0,
            tool_names: Vec::new(),
            seen_tool_names: BTreeSet::new(),
            counted_search_ids: BTreeSet::new(),
            web_searches_count: 0,
            msg_stream: StreamingLeakRedactor::from_redactor(redactor.clone()),
            thought_stream: StreamingLeakRedactor::from_redactor(redactor.clone()),
        }
    }
}

struct FinishedTurn {
    text: String,
    saw_tool_call: bool,
    quota_signal: Option<QuotaFrame>,
    tool_calls_count: u32,
    tool_names: Vec<String>,
    web_searches_count: u32,
}

/// Shared JSON-RPC connection state (owned jointly by the session and reader task).
struct RpcPeer {
    stdin: tokio::sync::Mutex<Option<ChildStdin>>,
    pending: Mutex<HashMap<u64, oneshot::Sender<RpcReply>>>,
    pending_permissions: AtomicU64,
    perm_semaphore: Arc<tokio::sync::Semaphore>,
    next_id: AtomicU64,
    closed: AtomicBool,
    turn: Mutex<TurnBuffer>,
    events: broadcast::Sender<SwarmEventKind>,
    hook: Arc<dyn PermissionHook>,
    permission_timeout: Duration,
    logical_id: SessionId,
    acp_session_id: Mutex<Option<String>>,
    redactor: LeakRedactor,
}

const MAX_PENDING_RPCS: usize = 1024;
const MAX_CONCURRENT_PERMISSIONS: usize = 64;
const MAX_TURN_TEXT_BYTES: usize = 16 << 20;
const MAX_TURN_ENTRIES: usize = 4096;

impl RpcPeer {
    fn new(
        stdin: ChildStdin,
        events: broadcast::Sender<SwarmEventKind>,
        hook: Arc<dyn PermissionHook>,
        logical_id: SessionId,
        redactor: LeakRedactor,
    ) -> Self {
        Self {
            stdin: tokio::sync::Mutex::new(Some(stdin)),
            pending: Mutex::new(HashMap::new()),
            pending_permissions: AtomicU64::new(0),
            perm_semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_PERMISSIONS)),
            next_id: AtomicU64::new(1),
            closed: AtomicBool::new(false),
            turn: Mutex::new(TurnBuffer::new(&redactor)),
            events,
            hook,
            permission_timeout: Duration::from_millis(default_permission_timeout_ms()),
            logical_id,
            acp_session_id: Mutex::new(None),
            redactor,
        }
    }

    fn with_permission_timeout(mut self, timeout: Duration) -> Self {
        self.permission_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    #[cfg(test)]
    fn pending_permission_count(&self) -> u64 {
        self.pending_permissions.load(Ordering::SeqCst)
    }

    fn emit(&self, event: SwarmEventKind) {
        let _ = self.events.send(scrub_event_kind(&self.redactor, event));
    }

    async fn write(&self, message: &Value) -> Result<()> {
        let mut line = serde_json::to_vec(message)?;
        line.push(b'\n');
        let mut guard = self.stdin.lock().await;
        let stdin = guard.as_mut().ok_or_else(|| SwarmError::Harness("agent stdin is closed".into()))?;
        tokio::time::timeout(Duration::from_secs(10), async {
            stdin.write_all(&line).await?;
            stdin.flush().await
        })
        .await
        .map_err(|_| SwarmError::Timeout(10_000))??;
        Ok(())
    }

    async fn close_stdin(&self) {
        self.stdin.lock().await.take();
    }

    async fn notify(&self, method: &str, params: Value) -> Result<()> {
        self.write(&json!({ "jsonrpc": "2.0", "method": method, "params": params })).await
    }

    async fn request(&self, method: &str, params: Value) -> Result<oneshot::Receiver<RpcReply>> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = oneshot::channel();
        {
            let mut pending = self.pending.lock();
            if pending.len() >= MAX_PENDING_RPCS {
                return Err(SwarmError::NoCapacity("too many in-flight ACP RPC requests".into()));
            }
            pending.insert(id, tx);
        }
        if self.closed.load(Ordering::SeqCst) {
            self.pending.lock().remove(&id);
            return Err(SwarmError::Harness("agent connection is closed".into()));
        }
        let message = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
        if let Err(err) = self.write(&message).await {
            self.pending.lock().remove(&id);
            return Err(err);
        }
        Ok(rx)
    }

    async fn call(&self, method: &str, params: Value) -> Result<Value> {
        let rx = self.request(method, params).await?;
        match rx.await {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(err)) => Err(scrub_error(&self.redactor, rpc_failure(method, &err))),
            Err(_) => Err(SwarmError::Harness(format!("agent exited before answering `{method}`"))),
        }
    }

    fn begin_turn(&self) {
        let mut turn = self.turn.lock();
        turn.active = true;
        turn.accept_late_tool_updates = false;
        turn.text.clear();
        turn.saw_tool_call = false;
        turn.quota_signal = None;
        turn.tool_titles.clear();
        turn.tool_kinds.clear();
        turn.tool_targets.clear();
        turn.recent_turn_tools.clear();
        turn.recent_turn_meta.clear();
        turn.seen_tool_ids.clear();
        turn.tool_calls_count = 0;
        turn.tool_names.clear();
        turn.seen_tool_names.clear();
        turn.counted_search_ids.clear();
        turn.web_searches_count = 0;
        turn.msg_stream = StreamingLeakRedactor::from_redactor(self.redactor.clone());
        turn.thought_stream = StreamingLeakRedactor::from_redactor(self.redactor.clone());
    }

    fn record_quota_line(&self, line: &str) {
        let mut turn = self.turn.lock();
        if turn.active && turn.quota_signal.is_none() {
            turn.quota_signal = QuotaFrameParser::parse_text(line, now_unix_ms());
        }
    }

    fn end_turn(&self) -> FinishedTurn {
        let (
            text,
            saw_tool_call,
            quota_signal,
            tool_calls_count,
            tool_names,
            web_searches_count,
            msg_tail,
            thought_tail,
        ) = {
            let mut turn = self.turn.lock();
            turn.active = false;
            turn.accept_late_tool_updates = true;
            turn.recent_turn_tools.clear();
            turn.recent_turn_meta.clear();
            let seen_ids: Vec<String> = turn.seen_tool_ids.iter().cloned().collect();
            for id in seen_ids {
                if turn.recent_turn_tools.len() >= MAX_RECENT_LATE_TOOL_IDS
                    && let Some(evicted) = turn.recent_turn_tools.pop_front()
                {
                    turn.recent_turn_meta.remove(&evicted);
                }
                let title = turn.tool_titles.get(&id).cloned().unwrap_or_default();
                let kind = turn.tool_kinds.get(&id).cloned().unwrap_or(None);
                let target = turn.tool_targets.get(&id).cloned().unwrap_or(None);
                turn.recent_turn_tools.push_back(id.clone());
                turn.recent_turn_meta.insert(id, (title, kind, target));
            }
            turn.tool_titles.clear();
            turn.tool_kinds.clear();
            turn.tool_targets.clear();
            turn.seen_tool_ids.clear();
            turn.seen_tool_names.clear();
            turn.counted_search_ids.clear();
            let msg_tail = turn.msg_stream.finish();
            let thought_tail = turn.thought_stream.finish();
            if !msg_tail.is_empty() {
                turn.text.push_str(&msg_tail);
            }
            (
                std::mem::take(&mut turn.text),
                std::mem::take(&mut turn.saw_tool_call),
                turn.quota_signal.take(),
                std::mem::take(&mut turn.tool_calls_count),
                std::mem::take(&mut turn.tool_names),
                std::mem::take(&mut turn.web_searches_count),
                msg_tail,
                thought_tail,
            )
        };
        if !msg_tail.is_empty() {
            self.emit(SwarmEventKind::AgentMessageChunk { text: msg_tail });
        }
        if !thought_tail.is_empty() {
            self.emit(SwarmEventKind::AgentThoughtChunk { text: thought_tail });
        }
        FinishedTurn {
            text: self.redactor.redact_owned(text),
            saw_tool_call,
            quota_signal,
            tool_calls_count,
            tool_names,
            web_searches_count,
        }
    }

    fn fail_all_pending(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let drained: Vec<_> = self.pending.lock().drain().collect();
        for (_, tx) in drained {
            let _ = tx.send(Err(RpcError { code: -32000, message: "agent exited".into() }));
        }
    }

    async fn dispatch(self: &Arc<Self>, message: Value, raw_line: &str) {
        let method = message.get("method").and_then(Value::as_str).map(str::to_owned);
        let id = message.get("id").filter(|v| !v.is_null()).cloned();
        match (method, id) {
            (Some(method), Some(id)) => {
                if method == "session/request_permission" {
                    let Ok(permit) = Arc::clone(&self.perm_semaphore).try_acquire_owned() else {
                        let reply = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": { "outcome": { "outcome": "cancelled" } },
                        });
                        let _ = self.write(&reply).await;
                        return;
                    };
                    let peer = Arc::clone(self);
                    let params = message.get("params").cloned().unwrap_or(Value::Null);
                    peer.pending_permissions.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        let _permit = permit;
                        struct PermGuard(Arc<RpcPeer>);
                        impl Drop for PermGuard {
                            fn drop(&mut self) {
                                self.0.pending_permissions.fetch_sub(1, Ordering::SeqCst);
                            }
                        }
                        let _guard = PermGuard(Arc::clone(&peer));
                        let (request, tool_call_id, tool_call) = peer.build_permission_request(&params);
                        let timeout = peer.permission_timeout;
                        let chosen = if peer.hook.is_async() {
                            tokio::time::timeout(timeout, peer.hook.decide_async(&request)).await.ok().flatten()
                        } else {
                            let hook = Arc::clone(&peer.hook);
                            let req_for_blocking = request.clone();
                            tokio::time::timeout(
                                timeout,
                                tokio::task::spawn_blocking(move || hook.decide(&req_for_blocking)),
                            )
                            .await
                            .ok()
                            .and_then(std::result::Result::ok)
                            .flatten()
                        };
                        let result = peer.finish_permission_decision(&request, tool_call_id, &tool_call, chosen);
                        let reply = json!({ "jsonrpc": "2.0", "id": id, "result": result });
                        if let Err(err) = peer.write(&reply).await {
                            tracing::debug!(%err, "failed to answer permission request");
                        }
                    });
                } else {
                    let reply = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": JSONRPC_METHOD_NOT_FOUND, "message": format!("method not found: {method}") },
                    });
                    if let Err(err) = self.write(&reply).await {
                        tracing::debug!(%err, method, "failed to answer agent request");
                    }
                }
            }
            (Some(method), None) => {
                if method == "session/update" {
                    if acp_frame_indicates_quota_exhausted(raw_line) {
                        self.record_quota_line(raw_line);
                    }
                    self.apply_update(message.get("params").unwrap_or(&Value::Null));
                }
            }
            (None, Some(id)) => {
                let Some(id) = id.as_u64() else { return };
                let Some(tx) = self.pending.lock().remove(&id) else { return };
                let reply = match message.get("error") {
                    Some(err) => Err(RpcError {
                        code: err.get("code").and_then(Value::as_i64).unwrap_or(-32603),
                        message: format_rpc_error_message(err),
                    }),
                    None => Ok(message.get("result").cloned().unwrap_or(Value::Null)),
                };
                let _ = tx.send(reply);
            }
            (None, None) => {}
        }
    }

    fn build_permission_request(&self, params: &Value) -> (PermissionRequest, Option<String>, Value) {
        let tool_call = params.get("toolCall").cloned().unwrap_or(Value::Null);
        let tool_call_id = tool_call
            .get("toolCallId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let tool = tool_call
            .get("title")
            .and_then(Value::as_str)
            .or_else(|| tool_call.get("name").and_then(Value::as_str))
            .or_else(|| tool_call.get("toolName").and_then(Value::as_str))
            .or_else(|| tool_call.get("kind").and_then(Value::as_str))
            .or_else(|| tool_call.get("toolCallId").and_then(Value::as_str))
            .unwrap_or("tool")
            .to_owned();
        let options: Vec<PermissionOption> = params
            .get("options")
            .and_then(Value::as_array)
            .map(|opts| {
                opts.iter()
                    .filter_map(|o| {
                        Some(PermissionOption {
                            option_id: o.get("optionId")?.as_str()?.to_owned(),
                            kind: o.get("kind").and_then(Value::as_str).unwrap_or_default().to_owned(),
                            name: o.get("name").and_then(Value::as_str).unwrap_or_default().to_owned(),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        (
            PermissionRequest { session_id: self.logical_id.clone(), tool, raw: tool_call.clone(), options },
            tool_call_id,
            tool_call,
        )
    }

    #[cfg(test)]
    fn decide_permission(&self, params: &Value) -> Value {
        let (request, tool_call_id, tool_call) = self.build_permission_request(params);
        let chosen = self.hook.decide(&request);
        self.finish_permission_decision(&request, tool_call_id, &tool_call, chosen)
    }

    fn finish_permission_decision(
        &self,
        request: &PermissionRequest,
        tool_call_id: Option<String>,
        tool_call: &Value,
        chosen_id: Option<String>,
    ) -> Value {
        let tool = request.tool.clone();
        let chosen = chosen_id.and_then(|id| request.options.iter().find(|o| o.option_id == id).cloned());
        match chosen {
            Some(option) => {
                let decision = if option.kind.is_empty() { option.option_id.clone() } else { option.kind.clone() };
                if matches!(decision.as_str(), "reject_once" | "reject_always") {
                    let req_kind = self.redactor.redact(tool_call.get("kind").and_then(Value::as_str).unwrap_or(""));
                    let req_name = self.redactor.redact(tool_call.get("name").and_then(Value::as_str).unwrap_or(""));
                    let redacted_tool = self.redactor.redact(&tool);
                    let redacted_decision = self.redactor.redact(&decision);
                    tracing::warn!(
                        tool = %redacted_tool,
                        kind = %req_kind,
                        name = %req_name,
                        decision = %redacted_decision,
                        "ACP permission request rejected"
                    );
                }
                self.emit(SwarmEventKind::PermissionDecision { tool, decision, tool_call_id });
                json!({ "outcome": { "outcome": "selected", "optionId": option.option_id } })
            }
            None => {
                let req_kind = self.redactor.redact(tool_call.get("kind").and_then(Value::as_str).unwrap_or(""));
                let req_name = self.redactor.redact(tool_call.get("name").and_then(Value::as_str).unwrap_or(""));
                let redacted_tool = self.redactor.redact(&tool);
                tracing::warn!(
                    tool = %redacted_tool,
                    kind = %req_kind,
                    name = %req_name,
                    "ACP permission request cancelled"
                );
                self.emit(SwarmEventKind::PermissionDecision { tool, decision: "cancelled".into(), tool_call_id });
                json!({ "outcome": { "outcome": "cancelled" } })
            }
        }
    }

    fn apply_update(&self, params: &Value) {
        let expected = self.acp_session_id.lock().clone();
        let got = params.get("sessionId").and_then(Value::as_str);
        if matches!((expected.as_deref(), got), (Some(e), Some(g)) if e != g) {
            return;
        }
        let update = params.get("update").unwrap_or(&Value::Null);
        let kind = update.get("sessionUpdate").and_then(Value::as_str).unwrap_or_default();
        let mut turn = self.turn.lock();
        if !turn.active {
            // History replay during `session/load` and idle updates are ignored, except late
            // completion/failure `tool_call_update`s for calls issued in the just-finished turn.
            if kind == "tool_call_update" && turn.accept_late_tool_updates {
                let id = update.get("toolCallId").and_then(Value::as_str).unwrap_or_default().to_owned();
                if let Some((cached_title, cached_kind, cached_target)) = turn.recent_turn_meta.get(&id).cloned() {
                    let explicit_title = update.get("title").and_then(Value::as_str);
                    let title = explicit_title.map(str::to_owned).unwrap_or(cached_title);
                    let acp_kind = update.get("kind").and_then(Value::as_str);
                    let semantic_kind = derive_acp_tool_kind(acp_kind, &title, update).or(cached_kind);
                    let target = extract_acp_tool_target(&self.redactor, update, explicit_title)
                        .or(cached_target)
                        .or_else(|| bounded_target_summary(&self.redactor.redact(&title)));
                    let status = update.get("status").and_then(Value::as_str).unwrap_or("in_progress").to_owned();
                    turn.recent_turn_meta.insert(id.clone(), (title.clone(), semantic_kind.clone(), target.clone()));
                    drop(turn);
                    self.emit(SwarmEventKind::ToolCall { id, title, status, kind: semantic_kind, target });
                }
            }
            return;
        }
        let event = match kind {
            "agent_message_chunk" => content_text(update).and_then(|text| {
                let clean = turn.msg_stream.push(&text);
                if clean.is_empty() {
                    None
                } else {
                    if turn.text.len().saturating_add(clean.len()) <= MAX_TURN_TEXT_BYTES {
                        turn.text.push_str(&clean);
                    }
                    Some(SwarmEventKind::AgentMessageChunk { text: clean })
                }
            }),
            "agent_thought_chunk" => content_text(update).and_then(|text| {
                let clean = turn.thought_stream.push(&text);
                if clean.is_empty() { None } else { Some(SwarmEventKind::AgentThoughtChunk { text: clean }) }
            }),
            "tool_call" | "tool_call_update" => {
                turn.saw_tool_call = true;
                let id = update.get("toolCallId").and_then(Value::as_str).unwrap_or_default().to_owned();
                let explicit_title = update.get("title").and_then(Value::as_str);
                let title = match explicit_title {
                    Some(title) => {
                        if turn.tool_titles.len() < MAX_TURN_ENTRIES || turn.tool_titles.contains_key(&id) {
                            turn.tool_titles.insert(id.clone(), title.to_owned());
                        }
                        title.to_owned()
                    }
                    None => turn.tool_titles.get(&id).cloned().unwrap_or_default(),
                };
                let acp_kind = update.get("kind").and_then(Value::as_str);
                let is_new_call = if id.is_empty() {
                    kind == "tool_call"
                } else if turn.seen_tool_ids.len() < MAX_TURN_ENTRIES {
                    turn.seen_tool_ids.insert(id.clone())
                } else {
                    !turn.seen_tool_ids.contains(&id)
                };
                if is_new_call {
                    turn.tool_calls_count = turn.tool_calls_count.saturating_add(1);
                }
                let raw_name = if title.trim().is_empty() { acp_kind.unwrap_or_default() } else { title.as_str() };
                if !raw_name.trim().is_empty() && turn.tool_names.len() < MAX_RECORDED_TOOL_NAMES {
                    let clean_name = self.redactor.redact(raw_name.trim());
                    if turn.seen_tool_names.insert(clean_name.clone()) {
                        turn.tool_names.push(clean_name);
                    }
                }
                if is_web_search_tool(acp_kind, &title, update) {
                    let counted = if id.is_empty() {
                        kind == "tool_call"
                    } else if turn.counted_search_ids.len() < MAX_TURN_ENTRIES {
                        turn.counted_search_ids.insert(id.clone())
                    } else {
                        !turn.counted_search_ids.contains(&id)
                    };
                    if counted {
                        turn.web_searches_count = turn.web_searches_count.saturating_add(1);
                    }
                }
                let semantic_kind = derive_acp_tool_kind(acp_kind, &title, update)
                    .or_else(|| turn.tool_kinds.get(&id).cloned().flatten());
                if let Some(ref k) = semantic_kind
                    && (turn.tool_kinds.len() < MAX_TURN_ENTRIES || turn.tool_kinds.contains_key(&id))
                {
                    turn.tool_kinds.insert(id.clone(), Some(k.clone()));
                }
                let target = extract_acp_tool_target(&self.redactor, update, explicit_title)
                    .or_else(|| turn.tool_targets.get(&id).cloned().flatten())
                    .or_else(|| bounded_target_summary(&self.redactor.redact(&title)));
                if let Some(ref t) = target
                    && (turn.tool_targets.len() < MAX_TURN_ENTRIES || turn.tool_targets.contains_key(&id))
                {
                    turn.tool_targets.insert(id.clone(), Some(t.clone()));
                }
                let default_status = if kind == "tool_call" { "pending" } else { "in_progress" };
                let status = update.get("status").and_then(Value::as_str).unwrap_or(default_status).to_owned();
                Some(SwarmEventKind::ToolCall { id, title, status, kind: semantic_kind, target })
            }
            _ => None,
        };
        drop(turn);
        if let Some(event) = event {
            self.emit(event);
        }
    }
}

fn derive_acp_tool_kind(acp_kind: Option<&str>, title: &str, update: &Value) -> Option<String> {
    if is_web_search_tool(acp_kind, title, update) {
        return Some("search".into());
    }
    let has_mcp_marker = update.get("serverName").and_then(Value::as_str).is_some_and(|s| !s.trim().is_empty())
        || [update.get("name").and_then(Value::as_str), update.get("toolName").and_then(Value::as_str)]
            .into_iter()
            .flatten()
            .any(|n| n == "call_mcp_tool" || n.starts_with("mcp__") || n.starts_with("mcp_"));
    if has_mcp_marker {
        return Some("mcp".into());
    }
    let raw = acp_kind?.trim().to_ascii_lowercase();
    let mapped = match raw.as_str() {
        "read" => "read",
        "search" => "search",
        "edit" | "write" | "patch" | "delete" | "move" | "remove" => "edit",
        "execute" | "shell" | "bash" | "terminal" | "command" => "execute",
        "fetch" | "think" | "other" => raw.as_str(),
        "" => return None,
        other => other,
    };
    Some(mapped.to_owned())
}

fn extract_acp_tool_target(redactor: &LeakRedactor, update: &Value, explicit_title: Option<&str>) -> Option<String> {
    let extracted = extract_request_paths(None, "", update);
    if let Some(path) = extracted.paths.first() {
        return bounded_target_summary(&redactor.redact(path));
    }
    for pointer in [
        "/rawInput/query",
        "/rawInput/Query",
        "/rawInput/q",
        "/args/query",
        "/args/q",
        "/rawInput/ToolName",
        "/rawInput/toolName",
        "/args/ToolName",
        "/args/toolName",
    ] {
        if let Some(v) = update.pointer(pointer).and_then(Value::as_str)
            && !v.trim().is_empty()
        {
            return bounded_target_summary(&redactor.redact(v));
        }
    }
    for key in ["toolName", "name"] {
        if let Some(v) = update.get(key).and_then(Value::as_str)
            && !v.trim().is_empty()
        {
            return bounded_target_summary(&redactor.redact(v));
        }
    }
    explicit_title.map(str::trim).filter(|t| !t.is_empty()).and_then(|t| bounded_target_summary(&redactor.redact(t)))
}

fn collect_additional_dirs(cfg_dirs: &[String], ctx_dirs: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for dir in cfg_dirs.iter().chain(ctx_dirs.iter()) {
        let trimmed = dir.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_owned()) {
            out.push(trimmed.to_owned());
        }
    }
    out
}

fn content_text(update: &Value) -> Option<String> {
    let content = update.get("content")?;
    let block = match content {
        Value::Array(items) => items.iter().find(|b| b.get("type").and_then(Value::as_str) == Some("text"))?,
        other => other,
    };
    block.get("text").and_then(Value::as_str).map(str::to_owned)
}

fn rpc_failure(method: &str, err: &RpcError) -> SwarmError {
    match classify_agent_failure(&err.message) {
        SwarmError::Harness(msg) => SwarmError::Harness(format!("`{method}` failed ({}): {msg}", err.code)),
        other => other,
    }
}

async fn reader_loop(rpc: Arc<RpcPeer>, mut stdout: BufReader<ChildStdout>) {
    let mut scratch = Vec::new();
    loop {
        let line = match crate::framing::read_bounded_json_line_into(
            &mut stdout,
            &mut scratch,
            crate::framing::DEFAULT_MAX_LINE_BYTES,
        )
        .await
        {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(err) => {
                rpc.emit(SwarmEventKind::Log { level: "warn".into(), message: format!("ACP framing error: {err}") });
                break;
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match serde_json::from_str::<Value>(trimmed) {
            Ok(message) if message.is_object() => rpc.dispatch(message, trimmed).await,
            _ => {
                rpc.record_quota_line(trimmed);
                let safe = rpc.redactor.redact(trimmed);
                rpc.emit(SwarmEventKind::Log { level: "debug".into(), message: truncate(&safe, LOG_LINE_LIMIT) });
            }
        }
    }
    rpc.fail_all_pending();
}

/// Truncate `text` to at most `limit` bytes on a character boundary.
pub(crate) fn truncate(text: &str, limit: usize) -> String {
    if text.len() <= limit {
        return text.to_owned();
    }
    let mut end = limit;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn format_rpc_error_message(err: &Value) -> String {
    let base = err.get("message").and_then(Value::as_str).unwrap_or("unknown error");
    let Some(data) = err.get("data").filter(|v| !v.is_null()) else {
        return base.to_owned();
    };
    let extra = match data.as_str() {
        Some(s) => s.trim().to_owned(),
        None => data.to_string(),
    };
    if extra.is_empty() || base.contains(&extra) {
        base.to_owned()
    } else {
        format!("{base}: {}", truncate(&extra, LOG_LINE_LIMIT))
    }
}

fn is_disallowed_placeholder_key(key: &str) -> bool {
    if agent_swarm_sandbox::is_forbidden_env_key(key, &[])
        || agent_swarm_sandbox::DEFAULT_AI_SECRET_ENV_KEYS.contains(&key)
    {
        return true;
    }
    ["SECRET", "TOKEN", "PASSWORD", "PASSWD", "CREDENTIAL", "API_KEY", "PRIVATE_KEY"]
        .iter()
        .any(|pat| key.contains(pat))
}

/// Expand exact `${VAR_NAME}` placeholders (`[A-Z_][A-Z0-9_]*`) in configured
/// ACP process arguments against `env` without invoking a shell.
#[cfg(test)]
fn expand_arg_placeholders(args: &[String], env: &BTreeMap<String, String>) -> Result<Vec<String>> {
    expand_arg_placeholders_checked(args, env, None)
}

fn expand_arg_placeholders_checked(
    args: &[String],
    env: &BTreeMap<String, String>,
    trusted_cfg_env: Option<&BTreeMap<String, String>>,
) -> Result<Vec<String>> {
    let mut expanded = Vec::with_capacity(args.len());
    for raw in args {
        let mut out = String::with_capacity(raw.len());
        let bytes = raw.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'$' && bytes.get(i + 1) == Some(&b'{') {
                if let Some(rel_end) = raw[i + 2..].find('}') {
                    let key = &raw[i + 2..i + 2 + rel_end];
                    let valid_key = !key.is_empty()
                        && key
                            .bytes()
                            .enumerate()
                            .all(|(idx, b)| b == b'_' || b.is_ascii_uppercase() || (idx > 0 && b.is_ascii_digit()));
                    if valid_key {
                        if is_disallowed_placeholder_key(key) {
                            return Err(SwarmError::InvalidRequest(format!(
                                "ACP arg placeholder `${{{key}}}` references a restricted secret/env key"
                            )));
                        }
                        let val = env.get(key).ok_or_else(|| {
                            SwarmError::InvalidRequest(format!("unresolved ACP arg placeholder `${{{key}}}`"))
                        })?;
                        if val.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
                            return Err(SwarmError::InvalidRequest(format!(
                                "ACP arg placeholder `${{{key}}}` contains control/NUL byte"
                            )));
                        }
                        let from_trusted_cfg = trusted_cfg_env.is_none_or(|cfg| cfg.get(key) == Some(val));
                        if !from_trusted_cfg && out.is_empty() && val.starts_with('-') {
                            return Err(SwarmError::InvalidRequest(format!(
                                "ACP arg placeholder `${{{key}}}` from caller env may not inject a CLI flag"
                            )));
                        }
                        out.push_str(val);
                        i += rel_end + 3;
                        continue;
                    }
                }
            }
            let ch = raw[i..].chars().next().unwrap_or_default();
            out.push(ch);
            i += ch.len_utf8();
        }
        expanded.push(out);
    }
    Ok(expanded)
}

fn expand_read_subpaths(
    subpaths: &[String],
    env: &BTreeMap<String, String>,
    trusted_cfg_env: &BTreeMap<String, String>,
) -> Result<Vec<String>> {
    let expanded = expand_arg_placeholders_checked(subpaths, env, Some(trusted_cfg_env))?;
    for p in &expanded {
        let trimmed = p.trim();
        let path = std::path::Path::new(trimmed);
        if trimmed == "/"
            || path.components().any(|c| matches!(c, std::path::Component::ParentDir))
            || trimmed.chars().any(char::is_control)
        {
            return Err(SwarmError::InvalidRequest(format!("invalid expanded allowed_read_subpath `{trimmed}`")));
        }
    }
    Ok(expanded)
}

/// Map an agent-reported failure message to a typed error, recognising quota
/// / rate-limit exhaustion and preserving any advertised retry/reset window so
/// the orchestrator can cool down the exhausted slot accurately.
pub(crate) fn classify_agent_failure(message: &str) -> SwarmError {
    if let Some(frame) = QuotaFrameParser::parse_text(message, now_unix_ms()) {
        SwarmError::QuotaExhausted { retry_after_ms: Some(frame.retry_after_ms) }
    } else {
        SwarmError::Harness(message.to_owned())
    }
}

/// Parse an optional usage object (camelCase or snake_case keys).
fn parse_acp_usage(value: Option<&Value>) -> Option<Usage> {
    let usage = value?.as_object()?;
    let pick = |keys: &[&str]| keys.iter().find_map(|k| usage.get(*k).and_then(Value::as_u64)).unwrap_or(0);
    Some(Usage {
        input_tokens: pick(&["inputTokens", "input_tokens"]),
        output_tokens: pick(&["outputTokens", "output_tokens"]),
        cached_input_tokens: pick(&[
            "cachedReadTokens",
            "cached_read_tokens",
            "cachedInputTokens",
            "cached_input_tokens",
        ]),
        cost_micro_usd: pick(&["costMicroUsd", "cost_micro_usd"]),
    })
}

/// Parse an optional execution provenance object (camelCase or snake_case keys).
fn parse_acp_provenance(value: Option<&Value>) -> Option<agent_swarm_core::ExecutionProvenance> {
    let obj = value?.as_object()?;
    let pick_str = |keys: &[&str]| {
        keys.iter()
            .find_map(|k| obj.get(*k).and_then(Value::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    let pick_bool = |keys: &[&str]| keys.iter().find_map(|k| obj.get(*k).and_then(Value::as_bool)).unwrap_or(false);
    let prov = agent_swarm_core::ExecutionProvenance {
        provider_used: pick_str(&["providerUsed", "provider_used"]),
        model_used: pick_str(&["modelUsed", "model_used"]),
        gateway_cache_hit: pick_bool(&["gatewayCacheHit", "gateway_cache_hit"]),
        gateway_cache_status: pick_str(&["gatewayCacheStatus", "gateway_cache_status"]),
        fallback_reason: pick_str(&["fallbackReason", "fallback_reason"]),
        free_quota_exhausted: pick_bool(&["freeQuotaExhausted", "free_quota_exhausted"]),
    };
    if prov.is_empty() { None } else { Some(prov) }
}

struct AcpSession {
    attention: crate::managed_attention::ManagedAttention,
    kind: HarnessKind,
    cfg: AcpV1Config,
    ctx: SessionContext,
    redactor: LeakRedactor,
    rpc: Arc<RpcPeer>,
    child: ManagedChild,
    reader: JoinHandle<()>,
    acp_session_id: String,
    cancel: CancellationToken,
}

impl AcpSession {
    fn grace(&self) -> Duration {
        Duration::from_millis(self.cfg.cancel_grace_ms)
    }

    async fn handshake(&mut self, resume: Option<&str>) -> Result<()> {
        let init = self
            .rpc
            .call(
                "initialize",
                json!({
                    "protocolVersion": ACP_PROTOCOL_VERSION,
                    "clientCapabilities": {
                        "fs": { "readTextFile": false, "writeTextFile": false },
                        "terminal": false,
                    },
                    "clientInfo": { "name": "agent-swarm", "version": env!("CARGO_PKG_VERSION") },
                }),
            )
            .await?;
        if let Some(version) =
            init.get("protocolVersion").and_then(Value::as_u64).filter(|v| *v != ACP_PROTOCOL_VERSION)
        {
            return Err(SwarmError::Protocol(format!(
                "agent negotiated ACP protocol version {version}, expected {ACP_PROTOCOL_VERSION}"
            )));
        }
        let load_session = init.pointer("/agentCapabilities/loadSession").and_then(Value::as_bool).unwrap_or(false);
        let cwd = self.ctx.workdir.to_string_lossy().into_owned();
        let mcp_servers = Value::Array(self.ctx.mcp_servers.clone());
        let additional_dirs = collect_additional_dirs(&self.cfg.additional_dirs, &self.ctx.additional_dirs);
        match resume {
            Some(handle) => {
                if !load_session {
                    return Err(SwarmError::Unsupported(format!(
                        "{} does not advertise ACP loadSession",
                        self.display_name()
                    )));
                }
                *self.rpc.acp_session_id.lock() = Some(handle.to_owned());
                let mut params = json!({ "sessionId": handle, "cwd": cwd, "mcpServers": mcp_servers });
                if !additional_dirs.is_empty()
                    && let Some(obj) = params.as_object_mut()
                {
                    obj.insert("additionalDirectories".into(), json!(additional_dirs));
                }
                self.rpc.call("session/load", params).await?;
                self.acp_session_id = handle.to_owned();
            }
            None => {
                let mut params = json!({ "cwd": cwd, "mcpServers": mcp_servers });
                if !additional_dirs.is_empty()
                    && let Some(obj) = params.as_object_mut()
                {
                    obj.insert("additionalDirectories".into(), json!(additional_dirs));
                }
                let created = self.rpc.call("session/new", params).await?;
                let id = created
                    .get("sessionId")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| SwarmError::Protocol("session/new response lacks sessionId".into()))?;
                *self.rpc.acp_session_id.lock() = Some(id.to_owned());
                self.acp_session_id = id.to_owned();
            }
        }
        if let Some(wanted_model) = self.ctx.model.as_deref().map(str::trim).filter(|m| !m.is_empty()) {
            self.rpc
                .call(
                    "session/set_model",
                    json!({
                        "sessionId": self.acp_session_id,
                        "modelId": wanted_model,
                    }),
                )
                .await?;
        }
        Ok(())
    }

    fn display_name(&self) -> String {
        self.cfg.name.clone().unwrap_or_else(|| self.kind.as_wire())
    }

    fn exited_error(&self, context: &str) -> SwarmError {
        let stderr = self.child.stderr_tail();
        let err = if stderr.is_empty() {
            SwarmError::Harness(format!("{} {context}", self.display_name()))
        } else {
            SwarmError::Harness(format!("{} {context}; stderr: {}", self.display_name(), stderr.join(" | ")))
        };
        scrub_error(&self.redactor, err)
    }

    async fn shutdown(&mut self) {
        // Bound stdin closure so a blocked writer (e.g. a full pipe to a hung child)
        // can never deadlock teardown before we terminate the process group.
        let _ = tokio::time::timeout(Duration::from_millis(200), self.rpc.close_stdin()).await;
        if self.cancel.is_cancelled() {
            // Cooperative cancel was already requested and did not finish; escalate
            // promptly so the process group is terminated and reaped within close budgets.
            self.child.terminate(Duration::from_millis(100)).await;
        } else {
            let grace = self.grace();
            let eof_wait = grace.min(Duration::from_millis(500));
            if self.child.wait_timeout(eof_wait).await.is_none() {
                self.child.terminate(grace).await;
            } else {
                self.child.terminate(Duration::from_millis(10)).await;
            }
        }
        self.reader.abort();
        self.rpc.fail_all_pending();
    }
}

impl Drop for AcpSession {
    fn drop(&mut self) {
        self.reader.abort();
        self.rpc.fail_all_pending();
    }
}

enum TurnEnd {
    Reply(std::result::Result<RpcReply, oneshot::error::RecvError>),
    Cancelled,
    TimedOut,
}

#[async_trait]
impl LiveSession for AcpSession {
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
        self.kind.clone()
    }

    fn native_handle(&self) -> Option<String> {
        (!self.acp_session_id.is_empty()).then(|| self.acp_session_id.clone())
    }

    async fn prompt(&mut self, text: &str) -> Result<TurnOutcome> {
        if !self.child.is_alive() {
            return Err(self.exited_error("agent process is not running"));
        }
        let cancel = self.cancel.clone();
        if cancel.is_cancelled() {
            self.cancel = CancellationToken::new();
            return Err(SwarmError::Cancelled);
        }
        let stderr_cursor = self.child.stderr_cursor();
        self.rpc.begin_turn();
        let params = json!({
            "sessionId": self.acp_session_id,
            "prompt": [{ "type": "text", "text": text }],
        });
        let turn_deadline = tokio::time::Instant::now()
            .checked_add(Duration::from_millis(self.cfg.turn_timeout_ms))
            .unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(86_400 * 365));
        let req_outcome = tokio::select! {
            res = self.rpc.request("session/prompt", params) => Ok(res),
            () = cancel.cancelled() => Err(true),
            () = tokio::time::sleep_until(turn_deadline) => Err(false),
        };
        let mut rx = match req_outcome {
            Ok(Ok(rx)) => rx,
            Ok(Err(err)) => {
                self.rpc.end_turn();
                return Err(err);
            }
            Err(was_cancelled) => {
                let _ = tokio::time::timeout(Duration::from_millis(200), self.rpc.close_stdin()).await;
                self.child.terminate(self.grace()).await;
                self.rpc.fail_all_pending();
                self.rpc.end_turn();
                self.cancel = CancellationToken::new();
                return Err(if was_cancelled {
                    SwarmError::Cancelled
                } else {
                    SwarmError::Timeout(self.cfg.turn_timeout_ms)
                });
            }
        };
        let end = tokio::select! {
            reply = &mut rx => TurnEnd::Reply(reply),
            () = cancel.cancelled() => TurnEnd::Cancelled,
            () = tokio::time::sleep_until(turn_deadline) => TurnEnd::TimedOut,
        };
        match end {
            TurnEnd::Reply(Ok(Ok(result))) => {
                let finished = self.rpc.end_turn();
                if let Some(frame) = finished.quota_signal {
                    return Err(SwarmError::QuotaExhausted { retry_after_ms: Some(frame.retry_after_ms) });
                }
                let result_envelope = json!({ "result": &result }).to_string();
                if acp_frame_indicates_quota_exhausted(&result_envelope) {
                    let retry_after_ms =
                        QuotaFrameParser::parse_text(&result_envelope, now_unix_ms()).map(|f| f.retry_after_ms);
                    return Err(SwarmError::QuotaExhausted { retry_after_ms });
                }
                if !finished.saw_tool_call {
                    if let Some(frame) = parse_terminal_quota_banner(&finished.text, now_unix_ms()) {
                        return Err(SwarmError::QuotaExhausted { retry_after_ms: Some(frame.retry_after_ms) });
                    }
                }
                if finished.text.trim().is_empty() {
                    let mut turn_stderr = self.child.stderr_since(stderr_cursor);
                    if turn_stderr.is_empty() {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        turn_stderr = self.child.stderr_since(stderr_cursor);
                    }
                    if !turn_stderr.is_empty() {
                        let joined = turn_stderr.join(" | ");
                        if let Some(frame) = QuotaFrameParser::parse_text(&joined, now_unix_ms()) {
                            return Err(SwarmError::QuotaExhausted { retry_after_ms: Some(frame.retry_after_ms) });
                        }
                    }
                }
                let stop_reason =
                    self.redactor.redact(result.get("stopReason").and_then(Value::as_str).unwrap_or("end_turn"));
                let usage = parse_acp_usage(result.get("usage"));
                if let Some(usage) = usage {
                    self.rpc.emit(SwarmEventKind::UsageUpdate { usage });
                }
                let provenance = parse_acp_provenance(result.get("provenance"));
                Ok(TurnOutcome {
                    text: finished.text,
                    stop_reason,
                    usage: usage.unwrap_or_default(),
                    tool_calls_count: finished.tool_calls_count,
                    tool_names: finished.tool_names,
                    web_searches_count: finished.web_searches_count,
                    provenance,
                })
            }
            TurnEnd::Reply(Ok(Err(err))) => {
                self.rpc.end_turn();
                Err(scrub_error(&self.redactor, rpc_failure("session/prompt", &err)))
            }
            TurnEnd::Reply(Err(_)) => {
                self.rpc.end_turn();
                Err(self.exited_error("exited mid-turn"))
            }
            TurnEnd::Cancelled => {
                let grace = self.grace();
                let cooperative = match tokio::time::timeout(
                    grace,
                    self.rpc.notify("session/cancel", json!({ "sessionId": self.acp_session_id })),
                )
                .await
                {
                    Ok(Ok(())) => matches!(tokio::time::timeout(grace, &mut rx).await, Ok(Ok(Ok(_)))),
                    _ => false,
                };
                if !cooperative {
                    let _ = tokio::time::timeout(Duration::from_millis(200), self.rpc.close_stdin()).await;
                    self.child.terminate(grace).await;
                    self.rpc.fail_all_pending();
                }
                self.rpc.end_turn();
                self.cancel = CancellationToken::new();
                Err(SwarmError::Cancelled)
            }
            TurnEnd::TimedOut => {
                let _ = tokio::time::timeout(Duration::from_millis(200), self.rpc.close_stdin()).await;
                self.child.terminate(self.grace()).await;
                self.rpc.fail_all_pending();
                self.rpc.end_turn();
                self.cancel = CancellationToken::new();
                Err(SwarmError::Timeout(self.cfg.turn_timeout_ms))
            }
        }
    }

    fn cancel_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    fn events(&self) -> broadcast::Receiver<SwarmEventKind> {
        self.rpc.events.subscribe()
    }

    fn is_alive(&mut self) -> bool {
        self.child.is_alive() && !self.rpc.closed.load(Ordering::SeqCst)
    }

    async fn close(mut self: Box<Self>) -> Result<()> {
        self.shutdown().await;
        Ok(())
    }
}

/// Transport of an MCP server descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum McpTransport {
    /// Local stdio server.
    Stdio { command: String, args: Vec<String>, env: BTreeMap<String, String> },
    /// Remote HTTP (streamable) or SSE server.
    Remote { url: String, headers: BTreeMap<String, String>, sse: bool },
}

/// A parsed MCP server descriptor (ACP `McpServer` shape).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct McpServer {
    pub(crate) name: String,
    pub(crate) transport: McpTransport,
}

fn name_value_pairs(value: Option<&Value>) -> BTreeMap<String, String> {
    match value {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| Some((item.get("name")?.as_str()?.to_owned(), item.get("value")?.as_str()?.to_owned())))
            .collect(),
        Some(Value::Object(map)) => map.iter().filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_owned()))).collect(),
        _ => BTreeMap::new(),
    }
}

/// Parse ACP-shaped MCP server descriptors:
/// stdio `{name, command, args, env:[{name,value}]}` and remote
/// `{type: "http"|"sse", name, url, headers:[{name,value}]}`.
pub(crate) fn parse_mcp_servers(values: &[Value]) -> Result<Vec<McpServer>> {
    values
        .iter()
        .map(|value| {
            let name = value
                .get("name")
                .and_then(Value::as_str)
                .filter(|n| !n.is_empty())
                .ok_or_else(|| SwarmError::InvalidRequest("MCP server descriptor lacks a name".into()))?
                .to_owned();
            let kind = value.get("type").and_then(Value::as_str).unwrap_or("stdio");
            let transport = match kind {
                "http" | "sse" => McpTransport::Remote {
                    url: value
                        .get("url")
                        .and_then(Value::as_str)
                        .ok_or_else(|| SwarmError::InvalidRequest(format!("MCP server `{name}` lacks a url")))?
                        .to_owned(),
                    headers: name_value_pairs(value.get("headers")),
                    sse: kind == "sse",
                },
                "stdio" => McpTransport::Stdio {
                    command: value
                        .get("command")
                        .and_then(Value::as_str)
                        .ok_or_else(|| SwarmError::InvalidRequest(format!("MCP server `{name}` lacks a command")))?
                        .to_owned(),
                    args: value
                        .get("args")
                        .and_then(Value::as_array)
                        .map(|a| a.iter().filter_map(Value::as_str).map(str::to_owned).collect())
                        .unwrap_or_default(),
                    env: name_value_pairs(value.get("env")),
                },
                other => {
                    return Err(SwarmError::InvalidRequest(format!(
                        "MCP server `{name}` has unsupported transport `{other}`"
                    )));
                }
            };
            Ok(McpServer { name, transport })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_quota_failures() {
        assert!(matches!(
            classify_agent_failure("You've hit your usage limit, try later"),
            SwarmError::QuotaExhausted { retry_after_ms: Some(_) }
        ));
        assert!(matches!(
            classify_agent_failure(
                "Individual quota reached. Please upgrade your subscription to increase your limits. Resets in 65h27m58s."
            ),
            SwarmError::QuotaExhausted { retry_after_ms: Some(ms) } if ms == (65 * 3600 + 27 * 60 + 58) * 1_000
        ));
        assert!(matches!(classify_agent_failure("Rate limit reached"), SwarmError::QuotaExhausted { .. }));
        assert!(matches!(classify_agent_failure("boom"), SwarmError::Harness(m) if m == "boom"));
    }

    #[test]
    fn expands_arg_placeholders_and_fails_closed_when_missing() {
        let mut env = BTreeMap::new();
        env.insert("SWARM_AUTH_SLOT".to_owned(), "slot-b".to_owned());
        env.insert("AGENT_AUTH_DIR".to_owned(), "/var/tmp/slots/slot-b".to_owned());
        let args = vec![
            "acp".to_owned(),
            "--profile-dir".to_owned(),
            "${AGENT_AUTH_DIR}".to_owned(),
            "--tag=${SWARM_AUTH_SLOT}".to_owned(),
            "literal-${lowercase}".to_owned(),
        ];
        assert_eq!(
            expand_arg_placeholders(&args, &env).unwrap(),
            vec!["acp", "--profile-dir", "/var/tmp/slots/slot-b", "--tag=slot-b", "literal-${lowercase}"]
        );
        let missing = vec!["--profile-dir".to_owned(), "${UNSET_VAR}".to_owned()];
        assert!(matches!(expand_arg_placeholders(&missing, &env), Err(SwarmError::InvalidRequest(_))));
        env.insert("BAD".to_owned(), "a\0b".to_owned());
        assert!(matches!(expand_arg_placeholders(&["${BAD}".to_owned()], &env), Err(SwarmError::InvalidRequest(_))));
    }

    #[test]
    fn format_rpc_error_appends_structured_data() {
        let err = json!({
            "code": -32000,
            "message": "prompt failed",
            "data": "RESOURCE_EXHAUSTED: Resets in 45m"
        });
        let msg = format_rpc_error_message(&err);
        assert!(msg.contains("prompt failed"));
        assert!(msg.contains("Resets in 45m"));
    }

    #[test]
    fn parses_usage_variants() {
        let u = parse_acp_usage(Some(&json!({ "inputTokens": 5, "outputTokens": 7, "cachedReadTokens": 2 }))).unwrap();
        assert_eq!((u.input_tokens, u.output_tokens, u.cached_input_tokens), (5, 7, 2));
        assert!(parse_acp_usage(None).is_none());
    }

    #[test]
    fn content_text_handles_block_and_array() {
        assert_eq!(content_text(&json!({ "content": { "type": "text", "text": "hi" } })).as_deref(), Some("hi"));
        assert_eq!(
            content_text(&json!({ "content": [{ "type": "image" }, { "type": "text", "text": "x" }] })).as_deref(),
            Some("x")
        );
        assert_eq!(content_text(&json!({})), None);
    }

    #[test]
    fn parses_mcp_descriptors() {
        let servers = parse_mcp_servers(&[
            json!({ "name": "fs", "command": "mcp-fs", "args": ["--root", "/w"], "env": [{ "name": "A", "value": "1" }] }),
            json!({ "type": "http", "name": "web", "url": "https://mcp.example/x", "headers": [{ "name": "X", "value": "y" }] }),
        ])
        .unwrap();
        assert_eq!(servers.len(), 2);
        assert!(
            matches!(&servers[0].transport, McpTransport::Stdio { command, env, .. } if command == "mcp-fs" && env["A"] == "1")
        );
        assert!(
            matches!(&servers[1].transport, McpTransport::Remote { sse: false, headers, .. } if headers["X"] == "y")
        );
        assert!(parse_mcp_servers(&[json!({ "command": "x" })]).is_err());
        assert!(parse_mcp_servers(&[json!({ "name": "n", "type": "carrier-pigeon" })]).is_err());
    }

    #[test]
    fn truncate_respects_char_boundaries() {
        assert_eq!(truncate("abc", 5), "abc");
        assert_eq!(truncate("héllo", 2), "h…");
    }

    #[test]
    fn capabilities_follow_config() {
        let d = AcpV1Driver::new(AcpV1Config { load_session: false, ..AcpV1Config::new("agent", ["acp"]) });
        assert!(!d.capabilities().native_resume);
        assert!(d.capabilities().cooperative_cancel);
        assert_eq!(AcpV1Driver::goose().kind(), HarnessKind::Goose);
        assert_eq!(AcpV1Driver::goose().config().args, vec!["acp".to_owned()]);
    }

    #[tokio::test]
    async fn slow_permission_hook_does_not_block_reader_responses() {
        use std::sync::Barrier;

        #[derive(Debug)]
        struct BlockingHook {
            entered: Arc<Barrier>,
            release: Arc<Barrier>,
        }
        impl PermissionHook for BlockingHook {
            fn decide(&self, request: &PermissionRequest) -> Option<String> {
                self.entered.wait();
                self.release.wait();
                request.options.first().map(|o| o.option_id.clone())
            }
        }

        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let hook = Arc::new(BlockingHook { entered: Arc::clone(&entered), release: Arc::clone(&release) });

        // Spawn a trivial `cat` process purely to obtain a valid ChildStdin handle.
        let (mut child, io) = ManagedChild::spawn(&ProcessSpec::new("/bin/cat")).await.unwrap();
        let (events, _) = broadcast::channel(16);
        let peer = Arc::new(RpcPeer::new(io.stdin, events, hook, SessionId::new("s-perm"), LeakRedactor::default()));

        // Dispatch a permission request that blocks inside the hook.
        peer.dispatch(
            json!({
                "jsonrpc": "2.0",
                "id": 99,
                "method": "session/request_permission",
                "params": {
                    "toolCall": { "title": "shell" },
                    "options": [{ "optionId": "allow-1", "kind": "allow_once", "name": "Allow" }]
                }
            }),
            "",
        )
        .await;

        // Wait until the blocking hook is actively inside decide() on the blocking pool.
        let entered_clone = Arc::clone(&entered);
        tokio::task::spawn_blocking(move || entered_clone.wait()).await.unwrap();
        assert_eq!(peer.pending_permission_count(), 1);

        // Meanwhile, an incoming response for a pending RPC MUST still dispatch immediately!
        let (tx, rx) = oneshot::channel();
        peer.pending.lock().insert(7, tx);
        peer.dispatch(json!({ "jsonrpc": "2.0", "id": 7, "result": { "ok": true } }), "").await;
        let reply = tokio::time::timeout(Duration::from_secs(2), rx).await.unwrap().unwrap().unwrap();
        assert_eq!(reply["ok"], json!(true));

        // Release the blocking hook and verify pending_permissions drains back to 0.
        let release_clone = Arc::clone(&release);
        tokio::task::spawn_blocking(move || release_clone.wait()).await.unwrap();
        for _ in 0..50 {
            if peer.pending_permission_count() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(peer.pending_permission_count(), 0);
        child.terminate(Duration::from_millis(100)).await;
    }

    #[tokio::test]
    async fn decide_permission_redacts_secrets_in_warning_logs() {
        use std::fmt::Write as _;

        struct CaptureSubscriber {
            logs: Arc<parking_lot::Mutex<Vec<String>>>,
        }

        struct LineVisitor(String);
        impl tracing::field::Visit for LineVisitor {
            fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                let _ = write!(self.0, "{}={value} ", field.name());
            }
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                let _ = write!(self.0, "{}={value:?} ", field.name());
            }
        }

        impl tracing::Subscriber for CaptureSubscriber {
            fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
                *metadata.level() <= tracing::Level::WARN
            }
            fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                tracing::span::Id::from_u64(1)
            }
            fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
            fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}
            fn event(&self, event: &tracing::Event<'_>) {
                let mut visitor = LineVisitor(String::new());
                event.record(&mut visitor);
                self.logs.lock().push(visitor.0);
            }
            fn enter(&self, _span: &tracing::span::Id) {}
            fn exit(&self, _span: &tracing::span::Id) {}
        }

        #[derive(Debug)]
        struct RejectFirstHook;
        impl PermissionHook for RejectFirstHook {
            fn decide(&self, request: &PermissionRequest) -> Option<String> {
                request.options.first().map(|o| o.option_id.clone())
            }
        }

        let canary = "canary-secret-xyz987";
        let (mut child, io) = ManagedChild::spawn(&ProcessSpec::new("/bin/cat")).await.unwrap();
        let (events, _) = broadcast::channel(16);
        let peer = RpcPeer::new(
            io.stdin,
            events,
            Arc::new(RejectFirstHook),
            SessionId::new("s-redact"),
            LeakRedactor::new([canary]),
        );

        let logs = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let subscriber = CaptureSubscriber { logs: Arc::clone(&logs) };

        tracing::subscriber::with_default(subscriber, || {
            peer.decide_permission(&json!({
                "toolCall": {
                    "title": format!("curl -H {canary}"),
                    "kind": format!("kind-{canary}"),
                    "name": format!("name-{canary}")
                },
                "options": [{ "optionId": "reject-1", "kind": "reject_once", "name": "Reject" }]
            }));
            peer.decide_permission(&json!({
                "toolCall": {
                    "title": format!("cancel {canary}"),
                    "kind": format!("cancel-kind-{canary}"),
                    "name": format!("cancel-name-{canary}")
                },
                "options": []
            }));
        });

        child.terminate(Duration::from_millis(100)).await;
        let captured = logs.lock();
        assert_eq!(captured.len(), 2, "expected rejected and cancelled warn logs: {:?}", *captured);
        for line in captured.iter() {
            assert!(!line.contains(canary), "unredacted secret leaked into tracing log: {line}");
            assert!(line.contains("[REDACTED]"), "expected redaction marker in tracing log: {line}");
        }
    }

    #[tokio::test]
    async fn late_tool_call_update_after_turn_end_emits_completion_while_session_load_replay_stays_ignored() {
        let (mut child, io) = ManagedChild::spawn(&ProcessSpec::new("/bin/cat")).await.unwrap();
        let (events, mut rx) = broadcast::channel(32);
        let peer = RpcPeer::new(
            io.stdin,
            events,
            Arc::new(crate::driver::AllowOncePolicy),
            SessionId::new("s-late"),
            LeakRedactor::default(),
        );
        *peer.acp_session_id.lock() = Some("acp-s1".into());

        // Before first prompt (e.g. session/load replay), tool_call_update must stay ignored.
        peer.apply_update(&json!({
            "sessionId": "acp-s1",
            "update": { "sessionUpdate": "tool_call_update", "toolCallId": "replay-1", "status": "completed", "title": "old" }
        }));
        assert!(rx.try_recv().is_err(), "pre-turn session/load replay must be ignored");

        // Active turn issues call-42, then prompt completes (end_turn).
        peer.begin_turn();
        peer.apply_update(&json!({
            "sessionId": "acp-s1",
            "update": {
                "sessionUpdate": "tool_call",
                "toolCallId": "call-42",
                "kind": "read",
                "title": "read_file",
                "rawInput": { "Path": "SKILL.md" },
                "status": "in_progress"
            }
        }));
        let _finished = peer.end_turn();

        // Late tool_call_update for call-42 arriving right after turn end must still emit completed!
        peer.apply_update(&json!({
            "sessionId": "acp-s1",
            "update": {
                "sessionUpdate": "tool_call_update",
                "toolCallId": "call-42",
                "status": "completed"
            }
        }));
        // Unknown ID after turn end stays ignored.
        peer.apply_update(&json!({
            "sessionId": "acp-s1",
            "update": { "sessionUpdate": "tool_call_update", "toolCallId": "unknown-99", "status": "completed" }
        }));

        let first = rx.try_recv().unwrap();
        let second = rx.try_recv().unwrap();
        assert!(rx.try_recv().is_err(), "unknown post-turn update must not emit");
        assert!(matches!(
            first,
            SwarmEventKind::ToolCall { ref id, ref status, ref kind, ref target, .. }
            if id == "call-42" && status == "in_progress" && kind.as_deref() == Some("read") && target.as_deref() == Some("SKILL.md")
        ));
        assert!(matches!(
            second,
            SwarmEventKind::ToolCall { ref id, ref title, ref status, ref kind, ref target }
            if id == "call-42" && title == "read_file" && status == "completed" && kind.as_deref() == Some("read") && target.as_deref() == Some("SKILL.md")
        ));

        child.terminate(Duration::from_millis(100)).await;
    }
}
