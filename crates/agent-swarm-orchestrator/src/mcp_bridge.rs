//! Per-session loopback built-in MCP JSON-RPC 2.0 tool bridge hosted by
//! [`crate::mcp_proxy::McpProxyHub`].
//!
//! Scoped to one session's `(session_id, run_id, fence, spawn_depth, tenant_id)`,
//! providing structured multi-agent tools without fragile TUI mail injection:
//! * `swarm_board_post` / `swarm_board_read`
//! * `swarm_task_claim` / `swarm_task_update`
//! * `swarm_spawn_worker` (enforcing Cedar guard + nested depth cap `<= 4`)
//! * `swarm_ask_human` (persisting a `DecisionGate` + waking coordinator)
//! * `swarm_memory_query` / `swarm_memory_propose` (secret-scanned fail-closed)

use crate::dag_runner::DagRunner;
use crate::hitl_broker::HitlBroker;
use crate::policy_enforcer::PolicyEnforcer;
use agent_swarm_core::{FenceToken, HarnessKind, Result, SessionId, SessionPolicy, TaskId, TaskRequest};
use agent_swarm_memory::MemoryScope;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::Arc;

/// Canonical built-in MCP server name exposed to sandboxed sessions.
pub const BUILTIN_SWARM_MCP_NAME: &str = "agent_swarm";

/// Session scope pinned to an ephemeral loopback MCP route token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionMcpScope {
    pub session_id: SessionId,
    pub run_id: String,
    pub fence: FenceToken,
    pub spawn_depth: u32,
    pub tenant_id: Option<String>,
}

/// Handler trait invoked by [`crate::mcp_proxy::McpProxyHub`] for built-in
/// `/mcp/builtin/{token}` JSON-RPC 2.0 requests.
#[async_trait]
pub trait BuiltinMcpToolHandler: Send + Sync {
    async fn handle_jsonrpc(&self, scope: &SessionMcpScope, request: Value) -> Value;
}

/// Callback checking whether `(session_id, fence)` is still the active fence.
pub type FenceValidator = Arc<dyn Fn(&SessionId, FenceToken) -> bool + Send + Sync>;

/// Callback submitting a validated child worker [`TaskRequest`] into `SwarmOrchestrator`.
pub type WorkerSubmitter = Arc<dyn Fn(TaskRequest) -> Result<TaskId> + Send + Sync>;

/// Built-in MCP tool server exposing structured swarm collaboration tools.
pub struct SwarmMcpBridge {
    dag_runner: Arc<DagRunner>,
    hitl: Arc<HitlBroker>,
    policy: Arc<PolicyEnforcer>,
    fence_valid: FenceValidator,
    submit_worker: WorkerSubmitter,
}

impl std::fmt::Debug for SwarmMcpBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SwarmMcpBridge").finish_non_exhaustive()
    }
}

impl SwarmMcpBridge {
    /// Construct a built-in MCP tool bridge backed by live orchestrator coordinators.
    pub fn new(
        dag_runner: Arc<DagRunner>,
        hitl: Arc<HitlBroker>,
        policy: Arc<PolicyEnforcer>,
        fence_valid: FenceValidator,
        submit_worker: WorkerSubmitter,
    ) -> Self {
        Self { dag_runner, hitl, policy, fence_valid, submit_worker }
    }

    fn tool_definitions() -> Value {
        json!([
            {
                "name": "swarm_board_post",
                "description": "Post a structured message to the run teammate board and wake the coordinator on worker_done/question/escalation.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "topic": { "type": "string" },
                        "kind": { "type": "string" },
                        "payload": {}
                    },
                    "required": ["kind", "payload"]
                }
            },
            {
                "name": "swarm_board_read",
                "description": "Read recent messages from the run teammate board.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "topic": { "type": "string" },
                        "limit": { "type": "integer" }
                    }
                }
            },
            {
                "name": "swarm_task_claim",
                "description": "Claim the highest-priority ready DAG task from the durable SQLite queue.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "role": { "type": "string" },
                        "lease_ttl_ms": { "type": "integer" }
                    }
                }
            },
            {
                "name": "swarm_task_update",
                "description": "Complete, fail (subject to 3-failure circuit breaker), or abandon a claimed DAG task.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "task_id": { "type": "string" },
                        "attempt": { "type": "integer" },
                        "action": { "type": "string", "enum": ["complete", "fail", "abandon"] },
                        "result": {},
                        "error": { "type": "string" },
                        "retryable": { "type": "boolean" }
                    },
                    "required": ["task_id", "attempt", "action"]
                }
            },
            {
                "name": "swarm_spawn_worker",
                "description": "Spawn a nested child worker task subject to Cedar guard and nested depth cap (4).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "harness": { "type": "string" },
                        "prompt": { "type": "string" },
                        "model": { "type": "string" },
                        "role": { "type": "string" }
                    },
                    "required": ["prompt"]
                }
            },
            {
                "name": "swarm_ask_human",
                "description": "Create a persistent DecisionGate / Question for the human operator and wake the coordinator.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "kind": { "type": "string" },
                        "prompt": { "type": "string" },
                        "options": { "type": "array", "items": { "type": "string" } }
                    },
                    "required": ["prompt"]
                }
            },
            {
                "name": "swarm_memory_query",
                "description": "Search durable bi-temporal project/run memories.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "namespace": { "type": "string" },
                        "query": { "type": "string" },
                        "limit": { "type": "integer" }
                    },
                    "required": ["query"]
                }
            },
            {
                "name": "swarm_memory_propose",
                "description": "Propose a secret-scanned durable memory entry (fails closed if any secret is detected).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "namespace": { "type": "string" },
                        "key": { "type": "string" },
                        "title": { "type": "string" },
                        "content": { "type": "string" },
                        "tags": { "type": "array", "items": { "type": "string" } },
                        "auto_accept": { "type": "boolean" }
                    },
                    "required": ["key", "title", "content"]
                }
            }
        ])
    }

    fn scoped_board_topic(scope: &SessionMcpScope, args: &Value) -> std::result::Result<String, (i64, String)> {
        let default_topic = format!("run:{}:board", scope.run_id);
        let prefix = format!("run:{}:", scope.run_id);
        match args.get("topic").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
            None => Ok(default_topic),
            Some(topic) => {
                if topic.bytes().any(|b| b.is_ascii_control()) || topic.contains("..") {
                    return Err((-32602, "invalid board topic".to_owned()));
                }
                if topic == default_topic || topic.starts_with(&prefix) {
                    Ok(topic.to_owned())
                } else {
                    Err((
                        -32003,
                        format!("SCOPE_VIOLATION: topic `{topic}` escapes session run scope `{}`", scope.run_id),
                    ))
                }
            }
        }
    }

    fn scoped_memory_ns(scope: &SessionMcpScope, args: &Value) -> std::result::Result<String, (i64, String)> {
        let prefix = format!("{}:", scope.run_id);
        match args.get("namespace").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
            None => Ok(scope.run_id.clone()),
            Some(ns) => {
                if ns.bytes().any(|b| b.is_ascii_control()) || ns.contains("..") {
                    return Err((-32602, "invalid memory namespace".to_owned()));
                }
                if ns == scope.run_id || ns.starts_with(&prefix) {
                    Ok(ns.to_owned())
                } else {
                    Err((
                        -32003,
                        format!("SCOPE_VIOLATION: namespace `{ns}` escapes session run scope `{}`", scope.run_id),
                    ))
                }
            }
        }
    }

    fn call_tool(
        &self,
        scope: &SessionMcpScope,
        name: &str,
        args: &Value,
    ) -> std::result::Result<Value, (i64, String)> {
        if !(self.fence_valid)(&scope.session_id, scope.fence) {
            return Err((
                -32001,
                format!("STALE_FENCE: session `{}` fence {} is no longer active", scope.session_id, scope.fence.0),
            ));
        }
        match name {
            "swarm_board_post" => {
                let topic = Self::scoped_board_topic(scope, args)?;
                let kind = args
                    .get("kind")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .ok_or((-32602, "missing required `kind`".to_owned()))?;
                let payload = args.get("payload").cloned().unwrap_or(Value::Null);
                let ev = self
                    .dag_runner
                    .post_board_message(&topic, scope.session_id.as_str(), kind, payload, Some(&scope.run_id))
                    .map_err(|e| (-32000, e.to_string()))?;
                Ok(serde_json::to_value(ev).unwrap_or(Value::Null))
            }
            "swarm_board_read" => {
                let topic = Self::scoped_board_topic(scope, args)?;
                let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(50).min(256) as usize;
                let events = self.dag_runner.read_board(&topic, limit);
                Ok(json!({ "topic": topic, "messages": events }))
            }
            "swarm_task_claim" => {
                let role = args.get("role").and_then(Value::as_str);
                let ttl = args.get("lease_ttl_ms").and_then(Value::as_i64).unwrap_or(60_000);
                let claimed = self
                    .dag_runner
                    .claim_task_in_scope(
                        scope.session_id.as_str(),
                        role,
                        ttl,
                        Some(&scope.run_id),
                        scope.tenant_id.as_deref(),
                    )
                    .map_err(|e| (-32000, e.to_string()))?;
                Ok(json!({ "claimed": claimed }))
            }
            "swarm_task_update" => {
                let task_id = args
                    .get("task_id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .ok_or((-32602, "missing required `task_id`".to_owned()))?;
                if !self
                    .dag_runner
                    .queue_store()
                    .task_in_scope(task_id, Some(&scope.run_id), scope.tenant_id.as_deref())
                    .map_err(|e| (-32000, e.to_string()))?
                {
                    return Err((-32003, "SCOPE_VIOLATION: task outside the session run".into()));
                }
                let attempt = args
                    .get("attempt")
                    .and_then(Value::as_u64)
                    .ok_or((-32602, "missing required `attempt`".to_owned()))? as u32;
                let action = args
                    .get("action")
                    .and_then(Value::as_str)
                    .ok_or((-32602, "missing required `action`".to_owned()))?;
                let rec = match action {
                    "complete" => {
                        let result = args.get("result").cloned().unwrap_or(Value::Null);
                        self.dag_runner
                            .complete_task(Some(&scope.run_id), task_id, scope.session_id.as_str(), attempt, &result)
                            .map_err(|e| (-32000, e.to_string()))?
                    }
                    "fail" => {
                        let err_msg = args.get("error").and_then(Value::as_str).unwrap_or("task failed");
                        let retryable = args.get("retryable").and_then(Value::as_bool).unwrap_or(true);
                        self.dag_runner
                            .fail_task(
                                Some(&scope.run_id),
                                task_id,
                                scope.session_id.as_str(),
                                attempt,
                                err_msg,
                                retryable,
                            )
                            .map_err(|e| (-32000, e.to_string()))?
                    }
                    "abandon" => {
                        let reason = args.get("error").and_then(Value::as_str).unwrap_or("abandoned by worker");
                        self.dag_runner
                            .abandon_task_lease(
                                Some(&scope.run_id),
                                task_id,
                                scope.session_id.as_str(),
                                attempt,
                                reason,
                            )
                            .map_err(|e| (-32000, e.to_string()))?
                    }
                    other => return Err((-32602, format!("unsupported action `{other}`"))),
                };
                Ok(serde_json::to_value(rec).unwrap_or(Value::Null))
            }
            "swarm_spawn_worker" => {
                let prompt = args
                    .get("prompt")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .ok_or((-32602, "missing required `prompt`".to_owned()))?;
                let next_depth = self
                    .policy
                    .check_spawn_worker(
                        scope.session_id.as_str(),
                        scope.tenant_id.as_deref(),
                        None,
                        scope.session_id.as_str(),
                        scope.spawn_depth,
                    )
                    .map_err(|e| (-32003, e.to_string()))?;
                let harness_raw = args.get("harness").and_then(Value::as_str).unwrap_or("custom:echo");
                let harness: HarnessKind = serde_json::from_value(Value::String(harness_raw.to_owned()))
                    .map_err(|e| (-32602, format!("invalid harness `{harness_raw}`: {e}")))?;
                let mut req = TaskRequest::new(harness, prompt).with_policy(SessionPolicy::fresh_session());
                req.tenant_id = scope.tenant_id.clone();
                req.model = args.get("model").and_then(Value::as_str).map(str::to_owned);
                req.metadata.insert("run_id".into(), scope.run_id.clone());
                req.metadata.insert("parent_session_id".into(), scope.session_id.as_str().to_owned());
                req.metadata.insert("spawn_depth".into(), next_depth.to_string());
                if let Some(role) = args.get("role").and_then(Value::as_str) {
                    req.metadata.insert("role".into(), role.to_owned());
                }
                let task_id = (self.submit_worker)(req).map_err(|e| (-32000, e.to_string()))?;
                Ok(json!({ "task_id": task_id.as_str(), "spawn_depth": next_depth, "run_id": scope.run_id }))
            }
            "swarm_ask_human" => {
                let prompt = args
                    .get("prompt")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .ok_or((-32602, "missing required `prompt`".to_owned()))?;
                let kind = args.get("kind").and_then(Value::as_str).unwrap_or("question");
                let options = args
                    .get("options")
                    .and_then(Value::as_array)
                    .map(|arr| arr.iter().filter_map(Value::as_str).map(str::to_owned).collect())
                    .unwrap_or_default();
                let (gate, _rx) = self
                    .hitl
                    .ask_human(Some(scope.run_id.clone()), &scope.session_id, kind, prompt, options)
                    .map_err(|e| (-32000, e.to_string()))?;
                Ok(serde_json::to_value(gate).unwrap_or(Value::Null))
            }
            "swarm_memory_query" => {
                let ns = Self::scoped_memory_ns(scope, args)?;
                let query = args.get("query").and_then(Value::as_str).unwrap_or("");
                let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(10) as usize;
                let hits = self.dag_runner.query_memory(&ns, query, limit).map_err(|e| (-32000, e.to_string()))?;
                Ok(json!({ "namespace": ns, "hits": hits }))
            }
            "swarm_memory_propose" => {
                let ns = Self::scoped_memory_ns(scope, args)?;
                let key = args
                    .get("key")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .ok_or((-32602, "missing required `key`".to_owned()))?;
                let title = args.get("title").and_then(Value::as_str).unwrap_or(key);
                let content = args
                    .get("content")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .ok_or((-32602, "missing required `content`".to_owned()))?;
                let tags = args
                    .get("tags")
                    .and_then(Value::as_array)
                    .map(|arr| arr.iter().filter_map(Value::as_str).map(str::to_owned).collect())
                    .unwrap_or_default();
                let auto_accept = args.get("auto_accept").and_then(Value::as_bool).unwrap_or(false);
                let (proposal, record) = self
                    .dag_runner
                    .propose_memory(&ns, MemoryScope::Project, key, title, content, tags, None, auto_accept)
                    .map_err(|e| (-32002, e.to_string()))?;
                Ok(json!({ "proposal": proposal, "accepted_record": record }))
            }
            unknown => Err((-32601, format!("unknown swarm MCP tool `{unknown}`"))),
        }
    }
}

#[async_trait]
impl BuiltinMcpToolHandler for SwarmMcpBridge {
    async fn handle_jsonrpc(&self, scope: &SessionMcpScope, request: Value) -> Value {
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        let method = request.get("method").and_then(Value::as_str).unwrap_or("");
        match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": { "name": BUILTIN_SWARM_MCP_NAME, "version": env!("CARGO_PKG_VERSION") },
                    "capabilities": { "tools": {} }
                }
            }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": Self::tool_definitions() }
            }),
            "tools/call" => {
                let params = request.get("params").unwrap_or(&Value::Null);
                let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let args = params.get("arguments").unwrap_or(&Value::Null);
                match self.call_tool(scope, name, args) {
                    Ok(value) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": value.to_string() }],
                            "structuredContent": value,
                            "isError": false
                        }
                    }),
                    Err((code, message)) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": code, "message": message }
                    }),
                }
            }
            other => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("method not found: {other}") }
            }),
        }
    }
}
