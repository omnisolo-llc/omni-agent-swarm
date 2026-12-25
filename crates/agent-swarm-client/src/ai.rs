//! High-level one-call AI execution API (`call_ai`) for [`AgentSwarmClient`].
//!
//! Applications only need to construct an [`AiCallRequest`] and call
//! [`AgentSwarmClient::call_ai`]; `agent-swarmd` handles harness selection,
//! multi-account quota rotation, and failover across `acp_v1`, `codex`, and
//! `direct_api` transparently.

use crate::{AgentSwarmClient, SwarmClientError};
use agent_swarm_core::{
    ExecutionProvenance, HarnessKind, PayerMode, SessionId, SessionPolicy, TaskId, TaskRequest, Usage,
};
use agent_swarm_proto::{pb, rpc_paths, task_request_to_pb};
use serde_json::Value;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// Default per-call timeout when [`AiCallRequest::timeout`] is not overridden.
pub const DEFAULT_AI_CALL_TIMEOUT: Duration = Duration::from_secs(180);

/// Metadata keys shared with `DirectApiDriver`.
const META_SYSTEM_PROMPT: &str = "system_prompt";
const META_USER_PROMPT: &str = "user_prompt";
const META_REASONING_EFFORT: &str = "reasoning_effort";
const META_JSON_SCHEMA: &str = "json_schema";
const META_JSON_SCHEMA_NAME: &str = "json_schema_name";

/// Default harness failover chain: ACP (`acp_v1`) -> Codex (`codex`) -> Direct API (`direct_api`).
#[must_use]
pub fn default_harness_order() -> Vec<HarnessKind> {
    vec![HarnessKind::AcpV1, HarnessKind::Codex, HarnessKind::DirectApi]
}

/// Parse a comma-separated harness priority list (e.g. `"acp_v1,codex,direct_api"` or
/// `"agy_acp,codex,direct_api"`), deduplicating while preserving order.
///
/// Unknown tokens are skipped; if no valid harnesses are found, returns an empty `Vec`
/// so callers can choose to fail closed or fall back to [`default_harness_order`].
#[must_use]
pub fn parse_harness_order(raw: &str) -> Vec<HarnessKind> {
    let mut out = Vec::new();
    for part in raw.split([',', ';']) {
        let token = part.trim();
        if token.is_empty() {
            continue;
        }
        let parsed = match token.to_ascii_lowercase().as_str() {
            "agy" | "agy_acp" | "acp_agent" => Ok(HarnessKind::AcpV1),
            "codex_rpc" | "codex_cli" => Ok(HarnessKind::Codex),
            _ => token.parse::<HarnessKind>(),
        };
        if let Ok(kind) = parsed
            && !out.contains(&kind)
        {
            out.push(kind);
        }
    }
    out
}

/// High-level request for [`AgentSwarmClient::call_ai`].
#[derive(Clone, Debug)]
pub struct AiCallRequest {
    /// Primary user prompt.
    pub prompt: String,
    /// Optional system instruction (forwarded natively to `direct_api` and prepended
    /// cleanly for CLI harnesses).
    pub system_prompt: Option<String>,
    /// Optional strict JSON Schema `(name, schema)` for structured outputs.
    pub json_schema: Option<(String, Value)>,
    /// Optional model override.
    pub model: Option<String>,
    /// Optional reasoning effort hint (`low` | `medium` | `high` | `xhigh`).
    pub reasoning_effort: Option<String>,
    /// Ordered harness failover chain (defaults to `[AcpV1, Codex, DirectApi]`).
    pub harness_order: Vec<HarnessKind>,
    /// Session continuity policy (defaults to [`SessionPolicy::fresh_session`]).
    pub policy: SessionPolicy,
    /// End-to-end timeout for the AI call.
    pub timeout: Duration,
    /// Optional tenant identifier.
    pub tenant_id: Option<String>,
    /// Optional payer mode hint.
    pub payer: PayerMode,
    /// Extra non-secret caller metadata (e.g. `workload = "news_triage"`).
    pub metadata: BTreeMap<String, String>,
}

impl AiCallRequest {
    /// Construct a fresh-session AI request with default `acp_v1 -> codex -> direct_api` failover.
    #[must_use]
    pub fn new(prompt: impl Into<String>) -> Self {
        Self {
            prompt: prompt.into(),
            system_prompt: None,
            json_schema: None,
            model: None,
            reasoning_effort: None,
            harness_order: default_harness_order(),
            policy: SessionPolicy::fresh_session(),
            timeout: DEFAULT_AI_CALL_TIMEOUT,
            tenant_id: None,
            payer: PayerMode::default(),
            metadata: BTreeMap::new(),
        }
    }

    /// Attach a system prompt.
    #[must_use]
    pub fn with_system_prompt(mut self, system_prompt: impl Into<String>) -> Self {
        let s = system_prompt.into();
        let trimmed = s.trim();
        self.system_prompt = (!trimmed.is_empty()).then(|| trimmed.to_owned());
        self
    }

    /// Request strict JSON output matching `schema`.
    #[must_use]
    pub fn with_json_schema(mut self, name: impl Into<String>, schema: Value) -> Self {
        let name = name.into();
        let clean = if name.trim().is_empty() { "structured_response".to_owned() } else { name.trim().to_owned() };
        self.json_schema = Some((clean, schema));
        self
    }

    /// Override the model name.
    #[must_use]
    pub fn with_model(mut self, model: impl Into<String>) -> Self {
        let s = model.into();
        let trimmed = s.trim();
        self.model = (!trimmed.is_empty()).then(|| trimmed.to_owned());
        self
    }

    /// Set a reasoning effort hint (`low` | `medium` | `high` | `xhigh`).
    #[must_use]
    pub fn with_reasoning_effort(mut self, effort: impl Into<String>) -> Self {
        let s = effort.into();
        let trimmed = s.trim();
        self.reasoning_effort = (!trimmed.is_empty()).then(|| trimmed.to_owned());
        self
    }

    /// Override the ordered harness failover chain. Empty lists fall back to [`default_harness_order`].
    #[must_use]
    pub fn with_harness_order(mut self, order: Vec<HarnessKind>) -> Self {
        self.harness_order = if order.is_empty() { default_harness_order() } else { order };
        self
    }

    /// Override the end-to-end call timeout.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.max(Duration::from_secs(1));
        self
    }

    /// Override the session policy.
    #[must_use]
    pub fn with_policy(mut self, policy: SessionPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Attach one non-secret metadata key/value pair.
    #[must_use]
    pub fn with_metadata(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.metadata.insert(key.into(), value.into());
        self
    }

    /// Compile this high-level request into a canonical [`TaskRequest`].
    pub fn to_task_request(&self) -> Result<TaskRequest, SwarmClientError> {
        let order = if self.harness_order.is_empty() { default_harness_order() } else { self.harness_order.clone() };
        let primary = order
            .first()
            .cloned()
            .ok_or_else(|| SwarmClientError::InvalidEndpoint("harness order must not be empty".into()))?;
        let fallbacks = order.into_iter().skip(1).collect::<Vec<_>>();

        let serialized_schema = match &self.json_schema {
            Some((name, schema)) => {
                let raw = serde_json::to_string(schema)
                    .map_err(|e| SwarmClientError::Decode(format!("failed serializing json_schema: {e}")))?;
                Some((name.clone(), raw))
            }
            None => None,
        };

        let combined_prompt = build_combined_prompt(
            self.system_prompt.as_deref(),
            &self.prompt,
            serialized_schema.as_ref().map(|(_, raw)| raw.as_str()),
        );

        let mut req = TaskRequest::new(primary, combined_prompt).with_policy(self.policy.clone());
        req.fallback_harnesses = fallbacks;
        req.model = self.model.clone();
        req.timeout_ms = Some(u64::try_from(self.timeout.as_millis()).unwrap_or(u64::MAX).max(1_000));
        req.tenant_id = self.tenant_id.clone();
        req.payer = self.payer;
        req.metadata = self.metadata.clone();
        req.metadata.insert(META_USER_PROMPT.into(), self.prompt.clone());
        if let Some(ref sys) = self.system_prompt {
            req.metadata.insert(META_SYSTEM_PROMPT.into(), sys.clone());
        }
        if let Some(ref effort) = self.reasoning_effort {
            req.metadata.insert(META_REASONING_EFFORT.into(), effort.clone());
        }
        if let Some((name, serialized)) = serialized_schema {
            req.metadata.insert(META_JSON_SCHEMA_NAME.into(), name);
            req.metadata.insert(META_JSON_SCHEMA.into(), serialized);
        }
        Ok(req)
    }
}

/// Structured outcome returned by [`AgentSwarmClient::call_ai`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AiCallResponse {
    /// Assistant output text.
    pub output: String,
    /// Harness that actually fulfilled the call (e.g. `acp_v1`, `codex`, `direct_api`).
    pub harness: HarnessKind,
    /// Credential slot used, if reported by `agent-swarmd`.
    pub auth_slot: Option<String>,
    /// Assigned task id.
    pub task_id: TaskId,
    /// Assigned session id.
    pub session_id: SessionId,
    /// Token / cost accounting reported by the harness.
    pub usage: Usage,
    /// Wall-clock duration observed by the client (ms).
    pub duration_ms: u64,
    /// Optional routing / gateway provenance (provider used, cache hit, fallback reason).
    pub provenance: Option<ExecutionProvenance>,
}

impl AgentSwarmClient {
    /// Submit an AI call to `agent-swarmd` and await its completion in a single SDK call.
    ///
    /// Uses asynchronous submit (`wait = false`) + bounded polling so long-running agent
    /// turns never trip single-HTTP-request proxy/client timeouts, while `agent-swarmd`
    /// handles harness priority, auth-pool rotation, and failover (`acp_v1 -> codex -> direct_api`).
    pub async fn call_ai(&self, request: &AiCallRequest) -> Result<AiCallResponse, SwarmClientError> {
        let started = Instant::now();
        // `timeout` bounds the whole call: the submit RPC and the completion wait share it.
        let overall = request.timeout.max(Duration::from_secs(1));
        let as_overall_timeout = |e| match e {
            SwarmClientError::Timeout(_) => SwarmClientError::Timeout(overall),
            other => other,
        };
        let task_req = request.to_task_request()?;
        let submitted: pb::SubmitTaskResponse = self
            .call_rpc_with_timeout(
                rpc_paths::SUBMIT_TASK,
                &pb::SubmitTaskRequest { task: Some(task_request_to_pb(&task_req)), wait: false },
                overall.min(self.request_timeout),
            )
            .await
            .map_err(as_overall_timeout)?;
        let task_id = TaskId::new(submitted.task_id);
        let remaining = overall.saturating_sub(started.elapsed());
        let result = self.await_task_completion(&task_id, remaining).await.map_err(as_overall_timeout)?;
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        Ok(AiCallResponse {
            output: result.output,
            harness: result.harness,
            auth_slot: result.auth_slot,
            task_id: result.task_id,
            session_id: result.session_id,
            usage: result.usage,
            duration_ms,
            provenance: result.provenance,
        })
    }
}

fn build_combined_prompt(system_prompt: Option<&str>, user_prompt: &str, json_schema_raw: Option<&str>) -> String {
    let mut parts = Vec::new();
    if let Some(sys) = system_prompt.map(str::trim).filter(|s| !s.is_empty()) {
        parts.push(format!("[System Instructions]\n{sys}"));
    }
    if let Some(raw) = json_schema_raw {
        parts.push(format!("[Required JSON Output Schema]\nReturn ONLY valid JSON matching this schema:\n{raw}"));
    }
    parts.push(user_prompt.to_owned());
    parts.join("\n\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SwarmClientConfig;
    use agent_swarm_proto::PROTOBUF_CONTENT_TYPE;
    use prost::Message as _;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn call_ai_timeout_bounds_the_submit_rpc_as_well_as_the_completion_wait() {
        let app = axum::Router::new().route(
            rpc_paths::SUBMIT_TASK,
            axum::routing::post(|| async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                (
                    [(axum::http::header::CONTENT_TYPE, PROTOBUF_CONTENT_TYPE)],
                    pb::SubmitTaskResponse::default().encode_to_vec(),
                )
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let client = AgentSwarmClient::new(
            SwarmClientConfig::new(format!("http://{addr}")).with_request_timeout(Duration::from_secs(30)),
        )
        .unwrap();

        let started = Instant::now();
        let err = client.call_ai(&AiCallRequest::new("hello").with_timeout(Duration::from_secs(1))).await.unwrap_err();
        assert!(matches!(err, SwarmClientError::Timeout(t) if t == Duration::from_secs(1)), "got {err:?}");
        assert!(started.elapsed() < Duration::from_secs(4), "submit ignored the call_ai timeout");
        server.abort();
    }
}
