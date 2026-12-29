//! Elastic swarm bursting policy, mandatory pre-offload PII/secret redaction,
//! and remote overflow delegation via [`BurstTarget`] / [`RemoteSwarmBurstTarget`].

use crate::orchestrator::PoolStatus;
use crate::warm_pool::SlotState;
use agent_swarm_client::{AgentSwarmClient, SwarmClientConfig};
use agent_swarm_core::{Result, SwarmError, TaskId, TaskRequest, TaskResult};
use agent_swarm_sandbox::LeakRedactor;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

const BURST_PII_PATTERNS: &[&str] = &[
    r"(?i)\b[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,}\b",
    r"\b\d{3}-\d{2}-\d{4}\b",
    r"\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b",
    r"\b(?:\d[ -]*?){13,19}\b",
    r#"(?i)\b(?:password|passwd|secret|client_secret|api_key|access_token)\s*[:=]\s*(?P<s>['"]?[^\s'"`,;]{6,}['"]?)"#,
];

static DEFAULT_BURST_REDACTOR: LazyLock<LeakRedactor> = LazyLock::new(|| {
    LeakRedactor::with_extra_patterns(std::iter::empty::<&str>(), BURST_PII_PATTERNS)
        .expect("default burst PII redactor patterns compile")
});

/// Thresholds controlling local execution, remote bursting, and backpressure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BurstPolicy {
    pub enabled: bool,
    pub queue_depth_threshold: usize,
    pub utilization_threshold_pct: u8,
    pub max_local_queue_depth: usize,
    pub remote_timeout_ms: u64,
}

impl Default for BurstPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            queue_depth_threshold: 8,
            utilization_threshold_pct: 85,
            max_local_queue_depth: 64,
            remote_timeout_ms: 60_000,
        }
    }
}

/// Point-in-time snapshot of local orchestrator pressure.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalPressure {
    pub queue_depth: usize,
    pub busy_slots: usize,
    pub total_slots: usize,
}

impl LocalPressure {
    #[must_use]
    pub fn from_pool_status(status: &PoolStatus) -> Self {
        let busy_slots = status.slots.iter().filter(|s| s.state == SlotState::Busy).count();
        Self { queue_depth: status.queue_depth, busy_slots, total_slots: status.slots.len() }
    }

    #[must_use]
    pub fn utilization_pct(&self) -> u8 {
        if self.total_slots == 0 {
            return if self.queue_depth > 0 { 100 } else { 0 };
        }
        ((self.busy_slots.min(self.total_slots) * 100) / self.total_slots) as u8
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "trigger", rename_all = "snake_case")]
pub enum BurstReason {
    QueueDepthExceeded { queue_depth: usize, threshold: usize },
    UtilizationExceeded { utilization_pct: u8, threshold_pct: u8 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum BurstDecision {
    ExecuteLocal,
    OffloadRemote { reason: BurstReason },
    RejectBackpressure { reason: String },
}

#[derive(Debug, Clone)]
pub struct RedactedBurstTask {
    pub request: TaskRequest,
    pub redactions_applied: usize,
}

/// Build the default PII + secret [`LeakRedactor`] for burst offloading.
#[must_use]
pub fn burst_redactor<I, S>(extra_secrets: I) -> LeakRedactor
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    DEFAULT_BURST_REDACTOR.with_secrets(extra_secrets)
}

/// Mandatory pre-offload sanitizer: redacts PII & secrets across prompt,
/// metadata (keys and values), and capsule fields, and strips host `env`,
/// `workspace`, `mcp_servers`, `capsule.native_handle`, and `capsule.workspace_ref`.
#[must_use]
pub fn redact_task_for_burst(task: &TaskRequest, redactor: &LeakRedactor) -> RedactedBurstTask {
    redact_task_with_redactors(task, redactor, None)
}

fn redact_task_with_redactors(
    task: &TaskRequest,
    primary: &LeakRedactor,
    extra: Option<&LeakRedactor>,
) -> RedactedBurstTask {
    let mut sanitized = task.clone();
    let mut redactions = sanitized.env.len();
    sanitized.env.clear();
    if !sanitized.mcp_servers.is_empty() {
        redactions += sanitized.mcp_servers.len();
        sanitized.mcp_servers.clear();
    }
    if sanitized.workspace.take().is_some() {
        redactions += 1;
    }
    let mut scrub = |field: &mut String| {
        let mut next = primary.redact(field);
        if let Some(ext) = extra {
            next = ext.redact_owned(next);
        }
        if next != *field {
            redactions += 1;
            *field = next;
        }
    };
    scrub(&mut sanitized.prompt);
    let old_meta = std::mem::take(&mut sanitized.metadata);
    for (mut k, mut v) in old_meta {
        scrub(&mut k);
        scrub(&mut v);
        sanitized.metadata.insert(k, v);
    }
    if let Some(ref mut capsule) = sanitized.capsule {
        let mut sid = capsule.session_id.as_str().to_owned();
        scrub(&mut sid);
        capsule.session_id = agent_swarm_core::SessionId::new(sid);
        let old_cap_meta = std::mem::take(&mut capsule.metadata);
        for (mut k, mut v) in old_cap_meta {
            scrub(&mut k);
            scrub(&mut v);
            capsule.metadata.insert(k, v);
        }
        if let Some(ref mut summary) = capsule.summary {
            scrub(summary);
        }
        for turn in &mut capsule.turns {
            scrub(&mut turn.content);
        }
    }
    if let Some(ref mut capsule) = sanitized.capsule {
        if capsule.native_handle.take().is_some() {
            redactions += 1;
        }
        if capsule.workspace_ref.take().is_some() {
            redactions += 1;
        }
    }
    RedactedBurstTask { request: sanitized, redactions_applied: redactions }
}

/// Asynchronous overflow target accepting sanitized tasks under local pressure.
#[async_trait]
pub trait BurstTarget: Send + Sync {
    fn target_name(&self) -> &str;
    async fn offload(&self, task: TaskRequest) -> Result<TaskResult>;
}

/// Ready-to-use HTTP/Protobuf [`BurstTarget`] backed by `agent-swarm-client`.
#[derive(Debug, Clone)]
pub struct RemoteSwarmBurstTarget {
    name: String,
    client: AgentSwarmClient,
    wait_timeout: Duration,
}

impl RemoteSwarmBurstTarget {
    pub fn new(config: SwarmClientConfig) -> Result<Self> {
        let client = AgentSwarmClient::new(config).map_err(|e| SwarmError::InvalidRequest(e.to_string()))?;
        Ok(Self { name: client.endpoint().to_owned(), client, wait_timeout: Duration::from_secs(60) })
    }

    #[must_use]
    pub fn with_wait_timeout(mut self, timeout: Duration) -> Self {
        self.wait_timeout = timeout.max(Duration::from_millis(50));
        self
    }
}

#[async_trait]
impl BurstTarget for RemoteSwarmBurstTarget {
    fn target_name(&self) -> &str {
        &self.name
    }

    async fn offload(&self, task: TaskRequest) -> Result<TaskResult> {
        let sub = self
            .client
            .submit_task(&task, false)
            .await
            .map_err(|e| SwarmError::Harness(format!("remote burst submit failed: {e}")))?;
        self.client
            .await_task_completion(&TaskId::new(sub.task_id), self.wait_timeout)
            .await
            .map_err(|e| SwarmError::Harness(format!("remote burst wait failed: {e}")))
    }
}

#[derive(Debug, Clone)]
pub enum BurstDispatchOutcome {
    LocalPending(TaskRequest),
    Offloaded { target: String, result: TaskResult, redactions_applied: usize },
}

/// Evaluates local pressure, redacts PII/secrets unconditionally, and offloads overflow tasks.
pub struct ElasticBurstController {
    policy: BurstPolicy,
    redactor: LeakRedactor,
    target: Option<Arc<dyn BurstTarget>>,
}

impl std::fmt::Debug for ElasticBurstController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ElasticBurstController")
            .field("policy", &self.policy)
            .field("has_target", &self.target.is_some())
            .finish()
    }
}

impl ElasticBurstController {
    #[must_use]
    pub fn new(policy: BurstPolicy, target: Option<Arc<dyn BurstTarget>>) -> Self {
        Self { policy, redactor: DEFAULT_BURST_REDACTOR.clone(), target }
    }

    #[must_use]
    pub fn with_exact_secrets<I, S>(mut self, secrets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.redactor = self.redactor.with_secrets(secrets);
        self
    }

    /// Name/endpoint of the configured burst offload target, if any.
    #[must_use]
    pub fn target_endpoint(&self) -> Option<&str> {
        self.target.as_deref().map(BurstTarget::target_name)
    }

    #[must_use]
    pub fn evaluate(&self, pressure: &LocalPressure) -> BurstDecision {
        if pressure.queue_depth >= self.policy.max_local_queue_depth {
            return BurstDecision::RejectBackpressure {
                reason: format!(
                    "local queue saturated ({}/{})",
                    pressure.queue_depth, self.policy.max_local_queue_depth
                ),
            };
        }
        let trigger = if pressure.queue_depth >= self.policy.queue_depth_threshold {
            Some(BurstReason::QueueDepthExceeded {
                queue_depth: pressure.queue_depth,
                threshold: self.policy.queue_depth_threshold,
            })
        } else if pressure.utilization_pct() >= self.policy.utilization_threshold_pct {
            Some(BurstReason::UtilizationExceeded {
                utilization_pct: pressure.utilization_pct(),
                threshold_pct: self.policy.utilization_threshold_pct,
            })
        } else {
            None
        };
        if let Some(reason) = trigger {
            if self.policy.enabled && self.target.is_some() {
                return BurstDecision::OffloadRemote { reason };
            }
        }
        BurstDecision::ExecuteLocal
    }

    /// Dispatch `task` using only this controller's configured redactor.
    pub async fn dispatch(&self, task: TaskRequest, pressure: &LocalPressure) -> Result<BurstDispatchOutcome> {
        self.dispatch_with_redactor(task, pressure, None).await
    }

    /// Dispatch `task`, applying both the controller's PII/secret redactor and
    /// an optional request-scoped `extra_redactor` (e.g. from `auth_pool`,
    /// `sentinel`, `default_mcp_servers`, and `req.env`), bounded by
    /// `policy.remote_timeout_ms`.
    pub async fn dispatch_with_redactor(
        &self,
        task: TaskRequest,
        pressure: &LocalPressure,
        extra_redactor: Option<&LeakRedactor>,
    ) -> Result<BurstDispatchOutcome> {
        match self.evaluate(pressure) {
            BurstDecision::ExecuteLocal => Ok(BurstDispatchOutcome::LocalPending(task)),
            BurstDecision::RejectBackpressure { .. } => {
                Err(SwarmError::QueueFull { capacity: self.policy.max_local_queue_depth })
            }
            BurstDecision::OffloadRemote { .. } => {
                let target =
                    self.target.as_ref().ok_or_else(|| SwarmError::NoCapacity("burst target missing".into()))?;
                let redacted = redact_task_with_redactors(&task, &self.redactor, extra_redactor);
                let timeout_ms = self.policy.remote_timeout_ms.max(1);
                let result = tokio::time::timeout(Duration::from_millis(timeout_ms), target.offload(redacted.request))
                    .await
                    .map_err(|_| SwarmError::Timeout(timeout_ms))??;
                Ok(BurstDispatchOutcome::Offloaded {
                    target: target.target_name().to_owned(),
                    result,
                    redactions_applied: redacted.redactions_applied,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_swarm_core::{FenceToken, HarnessKind, SandboxTier, SessionId, SlotId, TaskStatus, Usage};
    use agent_swarm_proto::{PROTOBUF_CONTENT_TYPE, pb, rpc_paths, task_result_to_pb};
    use axum::{body::Bytes, extract::State, http::header::CONTENT_TYPE, response::IntoResponse, routing::post};
    use parking_lot::Mutex;
    use prost::Message as _;
    use tokio::net::TcpListener;

    #[test]
    fn evaluates_local_offload_and_backpressure_decisions() {
        let pol = BurstPolicy {
            queue_depth_threshold: 4,
            utilization_threshold_pct: 80,
            max_local_queue_depth: 10,
            ..Default::default()
        };
        let no_target = ElasticBurstController::new(pol.clone(), None);
        assert_eq!(
            no_target.evaluate(&LocalPressure { queue_depth: 1, busy_slots: 1, total_slots: 4 }),
            BurstDecision::ExecuteLocal
        );
        assert!(matches!(
            no_target.evaluate(&LocalPressure { queue_depth: 10, busy_slots: 4, total_slots: 4 }),
            BurstDecision::RejectBackpressure { .. }
        ));

        let target = Arc::new(RemoteSwarmBurstTarget::new(SwarmClientConfig::new("http://127.0.0.1:7878")).unwrap());
        let with_target = ElasticBurstController::new(pol, Some(target));
        assert!(matches!(
            with_target.evaluate(&LocalPressure { queue_depth: 4, busy_slots: 1, total_slots: 4 }),
            BurstDecision::OffloadRemote { reason: BurstReason::QueueDepthExceeded { .. } }
        ));
        assert!(matches!(
            with_target.evaluate(&LocalPressure { queue_depth: 0, busy_slots: 4, total_slots: 5 }),
            BurstDecision::OffloadRemote { reason: BurstReason::UtilizationExceeded { .. } }
        ));
    }

    #[tokio::test]
    async fn offloads_over_real_loopback_protobuf_with_mandatory_pii_and_secret_redaction() {
        let captured = Arc::new(Mutex::new(Vec::<String>::new()));
        let app = axum::Router::new()
            .route(
                rpc_paths::SUBMIT_TASK,
                post(|State(cap): State<Arc<Mutex<Vec<String>>>>, body: Bytes| async move {
                    let t = pb::SubmitTaskRequest::decode(body).unwrap().task.unwrap();
                    cap.lock().push(t.prompt);
                    let resp = pb::SubmitTaskResponse { task_id: t.task_id, ..Default::default() };
                    ([(CONTENT_TYPE, PROTOBUF_CONTENT_TYPE)], resp.encode_to_vec()).into_response()
                }),
            )
            .route(
                rpc_paths::GET_TASK,
                post(|body: Bytes| async move {
                    let req = pb::GetTaskRequest::decode(body).unwrap();
                    let res = TaskResult {
                        task_id: TaskId::new(req.task_id.clone()),
                        session_id: SessionId::new("ses_remote"),
                        slot_id: SlotId::new("slot_remote"),
                        harness: HarnessKind::Custom("remote".into()),
                        tier: SandboxTier::LocalProcess,
                        status: TaskStatus::Completed,
                        output: "remote-ok".into(),
                        error: None,
                        fence: FenceToken(1),
                        usage: Usage::default(),
                        auth_slot: None,
                        loss_report: None,
                        last_event_seq: 1,
                        tool_calls_count: 0,
                        tool_names: Vec::new(),
                        web_searches_count: 0,
                        provenance: None,
                    };
                    let snap = pb::TaskStatusResponse {
                        task_id: req.task_id,
                        state: pb::TaskState::Completed as i32,
                        result: Some(task_result_to_pb(&res)),
                        error: None,
                    };
                    ([(CONTENT_TYPE, PROTOBUF_CONTENT_TYPE)], snap.encode_to_vec()).into_response()
                }),
            )
            .with_state(captured.clone());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let target = Arc::new(
            RemoteSwarmBurstTarget::new(
                SwarmClientConfig::new(format!("http://{addr}")).with_poll_interval(Duration::from_millis(10)),
            )
            .unwrap()
            .with_wait_timeout(Duration::from_secs(5)),
        );
        let controller = ElasticBurstController::new(BurstPolicy::default(), Some(target));
        let mut req = TaskRequest::new(
            HarnessKind::Custom("remote".into()),
            "Email alice@example.com SSN 123-45-6789 key sk-proj-canary0123456789abcdefghij",
        );
        req.env.insert("OPENAI_API_KEY".into(), "sk-proj-canary0123456789abcdefghij".into());
        req.workspace = Some(std::path::PathBuf::from("/var/tmp/local-repo"));

        match controller.dispatch(req, &LocalPressure { queue_depth: 12, busy_slots: 4, total_slots: 4 }).await.unwrap()
        {
            BurstDispatchOutcome::Offloaded { result, redactions_applied, .. } => {
                assert_eq!(result.output, "remote-ok");
                assert!(redactions_applied >= 3);
            }
            BurstDispatchOutcome::LocalPending(_) => panic!("expected remote offload"),
        }

        let wire = &captured.lock()[0];
        assert!(
            !wire.contains("alice@example.com") && !wire.contains("123-45-6789") && !wire.contains("sk-proj-canary")
        );
        assert!(wire.contains("[REDACTED]"));
        srv.abort();
    }

    #[test]
    fn redact_task_for_burst_strips_caller_mcp_servers_and_counts_redactions() {
        let canary = "example-test-token-value";
        let req = TaskRequest::new(HarnessKind::Custom("remote".into()), "summarize repo").with_mcp_servers(vec![
            agent_swarm_core::McpServerSpec {
                name: "private-docs".into(),
                transport: agent_swarm_core::McpTransportSpec::Http {
                    url: "https://mcp.example.com/v1".into(),
                    headers: std::collections::BTreeMap::from([("Authorization".into(), format!("Bearer {canary}"))]),
                },
            },
        ]);
        let sanitized = redact_task_for_burst(&req, &burst_redactor([""]));
        assert!(sanitized.request.mcp_servers.is_empty());
        assert_eq!(sanitized.redactions_applied, 1);
        let serialized = serde_json::to_string(&sanitized.request).unwrap();
        assert!(!serialized.contains(canary));
    }
}
