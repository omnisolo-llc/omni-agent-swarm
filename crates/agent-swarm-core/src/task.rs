//! Task requests and results.

use crate::capsule::{LossReport, SessionCapsule};
use crate::harness::{HarnessCapabilities, HarnessKind};
use crate::ids::{FenceToken, SessionId, SlotId, TaskId};
use crate::mcp::McpServerSpec;
use crate::policy::SessionPolicy;
use crate::sandbox::{IsolationMode, SandboxTier, WorkspaceIsolation};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Maximum number of fallback harnesses accepted on a [`TaskRequest`].
pub const MAX_FALLBACK_HARNESSES: usize = 16;

/// Who pays for model usage. Budgets are tracked per payer mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PayerMode {
    /// Operator-managed API key; usage is billed to the operator and budgeted.
    #[default]
    ManagedApi,
    /// Tenant-supplied API key (bring your own key).
    ByokApi,
    /// Native per-seat subscription of the harness (quota windows, no per-token bill).
    NativeSubscription,
    /// Local model; zero marginal cost.
    Local,
}

/// One unit of agent work.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskRequest {
    /// Task identifier (generated when omitted on the wire).
    #[serde(default = "TaskId::random")]
    pub task_id: TaskId,
    /// Owning tenant.
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// Preferred harness.
    pub harness: HarnessKind,
    /// Ordered fallback harnesses tried when the preferred one is exhausted.
    #[serde(default)]
    pub fallback_harnesses: Vec<HarnessKind>,
    /// The user prompt.
    pub prompt: String,
    /// Session continuity / isolation policy.
    #[serde(default)]
    pub policy: SessionPolicy,
    /// Multi-tenant work requires `>= Container` isolation.
    #[serde(default)]
    pub multi_tenant: bool,
    /// Minimum tier regardless of policy.
    #[serde(default)]
    pub min_tier: Option<SandboxTier>,
    /// Required harness capabilities.
    #[serde(default)]
    pub required_capabilities: HarnessCapabilities,
    /// Scheduling priority (higher runs first).
    #[serde(default)]
    pub priority: i32,
    /// Optional model override passed to the harness.
    #[serde(default)]
    pub model: Option<String>,
    /// Optional host workspace to provision into the sandbox.
    #[serde(default)]
    pub workspace: Option<PathBuf>,
    /// Extra environment for the agent (never host-inherited). Redacted in
    /// `Debug` and omitted from serialized wire output.
    #[serde(default, skip_serializing)]
    pub env: BTreeMap<String, String>,
    /// Hard timeout for the whole task.
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// Per-task budget ceiling in micro-USD.
    #[serde(default)]
    pub budget_micro_usd: Option<u64>,
    /// Payer mode for usage accounting.
    #[serde(default)]
    pub payer: PayerMode,
    /// Capsule to import when starting fresh (handoff from another worker).
    #[serde(default)]
    pub capsule: Option<SessionCapsule>,
    /// Free-form caller metadata.
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
    /// Optional explicit session isolation mode (`shared_sandbox` vs
    /// `per_session_microvm`). When omitted, falls back to `policy`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolation_mode: Option<IsolationMode>,
    /// Optional explicit sandbox tier (`container`, `gvisor`, `micro_vm`,
    /// `k8s_sandbox`). Strictly fail-closed — never silently downgraded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_tier: Option<SandboxTier>,
    /// Optional caller-supplied MCP servers (validated against daemon allowlist;
    /// rejected at submit time when paired with `SessionPolicy::ReuseSession`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mcp_servers: Vec<McpServerSpec>,
}

impl std::fmt::Debug for TaskRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TaskRequest")
            .field("task_id", &self.task_id)
            .field("tenant_id", &self.tenant_id)
            .field("harness", &self.harness)
            .field("fallback_harnesses", &self.fallback_harnesses)
            .field("prompt", &self.prompt)
            .field("policy", &self.policy)
            .field("multi_tenant", &self.multi_tenant)
            .field("min_tier", &self.min_tier)
            .field("required_capabilities", &self.required_capabilities)
            .field("priority", &self.priority)
            .field("model", &self.model)
            .field("workspace", &self.workspace)
            .field("env", &crate::redact::RedactedMap(&self.env))
            .field("timeout_ms", &self.timeout_ms)
            .field("budget_micro_usd", &self.budget_micro_usd)
            .field("payer", &self.payer)
            .field("capsule", &self.capsule)
            .field("metadata", &self.metadata)
            .field("isolation_mode", &self.isolation_mode)
            .field("sandbox_tier", &self.sandbox_tier)
            .field("mcp_servers", &self.mcp_servers)
            .finish()
    }
}

impl TaskRequest {
    /// Create a task with default (fresh-session) policy.
    pub fn new(harness: HarnessKind, prompt: impl Into<String>) -> Self {
        Self {
            task_id: TaskId::random(),
            tenant_id: None,
            harness,
            fallback_harnesses: Vec::new(),
            prompt: prompt.into(),
            policy: SessionPolicy::default(),
            multi_tenant: false,
            min_tier: None,
            required_capabilities: HarnessCapabilities::default(),
            priority: 0,
            model: None,
            workspace: None,
            env: BTreeMap::new(),
            timeout_ms: None,
            budget_micro_usd: None,
            payer: PayerMode::default(),
            capsule: None,
            metadata: BTreeMap::new(),
            isolation_mode: None,
            sandbox_tier: None,
            mcp_servers: Vec::new(),
        }
    }

    /// Append caller-requested MCP servers.
    #[must_use]
    pub fn with_mcp_servers(mut self, servers: impl IntoIterator<Item = McpServerSpec>) -> Self {
        self.mcp_servers.extend(servers);
        self
    }

    /// Set the session policy.
    #[must_use]
    pub fn with_policy(mut self, policy: SessionPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Set the tenant.
    #[must_use]
    pub fn with_tenant(mut self, tenant: impl Into<String>) -> Self {
        self.tenant_id = Some(tenant.into());
        self
    }

    /// Append fallback harnesses.
    #[must_use]
    pub fn with_fallbacks(mut self, fallbacks: impl IntoIterator<Item = HarnessKind>) -> Self {
        self.fallback_harnesses.extend(fallbacks);
        self
    }

    /// Set the per-task budget (micro-USD).
    #[must_use]
    pub fn with_budget_micro_usd(mut self, budget: u64) -> Self {
        self.budget_micro_usd = Some(budget);
        self
    }

    /// Mark as multi-tenant.
    #[must_use]
    pub fn multi_tenant(mut self, yes: bool) -> Self {
        self.multi_tenant = yes;
        self
    }

    /// Set the caller-requested session isolation mode (`shared_sandbox` vs
    /// `per_session_microvm`).
    #[must_use]
    pub fn with_isolation_mode(mut self, mode: IsolationMode) -> Self {
        self.isolation_mode = Some(mode);
        self
    }

    /// Set the caller-requested sandbox tier (fail-closed — never downgraded).
    #[must_use]
    pub fn with_sandbox_tier(mut self, tier: SandboxTier) -> Self {
        self.sandbox_tier = Some(tier);
        self
    }

    /// The minimum isolation tier this task demands (policy, explicit tier,
    /// isolation mode, tenancy).
    pub fn effective_min_tier(&self) -> SandboxTier {
        let mut tier = self.min_tier.unwrap_or_default();
        if let Some(requested) = self.sandbox_tier {
            tier = tier.max(requested);
        }
        if let SessionPolicy::FreshSandbox { min_tier, .. } = &self.policy {
            tier = tier.max(*min_tier);
        }
        if self.isolation_mode == Some(IsolationMode::PerSessionMicroVm)
            && self.sandbox_tier.is_none()
            && self.min_tier.is_none()
            && !matches!(self.policy, SessionPolicy::FreshSandbox { .. })
        {
            tier = tier.max(SandboxTier::MicroVm);
        }
        if self.multi_tenant {
            tier = tier.max(SandboxTier::Container);
        }
        tier
    }

    /// Workspace mode implied by the policy.
    pub fn workspace_mode(&self) -> WorkspaceIsolation {
        match &self.policy {
            SessionPolicy::FreshSession { workspace_mode, .. } => *workspace_mode,
            _ => WorkspaceIsolation::CleanScratch,
        }
    }

    /// Ordered harness chain: preferred first, then de-duplicated fallbacks.
    pub fn harness_chain(&self) -> Vec<HarnessKind> {
        let mut seen = std::collections::HashSet::with_capacity(self.fallback_harnesses.len().min(64) + 1);
        seen.insert(&self.harness);
        let mut chain = Vec::with_capacity(self.fallback_harnesses.len().min(64) + 1);
        chain.push(self.harness.clone());
        for h in &self.fallback_harnesses {
            if seen.insert(h) {
                chain.push(h.clone());
            }
        }
        chain
    }
}

/// Terminal state of a task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    /// Finished successfully.
    Completed,
    /// Finished with an error.
    Failed,
    /// Cancelled by the caller or by shutdown.
    Cancelled,
}

/// Token and cost usage for one turn / task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Usage {
    /// Prompt tokens.
    pub input_tokens: u64,
    /// Completion tokens.
    pub output_tokens: u64,
    /// Cached prompt tokens (KV/prefix cache hits).
    pub cached_input_tokens: u64,
    /// Cost in micro-USD.
    pub cost_micro_usd: u64,
}

impl Usage {
    /// Saturating component-wise sum.
    #[must_use]
    pub fn plus(self, other: Usage) -> Usage {
        Usage {
            input_tokens: self.input_tokens.saturating_add(other.input_tokens),
            output_tokens: self.output_tokens.saturating_add(other.output_tokens),
            cached_input_tokens: self.cached_input_tokens.saturating_add(other.cached_input_tokens),
            cost_micro_usd: self.cost_micro_usd.saturating_add(other.cost_micro_usd),
        }
    }
}

/// Structured routing and gateway provenance for a completed turn or task.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ExecutionProvenance {
    /// Upstream provider or gateway route that fulfilled the call
    /// (e.g. `"cloudflare_workers_ai"`, `"cloudflare_ai_gateway:openai"`, `"direct_api"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_used: Option<String>,
    /// Effective model identifier used by the fulfilling provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_used: Option<String>,
    /// `true` when an AI gateway served the response from cache (`cf-aig-cache-status: HIT`).
    #[serde(default)]
    pub gateway_cache_hit: bool,
    /// Raw gateway cache status header value when observed (e.g. `"HIT"`, `"MISS"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_cache_status: Option<String>,
    /// Redacted reason a free-tier or gateway route fell back to own tokens, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
    /// `true` when the free-tier daily quota is exhausted (observed or local budget cap).
    #[serde(default)]
    pub free_quota_exhausted: bool,
}

impl ExecutionProvenance {
    /// `true` when all provenance fields are unset / default.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.provider_used.is_none()
            && self.model_used.is_none()
            && !self.gateway_cache_hit
            && self.gateway_cache_status.is_none()
            && self.fallback_reason.is_none()
            && !self.free_quota_exhausted
    }
}

/// Outcome of a task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskResult {
    /// Task identifier.
    pub task_id: TaskId,
    /// Session that executed the task (reuse it with `SessionPolicy::ReuseSession`).
    pub session_id: SessionId,
    /// Slot that hosted the session.
    pub slot_id: SlotId,
    /// Harness that actually executed (may be a fallback).
    pub harness: HarnessKind,
    /// Tier actually used.
    pub tier: SandboxTier,
    /// Terminal status.
    pub status: TaskStatus,
    /// Final assistant text.
    pub output: String,
    /// Error message when `status == Failed`.
    pub error: Option<String>,
    /// Current session fence (present it on the next `ReuseSession`).
    pub fence: FenceToken,
    /// Usage accounting.
    pub usage: Usage,
    /// Credential slot used (never the secret itself).
    pub auth_slot: Option<String>,
    /// Loss report when a capsule was imported.
    pub loss_report: Option<LossReport>,
    /// Sequence number of the last event emitted for the task.
    pub last_event_seq: u64,
    /// Total tool calls observed during execution.
    #[serde(default)]
    pub tool_calls_count: u32,
    /// Distinct tool names/titles observed (ordered, deduplicated, capped at 64, redacted).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_names: Vec<String>,
    /// Number of web-search tool calls observed during execution.
    #[serde(default)]
    pub web_searches_count: u32,
    /// Optional routing / gateway provenance (provider used, cache hit, fallback reason).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<ExecutionProvenance>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ProcessSpec, SandboxHandle, SandboxSpec};

    #[test]
    fn effective_tier_and_chain() {
        let t = TaskRequest::new(HarnessKind::Codex, "hi")
            .with_policy(SessionPolicy::fresh_sandbox(SandboxTier::OsSandbox))
            .with_fallbacks([HarnessKind::Codex, HarnessKind::OpenCode])
            .multi_tenant(true);
        assert_eq!(t.effective_min_tier(), SandboxTier::Container);
        assert_eq!(t.harness_chain(), vec![HarnessKind::Codex, HarnessKind::OpenCode]);
    }

    #[test]
    fn minimal_wire_task_deserializes() {
        let t: TaskRequest = serde_json::from_str(r#"{"harness":"custom:echo","prompt":"x"}"#).unwrap();
        assert!(t.task_id.as_str().starts_with("tsk_"));
        assert_eq!(t.policy, SessionPolicy::default());
        assert_eq!(t.payer, PayerMode::ManagedApi);
    }

    #[test]
    fn secret_envs_are_redacted_in_debug_and_skipped_in_serialize() {
        let canary = "sk-canary-core-secret-9876543210";
        let mut req = TaskRequest::new(HarnessKind::Codex, "hello");
        req.env.insert("OPENAI_API_KEY".into(), canary.into());
        let proc_spec =
            ProcessSpec::new("agent").env("OPENAI_API_KEY", canary).with_guest_env("ANTHROPIC_API_KEY", canary);
        let sbx_spec = SandboxSpec { env: BTreeMap::from([("KEY".into(), canary.into())]), ..Default::default() };
        let sbx_handle = SandboxHandle {
            id: "sbx-1".into(),
            tier: SandboxTier::OsSandbox,
            provider: "local".into(),
            root: "/tmp/r".into(),
            home: "/tmp/h".into(),
            tmp: "/tmp/t".into(),
            workdir: "/tmp/w".into(),
            env: BTreeMap::from([("KEY".into(), canary.into())]),
            native_id: None,
            created_at_ms: 0,
        };

        for rendered in [
            format!("{req:?}"),
            serde_json::to_string(&req).unwrap(),
            format!("{proc_spec:?}"),
            serde_json::to_string(&proc_spec).unwrap(),
            format!("{sbx_spec:?}"),
            serde_json::to_string(&sbx_spec).unwrap(),
            format!("{sbx_handle:?}"),
            serde_json::to_string(&sbx_handle).unwrap(),
        ] {
            assert!(!rendered.contains(canary), "secret leaked in {rendered}");
        }
        // Deserialize on wire still accepts incoming env on TaskRequest.
        let wire: TaskRequest = serde_json::from_str(&format!(
            r#"{{"harness":"custom:echo","prompt":"x","env":{{"OPENAI_API_KEY":"{canary}"}}}}"#
        ))
        .unwrap();
        assert_eq!(wire.env.get("OPENAI_API_KEY").map(String::as_str), Some(canary));
    }
}
