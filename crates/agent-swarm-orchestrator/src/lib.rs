//! # agent-swarm-orchestrator
//!
//! [`SwarmOrchestrator`] combines:
//!
//! * [`warm_pool::WarmPoolManager`] — min/max warm sandbox slots per
//!   `(harness, tier)`, LRU eviction, deterministic slot reset, drain.
//! * [`router::SessionPolicyRouter`] — exact caller-controlled
//!   `ReuseSession` / `FreshSession` / `FreshSandbox` semantics.
//! * [`queue::PriorityQueue`] — bounded priority queue with backpressure and
//!   cancellation of queued work.
//! * Quota-aware load balancing: sticky session -> capability/tier filter ->
//!   quota-eligible credential slot + KV-prefix affinity -> least-loaded warm
//!   slot -> queue, with ordered cross-harness fallback.
//! * [`lifecycle`] — recovery guards, zero-loss failover, silent overload
//!   retry, stall detection, warm-cache compaction, keep-alive and rollover.

pub mod burst;
pub mod concurrency;
pub mod config;
pub mod dag_runner;
pub mod hitl_broker;
pub mod lifecycle;
pub mod mcp_bridge;
pub mod mcp_proxy;
pub mod orchestrator;
mod orchestrator_helpers;
pub mod policy_enforcer;
pub mod queue;
pub mod retry;
pub mod router;
pub mod session_coordinator;
mod slot_guards;
pub mod state_store;
pub mod task;
pub mod tiered_mode;
pub mod warm_pool;
pub mod worktree_provisioner;

pub use burst::{
    BurstDecision, BurstDispatchOutcome, BurstPolicy, BurstReason, BurstTarget, ElasticBurstController, LocalPressure,
    RedactedBurstTask, RemoteSwarmBurstTarget, burst_redactor, redact_task_for_burst,
};
pub use concurrency::{AdaptiveConcurrencyLimiter, AdaptivePermit, probe_linux_memory_pressure_pct};
pub use config::{OrchestratorConfig, OrchestratorSentinelConfig, WarmPoolSpec};
pub use dag_runner::{CoordinatorWakeEvent, DagRunner, DeliberationSnapshot};
pub use hitl_broker::{HitlBroker, PendingPermissionView, PermissionResolution, QueuedSessionMessage};
pub use lifecycle::{
    CompactionDecision, CompactionInput, CompactionPlanner, DEFAULT_FAILOVER_SAFETY_MARGIN_TOKENS,
    DEFAULT_MIN_RETRY_COOLDOWN_MS, FailoverRefusal, FailoverTarget, FailoverTargetRejection, KeepAliveDecision,
    KeepAliveInput, KeepAlivePauseReason, KeepAlivePolicy, MIN_RECOVERY_TARGET_QUOTA_PCT, OverloadRetryDecision,
    OverloadRetryPolicy, RecoveryGuardContext, RecoveryGuardRefusal, RolloverDecision, RolloverPolicy, RolloverTrigger,
    SessionRolloverHandoff, StallDetector, StallStatus, ZeroLossFailoverPlan, build_session_rollover_handoff,
    check_recovery_guards, plan_zero_loss_failover,
};
pub use mcp_bridge::{
    BUILTIN_SWARM_MCP_NAME, BuiltinMcpToolHandler, FenceValidator, SessionMcpScope, SwarmMcpBridge, WorkerSubmitter,
};
pub use mcp_proxy::{MAX_MCP_REQUEST_BYTES, MAX_MCP_RESPONSE_BYTES, MCP_UPSTREAM_TIMEOUT, McpProxyHub, McpRouteGuard};
pub use orchestrator::{MaintenanceReport, PoolStatus, QuotaStatusView, SwarmOrchestrator, SwarmOrchestratorBuilder};
pub use policy_enforcer::PolicyEnforcer;
pub use queue::PriorityQueue;
pub use retry::{
    DEFAULT_TASK_MAX_RETRIES, DEFAULT_TASK_RETRY_BASE_DELAY_MS, DEFAULT_TASK_RETRY_MAX_DELAY_MS,
    DEFAULT_TASK_RETRY_MIN_REMAINING_MS, DEFAULT_TASK_RETRY_TOTAL_BUDGET_MS, RecoverableVerdict, TaskRetryDecision,
    TaskRetryPolicy, classify_recoverable_error, task_jitter_seed,
};
pub use router::{RouteDecision, SessionLookup, SessionPolicyRouter};
pub use session_coordinator::{AbandonDispatchOutcome, DispatchRegistration, ReleaseSlotOutcome, SessionCoordinator};
pub use state_store::{
    DecisionGateRecord, FederatedDispatchRecord, OrchestratorStateStore, PersistedAuthCooldownRow,
    PersistedDispatchRow, PersistedSessionRow, PersistedTaskRow, RemoteDispatchAttachmentRecord, RunRecord,
    StartupReconciliationReport,
};
pub use task::{TaskHandle, TaskSnapshot, TaskState};
pub use tiered_mode::{
    OrchestratorModeConfig, OrchestratorPipelinePlan, QuotaLifecycleDriver, QuotaProbeExecutor, RoleTierRule,
    StageAssignment, TieredTaskDispatcher, WorkflowRole,
};
pub use warm_pool::{SlotSnapshot, SlotState, WarmPoolManager};
pub use worktree_provisioner::WorktreeProvisioner;
