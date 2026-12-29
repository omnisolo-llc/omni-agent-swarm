//! # agent-swarm-core
//!
//! Vendor-neutral, dependency-light core types shared by every `agent-swarm`
//! crate and mirrored by the canonical Protobuf contract at
//! `proto/agent_swarm/v1/swarm.proto`.
//!
//! * [`TaskRequest`] / [`TaskResult`] — a unit of agent work and its outcome.
//! * [`SessionPolicy`] — caller-controlled choice between reusing a live
//!   session, starting a fresh session (optionally in a reset warm sandbox),
//!   or demanding a dedicated fresh sandbox.
//! * [`SessionCapsule`] + [`LossReport`] — portable cross-worker /
//!   cross-harness session handoff.
//! * [`SwarmEvent`] — monotonically sequenced streaming frames.
//! * [`FenceToken`] — monotonic fencing for session ownership.
//! * [`SwarmError`] — typed, fail-closed errors with stable wire codes.
//! * [`PermissionGate`] — digest-bound, human-only permission approvals plus
//!   attention states and priority inbox primitives.

pub mod capsule;
pub mod checkpoint;
pub mod cockpit;
pub mod dispatch_lifecycle;
pub mod error;
pub mod event;
pub mod harness;
pub mod hygiene;
pub mod ids;
pub mod lifecycle;
pub mod mcp;
pub mod policy;
pub mod process;
pub mod redact;
pub mod sandbox;
pub mod ssrf;
pub mod task;
pub mod time;
pub mod trajectory;
pub mod worktree;
pub mod worktree_batch;

pub use capsule::{CapsuleTurn, ImportMode, LossReport, SessionCapsule, TurnRole};
pub use checkpoint::{
    CheckpointError, CheckpointState, DEFAULT_MAX_LINEAGE_DEPTH, ForkOptions, ForkPlan, MAX_SESSION_ID_LEN,
    SessionCheckpoint, SessionCheckpointStore, plan_fork_checkpoint, trace_ancestry, validate_session_id,
};
pub use cockpit::{
    ApprovalActor, CommandPatternError, PendingPermissionRequest, PermissionApproval, PermissionDenial, PermissionGate,
    PermissionGateError, PermissionGrant, PermissionScope, PriorityInboxCategory, PriorityInboxItem,
    QueuedMessageDelivery, SessionAttentionState, canonical_tool_input_digest, canonical_tool_input_json,
    command_matches_pattern, is_dangerous_command_pattern, rank_priority_inbox, should_deliver_queued_message,
    synthesize_command_pattern,
};
pub use dispatch_lifecycle::{
    CircuitBreakerDecision, DEFAULT_CIRCUIT_BREAKER_FAILURES, DEFAULT_MAX_NESTED_SPAWN_DEPTH, DispatchOutcome,
    DispatchSafetyError, DispatchSafetyState, LivenessProof, SlotLifecyclePhase, check_nested_spawn_depth,
};
pub use error::{Result, SwarmError};
pub use event::{EventSequencer, SwarmEvent, SwarmEventKind};
pub use harness::{HarnessCapabilities, HarnessKind};
pub use hygiene::{
    DEFAULT_HARNESS_PREFIXES, DEFAULT_NON_SESSION_STEMS, is_non_session_config_id,
    is_non_session_config_id_with_extras, is_non_session_config_stem, is_non_session_config_stem_with_extra,
};
pub use ids::{
    FenceCounter, FenceToken, MAX_SAFE_ID_LEN, SessionId, SlotId, TaskId, normalize_tenant_id, validate_identifier,
    validate_tenant_id,
};
pub use lifecycle::{
    AutoMemoryScribeConfig, AutoMemoryScribeState, CompactionSavingsLog, DEFAULT_STALL_THRESHOLD_MINUTES,
    ExtractedMemoryCandidate, HandoffState, InteractionState, LifecycleError, LifecycleFamily, LifecycleState,
    ManagedAttemptState, ManagedBindingState, ManagedSessionState, ManagedTaskState, ManagedTurnState,
    MemoryFactCategory, ModifiedFileEntry, ModifiedFileStatus, ModifiedFilesHandoffPacket, ProcessState,
    ROLLOVER_FILL_THRESHOLD, ROLLOVER_MIN_TURNS, RecoveryPreFlightInput, RolloverHandoffPacket, SafetyGuardViolation,
    SessionFailureKind, StructuredRolloverSummary, TRANSIENT_OVERLOAD_RETRY_DELAY_SECONDS, ToolCallState,
    VersionedState, WARM_CACHE_FILL_THRESHOLD, WARM_CACHE_MAX_IDLE_SECONDS, WarmCompactionCheck,
    ZeroLossFailoverAction, build_rollover_handoff_packet, build_structured_rollover_packet, check_recovery_safety,
    extract_durable_memory_facts, is_session_stalled, plan_zero_loss_failover, record_compaction_savings,
    run_auto_memory_scribe_turn, should_offer_session_rollover, should_warm_cache_compact,
};
pub use mcp::{
    MAX_RECORDED_TOOL_NAMES, McpServerSpec, McpTransportSpec, PermissionInstructionContext, PermissionMode,
    expand_env_placeholders, mcp_url_matches_prefix, validate_and_merge_mcp_servers, validate_mcp_server_name,
    validate_mcp_url, validate_web_fetch_url,
};
pub use policy::{OnMissing, SessionPolicy};
pub use process::{IdentityWrapper, ProcessSpec, ProcessWrapper};
pub use redact::{
    GUEST_ENV_END, POSIX_ENV_EXEC, RESERVED_GUEST_ENV_KEYS, RedactedMap, collect_env_secrets, encode_guest_env_stdin,
    is_baseline_env_key, is_reserved_guest_env_key, is_safe_argv_env, is_valid_posix_env_key, mask_secret_remnant,
};
pub use sandbox::{
    IsolationMode, NetworkMode, ReadOnlyMount, ResourceLimits, SandboxHandle, SandboxSpec, SandboxTier,
    WorkspaceIsolation,
};
pub use ssrf::{
    AWS_IPV6_IMDS, AZURE_WIRESERVER_IPV4, CLOUD_META_CGNAT_IPV4, SsrfIpPolicy, always_forbidden_v4_reason,
    always_forbidden_v6_reason, check_ssrf_ip, forbidden_public_ip_reason, is_cgnat_v4, is_forbidden_metadata_host,
    is_rfc1918_v4, is_ula_v6, normalize_ssrf_host,
};
pub use task::{ExecutionProvenance, MAX_FALLBACK_HARNESSES, PayerMode, TaskRequest, TaskResult, TaskStatus, Usage};
pub use time::now_ms;
pub use trajectory::{
    DEFAULT_MAX_ENTRIES, DEFAULT_MAX_ENTRY_BYTES, DEFAULT_MAX_TEXT_BYTES, PermissionOutcome, TRAJECTORY_SCHEMA_VERSION,
    TrajectoryDocument, TrajectoryEntry, TrajectoryProjectionOptions, TrajectorySummary, project_trajectory,
};
pub use worktree::{
    ProvisionedWorktree, SparseCheckoutMode, WorktreeConfig, WorktreeLocationMode, is_sensitive_worktree_include,
    resolve_worktree_path, sanitize_worktree_component, validate_worktree_include_path,
};
pub use worktree_batch::{
    DirtyStatus, MAX_SLOTS_PER_REPO, MAX_TOTAL_SLOTS, MIN_SLOTS_PER_REPO, MIN_TOTAL_SLOTS, ReleasePolicy,
    WorktreeBackend, WorktreeBatchConfig, WorktreeBatchManager, WorktreeSlot, WorktreeSlotRequest,
    parse_git_porcelain_dirty, parse_jj_status_dirty,
};
