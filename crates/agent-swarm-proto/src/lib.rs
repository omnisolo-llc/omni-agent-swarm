//! Generated Protobuf wire types (`proto/agent_swarm/v1/swarm.proto`) and
//! lossless conversions to/from [`agent_swarm_core`] domain types.

use agent_swarm_core::{
    CapsuleTurn, ExecutionProvenance, FenceToken, HarnessCapabilities, HarnessKind, ImportMode, IsolationMode,
    LossReport, McpServerSpec, McpTransportSpec, OnMissing, PayerMode, SandboxTier, SessionCapsule, SessionId,
    SessionPolicy, SlotId, SwarmEvent, SwarmEventKind, TaskId, TaskRequest, TaskResult, TaskStatus, TurnRole, Usage,
    WorkspaceIsolation,
};
use std::path::PathBuf;

/// Compiled `agent_swarm.v1` Protobuf messages generated from
/// `proto/agent_swarm/v1/swarm.proto`.
#[allow(clippy::all, missing_docs)]
pub mod pb {
    include!(concat!(env!("OUT_DIR"), "/agent_swarm.v1.rs"));
}

/// Canonical Protobuf HTTP media type.
pub const PROTOBUF_CONTENT_TYPE: &str = "application/x-protobuf";

/// Canonical RPC path constants for `agent_swarm.v1.AgentSwarmService`.
pub mod rpc_paths {
    pub const SUBMIT_TASK: &str = "/agent_swarm.v1.AgentSwarmService/SubmitTask";
    pub const GET_TASK: &str = "/agent_swarm.v1.AgentSwarmService/GetTask";
    pub const STREAM_EVENTS: &str = "/agent_swarm.v1.AgentSwarmService/StreamEvents";
    pub const GET_TASK_TRAJECTORY: &str = "/agent_swarm.v1.AgentSwarmService/GetTaskTrajectory";
    pub const CANCEL_TASK: &str = "/agent_swarm.v1.AgentSwarmService/CancelTask";
    pub const CANCEL_SESSION: &str = "/agent_swarm.v1.AgentSwarmService/CancelSession";
    pub const EXPORT_CAPSULE: &str = "/agent_swarm.v1.AgentSwarmService/ExportCapsule";
    pub const CLOSE_SESSION: &str = "/agent_swarm.v1.AgentSwarmService/CloseSession";
    pub const GET_POOL_STATUS: &str = "/agent_swarm.v1.AgentSwarmService/GetPoolStatus";
    pub const GET_QUOTA_STATUS: &str = "/agent_swarm.v1.AgentSwarmService/GetQuotaStatus";
    pub const GET_MODEL_TIERS: &str = "/agent_swarm.v1.AgentSwarmService/GetModelTiers";
    pub const SELECT_MODEL: &str = "/agent_swarm.v1.AgentSwarmService/SelectModel";
    pub const PLAN_WORKFLOW: &str = "/agent_swarm.v1.AgentSwarmService/PlanWorkflow";
    pub const UPDATE_BUCKETS: &str = "/agent_swarm.v1.AgentSwarmService/UpdateBuckets";
    pub const SCHEDULER_TICK: &str = "/agent_swarm.v1.AgentSwarmService/SchedulerTick";
    pub const RECORD_PROBE_RESULT: &str = "/agent_swarm.v1.AgentSwarmService/RecordProbeResult";
    pub const CREATE_RUN: &str = "/agent_swarm.v1.AgentSwarmService/CreateRun";
    pub const SUBMIT_DAG: &str = "/agent_swarm.v1.AgentSwarmService/SubmitDag";
    pub const CLAIM_TASK: &str = "/agent_swarm.v1.AgentSwarmService/ClaimTask";
    pub const UPDATE_WORKFLOW_TASK: &str = "/agent_swarm.v1.AgentSwarmService/UpdateWorkflowTask";
    pub const ABANDON_DISPATCH: &str = "/agent_swarm.v1.AgentSwarmService/AbandonDispatch";
    pub const RELEASE_SLOT: &str = "/agent_swarm.v1.AgentSwarmService/ReleaseSlot";
    pub const POST_MESSAGE: &str = "/agent_swarm.v1.AgentSwarmService/PostMessage";
    pub const READ_BOARD: &str = "/agent_swarm.v1.AgentSwarmService/ReadBoard";
    pub const START_DELIBERATION: &str = "/agent_swarm.v1.AgentSwarmService/StartDeliberation";
    pub const PROPOSE_DELIBERATION: &str = "/agent_swarm.v1.AgentSwarmService/ProposeDeliberation";
    pub const CRITIQUE_DELIBERATION: &str = "/agent_swarm.v1.AgentSwarmService/CritiqueDeliberation";
    pub const EXECUTE_DELIBERATION: &str = "/agent_swarm.v1.AgentSwarmService/ExecuteDeliberation";
    pub const CREATE_DECISION_GATE: &str = "/agent_swarm.v1.AgentSwarmService/CreateDecisionGate";
    pub const LIST_PENDING_PERMISSIONS: &str = "/agent_swarm.v1.AgentSwarmService/ListPendingPermissions";
    pub const RESOLVE_PERMISSION: &str = "/agent_swarm.v1.AgentSwarmService/ResolvePermission";
    pub const STEER_SESSION: &str = "/agent_swarm.v1.AgentSwarmService/SteerSession";
    pub const QUEUE_FOLLOW_UP: &str = "/agent_swarm.v1.AgentSwarmService/QueueFollowUp";
    pub const ANSWER_QUESTION: &str = "/agent_swarm.v1.AgentSwarmService/AnswerQuestion";
    pub const FORK_SESSION: &str = "/agent_swarm.v1.AgentSwarmService/ForkSession";
    pub const REWIND_SESSION: &str = "/agent_swarm.v1.AgentSwarmService/RewindSession";
    pub const QUERY_MEMORY: &str = "/agent_swarm.v1.AgentSwarmService/QueryMemory";
    pub const PROPOSE_MEMORY: &str = "/agent_swarm.v1.AgentSwarmService/ProposeMemory";
    pub const LIST_FEDERATED_DISPATCHES: &str = "/agent_swarm.v1.AgentSwarmService/ListFederatedDispatches";
}

/// Convert [`HarnessKind`] into its Protobuf representation.
pub fn harness_to_pb(h: &HarnessKind) -> pb::Harness {
    match h {
        HarnessKind::AcpV1 => pb::Harness { kind: pb::HarnessKind::AcpV1 as i32, custom_name: String::new() },
        HarnessKind::Codex => pb::Harness { kind: pb::HarnessKind::Codex as i32, custom_name: String::new() },
        HarnessKind::ClaudeCode => pb::Harness { kind: pb::HarnessKind::ClaudeCode as i32, custom_name: String::new() },
        HarnessKind::OpenCode => pb::Harness { kind: pb::HarnessKind::OpenCode as i32, custom_name: String::new() },
        HarnessKind::Goose => pb::Harness { kind: pb::HarnessKind::Goose as i32, custom_name: String::new() },
        HarnessKind::DirectApi => pb::Harness { kind: pb::HarnessKind::DirectApi as i32, custom_name: String::new() },
        HarnessKind::Custom(name) => pb::Harness { kind: pb::HarnessKind::Custom as i32, custom_name: name.clone() },
    }
}

/// Convert a Protobuf [`pb::Harness`] into [`HarnessKind`].
pub fn harness_from_pb(h: pb::Harness) -> Result<HarnessKind, String> {
    let kind = pb::HarnessKind::try_from(h.kind).map_err(|_| format!("unknown harness kind {}", h.kind))?;
    match kind {
        pb::HarnessKind::AcpV1 => Ok(HarnessKind::AcpV1),
        pb::HarnessKind::Codex => Ok(HarnessKind::Codex),
        pb::HarnessKind::ClaudeCode => Ok(HarnessKind::ClaudeCode),
        pb::HarnessKind::OpenCode => Ok(HarnessKind::OpenCode),
        pb::HarnessKind::Goose => Ok(HarnessKind::Goose),
        pb::HarnessKind::DirectApi => Ok(HarnessKind::DirectApi),
        pb::HarnessKind::Custom => {
            let trimmed = h.custom_name.trim();
            if trimmed.is_empty() {
                return Err("custom harness missing custom_name".into());
            }
            Ok(HarnessKind::Custom(trimmed.to_owned()))
        }
        pb::HarnessKind::Unspecified => Err("harness kind must be specified".into()),
    }
}

/// Convert [`SandboxTier`] to Protobuf enum value.
pub fn tier_to_pb(t: SandboxTier) -> i32 {
    match t {
        SandboxTier::LocalProcess => pb::SandboxTier::LocalProcess as i32,
        SandboxTier::OsSandbox => pb::SandboxTier::OsSandbox as i32,
        SandboxTier::Container => pb::SandboxTier::Container as i32,
        SandboxTier::Gvisor => pb::SandboxTier::Gvisor as i32,
        SandboxTier::MicroVm => pb::SandboxTier::MicroVm as i32,
        SandboxTier::K8sSandbox => pb::SandboxTier::K8sSandbox as i32,
    }
}

/// Convert Protobuf `SandboxTier` enum value to [`SandboxTier`].
pub fn tier_from_pb(raw: i32) -> Result<SandboxTier, String> {
    let t = pb::SandboxTier::try_from(raw).map_err(|_| format!("unknown sandbox tier {raw}"))?;
    Ok(match t {
        pb::SandboxTier::Unspecified | pb::SandboxTier::LocalProcess => SandboxTier::LocalProcess,
        pb::SandboxTier::OsSandbox => SandboxTier::OsSandbox,
        pb::SandboxTier::Container => SandboxTier::Container,
        pb::SandboxTier::Gvisor => SandboxTier::Gvisor,
        pb::SandboxTier::MicroVm => SandboxTier::MicroVm,
        pb::SandboxTier::K8sSandbox => SandboxTier::K8sSandbox,
    })
}

/// Convert [`IsolationMode`] to Protobuf enum value.
pub fn isolation_mode_to_pb(m: IsolationMode) -> i32 {
    match m {
        IsolationMode::SharedSandbox => pb::IsolationMode::SharedSandbox as i32,
        IsolationMode::PerSessionMicroVm => pb::IsolationMode::PerSessionMicrovm as i32,
    }
}

/// Convert Protobuf `IsolationMode` enum value to [`IsolationMode`].
pub fn isolation_mode_from_pb(raw: i32) -> Result<IsolationMode, String> {
    let m = pb::IsolationMode::try_from(raw).map_err(|_| format!("unknown isolation mode {raw}"))?;
    Ok(match m {
        pb::IsolationMode::Unspecified | pb::IsolationMode::SharedSandbox => IsolationMode::SharedSandbox,
        pb::IsolationMode::PerSessionMicrovm => IsolationMode::PerSessionMicroVm,
    })
}

/// Convert [`WorkspaceIsolation`] to Protobuf enum value.
pub fn workspace_to_pb(w: WorkspaceIsolation) -> i32 {
    match w {
        WorkspaceIsolation::EphemeralWorktree => pb::WorkspaceIsolation::EphemeralWorktree as i32,
        WorkspaceIsolation::CleanScratch => pb::WorkspaceIsolation::CleanScratch as i32,
        WorkspaceIsolation::SharedReadOnly => pb::WorkspaceIsolation::SharedReadOnly as i32,
    }
}

/// Convert Protobuf `WorkspaceIsolation` enum value to [`WorkspaceIsolation`].
pub fn workspace_from_pb(raw: i32) -> Result<WorkspaceIsolation, String> {
    let w = pb::WorkspaceIsolation::try_from(raw).map_err(|_| format!("unknown workspace mode {raw}"))?;
    Ok(match w {
        pb::WorkspaceIsolation::Unspecified | pb::WorkspaceIsolation::CleanScratch => WorkspaceIsolation::CleanScratch,
        pb::WorkspaceIsolation::EphemeralWorktree => WorkspaceIsolation::EphemeralWorktree,
        pb::WorkspaceIsolation::SharedReadOnly => WorkspaceIsolation::SharedReadOnly,
    })
}

/// Convert [`PayerMode`] to Protobuf enum value.
pub fn payer_to_pb(p: PayerMode) -> i32 {
    match p {
        PayerMode::ManagedApi => pb::PayerMode::ManagedApi as i32,
        PayerMode::ByokApi => pb::PayerMode::ByokApi as i32,
        PayerMode::NativeSubscription => pb::PayerMode::NativeSubscription as i32,
        PayerMode::Local => pb::PayerMode::Local as i32,
    }
}

/// Convert Protobuf `PayerMode` enum value to [`PayerMode`].
pub fn payer_from_pb(raw: i32) -> Result<PayerMode, String> {
    let p = pb::PayerMode::try_from(raw).map_err(|_| format!("unknown payer mode {raw}"))?;
    Ok(match p {
        pb::PayerMode::Unspecified | pb::PayerMode::ManagedApi => PayerMode::ManagedApi,
        pb::PayerMode::ByokApi => PayerMode::ByokApi,
        pb::PayerMode::NativeSubscription => PayerMode::NativeSubscription,
        pb::PayerMode::Local => PayerMode::Local,
    })
}

/// Convert [`OnMissing`] to Protobuf enum value.
pub fn on_missing_to_pb(m: OnMissing) -> i32 {
    match m {
        OnMissing::Fail => pb::OnMissing::Fail as i32,
        OnMissing::ImportCapsuleToFresh => pb::OnMissing::ImportCapsuleToFresh as i32,
        OnMissing::StartFresh => pb::OnMissing::StartFresh as i32,
    }
}

/// Convert Protobuf `OnMissing` enum value to [`OnMissing`].
pub fn on_missing_from_pb(raw: i32) -> Result<OnMissing, String> {
    let m = pb::OnMissing::try_from(raw).map_err(|_| format!("unknown on_missing {raw}"))?;
    Ok(match m {
        pb::OnMissing::Unspecified | pb::OnMissing::Fail => OnMissing::Fail,
        pb::OnMissing::ImportCapsuleToFresh => OnMissing::ImportCapsuleToFresh,
        pb::OnMissing::StartFresh => OnMissing::StartFresh,
    })
}

/// Convert [`TaskStatus`] to Protobuf enum value.
pub fn task_status_to_pb(s: TaskStatus) -> i32 {
    match s {
        TaskStatus::Completed => pb::TaskStatus::Completed as i32,
        TaskStatus::Failed => pb::TaskStatus::Failed as i32,
        TaskStatus::Cancelled => pb::TaskStatus::Cancelled as i32,
    }
}

/// Convert Protobuf `TaskStatus` enum value to [`TaskStatus`].
pub fn task_status_from_pb(raw: i32) -> Result<TaskStatus, String> {
    let s = pb::TaskStatus::try_from(raw).map_err(|_| format!("unknown task status {raw}"))?;
    match s {
        pb::TaskStatus::Completed => Ok(TaskStatus::Completed),
        pb::TaskStatus::Failed => Ok(TaskStatus::Failed),
        pb::TaskStatus::Cancelled => Ok(TaskStatus::Cancelled),
        pb::TaskStatus::Unspecified => Err("task status must be specified".into()),
    }
}

/// Convert [`TurnRole`] to Protobuf enum value.
pub fn turn_role_to_pb(r: TurnRole) -> i32 {
    match r {
        TurnRole::System => pb::TurnRole::System as i32,
        TurnRole::User => pb::TurnRole::User as i32,
        TurnRole::Assistant => pb::TurnRole::Assistant as i32,
        TurnRole::Tool => pb::TurnRole::Tool as i32,
    }
}

/// Convert Protobuf `TurnRole` enum value to [`TurnRole`].
pub fn turn_role_from_pb(raw: i32) -> Result<TurnRole, String> {
    let r = pb::TurnRole::try_from(raw).map_err(|_| format!("unknown turn role {raw}"))?;
    Ok(match r {
        pb::TurnRole::System => TurnRole::System,
        pb::TurnRole::Unspecified | pb::TurnRole::User => TurnRole::User,
        pb::TurnRole::Assistant => TurnRole::Assistant,
        pb::TurnRole::Tool => TurnRole::Tool,
    })
}

/// Convert [`ImportMode`] to Protobuf enum value.
pub fn import_mode_to_pb(m: ImportMode) -> i32 {
    match m {
        ImportMode::NativeResume => pb::ImportMode::NativeResume as i32,
        ImportMode::PromptEnvelope => pb::ImportMode::PromptEnvelope as i32,
    }
}

/// Convert Protobuf `ImportMode` enum value to [`ImportMode`].
pub fn import_mode_from_pb(raw: i32) -> Result<ImportMode, String> {
    let m = pb::ImportMode::try_from(raw).map_err(|_| format!("unknown import mode {raw}"))?;
    Ok(match m {
        pb::ImportMode::NativeResume => ImportMode::NativeResume,
        pb::ImportMode::Unspecified | pb::ImportMode::PromptEnvelope => ImportMode::PromptEnvelope,
    })
}

/// Convert [`HarnessCapabilities`] into Protobuf representation.
pub fn caps_to_pb(c: &HarnessCapabilities) -> pb::HarnessCapabilities {
    pb::HarnessCapabilities {
        streaming: c.streaming,
        native_resume: c.native_resume,
        persistent_process: c.persistent_process,
        cooperative_cancel: c.cooperative_cancel,
        permission_requests: c.permission_requests,
        mcp_servers: c.mcp_servers,
        native_capsule_import: c.native_capsule_import,
    }
}

/// Convert Protobuf [`pb::HarnessCapabilities`] into [`HarnessCapabilities`].
pub fn caps_from_pb(c: pb::HarnessCapabilities) -> HarnessCapabilities {
    HarnessCapabilities {
        streaming: c.streaming,
        native_resume: c.native_resume,
        persistent_process: c.persistent_process,
        cooperative_cancel: c.cooperative_cancel,
        permission_requests: c.permission_requests,
        mcp_servers: c.mcp_servers,
        native_capsule_import: c.native_capsule_import,
    }
}

/// Convert [`SessionPolicy`] into Protobuf representation.
pub fn policy_to_pb(p: &SessionPolicy) -> pb::SessionPolicy {
    let mode = match p {
        SessionPolicy::ReuseSession { session_id, expected_fence, on_missing } => {
            pb::session_policy::Mode::ReuseSession(pb::ReuseSession {
                session_id: session_id.0.clone(),
                expected_fence: expected_fence.map(|f| f.0),
                on_missing: on_missing_to_pb(*on_missing),
            })
        }
        SessionPolicy::FreshSession { reuse_warm_sandbox, workspace_mode } => {
            pb::session_policy::Mode::FreshSession(pb::FreshSession {
                reuse_warm_sandbox: Some(*reuse_warm_sandbox),
                workspace_mode: workspace_to_pb(*workspace_mode),
            })
        }
        SessionPolicy::FreshSandbox { min_tier, teardown_on_complete } => {
            pb::session_policy::Mode::FreshSandbox(pb::FreshSandbox {
                min_tier: tier_to_pb(*min_tier),
                teardown_on_complete: Some(*teardown_on_complete),
            })
        }
    };
    pb::SessionPolicy { mode: Some(mode) }
}

/// Convert Protobuf [`pb::SessionPolicy`] into [`SessionPolicy`].
pub fn policy_from_pb(p: pb::SessionPolicy) -> Result<SessionPolicy, String> {
    let Some(mode) = p.mode else {
        return Ok(SessionPolicy::default());
    };
    match mode {
        pb::session_policy::Mode::ReuseSession(r) => {
            agent_swarm_core::validate_identifier("session_id", &r.session_id).map_err(|e| e.to_string())?;
            Ok(SessionPolicy::ReuseSession {
                session_id: SessionId::new(r.session_id),
                expected_fence: r.expected_fence.map(FenceToken),
                on_missing: on_missing_from_pb(r.on_missing)?,
            })
        }
        pb::session_policy::Mode::FreshSession(f) => Ok(SessionPolicy::FreshSession {
            reuse_warm_sandbox: f.reuse_warm_sandbox.unwrap_or(true),
            workspace_mode: workspace_from_pb(f.workspace_mode)?,
        }),
        pb::session_policy::Mode::FreshSandbox(s) => Ok(SessionPolicy::FreshSandbox {
            min_tier: tier_from_pb(s.min_tier)?,
            teardown_on_complete: s.teardown_on_complete.unwrap_or(true),
        }),
    }
}

/// Convert [`SessionCapsule`] into Protobuf representation.
pub fn capsule_to_pb(c: &SessionCapsule) -> pb::SessionCapsule {
    pb::SessionCapsule {
        version: c.version,
        session_id: c.session_id.0.clone(),
        source_harness: Some(harness_to_pb(&c.source_harness)),
        fence: c.fence.0,
        exported_at_ms: c.exported_at_ms,
        turns: c
            .turns
            .iter()
            .map(|t| pb::CapsuleTurn { role: turn_role_to_pb(t.role), content: t.content.clone() })
            .collect(),
        summary: c.summary.clone(),
        native_handle: c.native_handle.clone(),
        workspace_ref: c.workspace_ref.clone(),
        metadata: c.metadata.clone(),
    }
}

/// Convert Protobuf [`pb::SessionCapsule`] into [`SessionCapsule`].
pub fn capsule_from_pb(c: pb::SessionCapsule) -> Result<SessionCapsule, String> {
    let source_harness = harness_from_pb(c.source_harness.ok_or_else(|| "capsule missing source_harness".to_owned())?)?;
    let mut turns = Vec::with_capacity(c.turns.len());
    for t in c.turns {
        turns.push(CapsuleTurn { role: turn_role_from_pb(t.role)?, content: t.content });
    }
    Ok(SessionCapsule {
        version: c.version,
        session_id: SessionId::new(c.session_id),
        source_harness,
        fence: FenceToken(c.fence),
        exported_at_ms: c.exported_at_ms,
        turns,
        summary: c.summary,
        native_handle: c.native_handle,
        workspace_ref: c.workspace_ref,
        metadata: c.metadata,
    })
}

/// Convert [`LossReport`] into Protobuf representation.
pub fn loss_report_to_pb(r: &LossReport) -> pb::LossReport {
    pb::LossReport {
        source_harness: Some(harness_to_pb(&r.source_harness)),
        target_harness: Some(harness_to_pb(&r.target_harness)),
        mode: import_mode_to_pb(r.mode),
        turns_carried: r.turns_carried as u64,
        turns_dropped: r.turns_dropped as u64,
        native_state_dropped: r.native_state_dropped,
        notes: r.notes.clone(),
    }
}

/// Convert Protobuf [`pb::LossReport`] into [`LossReport`].
pub fn loss_report_from_pb(r: pb::LossReport) -> Result<LossReport, String> {
    let source_harness =
        harness_from_pb(r.source_harness.ok_or_else(|| "loss report missing source_harness".to_owned())?)?;
    let target_harness =
        harness_from_pb(r.target_harness.ok_or_else(|| "loss report missing target_harness".to_owned())?)?;
    Ok(LossReport {
        source_harness,
        target_harness,
        mode: import_mode_from_pb(r.mode)?,
        turns_carried: r.turns_carried as usize,
        turns_dropped: r.turns_dropped as usize,
        native_state_dropped: r.native_state_dropped,
        notes: r.notes,
    })
}

/// Convert [`Usage`] into Protobuf representation.
pub fn usage_to_pb(u: &Usage) -> pb::Usage {
    pb::Usage {
        input_tokens: u.input_tokens,
        output_tokens: u.output_tokens,
        cached_input_tokens: u.cached_input_tokens,
        cost_micro_usd: u.cost_micro_usd,
    }
}

/// Convert Protobuf [`pb::Usage`] into [`Usage`].
pub fn usage_from_pb(u: pb::Usage) -> Usage {
    Usage {
        input_tokens: u.input_tokens,
        output_tokens: u.output_tokens,
        cached_input_tokens: u.cached_input_tokens,
        cost_micro_usd: u.cost_micro_usd,
    }
}

/// Convert [`TaskRequest`] into Protobuf representation.
pub fn task_request_to_pb(req: &TaskRequest) -> pb::TaskRequest {
    pb::TaskRequest {
        task_id: req.task_id.0.clone(),
        tenant_id: req.tenant_id.clone(),
        harness: Some(harness_to_pb(&req.harness)),
        fallback_harnesses: req.fallback_harnesses.iter().map(harness_to_pb).collect(),
        prompt: req.prompt.clone(),
        policy: Some(policy_to_pb(&req.policy)),
        multi_tenant: req.multi_tenant,
        min_tier: req.min_tier.map(tier_to_pb),
        required_capabilities: Some(caps_to_pb(&req.required_capabilities)),
        priority: req.priority,
        model: req.model.clone(),
        workspace: req.workspace.as_ref().map(|p| p.to_string_lossy().into_owned()),
        env: req.env.clone(),
        timeout_ms: req.timeout_ms,
        budget_micro_usd: req.budget_micro_usd,
        payer: payer_to_pb(req.payer),
        capsule: req.capsule.as_ref().map(capsule_to_pb),
        metadata: req.metadata.clone(),
        isolation_mode: req.isolation_mode.map(isolation_mode_to_pb),
        sandbox_tier: req.sandbox_tier.map(tier_to_pb),
        mcp_servers: req.mcp_servers.iter().map(mcp_spec_to_pb).collect(),
    }
}

fn mcp_spec_to_pb(spec: &McpServerSpec) -> pb::McpServerSpec {
    let transport = match &spec.transport {
        McpTransportSpec::Stdio { command, args, env } => {
            pb::mcp_server_spec::Transport::Stdio(pb::McpStdioTransport {
                command: command.clone(),
                args: args.clone(),
                env: env.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
            })
        }
        McpTransportSpec::Http { url, headers } => pb::mcp_server_spec::Transport::Http(pb::McpHttpTransport {
            url: url.clone(),
            headers: headers.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        }),
        McpTransportSpec::Sse { url, headers } => pb::mcp_server_spec::Transport::Sse(pb::McpSseTransport {
            url: url.clone(),
            headers: headers.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        }),
    };
    pb::McpServerSpec { name: spec.name.clone(), transport: Some(transport) }
}

fn mcp_spec_from_pb(spec: pb::McpServerSpec) -> Result<McpServerSpec, String> {
    let transport = match spec.transport.ok_or_else(|| "mcp_server missing transport".to_owned())? {
        pb::mcp_server_spec::Transport::Stdio(s) => {
            McpTransportSpec::Stdio { command: s.command, args: s.args, env: s.env.into_iter().collect() }
        }
        pb::mcp_server_spec::Transport::Http(h) => {
            McpTransportSpec::Http { url: h.url, headers: h.headers.into_iter().collect() }
        }
        pb::mcp_server_spec::Transport::Sse(s) => {
            McpTransportSpec::Sse { url: s.url, headers: s.headers.into_iter().collect() }
        }
    };
    Ok(McpServerSpec { name: spec.name, transport })
}

/// Convert Protobuf [`pb::TaskRequest`] into [`TaskRequest`].
pub fn task_request_from_pb(req: pb::TaskRequest) -> Result<TaskRequest, String> {
    let task_id = if req.task_id.trim().is_empty() {
        TaskId::random()
    } else {
        agent_swarm_core::validate_identifier("task_id", &req.task_id).map_err(|e| e.to_string())?;
        TaskId::new(req.task_id)
    };
    let harness = harness_from_pb(req.harness.ok_or_else(|| "task request missing harness".to_owned())?)?;
    if req.fallback_harnesses.len() > agent_swarm_core::MAX_FALLBACK_HARNESSES {
        return Err(format!(
            "fallback_harnesses exceeds maximum of {} entries",
            agent_swarm_core::MAX_FALLBACK_HARNESSES
        ));
    }
    let mut fallback_harnesses = Vec::with_capacity(req.fallback_harnesses.len());
    for h in req.fallback_harnesses {
        fallback_harnesses.push(harness_from_pb(h)?);
    }
    let policy = match req.policy {
        Some(p) => policy_from_pb(p)?,
        None => SessionPolicy::default(),
    };
    let min_tier = match req.min_tier {
        None | Some(0) => None,
        Some(raw) => Some(tier_from_pb(raw)?),
    };
    let isolation_mode = match req.isolation_mode {
        None | Some(0) => None,
        Some(raw) => Some(isolation_mode_from_pb(raw)?),
    };
    let sandbox_tier = match req.sandbox_tier {
        None | Some(0) => None,
        Some(raw) => Some(tier_from_pb(raw)?),
    };
    let required_capabilities = req.required_capabilities.map(caps_from_pb).unwrap_or_default();
    let payer = payer_from_pb(req.payer)?;
    let capsule = req.capsule.map(capsule_from_pb).transpose()?;
    let mcp_servers = req.mcp_servers.into_iter().map(mcp_spec_from_pb).collect::<Result<Vec<_>, _>>()?;

    Ok(TaskRequest {
        task_id,
        tenant_id: req.tenant_id,
        harness,
        fallback_harnesses,
        prompt: req.prompt,
        policy,
        multi_tenant: req.multi_tenant,
        min_tier,
        required_capabilities,
        priority: req.priority,
        model: req.model,
        workspace: req.workspace.map(PathBuf::from),
        env: req.env,
        timeout_ms: req.timeout_ms,
        budget_micro_usd: req.budget_micro_usd,
        payer,
        capsule,
        metadata: req.metadata,
        isolation_mode,
        sandbox_tier,
        mcp_servers,
    })
}

fn provenance_to_pb(p: &ExecutionProvenance) -> pb::ExecutionProvenance {
    pb::ExecutionProvenance {
        provider_used: p.provider_used.clone(),
        model_used: p.model_used.clone(),
        gateway_cache_hit: p.gateway_cache_hit,
        gateway_cache_status: p.gateway_cache_status.clone(),
        fallback_reason: p.fallback_reason.clone(),
        free_quota_exhausted: p.free_quota_exhausted,
    }
}

fn provenance_from_pb(p: pb::ExecutionProvenance) -> ExecutionProvenance {
    ExecutionProvenance {
        provider_used: p.provider_used,
        model_used: p.model_used,
        gateway_cache_hit: p.gateway_cache_hit,
        gateway_cache_status: p.gateway_cache_status,
        fallback_reason: p.fallback_reason,
        free_quota_exhausted: p.free_quota_exhausted,
    }
}

/// Convert [`TaskResult`] into Protobuf representation.
pub fn task_result_to_pb(r: &TaskResult) -> pb::TaskResult {
    pb::TaskResult {
        task_id: r.task_id.0.clone(),
        session_id: r.session_id.0.clone(),
        slot_id: r.slot_id.0.clone(),
        harness: Some(harness_to_pb(&r.harness)),
        tier: tier_to_pb(r.tier),
        status: task_status_to_pb(r.status),
        output: r.output.clone(),
        error: r.error.clone(),
        fence: r.fence.0,
        usage: Some(usage_to_pb(&r.usage)),
        auth_slot: r.auth_slot.clone(),
        loss_report: r.loss_report.as_ref().map(loss_report_to_pb),
        last_event_seq: r.last_event_seq,
        tool_calls_count: r.tool_calls_count,
        tool_names: r.tool_names.clone(),
        web_searches_count: r.web_searches_count,
        provenance: r.provenance.as_ref().filter(|p| !p.is_empty()).map(provenance_to_pb),
    }
}

/// Convert Protobuf [`pb::TaskResult`] into [`TaskResult`].
pub fn task_result_from_pb(r: pb::TaskResult) -> Result<TaskResult, String> {
    let harness = harness_from_pb(r.harness.ok_or_else(|| "task result missing harness".to_owned())?)?;
    Ok(TaskResult {
        task_id: TaskId::new(r.task_id),
        session_id: SessionId::new(r.session_id),
        slot_id: SlotId::new(r.slot_id),
        harness,
        tier: tier_from_pb(r.tier)?,
        status: task_status_from_pb(r.status)?,
        output: r.output,
        error: r.error,
        fence: FenceToken(r.fence),
        usage: r.usage.map(usage_from_pb).unwrap_or_default(),
        auth_slot: r.auth_slot,
        loss_report: r.loss_report.map(loss_report_from_pb).transpose()?,
        last_event_seq: r.last_event_seq,
        tool_calls_count: r.tool_calls_count,
        tool_names: r.tool_names,
        web_searches_count: r.web_searches_count,
        provenance: r.provenance.map(provenance_from_pb).filter(|p| !p.is_empty()),
    })
}

/// Stable event-type name matching SSE `event:` and JSON `type` fields.
pub fn event_type_label(kind: &SwarmEventKind) -> &'static str {
    match kind {
        SwarmEventKind::Queued { .. } => "queued",
        SwarmEventKind::Routed { .. } => "routed",
        SwarmEventKind::SessionStarted { .. } => "session_started",
        SwarmEventKind::AgentMessageChunk { .. } => "agent_message_chunk",
        SwarmEventKind::AgentThoughtChunk { .. } => "agent_thought_chunk",
        SwarmEventKind::ToolCall { .. } => "tool_call",
        SwarmEventKind::PermissionDecision { .. } => "permission_decision",
        SwarmEventKind::PermissionRequested { .. } => "permission_requested",
        SwarmEventKind::QuestionAsked { .. } => "question_asked",
        SwarmEventKind::SessionSteered { .. } => "session_steered",
        SwarmEventKind::UsageUpdate { .. } => "usage_update",
        SwarmEventKind::QuotaRotated { .. } => "quota_rotated",
        SwarmEventKind::HarnessFallback { .. } => "harness_fallback",
        SwarmEventKind::CapsuleImported { .. } => "capsule_imported",
        SwarmEventKind::Log { .. } => "log",
        SwarmEventKind::Heartbeat => "heartbeat",
        SwarmEventKind::Finished { .. } => "finished",
    }
}

/// Convert [`SwarmEvent`] into [`pb::SwarmEvent`].
pub fn event_to_pb(ev: &SwarmEvent) -> pb::SwarmEvent {
    let payload = match &ev.kind {
        SwarmEventKind::Queued { position } => {
            pb::swarm_event::Payload::Queued(pb::Queued { position: *position as u64 })
        }
        SwarmEventKind::Routed { slot_id, harness, tier, policy } => pb::swarm_event::Payload::Routed(pb::Routed {
            slot_id: slot_id.0.clone(),
            harness: Some(harness_to_pb(harness)),
            tier: tier_to_pb(*tier),
            policy: policy.clone(),
        }),
        SwarmEventKind::SessionStarted { session_id, reused } => {
            pb::swarm_event::Payload::SessionStarted(pb::SessionStarted {
                session_id: session_id.0.clone(),
                reused: *reused,
            })
        }
        SwarmEventKind::AgentMessageChunk { text } => {
            pb::swarm_event::Payload::AgentMessageChunk(pb::AgentMessageChunk { text: text.clone() })
        }
        SwarmEventKind::AgentThoughtChunk { text } => {
            pb::swarm_event::Payload::AgentThoughtChunk(pb::AgentThoughtChunk { text: text.clone() })
        }
        SwarmEventKind::ToolCall { id, title, status, kind, target } => {
            pb::swarm_event::Payload::ToolCall(pb::ToolCall {
                id: id.clone(),
                title: title.clone(),
                status: status.clone(),
                kind: kind.clone(),
                target: target.clone(),
            })
        }
        SwarmEventKind::PermissionDecision { tool, decision, tool_call_id } => {
            pb::swarm_event::Payload::PermissionDecision(pb::PermissionDecision {
                tool: tool.clone(),
                decision: decision.clone(),
                tool_call_id: tool_call_id.clone(),
            })
        }
        SwarmEventKind::PermissionRequested { request_id, tool, input_digest, ui_nonce, command } => {
            pb::swarm_event::Payload::PermissionRequested(pb::PermissionRequested {
                request_id: request_id.clone(),
                tool: tool.clone(),
                input_digest: input_digest.clone(),
                ui_nonce: ui_nonce.clone(),
                command: command.clone(),
            })
        }
        SwarmEventKind::QuestionAsked { question_id, prompt, options } => {
            pb::swarm_event::Payload::QuestionAsked(pb::QuestionAsked {
                question_id: question_id.clone(),
                prompt: prompt.clone(),
                options: options.clone(),
            })
        }
        SwarmEventKind::SessionSteered { message_id, delivery_mode } => {
            pb::swarm_event::Payload::SessionSteered(pb::SessionSteered {
                message_id: message_id.clone(),
                delivery_mode: delivery_mode.clone(),
            })
        }
        SwarmEventKind::UsageUpdate { usage } => {
            pb::swarm_event::Payload::UsageUpdate(pb::UsageUpdate { usage: Some(usage_to_pb(usage)) })
        }
        SwarmEventKind::QuotaRotated { from_slot, to_slot, reason } => {
            pb::swarm_event::Payload::QuotaRotated(pb::QuotaRotated {
                from_slot: from_slot.clone(),
                to_slot: to_slot.clone(),
                reason: reason.clone(),
            })
        }
        SwarmEventKind::HarnessFallback { from, to, reason } => {
            pb::swarm_event::Payload::HarnessFallback(pb::HarnessFallback {
                from: Some(harness_to_pb(from)),
                to: Some(harness_to_pb(to)),
                reason: reason.clone(),
            })
        }
        SwarmEventKind::CapsuleImported { report } => {
            pb::swarm_event::Payload::CapsuleImported(pb::CapsuleImported { report: Some(loss_report_to_pb(report)) })
        }
        SwarmEventKind::Log { level, message } => {
            pb::swarm_event::Payload::Log(pb::Log { level: level.clone(), message: message.clone() })
        }
        SwarmEventKind::Heartbeat => pb::swarm_event::Payload::Heartbeat(pb::Heartbeat {}),
        SwarmEventKind::Finished { status, error } => pb::swarm_event::Payload::Finished(pb::Finished {
            status: task_status_to_pb(*status),
            error: error.clone(),
        }),
    };
    pb::SwarmEvent {
        seq: ev.seq,
        task_id: ev.task_id.0.clone(),
        session_id: ev.session_id.as_ref().map(|s| s.0.clone()),
        ts_ms: ev.ts_ms,
        payload: Some(payload),
    }
}

/// Build a [`pb::ApiError`].
pub fn api_error_to_pb(code: &str, message: &str) -> pb::ApiError {
    pb::ApiError { code: code.to_owned(), message: message.to_owned() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message as _;

    #[test]
    fn task_request_and_result_roundtrip_over_protobuf() {
        let mut headers = std::collections::BTreeMap::new();
        headers.insert("Authorization".into(), "Bearer tok".into());
        let req = TaskRequest::new(HarnessKind::Codex, "hello proto")
            .with_tenant("t1")
            .with_policy(SessionPolicy::fresh_session())
            .with_mcp_servers(vec![McpServerSpec {
                name: "docs".into(),
                transport: McpTransportSpec::Http { url: "https://mcp.example.com/v1".into(), headers },
            }]);
        let wire = task_request_to_pb(&req).encode_to_vec();
        let decoded = pb::TaskRequest::decode(wire.as_slice()).unwrap();
        let back = task_request_from_pb(decoded).unwrap();
        assert_eq!(back.harness, HarnessKind::Codex);
        assert_eq!(back.prompt, "hello proto");
        assert_eq!(back.tenant_id.as_deref(), Some("t1"));
        assert_eq!(back.mcp_servers, req.mcp_servers);

        let res = TaskResult {
            task_id: TaskId::new("task-1"),
            session_id: SessionId::new("sess-1"),
            slot_id: SlotId::new("slot-1"),
            harness: HarnessKind::AcpV1,
            tier: SandboxTier::Container,
            status: TaskStatus::Completed,
            output: "done".into(),
            error: None,
            fence: FenceToken(7),
            usage: Usage { input_tokens: 10, output_tokens: 20, cached_input_tokens: 5, cost_micro_usd: 42 },
            auth_slot: Some("slot-a".into()),
            loss_report: None,
            last_event_seq: 9,
            tool_calls_count: 3,
            tool_names: vec!["docs:search".into(), "web_search".into()],
            web_searches_count: 1,
            provenance: Some(ExecutionProvenance {
                provider_used: Some("cloudflare_workers_ai".into()),
                model_used: Some("@cf/meta/llama-3.3-70b-instruct-fp8-fast".into()),
                gateway_cache_hit: true,
                gateway_cache_status: Some("HIT".into()),
                fallback_reason: None,
                free_quota_exhausted: false,
            }),
        };
        let rwire = task_result_to_pb(&res).encode_to_vec();
        let rdec = pb::TaskResult::decode(rwire.as_slice()).unwrap();
        let rback = task_result_from_pb(rdec).unwrap();
        assert_eq!(rback, res);
    }
}
