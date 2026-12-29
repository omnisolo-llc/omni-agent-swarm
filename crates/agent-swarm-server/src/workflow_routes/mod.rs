//! Unified HTTP + Protobuf handlers for multi-agent workflow (`Run`, `TaskDag`,
//! claims, `AbandonDispatch`, `ReleaseSlot`, `TeammateMesh` board,
//! `Deliberation`), async HITL, checkpoints, memory, federation, trajectory,
//! and tiering RPCs.

mod hitl_memory;

pub(crate) use hitl_memory::{
    answer_question, create_decision_gate, fork_session_http, fork_session_rpc, list_federated_dispatches,
    list_pending_permissions, propose_memory, query_memory, queue_follow_up_http, queue_follow_up_rpc,
    resolve_permission, rewind_session_http, rewind_session_rpc, steer_session_http, steer_session_rpc,
};

use crate::{
    ApiError, CallerScope, NegResult, NegotiatedError, ServerState, WireFormat, api_err_from_swarm, decode_pb, pb,
    pb_response, request_wire_format, response_wire_format,
};
use agent_swarm_core::{FenceToken, LivenessProof, ReleasePolicy, TaskId, now_ms};
use agent_swarm_orchestrator::{DeliberationSnapshot, WorkflowRole};
use agent_swarm_quota::{ModelTier, PlanQuotaBucket, ProbeEvaluation, TierFallbackDirection, TierRoutingStrategy};
use agent_swarm_workflow::{CritiqueVerdict, DagTaskSpec, DeliberationConfig, TaskDag};
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

pub(super) fn invalid_req(fmt: WireFormat, msg: impl Into<String>) -> NegotiatedError {
    NegotiatedError(fmt, ApiError::new(StatusCode::BAD_REQUEST, "INVALID_REQUEST", msg))
}

pub(super) fn decode_body<P, J>(
    state: &ServerState,
    headers: &HeaderMap,
    body: &[u8],
    what: &str,
) -> NegResult<(WireFormat, Result<P, J>)>
where
    P: prost::Message + Default,
    J: for<'de> Deserialize<'de>,
{
    let resp_fmt = response_wire_format(headers);
    let req_fmt = request_wire_format(headers, !body.is_empty()).map_err(|e| NegotiatedError(resp_fmt, e))?;
    match req_fmt {
        WireFormat::Protobuf => Ok((resp_fmt, Ok(decode_pb::<P>(state, body, resp_fmt, what)?))),
        WireFormat::Json => {
            let parsed: J =
                serde_json::from_slice(body).map_err(|e| invalid_req(resp_fmt, format!("invalid {what}: {e}")))?;
            Ok((resp_fmt, Err(parsed)))
        }
    }
}

pub(super) fn respond_pb_or_json<P, J>(fmt: WireFormat, status: StatusCode, pb_msg: &P, json_val: &J) -> Response
where
    P: prost::Message,
    J: serde::Serialize,
{
    match fmt {
        WireFormat::Protobuf => pb_response(status, pb_msg),
        WireFormat::Json => (status, Json(json_val)).into_response(),
    }
}

fn wf_task_to_pb(t: &agent_swarm_workflow::TaskRecord) -> pb::WorkflowTaskRecord {
    pb::WorkflowTaskRecord {
        task_id: t.task_id.clone(),
        plan_id: t.plan_id.clone(),
        title: t.title.clone(),
        status: t.status.as_str().to_owned(),
        attempt: t.attempt,
        max_attempts: t.max_attempts,
        spawn_depth: t.spawn_depth,
        fence_token: t.fence_token,
        lifecycle_phase: t.lifecycle_phase.to_string(),
        failure_count: t.failure_count,
        circuit_broken: t.circuit_broken,
        payload_json: serde_json::to_string(&t.payload).unwrap_or_else(|_| "null".into()),
        result_json: t.result.as_ref().and_then(|v| serde_json::to_string(v).ok()),
        error_text: t.error_text.clone(),
    }
}

fn delib_to_pb(s: &DeliberationSnapshot) -> pb::DeliberationSnapshotRecord {
    let phase = serde_json::to_value(s.phase)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| format!("{:?}", s.phase).to_ascii_lowercase());
    pb::DeliberationSnapshotRecord {
        deliberation_id: s.deliberation_id.clone(),
        phase,
        approvals: s.approvals as u32,
        turns_count: s.turns_count as u32,
    }
}

fn build_dag_from_pb(plan_id: &str, tasks: Vec<pb::DagTaskSpec>) -> TaskDag {
    let mut d = TaskDag::new(plan_id.to_owned());
    for t in tasks {
        let payload = if t.payload_json.trim().is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&t.payload_json).unwrap_or(Value::String(t.payload_json))
        };
        let mut spec = DagTaskSpec::new(t.task_id, plan_id.to_owned(), t.title)
            .with_dependencies(t.dependencies)
            .with_priority(t.priority.min(255) as u8)
            .with_payload(payload)
            .with_spawn_depth(t.spawn_depth);
        spec.description = t.description;
        if let Some(role) = t.required_role {
            spec = spec.with_required_role(role);
        }
        d.add_task(spec);
    }
    d
}

fn build_dag_from_json(plan_id: &str, tasks: Vec<DagTaskSpec>) -> TaskDag {
    let mut d = TaskDag::new(plan_id.to_owned());
    for mut t in tasks {
        if t.parent_plan_id.is_empty() {
            t.parent_plan_id = plan_id.to_owned();
        }
        d.add_task(t);
    }
    d
}

// ----------------------------------------------------------------- Trajectory & Tiering Protobuf RPCs

pub(crate) async fn rpc_get_task_trajectory(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    body: Bytes,
) -> NegResult<Response> {
    let req: pb::GetTaskTrajectoryRequest = decode_pb(&state, &body, WireFormat::Protobuf, "GetTaskTrajectoryRequest")?;
    let task_id = TaskId::new(req.task_id.clone());
    let snap = state.orchestrator.task_for_tenant(&task_id, caller.tenant()).ok_or_else(|| {
        NegotiatedError(
            WireFormat::Protobuf,
            ApiError::new(StatusCode::NOT_FOUND, "TASK_NOT_FOUND", format!("task `{}` not found", req.task_id)),
        )
    })?;
    let replay = state.orchestrator.replay_events_for_tenant(&task_id, 0, caller.tenant()).unwrap_or_default();
    let mut doc = agent_swarm_core::project_trajectory(
        &replay,
        snap.result.as_ref(),
        agent_swarm_core::TrajectoryProjectionOptions::default(),
    );
    if doc.task_id.is_empty() {
        doc.task_id = req.task_id;
    }
    let document_json = serde_json::to_string(&doc).unwrap_or_else(|_| "{}".into());
    Ok(pb_response(
        StatusCode::OK,
        &pb::TrajectoryDocumentResponse { task_id: doc.task_id, status: doc.status, document_json },
    ))
}

pub(crate) async fn rpc_get_model_tiers(State(state): State<ServerState>, body: Bytes) -> NegResult<Response> {
    let _req: pb::GetModelTiersRequest = decode_pb(&state, &body, WireFormat::Protobuf, "GetModelTiersRequest")?;
    let Json(resp) = crate::tiering_routes::get_model_tiers(State(state)).await;
    let payload_json = serde_json::to_string(&resp).unwrap_or_else(|_| "{}".into());
    Ok(pb_response(StatusCode::OK, &pb::JsonPayloadResponse { payload_json }))
}

pub(crate) async fn rpc_select_model(State(state): State<ServerState>, body: Bytes) -> NegResult<Response> {
    let req: pb::SelectModelRequest = decode_pb(&state, &body, WireFormat::Protobuf, "SelectModelRequest")?;
    let disp = state.orchestrator.tiered_dispatcher();
    let ts = now_ms();
    let role: Option<WorkflowRole> = req.role.as_deref().and_then(|s| serde_json::from_value(json!(s)).ok());
    let tier: ModelTier =
        req.tier.as_deref().and_then(|s| serde_json::from_value(json!(s)).ok()).unwrap_or(ModelTier::L2);
    let fallback: Option<TierFallbackDirection> =
        req.fallback.as_deref().and_then(|s| serde_json::from_value(json!(s)).ok());
    let strategy: Option<TierRoutingStrategy> =
        req.strategy.as_deref().and_then(|s| serde_json::from_value(json!(s)).ok());
    let decision = match role {
        Some(r) => disp.select_for_role(r, req.avoid_family, ts),
        None => disp.select_for_tier(tier, fallback, strategy, req.avoid_family, ts),
    };
    let payload_json = serde_json::to_string(&decision).unwrap_or_else(|_| "{}".into());
    Ok(pb_response(StatusCode::OK, &pb::JsonPayloadResponse { payload_json }))
}

pub(crate) async fn rpc_plan_workflow(State(state): State<ServerState>, body: Bytes) -> NegResult<Response> {
    let req: pb::PlanWorkflowRequest = decode_pb(&state, &body, WireFormat::Protobuf, "PlanWorkflowRequest")?;
    let count = (req.executor_count.max(1) as usize).clamp(1, 64);
    let plan = state.orchestrator.tiered_dispatcher().plan_workflow(count, now_ms());
    let payload_json = serde_json::to_string(&plan).unwrap_or_else(|_| "{}".into());
    Ok(pb_response(StatusCode::OK, &pb::JsonPayloadResponse { payload_json }))
}

pub(crate) async fn rpc_update_buckets(State(state): State<ServerState>, body: Bytes) -> NegResult<Response> {
    let req: pb::UpdateBucketsRequest = decode_pb(&state, &body, WireFormat::Protobuf, "UpdateBucketsRequest")?;
    let buckets: Vec<PlanQuotaBucket> = serde_json::from_str(&req.buckets_json)
        .map_err(|e| invalid_req(WireFormat::Protobuf, format!("invalid buckets_json: {e}")))?;
    let disp = state.orchestrator.tiered_dispatcher();
    disp.try_update_buckets(buckets)
        .map_err(|e| NegotiatedError(WireFormat::Protobuf, api_err_from_swarm(&state.orchestrator, e)))?;
    let payload_json = serde_json::to_string(&disp.utilization_report(now_ms())).unwrap_or_else(|_| "{}".into());
    Ok(pb_response(StatusCode::OK, &pb::JsonPayloadResponse { payload_json }))
}

pub(crate) async fn rpc_scheduler_tick(State(state): State<ServerState>, body: Bytes) -> NegResult<Response> {
    let _req: pb::SchedulerTickRequest = decode_pb(&state, &body, WireFormat::Protobuf, "SchedulerTickRequest")?;
    let ts = now_ms();
    let actions = state.orchestrator.tiered_dispatcher().tick_scheduler(ts);
    let payload_json =
        serde_json::to_string(&json!({ "evaluated_at_ms": ts, "actions": actions })).unwrap_or_else(|_| "{}".into());
    Ok(pb_response(StatusCode::OK, &pb::JsonPayloadResponse { payload_json }))
}

pub(crate) async fn rpc_record_probe_result(State(state): State<ServerState>, body: Bytes) -> NegResult<Response> {
    let req: pb::RecordProbeResultRequest = decode_pb(&state, &body, WireFormat::Protobuf, "RecordProbeResultRequest")?;
    let evaluation: ProbeEvaluation = serde_json::from_value(json!(req.evaluation))
        .map_err(|e| invalid_req(WireFormat::Protobuf, format!("invalid evaluation: {e}")))?;
    let ts = now_ms();
    let actions =
        state.orchestrator.tiered_dispatcher().record_probe_result(&req.plan_id, &req.bucket_id, evaluation, ts);
    let payload_json =
        serde_json::to_string(&json!({ "evaluated_at_ms": ts, "actions": actions })).unwrap_or_else(|_| "{}".into());
    Ok(pb_response(StatusCode::OK, &pb::JsonPayloadResponse { payload_json }))
}

// ----------------------------------------------------------------- Workflow Runs, DAG, Tasks, Dispatches, Board

#[derive(Debug, Deserialize)]
struct CreateRunJson {
    #[serde(default)]
    run_id: Option<String>,
    #[serde(default)]
    plan_id: Option<String>,
    #[serde(default)]
    coordinator_session_id: Option<String>,
    #[serde(default)]
    metadata: serde_json::Map<String, Value>,
}

pub(crate) async fn create_run(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    headers: HeaderMap,
    body: Bytes,
) -> NegResult<Response> {
    let (fmt, parsed) =
        decode_body::<pb::CreateRunRequest, CreateRunJson>(&state, &headers, &body, "CreateRunRequest")?;
    let (run_id, plan_id, coord_sid, metadata) = match parsed {
        Ok(p) => (
            p.run_id,
            p.plan_id,
            p.coordinator_session_id,
            p.metadata.into_iter().map(|(k, v)| (k, Value::String(v))).collect(),
        ),
        Err(j) => (j.run_id, j.plan_id, j.coordinator_session_id, j.metadata),
    };
    let rec = state
        .orchestrator
        .dag_runner()
        .create_run(run_id, caller.tenant().map(str::to_owned), plan_id, coord_sid, metadata)
        .map_err(|e| NegotiatedError(fmt, api_err_from_swarm(&state.orchestrator, e)))?;
    let pb_rec = pb::RunRecord {
        run_id: rec.run_id.clone(),
        tenant_id: rec.tenant_id.clone(),
        plan_id: rec.plan_id.clone(),
        coordinator_session_id: rec.coordinator_session_id.clone(),
        status: rec.status.clone(),
        created_at_ms: rec.created_at_ms,
        updated_at_ms: rec.updated_at_ms,
    };
    Ok(respond_pb_or_json(fmt, StatusCode::OK, &pb_rec, &rec))
}

#[derive(Debug, Deserialize)]
struct SubmitDagJson {
    #[serde(default)]
    run_id: Option<String>,
    plan_id: String,
    tasks: Vec<DagTaskSpec>,
}

pub(crate) async fn submit_dag(
    State(state): State<ServerState>,
    headers: HeaderMap,
    body: Bytes,
) -> NegResult<Response> {
    let (fmt, parsed) =
        decode_body::<pb::SubmitDagRequest, SubmitDagJson>(&state, &headers, &body, "SubmitDagRequest")?;
    let (run_id, dag) = match parsed {
        Ok(p) => (p.run_id, build_dag_from_pb(&p.plan_id, p.tasks)),
        Err(j) => (j.run_id, build_dag_from_json(&j.plan_id, j.tasks)),
    };
    let progress = state
        .orchestrator
        .dag_runner()
        .submit_dag(run_id.as_deref(), &dag)
        .map_err(|e| NegotiatedError(fmt, api_err_from_swarm(&state.orchestrator, e)))?;
    let pb_prog = pb::PlanProgress {
        plan_id: progress.plan_id.clone(),
        total: progress.total,
        pending: progress.pending,
        in_progress: progress.in_progress,
        completed: progress.completed,
        failed: progress.failed,
        cancelled: progress.cancelled,
    };
    Ok(respond_pb_or_json(fmt, StatusCode::OK, &pb_prog, &progress))
}

#[derive(Debug, Deserialize)]
struct ClaimTaskJson {
    agent_id: String,
    #[serde(default)]
    role: Option<String>,
    #[serde(default = "default_lease_ttl")]
    lease_ttl_ms: i64,
}

fn default_lease_ttl() -> i64 {
    60_000
}

pub(crate) async fn claim_task(
    State(state): State<ServerState>,
    headers: HeaderMap,
    body: Bytes,
) -> NegResult<Response> {
    let (fmt, parsed) =
        decode_body::<pb::ClaimTaskRequest, ClaimTaskJson>(&state, &headers, &body, "ClaimTaskRequest")?;
    let (agent_id, role, ttl) = match parsed {
        Ok(p) => (p.agent_id, p.role, if p.lease_ttl_ms <= 0 { 60_000 } else { p.lease_ttl_ms }),
        Err(j) => (j.agent_id, j.role, j.lease_ttl_ms),
    };
    let claimed = state
        .orchestrator
        .dag_runner()
        .claim_task(&agent_id, role.as_deref(), ttl)
        .map_err(|e| NegotiatedError(fmt, api_err_from_swarm(&state.orchestrator, e)))?;
    let pb_resp = pb::ClaimTaskResponse { task: claimed.as_ref().map(wf_task_to_pb) };
    Ok(respond_pb_or_json(fmt, StatusCode::OK, &pb_resp, &json!({ "task": claimed })))
}

#[derive(Debug, Deserialize)]
struct UpdateWorkflowTaskJson {
    #[serde(default)]
    run_id: Option<String>,
    task_id: String,
    agent_id: String,
    attempt: u32,
    action: String,
    #[serde(default)]
    result: Option<Value>,
    #[serde(default)]
    error_text: Option<String>,
    #[serde(default = "default_true")]
    retryable: bool,
}

fn default_true() -> bool {
    true
}

pub(crate) async fn update_workflow_task(
    State(state): State<ServerState>,
    headers: HeaderMap,
    body: Bytes,
) -> NegResult<Response> {
    let (fmt, parsed) = decode_body::<pb::UpdateWorkflowTaskRequest, UpdateWorkflowTaskJson>(
        &state,
        &headers,
        &body,
        "UpdateWorkflowTaskRequest",
    )?;
    let (run_id, task_id, agent_id, attempt, action, result_val, error_text, retryable) = match parsed {
        Ok(p) => (
            p.run_id,
            p.task_id,
            p.agent_id,
            p.attempt,
            p.action,
            p.result_json.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(Value::Null),
            p.error_text.unwrap_or_else(|| "task failed".into()),
            p.retryable,
        ),
        Err(j) => (
            j.run_id,
            j.task_id,
            j.agent_id,
            j.attempt,
            j.action,
            j.result.unwrap_or(Value::Null),
            j.error_text.unwrap_or_else(|| "task failed".into()),
            j.retryable,
        ),
    };
    let runner = state.orchestrator.dag_runner();
    let rec = match action.as_str() {
        "complete" => runner.complete_task(run_id.as_deref(), &task_id, &agent_id, attempt, &result_val),
        "fail" => runner.fail_task(run_id.as_deref(), &task_id, &agent_id, attempt, &error_text, retryable),
        "abandon" => runner.abandon_task_lease(run_id.as_deref(), &task_id, &agent_id, attempt, &error_text),
        other => return Err(invalid_req(fmt, format!("unsupported action `{other}`"))),
    }
    .map_err(|e| NegotiatedError(fmt, api_err_from_swarm(&state.orchestrator, e)))?;
    let pb_rec = wf_task_to_pb(&rec);
    Ok(respond_pb_or_json(fmt, StatusCode::OK, &pb_rec, &rec))
}

#[derive(Debug, Deserialize)]
struct AbandonDispatchJson {
    dispatch_id: String,
    next_fence: u64,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    proof_kind: String,
    #[serde(default)]
    elapsed_ms: u64,
}

pub(crate) async fn abandon_dispatch(
    State(state): State<ServerState>,
    headers: HeaderMap,
    body: Bytes,
) -> NegResult<Response> {
    let (fmt, parsed) = decode_body::<pb::AbandonDispatchRequest, AbandonDispatchJson>(
        &state,
        &headers,
        &body,
        "AbandonDispatchRequest",
    )?;
    let (dispatch_id, next_fence, reason, proof_kind, elapsed_ms) = match parsed {
        Ok(p) => (p.dispatch_id, p.next_fence, p.reason, p.proof_kind, p.elapsed_ms),
        Err(j) => (j.dispatch_id, j.next_fence, j.reason, j.proof_kind, j.elapsed_ms),
    };
    let proof = if proof_kind.eq_ignore_ascii_case("silent_timeout") {
        LivenessProof::SilentTimeout { elapsed_ms }
    } else {
        LivenessProof::Unverifiable {
            reason: if reason.trim().is_empty() { "abandoned by operator".into() } else { reason.clone() },
        }
    };
    let out = state
        .orchestrator
        .session_coordinator()
        .abandon_dispatch(&dispatch_id, FenceToken(next_fence), &reason, proof)
        .map_err(|e| NegotiatedError(fmt, api_err_from_swarm(&state.orchestrator, e)))?;
    let pb_out = pb::AbandonDispatchResponse {
        dispatch_id: out.dispatch_id.clone(),
        session_id: out.session_id.clone(),
        previous_fence: out.previous_fence,
        new_fence: out.new_fence,
        lifecycle_phase: out.lifecycle_phase.to_string(),
    };
    Ok(respond_pb_or_json(fmt, StatusCode::OK, &pb_out, &out))
}

#[derive(Debug, Deserialize)]
struct ReleaseSlotJson {
    dispatch_id: String,
    #[serde(default)]
    archive_trajectory: bool,
    #[serde(default)]
    delete_worktree: bool,
    #[serde(default)]
    force_reason: Option<String>,
}

pub(crate) async fn release_slot(
    State(state): State<ServerState>,
    headers: HeaderMap,
    body: Bytes,
) -> NegResult<Response> {
    let (fmt, parsed) =
        decode_body::<pb::ReleaseSlotRequest, ReleaseSlotJson>(&state, &headers, &body, "ReleaseSlotRequest")?;
    let (dispatch_id, archive_trajectory, delete_worktree, force_reason) = match parsed {
        Ok(p) => (p.dispatch_id, p.archive_trajectory, p.delete_worktree, p.force_reason),
        Err(j) => (j.dispatch_id, j.archive_trajectory, j.delete_worktree, j.force_reason),
    };
    let policy = match force_reason {
        Some(r) if !r.trim().is_empty() => ReleasePolicy::ForceOverride { reason: r },
        _ => ReleasePolicy::SafeOnly,
    };
    let out = state
        .orchestrator
        .session_coordinator()
        .release_slot(&dispatch_id, archive_trajectory, delete_worktree, policy)
        .map_err(|e| NegotiatedError(fmt, api_err_from_swarm(&state.orchestrator, e)))?;
    let pb_out = pb::ReleaseSlotResponse {
        dispatch_id: out.dispatch_id.clone(),
        session_id: out.session_id.clone(),
        lifecycle_phase: out.lifecycle_phase.to_string(),
        trajectory_archived: out.trajectory_archived,
        worktree_deleted: out.worktree_deleted,
    };
    Ok(respond_pb_or_json(fmt, StatusCode::OK, &pb_out, &out))
}

#[derive(Debug, Deserialize)]
struct PostMessageJson {
    topic: String,
    sender_id: String,
    kind: String,
    #[serde(default)]
    payload: Value,
    #[serde(default)]
    run_id: Option<String>,
}

pub(crate) async fn post_message(
    State(state): State<ServerState>,
    headers: HeaderMap,
    body: Bytes,
) -> NegResult<Response> {
    let (fmt, parsed) =
        decode_body::<pb::PostMessageRequest, PostMessageJson>(&state, &headers, &body, "PostMessageRequest")?;
    let (topic, sender_id, kind, payload, run_id) = match parsed {
        Ok(p) => (
            p.topic,
            p.sender_id,
            p.kind,
            serde_json::from_str(&p.payload_json).unwrap_or(Value::String(p.payload_json)),
            p.run_id,
        ),
        Err(j) => (j.topic, j.sender_id, j.kind, j.payload, j.run_id),
    };
    let ev = state
        .orchestrator
        .dag_runner()
        .post_board_message(&topic, &sender_id, &kind, payload, run_id.as_deref())
        .map_err(|e| NegotiatedError(fmt, api_err_from_swarm(&state.orchestrator, e)))?;
    let pb_ev = pb::BoardMessage {
        event_id: ev.event_id.clone(),
        topic: ev.topic.as_str().to_owned(),
        sender_id: ev.sender_id.clone(),
        kind: ev.kind.clone(),
        payload_json: serde_json::to_string(&ev.payload).unwrap_or_else(|_| "null".into()),
        timestamp_ms: ev.timestamp_ms,
    };
    Ok(respond_pb_or_json(fmt, StatusCode::OK, &pb_ev, &ev))
}

#[derive(Debug, Deserialize)]
struct ReadBoardJson {
    topic: String,
    #[serde(default)]
    limit: u32,
}

pub(crate) async fn read_board(
    State(state): State<ServerState>,
    headers: HeaderMap,
    body: Bytes,
) -> NegResult<Response> {
    let (fmt, parsed) =
        decode_body::<pb::ReadBoardRequest, ReadBoardJson>(&state, &headers, &body, "ReadBoardRequest")?;
    let (topic, limit) = match parsed {
        Ok(p) => (p.topic, p.limit as usize),
        Err(j) => (j.topic, j.limit as usize),
    };
    let events = state.orchestrator.dag_runner().read_board(&topic, limit);
    let pb_resp = pb::ReadBoardResponse {
        topic: topic.clone(),
        messages: events
            .iter()
            .map(|ev| pb::BoardMessage {
                event_id: ev.event_id.clone(),
                topic: ev.topic.as_str().to_owned(),
                sender_id: ev.sender_id.clone(),
                kind: ev.kind.clone(),
                payload_json: serde_json::to_string(&ev.payload).unwrap_or_else(|_| "null".into()),
                timestamp_ms: ev.timestamp_ms,
            })
            .collect(),
    };
    Ok(respond_pb_or_json(fmt, StatusCode::OK, &pb_resp, &json!({ "topic": topic, "messages": events })))
}

// ----------------------------------------------------------------- Deliberation

#[derive(Debug, Deserialize)]
struct StartDeliberationJson {
    #[serde(default)]
    deliberation_id: Option<String>,
    #[serde(default)]
    min_approvals: u32,
    #[serde(default)]
    max_rounds: u32,
    #[serde(default)]
    require_cross_family_critic: bool,
}

pub(crate) async fn start_deliberation(
    State(state): State<ServerState>,
    headers: HeaderMap,
    body: Bytes,
) -> NegResult<Response> {
    let (fmt, parsed) = decode_body::<pb::StartDeliberationRequest, StartDeliberationJson>(
        &state,
        &headers,
        &body,
        "StartDeliberationRequest",
    )?;
    let (delib_id, min_approvals, max_rounds, cross_family) = match parsed {
        Ok(p) => (p.deliberation_id, p.min_approvals, p.max_rounds, p.require_cross_family_critic),
        Err(j) => (j.deliberation_id, j.min_approvals, j.max_rounds, j.require_cross_family_critic),
    };
    let mut cfg = DeliberationConfig::default();
    if min_approvals > 0 {
        cfg.min_approvals = min_approvals as usize;
    }
    if max_rounds > 0 {
        cfg.max_revision_rounds = max_rounds;
    }
    cfg.require_cross_family_critic = cross_family;
    let snap = state
        .orchestrator
        .dag_runner()
        .start_deliberation(delib_id, cfg)
        .map_err(|e| NegotiatedError(fmt, api_err_from_swarm(&state.orchestrator, e)))?;
    let pb_snap = delib_to_pb(&snap);
    Ok(respond_pb_or_json(fmt, StatusCode::OK, &pb_snap, &snap))
}

#[derive(Debug, Deserialize)]
struct ProposeDeliberationJson {
    deliberation_id: String,
    agent_id: String,
    #[serde(default)]
    proposer_family: Option<String>,
    plan_id: String,
    tasks: Vec<DagTaskSpec>,
    #[serde(default)]
    rationale: String,
}

pub(crate) async fn propose_deliberation(
    State(state): State<ServerState>,
    headers: HeaderMap,
    body: Bytes,
) -> NegResult<Response> {
    let (fmt, parsed) = decode_body::<pb::ProposeDeliberationRequest, ProposeDeliberationJson>(
        &state,
        &headers,
        &body,
        "ProposeDeliberationRequest",
    )?;
    let (delib_id, agent_id, family, dag, rationale) = match parsed {
        Ok(p) => {
            (p.deliberation_id, p.agent_id, p.proposer_family, build_dag_from_pb(&p.plan_id, p.tasks), p.rationale)
        }
        Err(j) => {
            (j.deliberation_id, j.agent_id, j.proposer_family, build_dag_from_json(&j.plan_id, j.tasks), j.rationale)
        }
    };
    let snap = state
        .orchestrator
        .dag_runner()
        .propose_deliberation(&delib_id, &agent_id, family.as_deref(), dag, &rationale)
        .map_err(|e| NegotiatedError(fmt, api_err_from_swarm(&state.orchestrator, e)))?;
    let pb_snap = delib_to_pb(&snap);
    Ok(respond_pb_or_json(fmt, StatusCode::OK, &pb_snap, &snap))
}

#[derive(Debug, Deserialize)]
struct CritiqueDeliberationJson {
    deliberation_id: String,
    critic_id: String,
    #[serde(default)]
    critic_family: Option<String>,
    verdict: String,
    #[serde(default)]
    comments: String,
}

pub(crate) async fn critique_deliberation(
    State(state): State<ServerState>,
    headers: HeaderMap,
    body: Bytes,
) -> NegResult<Response> {
    let (fmt, parsed) = decode_body::<pb::CritiqueDeliberationRequest, CritiqueDeliberationJson>(
        &state,
        &headers,
        &body,
        "CritiqueDeliberationRequest",
    )?;
    let (delib_id, critic_id, family, verdict_raw, comments) = match parsed {
        Ok(p) => (p.deliberation_id, p.critic_id, p.critic_family, p.verdict, p.comments),
        Err(j) => (j.deliberation_id, j.critic_id, j.critic_family, j.verdict, j.comments),
    };
    let verdict = match verdict_raw.trim().to_ascii_lowercase().as_str() {
        "approve" => CritiqueVerdict::Approve,
        "request_changes" => CritiqueVerdict::RequestChanges,
        "reject" => CritiqueVerdict::Reject,
        other => return Err(invalid_req(fmt, format!("unsupported deliberation verdict `{other}`"))),
    };
    let snap = state
        .orchestrator
        .dag_runner()
        .critique_deliberation(&delib_id, &critic_id, family.as_deref(), verdict, &comments)
        .map_err(|e| NegotiatedError(fmt, api_err_from_swarm(&state.orchestrator, e)))?;
    let pb_snap = delib_to_pb(&snap);
    Ok(respond_pb_or_json(fmt, StatusCode::OK, &pb_snap, &snap))
}

#[derive(Debug, Deserialize)]
struct ExecuteDeliberationJson {
    deliberation_id: String,
}

pub(crate) async fn execute_deliberation(
    State(state): State<ServerState>,
    headers: HeaderMap,
    body: Bytes,
) -> NegResult<Response> {
    let (fmt, parsed) = decode_body::<pb::ExecuteDeliberationRequest, ExecuteDeliberationJson>(
        &state,
        &headers,
        &body,
        "ExecuteDeliberationRequest",
    )?;
    let delib_id = match parsed {
        Ok(p) => p.deliberation_id,
        Err(j) => j.deliberation_id,
    };
    let snap = state
        .orchestrator
        .dag_runner()
        .execute_deliberation(&delib_id)
        .map_err(|e| NegotiatedError(fmt, api_err_from_swarm(&state.orchestrator, e)))?;
    let pb_snap = delib_to_pb(&snap);
    Ok(respond_pb_or_json(fmt, StatusCode::OK, &pb_snap, &snap))
}
