//! Async HITL (`PermissionGate`, `DecisionGate`, `SteerSession`,
//! `QueueFollowUp`, `AnswerQuestion`), checkpoints (`ForkSession`,
//! `RewindSession`), durable memory (`QueryMemory`, `ProposeMemory`), and
//! federation HTTP/Protobuf handlers.

use super::{decode_body, ensure_run_tenant, ensure_session_tenant, forbidden_req, invalid_req, respond_pb_or_json};
use crate::{
    CallerScope, NegResult, NegotiatedError, ServerState, WireFormat, api_err_from_swarm, decode_pb, pb,
    request_wire_format, response_wire_format,
};
use agent_swarm_core::{ApprovalActor, PermissionApproval, PermissionScope, QueuedMessageDelivery, SessionId};
use agent_swarm_memory::MemoryScope;
use axum::body::Bytes;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use serde::Deserialize;
use serde_json::{Value, json};

fn gate_to_pb(g: &agent_swarm_orchestrator::DecisionGateRecord) -> pb::DecisionGateRecord {
    pb::DecisionGateRecord {
        gate_id: g.gate_id.clone(),
        run_id: g.run_id.clone(),
        session_id: g.session_id.clone(),
        kind: g.kind.clone(),
        prompt: g.prompt.clone(),
        options: g.options.clone(),
        status: g.status.clone(),
        answer_json: g.answer.as_ref().and_then(|v| serde_json::to_string(v).ok()),
        actor: g.actor.clone(),
        created_at_ms: g.created_at_ms,
        resolved_at_ms: g.resolved_at_ms,
    }
}

fn checkpoint_to_pb(cp: &agent_swarm_core::SessionCheckpoint) -> pb::SessionCheckpointRecord {
    let status = serde_json::to_value(cp.status)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| "running".into());
    pb::SessionCheckpointRecord {
        session_id: cp.session_id.clone(),
        harness_id: cp.harness_id.clone(),
        working_dir: cp.working_dir.clone(),
        status,
        parent_session_id: cp.parent_session_id.clone(),
        lineage_depth: cp.lineage_depth,
        worktree_path: cp.worktree_path.clone(),
        storage_generation: cp.storage_generation.clone(),
        metadata: cp.metadata.clone(),
    }
}

// ----------------------------------------------------------------- HITL Permissions, Questions & Steering

#[derive(Debug, Deserialize)]
struct CreateGateJson {
    #[serde(default)]
    run_id: Option<String>,
    session_id: String,
    #[serde(default)]
    kind: String,
    prompt: String,
    #[serde(default)]
    options: Vec<String>,
}

pub(crate) async fn create_decision_gate(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    headers: HeaderMap,
    body: Bytes,
) -> NegResult<Response> {
    let (fmt, parsed) = decode_body::<pb::CreateDecisionGateRequest, CreateGateJson>(
        &state,
        &headers,
        &body,
        "CreateDecisionGateRequest",
    )?;
    let (run_id, session_id, kind, prompt, options) = match parsed {
        Ok(p) => (p.run_id, p.session_id, p.kind, p.prompt, p.options),
        Err(j) => (j.run_id, j.session_id, j.kind, j.prompt, j.options),
    };
    ensure_session_tenant(&state, fmt, &session_id, &caller)?;
    if let Some(ref rid) = run_id {
        ensure_run_tenant(&state, fmt, rid, &caller)?;
    }
    let (gate, _rx) = state
        .orchestrator
        .hitl_broker()
        .ask_human(run_id, &SessionId::new(session_id), &kind, &prompt, options)
        .map_err(|e| NegotiatedError(fmt, api_err_from_swarm(&state.orchestrator, e)))?;
    let pb_gate = gate_to_pb(&gate);
    Ok(respond_pb_or_json(fmt, StatusCode::OK, &pb_gate, &gate))
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct ListPermissionsQuery {
    #[serde(default)]
    session_id: Option<String>,
}

pub(crate) async fn list_pending_permissions(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    Query(q): Query<ListPermissionsQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> NegResult<Response> {
    let fmt = response_wire_format(&headers);
    let session_filter = if !body.is_empty() && request_wire_format(&headers, true).ok() == Some(WireFormat::Protobuf) {
        let req: pb::ListPendingPermissionsRequest = decode_pb(&state, &body, fmt, "ListPendingPermissionsRequest")?;
        req.session_id
    } else {
        q.session_id
    };
    let reveal_nonce = state.can_act_as_human_ui(&caller);
    let mut items = state.orchestrator.hitl_broker().list_pending_permissions(session_filter.as_deref());
    if let Some(tenant) = caller.tenant() {
        items.retain(|r| {
            state.orchestrator.session_owner(&SessionId::new(r.session_id.clone())).and_then(|o| o).as_deref()
                == Some(tenant)
        });
    }
    if !reveal_nonce {
        for r in &mut items {
            r.ui_nonce.clear();
        }
    }
    let pb_resp = pb::ListPendingPermissionsResponse {
        requests: items
            .iter()
            .map(|r| pb::PendingPermission {
                request_id: r.request_id.clone(),
                session_id: r.session_id.clone(),
                task_id: r.task_id.clone(),
                tool_name: r.tool_name.clone(),
                input_digest: r.input_digest.clone(),
                command: r.command.clone(),
                ui_nonce: r.ui_nonce.clone(),
                created_at_ms: r.created_at_ms,
            })
            .collect(),
    };
    Ok(respond_pb_or_json(fmt, StatusCode::OK, &pb_resp, &json!({ "requests": items })))
}

#[derive(Debug, Deserialize)]
struct ResolvePermissionJson {
    request_id: String,
    approve: bool,
    actor_kind: String,
    #[serde(default)]
    ui_nonce: Option<String>,
    #[serde(default)]
    coordinator_id: Option<String>,
    #[serde(default)]
    input_digest: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    pattern: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

pub(crate) async fn resolve_permission(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    headers: HeaderMap,
    body: Bytes,
) -> NegResult<Response> {
    let (fmt, parsed) = decode_body::<pb::ResolvePermissionRequest, ResolvePermissionJson>(
        &state,
        &headers,
        &body,
        "ResolvePermissionRequest",
    )?;
    let (request_id, approve, actor_kind, ui_nonce, coordinator_id, input_digest, scope_s, pattern, reason) =
        match parsed {
            Ok(p) => (
                p.request_id,
                p.approve,
                p.actor_kind,
                p.ui_nonce,
                p.coordinator_id,
                p.input_digest,
                p.scope,
                p.pattern,
                p.reason,
            ),
            Err(j) => (
                j.request_id,
                j.approve,
                j.actor_kind,
                j.ui_nonce,
                j.coordinator_id,
                j.input_digest,
                j.scope,
                j.pattern,
                j.reason,
            ),
        };
    let actor_norm = actor_kind.trim().to_ascii_lowercase();
    if (approve || actor_norm == "human_ui") && !state.can_act_as_human_ui(&caller) {
        return Err(forbidden_req(
            fmt,
            "only an authenticated HumanUi caller may approve permissions or present actor_kind=human_ui",
        ));
    }
    if caller.tenant().is_some() {
        let sid = state.orchestrator.hitl_broker().pending_permission_session_id(&request_id).ok_or_else(|| {
            NegotiatedError(
                fmt,
                crate::ApiError::new(
                    StatusCode::NOT_FOUND,
                    "PERMISSION_NOT_FOUND",
                    format!("pending permission `{request_id}` not found"),
                ),
            )
        })?;
        ensure_session_tenant(&state, fmt, &sid, &caller)?;
    }
    let actor = match actor_norm.as_str() {
        "human_ui" => ApprovalActor::HumanUi { ui_nonce: ui_nonce.unwrap_or_default() },
        "coordinator" => ApprovalActor::Coordinator { coordinator_id: coordinator_id.unwrap_or_default() },
        "background_agent" => ApprovalActor::BackgroundAgent { agent_id: coordinator_id.unwrap_or_default() },
        other => return Err(invalid_req(fmt, format!("unsupported actor_kind `{other}`"))),
    };

    if approve {
        let scope = match scope_s.as_deref().unwrap_or("once") {
            "once" => PermissionScope::Once,
            "for_this_session" => PermissionScope::ForThisSession,
            "always" => PermissionScope::Always { pattern: pattern.unwrap_or_default() },
            other => return Err(invalid_req(fmt, format!("unsupported scope `{other}`"))),
        };
        let grant = state
            .orchestrator
            .hitl_broker()
            .approve_permission(PermissionApproval {
                request_id: request_id.clone(),
                actor,
                input_digest: input_digest.unwrap_or_default(),
                scope,
            })
            .map_err(|e| NegotiatedError(fmt, api_err_from_swarm(&state.orchestrator, e)))?;
        let pb_resp = pb::ResolvePermissionResponse {
            request_id: grant.request_id.clone(),
            approved: true,
            detail: "approved".into(),
        };
        Ok(respond_pb_or_json(fmt, StatusCode::OK, &pb_resp, &json!({ "approved": true, "grant": grant })))
    } else {
        let denial = state
            .orchestrator
            .hitl_broker()
            .deny_permission(&request_id, &actor, reason.as_deref().unwrap_or(""))
            .map_err(|e| NegotiatedError(fmt, api_err_from_swarm(&state.orchestrator, e)))?;
        let pb_resp = pb::ResolvePermissionResponse {
            request_id: denial.request_id.clone(),
            approved: false,
            detail: denial.reason.clone(),
        };
        Ok(respond_pb_or_json(fmt, StatusCode::OK, &pb_resp, &json!({ "approved": false, "denial": denial })))
    }
}

#[derive(Debug, Deserialize)]
struct SessionMessageJson {
    #[serde(default)]
    session_id: Option<String>,
    content: String,
}

async fn enqueue_session_msg_inner(
    state: ServerState,
    caller: CallerScope,
    path_sid: Option<String>,
    headers: HeaderMap,
    body: Bytes,
    delivery: QueuedMessageDelivery,
) -> NegResult<Response> {
    let (fmt, parsed) = if matches!(delivery, QueuedMessageDelivery::DeliverOnNextStep) {
        let (f, res) =
            decode_body::<pb::SteerSessionRequest, SessionMessageJson>(&state, &headers, &body, "SteerSessionRequest")?;
        (f, res.map(|p| (p.session_id, p.content)).map_err(|j| (j.session_id, j.content)))
    } else {
        let (f, res) = decode_body::<pb::QueueFollowUpRequest, SessionMessageJson>(
            &state,
            &headers,
            &body,
            "QueueFollowUpRequest",
        )?;
        (f, res.map(|p| (p.session_id, p.content)).map_err(|j| (j.session_id, j.content)))
    };
    let (sid, content) = match parsed {
        Ok((s, c)) => (s, c),
        Err((opt_s, c)) => (path_sid.or(opt_s).unwrap_or_default(), c),
    };
    if sid.trim().is_empty() {
        return Err(invalid_req(fmt, "session_id is required"));
    }
    ensure_session_tenant(&state, fmt, &sid, &caller)?;
    let msg = state
        .orchestrator
        .hitl_broker()
        .enqueue_session_message(&SessionId::new(sid), &content, delivery)
        .map_err(|e| NegotiatedError(fmt, api_err_from_swarm(&state.orchestrator, e)))?;
    let mode_s = match msg.delivery {
        QueuedMessageDelivery::DeliverOnNextStep => "deliver_on_next_step",
        QueuedMessageDelivery::DeliverWhenIdle => "deliver_when_idle",
    };
    let pb_resp = pb::QueuedMessageResponse {
        message_id: msg.message_id.clone(),
        session_id: msg.session_id.clone(),
        delivery_mode: mode_s.into(),
        created_at_ms: msg.created_at_ms,
    };
    Ok(respond_pb_or_json(fmt, StatusCode::OK, &pb_resp, &msg))
}

pub(crate) async fn steer_session_http(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> NegResult<Response> {
    enqueue_session_msg_inner(state, caller, Some(id), headers, body, QueuedMessageDelivery::DeliverOnNextStep).await
}

pub(crate) async fn steer_session_rpc(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    headers: HeaderMap,
    body: Bytes,
) -> NegResult<Response> {
    enqueue_session_msg_inner(state, caller, None, headers, body, QueuedMessageDelivery::DeliverOnNextStep).await
}

pub(crate) async fn queue_follow_up_http(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> NegResult<Response> {
    enqueue_session_msg_inner(state, caller, Some(id), headers, body, QueuedMessageDelivery::DeliverWhenIdle).await
}

pub(crate) async fn queue_follow_up_rpc(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    headers: HeaderMap,
    body: Bytes,
) -> NegResult<Response> {
    enqueue_session_msg_inner(state, caller, None, headers, body, QueuedMessageDelivery::DeliverWhenIdle).await
}

#[derive(Debug, Deserialize)]
struct AnswerQuestionJson {
    gate_id: String,
    answer: Value,
    #[serde(default = "default_human_actor")]
    actor: String,
}

fn default_human_actor() -> String {
    "human_ui".into()
}

pub(crate) async fn answer_question(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    headers: HeaderMap,
    body: Bytes,
) -> NegResult<Response> {
    let (fmt, parsed) =
        decode_body::<pb::AnswerQuestionRequest, AnswerQuestionJson>(&state, &headers, &body, "AnswerQuestionRequest")?;
    let (gate_id, answer, actor) = match parsed {
        Ok(p) => (
            p.gate_id,
            serde_json::from_str(&p.answer_json).unwrap_or(Value::String(p.answer_json)),
            if p.actor.trim().is_empty() { "human_ui".into() } else { p.actor },
        ),
        Err(j) => (j.gate_id, j.answer, j.actor),
    };
    if caller.tenant().is_some() {
        let existing = state
            .orchestrator
            .state_store()
            .get_decision_gate(&gate_id)
            .map_err(|e| NegotiatedError(fmt, api_err_from_swarm(&state.orchestrator, e)))?
            .ok_or_else(|| {
                NegotiatedError(
                    fmt,
                    crate::ApiError::new(
                        StatusCode::NOT_FOUND,
                        "GATE_NOT_FOUND",
                        format!("decision gate `{gate_id}` not found"),
                    ),
                )
            })?;
        if let Some(ref rid) = existing.run_id {
            ensure_run_tenant(&state, fmt, rid, &caller)?;
        } else {
            ensure_session_tenant(&state, fmt, &existing.session_id, &caller)?;
        }
    }
    let gate = state
        .orchestrator
        .hitl_broker()
        .answer_question(&gate_id, answer, &actor)
        .map_err(|e| NegotiatedError(fmt, api_err_from_swarm(&state.orchestrator, e)))?;
    let pb_gate = gate_to_pb(&gate);
    Ok(respond_pb_or_json(fmt, StatusCode::OK, &pb_gate, &gate))
}

// ----------------------------------------------------------------- Checkpoints (Fork / Rewind), Memory & Federation

#[derive(Debug, Deserialize)]
struct ForkSessionJson {
    #[serde(default)]
    parent_session_id: Option<String>,
    #[serde(default)]
    child_session_id: Option<String>,
    #[serde(default)]
    child_working_dir: Option<String>,
    #[serde(default)]
    child_worktree_path: Option<String>,
    #[serde(default)]
    max_lineage_depth: u32,
}

async fn fork_session_inner(
    state: ServerState,
    caller: CallerScope,
    path_sid: Option<String>,
    headers: HeaderMap,
    body: Bytes,
) -> NegResult<Response> {
    let (fmt, parsed) =
        decode_body::<pb::ForkSessionRequest, ForkSessionJson>(&state, &headers, &body, "ForkSessionRequest")?;
    let (parent_id, child_id, child_wd, child_wt, max_depth) = match parsed {
        Ok(p) => {
            (p.parent_session_id, p.child_session_id, p.child_working_dir, p.child_worktree_path, p.max_lineage_depth)
        }
        Err(j) => (
            path_sid.or(j.parent_session_id).unwrap_or_default(),
            j.child_session_id,
            j.child_working_dir,
            j.child_worktree_path,
            j.max_lineage_depth,
        ),
    };
    ensure_session_tenant(&state, fmt, &parent_id, &caller)?;
    let cp = state
        .orchestrator
        .session_coordinator()
        .fork_session(&parent_id, child_id, child_wd, child_wt, max_depth)
        .map_err(|e| NegotiatedError(fmt, api_err_from_swarm(&state.orchestrator, e)))?;
    let pb_cp = checkpoint_to_pb(&cp);
    Ok(respond_pb_or_json(fmt, StatusCode::OK, &pb_cp, &cp))
}

pub(crate) async fn fork_session_http(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> NegResult<Response> {
    fork_session_inner(state, caller, Some(id), headers, body).await
}

pub(crate) async fn fork_session_rpc(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    headers: HeaderMap,
    body: Bytes,
) -> NegResult<Response> {
    fork_session_inner(state, caller, None, headers, body).await
}

#[derive(Debug, Deserialize)]
struct RewindSessionJson {
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    target_turn: Option<u64>,
    #[serde(default)]
    restore_workspace_ref: Option<String>,
}

async fn rewind_session_inner(
    state: ServerState,
    caller: CallerScope,
    path_sid: Option<String>,
    headers: HeaderMap,
    body: Bytes,
) -> NegResult<Response> {
    let (fmt, parsed) =
        decode_body::<pb::RewindSessionRequest, RewindSessionJson>(&state, &headers, &body, "RewindSessionRequest")?;
    let (sid, target_turn, ws_ref) = match parsed {
        Ok(p) => (p.session_id, p.target_turn, p.restore_workspace_ref),
        Err(j) => (path_sid.or(j.session_id).unwrap_or_default(), j.target_turn, j.restore_workspace_ref),
    };
    ensure_session_tenant(&state, fmt, &sid, &caller)?;
    let cp = state
        .orchestrator
        .session_coordinator()
        .rewind_session(&sid, target_turn, ws_ref)
        .map_err(|e| NegotiatedError(fmt, api_err_from_swarm(&state.orchestrator, e)))?;
    let pb_cp = checkpoint_to_pb(&cp);
    Ok(respond_pb_or_json(fmt, StatusCode::OK, &pb_cp, &cp))
}

pub(crate) async fn rewind_session_http(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> NegResult<Response> {
    rewind_session_inner(state, caller, Some(id), headers, body).await
}

pub(crate) async fn rewind_session_rpc(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    headers: HeaderMap,
    body: Bytes,
) -> NegResult<Response> {
    rewind_session_inner(state, caller, None, headers, body).await
}

#[derive(Debug, Deserialize)]
struct QueryMemoryJson {
    namespace: String,
    #[serde(default)]
    query: String,
    #[serde(default = "default_mem_limit")]
    limit: u32,
}

fn default_mem_limit() -> u32 {
    10
}

pub(crate) async fn query_memory(
    State(state): State<ServerState>,
    headers: HeaderMap,
    body: Bytes,
) -> NegResult<Response> {
    let (fmt, parsed) =
        decode_body::<pb::QueryMemoryRequest, QueryMemoryJson>(&state, &headers, &body, "QueryMemoryRequest")?;
    let (ns, q, limit) = match parsed {
        Ok(p) => (p.namespace, p.query, p.limit as usize),
        Err(j) => (j.namespace, j.query, j.limit as usize),
    };
    let hits = state
        .orchestrator
        .dag_runner()
        .query_memory(&ns, &q, limit)
        .map_err(|e| NegotiatedError(fmt, api_err_from_swarm(&state.orchestrator, e)))?;
    let pb_resp = pb::QueryMemoryResponse {
        hits: hits
            .iter()
            .map(|h| pb::MemoryHitRecord {
                memory_id: h.record.memory_id.clone(),
                namespace: h.record.namespace.clone(),
                key: h.record.key.clone(),
                title: h.record.title.clone(),
                content: h.record.content.clone(),
                score: h.hybrid_score,
            })
            .collect(),
    };
    Ok(respond_pb_or_json(fmt, StatusCode::OK, &pb_resp, &json!({ "hits": hits })))
}

#[derive(Debug, Deserialize)]
struct ProposeMemoryJson {
    namespace: String,
    key: String,
    title: String,
    content: String,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    auto_accept: bool,
}

pub(crate) async fn propose_memory(
    State(state): State<ServerState>,
    headers: HeaderMap,
    body: Bytes,
) -> NegResult<Response> {
    let (fmt, parsed) =
        decode_body::<pb::ProposeMemoryRequest, ProposeMemoryJson>(&state, &headers, &body, "ProposeMemoryRequest")?;
    let (ns, key, title, content, tags, auto_accept) = match parsed {
        Ok(p) => (p.namespace, p.key, p.title, p.content, p.tags, p.auto_accept),
        Err(j) => (j.namespace, j.key, j.title, j.content, j.tags, j.auto_accept),
    };
    let (prop, accepted) = state
        .orchestrator
        .dag_runner()
        .propose_memory(&ns, MemoryScope::Project, &key, &title, &content, tags, None, auto_accept)
        .map_err(|e| NegotiatedError(fmt, api_err_from_swarm(&state.orchestrator, e)))?;
    let pb_resp = pb::MemoryProposalRecord {
        proposal_id: prop.proposal_id.clone(),
        namespace: prop.namespace.clone(),
        key: prop.key.clone(),
        status: prop.status.as_str().to_owned(),
        accepted_memory_id: accepted.as_ref().map(|r| r.memory_id.clone()),
    };
    Ok(respond_pb_or_json(fmt, StatusCode::OK, &pb_resp, &json!({ "proposal": prop, "accepted": accepted })))
}

pub(crate) async fn list_federated_dispatches(
    State(state): State<ServerState>,
    headers: HeaderMap,
    body: Bytes,
) -> NegResult<Response> {
    let fmt = response_wire_format(&headers);
    if !body.is_empty() && request_wire_format(&headers, true).ok() == Some(WireFormat::Protobuf) {
        let _req: pb::ListFederatedDispatchesRequest = decode_pb(&state, &body, fmt, "ListFederatedDispatchesRequest")?;
    }
    let items = state
        .orchestrator
        .state_store()
        .list_federated_dispatches()
        .map_err(|e| NegotiatedError(fmt, api_err_from_swarm(&state.orchestrator, e)))?;
    let pb_resp = pb::ListFederatedDispatchesResponse {
        dispatches: items
            .iter()
            .map(|d| pb::FederatedDispatchRecord {
                federated_id: d.federated_id.clone(),
                local_task_id: d.local_task_id.clone(),
                target_endpoint: d.target_endpoint.clone(),
                remote_task_id: d.remote_task_id.clone(),
                status: d.status.clone(),
                seq: d.seq,
                redactions_applied: d.redactions_applied,
                created_at_ms: d.created_at_ms,
                updated_at_ms: d.updated_at_ms,
            })
            .collect(),
    };
    Ok(respond_pb_or_json(fmt, StatusCode::OK, &pb_resp, &json!({ "dispatches": items })))
}
