//! Unified HTTP + Protobuf handlers for bounded multi-agent plan deliberation
//! (`StartDeliberation`, `ProposeDeliberation`, `CritiqueDeliberation`,
//! `ExecuteDeliberation`).

use super::{
    build_dag_from_json, build_dag_from_pb, decode_body, delib_to_pb, ensure_agent_identity, invalid_req,
    respond_pb_or_json,
};
use crate::{CallerScope, NegResult, NegotiatedError, ServerState, api_err_from_swarm, pb};
use agent_swarm_workflow::{CritiqueVerdict, DagTaskSpec, DeliberationConfig};
use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use serde::Deserialize;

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
    Extension(caller): Extension<CallerScope>,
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
    ensure_agent_identity(fmt, &agent_id, &caller, "agent_id")?;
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
