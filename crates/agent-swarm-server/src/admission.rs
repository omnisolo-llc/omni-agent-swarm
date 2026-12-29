//! Compile-time declarative RPC & HTTP caller-admission matrix enforced in Axum
//! middleware BEFORE any handler executes.
//!
//! Every protected route registered by `agent-swarm-server` MUST appear in
//! [`RPC_ADMISSION_MATRIX`]. Any undeclared route or unauthorized caller class
//! fails closed with `403 FORBIDDEN` (`RPC_CALLER_DENIED`).

use crate::{ApiError, CallerScope, response_wire_format};
use agent_swarm_proto::rpc_paths;
use axum::extract::{Extension, MatchedPath, Request};
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::Response;

/// Bitmask constants representing caller classes permitted to invoke an RPC.
pub mod caller_class {
    /// Full operator administrator token.
    pub const ADMIN: u8 = 1 << 0;
    /// Shared operator data-plane token (non-admin).
    pub const DATA_PLANE: u8 = 1 << 1;
    /// Tenant-scoped bearer token.
    pub const TENANT: u8 = 1 << 2;
    /// Human operator acting through an authenticated UI session.
    pub const HUMAN_UI: u8 = 1 << 3;
    /// Sandboxed agent token strictly limited to agent-safe workflow/board/memory routes.
    pub const SANDBOXED_AGENT: u8 = 1 << 4;

    pub const OPERATOR_ONLY: u8 = ADMIN | DATA_PLANE;
    pub const OPERATOR_OR_HUMAN: u8 = ADMIN | DATA_PLANE | HUMAN_UI;
    pub const STANDARD_CALLERS: u8 = ADMIN | DATA_PLANE | TENANT | HUMAN_UI;
    pub const AGENT_SAFE_CALLERS: u8 = ADMIN | DATA_PLANE | TENANT | HUMAN_UI | SANDBOXED_AGENT;
}

/// One declarative admission rule evaluated at compile time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RpcAdmissionRule {
    /// HTTP method (`"GET"`, `"POST"`, `"DELETE"`).
    pub method: &'static str,
    /// Axum route template path (e.g. `"/v1/tasks/{id}"` or `rpc_paths::SUBMIT_TASK`).
    pub route: &'static str,
    /// Bitmask of allowed [`caller_class`] values.
    pub allowed_callers: u8,
    /// Stable human-readable capability label for audit/diagnostics.
    pub permission: &'static str,
}

use caller_class::{ADMIN, AGENT_SAFE_CALLERS, OPERATOR_ONLY, OPERATOR_OR_HUMAN, STANDARD_CALLERS};

/// Authoritative compile-time RPC & HTTP caller-admission matrix.
pub const RPC_ADMISSION_MATRIX: &[RpcAdmissionRule] = &[
    // --- Core Tasks & Sessions (HTTP) ---
    RpcAdmissionRule {
        method: "POST",
        route: "/v1/tasks",
        allowed_callers: STANDARD_CALLERS,
        permission: "task.submit",
    },
    RpcAdmissionRule {
        method: "GET",
        route: "/v1/tasks/{id}",
        allowed_callers: STANDARD_CALLERS,
        permission: "task.read",
    },
    RpcAdmissionRule {
        method: "GET",
        route: "/v1/tasks/{id}/events",
        allowed_callers: STANDARD_CALLERS,
        permission: "task.stream",
    },
    RpcAdmissionRule {
        method: "GET",
        route: "/v1/tasks/{id}/trajectory",
        allowed_callers: STANDARD_CALLERS,
        permission: "task.trajectory",
    },
    RpcAdmissionRule {
        method: "POST",
        route: "/v1/tasks/{id}/cancel",
        allowed_callers: STANDARD_CALLERS,
        permission: "task.cancel",
    },
    RpcAdmissionRule {
        method: "POST",
        route: "/v1/sessions/{id}/cancel",
        allowed_callers: STANDARD_CALLERS,
        permission: "session.cancel",
    },
    RpcAdmissionRule {
        method: "GET",
        route: "/v1/sessions/{id}/capsule",
        allowed_callers: STANDARD_CALLERS,
        permission: "session.capsule",
    },
    RpcAdmissionRule {
        method: "DELETE",
        route: "/v1/sessions/{id}",
        allowed_callers: STANDARD_CALLERS,
        permission: "session.close",
    },
    RpcAdmissionRule {
        method: "POST",
        route: "/v1/sessions/{id}/steer",
        allowed_callers: STANDARD_CALLERS,
        permission: "session.steer",
    },
    RpcAdmissionRule {
        method: "POST",
        route: "/v1/sessions/{id}/follow-up",
        allowed_callers: STANDARD_CALLERS,
        permission: "session.follow_up",
    },
    RpcAdmissionRule {
        method: "POST",
        route: "/v1/sessions/{id}/fork",
        allowed_callers: STANDARD_CALLERS,
        permission: "session.fork",
    },
    RpcAdmissionRule {
        method: "POST",
        route: "/v1/sessions/{id}/rewind",
        allowed_callers: STANDARD_CALLERS,
        permission: "session.rewind",
    },
    // --- Pool, Quota & Metrics (HTTP) ---
    RpcAdmissionRule {
        method: "GET",
        route: "/v1/pool/status",
        allowed_callers: OPERATOR_OR_HUMAN,
        permission: "ops.pool_status",
    },
    RpcAdmissionRule {
        method: "GET",
        route: "/v1/quota/status",
        allowed_callers: OPERATOR_OR_HUMAN,
        permission: "ops.quota_status",
    },
    RpcAdmissionRule {
        method: "GET",
        route: "/metrics",
        allowed_callers: OPERATOR_OR_HUMAN,
        permission: "ops.metrics",
    },
    // --- Model Tiering & Quota Scheduler (HTTP) ---
    RpcAdmissionRule {
        method: "GET",
        route: "/v1/models/tiers",
        allowed_callers: STANDARD_CALLERS,
        permission: "tiering.read",
    },
    RpcAdmissionRule {
        method: "POST",
        route: "/v1/models/select",
        allowed_callers: STANDARD_CALLERS,
        permission: "tiering.select",
    },
    RpcAdmissionRule {
        method: "POST",
        route: "/v1/models/plan-workflow",
        allowed_callers: STANDARD_CALLERS,
        permission: "tiering.plan",
    },
    RpcAdmissionRule {
        method: "POST",
        route: "/v1/models/buckets",
        allowed_callers: ADMIN,
        permission: "tiering.admin_buckets",
    },
    RpcAdmissionRule {
        method: "POST",
        route: "/v1/quota/scheduler/tick",
        allowed_callers: ADMIN,
        permission: "tiering.admin_tick",
    },
    RpcAdmissionRule {
        method: "POST",
        route: "/v1/quota/scheduler/probe-result",
        allowed_callers: ADMIN,
        permission: "tiering.admin_probe",
    },
    // --- Workflow, Dispatches, Board, HITL, Memory & Federation (HTTP) ---
    RpcAdmissionRule {
        method: "POST",
        route: "/v1/workflow/runs",
        allowed_callers: STANDARD_CALLERS,
        permission: "workflow.create_run",
    },
    RpcAdmissionRule {
        method: "POST",
        route: "/v1/workflow/dags",
        allowed_callers: STANDARD_CALLERS,
        permission: "workflow.submit_dag",
    },
    RpcAdmissionRule {
        method: "POST",
        route: "/v1/workflow/tasks/claim",
        allowed_callers: AGENT_SAFE_CALLERS,
        permission: "workflow.claim_task",
    },
    RpcAdmissionRule {
        method: "POST",
        route: "/v1/workflow/tasks/update",
        allowed_callers: AGENT_SAFE_CALLERS,
        permission: "workflow.update_task",
    },
    RpcAdmissionRule {
        method: "POST",
        route: "/v1/dispatches/abandon",
        allowed_callers: STANDARD_CALLERS,
        permission: "dispatch.abandon",
    },
    RpcAdmissionRule {
        method: "POST",
        route: "/v1/dispatches/release",
        allowed_callers: STANDARD_CALLERS,
        permission: "dispatch.release",
    },
    RpcAdmissionRule {
        method: "POST",
        route: "/v1/workflow/board/messages",
        allowed_callers: AGENT_SAFE_CALLERS,
        permission: "board.post",
    },
    RpcAdmissionRule {
        method: "POST",
        route: "/v1/workflow/board/read",
        allowed_callers: AGENT_SAFE_CALLERS,
        permission: "board.read",
    },
    RpcAdmissionRule {
        method: "POST",
        route: "/v1/workflow/deliberations/start",
        allowed_callers: STANDARD_CALLERS,
        permission: "deliberation.start",
    },
    RpcAdmissionRule {
        method: "POST",
        route: "/v1/workflow/deliberations/propose",
        allowed_callers: AGENT_SAFE_CALLERS,
        permission: "deliberation.propose",
    },
    RpcAdmissionRule {
        method: "POST",
        route: "/v1/workflow/deliberations/critique",
        allowed_callers: AGENT_SAFE_CALLERS,
        permission: "deliberation.critique",
    },
    RpcAdmissionRule {
        method: "POST",
        route: "/v1/workflow/deliberations/execute",
        allowed_callers: STANDARD_CALLERS,
        permission: "deliberation.execute",
    },
    RpcAdmissionRule {
        method: "POST",
        route: "/v1/hitl/decision-gates",
        allowed_callers: AGENT_SAFE_CALLERS,
        permission: "hitl.create_gate",
    },
    RpcAdmissionRule {
        method: "GET",
        route: "/v1/hitl/permissions",
        allowed_callers: STANDARD_CALLERS,
        permission: "hitl.list_permissions",
    },
    RpcAdmissionRule {
        method: "POST",
        route: "/v1/hitl/permissions/resolve",
        allowed_callers: OPERATOR_OR_HUMAN,
        permission: "hitl.resolve_permission",
    },
    RpcAdmissionRule {
        method: "POST",
        route: "/v1/hitl/questions/answer",
        allowed_callers: STANDARD_CALLERS,
        permission: "hitl.answer_question",
    },
    RpcAdmissionRule {
        method: "POST",
        route: "/v1/memory/query",
        allowed_callers: AGENT_SAFE_CALLERS,
        permission: "memory.query",
    },
    RpcAdmissionRule {
        method: "POST",
        route: "/v1/memory/propose",
        allowed_callers: AGENT_SAFE_CALLERS,
        permission: "memory.propose",
    },
    RpcAdmissionRule {
        method: "GET",
        route: "/v1/federation/dispatches",
        allowed_callers: OPERATOR_ONLY,
        permission: "federation.list",
    },
    // --- Unified Protobuf Service RPCs (/agent_swarm.v1.AgentSwarmService/*) ---
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::SUBMIT_TASK,
        allowed_callers: STANDARD_CALLERS,
        permission: "rpc.submit_task",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::GET_TASK,
        allowed_callers: STANDARD_CALLERS,
        permission: "rpc.get_task",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::STREAM_EVENTS,
        allowed_callers: STANDARD_CALLERS,
        permission: "rpc.stream_events",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::GET_TASK_TRAJECTORY,
        allowed_callers: STANDARD_CALLERS,
        permission: "rpc.get_task_trajectory",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::CANCEL_TASK,
        allowed_callers: STANDARD_CALLERS,
        permission: "rpc.cancel_task",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::CANCEL_SESSION,
        allowed_callers: STANDARD_CALLERS,
        permission: "rpc.cancel_session",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::EXPORT_CAPSULE,
        allowed_callers: STANDARD_CALLERS,
        permission: "rpc.export_capsule",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::CLOSE_SESSION,
        allowed_callers: STANDARD_CALLERS,
        permission: "rpc.close_session",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::GET_POOL_STATUS,
        allowed_callers: OPERATOR_OR_HUMAN,
        permission: "rpc.get_pool_status",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::GET_QUOTA_STATUS,
        allowed_callers: OPERATOR_OR_HUMAN,
        permission: "rpc.get_quota_status",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::GET_MODEL_TIERS,
        allowed_callers: STANDARD_CALLERS,
        permission: "rpc.get_model_tiers",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::SELECT_MODEL,
        allowed_callers: STANDARD_CALLERS,
        permission: "rpc.select_model",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::PLAN_WORKFLOW,
        allowed_callers: STANDARD_CALLERS,
        permission: "rpc.plan_workflow",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::UPDATE_BUCKETS,
        allowed_callers: ADMIN,
        permission: "rpc.update_buckets",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::SCHEDULER_TICK,
        allowed_callers: ADMIN,
        permission: "rpc.scheduler_tick",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::RECORD_PROBE_RESULT,
        allowed_callers: ADMIN,
        permission: "rpc.record_probe_result",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::CREATE_RUN,
        allowed_callers: STANDARD_CALLERS,
        permission: "rpc.create_run",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::SUBMIT_DAG,
        allowed_callers: STANDARD_CALLERS,
        permission: "rpc.submit_dag",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::CLAIM_TASK,
        allowed_callers: AGENT_SAFE_CALLERS,
        permission: "rpc.claim_task",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::UPDATE_WORKFLOW_TASK,
        allowed_callers: AGENT_SAFE_CALLERS,
        permission: "rpc.update_workflow_task",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::ABANDON_DISPATCH,
        allowed_callers: STANDARD_CALLERS,
        permission: "rpc.abandon_dispatch",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::RELEASE_SLOT,
        allowed_callers: STANDARD_CALLERS,
        permission: "rpc.release_slot",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::POST_MESSAGE,
        allowed_callers: AGENT_SAFE_CALLERS,
        permission: "rpc.post_message",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::READ_BOARD,
        allowed_callers: AGENT_SAFE_CALLERS,
        permission: "rpc.read_board",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::START_DELIBERATION,
        allowed_callers: STANDARD_CALLERS,
        permission: "rpc.start_deliberation",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::PROPOSE_DELIBERATION,
        allowed_callers: AGENT_SAFE_CALLERS,
        permission: "rpc.propose_deliberation",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::CRITIQUE_DELIBERATION,
        allowed_callers: AGENT_SAFE_CALLERS,
        permission: "rpc.critique_deliberation",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::EXECUTE_DELIBERATION,
        allowed_callers: STANDARD_CALLERS,
        permission: "rpc.execute_deliberation",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::CREATE_DECISION_GATE,
        allowed_callers: AGENT_SAFE_CALLERS,
        permission: "rpc.create_decision_gate",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::LIST_PENDING_PERMISSIONS,
        allowed_callers: STANDARD_CALLERS,
        permission: "rpc.list_pending_permissions",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::RESOLVE_PERMISSION,
        allowed_callers: OPERATOR_OR_HUMAN,
        permission: "rpc.resolve_permission",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::STEER_SESSION,
        allowed_callers: STANDARD_CALLERS,
        permission: "rpc.steer_session",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::QUEUE_FOLLOW_UP,
        allowed_callers: STANDARD_CALLERS,
        permission: "rpc.queue_follow_up",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::ANSWER_QUESTION,
        allowed_callers: STANDARD_CALLERS,
        permission: "rpc.answer_question",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::FORK_SESSION,
        allowed_callers: STANDARD_CALLERS,
        permission: "rpc.fork_session",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::REWIND_SESSION,
        allowed_callers: STANDARD_CALLERS,
        permission: "rpc.rewind_session",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::QUERY_MEMORY,
        allowed_callers: AGENT_SAFE_CALLERS,
        permission: "rpc.query_memory",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::PROPOSE_MEMORY,
        allowed_callers: AGENT_SAFE_CALLERS,
        permission: "rpc.propose_memory",
    },
    RpcAdmissionRule {
        method: "POST",
        route: rpc_paths::LIST_FEDERATED_DISPATCHES,
        allowed_callers: OPERATOR_ONLY,
        permission: "rpc.list_federated_dispatches",
    },
];

/// Look up the compile-time admission rule for `(method, route)`.
#[must_use]
pub fn lookup_admission_rule(method: &Method, route: &str) -> Option<&'static RpcAdmissionRule> {
    let m = method.as_str();
    RPC_ADMISSION_MATRIX.iter().find(|r| r.method == m && r.route == route)
}

/// Map a [`CallerScope`] to its [`caller_class`] bit.
#[must_use]
pub const fn caller_scope_bit(scope: &CallerScope) -> u8 {
    match scope {
        CallerScope::Admin => caller_class::ADMIN,
        CallerScope::DataPlane => caller_class::DATA_PLANE,
        CallerScope::Tenant(_) => caller_class::TENANT,
        CallerScope::HumanUi => caller_class::HUMAN_UI,
        CallerScope::SandboxedAgent(_) => caller_class::SANDBOXED_AGENT,
    }
}

/// Axum middleware enforcing [`RPC_ADMISSION_MATRIX`] before any handler runs.
pub(crate) async fn rpc_admission_guard(
    Extension(caller): Extension<CallerScope>,
    matched: Option<MatchedPath>,
    req: Request,
    next: Next,
) -> Response {
    let fmt = response_wire_format(req.headers());
    let Some(route) = matched.as_ref().map(MatchedPath::as_str) else {
        return ApiError::new(
            StatusCode::FORBIDDEN,
            "RPC_CALLER_DENIED",
            "route is not declared in the compile-time RPC admission matrix",
        )
        .into_format_response(fmt);
    };
    let Some(rule) = lookup_admission_rule(req.method(), route) else {
        return ApiError::new(
            StatusCode::FORBIDDEN,
            "RPC_CALLER_DENIED",
            format!("route `{} {route}` is not declared in RPC_ADMISSION_MATRIX", req.method()),
        )
        .into_format_response(fmt);
    };
    let bit = caller_scope_bit(&caller);
    if (rule.allowed_callers & bit) == 0 {
        return ApiError::new(
            StatusCode::FORBIDDEN,
            "RPC_CALLER_DENIED",
            format!("caller scope is not permitted for `{}` ({route})", rule.permission),
        )
        .into_format_response(fmt);
    }
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn admission_matrix_has_no_duplicates_and_enforces_least_privilege() {
        let mut seen = HashSet::new();
        for rule in RPC_ADMISSION_MATRIX {
            assert!(
                seen.insert((rule.method, rule.route)),
                "duplicate admission rule for {} {}",
                rule.method,
                rule.route
            );
            assert_ne!(rule.allowed_callers, 0, "empty caller mask for {}", rule.route);
        }
        // SandboxedAgent is strictly denied admin, pool/quota, and permission resolution.
        for denied in [
            rpc_paths::UPDATE_BUCKETS,
            rpc_paths::SCHEDULER_TICK,
            rpc_paths::GET_POOL_STATUS,
            rpc_paths::RESOLVE_PERMISSION,
            rpc_paths::LIST_FEDERATED_DISPATCHES,
            "/v1/hitl/permissions/resolve",
            "/v1/models/buckets",
        ] {
            let rule = lookup_admission_rule(&Method::POST, denied)
                .or_else(|| lookup_admission_rule(&Method::GET, denied))
                .unwrap_or_else(|| panic!("missing rule for {denied}"));
            assert_eq!(
                rule.allowed_callers & caller_class::SANDBOXED_AGENT,
                0,
                "SandboxedAgent must never access {denied}"
            );
        }
        // SandboxedAgent IS permitted on agent-safe board/task/memory routes.
        for allowed in [
            rpc_paths::CLAIM_TASK,
            rpc_paths::POST_MESSAGE,
            rpc_paths::QUERY_MEMORY,
            rpc_paths::PROPOSE_MEMORY,
            rpc_paths::CREATE_DECISION_GATE,
        ] {
            let rule = lookup_admission_rule(&Method::POST, allowed).unwrap();
            assert_ne!(rule.allowed_callers & caller_class::SANDBOXED_AGENT, 0);
        }
    }
}
