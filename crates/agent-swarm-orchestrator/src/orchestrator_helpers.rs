//! Extracted pure routing, fencing, capsule budgeting, and RAII lease guards
//! shared by [`crate::SwarmOrchestrator`].

use crate::hitl_broker::QueuedSessionMessage;
use crate::router::RouteDecision;
use agent_swarm_core::{
    FenceToken, IsolationMode, QueuedMessageDelivery, SessionCapsule, SessionId, SlotId, SwarmError, TaskRequest,
    WorkspaceIsolation, now_ms,
};
use agent_swarm_harnesses::direct_api::META_USER_PROMPT;
use agent_swarm_quota::{AuthPool, QuotaFrame, QuotaFrameParser, Reservation, SlotLease, UsageLedger};
use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};

/// Prepend any drained operator steering / follow-up messages ahead of `prompt`.
///
/// Returns `Cow::Borrowed(prompt)` without allocating when `queued` is empty.
pub(crate) fn compose_prompt_with_queued_messages<'a>(
    prompt: &'a str,
    queued: &[QueuedSessionMessage],
) -> Cow<'a, str> {
    let non_empty: Vec<&QueuedSessionMessage> = queued.iter().filter(|m| !m.content.trim().is_empty()).collect();
    if non_empty.is_empty() {
        return Cow::Borrowed(prompt);
    }
    let mut out = String::new();
    for msg in non_empty {
        let header = match msg.delivery {
            QueuedMessageDelivery::DeliverOnNextStep => "[Operator Steering]",
            QueuedMessageDelivery::DeliverWhenIdle => "[Queued Follow-Up]",
        };
        if !out.is_empty() {
            out.push_str("\n\n");
        }
        out.push_str(header);
        out.push('\n');
        out.push_str(msg.content.trim());
    }
    if !prompt.trim().is_empty() {
        out.push_str("\n\n");
        out.push_str(prompt);
    }
    Cow::Owned(out)
}

/// Apply drained steering / follow-up messages to both `req.prompt` and any
/// explicit `META_USER_PROMPT` metadata (used by `DirectApiDriver` on Turn 1 of
/// fresh, rehydrated, or rotated sessions so `call_ai` never drops steering).
pub(crate) fn apply_queued_messages_to_request<'a>(
    req: &'a TaskRequest,
    queued: &[QueuedSessionMessage],
) -> (Cow<'a, TaskRequest>, Cow<'a, str>) {
    let effective_prompt = compose_prompt_with_queued_messages(&req.prompt, queued);
    if matches!(effective_prompt, Cow::Borrowed(_)) {
        return (Cow::Borrowed(req), effective_prompt);
    }
    let effective_req = match req.metadata.get(META_USER_PROMPT).map(String::as_str).filter(|s| !s.trim().is_empty()) {
        Some(raw_user) => {
            let mut cloned = req.clone();
            cloned.metadata.insert(
                META_USER_PROMPT.to_owned(),
                compose_prompt_with_queued_messages(raw_user, queued).into_owned(),
            );
            Cow::Owned(cloned)
        }
        None => Cow::Borrowed(req),
    };
    (effective_req, effective_prompt)
}

/// Build the failover routing decision used when a reused session's credential is unavailable.
pub(crate) fn build_failover_route_decision(
    req: &TaskRequest,
    session_id: &SessionId,
    shared_session: bool,
    capsule: Option<SessionCapsule>,
) -> RouteDecision {
    match req.isolation_mode {
        Some(IsolationMode::PerSessionMicroVm) => RouteDecision::Dedicated {
            session_id: session_id.clone(),
            min_tier: req.effective_min_tier(),
            teardown_on_complete: true,
            import: capsule,
        },
        Some(IsolationMode::SharedSandbox) => RouteDecision::Shared {
            session_id: session_id.clone(),
            min_tier: req.effective_min_tier(),
            workspace_mode: WorkspaceIsolation::CleanScratch,
            import: capsule,
        },
        None if shared_session => RouteDecision::Shared {
            session_id: session_id.clone(),
            min_tier: req.effective_min_tier(),
            workspace_mode: WorkspaceIsolation::CleanScratch,
            import: capsule,
        },
        None => RouteDecision::Fresh {
            session_id: session_id.clone(),
            reuse_warm_sandbox: true,
            workspace_mode: WorkspaceIsolation::CleanScratch,
            import: capsule,
        },
    }
}

/// Detect a quota-exhaustion frame in a harness error.
pub(crate) fn quota_frame(err: &SwarmError) -> Option<QuotaFrame> {
    match err {
        SwarmError::QuotaExhausted { retry_after_ms } => Some(QuotaFrame {
            retry_after_ms: retry_after_ms.unwrap_or(60_000),
            reset_at_ms: now_ms().saturating_add(retry_after_ms.unwrap_or(60_000)),
            clamped: false,
            reason: "quota exhausted".into(),
        }),
        SwarmError::Harness(msg) | SwarmError::Protocol(msg) => QuotaFrameParser::parse_text(msg, now_ms()),
        _ => None,
    }
}

/// Errors eligible to advance to the next configured fallback harness in
/// `TaskRequest::fallback_harnesses`. Terminal caller/policy/deadline errors
/// never fail over.
pub(crate) fn is_fallback_eligible_error(err: &SwarmError) -> bool {
    matches!(
        err,
        SwarmError::QuotaExhausted { .. }
            | SwarmError::NoCapacity(_)
            | SwarmError::Harness(_)
            | SwarmError::Protocol(_)
            | SwarmError::Io(_)
    )
}

/// RAII guard tracking an in-flight `create_slot_inner` call (pooled or dedicated).
pub(crate) struct InFlightCreateGuard<'a>(&'a AtomicUsize);

impl<'a> InFlightCreateGuard<'a> {
    pub(crate) fn new(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self(counter)
    }
}

impl Drop for InFlightCreateGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// RAII guard ensuring an acquired auth lease is always released.
pub(crate) struct AuthLeaseGuard<'a> {
    auth_pool: &'a AuthPool,
    lease: Option<SlotLease>,
}

impl<'a> AuthLeaseGuard<'a> {
    pub(crate) fn new(auth_pool: &'a AuthPool, lease: Option<SlotLease>) -> Self {
        Self { auth_pool, lease }
    }

    pub(crate) fn as_ref(&self) -> Option<&SlotLease> {
        self.lease.as_ref()
    }

    pub(crate) fn release_now(&mut self) {
        if let Some(lease) = self.lease.take() {
            self.auth_pool.release(&lease);
        }
    }

    pub(crate) fn release_and_take_slot_id(&mut self) -> Option<String> {
        self.lease.take().map(|lease| {
            self.auth_pool.release(&lease);
            lease.slot_id
        })
    }
}

impl Drop for AuthLeaseGuard<'_> {
    fn drop(&mut self) {
        self.release_now();
    }
}

/// RAII guard ensuring a budget ledger reservation is always committed or released.
pub(crate) struct BudgetReservationGuard<'a> {
    ledger: &'a UsageLedger,
    reservation: Option<Reservation>,
}

impl<'a> BudgetReservationGuard<'a> {
    pub(crate) fn new(ledger: &'a UsageLedger, reservation: Option<Reservation>) -> Self {
        Self { ledger, reservation }
    }

    pub(crate) fn commit(&mut self, usage: &agent_swarm_core::Usage) {
        if let Some(res) = self.reservation.take() {
            if usage.cost_micro_usd > res.amount_micro_usd {
                tracing::warn!(
                    tenant = %res.scope.tenant,
                    reserved_micro_usd = res.amount_micro_usd,
                    actual_micro_usd = usage.cost_micro_usd,
                    "committed usage exceeded reserved budget"
                );
            }
            self.ledger.commit(res, usage);
        }
    }

    pub(crate) fn release_now(&mut self) {
        if let Some(res) = self.reservation.take() {
            self.ledger.release(res);
        }
    }
}

impl Drop for BudgetReservationGuard<'_> {
    fn drop(&mut self) {
        self.release_now();
    }
}

pub(crate) fn insert_bounded_entry<V>(
    map: &mut HashMap<SessionId, V>,
    order: &mut VecDeque<SessionId>,
    sid: &SessionId,
    value: V,
    cap: usize,
) {
    let cap = cap.max(64);
    if map.insert(sid.clone(), value).is_none() {
        order.push_back(sid.clone());
    }
    while order.len() > cap {
        if let Some(old) = order.pop_front() {
            map.remove(&old);
        }
    }
}

pub(crate) fn truncate_capsule_to_budget(capsule: &mut SessionCapsule, max_bytes: usize) {
    let budget = max_bytes.max(1024);
    let est = |c: &SessionCapsule| -> usize {
        let mut n = c.session_id.as_str().len()
            + c.summary.as_ref().map_or(0, String::len)
            + c.workspace_ref.as_ref().map_or(0, String::len);
        for (k, v) in &c.metadata {
            n = n.saturating_add(k.len()).saturating_add(v.len());
        }
        for t in &c.turns {
            n = n.saturating_add(t.content.len()).saturating_add(16);
        }
        n
    };
    while est(capsule) > budget && !capsule.turns.is_empty() {
        capsule.turns.remove(0);
    }
}

/// Normalize a [`SlotId`] into a DNS-1123-safe sandbox id (`<= 55` bytes).
pub(crate) fn dns_safe_sandbox_id(slot_id: &SlotId) -> String {
    let mut out = String::with_capacity(slot_id.as_str().len());
    for b in slot_id.as_str().bytes() {
        if b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' {
            out.push(b as char);
        } else if b.is_ascii_uppercase() {
            out.push(b.to_ascii_lowercase() as char);
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    let mut s = if trimmed.is_empty() { "sbx-0".to_owned() } else { trimmed.to_owned() };
    s.truncate(55);
    while s.ends_with('-') {
        s.pop();
    }
    if s.is_empty() { "sbx-0".to_owned() } else { s }
}

/// Record a retired fence into a bounded map/queue pair.
pub(crate) fn record_retired_fence_map(
    retired_fences: &mut HashMap<SessionId, FenceToken>,
    order: &mut VecDeque<SessionId>,
    sid: &SessionId,
    fence: FenceToken,
    cap: usize,
) {
    insert_bounded_entry(retired_fences, order, sid, fence, cap);
}
