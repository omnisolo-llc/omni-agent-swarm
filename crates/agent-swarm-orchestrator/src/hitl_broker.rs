//! Async Human-in-the-Loop (HITL) permission queue, DecisionGate / Question
//! broker, and mid-turn steering / queued follow-up message controller.
//!
//! Backed by [`agent_swarm_core::PermissionGate`] and persisted in
//! [`crate::state_store::OrchestratorStateStore`]:
//! * Only [`ApprovalActor::HumanUi`] presenting the exact `ui_nonce` and
//!   `canonical_tool_input_digest` may **approve** a pending permission request.
//! * A [`ApprovalActor::Coordinator`] may **deny with reason** to redirect a
//!   worker (and is always forbidden from approving).
//! * [`ApprovalActor::BackgroundAgent`] is always rejected.
//! * Blocking tool calls park on a `tokio::sync::oneshot` channel while emitting
//!   [`SwarmEventKind::PermissionRequested`], and wake immediately on resolution.

use crate::policy_enforcer::PolicyEnforcer;
use crate::state_store::{DecisionGateRecord, OrchestratorStateStore, PersistedQueuedMessageRow};
use agent_swarm_core::{
    ApprovalActor, PendingPermissionRequest, PermissionApproval, PermissionDenial, PermissionGate, PermissionGrant,
    PermissionScope, QueuedMessageDelivery, Result, SessionAttentionState, SessionId, SwarmError, SwarmEvent,
    SwarmEventKind, TaskId, canonical_tool_input_digest, now_ms, should_deliver_queued_message,
};
use agent_swarm_harnesses::driver::{PermissionDecisionFuture, PermissionHook, PermissionOption, PermissionRequest};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use tokio::sync::oneshot;
use uuid::Uuid;

/// Decision delivered to a waiting tool-call permission waiter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "resolution", rename_all = "snake_case")]
pub enum PermissionResolution {
    Approved { grant: PermissionGrant },
    Denied { denial: PermissionDenial },
}

/// Queued steering or follow-up message bound to a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueuedSessionMessage {
    pub message_id: String,
    pub session_id: String,
    pub content: String,
    pub delivery: QueuedMessageDelivery,
    pub created_at_ms: u64,
    pub paused_on_failure: bool,
}

/// Snapshot of a pending permission request plus available agent options.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingPermissionView {
    pub request_id: String,
    pub session_id: String,
    pub task_id: Option<String>,
    pub tool_name: String,
    pub input_digest: String,
    pub command: Option<String>,
    pub ui_nonce: String,
    pub created_at_ms: u64,
}

type EventCallback = Arc<dyn Fn(&SessionId, SwarmEventKind) + Send + Sync>;
type CoordinatorWakeCallback = Arc<dyn Fn(&str, &str, Value) + Send + Sync>;
type QuestionResolvedCallback = Arc<dyn Fn(&SessionId, bool) + Send + Sync>;

struct Inner {
    gate: PermissionGate,
    waiters: HashMap<String, oneshot::Sender<PermissionResolution>>,
    task_ids: HashMap<String, Option<String>>,
    question_waiters: HashMap<String, oneshot::Sender<Value>>,
    queued_messages: HashMap<SessionId, VecDeque<QueuedSessionMessage>>,
    attention: HashMap<SessionId, SessionAttentionState>,
}

/// Coordinates async HITL permissions, human questions / decision gates, and
/// mid-turn steering / follow-up queues.
pub struct HitlBroker {
    inner: Mutex<Inner>,
    store: Arc<OrchestratorStateStore>,
    policy: Arc<PolicyEnforcer>,
    event_cb: Mutex<Option<EventCallback>>,
    wake_cb: Mutex<Option<CoordinatorWakeCallback>>,
    question_resolved_cb: Mutex<Option<QuestionResolvedCallback>>,
}

impl std::fmt::Debug for HitlBroker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HitlBroker").field("pending_permissions", &self.inner.lock().gate.pending_count()).finish()
    }
}

impl HitlBroker {
    /// Construct a broker backed by `store` and `policy`, restoring any pending
    /// permission requests, open decision gates' attention state, and queued
    /// steering/follow-up messages persisted before a daemon restart.
    pub fn new(store: Arc<OrchestratorStateStore>, policy: Arc<PolicyEnforcer>) -> Result<Self> {
        let mut gate = PermissionGate::new();
        let mut task_ids = HashMap::new();
        let mut attention = HashMap::new();
        for (task_id, pending) in store.load_pending_permissions_with_task_ids()? {
            let sid = SessionId::new(pending.session_id.clone());
            let rid = pending.request_id.clone();
            if gate.restore_pending(pending).is_ok() {
                task_ids.insert(rid, task_id);
                attention.insert(sid, SessionAttentionState::NeedsPermission);
            }
        }
        for open_gate in store.list_open_decision_gates()? {
            let sid = SessionId::new(open_gate.session_id);
            attention.entry(sid).or_insert(SessionAttentionState::WaitingForAnswer);
        }
        let mut queued_messages: HashMap<SessionId, VecDeque<QueuedSessionMessage>> = HashMap::new();
        for row in store.load_queued_messages()? {
            let delivery = if row.delivery_mode == "deliver_on_next_step" {
                QueuedMessageDelivery::DeliverOnNextStep
            } else {
                QueuedMessageDelivery::DeliverWhenIdle
            };
            let sid = SessionId::new(row.session_id.clone());
            queued_messages.entry(sid).or_default().push_back(QueuedSessionMessage {
                message_id: row.message_id,
                session_id: row.session_id,
                content: row.content,
                delivery,
                created_at_ms: row.created_at_ms,
                paused_on_failure: row.paused_on_failure,
            });
        }
        Ok(Self {
            inner: Mutex::new(Inner {
                gate,
                waiters: HashMap::new(),
                task_ids,
                question_waiters: HashMap::new(),
                queued_messages,
                attention,
            }),
            store,
            policy,
            event_cb: Mutex::new(None),
            wake_cb: Mutex::new(None),
            question_resolved_cb: Mutex::new(None),
        })
    }

    /// Register an optional callback invoked whenever a HITL event is emitted.
    pub fn set_event_callback(&self, cb: EventCallback) {
        *self.event_cb.lock() = Some(cb);
    }

    /// Register a push/wake callback invoked when a human question or escalation
    /// is raised or resolved (so coordinators wake without polling).
    pub fn set_coordinator_wake_callback(&self, cb: CoordinatorWakeCallback) {
        *self.wake_cb.lock() = Some(cb);
    }

    /// Register an optional callback invoked whenever a human question/decision
    /// gate is resolved or cancelled, passing whether open questions remain for
    /// that session.
    pub fn set_question_resolved_callback(&self, cb: QuestionResolvedCallback) {
        *self.question_resolved_cb.lock() = Some(cb);
    }

    fn emit_event(&self, session_id: &SessionId, kind: SwarmEventKind) {
        if let Some(cb) = self.event_cb.lock().as_ref().cloned() {
            cb(session_id, kind);
        }
    }

    fn notify_coordinator(&self, run_id: &str, kind: &str, payload: Value) {
        if let Some(cb) = self.wake_cb.lock().as_ref().cloned() {
            cb(run_id, kind, payload);
        }
    }

    fn notify_question_resolved(&self, session_id: &SessionId, has_more_open: bool) {
        if let Some(cb) = self.question_resolved_cb.lock().as_ref().cloned() {
            cb(session_id, has_more_open);
        }
    }

    /// Return current [`SessionAttentionState`] for `session_id`.
    #[must_use]
    pub fn attention_state(&self, session_id: &SessionId) -> SessionAttentionState {
        self.inner.lock().attention.get(session_id).copied().unwrap_or(SessionAttentionState::Completed)
    }

    /// Update [`SessionAttentionState`] for `session_id`.
    pub fn set_attention_state(&self, session_id: &SessionId, state: SessionAttentionState) {
        self.inner.lock().attention.insert(session_id.clone(), state);
    }

    /// Update [`SessionAttentionState`] for `session_id` unless pending
    /// permissions or unresolved human questions require attention to remain
    /// `NeedsPermission` or `WaitingForAnswer`.
    pub fn set_attention_state_if_unblocked(&self, session_id: &SessionId, state: SessionAttentionState) {
        let has_open_q = self.has_open_questions(session_id);
        let mut inner = self.inner.lock();
        if !inner.gate.list_pending_for_session(session_id.as_str()).is_empty() {
            inner.attention.insert(session_id.clone(), SessionAttentionState::NeedsPermission);
            return;
        }
        if has_open_q {
            inner.attention.insert(session_id.clone(), SessionAttentionState::WaitingForAnswer);
            return;
        }
        inner.attention.insert(session_id.clone(), state);
    }

    /// Register an async permission request and return `(PendingPermissionView, oneshot::Receiver)`.
    ///
    /// If the `(session_id, tool_name, command)` is already preapproved by a
    /// prior `ForThisSession` or safe `Always` grant, immediately resolves with
    /// `Ok(None)` so the caller does not block.
    pub fn enqueue_permission(
        &self,
        session_id: &SessionId,
        task_id: Option<String>,
        tool_name: &str,
        raw_input: &Value,
        command: Option<String>,
    ) -> Result<Option<(PendingPermissionView, oneshot::Receiver<PermissionResolution>)>> {
        let digest = canonical_tool_input_digest(raw_input);
        {
            let inner = self.inner.lock();
            if inner.gate.is_preapproved(session_id.as_str(), tool_name, command.as_deref()) {
                return Ok(None);
            }
        }
        let request_id = format!("perm_{}", Uuid::new_v4().simple());
        let ui_nonce = Uuid::new_v4().simple().to_string();
        let created_at_ms = now_ms();
        let pending = PendingPermissionRequest {
            request_id: request_id.clone(),
            session_id: session_id.as_str().to_owned(),
            tool_name: tool_name.to_owned(),
            input_digest: digest.clone(),
            command: command.clone(),
            ui_nonce: ui_nonce.clone(),
            created_at_ms,
        };
        let (tx, rx) = oneshot::channel();
        {
            let mut inner = self.inner.lock();
            inner.gate.register(pending.clone()).map_err(|e| SwarmError::InvalidRequest(e.to_string()))?;
            inner.waiters.insert(request_id.clone(), tx);
            inner.task_ids.insert(request_id.clone(), task_id.clone());
            inner.attention.insert(session_id.clone(), SessionAttentionState::NeedsPermission);
        }
        self.store.insert_permission_request(task_id.as_deref(), &pending)?;
        self.emit_event(
            session_id,
            SwarmEventKind::PermissionRequested {
                request_id: request_id.clone(),
                tool: tool_name.to_owned(),
                input_digest: digest.clone(),
                ui_nonce: ui_nonce.clone(),
                command: command.clone(),
            },
        );
        Ok(Some((
            PendingPermissionView {
                request_id,
                session_id: session_id.as_str().to_owned(),
                task_id,
                tool_name: tool_name.to_owned(),
                input_digest: digest,
                command,
                ui_nonce,
                created_at_ms,
            },
            rx,
        )))
    }

    /// List all pending permission requests (optionally filtered by `session_id`).
    #[must_use]
    pub fn list_pending_permissions(&self, session_id: Option<&str>) -> Vec<PendingPermissionView> {
        let inner = self.inner.lock();
        let items = match session_id {
            Some(sid) => inner.gate.list_pending_for_session(sid),
            None => inner.gate.list_pending(),
        };
        items
            .into_iter()
            .map(|r| {
                let task_id = inner.task_ids.get(&r.request_id).cloned().flatten();
                PendingPermissionView {
                    request_id: r.request_id,
                    session_id: r.session_id,
                    task_id,
                    tool_name: r.tool_name,
                    input_digest: r.input_digest,
                    command: r.command,
                    ui_nonce: r.ui_nonce,
                    created_at_ms: r.created_at_ms,
                }
            })
            .collect()
    }

    /// Approve a pending permission request.
    ///
    /// Strictly enforces [`ApprovalActor::HumanUi`] with matching `ui_nonce` and
    /// `input_digest`; coordinators and background agents are always rejected.
    pub fn approve_permission(&self, approval: PermissionApproval) -> Result<PermissionGrant> {
        let (grant, waiter, sid) = {
            let mut inner = self.inner.lock();
            let grant = inner.gate.approve(approval).map_err(|e| SwarmError::InvalidRequest(e.to_string()))?;
            let waiter = inner.waiters.remove(&grant.request_id);
            inner.task_ids.remove(&grant.request_id);
            let sid = SessionId::new(grant.session_id.clone());
            if inner.gate.list_pending_for_session(sid.as_str()).is_empty() {
                inner.attention.insert(sid.clone(), SessionAttentionState::RunningTool);
            }
            (grant, waiter, sid)
        };
        self.store.resolve_permission_request(
            &grant.request_id,
            "approved",
            &serde_json::to_value(&grant).unwrap_or(Value::Null),
            now_ms(),
        )?;
        let decision_label = match grant.scope {
            PermissionScope::Once => "allow_once",
            PermissionScope::ForThisSession => "allow_for_session",
            PermissionScope::Always { .. } => "allow_always",
        };
        self.emit_event(
            &sid,
            SwarmEventKind::PermissionDecision {
                tool: grant.tool_name.clone(),
                decision: decision_label.into(),
                tool_call_id: Some(grant.request_id.clone()),
            },
        );
        if let Some(tx) = waiter {
            let _ = tx.send(PermissionResolution::Approved { grant: grant.clone() });
        }
        Ok(grant)
    }

    /// Deny a pending permission request.
    ///
    /// Allows [`ApprovalActor::HumanUi`] (with valid `ui_nonce`) OR
    /// [`ApprovalActor::Coordinator`] (with non-empty `coordinator_id` and
    /// non-empty `reason`). Background agents are always rejected.
    pub fn deny_permission(&self, request_id: &str, actor: &ApprovalActor, reason: &str) -> Result<PermissionDenial> {
        let (denial, waiter, sid) = {
            let mut inner = self.inner.lock();
            let denial = inner
                .gate
                .deny_with_reason(request_id, actor, reason)
                .map_err(|e| SwarmError::InvalidRequest(e.to_string()))?;
            let waiter = inner.waiters.remove(request_id);
            inner.task_ids.remove(request_id);
            let sid = SessionId::new(denial.session_id.clone());
            if inner.gate.list_pending_for_session(sid.as_str()).is_empty() {
                inner.attention.insert(sid.clone(), SessionAttentionState::Thinking);
            }
            (denial, waiter, sid)
        };
        self.store.resolve_permission_request(
            &denial.request_id,
            "denied",
            &serde_json::to_value(&denial).unwrap_or(Value::Null),
            now_ms(),
        )?;
        self.emit_event(
            &sid,
            SwarmEventKind::PermissionDecision {
                tool: denial.tool_name.clone(),
                decision: format!("denied: {}", denial.reason),
                tool_call_id: Some(denial.request_id.clone()),
            },
        );
        if let Some(tx) = waiter {
            let _ = tx.send(PermissionResolution::Denied { denial: denial.clone() });
        }
        Ok(denial)
    }

    /// Create a durable human [`DecisionGateRecord`] / question and return
    /// `(record, oneshot::Receiver<Value>)`.
    pub fn ask_human(
        &self,
        run_id: Option<String>,
        session_id: &SessionId,
        kind: &str,
        prompt: &str,
        options: Vec<String>,
    ) -> Result<(DecisionGateRecord, oneshot::Receiver<Value>)> {
        if prompt.trim().is_empty() {
            return Err(SwarmError::InvalidRequest("question prompt must not be empty".into()));
        }
        let gate_id = format!("gate_{}", Uuid::new_v4().simple());
        let rec = DecisionGateRecord {
            gate_id: gate_id.clone(),
            run_id: run_id.clone(),
            session_id: session_id.as_str().to_owned(),
            kind: if kind.trim().is_empty() { "question".into() } else { kind.trim().to_owned() },
            prompt: prompt.trim().to_owned(),
            options: options.clone(),
            status: "pending".into(),
            answer: None,
            actor: None,
            created_at_ms: now_ms(),
            resolved_at_ms: None,
        };
        self.store.upsert_decision_gate(&rec)?;
        let (tx, rx) = oneshot::channel();
        {
            let mut inner = self.inner.lock();
            inner.question_waiters.insert(gate_id.clone(), tx);
            inner.attention.insert(session_id.clone(), SessionAttentionState::WaitingForAnswer);
        }
        self.emit_event(
            session_id,
            SwarmEventKind::QuestionAsked { question_id: gate_id.clone(), prompt: rec.prompt.clone(), options },
        );
        if let Some(ref rid) = run_id {
            self.notify_coordinator(rid, "question", json!({ "gate_id": gate_id, "session_id": session_id.as_str() }));
        }
        Ok((rec, rx))
    }

    /// Resolve an open [`DecisionGateRecord`] / question with `answer` and wake
    /// any waiting agent or coordinator.
    pub fn answer_question(&self, gate_id: &str, answer: Value, actor: &str) -> Result<DecisionGateRecord> {
        let mut gate = self
            .store
            .get_decision_gate(gate_id)?
            .ok_or_else(|| SwarmError::InvalidRequest(format!("unknown question/decision gate `{gate_id}`")))?;
        if gate.status != "pending" {
            return Err(SwarmError::InvalidRequest(format!("decision gate `{gate_id}` is already `{}`", gate.status)));
        }
        gate.status = "resolved".into();
        gate.answer = Some(answer.clone());
        gate.actor = Some(actor.trim().to_owned());
        gate.resolved_at_ms = Some(now_ms());
        self.store.upsert_decision_gate(&gate)?;

        let sid = SessionId::new(gate.session_id.clone());
        let has_more_open = self.has_open_questions(&sid);
        let waiter = {
            let mut inner = self.inner.lock();
            let waiter = inner.question_waiters.remove(gate_id);
            if !has_more_open {
                let next_state = if !inner.gate.list_pending_for_session(sid.as_str()).is_empty() {
                    SessionAttentionState::NeedsPermission
                } else if waiter.as_ref().is_some_and(|tx| !tx.is_closed()) {
                    SessionAttentionState::Thinking
                } else {
                    SessionAttentionState::Completed
                };
                inner.attention.insert(sid.clone(), next_state);
            }
            waiter
        };
        self.notify_question_resolved(&sid, has_more_open);
        if let Some(tx) = waiter {
            let _ = tx.send(answer);
        }
        if let Some(ref rid) = gate.run_id {
            self.notify_coordinator(
                rid,
                "question_answered",
                json!({ "gate_id": gate.gate_id, "session_id": gate.session_id }),
            );
        }
        Ok(gate)
    }

    /// List all open decision gates / questions.
    pub fn list_open_questions(&self) -> Result<Vec<DecisionGateRecord>> {
        self.store.list_open_decision_gates()
    }

    /// Queue a mid-turn steering message (`DeliverOnNextStep`) or follow-up card
    /// (`DeliverWhenIdle`) for `session_id`.
    pub fn enqueue_session_message(
        &self,
        session_id: &SessionId,
        content: &str,
        delivery: QueuedMessageDelivery,
    ) -> Result<QueuedSessionMessage> {
        let trimmed = content.trim();
        if trimmed.is_empty() {
            return Err(SwarmError::InvalidRequest("message content must not be empty".into()));
        }
        let msg = QueuedSessionMessage {
            message_id: format!("msg_{}", Uuid::new_v4().simple()),
            session_id: session_id.as_str().to_owned(),
            content: trimmed.to_owned(),
            delivery,
            created_at_ms: now_ms(),
            paused_on_failure: false,
        };
        {
            let mut inner = self.inner.lock();
            inner.queued_messages.entry(session_id.clone()).or_default().push_back(msg.clone());
        }
        let mode_label = match delivery {
            QueuedMessageDelivery::DeliverOnNextStep => "deliver_on_next_step",
            QueuedMessageDelivery::DeliverWhenIdle => "deliver_when_idle",
        };
        self.store.insert_queued_message(&PersistedQueuedMessageRow {
            message_id: msg.message_id.clone(),
            session_id: msg.session_id.clone(),
            content: msg.content.clone(),
            delivery_mode: mode_label.into(),
            paused_on_failure: false,
            created_at_ms: msg.created_at_ms,
        })?;
        self.emit_event(
            session_id,
            SwarmEventKind::SessionSteered { message_id: msg.message_id.clone(), delivery_mode: mode_label.into() },
        );
        Ok(msg)
    }

    /// Pause all queued follow-ups for `session_id` after an active turn fails
    /// (preventing blind submission of stale queued messages).
    pub fn pause_queued_on_failure(&self, session_id: &SessionId) -> usize {
        let count = {
            let mut inner = self.inner.lock();
            let Some(q) = inner.queued_messages.get_mut(session_id) else {
                return 0;
            };
            for m in q.iter_mut() {
                m.paused_on_failure = true;
            }
            q.len()
        };
        let _ = self.store.mark_queued_messages_paused(session_id.as_str());
        count
    }

    /// Drain eligible queued steering / follow-up messages for `session_id`
    /// respecting [`should_deliver_queued_message`] (messages NEVER satisfy a
    /// pending permission prompt or human question).
    pub fn drain_deliverable_messages(
        &self,
        session_id: &SessionId,
        at_step_boundary: bool,
    ) -> Vec<QueuedSessionMessage> {
        if self.has_open_questions(session_id) {
            return Vec::new();
        }
        let delivered = {
            let mut inner = self.inner.lock();
            if !inner.gate.list_pending_for_session(session_id.as_str()).is_empty() {
                return Vec::new();
            }
            let state = inner.attention.get(session_id).copied().unwrap_or(SessionAttentionState::Completed);
            let Some(q) = inner.queued_messages.get_mut(session_id) else {
                return Vec::new();
            };
            let mut delivered = Vec::new();
            let mut retained = VecDeque::with_capacity(q.len());
            while let Some(msg) = q.pop_front() {
                if !msg.paused_on_failure && should_deliver_queued_message(msg.delivery, state, at_step_boundary) {
                    delivered.push(msg);
                } else {
                    retained.push_back(msg);
                }
            }
            *q = retained;
            delivered
        };
        for msg in &delivered {
            let _ = self.store.delete_queued_message(&msg.message_id);
        }
        delivered
    }

    /// Drain queued steering / follow-up messages eligible at the start of a
    /// new inter-turn dispatch (when no prior turn is running).
    ///
    /// Never delivers while pending permissions, open questions, or `Stalled`
    /// attention state require human intervention; settles stale post-resolution
    /// `Thinking` / `RunningTool` states to `Completed` at the idle turn boundary.
    pub fn drain_messages_for_new_turn(&self, session_id: &SessionId) -> Vec<QueuedSessionMessage> {
        if self.has_open_questions(session_id) {
            return Vec::new();
        }
        {
            let mut inner = self.inner.lock();
            if !inner.gate.list_pending_for_session(session_id.as_str()).is_empty() {
                inner.attention.insert(session_id.clone(), SessionAttentionState::NeedsPermission);
                return Vec::new();
            }
            if matches!(
                inner.attention.get(session_id),
                Some(SessionAttentionState::Thinking | SessionAttentionState::RunningTool)
            ) {
                inner.attention.insert(session_id.clone(), SessionAttentionState::Completed);
            }
        }
        self.drain_deliverable_messages(session_id, true)
    }

    /// Cancel and wake any parked permission or question waiters bound to
    /// `session_id` (invoked on session cancel, close, or `AbandonDispatch` so
    /// blocking ACP permission threads never leak).
    pub fn cancel_session_waiters(&self, session_id: &SessionId, reason: &str) -> usize {
        let trimmed = if reason.trim().is_empty() { "session cancelled" } else { reason.trim() };
        let open_gate_ids: Vec<String> = self
            .store
            .list_open_decision_gates()
            .unwrap_or_default()
            .into_iter()
            .filter(|g| g.session_id == session_id.as_str())
            .map(|g| g.gate_id)
            .collect();
        let (denied_waiters, cancelled_gates) = {
            let mut inner = self.inner.lock();
            let reqs = inner.gate.list_pending_for_session(session_id.as_str());
            let mut denied = Vec::new();
            let actor = ApprovalActor::Coordinator { coordinator_id: "session_lifecycle".into() };
            for req in reqs {
                if let Ok(denial) = inner.gate.deny_with_reason(&req.request_id, &actor, trimmed) {
                    let tx = inner.waiters.remove(&req.request_id);
                    inner.task_ids.remove(&req.request_id);
                    denied.push((denial, tx));
                }
            }
            let mut dropped_gates = 0usize;
            for gid in &open_gate_ids {
                if inner.question_waiters.remove(gid).is_some() {
                    dropped_gates += 1;
                }
            }
            inner.attention.insert(session_id.clone(), SessionAttentionState::Completed);
            (denied, dropped_gates)
        };
        let count = denied_waiters.len() + cancelled_gates;
        for (denial, tx) in denied_waiters {
            let _ = self.store.resolve_permission_request(
                &denial.request_id,
                "cancelled",
                &serde_json::to_value(&denial).unwrap_or(Value::Null),
                now_ms(),
            );
            self.emit_event(
                session_id,
                SwarmEventKind::PermissionDecision {
                    tool: denial.tool_name.clone(),
                    decision: format!("cancelled: {}", denial.reason),
                    tool_call_id: Some(denial.request_id.clone()),
                },
            );
            if let Some(tx) = tx {
                let _ = tx.send(PermissionResolution::Denied { denial });
            }
        }
        if cancelled_gates > 0 {
            self.notify_question_resolved(session_id, self.has_open_questions(session_id));
        }
        count
    }

    /// Evict a single pending permission request when its async waiter future is
    /// cancelled or timed out before a human or coordinator resolves it.
    pub fn cancel_pending_request(&self, request_id: &str, reason: &str) -> bool {
        let trimmed = if reason.trim().is_empty() { "permission waiter cancelled" } else { reason.trim() };
        let actor = ApprovalActor::Coordinator { coordinator_id: "permission_waiter_cancelled".into() };
        let evicted = {
            let mut inner = self.inner.lock();
            match inner.gate.deny_with_reason(request_id, &actor, trimmed) {
                Ok(denial) => {
                    let tx = inner.waiters.remove(request_id);
                    inner.task_ids.remove(request_id);
                    let sid = SessionId::new(denial.session_id.clone());
                    if inner.gate.list_pending_for_session(sid.as_str()).is_empty()
                        && inner.attention.get(&sid) == Some(&SessionAttentionState::NeedsPermission)
                    {
                        inner.attention.insert(sid.clone(), SessionAttentionState::Thinking);
                    }
                    Some((sid, denial, tx))
                }
                Err(_) => None,
            }
        };
        if let Some((sid, denial, tx)) = evicted {
            let _ = self.store.resolve_permission_request(
                &denial.request_id,
                "cancelled",
                &serde_json::to_value(&denial).unwrap_or(Value::Null),
                now_ms(),
            );
            self.emit_event(
                &sid,
                SwarmEventKind::PermissionDecision {
                    tool: denial.tool_name.clone(),
                    decision: format!("cancelled: {}", denial.reason),
                    tool_call_id: Some(denial.request_id.clone()),
                },
            );
            if let Some(tx) = tx {
                let _ = tx.send(PermissionResolution::Denied { denial });
            }
            true
        } else {
            false
        }
    }

    /// Whether `session_id` currently has any pending permission requests.
    #[must_use]
    pub fn has_pending_permissions(&self, session_id: &SessionId) -> bool {
        !self.inner.lock().gate.list_pending_for_session(session_id.as_str()).is_empty()
    }

    /// Look up the owning session id for a currently pending permission request.
    #[must_use]
    pub fn pending_permission_session_id(&self, request_id: &str) -> Option<String> {
        self.inner.lock().gate.list_pending().into_iter().find(|r| r.request_id == request_id).map(|r| r.session_id)
    }

    /// Whether `session_id` currently has any unresolved human questions / decision gates.
    #[must_use]
    pub fn has_open_questions(&self, session_id: &SessionId) -> bool {
        self.store
            .list_open_decision_gates()
            .unwrap_or_default()
            .into_iter()
            .any(|g| g.session_id == session_id.as_str())
    }

    /// List queued steering / follow-up messages for `session_id`.
    #[must_use]
    pub fn list_queued_messages(&self, session_id: &SessionId) -> Vec<QueuedSessionMessage> {
        self.inner.lock().queued_messages.get(session_id).map(|q| q.iter().cloned().collect()).unwrap_or_default()
    }

    /// Build an async-native [`PermissionHook`] adapter bound to this broker
    /// and an optional task/tenant scope so ACP tool permission requests await
    /// `PermissionGate` directly on the Tokio runtime without blocking threads.
    #[must_use]
    pub fn permission_hook(
        self: &Arc<Self>,
        task_id: Option<TaskId>,
        tenant_id: Option<String>,
        fallback_hook: Option<Arc<dyn PermissionHook>>,
    ) -> Arc<dyn PermissionHook> {
        Arc::new(HitlPermissionHook {
            broker: Arc::clone(self),
            task_id: task_id.map(|t| t.as_str().to_owned()),
            tenant_id,
            fallback_hook,
        })
    }
}

/// Async-native [`PermissionHook`] bridging ACP permission requests directly to
/// [`HitlBroker`]'s `oneshot`-backed [`PermissionGate`] without blocking worker
/// threads. Also supports synchronous `decide()` fallback for direct sync callers.
#[derive(Debug)]
struct HitlPermissionHook {
    broker: Arc<HitlBroker>,
    task_id: Option<String>,
    tenant_id: Option<String>,
    fallback_hook: Option<Arc<dyn PermissionHook>>,
}

enum PreparedPermission {
    Immediate(Option<String>),
    Pending { request_id: String, rx: oneshot::Receiver<PermissionResolution> },
}

struct PendingRequestDropGuard {
    broker: Arc<HitlBroker>,
    request_id: String,
    armed: bool,
}

impl PendingRequestDropGuard {
    fn new(broker: Arc<HitlBroker>, request_id: String) -> Self {
        Self { broker, request_id, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PendingRequestDropGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ =
                self.broker.cancel_pending_request(&self.request_id, "async permission waiter dropped or timed out");
        }
    }
}

fn pick_option(options: &[PermissionOption], kinds: &[&str]) -> Option<String> {
    for kind in kinds {
        if let Some(opt) = options.iter().find(|o| o.kind == *kind) {
            return Some(opt.option_id.clone());
        }
    }
    None
}

impl HitlPermissionHook {
    fn extract_command(request: &PermissionRequest) -> Option<String> {
        request
            .raw
            .get("command")
            .and_then(Value::as_str)
            .or_else(|| request.raw.get("rawInput").and_then(|v| v.get("command")).and_then(Value::as_str))
            .map(str::to_owned)
    }

    /// Fail-closed Cedar pre-flight check. Always runs BEFORE any fast-path
    /// `fallback_hook` so explicit Cedar `forbid` rules can never be bypassed.
    fn check_cedar_preflight(
        &self,
        request: &PermissionRequest,
        command: Option<&str>,
    ) -> std::result::Result<(), Option<String>> {
        let is_shell = command.is_some();
        if let Err(err) = self.broker.policy.check_tool_invocation(
            request.session_id.as_str(),
            self.tenant_id.as_deref(),
            None,
            &request.tool,
            command,
            is_shell,
            false,
            false,
        ) {
            tracing::warn!(session = %request.session_id, tool = %request.tool, %err, "Cedar denied tool before HITL");
            return Err(pick_option(&request.options, &["reject_once", "reject_always"]));
        }
        Ok(())
    }

    fn prepare_permission_after_fast_path(
        &self,
        request: &PermissionRequest,
        command: Option<String>,
    ) -> PreparedPermission {
        match self.broker.enqueue_permission(
            &request.session_id,
            self.task_id.clone(),
            &request.tool,
            &request.raw,
            command,
        ) {
            Ok(Some((view, rx))) => PreparedPermission::Pending { request_id: view.request_id, rx },
            Ok(None) => PreparedPermission::Immediate(pick_option(&request.options, &["allow_once", "allow_always"])),
            Err(_) => PreparedPermission::Immediate(pick_option(&request.options, &["reject_once", "reject_always"])),
        }
    }

    fn resolve_outcome(
        options: &[PermissionOption],
        outcome: std::result::Result<PermissionResolution, oneshot::error::RecvError>,
    ) -> Option<String> {
        match outcome {
            Ok(PermissionResolution::Approved { .. }) => pick_option(options, &["allow_once", "allow_always"]),
            Ok(PermissionResolution::Denied { .. }) | Err(_) => pick_option(options, &["reject_once", "reject_always"]),
        }
    }
}

impl PermissionHook for HitlPermissionHook {
    fn is_async(&self) -> bool {
        true
    }

    fn decide(&self, request: &PermissionRequest) -> Option<String> {
        let command = Self::extract_command(request);
        if let Err(deny_opt) = self.check_cedar_preflight(request, command.as_deref()) {
            return deny_opt;
        }
        // Optional fast-path static policy (e.g. AllowReadOnlyAndMcpPolicy for safe reads).
        if let Some(ref fb) = self.fallback_hook {
            if let Some(opt_id) = fb.decide(request) {
                if request.options.iter().any(|o| o.option_id == opt_id && o.kind == "allow_once") {
                    return Some(opt_id);
                }
            }
        }
        match self.prepare_permission_after_fast_path(request, command) {
            PreparedPermission::Immediate(opt) => opt,
            PreparedPermission::Pending { request_id, rx } => {
                let mut guard = PendingRequestDropGuard::new(Arc::clone(&self.broker), request_id);
                let out = Self::resolve_outcome(&request.options, rx.blocking_recv());
                guard.disarm();
                out
            }
        }
    }

    fn decide_async<'a>(&'a self, request: &'a PermissionRequest) -> PermissionDecisionFuture<'a> {
        Box::pin(async move {
            let command = Self::extract_command(request);
            if let Err(deny_opt) = self.check_cedar_preflight(request, command.as_deref()) {
                return deny_opt;
            }
            // Optional fast-path policy (async or sync). Only explicit allow_once bypasses HITL.
            if let Some(ref fb) = self.fallback_hook {
                let fast_opt = if fb.is_async() { fb.decide_async(request).await } else { fb.decide(request) };
                if let Some(opt_id) = fast_opt {
                    if request.options.iter().any(|o| o.option_id == opt_id && o.kind == "allow_once") {
                        return Some(opt_id);
                    }
                }
            }
            match self.prepare_permission_after_fast_path(request, command) {
                PreparedPermission::Immediate(opt) => opt,
                PreparedPermission::Pending { request_id, rx } => {
                    let mut guard = PendingRequestDropGuard::new(Arc::clone(&self.broker), request_id);
                    let out = Self::resolve_outcome(&request.options, rx.await);
                    guard.disarm();
                    out
                }
            }
        })
    }

    fn scope_to_session(
        &self,
        workdir: &std::path::Path,
        allowed_read_roots: &[std::path::PathBuf],
    ) -> Option<Arc<dyn PermissionHook>> {
        let scoped_fb = self.fallback_hook.as_ref().and_then(|fb| fb.scope_to_session(workdir, allowed_read_roots));
        Some(Arc::new(Self {
            broker: Arc::clone(&self.broker),
            task_id: self.task_id.clone(),
            tenant_id: self.tenant_id.clone(),
            fallback_hook: scoped_fb.or_else(|| self.fallback_hook.clone()),
        }))
    }
}

/// Helper to build a sequenced [`SwarmEvent`] (used by tests and broker hooks).
#[must_use]
pub fn stamped_hitl_event(task_id: &TaskId, session_id: &SessionId, seq: u64, kind: SwarmEventKind) -> SwarmEvent {
    SwarmEvent { seq, task_id: task_id.clone(), session_id: Some(session_id.clone()), ts_ms: now_ms(), kind }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_swarm_core::PermissionScope;

    #[tokio::test]
    async fn human_ui_approves_and_coordinator_only_denies_with_reason_over_oneshot() {
        let store = Arc::new(OrchestratorStateStore::open_in_memory().unwrap());
        let policy = Arc::new(PolicyEnforcer::new(None, 4).unwrap());
        let broker = Arc::new(HitlBroker::new(Arc::clone(&store), policy).unwrap());
        let sid = SessionId::new("ses-hitl-1");

        // 1. Enqueue permission; coordinator cannot approve, human with nonce can.
        let (view, rx) = broker
            .enqueue_permission(
                &sid,
                Some("tsk-1".into()),
                "shell",
                &json!({"cmd": "cargo test"}),
                Some("cargo test".into()),
            )
            .unwrap()
            .unwrap();
        assert_eq!(broker.list_pending_permissions(Some(sid.as_str())).len(), 1);
        assert!(
            broker
                .approve_permission(PermissionApproval {
                    request_id: view.request_id.clone(),
                    actor: ApprovalActor::Coordinator { coordinator_id: "coord-1".into() },
                    input_digest: view.input_digest.clone(),
                    scope: PermissionScope::Once,
                })
                .is_err()
        );
        let grant = broker
            .approve_permission(PermissionApproval {
                request_id: view.request_id.clone(),
                actor: ApprovalActor::HumanUi { ui_nonce: view.ui_nonce.clone() },
                input_digest: view.input_digest.clone(),
                scope: PermissionScope::Once,
            })
            .unwrap();
        assert_eq!(grant.request_id, view.request_id);
        assert!(matches!(rx.await.unwrap(), PermissionResolution::Approved { .. }));

        // 2. Coordinator CAN deny with reason and wakes waiter.
        let (view2, rx2) = broker
            .enqueue_permission(
                &sid,
                Some("tsk-2".into()),
                "shell",
                &json!({"cmd": "rm -rf /tmp/x"}),
                Some("rm -rf /tmp/x".into()),
            )
            .unwrap()
            .unwrap();
        assert!(
            broker
                .deny_permission(
                    &view2.request_id,
                    &ApprovalActor::Coordinator { coordinator_id: "coord-1".into() },
                    ""
                )
                .is_err()
        );
        let denial = broker
            .deny_permission(
                &view2.request_id,
                &ApprovalActor::Coordinator { coordinator_id: "coord-1".into() },
                "use safe cleanup tool instead",
            )
            .unwrap();
        assert_eq!(denial.actor_kind, "coordinator");
        assert!(matches!(rx2.await.unwrap(), PermissionResolution::Denied { .. }));
    }

    #[tokio::test]
    async fn queued_steering_never_bypasses_pending_permission_or_question() {
        let store = Arc::new(OrchestratorStateStore::open_in_memory().unwrap());
        let policy = Arc::new(PolicyEnforcer::new(None, 4).unwrap());
        let broker = Arc::new(HitlBroker::new(store, policy).unwrap());
        let sid = SessionId::new("ses-steer");

        let (gate, rx) =
            broker.ask_human(Some("run-1".into()), &sid, "question", "Proceed?", vec!["yes".into()]).unwrap();
        broker.enqueue_session_message(&sid, "also run lint", QueuedMessageDelivery::DeliverOnNextStep).unwrap();
        // While WaitingForAnswer, queued messages MUST NOT be delivered.
        assert!(broker.drain_deliverable_messages(&sid, true).is_empty());

        // Once human answers, queued steering becomes deliverable at the next step boundary.
        broker.answer_question(&gate.gate_id, json!("yes"), "human_ui").unwrap();
        assert_eq!(rx.await.unwrap(), json!("yes"));
        let drained = broker.drain_deliverable_messages(&sid, true);
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].content, "also run lint");
    }

    #[tokio::test]
    async fn hitl_permission_hook_is_async_and_cleans_up_on_drop() {
        let store = Arc::new(OrchestratorStateStore::open_in_memory().unwrap());
        let policy = Arc::new(PolicyEnforcer::new(None, 4).unwrap());
        let broker = Arc::new(HitlBroker::new(Arc::clone(&store), policy).unwrap());
        let hook = broker.permission_hook(Some(TaskId::new("tsk-async-1")), Some("tenant-a".into()), None);
        assert!(hook.is_async(), "HitlPermissionHook must advertise async execution to avoid spawn_blocking");

        let sid = SessionId::new("ses-async-hook");
        let req = PermissionRequest {
            session_id: sid.clone(),
            tool: "shell".into(),
            options: vec![
                PermissionOption { option_id: "opt-allow".into(), kind: "allow_once".into(), name: "Allow".into() },
                PermissionOption { option_id: "opt-deny".into(), kind: "reject_once".into(), name: "Deny".into() },
            ],
            raw: json!({"command": "cargo check"}),
        };

        // 1. Resolve via async `decide_async` on the current single-threaded runtime (would deadlock if blocking_recv ran).
        let hook_clone = Arc::clone(&hook);
        let req_clone = req.clone();
        let waiter = tokio::spawn(async move { hook_clone.decide_async(&req_clone).await });
        tokio::task::yield_now().await;
        let pending = broker.list_pending_permissions(Some(sid.as_str()));
        assert_eq!(pending.len(), 1);
        broker
            .approve_permission(PermissionApproval {
                request_id: pending[0].request_id.clone(),
                actor: ApprovalActor::HumanUi { ui_nonce: pending[0].ui_nonce.clone() },
                input_digest: pending[0].input_digest.clone(),
                scope: PermissionScope::Once,
            })
            .unwrap();
        assert_eq!(waiter.await.unwrap().as_deref(), Some("opt-allow"));

        // 2. Dropping a timed-out `decide_async` future must evict the pending entry cleanly.
        let req2 = PermissionRequest { raw: json!({"command": "echo hi"}), ..req };
        let timed_out = tokio::time::timeout(std::time::Duration::from_millis(20), hook.decide_async(&req2)).await;
        assert!(timed_out.is_err(), "unresolved request should time out");
        assert!(
            broker.list_pending_permissions(Some(sid.as_str())).is_empty(),
            "drop guard must evict pending permission from HitlBroker"
        );
        assert!(
            store.load_pending_permissions().unwrap().is_empty(),
            "drop guard must resolve pending permission in SQLite WAL"
        );
    }

    #[tokio::test]
    async fn hitl_permission_hook_enforces_cedar_before_fallback_preapproved_allow_always_and_concurrent_drop_race() {
        use agent_swarm_harnesses::driver::AllowReadOnlyAndMcpPolicy;

        // 1. Cedar forbid MUST take precedence over fallback_hook (`AllowReadOnlyAndMcpPolicy`).
        let custom_cedar = r#"
            permit(principal, action, resource);
            forbid(principal, action == Agent::Action::"InvokeTool", resource == Agent::Tool::"read_file");
        "#;
        let store = Arc::new(OrchestratorStateStore::open_in_memory().unwrap());
        let policy = Arc::new(PolicyEnforcer::new(Some(custom_cedar), 4).unwrap());
        let broker = Arc::new(HitlBroker::new(Arc::clone(&store), policy).unwrap());
        let fallback: Arc<dyn PermissionHook> = Arc::new(AllowReadOnlyAndMcpPolicy::new(Vec::<String>::new()));
        let hook = broker.permission_hook(Some(TaskId::new("tsk-cedar")), Some("tenant-a".into()), Some(fallback));

        let sid = SessionId::new("ses-cedar-race");
        let read_req = PermissionRequest {
            session_id: sid.clone(),
            tool: "read_file".into(),
            options: vec![
                PermissionOption { option_id: "opt-allow".into(), kind: "allow_once".into(), name: "Allow".into() },
                PermissionOption { option_id: "opt-deny".into(), kind: "reject_once".into(), name: "Deny".into() },
            ],
            raw: json!({"path": "README.md"}),
        };
        assert_eq!(
            hook.decide_async(&read_req).await.as_deref(),
            Some("opt-deny"),
            "Cedar forbid must override fallback_hook in decide_async"
        );
        assert_eq!(
            hook.decide(&read_req).as_deref(),
            Some("opt-deny"),
            "Cedar forbid must override fallback_hook in sync decide"
        );

        // 2. Preapproved tool (ForThisSession) offering only `allow_always` + `reject_once` MUST NOT reject.
        let (pv, _rx) = broker.enqueue_permission(&sid, None, "safe_tool", &json!({"arg": 1}), None).unwrap().unwrap();
        broker
            .approve_permission(PermissionApproval {
                request_id: pv.request_id,
                actor: ApprovalActor::HumanUi { ui_nonce: pv.ui_nonce },
                input_digest: pv.input_digest,
                scope: PermissionScope::ForThisSession,
            })
            .unwrap();
        let preapproved_req = PermissionRequest {
            session_id: sid.clone(),
            tool: "safe_tool".into(),
            options: vec![
                PermissionOption {
                    option_id: "opt-allow-always".into(),
                    kind: "allow_always".into(),
                    name: "Allow always".into(),
                },
                PermissionOption { option_id: "opt-deny".into(), kind: "reject_once".into(), name: "Deny".into() },
            ],
            raw: json!({"arg": 2}),
        };
        assert_eq!(
            hook.decide_async(&preapproved_req).await.as_deref(),
            Some("opt-allow-always"),
            "preapproved tool must select allow_always rather than reject_once"
        );

        // 3. Concurrent timeout/drop racing against simultaneous approve_permission leaves zero leaked rows.
        for i in 0..20 {
            let race_req = PermissionRequest {
                session_id: sid.clone(),
                tool: format!("race_tool_{i}"),
                options: vec![
                    PermissionOption { option_id: "opt-allow".into(), kind: "allow_once".into(), name: "Allow".into() },
                    PermissionOption { option_id: "opt-deny".into(), kind: "reject_once".into(), name: "Deny".into() },
                ],
                raw: json!({"iter": i}),
            };
            let h = Arc::clone(&hook);
            let waiter = tokio::spawn(async move {
                let _ = tokio::time::timeout(std::time::Duration::from_millis(2), h.decide_async(&race_req)).await;
            });
            let b = Arc::clone(&broker);
            let sid_c = sid.clone();
            let approver = tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                if let Some(p) = b.list_pending_permissions(Some(sid_c.as_str())).into_iter().next() {
                    let _ = b.approve_permission(PermissionApproval {
                        request_id: p.request_id,
                        actor: ApprovalActor::HumanUi { ui_nonce: p.ui_nonce },
                        input_digest: p.input_digest,
                        scope: PermissionScope::Once,
                    });
                }
            });
            let _ = tokio::join!(waiter, approver);
        }
        assert!(broker.list_pending_permissions(Some(sid.as_str())).is_empty());
        assert!(store.load_pending_permissions().unwrap().is_empty());
    }
}
