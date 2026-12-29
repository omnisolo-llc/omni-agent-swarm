// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC and agent-swarm contributors.

//! Async HITL permission hook bridging [`crate::driver::PermissionHook`] to
//! [`agent_swarm_core::cockpit::PermissionGate`].
//!
//! Enforces the fail-closed approval boundary:
//! - Only [`ApprovalActor::HumanUi`] presenting the exact per-request `ui_nonce`
//!   and matching SHA-256 [`canonical_tool_input_digest`] may approve a request.
//! - A [`ApprovalActor::Coordinator`] may **deny with reason** to redirect a
//!   worker, never approve.
//! - Background agents may neither approve nor deny.

use crate::driver::{PermissionDecisionFuture, PermissionHook, PermissionRequest};
use agent_swarm_core::cockpit::{
    ApprovalActor, PendingPermissionRequest, PermissionApproval, PermissionGate, PermissionGateError, PermissionGrant,
    canonical_tool_input_digest,
};
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, oneshot};

/// Default timeout awaiting a human or coordinator permission decision.
pub const DEFAULT_HITL_TIMEOUT: Duration = Duration::from_secs(300);

/// Resolution delivered to an awaiting `decide_async` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PermissionGateOutcome {
    /// Approved by `ApprovalActor::HumanUi` with verified nonce and digest.
    Approved(PermissionGrant),
    /// Denied by a human or coordinator with an optional explanation.
    Denied {
        /// Optional human or coordinator denial reason.
        reason: Option<String>,
    },
}

struct PendingWaiter {
    tx: oneshot::Sender<PermissionGateOutcome>,
    /// Stored strictly inside the hook so coordinator-initiated denials can
    /// evict the corresponding entry from `PermissionGate::pending` without
    /// ever allowing a coordinator to call `approve`.
    internal_evict_nonce: String,
    request: PendingPermissionRequest,
}

impl std::fmt::Debug for PendingWaiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingWaiter").field("request", &self.request).finish()
    }
}

/// Async-capable [`PermissionHook`] backed by [`PermissionGate`].
///
/// Optionally accepts a synchronous `fast_path` policy (for example
/// [`crate::driver::AllowReadOnlyAndMcpPolicy`]): if `fast_path` returns an
/// allow option, that decision resolves immediately without bothering a human;
/// otherwise the request is registered in [`PermissionGate`], broadcast to UI
/// subscribers, and awaited asynchronously on a [`tokio::sync::oneshot`].
pub struct PermissionGateHook {
    gate: Arc<Mutex<PermissionGate>>,
    waiters: Arc<Mutex<BTreeMap<String, PendingWaiter>>>,
    requests_tx: broadcast::Sender<PendingPermissionRequest>,
    fast_path: Option<Arc<dyn PermissionHook>>,
    timeout: Duration,
}

impl std::fmt::Debug for PermissionGateHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PermissionGateHook")
            .field("pending_count", &self.waiters.lock().len())
            .field("has_fast_path", &self.fast_path.is_some())
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl Default for PermissionGateHook {
    fn default() -> Self {
        Self::new()
    }
}

impl PermissionGateHook {
    /// Construct a fail-closed HITL hook with a fresh [`PermissionGate`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_gate(Arc::new(Mutex::new(PermissionGate::new())))
    }

    /// Construct a hook backed by a shared [`PermissionGate`].
    #[must_use]
    pub fn with_gate(gate: Arc<Mutex<PermissionGate>>) -> Self {
        let (requests_tx, _) = broadcast::channel(256);
        Self {
            gate,
            waiters: Arc::new(Mutex::new(BTreeMap::new())),
            requests_tx,
            fast_path: None,
            timeout: DEFAULT_HITL_TIMEOUT,
        }
    }

    /// Attach a synchronous fast-path hook (e.g. `AllowReadOnlyAndMcpPolicy`).
    /// Only explicit allow options (`allow_once` / `allow_always`) short-circuit
    /// to immediate approval; rejections escalate to the human permission gate.
    #[must_use]
    pub fn with_fast_path(mut self, policy: Arc<dyn PermissionHook>) -> Self {
        self.fast_path = Some(policy);
        self
    }

    /// Override the maximum time a tool call waits for a human decision before
    /// failing closed (`None` / cancelled).
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.max(Duration::from_millis(1));
        self
    }

    /// Subscribe to newly queued [`PendingPermissionRequest`]s (each carrying
    /// its `input_digest` and freshly minted `ui_nonce`).
    #[must_use]
    pub fn subscribe_requests(&self) -> broadcast::Receiver<PendingPermissionRequest> {
        self.requests_tx.subscribe()
    }

    /// Snapshot all currently awaiting permission requests.
    #[must_use]
    pub fn list_pending(&self) -> Vec<PendingPermissionRequest> {
        self.waiters.lock().values().map(|w| w.request.clone()).collect()
    }

    /// Underlying shared [`PermissionGate`].
    #[must_use]
    pub fn gate(&self) -> &Arc<Mutex<PermissionGate>> {
        &self.gate
    }

    /// Approve a pending request. Only [`ApprovalActor::HumanUi`] with the exact
    /// `ui_nonce` and `input_digest` can succeed; all other actors fail closed.
    pub fn approve(&self, approval: PermissionApproval) -> std::result::Result<PermissionGrant, PermissionGateError> {
        let request_id = approval.request_id.clone();
        // Canonical lock order: ALWAYS `gate` before `waiters` so `approve` and
        // `deny` are strictly atomic and can never split-brain or deadlock.
        let (grant, waiter) = {
            let mut gate = self.gate.lock();
            let grant = gate.approve(approval)?;
            let waiter = self.waiters.lock().remove(&request_id);
            (grant, waiter)
        };
        if let Some(waiter) = waiter {
            let _ = waiter.tx.send(PermissionGateOutcome::Approved(grant.clone()));
        }
        Ok(grant)
    }

    /// Deny a pending request.
    ///
    /// - [`ApprovalActor::HumanUi`] verifies `ui_nonce` through [`PermissionGate::deny`].
    /// - [`ApprovalActor::Coordinator`] is explicitly permitted to deny with a
    ///   redirect reason (never approve).
    /// - [`ApprovalActor::BackgroundAgent`] is rejected with [`PermissionGateError::NonHumanActor`].
    pub fn deny(
        &self,
        request_id: &str,
        actor: &ApprovalActor,
        reason: Option<String>,
    ) -> std::result::Result<PendingPermissionRequest, PermissionGateError> {
        match actor {
            ApprovalActor::HumanUi { .. } => {
                let (req, waiter) = {
                    let mut gate = self.gate.lock();
                    let req = gate.deny(request_id, actor)?;
                    let waiter = self.waiters.lock().remove(request_id);
                    (req, waiter)
                };
                if let Some(waiter) = waiter {
                    let _ = waiter.tx.send(PermissionGateOutcome::Denied { reason });
                }
                Ok(req)
            }
            ApprovalActor::Coordinator { coordinator_id } => {
                if coordinator_id.trim().is_empty() {
                    return Err(PermissionGateError::InvalidRequest("coordinator_id is empty".into()));
                }
                // Canonical lock order (`gate` -> `waiters`): evict inside
                // `PermissionGate` BEFORE removing the waiter so a concurrent
                // `approve` and coordinator `deny` can never both succeed.
                let waiter = {
                    let mut gate = self.gate.lock();
                    let mut waiters = self.waiters.lock();
                    let Some(evict_nonce) = waiters.get(request_id).map(|w| w.internal_evict_nonce.clone()) else {
                        return Err(PermissionGateError::UnknownRequest(request_id.to_owned()));
                    };
                    let evict_actor = ApprovalActor::HumanUi { ui_nonce: evict_nonce };
                    let _ = gate.deny(request_id, &evict_actor)?;
                    waiters
                        .remove(request_id)
                        .ok_or_else(|| PermissionGateError::UnknownRequest(request_id.to_owned()))?
                };
                let req = waiter.request.clone();
                let _ = waiter.tx.send(PermissionGateOutcome::Denied { reason });
                Ok(req)
            }
            ApprovalActor::BackgroundAgent { .. } => Err(PermissionGateError::NonHumanActor),
        }
    }

    fn extract_command(request: &PermissionRequest) -> Option<String> {
        request
            .raw
            .get("command")
            .and_then(serde_json::Value::as_str)
            .or_else(|| {
                request
                    .raw
                    .get("rawInput")
                    .and_then(|v| v.get("command").or_else(|| v.get("CommandLine")))
                    .and_then(serde_json::Value::as_str)
            })
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    }

    fn pick_allow_option(request: &PermissionRequest) -> Option<String> {
        // Always select `allow_once` on the wire so the agent CLI does not cache
        // unchecked broad permissions; `PermissionGate` itself enforces session
        // and safe-pattern grants deterministically.
        request
            .options
            .iter()
            .find(|o| o.kind == "allow_once")
            .or_else(|| request.options.iter().find(|o| o.kind == "allow_always"))
            .map(|o| o.option_id.clone())
    }

    fn pick_reject_option(request: &PermissionRequest) -> Option<String> {
        request
            .options
            .iter()
            .find(|o| o.kind == "reject_once")
            .or_else(|| request.options.iter().find(|o| o.kind == "reject_always"))
            .map(|o| o.option_id.clone())
    }

    fn now_ms() -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
    }

    fn cleanup_pending(&self, request_id: &str) {
        // Canonical lock order: ALWAYS `gate` before `waiters`.
        let mut gate = self.gate.lock();
        let waiter = self.waiters.lock().remove(request_id);
        if let Some(waiter) = waiter {
            let evict_actor = ApprovalActor::HumanUi { ui_nonce: waiter.internal_evict_nonce };
            let _ = gate.deny(request_id, &evict_actor);
        }
    }
}

struct PendingCleanupGuard {
    gate: Arc<Mutex<PermissionGate>>,
    waiters: Arc<Mutex<BTreeMap<String, PendingWaiter>>>,
    request_id: String,
    armed: bool,
}

impl PendingCleanupGuard {
    fn new(
        gate: Arc<Mutex<PermissionGate>>,
        waiters: Arc<Mutex<BTreeMap<String, PendingWaiter>>>,
        request_id: String,
    ) -> Self {
        Self { gate, waiters, request_id, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PendingCleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            // Canonical lock order: ALWAYS `gate` before `waiters`.
            let mut gate = self.gate.lock();
            let waiter = self.waiters.lock().remove(&self.request_id);
            if let Some(waiter) = waiter {
                let evict_actor = ApprovalActor::HumanUi { ui_nonce: waiter.internal_evict_nonce };
                let _ = gate.deny(&self.request_id, &evict_actor);
            }
        }
    }
}

impl PermissionHook for PermissionGateHook {
    fn is_async(&self) -> bool {
        true
    }

    fn decide_async<'a>(&'a self, request: &'a PermissionRequest) -> PermissionDecisionFuture<'a> {
        Box::pin(async move {
            // 1. Optional fast-path policy (only explicit allow options bypass human prompt).
            if let Some(fast) = &self.fast_path {
                let fast_opt = if fast.is_async() { fast.decide_async(request).await } else { fast.decide(request) };
                if let Some(opt_id) = fast_opt {
                    if request
                        .options
                        .iter()
                        .any(|o| o.option_id == opt_id && matches!(o.kind.as_str(), "allow_once" | "allow_always"))
                    {
                        return Some(opt_id);
                    }
                }
            }

            let session_id = request.session_id.as_str().to_owned();
            let command = Self::extract_command(request);

            // 2. Check existing session / safe-pattern grants inside PermissionGate.
            if self.gate.lock().is_preapproved(&session_id, &request.tool, command.as_deref()) {
                return Self::pick_allow_option(request);
            }

            // 3. Register a digest-bound, nonce-bound pending request and await resolution.
            let request_id = format!("perm_{}", uuid::Uuid::new_v4().simple());
            let ui_nonce = format!("nonce_{}", uuid::Uuid::new_v4().simple());
            let pending = PendingPermissionRequest {
                request_id: request_id.clone(),
                session_id,
                tool_name: request.tool.clone(),
                input_digest: canonical_tool_input_digest(&request.raw),
                command,
                ui_nonce: ui_nonce.clone(),
                created_at_ms: Self::now_ms(),
            };

            let (tx, rx) = oneshot::channel();
            {
                let mut gate = self.gate.lock();
                if gate.register(pending.clone()).is_err() {
                    return None;
                }
                self.waiters.lock().insert(
                    request_id.clone(),
                    PendingWaiter { tx, internal_evict_nonce: ui_nonce, request: pending.clone() },
                );
            }
            // Guarantees eviction from both `waiters` and `gate` even if the caller
            // cancels/drops this future before `self.timeout` elapses.
            let mut cleanup_guard =
                PendingCleanupGuard::new(Arc::clone(&self.gate), Arc::clone(&self.waiters), request_id.clone());
            let _ = self.requests_tx.send(pending);

            match tokio::time::timeout(self.timeout, rx).await {
                Ok(Ok(PermissionGateOutcome::Approved(_))) => {
                    cleanup_guard.disarm();
                    Self::pick_allow_option(request)
                }
                Ok(Ok(PermissionGateOutcome::Denied { .. })) => {
                    cleanup_guard.disarm();
                    Self::pick_reject_option(request)
                }
                Ok(Err(_)) | Err(_) => {
                    cleanup_guard.disarm();
                    self.cleanup_pending(&request_id);
                    None
                }
            }
        })
    }

    fn scope_to_session(&self, workdir: &Path, allowed_read_roots: &[PathBuf]) -> Option<Arc<dyn PermissionHook>> {
        let scoped_fast = self
            .fast_path
            .as_ref()
            .map(|fp| fp.scope_to_session(workdir, allowed_read_roots).unwrap_or_else(|| Arc::clone(fp)));
        Some(Arc::new(Self {
            gate: Arc::clone(&self.gate),
            waiters: Arc::clone(&self.waiters),
            requests_tx: self.requests_tx.clone(),
            fast_path: scoped_fast,
            timeout: self.timeout,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::driver::PermissionOption;
    use agent_swarm_core::SessionId;
    use agent_swarm_core::cockpit::PermissionScope;
    use serde_json::json;

    fn sample_request(tool: &str, raw: serde_json::Value) -> PermissionRequest {
        PermissionRequest {
            session_id: SessionId::new("sess-hitl"),
            tool: tool.into(),
            raw,
            options: vec![
                PermissionOption { option_id: "allow-1".into(), kind: "allow_once".into(), name: "Allow".into() },
                PermissionOption { option_id: "reject-1".into(), kind: "reject_once".into(), name: "Reject".into() },
            ],
        }
    }

    #[tokio::test]
    async fn human_ui_can_approve_while_coordinator_can_only_deny() {
        let hook = Arc::new(PermissionGateHook::new().with_timeout(Duration::from_secs(5)));
        let mut rx = hook.subscribe_requests();

        // 1. Human approval succeeds with matching nonce + digest.
        let req = sample_request("exec", json!({ "command": "cargo test -p foo" }));
        let h1 = Arc::clone(&hook);
        let req_clone = req.clone();
        let waiter = tokio::spawn(async move { h1.decide_async(&req_clone).await });

        let pending = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.unwrap().unwrap();
        assert_eq!(pending.tool_name, "exec");

        // Coordinator attempting to approve MUST fail closed.
        let bad = hook.approve(PermissionApproval {
            request_id: pending.request_id.clone(),
            actor: ApprovalActor::Coordinator { coordinator_id: "coord-1".into() },
            input_digest: pending.input_digest.clone(),
            scope: PermissionScope::Once,
        });
        assert_eq!(bad, Err(PermissionGateError::NonHumanActor));

        // Human with wrong digest MUST fail closed.
        let bad_digest = hook.approve(PermissionApproval {
            request_id: pending.request_id.clone(),
            actor: ApprovalActor::HumanUi { ui_nonce: pending.ui_nonce.clone() },
            input_digest: "0".repeat(64),
            scope: PermissionScope::Once,
        });
        assert_eq!(bad_digest, Err(PermissionGateError::DigestMismatch));

        // Human with matching nonce + digest approves -> unblocks waiter with `allow-1`.
        hook.approve(PermissionApproval {
            request_id: pending.request_id.clone(),
            actor: ApprovalActor::HumanUi { ui_nonce: pending.ui_nonce.clone() },
            input_digest: pending.input_digest.clone(),
            scope: PermissionScope::Once,
        })
        .unwrap();
        assert_eq!(waiter.await.unwrap().as_deref(), Some("allow-1"));

        // 2. Coordinator MAY deny with a reason to redirect a worker -> resolves to `reject-1`.
        let req2 = sample_request("deploy", json!({ "target": "prod" }));
        let h2 = Arc::clone(&hook);
        let waiter2 = tokio::spawn(async move { h2.decide_async(&req2).await });

        let pending2 = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.unwrap().unwrap();
        // Background agent cannot deny either.
        assert_eq!(
            hook.deny(&pending2.request_id, &ApprovalActor::BackgroundAgent { agent_id: "bg".into() }, None),
            Err(PermissionGateError::NonHumanActor)
        );
        hook.deny(
            &pending2.request_id,
            &ApprovalActor::Coordinator { coordinator_id: "coord-1".into() },
            Some("run staging tests first".into()),
        )
        .unwrap();
        assert_eq!(waiter2.await.unwrap().as_deref(), Some("reject-1"));
        assert!(hook.list_pending().is_empty());
    }

    #[tokio::test]
    async fn cancelling_decide_async_future_evicts_pending_request_from_gate_and_waiters() {
        let hook = Arc::new(PermissionGateHook::new().with_timeout(Duration::from_secs(300)));
        let mut rx = hook.subscribe_requests();

        let req = sample_request("shell", json!({ "command": "rm -rf /tmp/x" }));
        let hook_clone = Arc::clone(&hook);
        let handle = tokio::spawn(async move { hook_clone.decide_async(&req).await });

        let pending =
            tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.expect("missing broadcast").unwrap();
        assert_eq!(hook.list_pending().len(), 1);

        handle.abort();
        let join_err = handle.await.unwrap_err();
        assert!(join_err.is_cancelled(), "aborting decide_async task must drop its future: {join_err:?}");

        // Drop guard MUST have evicted the cancelled request from both waiters and PermissionGate.
        assert!(hook.list_pending().is_empty(), "cancelled request must not leak in waiters");
        let late_approve = hook.approve(PermissionApproval {
            request_id: pending.request_id.clone(),
            actor: ApprovalActor::HumanUi { ui_nonce: pending.ui_nonce },
            input_digest: pending.input_digest,
            scope: PermissionScope::Once,
        });
        assert_eq!(
            late_approve,
            Err(PermissionGateError::UnknownRequest(pending.request_id)),
            "late approval after cancellation must fail closed"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_registrations_timeouts_cancellations_and_approvals_never_deadlock() {
        let hook = Arc::new(PermissionGateHook::new().with_timeout(Duration::from_millis(15)));
        let mut rx = hook.subscribe_requests();

        let resolver_hook = Arc::clone(&hook);
        let resolver = tokio::spawn(async move {
            let mut idx = 0usize;
            while let Ok(Ok(pending)) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await {
                idx += 1;
                if idx.is_multiple_of(3) {
                    let _ = resolver_hook.approve(PermissionApproval {
                        request_id: pending.request_id,
                        actor: ApprovalActor::HumanUi { ui_nonce: pending.ui_nonce },
                        input_digest: pending.input_digest,
                        scope: PermissionScope::Once,
                    });
                } else if idx % 3 == 1 {
                    let _ = resolver_hook.deny(
                        &pending.request_id,
                        &ApprovalActor::Coordinator { coordinator_id: "coord-stress".into() },
                        Some("redirect".into()),
                    );
                }
                // idx % 3 == 2 intentionally left to time out or be cancelled by caller.
            }
        });

        let mut tasks = Vec::new();
        for i in 0..48usize {
            let h = Arc::clone(&hook);
            tasks.push(tokio::spawn(async move {
                let req = sample_request("exec", json!({ "command": format!("cmd-{i}") }));
                if i.is_multiple_of(4) {
                    let _ = tokio::time::timeout(Duration::from_millis(5), h.decide_async(&req)).await;
                } else {
                    let _ = h.decide_async(&req).await;
                }
            }));
        }

        for t in tasks {
            tokio::time::timeout(Duration::from_secs(5), t).await.expect("deadlock detected").unwrap();
        }
        let _ = resolver.await;
        assert!(hook.list_pending().is_empty(), "all timed-out/cancelled/resolved requests must be cleaned up");
        assert_eq!(hook.gate().lock().pending_count(), 0, "PermissionGate must have zero leaked pending entries");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_human_approve_and_coordinator_deny_never_split_brain() {
        let hook = Arc::new(PermissionGateHook::new().with_timeout(Duration::from_secs(5)));
        let mut rx = hook.subscribe_requests();

        for i in 0..32usize {
            let req = sample_request("exec", json!({ "command": format!("cargo check --example e{i}") }));
            let h_wait = Arc::clone(&hook);
            let waiter = tokio::spawn(async move { h_wait.decide_async(&req).await });
            let pending = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.unwrap().unwrap();

            let barrier = Arc::new(tokio::sync::Barrier::new(2));
            let b1 = Arc::clone(&barrier);
            let h1 = Arc::clone(&hook);
            let p1 = pending.clone();
            let approve_task = tokio::spawn(async move {
                b1.wait().await;
                h1.approve(PermissionApproval {
                    request_id: p1.request_id,
                    actor: ApprovalActor::HumanUi { ui_nonce: p1.ui_nonce },
                    input_digest: p1.input_digest,
                    scope: PermissionScope::Once,
                })
            });

            let b2 = Arc::clone(&barrier);
            let h2 = Arc::clone(&hook);
            let req_id = pending.request_id.clone();
            let deny_task = tokio::spawn(async move {
                b2.wait().await;
                h2.deny(
                    &req_id,
                    &ApprovalActor::Coordinator { coordinator_id: "coord-race".into() },
                    Some("redirect".into()),
                )
            });

            let (approve_res, deny_res, outcome) = tokio::join!(approve_task, deny_task, waiter);
            let approve_ok = approve_res.unwrap().is_ok();
            let deny_ok = deny_res.unwrap().is_ok();
            let decided = outcome.unwrap();

            // Strictly ONE of approve or deny must succeed, and the waiter MUST
            // observe the exact winning decision (never split-brain!).
            assert_ne!(approve_ok, deny_ok, "exactly one of approve/deny must succeed");
            if approve_ok {
                assert_eq!(decided.as_deref(), Some("allow-1"));
            } else {
                assert_eq!(decided.as_deref(), Some("reject-1"));
            }
        }
        assert!(hook.list_pending().is_empty());
        assert_eq!(hook.gate().lock().pending_count(), 0);
    }
}
