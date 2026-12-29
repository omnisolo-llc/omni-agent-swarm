//! Capsules, retired fences, HITL permission requests, decision gates, usage
//! ledger, auth-pool cooldowns, federation tables, and startup reconciliation
//! for [`OrchestratorStateStore`].

use super::{
    DecisionGateRecord, FederatedDispatchRecord, OrchestratorStateStore, PersistedAuthCooldownRow,
    RemoteDispatchAttachmentRecord, StartupReconciliationReport, db_err, payer_from_str, payer_to_str,
};
use agent_swarm_core::{
    FenceToken, LivenessProof, PendingPermissionRequest, Result, SessionCapsule, SessionId, SwarmError, now_ms,
};
use agent_swarm_quota::{BudgetScope, ScopeSnapshot, SlotStatus};
use rusqlite::{OptionalExtension, params};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

impl OrchestratorStateStore {
    // --------------------------------------------- Capsules & Retired Fences

    pub fn save_capsule(&self, tenant_id: Option<&str>, capsule: &SessionCapsule) -> Result<()> {
        let json = serde_json::to_string(capsule)
            .map_err(|e| SwarmError::InvalidRequest(format!("capsule serialize error: {e}")))?;
        let ts = now_ms() as i64;
        self.write(|tx| {
            tx.execute(
                "INSERT INTO session_capsules (session_id, tenant_id, capsule_json, updated_at_ms) \
                 VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT(session_id) DO UPDATE SET \
                 tenant_id = excluded.tenant_id, capsule_json = excluded.capsule_json, \
                 updated_at_ms = excluded.updated_at_ms",
                params![capsule.session_id.as_str(), tenant_id, json, ts],
            )
            .map_err(db_err)?;
            Ok(())
        })
    }

    pub fn load_all_capsules(&self) -> Result<Vec<(SessionId, Option<String>, SessionCapsule)>> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare("SELECT session_id, tenant_id, capsule_json FROM session_capsules ORDER BY updated_at_ms ASC")
            .map_err(db_err)?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, String>(2)?)))
            .map_err(db_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (sid, tenant, json) = row.map_err(db_err)?;
            if let Ok(cap) = serde_json::from_str::<SessionCapsule>(&json) {
                out.push((SessionId::new(sid), tenant, cap));
            }
        }
        Ok(out)
    }

    pub fn save_retired_fence(&self, session_id: &SessionId, fence: FenceToken) -> Result<()> {
        let ts = now_ms() as i64;
        self.write(|tx| {
            tx.execute(
                "INSERT INTO retired_fences (session_id, fence, updated_at_ms) VALUES (?1, ?2, ?3) \
                 ON CONFLICT(session_id) DO UPDATE SET \
                 fence = MAX(retired_fences.fence, excluded.fence), updated_at_ms = excluded.updated_at_ms",
                params![session_id.as_str(), fence.0 as i64, ts],
            )
            .map_err(db_err)?;
            Ok(())
        })
    }

    pub fn load_retired_fences(&self) -> Result<HashMap<SessionId, FenceToken>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare("SELECT session_id, fence FROM retired_fences").map_err(db_err)?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))).map_err(db_err)?;
        let mut out = HashMap::new();
        for row in rows {
            let (sid, f) = row.map_err(db_err)?;
            out.insert(SessionId::new(sid), FenceToken(f.max(0) as u64));
        }
        Ok(out)
    }

    // --------------------------------- Permission Requests & Decision Gates

    pub fn insert_permission_request(&self, task_id: Option<&str>, req: &PendingPermissionRequest) -> Result<()> {
        self.write(|tx| {
            tx.execute(
                "INSERT OR REPLACE INTO permission_requests \
                 (request_id, session_id, task_id, tool_name, input_digest, command, ui_nonce, \
                  status, resolution_json, created_at_ms, resolved_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending', NULL, ?8, NULL)",
                params![
                    req.request_id,
                    req.session_id,
                    task_id,
                    req.tool_name,
                    req.input_digest,
                    req.command,
                    req.ui_nonce,
                    req.created_at_ms as i64,
                ],
            )
            .map_err(db_err)?;
            Ok(())
        })
    }

    pub fn resolve_permission_request(
        &self,
        request_id: &str,
        status: &str,
        resolution: &Value,
        resolved_at_ms: u64,
    ) -> Result<()> {
        let res_json = serde_json::to_string(resolution).unwrap_or_else(|_| "{}".into());
        self.write(|tx| {
            tx.execute(
                "UPDATE permission_requests SET status = ?1, resolution_json = ?2, resolved_at_ms = ?3 \
                 WHERE request_id = ?4",
                params![status, res_json, resolved_at_ms as i64, request_id],
            )
            .map_err(db_err)?;
            Ok(())
        })
    }

    pub fn load_pending_permissions(&self) -> Result<Vec<PendingPermissionRequest>> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(
                "SELECT request_id, session_id, tool_name, input_digest, command, ui_nonce, created_at_ms \
                 FROM permission_requests WHERE status = 'pending' ORDER BY created_at_ms ASC",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok(PendingPermissionRequest {
                    request_id: r.get(0)?,
                    session_id: r.get(1)?,
                    tool_name: r.get(2)?,
                    input_digest: r.get(3)?,
                    command: r.get(4)?,
                    ui_nonce: r.get(5)?,
                    created_at_ms: r.get::<_, i64>(6)?.max(0) as u64,
                })
            })
            .map_err(db_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(db_err)?);
        }
        Ok(out)
    }

    pub fn upsert_decision_gate(&self, gate: &DecisionGateRecord) -> Result<()> {
        let options_json = serde_json::to_string(&gate.options).unwrap_or_else(|_| "[]".into());
        let answer_json = gate.answer.as_ref().and_then(|v| serde_json::to_string(v).ok());
        self.write(|tx| {
            tx.execute(
                "INSERT INTO decision_gates (gate_id, run_id, session_id, kind, prompt, options_json, \
                 status, answer_json, actor, created_at_ms, resolved_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) \
                 ON CONFLICT(gate_id) DO UPDATE SET \
                 status = excluded.status, answer_json = excluded.answer_json, \
                 actor = excluded.actor, resolved_at_ms = excluded.resolved_at_ms",
                params![
                    gate.gate_id,
                    gate.run_id,
                    gate.session_id,
                    gate.kind,
                    gate.prompt,
                    options_json,
                    gate.status,
                    answer_json,
                    gate.actor,
                    gate.created_at_ms as i64,
                    gate.resolved_at_ms.map(|v| v as i64),
                ],
            )
            .map_err(db_err)?;
            Ok(())
        })
    }

    pub fn get_decision_gate(&self, gate_id: &str) -> Result<Option<DecisionGateRecord>> {
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT gate_id, run_id, session_id, kind, prompt, options_json, status, answer_json, \
             actor, created_at_ms, resolved_at_ms FROM decision_gates WHERE gate_id = ?1",
            params![gate_id],
            Self::map_gate_row,
        )
        .optional()
        .map_err(db_err)
    }

    pub fn list_open_decision_gates(&self) -> Result<Vec<DecisionGateRecord>> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(
                "SELECT gate_id, run_id, session_id, kind, prompt, options_json, status, answer_json, \
                 actor, created_at_ms, resolved_at_ms FROM decision_gates WHERE status = 'pending' \
                 ORDER BY created_at_ms ASC",
            )
            .map_err(db_err)?;
        let rows = stmt.query_map([], Self::map_gate_row).map_err(db_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(db_err)?);
        }
        Ok(out)
    }

    fn map_gate_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<DecisionGateRecord> {
        let opts_raw: String = r.get(5)?;
        let ans_raw: Option<String> = r.get(7)?;
        Ok(DecisionGateRecord {
            gate_id: r.get(0)?,
            run_id: r.get(1)?,
            session_id: r.get(2)?,
            kind: r.get(3)?,
            prompt: r.get(4)?,
            options: serde_json::from_str(&opts_raw).unwrap_or_default(),
            status: r.get(6)?,
            answer: ans_raw.and_then(|s| serde_json::from_str(&s).ok()),
            actor: r.get(8)?,
            created_at_ms: r.get::<_, i64>(9)?.max(0) as u64,
            resolved_at_ms: r.get::<_, Option<i64>>(10)?.map(|v| v.max(0) as u64),
        })
    }

    // ----------------------------------- UsageLedger & AuthPool Cooldowns

    pub fn save_usage_ledger(&self, snapshots: &[ScopeSnapshot]) -> Result<()> {
        let ts = now_ms() as i64;
        self.write(|tx| {
            for snap in snapshots {
                tx.execute(
                    "INSERT INTO usage_ledger (tenant, payer, budget_micro_usd, spent_micro_usd, \
                     input_tokens, output_tokens, cached_input_tokens, tasks, updated_at_ms) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
                     ON CONFLICT(tenant, payer) DO UPDATE SET \
                     budget_micro_usd = COALESCE(excluded.budget_micro_usd, usage_ledger.budget_micro_usd), \
                     spent_micro_usd = excluded.spent_micro_usd, \
                     input_tokens = excluded.input_tokens, output_tokens = excluded.output_tokens, \
                     cached_input_tokens = excluded.cached_input_tokens, tasks = excluded.tasks, \
                     updated_at_ms = excluded.updated_at_ms",
                    params![
                        snap.scope.tenant,
                        payer_to_str(snap.scope.payer),
                        snap.budget_micro_usd.map(|v| v as i64),
                        snap.spent_micro_usd as i64,
                        snap.input_tokens as i64,
                        snap.output_tokens as i64,
                        snap.cached_input_tokens as i64,
                        snap.tasks as i64,
                        ts,
                    ],
                )
                .map_err(db_err)?;
            }
            Ok(())
        })
    }

    pub fn load_usage_ledger(&self) -> Result<Vec<ScopeSnapshot>> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(
                "SELECT tenant, payer, budget_micro_usd, spent_micro_usd, input_tokens, \
                 output_tokens, cached_input_tokens, tasks FROM usage_ledger",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map([], |r| {
                let tenant: String = r.get(0)?;
                let payer = payer_from_str(&r.get::<_, String>(1)?);
                let budget: Option<u64> = r.get::<_, Option<i64>>(2)?.map(|v| v.max(0) as u64);
                let spent = r.get::<_, i64>(3)?.max(0) as u64;
                let remaining = budget.map(|b| b.saturating_sub(spent));
                Ok(ScopeSnapshot {
                    scope: BudgetScope { tenant, payer },
                    budget_micro_usd: budget,
                    remaining_micro_usd: remaining,
                    reserved_micro_usd: 0,
                    spent_micro_usd: spent,
                    input_tokens: r.get::<_, i64>(4)?.max(0) as u64,
                    output_tokens: r.get::<_, i64>(5)?.max(0) as u64,
                    cached_input_tokens: r.get::<_, i64>(6)?.max(0) as u64,
                    tasks: r.get::<_, i64>(7)?.max(0) as u64,
                })
            })
            .map_err(db_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(db_err)?);
        }
        Ok(out)
    }

    pub fn save_auth_cooldowns(&self, slots: &[SlotStatus]) -> Result<()> {
        let ts = now_ms() as i64;
        self.write(|tx| {
            for s in slots {
                tx.execute(
                    "INSERT INTO auth_pool_cooldowns (slot_id, provider, used_pct, \
                     cooldown_until_ms, reset_at_ms, exhaustions, updated_at_ms) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                     ON CONFLICT(slot_id) DO UPDATE SET \
                     provider = excluded.provider, used_pct = excluded.used_pct, \
                     cooldown_until_ms = excluded.cooldown_until_ms, reset_at_ms = excluded.reset_at_ms, \
                     exhaustions = excluded.exhaustions, updated_at_ms = excluded.updated_at_ms",
                    params![
                        s.slot_id,
                        s.provider,
                        s.used_pct,
                        s.cooldown_until_ms.map(|v| v as i64),
                        s.reset_at_ms.map(|v| v as i64),
                        s.exhaustions as i64,
                        ts,
                    ],
                )
                .map_err(db_err)?;
            }
            Ok(())
        })
    }

    pub fn load_auth_cooldowns(&self) -> Result<Vec<PersistedAuthCooldownRow>> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(
                "SELECT slot_id, provider, used_pct, cooldown_until_ms, reset_at_ms, exhaustions, \
                 updated_at_ms FROM auth_pool_cooldowns",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok(PersistedAuthCooldownRow {
                    slot_id: r.get(0)?,
                    provider: r.get(1)?,
                    used_pct: r.get(2)?,
                    cooldown_until_ms: r.get::<_, Option<i64>>(3)?.map(|v| v.max(0) as u64),
                    reset_at_ms: r.get::<_, Option<i64>>(4)?.map(|v| v.max(0) as u64),
                    exhaustions: r.get::<_, i64>(5)?.max(0) as u64,
                    updated_at_ms: r.get::<_, i64>(6)?.max(0) as u64,
                })
            })
            .map_err(db_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(db_err)?);
        }
        Ok(out)
    }

    // ----------------------------------------- Durable Federation Tables

    pub fn upsert_federated_dispatch(&self, rec: &FederatedDispatchRecord) -> Result<()> {
        self.write(|tx| {
            tx.execute(
                "INSERT INTO federated_dispatches (federated_id, local_task_id, target_endpoint, \
                 remote_task_id, status, seq, redactions_applied, result_json, error_text, \
                 created_at_ms, updated_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) \
                 ON CONFLICT(federated_id) DO UPDATE SET \
                 remote_task_id = COALESCE(excluded.remote_task_id, federated_dispatches.remote_task_id), \
                 status = excluded.status, seq = MAX(federated_dispatches.seq, excluded.seq), \
                 redactions_applied = excluded.redactions_applied, result_json = excluded.result_json, \
                 error_text = excluded.error_text, updated_at_ms = excluded.updated_at_ms",
                params![
                    rec.federated_id,
                    rec.local_task_id,
                    rec.target_endpoint,
                    rec.remote_task_id,
                    rec.status,
                    rec.seq as i64,
                    rec.redactions_applied as i64,
                    rec.result_json,
                    rec.error_text,
                    rec.created_at_ms as i64,
                    rec.updated_at_ms as i64,
                ],
            )
            .map_err(db_err)?;
            Ok(())
        })
    }

    pub fn add_remote_dispatch_attachment(&self, att: &RemoteDispatchAttachmentRecord) -> Result<()> {
        let meta = serde_json::to_string(&att.metadata).unwrap_or_else(|_| "{}".into());
        self.write(|tx| {
            tx.execute(
                "INSERT OR REPLACE INTO remote_dispatch_attachments \
                 (attachment_id, federated_id, seq, kind, name, sha256, metadata_json, created_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    att.attachment_id,
                    att.federated_id,
                    att.seq as i64,
                    att.kind,
                    att.name,
                    att.sha256,
                    meta,
                    att.created_at_ms as i64,
                ],
            )
            .map_err(db_err)?;
            Ok(())
        })
    }

    pub fn list_federated_dispatches(&self) -> Result<Vec<FederatedDispatchRecord>> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(
                "SELECT federated_id, local_task_id, target_endpoint, remote_task_id, status, \
                 seq, redactions_applied, result_json, error_text, created_at_ms, updated_at_ms \
                 FROM federated_dispatches ORDER BY created_at_ms DESC",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok(FederatedDispatchRecord {
                    federated_id: r.get(0)?,
                    local_task_id: r.get(1)?,
                    target_endpoint: r.get(2)?,
                    remote_task_id: r.get(3)?,
                    status: r.get(4)?,
                    seq: r.get::<_, i64>(5)?.max(0) as u64,
                    redactions_applied: r.get::<_, i64>(6)?.max(0) as u64,
                    result_json: r.get(7)?,
                    error_text: r.get(8)?,
                    created_at_ms: r.get::<_, i64>(9)?.max(0) as u64,
                    updated_at_ms: r.get::<_, i64>(10)?.max(0) as u64,
                })
            })
            .map_err(db_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(db_err)?);
        }
        Ok(out)
    }

    pub fn list_remote_attachments(&self, federated_id: &str) -> Result<Vec<RemoteDispatchAttachmentRecord>> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(
                "SELECT attachment_id, federated_id, seq, kind, name, sha256, metadata_json, created_at_ms \
                 FROM remote_dispatch_attachments WHERE federated_id = ?1 ORDER BY seq ASC",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map(params![federated_id], |r| {
                let raw_meta: String = r.get(6)?;
                Ok(RemoteDispatchAttachmentRecord {
                    attachment_id: r.get(0)?,
                    federated_id: r.get(1)?,
                    seq: r.get::<_, i64>(2)?.max(0) as u64,
                    kind: r.get(3)?,
                    name: r.get(4)?,
                    sha256: r.get(5)?,
                    metadata: serde_json::from_str(&raw_meta).unwrap_or_default(),
                    created_at_ms: r.get::<_, i64>(7)?.max(0) as u64,
                })
            })
            .map_err(db_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(db_err)?);
        }
        Ok(out)
    }

    // ------------------------------------------ Startup Reconciliation

    /// Reconcile persisted dispatches and sessions against the set of live
    /// OS/container/MicroVM session IDs confirmed running on startup.
    ///
    /// Proof-based safety invariant: any previously `active` dispatch or session
    /// absent from `live_session_ids` transitions to `stop_unknown` with
    /// `LivenessProof::Unverifiable`, NEVER `destroyed`, so restart recovery
    /// never triggers automatic worktree deletion or blind retries.
    pub fn reconcile_on_startup(&self, live_session_ids: &HashSet<String>) -> Result<StartupReconciliationReport> {
        let ts = now_ms() as i64;
        let unverifiable_json = serde_json::to_string(&LivenessProof::Unverifiable {
            reason: "daemon restarted before process exit was confirmed".into(),
        })
        .unwrap_or_else(|_| "{}".into());

        let (dispatches_marked, sessions_marked) = self.write(|tx| {
            let mut active_dispatches = Vec::new();
            {
                let mut stmt = tx
                    .prepare("SELECT dispatch_id, session_id FROM dispatches WHERE lifecycle_phase = 'active'")
                    .map_err(db_err)?;
                let rows =
                    stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))).map_err(db_err)?;
                for row in rows {
                    let (did, sid) = row.map_err(db_err)?;
                    if !live_session_ids.contains(&sid) {
                        active_dispatches.push(did);
                    }
                }
            }
            for did in &active_dispatches {
                tx.execute(
                    "UPDATE dispatches SET lifecycle_phase = 'stop_unknown', \
                     liveness_proof_json = ?1, updated_at_ms = ?2 WHERE dispatch_id = ?3",
                    params![unverifiable_json, ts, did],
                )
                .map_err(db_err)?;
            }

            let mut active_sessions = Vec::new();
            {
                let mut stmt =
                    tx.prepare("SELECT session_id FROM sessions WHERE lifecycle_phase = 'active'").map_err(db_err)?;
                let rows = stmt.query_map([], |r| r.get::<_, String>(0)).map_err(db_err)?;
                for row in rows {
                    let sid = row.map_err(db_err)?;
                    if !live_session_ids.contains(&sid) {
                        active_sessions.push(sid);
                    }
                }
            }
            for sid in &active_sessions {
                tx.execute(
                    "UPDATE sessions SET lifecycle_phase = 'stop_unknown', last_used_ms = ?1 \
                     WHERE session_id = ?2",
                    params![ts, sid],
                )
                .map_err(db_err)?;
            }
            Ok((active_dispatches.len(), active_sessions.len()))
        })?;

        Ok(StartupReconciliationReport {
            capsules_loaded: self.load_all_capsules()?.len(),
            retired_fences_loaded: self.load_retired_fences()?.len(),
            pending_permissions_loaded: self.load_pending_permissions()?.len(),
            open_decision_gates_loaded: self.list_open_decision_gates()?.len(),
            dispatches_marked_stop_unknown: dispatches_marked,
            sessions_marked_stop_unknown: sessions_marked,
            ledger_scopes_loaded: self.load_usage_ledger()?.len(),
            auth_cooldowns_loaded: self.load_auth_cooldowns()?.len(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::*;
    use agent_swarm_core::{
        FenceToken, HarnessKind, LivenessProof, PayerMode, PendingPermissionRequest, SessionCapsule, SessionId,
        SlotLifecyclePhase, canonical_tool_input_digest,
    };
    use agent_swarm_quota::{BudgetScope, ScopeSnapshot, SlotStatus};
    use serde_json::json;
    use std::collections::HashSet;

    #[test]
    fn sqlite_wal_persists_all_orchestrator_tables_and_reconciles_to_stop_unknown() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("orchestrator.db");
        {
            let store = OrchestratorStateStore::open(&db_path).unwrap();
            store
                .upsert_run(&RunRecord {
                    run_id: "run-1".into(),
                    tenant_id: Some("acme".into()),
                    plan_id: Some("plan-1".into()),
                    coordinator_session_id: Some("ses-coord".into()),
                    status: "running".into(),
                    metadata: serde_json::Map::new(),
                    created_at_ms: 100,
                    updated_at_ms: 100,
                })
                .unwrap();
            store
                .upsert_dispatch(&PersistedDispatchRow {
                    dispatch_id: "disp-1".into(),
                    run_id: Some("run-1".into()),
                    task_id: "tsk-1".into(),
                    session_id: "ses-1".into(),
                    slot_id: "slot-1".into(),
                    fence_token: 3,
                    lifecycle_phase: SlotLifecyclePhase::Active,
                    liveness_proof: LivenessProof::RunningConfirmed {
                        pid: Some(1234),
                        handle_id: None,
                        observed_at_ms: 100,
                    },
                    spawn_depth: 1,
                    failure_count: 0,
                    circuit_broken: false,
                    trajectory_archived: false,
                    created_at_ms: 100,
                    updated_at_ms: 100,
                })
                .unwrap();
            store
                .upsert_session(&PersistedSessionRow {
                    session_id: "ses-1".into(),
                    slot_id: "slot-1".into(),
                    harness: "codex".into(),
                    tenant_id: Some("acme".into()),
                    fence: 3,
                    auth_slot: Some("auth-a".into()),
                    payer: Some(PayerMode::ManagedApi),
                    workdir: Some("/tmp/wt".into()),
                    worktree_slot_id: Some("wt-1".into()),
                    lifecycle_phase: SlotLifecyclePhase::Active,
                    last_used_ms: 100,
                    created_at_ms: 100,
                })
                .unwrap();
            store
                .save_capsule(
                    Some("acme"),
                    &SessionCapsule::new(SessionId::new("ses-1"), HarnessKind::Codex, FenceToken(3)),
                )
                .unwrap();
            store.save_retired_fence(&SessionId::new("ses-old"), FenceToken(7)).unwrap();
            store
                .insert_permission_request(
                    Some("tsk-1"),
                    &PendingPermissionRequest {
                        request_id: "perm-1".into(),
                        session_id: "ses-1".into(),
                        tool_name: "shell".into(),
                        input_digest: canonical_tool_input_digest(&json!({"cmd": "cargo test"})),
                        command: Some("cargo test".into()),
                        ui_nonce: "nonce-abc".into(),
                        created_at_ms: 105,
                    },
                )
                .unwrap();
            store
                .upsert_decision_gate(&DecisionGateRecord {
                    gate_id: "gate-1".into(),
                    run_id: Some("run-1".into()),
                    session_id: "ses-1".into(),
                    kind: "question".into(),
                    prompt: "Deploy to staging?".into(),
                    options: vec!["yes".into(), "no".into()],
                    status: "pending".into(),
                    answer: None,
                    actor: None,
                    created_at_ms: 110,
                    resolved_at_ms: None,
                })
                .unwrap();
            store
                .save_usage_ledger(&[ScopeSnapshot {
                    scope: BudgetScope { tenant: "acme".into(), payer: PayerMode::ManagedApi },
                    budget_micro_usd: Some(500_000),
                    remaining_micro_usd: Some(450_000),
                    reserved_micro_usd: 0,
                    spent_micro_usd: 50_000,
                    input_tokens: 1000,
                    output_tokens: 500,
                    cached_input_tokens: 200,
                    tasks: 2,
                }])
                .unwrap();
            store
                .save_auth_cooldowns(&[SlotStatus {
                    slot_id: "auth-a".into(),
                    provider: "codex".into(),
                    account: "acct".into(),
                    payer: PayerMode::NativeSubscription,
                    used_pct: 99.0,
                    cooldown_until_ms: Some(9_999_999_999_999),
                    reset_at_ms: Some(9_999_999_999_999),
                    in_flight: 0,
                    total_leases: 5,
                    exhaustions: 1,
                    healthy: false,
                    probed_at_ms: None,
                    quota_snapshot: None,
                }])
                .unwrap();
            store
                .upsert_federated_dispatch(&FederatedDispatchRecord {
                    federated_id: "fed-1".into(),
                    local_task_id: "tsk-1".into(),
                    target_endpoint: "http://127.0.0.1:7879".into(),
                    remote_task_id: Some("tsk-remote-1".into()),
                    status: "offloaded".into(),
                    seq: 1,
                    redactions_applied: 2,
                    result_json: None,
                    error_text: None,
                    created_at_ms: 120,
                    updated_at_ms: 120,
                })
                .unwrap();
            store
                .add_remote_dispatch_attachment(&RemoteDispatchAttachmentRecord {
                    attachment_id: "att-1".into(),
                    federated_id: "fed-1".into(),
                    seq: 1,
                    kind: "git_bundle".into(),
                    name: "repo.bundle".into(),
                    sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
                    metadata: serde_json::Map::new(),
                    created_at_ms: 121,
                })
                .unwrap();
        }

        // Reopen database after simulated daemon restart with zero confirmed live handles.
        let reopened = OrchestratorStateStore::open(&db_path).unwrap();
        let report = reopened.reconcile_on_startup(&HashSet::new()).unwrap();
        assert_eq!(report.capsules_loaded, 1);
        assert_eq!(report.retired_fences_loaded, 1);
        assert_eq!(report.pending_permissions_loaded, 1);
        assert_eq!(report.open_decision_gates_loaded, 1);
        assert_eq!(report.dispatches_marked_stop_unknown, 1);
        assert_eq!(report.sessions_marked_stop_unknown, 1);
        assert_eq!(report.ledger_scopes_loaded, 1);
        assert_eq!(report.auth_cooldowns_loaded, 1);

        // Unverified active dispatch became StopUnknown — NEVER Destroyed.
        let disp = reopened.get_dispatch("disp-1").unwrap().unwrap();
        assert_eq!(disp.lifecycle_phase, SlotLifecyclePhase::StopUnknown);
        assert!(!disp.liveness_proof.proves_destroyed());
        assert_eq!(reopened.list_federated_dispatches().unwrap().len(), 1);
        assert_eq!(reopened.list_remote_attachments("fed-1").unwrap().len(), 1);
    }
}
