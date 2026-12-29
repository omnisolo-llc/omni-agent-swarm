//! Capsules, retired fences, HITL permission requests, decision gates, usage
//! ledger, auth-pool cooldowns, federation tables, and startup reconciliation
//! for [`OrchestratorStateStore`].

use super::{
    DecisionGateRecord, FederatedDispatchRecord, OrchestratorStateStore, PersistedAuthCooldownRow,
    PersistedQueuedMessageRow, RemoteDispatchAttachmentRecord, StartupReconciliationReport, db_err, payer_from_str,
    payer_to_str,
};
use agent_swarm_core::{
    FenceToken, LivenessProof, PendingPermissionRequest, Result, SessionCapsule, SessionId, SwarmError, now_ms,
};
use agent_swarm_quota::{AuthPoolCooldownSnapshot, BudgetScope, LedgerPersistenceSnapshot, ScopeSnapshot, SlotStatus};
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
        Ok(self.load_pending_permissions_with_task_ids()?.into_iter().map(|(_, req)| req).collect())
    }

    pub fn load_pending_permissions_with_task_ids(&self) -> Result<Vec<(Option<String>, PendingPermissionRequest)>> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(
                "SELECT task_id, request_id, session_id, tool_name, input_digest, command, ui_nonce, created_at_ms \
                 FROM permission_requests WHERE status = 'pending' ORDER BY created_at_ms ASC",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, Option<String>>(0)?,
                    PendingPermissionRequest {
                        request_id: r.get(1)?,
                        session_id: r.get(2)?,
                        tool_name: r.get(3)?,
                        input_digest: r.get(4)?,
                        command: r.get(5)?,
                        ui_nonce: r.get(6)?,
                        created_at_ms: r.get::<_, i64>(7)?.max(0) as u64,
                    },
                ))
            })
            .map_err(db_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(db_err)?);
        }
        Ok(out)
    }

    pub fn insert_queued_message(&self, row: &PersistedQueuedMessageRow) -> Result<()> {
        self.write(|tx| {
            tx.execute(
                "INSERT OR REPLACE INTO queued_session_messages \
                 (message_id, session_id, content, delivery_mode, paused_on_failure, created_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    row.message_id,
                    row.session_id,
                    row.content,
                    row.delivery_mode,
                    i64::from(row.paused_on_failure),
                    row.created_at_ms as i64,
                ],
            )
            .map_err(db_err)?;
            Ok(())
        })
    }

    pub fn mark_queued_messages_paused(&self, session_id: &str) -> Result<()> {
        self.write(|tx| {
            tx.execute(
                "UPDATE queued_session_messages SET paused_on_failure = 1 WHERE session_id = ?1",
                params![session_id],
            )
            .map_err(db_err)?;
            Ok(())
        })
    }

    pub fn delete_queued_message(&self, message_id: &str) -> Result<()> {
        self.write(|tx| {
            tx.execute("DELETE FROM queued_session_messages WHERE message_id = ?1", params![message_id])
                .map_err(db_err)?;
            Ok(())
        })
    }

    pub fn load_queued_messages(&self) -> Result<Vec<PersistedQueuedMessageRow>> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(
                "SELECT message_id, session_id, content, delivery_mode, paused_on_failure, created_at_ms \
                 FROM queued_session_messages ORDER BY created_at_ms ASC",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok(PersistedQueuedMessageRow {
                    message_id: r.get(0)?,
                    session_id: r.get(1)?,
                    content: r.get(2)?,
                    delivery_mode: r.get(3)?,
                    paused_on_failure: r.get::<_, i64>(4)? != 0,
                    created_at_ms: r.get::<_, i64>(5)?.max(0) as u64,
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

    /// Persist a versioned [`LedgerPersistenceSnapshot`] into SQLite WAL and
    /// keep the relational `usage_ledger` table synchronized in the same transaction.
    pub fn save_ledger_persistence_snapshot(&self, snapshot: &LedgerPersistenceSnapshot) -> Result<()> {
        let ts = now_ms() as i64;
        let payload_json = serde_json::to_string(snapshot)
            .map_err(|e| SwarmError::InvalidRequest(format!("ledger snapshot serialize error: {e}")))?;
        self.write(|tx| {
            tx.execute(
                "INSERT INTO runtime_snapshots (snapshot_key, version, payload_json, updated_at_ms) \
                 VALUES ('usage_ledger', ?1, ?2, ?3) \
                 ON CONFLICT(snapshot_key) DO UPDATE SET \
                 version = excluded.version, payload_json = excluded.payload_json, \
                 updated_at_ms = excluded.updated_at_ms",
                params![i64::from(snapshot.version), payload_json, ts],
            )
            .map_err(db_err)?;
            for snap in &snapshot.scopes {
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

    /// Load the persisted versioned [`LedgerPersistenceSnapshot`], if present.
    pub fn load_ledger_persistence_snapshot(&self) -> Result<Option<LedgerPersistenceSnapshot>> {
        let conn = self.conn.lock();
        let raw: Option<String> = conn
            .query_row("SELECT payload_json FROM runtime_snapshots WHERE snapshot_key = 'usage_ledger'", [], |r| {
                r.get(0)
            })
            .optional()
            .map_err(db_err)?;
        match raw {
            Some(json) => {
                let snap = serde_json::from_str::<LedgerPersistenceSnapshot>(&json)
                    .map_err(|e| SwarmError::InvalidRequest(format!("ledger snapshot deserialize error: {e}")))?;
                Ok(Some(snap))
            }
            None => Ok(None),
        }
    }

    /// Persist a versioned [`AuthPoolCooldownSnapshot`] (strictly zero secrets)
    /// into SQLite WAL and keep `auth_pool_cooldowns` synchronized in the same transaction.
    pub fn save_auth_pool_cooldown_snapshot(&self, snapshot: &AuthPoolCooldownSnapshot) -> Result<()> {
        let ts = now_ms() as i64;
        let payload_json = serde_json::to_string(snapshot)
            .map_err(|e| SwarmError::InvalidRequest(format!("auth cooldown snapshot serialize error: {e}")))?;
        self.write(|tx| {
            tx.execute(
                "INSERT INTO runtime_snapshots (snapshot_key, version, payload_json, updated_at_ms) \
                 VALUES ('auth_pool_cooldowns', ?1, ?2, ?3) \
                 ON CONFLICT(snapshot_key) DO UPDATE SET \
                 version = excluded.version, payload_json = excluded.payload_json, \
                 updated_at_ms = excluded.updated_at_ms",
                params![i64::from(snapshot.version), payload_json, ts],
            )
            .map_err(db_err)?;
            for s in &snapshot.slots {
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

    /// Load the persisted versioned [`AuthPoolCooldownSnapshot`], if present.
    pub fn load_auth_pool_cooldown_snapshot(&self) -> Result<Option<AuthPoolCooldownSnapshot>> {
        let conn = self.conn.lock();
        let raw: Option<String> = conn
            .query_row(
                "SELECT payload_json FROM runtime_snapshots WHERE snapshot_key = 'auth_pool_cooldowns'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;
        match raw {
            Some(json) => {
                let snap = serde_json::from_str::<AuthPoolCooldownSnapshot>(&json).map_err(|e| {
                    SwarmError::InvalidRequest(format!("auth cooldown snapshot deserialize error: {e}"))
                })?;
                Ok(Some(snap))
            }
            None => Ok(None),
        }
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
