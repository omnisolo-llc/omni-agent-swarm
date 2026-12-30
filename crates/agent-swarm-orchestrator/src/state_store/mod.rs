//! Durable SQLite WAL state store for [`crate::SwarmOrchestrator`] and `agent-swarmd`.
//!
//! Persists `Run`, `Task`, `Dispatch`, `Session`, `SessionCapsule`,
//! `retired_fences`, `PermissionRequest`, `DecisionGate`, `UsageLedger`,
//! `AuthPool` cooldowns, and federation tables (`FederatedDispatch`,
//! `RemoteDispatchAttachment`), and performs proof-safe startup reconciliation.

mod runtime_tables;
#[cfg(test)]
mod tests;

use agent_swarm_core::{DispatchSafetyState, LivenessProof, PayerMode, Result, SlotLifecyclePhase, SwarmError, now_ms};
use parking_lot::Mutex;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;

/// Durable top-level multi-agent run record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunRecord {
    pub run_id: String,
    pub tenant_id: Option<String>,
    pub plan_id: Option<String>,
    pub coordinator_session_id: Option<String>,
    pub status: String,
    pub metadata: serde_json::Map<String, Value>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// Persisted orchestrator task record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PersistedTaskRow {
    pub task_id: String,
    pub run_id: Option<String>,
    pub tenant_id: Option<String>,
    pub session_id: Option<String>,
    pub harness: String,
    pub status: String,
    pub request_json: String,
    pub result_json: Option<String>,
    pub error_json: Option<String>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// Persisted dispatch row supporting proof-based `Settled` / `Ended` / `StopUnknown` / `Destroyed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedDispatchRow {
    pub dispatch_id: String,
    pub run_id: Option<String>,
    pub task_id: String,
    pub session_id: String,
    pub slot_id: String,
    pub fence_token: u64,
    pub lifecycle_phase: SlotLifecyclePhase,
    pub liveness_proof: LivenessProof,
    pub spawn_depth: u32,
    pub failure_count: u32,
    pub circuit_broken: bool,
    pub trajectory_archived: bool,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

impl From<&DispatchSafetyState> for PersistedDispatchRow {
    fn from(s: &DispatchSafetyState) -> Self {
        let ts = now_ms();
        Self {
            dispatch_id: s.dispatch_id.clone(),
            run_id: None,
            task_id: s.task_id.clone(),
            session_id: s.session_id.clone(),
            slot_id: String::new(),
            fence_token: s.fence.0,
            lifecycle_phase: s.phase.state,
            liveness_proof: s.liveness.clone(),
            spawn_depth: s.spawn_depth,
            failure_count: s.consecutive_failures,
            circuit_broken: s.is_circuit_broken(),
            trajectory_archived: s.trajectory_archived,
            created_at_ms: ts,
            updated_at_ms: ts,
        }
    }
}

/// Persisted session metadata row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedSessionRow {
    pub session_id: String,
    pub slot_id: String,
    pub harness: String,
    pub tenant_id: Option<String>,
    pub fence: u64,
    pub auth_slot: Option<String>,
    pub payer: Option<PayerMode>,
    pub workdir: Option<String>,
    pub worktree_slot_id: Option<String>,
    pub lifecycle_phase: SlotLifecyclePhase,
    pub last_used_ms: u64,
    pub created_at_ms: u64,
}

/// Persisted human decision gate / question row.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecisionGateRecord {
    pub gate_id: String,
    pub run_id: Option<String>,
    pub session_id: String,
    pub kind: String,
    pub prompt: String,
    pub options: Vec<String>,
    pub status: String,
    pub answer: Option<Value>,
    pub actor: Option<String>,
    pub created_at_ms: u64,
    pub resolved_at_ms: Option<u64>,
}

/// Persisted AuthPool cooldown/usage snapshot row.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PersistedAuthCooldownRow {
    pub slot_id: String,
    pub provider: String,
    pub used_pct: f64,
    pub cooldown_until_ms: Option<u64>,
    pub reset_at_ms: Option<u64>,
    pub exhaustions: u64,
    pub updated_at_ms: u64,
}

/// Durable federation dispatch record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FederatedDispatchRecord {
    pub federated_id: String,
    pub local_task_id: String,
    pub target_endpoint: String,
    pub remote_task_id: Option<String>,
    pub status: String,
    pub seq: u64,
    pub redactions_applied: u64,
    pub result_json: Option<String>,
    pub error_text: Option<String>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// Sequence-numbered attachment / relay artifact linked to a [`FederatedDispatchRecord`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RemoteDispatchAttachmentRecord {
    pub attachment_id: String,
    pub federated_id: String,
    pub seq: u64,
    pub kind: String,
    pub name: String,
    pub sha256: String,
    pub metadata: serde_json::Map<String, Value>,
    pub created_at_ms: u64,
}

/// Persisted queued steering or follow-up message row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedQueuedMessageRow {
    pub message_id: String,
    pub session_id: String,
    pub content: String,
    pub delivery_mode: String,
    pub paused_on_failure: bool,
    pub created_at_ms: u64,
}

/// Result of startup reconciliation when `agent-swarmd` reopens an existing SQLite DB.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupReconciliationReport {
    pub capsules_loaded: usize,
    pub retired_fences_loaded: usize,
    pub pending_permissions_loaded: usize,
    pub open_decision_gates_loaded: usize,
    pub dispatches_marked_stop_unknown: usize,
    pub sessions_marked_stop_unknown: usize,
    pub ledger_scopes_loaded: usize,
    pub auth_cooldowns_loaded: usize,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    tenant_id TEXT,
    plan_id TEXT,
    coordinator_session_id TEXT,
    status TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS orchestrator_tasks (
    task_id TEXT PRIMARY KEY,
    run_id TEXT,
    tenant_id TEXT,
    session_id TEXT,
    harness TEXT NOT NULL,
    status TEXT NOT NULL,
    request_json TEXT NOT NULL,
    result_json TEXT,
    error_json TEXT,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_orch_tasks_run ON orchestrator_tasks(run_id);

CREATE TABLE IF NOT EXISTS dispatches (
    dispatch_id TEXT PRIMARY KEY,
    run_id TEXT,
    task_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    slot_id TEXT NOT NULL,
    fence_token INTEGER NOT NULL,
    lifecycle_phase TEXT NOT NULL,
    liveness_proof_json TEXT NOT NULL,
    spawn_depth INTEGER NOT NULL DEFAULT 0,
    failure_count INTEGER NOT NULL DEFAULT 0,
    circuit_broken INTEGER NOT NULL DEFAULT 0,
    trajectory_archived INTEGER NOT NULL DEFAULT 0,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dispatches_session ON dispatches(session_id);
CREATE INDEX IF NOT EXISTS idx_dispatches_task ON dispatches(task_id);

CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    slot_id TEXT NOT NULL,
    harness TEXT NOT NULL,
    tenant_id TEXT,
    fence INTEGER NOT NULL,
    auth_slot TEXT,
    payer TEXT,
    workdir TEXT,
    worktree_slot_id TEXT,
    lifecycle_phase TEXT NOT NULL,
    last_used_ms INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS session_capsules (
    session_id TEXT PRIMARY KEY,
    tenant_id TEXT,
    capsule_json TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS retired_fences (
    session_id TEXT PRIMARY KEY,
    fence INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS permission_requests (
    request_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    task_id TEXT,
    tool_name TEXT NOT NULL,
    input_digest TEXT NOT NULL,
    command TEXT,
    ui_nonce TEXT NOT NULL,
    status TEXT NOT NULL,
    resolution_json TEXT,
    created_at_ms INTEGER NOT NULL,
    resolved_at_ms INTEGER
);
CREATE INDEX IF NOT EXISTS idx_perm_status ON permission_requests(status, created_at_ms ASC);

CREATE TABLE IF NOT EXISTS decision_gates (
    gate_id TEXT PRIMARY KEY,
    run_id TEXT,
    session_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    prompt TEXT NOT NULL,
    options_json TEXT NOT NULL,
    status TEXT NOT NULL,
    answer_json TEXT,
    actor TEXT,
    created_at_ms INTEGER NOT NULL,
    resolved_at_ms INTEGER
);
CREATE INDEX IF NOT EXISTS idx_gates_session ON decision_gates(session_id, status);

CREATE TABLE IF NOT EXISTS usage_ledger (
    tenant TEXT NOT NULL,
    payer TEXT NOT NULL,
    budget_micro_usd INTEGER,
    spent_micro_usd INTEGER NOT NULL DEFAULT 0,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    cached_input_tokens INTEGER NOT NULL DEFAULT 0,
    tasks INTEGER NOT NULL DEFAULT 0,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (tenant, payer)
);

CREATE TABLE IF NOT EXISTS auth_pool_cooldowns (
    slot_id TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    used_pct REAL NOT NULL DEFAULT 0.0,
    cooldown_until_ms INTEGER,
    reset_at_ms INTEGER,
    exhaustions INTEGER NOT NULL DEFAULT 0,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS federated_dispatches (
    federated_id TEXT PRIMARY KEY,
    local_task_id TEXT NOT NULL,
    target_endpoint TEXT NOT NULL,
    remote_task_id TEXT,
    status TEXT NOT NULL,
    seq INTEGER NOT NULL,
    redactions_applied INTEGER NOT NULL DEFAULT 0,
    result_json TEXT,
    error_text TEXT,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_federated_local_task ON federated_dispatches(local_task_id);

CREATE TABLE IF NOT EXISTS remote_dispatch_attachments (
    attachment_id TEXT PRIMARY KEY,
    federated_id TEXT NOT NULL REFERENCES federated_dispatches(federated_id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_remote_attach_fed ON remote_dispatch_attachments(federated_id, seq ASC);

CREATE TABLE IF NOT EXISTS queued_session_messages (
    message_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    content TEXT NOT NULL,
    delivery_mode TEXT NOT NULL,
    paused_on_failure INTEGER NOT NULL DEFAULT 0,
    created_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_queued_msgs_session ON queued_session_messages(session_id, created_at_ms ASC);

CREATE TABLE IF NOT EXISTS runtime_snapshots (
    snapshot_key TEXT PRIMARY KEY,
    version INTEGER NOT NULL,
    payload_json TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
";

pub(super) fn db_err(e: rusqlite::Error) -> SwarmError {
    SwarmError::Io(std::io::Error::other(format!("sqlite state store error: {e}")))
}

pub(super) fn payer_to_str(p: PayerMode) -> &'static str {
    match p {
        PayerMode::ManagedApi => "managed_api",
        PayerMode::ByokApi => "byok_api",
        PayerMode::NativeSubscription => "native_subscription",
        PayerMode::Local => "local",
    }
}

pub(super) fn payer_from_str(s: &str) -> PayerMode {
    match s {
        "byok_api" => PayerMode::ByokApi,
        "native_subscription" => PayerMode::NativeSubscription,
        "local" => PayerMode::Local,
        _ => PayerMode::ManagedApi,
    }
}

/// SQLite WAL-backed durable state store for the orchestrator daemon.
pub struct OrchestratorStateStore {
    pub(super) conn: Mutex<Connection>,
}

impl std::fmt::Debug for OrchestratorStateStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OrchestratorStateStore").finish_non_exhaustive()
    }
}

impl OrchestratorStateStore {
    /// Open or create a persistent SQLite WAL database (`0600` on Unix).
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
        let store = Self::init(Connection::open(path).map_err(db_err)?)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
            for suffix in ["-wal", "-shm"] {
                let mut sidecar = path.as_os_str().to_os_string();
                sidecar.push(suffix);
                let _ = std::fs::set_permissions(sidecar, std::fs::Permissions::from_mode(0o600));
            }
        }
        Ok(store)
    }

    /// Open a private in-memory SQLite database.
    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory().map_err(db_err)?)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON; \
             PRAGMA busy_timeout = 5000;",
        )
        .map_err(db_err)?;
        conn.execute_batch(SCHEMA).map_err(db_err)?;
        Ok(Self { conn: Mutex::new(conn) })
    }

    pub(super) fn write<T>(&self, f: impl FnOnce(&Transaction<'_>) -> Result<T>) -> Result<T> {
        let mut conn = self.conn.lock();
        let tx = Transaction::new(&mut conn, TransactionBehavior::Immediate).map_err(db_err)?;
        let out = f(&tx)?;
        tx.commit().map_err(db_err)?;
        Ok(out)
    }

    // ------------------------------------------------------------------ Runs

    pub fn upsert_run(&self, run: &RunRecord) -> Result<()> {
        let meta = serde_json::to_string(&run.metadata).unwrap_or_else(|_| "{}".into());
        self.write(|tx| {
            let changed = tx
                .execute(
                    "INSERT INTO runs (run_id, tenant_id, plan_id, coordinator_session_id, status, \
                 metadata_json, created_at_ms, updated_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
                 ON CONFLICT(run_id) DO UPDATE SET \
                 tenant_id = excluded.tenant_id, plan_id = excluded.plan_id, \
                 coordinator_session_id = excluded.coordinator_session_id, \
                 status = excluded.status, metadata_json = excluded.metadata_json, \
                 updated_at_ms = excluded.updated_at_ms WHERE runs.tenant_id IS excluded.tenant_id",
                    params![
                        run.run_id,
                        run.tenant_id,
                        run.plan_id,
                        run.coordinator_session_id,
                        run.status,
                        meta,
                        run.created_at_ms as i64,
                        run.updated_at_ms as i64,
                    ],
                )
                .map_err(db_err)?;
            if changed == 0 {
                return Err(SwarmError::InvalidRequest("run identifier unavailable".into()));
            }
            Ok(())
        })
    }

    pub fn get_run(&self, run_id: &str) -> Result<Option<RunRecord>> {
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT run_id, tenant_id, plan_id, coordinator_session_id, status, metadata_json, \
             created_at_ms, updated_at_ms FROM runs WHERE run_id = ?1",
            params![run_id],
            |r| {
                let raw_meta: String = r.get(5)?;
                let metadata = serde_json::from_str(&raw_meta).unwrap_or_default();
                Ok(RunRecord {
                    run_id: r.get(0)?,
                    tenant_id: r.get(1)?,
                    plan_id: r.get(2)?,
                    coordinator_session_id: r.get(3)?,
                    status: r.get(4)?,
                    metadata,
                    created_at_ms: r.get::<_, i64>(6)?.max(0) as u64,
                    updated_at_ms: r.get::<_, i64>(7)?.max(0) as u64,
                })
            },
        )
        .optional()
        .map_err(db_err)
    }

    pub fn list_runs(&self, tenant_id: Option<&str>) -> Result<Vec<RunRecord>> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(
                "SELECT run_id, tenant_id, plan_id, coordinator_session_id, status, metadata_json, \
                 created_at_ms, updated_at_ms FROM runs \
                 WHERE (?1 IS NULL OR tenant_id = ?1) ORDER BY created_at_ms DESC",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map(params![tenant_id], |r| {
                let raw_meta: String = r.get(5)?;
                Ok(RunRecord {
                    run_id: r.get(0)?,
                    tenant_id: r.get(1)?,
                    plan_id: r.get(2)?,
                    coordinator_session_id: r.get(3)?,
                    status: r.get(4)?,
                    metadata: serde_json::from_str(&raw_meta).unwrap_or_default(),
                    created_at_ms: r.get::<_, i64>(6)?.max(0) as u64,
                    updated_at_ms: r.get::<_, i64>(7)?.max(0) as u64,
                })
            })
            .map_err(db_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(db_err)?);
        }
        Ok(out)
    }

    // ----------------------------------------------------------------- Tasks

    pub fn upsert_task(&self, row: &PersistedTaskRow) -> Result<()> {
        self.write(|tx| {
            tx.execute(
                "INSERT INTO orchestrator_tasks (task_id, run_id, tenant_id, session_id, harness, \
                 status, request_json, result_json, error_json, created_at_ms, updated_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) \
                 ON CONFLICT(task_id) DO UPDATE SET \
                 session_id = COALESCE(excluded.session_id, orchestrator_tasks.session_id), \
                 status = excluded.status, result_json = excluded.result_json, \
                 error_json = excluded.error_json, updated_at_ms = excluded.updated_at_ms",
                params![
                    row.task_id,
                    row.run_id,
                    row.tenant_id,
                    row.session_id,
                    row.harness,
                    row.status,
                    row.request_json,
                    row.result_json,
                    row.error_json,
                    row.created_at_ms as i64,
                    row.updated_at_ms as i64,
                ],
            )
            .map_err(db_err)?;
            Ok(())
        })
    }

    pub fn get_task(&self, task_id: &str) -> Result<Option<PersistedTaskRow>> {
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT task_id, run_id, tenant_id, session_id, harness, status, request_json, \
             result_json, error_json, created_at_ms, updated_at_ms \
             FROM orchestrator_tasks WHERE task_id = ?1",
            params![task_id],
            |r| {
                Ok(PersistedTaskRow {
                    task_id: r.get(0)?,
                    run_id: r.get(1)?,
                    tenant_id: r.get(2)?,
                    session_id: r.get(3)?,
                    harness: r.get(4)?,
                    status: r.get(5)?,
                    request_json: r.get(6)?,
                    result_json: r.get(7)?,
                    error_json: r.get(8)?,
                    created_at_ms: r.get::<_, i64>(9)?.max(0) as u64,
                    updated_at_ms: r.get::<_, i64>(10)?.max(0) as u64,
                })
            },
        )
        .optional()
        .map_err(db_err)
    }

    // ------------------------------------------------------------ Dispatches

    pub fn upsert_dispatch(&self, row: &PersistedDispatchRow) -> Result<()> {
        let proof_json = serde_json::to_string(&row.liveness_proof).unwrap_or_else(|_| "{}".into());
        self.write(|tx| {
            tx.execute(
                "INSERT INTO dispatches (dispatch_id, run_id, task_id, session_id, slot_id, \
                 fence_token, lifecycle_phase, liveness_proof_json, spawn_depth, failure_count, \
                 circuit_broken, trajectory_archived, created_at_ms, updated_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14) \
                 ON CONFLICT(dispatch_id) DO UPDATE SET \
                 fence_token = excluded.fence_token, lifecycle_phase = excluded.lifecycle_phase, \
                 liveness_proof_json = excluded.liveness_proof_json, failure_count = excluded.failure_count, \
                 circuit_broken = excluded.circuit_broken, trajectory_archived = excluded.trajectory_archived, \
                 updated_at_ms = excluded.updated_at_ms",
                params![
                    row.dispatch_id,
                    row.run_id,
                    row.task_id,
                    row.session_id,
                    row.slot_id,
                    row.fence_token as i64,
                    row.lifecycle_phase.to_string(),
                    proof_json,
                    row.spawn_depth,
                    row.failure_count,
                    i64::from(row.circuit_broken),
                    i64::from(row.trajectory_archived),
                    row.created_at_ms as i64,
                    row.updated_at_ms as i64,
                ],
            )
            .map_err(db_err)?;
            Ok(())
        })
    }

    pub fn get_dispatch(&self, dispatch_id: &str) -> Result<Option<PersistedDispatchRow>> {
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT dispatch_id, run_id, task_id, session_id, slot_id, fence_token, \
             lifecycle_phase, liveness_proof_json, spawn_depth, failure_count, circuit_broken, \
             trajectory_archived, created_at_ms, updated_at_ms \
             FROM dispatches WHERE dispatch_id = ?1",
            params![dispatch_id],
            Self::map_dispatch_row,
        )
        .optional()
        .map_err(db_err)
    }

    pub fn list_dispatches_for_session(&self, session_id: &str) -> Result<Vec<PersistedDispatchRow>> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(
                "SELECT dispatch_id, run_id, task_id, session_id, slot_id, fence_token, \
                 lifecycle_phase, liveness_proof_json, spawn_depth, failure_count, circuit_broken, \
                 trajectory_archived, created_at_ms, updated_at_ms \
                 FROM dispatches WHERE session_id = ?1 ORDER BY created_at_ms ASC",
            )
            .map_err(db_err)?;
        let rows = stmt.query_map(params![session_id], Self::map_dispatch_row).map_err(db_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(db_err)?);
        }
        Ok(out)
    }

    fn map_dispatch_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<PersistedDispatchRow> {
        let phase_s: String = r.get(6)?;
        let proof_s: String = r.get(7)?;
        let proof = serde_json::from_str(&proof_s)
            .unwrap_or_else(|_| LivenessProof::Unverifiable { reason: "unparseable proof".into() });
        Ok(PersistedDispatchRow {
            dispatch_id: r.get(0)?,
            run_id: r.get(1)?,
            task_id: r.get(2)?,
            session_id: r.get(3)?,
            slot_id: r.get(4)?,
            fence_token: r.get::<_, i64>(5)?.max(0) as u64,
            lifecycle_phase: SlotLifecyclePhase::parse_wire(&phase_s).unwrap_or(SlotLifecyclePhase::StopUnknown),
            liveness_proof: proof,
            spawn_depth: r.get(8)?,
            failure_count: r.get(9)?,
            circuit_broken: r.get::<_, i64>(10)? != 0,
            trajectory_archived: r.get::<_, i64>(11)? != 0,
            created_at_ms: r.get::<_, i64>(12)?.max(0) as u64,
            updated_at_ms: r.get::<_, i64>(13)?.max(0) as u64,
        })
    }

    // -------------------------------------------------------------- Sessions

    pub(crate) fn record_session_close(
        &self,
        session_id: &str,
        slot_id: &str,
        fence: agent_swarm_core::FenceToken,
        phase: SlotLifecyclePhase,
    ) -> Result<()> {
        self.write(|tx| {
            tx.execute(
                "UPDATE sessions SET lifecycle_phase = ?1, last_used_ms = ?2 \
                 WHERE session_id = ?3 AND slot_id = ?4 AND fence = ?5",
                params![phase.to_string(), now_ms() as i64, session_id, slot_id, fence.0 as i64],
            )
            .map_err(db_err)?;
            Ok(())
        })
    }

    pub fn upsert_session(&self, row: &PersistedSessionRow) -> Result<()> {
        self.write(|tx| {
            tx.execute(
                "INSERT INTO sessions (session_id, slot_id, harness, tenant_id, fence, auth_slot, \
                 payer, workdir, worktree_slot_id, lifecycle_phase, last_used_ms, created_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12) \
                 ON CONFLICT(session_id) DO UPDATE SET \
                 slot_id = excluded.slot_id, fence = excluded.fence, auth_slot = excluded.auth_slot, \
                 payer = excluded.payer, workdir = excluded.workdir, \
                 worktree_slot_id = excluded.worktree_slot_id, \
                 lifecycle_phase = excluded.lifecycle_phase, last_used_ms = excluded.last_used_ms",
                params![
                    row.session_id,
                    row.slot_id,
                    row.harness,
                    row.tenant_id,
                    row.fence as i64,
                    row.auth_slot,
                    row.payer.map(payer_to_str),
                    row.workdir,
                    row.worktree_slot_id,
                    row.lifecycle_phase.to_string(),
                    row.last_used_ms as i64,
                    row.created_at_ms as i64,
                ],
            )
            .map_err(db_err)?;
            Ok(())
        })
    }

    pub fn get_session(&self, session_id: &str) -> Result<Option<PersistedSessionRow>> {
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT session_id, slot_id, harness, tenant_id, fence, auth_slot, payer, workdir, \
             worktree_slot_id, lifecycle_phase, last_used_ms, created_at_ms \
             FROM sessions WHERE session_id = ?1",
            params![session_id],
            |r| {
                let payer_s: Option<String> = r.get(6)?;
                let phase_s: String = r.get(9)?;
                Ok(PersistedSessionRow {
                    session_id: r.get(0)?,
                    slot_id: r.get(1)?,
                    harness: r.get(2)?,
                    tenant_id: r.get(3)?,
                    fence: r.get::<_, i64>(4)?.max(0) as u64,
                    auth_slot: r.get(5)?,
                    payer: payer_s.as_deref().map(payer_from_str),
                    workdir: r.get(7)?,
                    worktree_slot_id: r.get(8)?,
                    lifecycle_phase: SlotLifecyclePhase::parse_wire(&phase_s)
                        .unwrap_or(SlotLifecyclePhase::StopUnknown),
                    last_used_ms: r.get::<_, i64>(10)?.max(0) as u64,
                    created_at_ms: r.get::<_, i64>(11)?.max(0) as u64,
                })
            },
        )
        .optional()
        .map_err(db_err)
    }
}
