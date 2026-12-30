//! Persistent, lease-locked shared task queue backed by SQLite (`rusqlite`).

use std::path::Path;

use agent_swarm_core::{DEFAULT_CIRCUIT_BREAKER_FAILURES, LivenessProof, SlotLifecyclePhase};
use parking_lot::Mutex;
use rusqlite::{Connection, ErrorCode, OptionalExtension, Row, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::dag::TaskDag;
use crate::error::{Result, WorkflowError};

/// Lifecycle state of a queued task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    /// Waiting for dependencies and/or an agent.
    Pending,
    /// Leased to an agent.
    InProgress,
    /// Finished successfully.
    Completed,
    /// Failed permanently.
    Failed,
    /// Cancelled because an upstream dependency failed.
    Cancelled,
}

impl TaskStatus {
    /// Stable string stored in SQLite.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::InProgress => "in_progress",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "pending" => Self::Pending,
            "in_progress" => Self::InProgress,
            "completed" => Self::Completed,
            "failed" => Self::Failed,
            "cancelled" => Self::Cancelled,
            _ => return None,
        })
    }
}

/// Full persisted state of one task.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TaskRecord {
    /// Task id.
    pub task_id: String,
    /// Owning plan id.
    pub plan_id: String,
    /// Title.
    pub title: String,
    /// Description.
    pub description: String,
    /// Priority (higher first).
    pub priority: u8,
    /// Current status.
    pub status: TaskStatus,
    /// Dependency task ids.
    pub dependencies: Vec<String>,
    /// Opaque payload.
    pub payload: Value,
    /// Required agent role, if any.
    pub required_role: Option<String>,
    /// Current lease holder.
    pub assigned_agent_id: Option<String>,
    /// Lease expiry (epoch ms) while in progress.
    pub lease_expires_at_ms: Option<i64>,
    /// Number of claims made so far.
    pub attempt: u32,
    /// Maximum claims before the task fails permanently.
    pub max_attempts: u32,
    /// Result recorded on completion.
    pub result: Option<Value>,
    /// Last error text.
    pub error_text: Option<String>,
    /// Nested worker spawn depth (`<= 4`).
    #[serde(default)]
    pub spawn_depth: u32,
    /// Monotonic ownership fence token advanced on lease claim and `abandon_task_lease`.
    #[serde(default)]
    pub fence_token: u64,
    /// Proof-based lifecycle phase (`active`, `settled`, `ended`, `stop_unknown`, `destroyed`).
    #[serde(default = "default_ended_phase")]
    pub lifecycle_phase: SlotLifecyclePhase,
    /// Consecutive failure count tracked for the 3-failure per-task circuit breaker.
    #[serde(default)]
    pub failure_count: u32,
    /// Whether the 3-failure per-task circuit breaker has tripped.
    #[serde(default)]
    pub circuit_broken: bool,
}

fn default_ended_phase() -> SlotLifecyclePhase {
    SlotLifecyclePhase::Ended
}

/// A task returned from a successful claim (status is `InProgress`, lease fields set).
pub type ClaimedTask = TaskRecord;

/// Per-status task counts for a plan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanProgress {
    /// Plan id.
    pub plan_id: String,
    /// Total tasks.
    pub total: u32,
    /// Pending tasks.
    pub pending: u32,
    /// In-progress tasks.
    pub in_progress: u32,
    /// Completed tasks.
    pub completed: u32,
    /// Failed tasks.
    pub failed: u32,
    /// Cancelled tasks.
    pub cancelled: u32,
}

impl PlanProgress {
    /// True when no task is pending or in progress any more.
    pub fn is_finished(&self) -> bool {
        self.pending == 0 && self.in_progress == 0
    }

    /// True when every task completed successfully.
    pub fn is_success(&self) -> bool {
        self.total > 0 && self.completed == self.total
    }
}

/// Storage-agnostic shared task queue contract. All timestamps are epoch milliseconds
/// supplied by the caller so behaviour is deterministic and testable.
pub trait TaskQueueStore: Send + Sync {
    /// Atomically validates and persists every task of `dag`.
    fn enqueue_plan(&self, dag: &TaskDag, now_ms: i64) -> Result<()>;
    /// Claims the highest-priority ready task (any role), or reclaims an expired lease.
    fn claim_next_ready(&self, agent_id: &str, lease_ttl_ms: i64, now_ms: i64) -> Result<Option<ClaimedTask>>;
    /// Like `claim_next_ready` but only tasks with no required role or exactly `role`.
    fn claim_next_ready_for_role(
        &self,
        agent_id: &str,
        role: &str,
        lease_ttl_ms: i64,
        now_ms: i64,
    ) -> Result<Option<ClaimedTask>>;
    /// Extends the lease (never shortens it); returns the new expiry.
    fn heartbeat_lease(
        &self,
        task_id: &str,
        agent_id: &str,
        expected_attempt: u32,
        extend_ms: i64,
        now_ms: i64,
    ) -> Result<i64>;
    /// Marks the task completed with `result`.
    fn complete_task(
        &self,
        task_id: &str,
        agent_id: &str,
        expected_attempt: u32,
        result: &Value,
        now_ms: i64,
    ) -> Result<()>;
    /// Records a failure; retryable failures requeue until `max_attempts`. Returns the new status.
    fn fail_task(
        &self,
        task_id: &str,
        agent_id: &str,
        expected_attempt: u32,
        err: &str,
        retryable: bool,
        now_ms: i64,
    ) -> Result<TaskStatus>;
    /// Aggregated progress for a plan.
    fn plan_progress(&self, plan_id: &str) -> Result<PlanProgress>;
    /// Reads one task.
    fn get_task(&self, task_id: &str) -> Result<Option<TaskRecord>>;
    /// Lists all tasks belonging to a plan in deterministic authoring order.
    fn list_tasks_for_plan(&self, plan_id: &str) -> Result<Vec<TaskRecord>>;
    /// Lists all persisted plan ids.
    fn list_plans(&self) -> Result<Vec<String>>;
    /// Abandons an active dispatch without claiming the underlying process is destroyed:
    /// strictly advances `fence_token`, marks `lifecycle_phase = 'stop_unknown'`, and
    /// refuses blind requeue so silent/timed-out workers never corrupt worktrees.
    fn abandon_task_lease(
        &self,
        task_id: &str,
        agent_id: &str,
        expected_attempt: u32,
        reason: &str,
        now_ms: i64,
    ) -> Result<TaskRecord>;
    /// Marks a task's underlying worker process as `Destroyed`. Fails closed unless
    /// `proof` is [`LivenessProof::ExitConfirmed`].
    fn mark_task_destroyed(&self, task_id: &str, proof: &LivenessProof, now_ms: i64) -> Result<TaskRecord>;
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS workflow_plans (
    plan_id TEXT PRIMARY KEY,
    task_count INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS workflow_plan_owners (
    plan_id TEXT PRIMARY KEY REFERENCES workflow_plans(plan_id),
    run_id TEXT,
    tenant_id TEXT
);
CREATE TABLE IF NOT EXISTS workflow_tasks (
    task_id TEXT PRIMARY KEY,
    plan_id TEXT NOT NULL REFERENCES workflow_plans(plan_id),
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    priority INTEGER NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending','in_progress','completed','failed','cancelled')),
    dependencies_json TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    required_role TEXT,
    assigned_agent_id TEXT,
    lease_expires_at_ms INTEGER,
    attempt INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL,
    result_json TEXT,
    error_text TEXT,
    spawn_depth INTEGER NOT NULL DEFAULT 0,
    fence_token INTEGER NOT NULL DEFAULT 0,
    lifecycle_phase TEXT NOT NULL DEFAULT 'ended',
    failure_count INTEGER NOT NULL DEFAULT 0,
    circuit_broken INTEGER NOT NULL DEFAULT 0,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_workflow_tasks_claim ON workflow_tasks(status, priority DESC);
CREATE INDEX IF NOT EXISTS idx_workflow_tasks_plan ON workflow_tasks(plan_id);
";

const COLS: &str = "task_id, plan_id, title, description, priority, status, dependencies_json, \
    payload_json, required_role, assigned_agent_id, lease_expires_at_ms, attempt, max_attempts, \
    result_json, error_text, spawn_depth, fence_token, lifecycle_phase, failure_count, circuit_broken";

const SELECT_CLAIMABLE: &str = "SELECT t.task_id FROM workflow_tasks t
    WHERE t.circuit_broken = 0
      AND t.lifecycle_phase <> 'stop_unknown'
      AND (?2 IS NULL OR t.required_role IS NULL OR t.required_role = ?2)
      AND ((?3 IS NULL AND ?4 IS NULL) OR EXISTS (
          SELECT 1 FROM workflow_plan_owners o WHERE o.plan_id = t.plan_id
          AND (?3 IS NULL OR o.run_id = ?3) AND o.tenant_id IS ?4))
      AND ((t.status = 'pending' AND NOT EXISTS (
              SELECT 1 FROM json_each(t.dependencies_json) d
              JOIN workflow_tasks p ON p.task_id = d.value WHERE p.status <> 'completed'))
           OR (t.status = 'in_progress' AND t.lease_expires_at_ms <= ?1))
    ORDER BY t.priority DESC, t.created_at_ms ASC, t.rowid ASC LIMIT 1";

fn conv_err<E: std::error::Error + Send + Sync + 'static>(idx: usize, e: E) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(idx, rusqlite::types::Type::Text, Box::new(e))
}

fn opt_json(row: &Row<'_>, idx: usize) -> rusqlite::Result<Option<Value>> {
    let text: Option<String> = row.get(idx)?;
    text.map(|t| serde_json::from_str(&t).map_err(|e| conv_err(idx, e))).transpose()
}

fn row_to_record(row: &Row<'_>) -> rusqlite::Result<TaskRecord> {
    let status: String = row.get(5)?;
    let deps: String = row.get(6)?;
    let payload: String = row.get(7)?;
    Ok(TaskRecord {
        task_id: row.get(0)?,
        plan_id: row.get(1)?,
        title: row.get(2)?,
        description: row.get(3)?,
        priority: row.get(4)?,
        status: TaskStatus::parse(&status)
            .ok_or_else(|| conv_err(5, std::io::Error::new(std::io::ErrorKind::InvalidData, "unknown task status")))?,
        dependencies: serde_json::from_str(&deps).map_err(|e| conv_err(6, e))?,
        payload: serde_json::from_str(&payload).map_err(|e| conv_err(7, e))?,
        required_role: row.get(8)?,
        assigned_agent_id: row.get(9)?,
        lease_expires_at_ms: row.get(10)?,
        attempt: row.get(11)?,
        max_attempts: row.get(12)?,
        result: opt_json(row, 13)?,
        error_text: row.get(14)?,
        spawn_depth: row.get(15)?,
        fence_token: row.get::<_, i64>(16)?.max(0) as u64,
        lifecycle_phase: {
            let phase_raw: String = row.get(17)?;
            SlotLifecyclePhase::parse_wire(&phase_raw).unwrap_or(SlotLifecyclePhase::Ended)
        },
        failure_count: row.get(18)?,
        circuit_broken: row.get::<_, i64>(19)? != 0,
    })
}

fn is_busy(err: &rusqlite::Error) -> bool {
    matches!(err.sqlite_error_code(), Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked))
}

/// Production [`TaskQueueStore`] on a real SQLite database (file or `:memory:`).
///
/// Every mutation runs in a `BEGIN IMMEDIATE` transaction, so claims are atomic both across
/// threads sharing one store and across separate connections/processes on the same file.
pub struct SqliteTaskQueueStore {
    conn: Mutex<Connection>,
    default_max_attempts: u32,
}

impl SqliteTaskQueueStore {
    /// Opens (creating if needed) a database file in WAL mode (`0600` on Unix).
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            let _ = std::fs::create_dir_all(parent);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
        let store = Self::init(Connection::open(path)?)?;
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

    /// Opens a private in-memory database.
    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON; \
             PRAGMA busy_timeout = 5000;",
        )?;
        conn.execute_batch(SCHEMA)?;
        for ddl in [
            "ALTER TABLE workflow_tasks ADD COLUMN spawn_depth INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE workflow_tasks ADD COLUMN fence_token INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE workflow_tasks ADD COLUMN lifecycle_phase TEXT NOT NULL DEFAULT 'ended'",
            "ALTER TABLE workflow_tasks ADD COLUMN failure_count INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE workflow_tasks ADD COLUMN circuit_broken INTEGER NOT NULL DEFAULT 0",
        ] {
            let _ = conn.execute(ddl, []);
        }
        Ok(Self { conn: Mutex::new(conn), default_max_attempts: DEFAULT_CIRCUIT_BREAKER_FAILURES })
    }

    /// Sets the `max_attempts` stamped on tasks enqueued from now on (minimum 1).
    pub fn with_max_attempts(mut self, max_attempts: u32) -> Self {
        self.default_max_attempts = max_attempts.max(1);
        self
    }

    fn write<T>(&self, f: impl FnOnce(&Transaction<'_>) -> Result<T>) -> Result<T> {
        let mut conn = self.conn.lock();
        let tx = Transaction::new(&mut conn, TransactionBehavior::Immediate)?;
        let out = f(&tx)?;
        tx.commit()?;
        Ok(out)
    }

    /// Restrict lease selection before changing the holder or incrementing the fence.
    pub fn claim_in_scope(
        &self,
        agent_id: &str,
        role: Option<&str>,
        lease_ttl_ms: i64,
        now_ms: i64,
        run_id: Option<&str>,
        tenant_id: Option<&str>,
    ) -> Result<Option<ClaimedTask>> {
        if agent_id.trim().is_empty() || lease_ttl_ms <= 0 {
            return Err(WorkflowError::InvalidArgument("agent_id must be non-empty and lease_ttl_ms positive".into()));
        }
        let outcome = self.write(|tx| {
            let expired = tx.execute(
                "UPDATE workflow_tasks SET status = 'failed', assigned_agent_id = NULL, \
                 lease_expires_at_ms = NULL, error_text = 'lease expired on final attempt', \
                 updated_at_ms = ?1 WHERE status = 'in_progress' AND lease_expires_at_ms <= ?1 \
                 AND attempt >= max_attempts",
                params![now_ms],
            )?;
            if expired > 0 {
                cascade_cancel(tx, now_ms)?;
            }
            let id: Option<String> =
                tx.query_row(SELECT_CLAIMABLE, params![now_ms, role, run_id, tenant_id], |r| r.get(0)).optional()?;
            let Some(id) = id else { return Ok(None) };
            tx.execute(
                "UPDATE workflow_tasks SET status = 'in_progress', assigned_agent_id = ?1, \
                 lease_expires_at_ms = ?2, attempt = attempt + 1, fence_token = fence_token + 1, \
                 lifecycle_phase = 'active', error_text = NULL, \
                 updated_at_ms = ?3 WHERE task_id = ?4",
                params![agent_id, now_ms.saturating_add(lease_ttl_ms), now_ms, id],
            )?;
            read_task(tx, &id)
        });
        match outcome {
            Err(WorkflowError::Storage(e)) if is_busy(&e) => Ok(None),
            other => other,
        }
    }
}

fn read_task(conn: &Connection, task_id: &str) -> Result<Option<TaskRecord>> {
    Ok(conn
        .query_row(&format!("SELECT {COLS} FROM workflow_tasks WHERE task_id = ?1"), params![task_id], row_to_record)
        .optional()?)
}

/// Cancels pending tasks whose dependency failed or was cancelled, transitively.
fn cascade_cancel(tx: &Transaction<'_>, now_ms: i64) -> Result<()> {
    while tx.execute(
        "UPDATE workflow_tasks SET status = 'cancelled', updated_at_ms = ?1, \
         error_text = 'upstream dependency failed or was cancelled' WHERE status = 'pending' \
         AND EXISTS (SELECT 1 FROM json_each(workflow_tasks.dependencies_json) d \
         JOIN workflow_tasks p ON p.task_id = d.value WHERE p.status IN ('failed','cancelled'))",
        params![now_ms],
    )? > 0
    {}
    Ok(())
}

/// Verifies `agent_id` currently holds a non-expired lease on `task_id` for
/// `expected_attempt`; returns `(attempt, max_attempts)`.
fn require_holder(
    tx: &Transaction<'_>,
    task_id: &str,
    agent_id: &str,
    expected_attempt: u32,
    now_ms: i64,
) -> Result<(u32, u32)> {
    type HolderRow = (String, Option<String>, Option<i64>, u32, u32);
    let row: Option<HolderRow> = tx
        .query_row(
            "SELECT status, assigned_agent_id, lease_expires_at_ms, attempt, max_attempts FROM workflow_tasks \
             WHERE task_id = ?1",
            params![task_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?;
    match row {
        None => Err(WorkflowError::NotFound(format!("task {task_id}"))),
        Some((status, Some(holder), Some(expires_at), attempt, max))
            if status == "in_progress" && holder == agent_id && attempt == expected_attempt && expires_at > now_ms =>
        {
            Ok((attempt, max))
        }
        Some(_) => Err(WorkflowError::NotLeaseHolder { task_id: task_id.to_owned(), agent_id: agent_id.to_owned() }),
    }
}

impl SqliteTaskQueueStore {
    /// Check immutable ownership recorded when enqueuing the task and its dependencies.
    pub fn task_in_scope(&self, task_id: &str, run_id: Option<&str>, tenant_id: Option<&str>) -> Result<bool> {
        Ok(self.conn.lock().query_row(
            "SELECT EXISTS(SELECT 1 FROM workflow_tasks t JOIN workflow_plan_owners o USING(plan_id) \
             WHERE t.task_id = ?1 AND (?2 IS NULL OR o.run_id = ?2) AND o.tenant_id IS ?3)",
            params![task_id, run_id, tenant_id],
            |r| r.get(0),
        )?)
    }

    /// Persist authenticated ownership and all tasks in a single transaction.
    pub fn enqueue_plan_in_scope(
        &self,
        dag: &TaskDag,
        now_ms: i64,
        run_id: Option<&str>,
        tenant_id: Option<&str>,
    ) -> Result<()> {
        dag.validate()?;
        let max_attempts = self.default_max_attempts;
        self.write(|tx| {
            let plan_id = dag.plan_id();
            let exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM workflow_plans WHERE plan_id = ?1)",
                params![plan_id],
                |r| r.get(0),
            )?;
            if exists {
                return Err(WorkflowError::DuplicatePlan(plan_id.to_owned()));
            }
            tx.execute(
                "INSERT INTO workflow_plans (plan_id, task_count, created_at_ms) VALUES (?1, ?2, ?3)",
                params![plan_id, dag.len() as i64, now_ms],
            )?;
            tx.execute(
                "INSERT INTO workflow_plan_owners (plan_id, run_id, tenant_id) VALUES (?1, ?2, ?3)",
                params![plan_id, run_id, tenant_id],
            )?;
            // Authoring order doubles as the deterministic tie-break between equal priorities.
            for t in dag.tasks() {
                let id = &t.task_id;
                let taken: bool =
                    tx.query_row("SELECT EXISTS(SELECT 1 FROM workflow_tasks WHERE task_id = ?1)", params![id], |r| {
                        r.get(0)
                    })?;
                if taken {
                    return Err(WorkflowError::DuplicateTask(id.clone()));
                }
                tx.execute(
                    "INSERT INTO workflow_tasks (task_id, plan_id, title, description, priority, \
                     status, dependencies_json, payload_json, required_role, max_attempts, \
                     spawn_depth, fence_token, lifecycle_phase, failure_count, circuit_broken, \
                     created_at_ms, updated_at_ms) VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6, ?7, \
                     ?8, ?9, ?10, 0, 'ended', 0, 0, ?11, ?11)",
                    params![
                        t.task_id,
                        plan_id,
                        t.title,
                        t.description,
                        t.priority,
                        serde_json::to_string(&t.dependencies)?,
                        serde_json::to_string(&t.payload)?,
                        t.required_role,
                        max_attempts,
                        t.spawn_depth,
                        now_ms
                    ],
                )?;
            }
            Ok(())
        })
    }
}

impl TaskQueueStore for SqliteTaskQueueStore {
    fn enqueue_plan(&self, dag: &TaskDag, now_ms: i64) -> Result<()> {
        self.enqueue_plan_in_scope(dag, now_ms, None, None)
    }

    fn claim_next_ready(&self, agent_id: &str, lease_ttl_ms: i64, now_ms: i64) -> Result<Option<ClaimedTask>> {
        self.claim_in_scope(agent_id, None, lease_ttl_ms, now_ms, None, None)
    }

    fn claim_next_ready_for_role(
        &self,
        agent_id: &str,
        role: &str,
        lease_ttl_ms: i64,
        now_ms: i64,
    ) -> Result<Option<ClaimedTask>> {
        self.claim_in_scope(agent_id, Some(role), lease_ttl_ms, now_ms, None, None)
    }

    fn heartbeat_lease(
        &self,
        task_id: &str,
        agent_id: &str,
        expected_attempt: u32,
        extend_ms: i64,
        now_ms: i64,
    ) -> Result<i64> {
        if extend_ms <= 0 {
            return Err(WorkflowError::InvalidArgument("extend_ms must be positive".into()));
        }
        self.write(|tx| {
            require_holder(tx, task_id, agent_id, expected_attempt, now_ms)?;
            Ok(tx.query_row(
                "UPDATE workflow_tasks SET lease_expires_at_ms = MAX(lease_expires_at_ms, ?1), \
                 updated_at_ms = ?2 WHERE task_id = ?3 RETURNING lease_expires_at_ms",
                params![now_ms.saturating_add(extend_ms), now_ms, task_id],
                |r| r.get(0),
            )?)
        })
    }

    fn complete_task(
        &self,
        task_id: &str,
        agent_id: &str,
        expected_attempt: u32,
        result: &Value,
        now_ms: i64,
    ) -> Result<()> {
        let text = serde_json::to_string(result)?;
        self.write(|tx| {
            require_holder(tx, task_id, agent_id, expected_attempt, now_ms)?;
            tx.execute(
                "UPDATE workflow_tasks SET status = 'completed', result_json = ?1, \
                 lease_expires_at_ms = NULL, lifecycle_phase = 'settled', failure_count = 0, \
                 error_text = NULL, updated_at_ms = ?2 \
                 WHERE task_id = ?3",
                params![text, now_ms, task_id],
            )?;
            Ok(())
        })
    }

    fn fail_task(
        &self,
        task_id: &str,
        agent_id: &str,
        expected_attempt: u32,
        err: &str,
        retryable: bool,
        now_ms: i64,
    ) -> Result<TaskStatus> {
        self.write(|tx| {
            let (attempt, max) = require_holder(tx, task_id, agent_id, expected_attempt, now_ms)?;
            let prev_failures: u32 =
                tx.query_row("SELECT failure_count FROM workflow_tasks WHERE task_id = ?1", params![task_id], |r| {
                    r.get(0)
                })?;
            let next_failures = prev_failures.saturating_add(1);
            let tripped = next_failures >= DEFAULT_CIRCUIT_BREAKER_FAILURES;
            let status = if retryable && attempt < max && !tripped { TaskStatus::Pending } else { TaskStatus::Failed };
            let phase = if status == TaskStatus::Pending { "ended" } else { "settled" };
            tx.execute(
                "UPDATE workflow_tasks SET status = ?1, assigned_agent_id = NULL, \
                 lease_expires_at_ms = NULL, lifecycle_phase = ?2, failure_count = ?3, \
                 circuit_broken = ?4, error_text = ?5, updated_at_ms = ?6 \
                 WHERE task_id = ?7",
                params![status.as_str(), phase, next_failures, i64::from(tripped), err, now_ms, task_id],
            )?;
            if status == TaskStatus::Failed {
                cascade_cancel(tx, now_ms)?;
            }
            Ok(status)
        })
    }

    fn plan_progress(&self, plan_id: &str) -> Result<PlanProgress> {
        let conn = self.conn.lock();
        let exists: bool =
            conn.query_row("SELECT EXISTS(SELECT 1 FROM workflow_plans WHERE plan_id = ?1)", params![plan_id], |r| {
                r.get(0)
            })?;
        if !exists {
            return Err(WorkflowError::NotFound(format!("plan {plan_id}")));
        }
        let mut progress = PlanProgress { plan_id: plan_id.to_owned(), ..PlanProgress::default() };
        let mut stmt =
            conn.prepare("SELECT status, COUNT(*) FROM workflow_tasks WHERE plan_id = ?1 GROUP BY status")?;
        let rows = stmt.query_map(params![plan_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, u32>(1)?)))?;
        for row in rows {
            let (status, n) = row?;
            progress.total += n;
            match TaskStatus::parse(&status) {
                Some(TaskStatus::Pending) => progress.pending = n,
                Some(TaskStatus::InProgress) => progress.in_progress = n,
                Some(TaskStatus::Completed) => progress.completed = n,
                Some(TaskStatus::Failed) => progress.failed = n,
                Some(TaskStatus::Cancelled) => progress.cancelled = n,
                None => {}
            }
        }
        Ok(progress)
    }

    fn get_task(&self, task_id: &str) -> Result<Option<TaskRecord>> {
        read_task(&self.conn.lock(), task_id)
    }

    fn list_tasks_for_plan(&self, plan_id: &str) -> Result<Vec<TaskRecord>> {
        let conn = self.conn.lock();
        let mut stmt =
            conn.prepare(&format!("SELECT {COLS} FROM workflow_tasks WHERE plan_id = ?1 ORDER BY rowid ASC"))?;
        let rows = stmt.query_map(params![plan_id], row_to_record)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    fn list_plans(&self) -> Result<Vec<String>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare("SELECT plan_id FROM workflow_plans ORDER BY created_at_ms ASC, plan_id ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    fn abandon_task_lease(
        &self,
        task_id: &str,
        agent_id: &str,
        expected_attempt: u32,
        reason: &str,
        now_ms: i64,
    ) -> Result<TaskRecord> {
        self.write(|tx| {
            require_holder(tx, task_id, agent_id, expected_attempt, now_ms)?;
            tx.execute(
                "UPDATE workflow_tasks SET assigned_agent_id = NULL, lease_expires_at_ms = NULL, \
                 fence_token = fence_token + 1, lifecycle_phase = 'stop_unknown', \
                 error_text = ?1, updated_at_ms = ?2 WHERE task_id = ?3",
                params![reason, now_ms, task_id],
            )?;
            read_task(tx, task_id)?.ok_or_else(|| WorkflowError::NotFound(format!("task {task_id}")))
        })
    }

    fn mark_task_destroyed(&self, task_id: &str, proof: &LivenessProof, now_ms: i64) -> Result<TaskRecord> {
        if !proof.proves_destroyed() {
            return Err(WorkflowError::InvalidArgument(
                "cannot mark task destroyed without LivenessProof::ExitConfirmed".into(),
            ));
        }
        self.write(|tx| {
            let current = read_task(tx, task_id)?.ok_or_else(|| WorkflowError::NotFound(format!("task {task_id}")))?;
            if current.status == TaskStatus::InProgress
                && current.lifecycle_phase == SlotLifecyclePhase::StopUnknown
                && current.assigned_agent_id.is_none()
            {
                let can_retry = !current.circuit_broken && current.attempt < current.max_attempts;
                let next_status = if can_retry { TaskStatus::Pending } else { TaskStatus::Failed };
                tx.execute(
                    "UPDATE workflow_tasks SET status = ?1, lifecycle_phase = 'destroyed', \
                     lease_expires_at_ms = NULL, updated_at_ms = ?2 WHERE task_id = ?3",
                    params![next_status.as_str(), now_ms, task_id],
                )?;
                if next_status == TaskStatus::Failed {
                    cascade_cancel(tx, now_ms)?;
                }
            } else {
                tx.execute(
                    "UPDATE workflow_tasks SET lifecycle_phase = 'destroyed', updated_at_ms = ?1 WHERE task_id = ?2",
                    params![now_ms, task_id],
                )?;
            }
            read_task(tx, task_id)?.ok_or_else(|| WorkflowError::NotFound(format!("task {task_id}")))
        })
    }
}
