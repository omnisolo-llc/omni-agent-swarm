//! Live multi-agent workflow coordinator wiring [`agent_swarm_workflow`]
//! (`TaskDag`, `SqliteTaskQueueStore`, `TeammateMesh`, `Deliberation`) and
//! [`agent_swarm_memory`] (`MemoryStore`, `KnowledgeBase`, `SecretGuard`)
//! into [`crate::SwarmOrchestrator`], with push/wake coordinator delivery.

use crate::state_store::{OrchestratorStateStore, RunRecord};
use agent_swarm_core::{LivenessProof, Result, SwarmError, now_ms};
use agent_swarm_memory::{
    IngestReport, KnowledgeBase, KnowledgeContext, KnowledgeDocumentInput, MemoryProposal, MemoryProposalRequest,
    MemoryRecord, MemoryScope, MemorySearchHit, MemorySearchQuery, MemoryStore, SecretGuard,
};
use agent_swarm_workflow::{
    ClaimedTask, CritiqueVerdict, Deliberation, DeliberationConfig, DeliberationPhase, LocalBroadcastMesh, MeshEvent,
    MeshSubscription, MeshTopic, PlanProgress, SqliteTaskQueueStore, TaskDag, TaskQueueStore, TaskRecord, TaskStatus,
    TeammateMesh,
};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use tokio::sync::broadcast;
use uuid::Uuid;

/// Push/wake notification delivered to a coordinator session whenever a worker
/// finishes, asks a human question, or escalates (eliminating polling loops).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CoordinatorWakeEvent {
    pub run_id: String,
    /// Event kind (`"worker_done"`, `"question"`, `"question_answered"`, `"escalation"`, `"deliberation"`).
    pub kind: String,
    pub sender_id: String,
    pub payload: Value,
    pub ts_ms: u64,
}

/// Summary snapshot of an active deliberation session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeliberationSnapshot {
    pub deliberation_id: String,
    pub phase: DeliberationPhase,
    pub approvals: usize,
    pub turns_count: usize,
}

/// Multi-agent workflow + memory coordinator attached to [`crate::SwarmOrchestrator`].
pub struct DagRunner {
    store: Arc<OrchestratorStateStore>,
    queue: Arc<SqliteTaskQueueStore>,
    mesh: Arc<LocalBroadcastMesh>,
    memory: Arc<MemoryStore>,
    knowledge: Arc<KnowledgeBase>,
    deliberations: Mutex<HashMap<String, Deliberation>>,
    wake_channels: Mutex<HashMap<String, broadcast::Sender<CoordinatorWakeEvent>>>,
}

impl std::fmt::Debug for DagRunner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DagRunner")
            .field("deliberations", &self.deliberations.lock().len())
            .field("wake_runs", &self.wake_channels.lock().len())
            .finish_non_exhaustive()
    }
}

impl DagRunner {
    /// Open persistent SQLite stores under `state_dir` (`workflow.db`, `memory.db`, `knowledge.db`).
    pub fn open_in_dir(state_dir: &Path, store: Arc<OrchestratorStateStore>) -> Result<Self> {
        let wf_path = state_dir.join("workflow.db");
        let mem_path = state_dir.join("memory.db");
        let kb_path = state_dir.join("knowledge.db");
        let queue = Arc::new(
            SqliteTaskQueueStore::open(&wf_path)
                .map_err(|e| SwarmError::Io(std::io::Error::other(format!("workflow store open failed: {e}"))))?,
        );
        let memory = Arc::new(MemoryStore::open(&mem_path)?);
        let knowledge = Arc::new(KnowledgeBase::open(&kb_path)?);
        Ok(Self {
            store,
            queue,
            mesh: Arc::new(LocalBroadcastMesh::default()),
            memory,
            knowledge,
            deliberations: Mutex::new(HashMap::new()),
            wake_channels: Mutex::new(HashMap::new()),
        })
    }

    /// Open isolated in-memory workflow & memory stores (used when no `state_dir` is configured).
    pub fn open_in_memory(store: Arc<OrchestratorStateStore>) -> Result<Self> {
        let queue = Arc::new(
            SqliteTaskQueueStore::open_in_memory()
                .map_err(|e| SwarmError::Io(std::io::Error::other(format!("workflow memory db failed: {e}"))))?,
        );
        let memory = Arc::new(MemoryStore::open_in_memory()?);
        let knowledge = Arc::new(KnowledgeBase::open_in_memory()?);
        Ok(Self {
            store,
            queue,
            mesh: Arc::new(LocalBroadcastMesh::default()),
            memory,
            knowledge,
            deliberations: Mutex::new(HashMap::new()),
            wake_channels: Mutex::new(HashMap::new()),
        })
    }

    /// Access the underlying persistent [`SqliteTaskQueueStore`].
    #[must_use]
    pub fn queue_store(&self) -> &Arc<SqliteTaskQueueStore> {
        &self.queue
    }

    /// Access the underlying [`LocalBroadcastMesh`].
    #[must_use]
    pub fn mesh(&self) -> &Arc<LocalBroadcastMesh> {
        &self.mesh
    }

    /// Access the underlying [`MemoryStore`].
    #[must_use]
    pub fn memory_store(&self) -> &Arc<MemoryStore> {
        &self.memory
    }

    /// Access the underlying [`KnowledgeBase`].
    #[must_use]
    pub fn knowledge_base(&self) -> &Arc<KnowledgeBase> {
        &self.knowledge
    }

    // --------------------------------------------------- Runs & Coordinator Wake

    /// Create and persist a durable multi-agent [`RunRecord`].
    pub fn create_run(
        &self,
        run_id: Option<String>,
        tenant_id: Option<String>,
        plan_id: Option<String>,
        coordinator_session_id: Option<String>,
        metadata: serde_json::Map<String, Value>,
    ) -> Result<RunRecord> {
        let id = run_id
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("run_{}", Uuid::new_v4().simple()));
        let ts = now_ms();
        let rec = RunRecord {
            run_id: id,
            tenant_id,
            plan_id,
            coordinator_session_id,
            status: "running".into(),
            metadata,
            created_at_ms: ts,
            updated_at_ms: ts,
        };
        self.store.upsert_run(&rec)?;
        Ok(rec)
    }

    /// Look up a persisted [`RunRecord`].
    pub fn get_run(&self, run_id: &str) -> Result<Option<RunRecord>> {
        self.store.get_run(run_id)
    }

    /// Subscribe to push/wake events for `run_id` so a coordinator can sleep
    /// instead of polling workers.
    pub fn subscribe_coordinator_wake(&self, run_id: &str) -> broadcast::Receiver<CoordinatorWakeEvent> {
        let mut map = self.wake_channels.lock();
        let tx = map.entry(run_id.to_owned()).or_insert_with(|| broadcast::channel(128).0);
        tx.subscribe()
    }

    /// Deliver a push/wake notification to the coordinator watching `run_id`.
    pub fn wake_coordinator(&self, run_id: &str, kind: &str, sender_id: &str, payload: Value) {
        let ev = CoordinatorWakeEvent {
            run_id: run_id.to_owned(),
            kind: kind.to_owned(),
            sender_id: sender_id.to_owned(),
            payload: payload.clone(),
            ts_ms: now_ms(),
        };
        let tx = {
            let mut map = self.wake_channels.lock();
            map.entry(run_id.to_owned()).or_insert_with(|| broadcast::channel(128).0).clone()
        };
        let _ = tx.send(ev);
        let topic = MeshTopic::Custom(format!("run:{run_id}:wake"));
        let _ = self.mesh.publish(MeshEvent::new(topic, sender_id, kind, payload, now_ms() as i64));
    }

    // --------------------------------------------------- DAG & Task Queue

    /// Validate and atomically enqueue a [`TaskDag`] into SQLite, linking it to
    /// an optional `run_id`, and broadcast a `plan_submitted` event on `mesh:tasks`.
    pub fn submit_dag(&self, run_id: Option<&str>, dag: &TaskDag) -> Result<PlanProgress> {
        self.submit_dag_for_tenant(run_id, dag, None)
    }

    /// Bind an ungrouped DAG to its caller or inherit the durable run's owner.
    pub fn submit_dag_for_tenant(
        &self,
        run_id: Option<&str>,
        dag: &TaskDag,
        tenant_id: Option<&str>,
    ) -> Result<PlanProgress> {
        let ts = now_ms() as i64;
        let run = run_id.map(|id| self.get_run(id)).transpose()?.flatten();
        if run_id.is_some() && run.as_ref().is_none_or(|r| tenant_id.is_some() && r.tenant_id.as_deref() != tenant_id) {
            return Err(SwarmError::InvalidRequest("unknown workflow run".into()));
        }
        let owner = run.as_ref().and_then(|r| r.tenant_id.as_deref()).or(tenant_id);
        self.queue
            .enqueue_plan_in_scope(dag, ts, run_id, owner)
            .map_err(|e| SwarmError::InvalidRequest(e.to_string()))?;
        if let Some(mut run) = run {
            run.plan_id = Some(dag.plan_id().to_owned());
            run.updated_at_ms = now_ms();
            self.store.upsert_run(&run)?;
        }
        let progress =
            self.queue.plan_progress(dag.plan_id()).map_err(|e| SwarmError::InvalidRequest(e.to_string()))?;
        let _ = self.mesh.publish(MeshEvent::new(
            MeshTopic::Tasks,
            run_id.unwrap_or("orchestrator"),
            "plan_submitted",
            json!({ "plan_id": dag.plan_id(), "task_count": dag.len() }),
            ts,
        ));
        Ok(progress)
    }

    /// Claim the highest-priority ready workflow task (optionally filtered by `role`).
    pub fn claim_task(&self, agent_id: &str, role: Option<&str>, lease_ttl_ms: i64) -> Result<Option<ClaimedTask>> {
        self.claim_task_in_scope(agent_id, role, lease_ttl_ms, None, None)
    }

    /// Apply the authenticated queue scope inside the SQLite claim transaction.
    pub fn claim_task_in_scope(
        &self,
        agent_id: &str,
        role: Option<&str>,
        lease_ttl_ms: i64,
        run_id: Option<&str>,
        tenant_id: Option<&str>,
    ) -> Result<Option<ClaimedTask>> {
        let ts = now_ms() as i64;
        let ttl = lease_ttl_ms.max(1_000);
        let role = role.map(str::trim).filter(|r| !r.is_empty());
        let claimed = self
            .queue
            .claim_in_scope(agent_id, role, ttl, ts, run_id, tenant_id)
            .map_err(|e| SwarmError::InvalidRequest(e.to_string()))?;
        if let Some(ref task) = claimed {
            let _ = self.mesh.publish(MeshEvent::new(
                MeshTopic::Tasks,
                agent_id,
                "task_claimed",
                json!({ "task_id": task.task_id, "plan_id": task.plan_id, "attempt": task.attempt, "fence_token": task.fence_token }),
                ts,
            ));
        }
        Ok(claimed)
    }

    /// Complete a leased workflow task and wake the run coordinator (`worker_done`).
    pub fn complete_task(
        &self,
        run_id: Option<&str>,
        task_id: &str,
        agent_id: &str,
        expected_attempt: u32,
        result: &Value,
    ) -> Result<TaskRecord> {
        let ts = now_ms() as i64;
        self.queue
            .complete_task(task_id, agent_id, expected_attempt, result, ts)
            .map_err(|e| SwarmError::InvalidRequest(e.to_string()))?;
        let rec = self
            .queue
            .get_task(task_id)
            .map_err(|e| SwarmError::InvalidRequest(e.to_string()))?
            .ok_or_else(|| SwarmError::InvalidRequest(format!("task `{task_id}` not found")))?;
        let _ = self.mesh.publish(MeshEvent::new(
            MeshTopic::Tasks,
            agent_id,
            "task_completed",
            json!({ "task_id": task_id, "plan_id": rec.plan_id }),
            ts,
        ));
        if let Some(rid) = run_id {
            self.wake_coordinator(
                rid,
                "worker_done",
                agent_id,
                json!({ "task_id": task_id, "status": "completed", "result": result }),
            );
        }
        Ok(rec)
    }

    /// Record a task failure (subject to the 3-failure per-task circuit breaker)
    /// and wake the coordinator with `"escalation"` if permanent / circuit-broken.
    pub fn fail_task(
        &self,
        run_id: Option<&str>,
        task_id: &str,
        agent_id: &str,
        expected_attempt: u32,
        error: &str,
        retryable: bool,
    ) -> Result<TaskRecord> {
        let ts = now_ms() as i64;
        let new_status = self
            .queue
            .fail_task(task_id, agent_id, expected_attempt, error, retryable, ts)
            .map_err(|e| SwarmError::InvalidRequest(e.to_string()))?;
        let rec = self
            .queue
            .get_task(task_id)
            .map_err(|e| SwarmError::InvalidRequest(e.to_string()))?
            .ok_or_else(|| SwarmError::InvalidRequest(format!("task `{task_id}` not found")))?;
        let kind = if new_status == TaskStatus::Failed { "escalation" } else { "task_retry_queued" };
        let _ = self.mesh.publish(MeshEvent::new(
            MeshTopic::Tasks,
            agent_id,
            kind,
            json!({
                "task_id": task_id,
                "status": new_status.as_str(),
                "failure_count": rec.failure_count,
                "circuit_broken": rec.circuit_broken,
                "error": error,
            }),
            ts,
        ));
        if let Some(rid) = run_id {
            if new_status == TaskStatus::Failed {
                self.wake_coordinator(
                    rid,
                    "escalation",
                    agent_id,
                    json!({ "task_id": task_id, "circuit_broken": rec.circuit_broken, "error": error }),
                );
            }
        }
        Ok(rec)
    }

    /// Abandon a leased workflow task: advances `fence_token` and marks
    /// `stop_unknown` without claiming process destruction.
    pub fn abandon_task_lease(
        &self,
        run_id: Option<&str>,
        task_id: &str,
        agent_id: &str,
        expected_attempt: u32,
        reason: &str,
    ) -> Result<TaskRecord> {
        let rec = self
            .queue
            .abandon_task_lease(task_id, agent_id, expected_attempt, reason, now_ms() as i64)
            .map_err(|e| SwarmError::InvalidRequest(e.to_string()))?;
        if let Some(rid) = run_id {
            self.wake_coordinator(
                rid,
                "escalation",
                agent_id,
                json!({
                    "task_id": task_id,
                    "lifecycle_phase": "stop_unknown",
                    "fence_token": rec.fence_token,
                    "reason": reason,
                }),
            );
        }
        Ok(rec)
    }

    /// Confirm destruction of a workflow task's worker process (requires `ExitConfirmed`).
    pub fn mark_task_destroyed(&self, task_id: &str, proof: &LivenessProof) -> Result<TaskRecord> {
        self.queue
            .mark_task_destroyed(task_id, proof, now_ms() as i64)
            .map_err(|e| SwarmError::InvalidRequest(e.to_string()))
    }

    /// Progress summary for `plan_id`.
    pub fn plan_progress(&self, plan_id: &str) -> Result<PlanProgress> {
        self.queue.plan_progress(plan_id).map_err(|e| SwarmError::InvalidRequest(e.to_string()))
    }

    /// List tasks belonging to `plan_id`.
    pub fn list_tasks_for_plan(&self, plan_id: &str) -> Result<Vec<TaskRecord>> {
        self.queue.list_tasks_for_plan(plan_id).map_err(|e| SwarmError::InvalidRequest(e.to_string()))
    }

    // --------------------------------------------------- Shared Board / Mesh

    /// Post a structured message to the teammate board topic and trigger push/wake
    /// delivery when `kind` is `"worker_done"`, `"question"`, or `"escalation"`.
    pub fn post_board_message(
        &self,
        topic: &str,
        sender_id: &str,
        kind: &str,
        payload: Value,
        run_id: Option<&str>,
    ) -> Result<MeshEvent> {
        let ev = MeshEvent::new(topic, sender_id, kind, payload.clone(), now_ms() as i64);
        self.mesh.publish(ev.clone()).map_err(|e| SwarmError::InvalidRequest(e.to_string()))?;
        if let Some(rid) = run_id {
            if matches!(kind, "worker_done" | "question" | "escalation") {
                self.wake_coordinator(rid, kind, sender_id, payload);
            }
        }
        Ok(ev)
    }

    /// Read replayed board messages on `topic`.
    #[must_use]
    pub fn read_board(&self, topic: &str, limit: usize) -> Vec<MeshEvent> {
        let mut events = self.mesh.replay(&MeshTopic::from(topic));
        if limit > 0 && events.len() > limit {
            events = events.split_off(events.len() - limit);
        }
        events
    }

    /// Subscribe to live + replayed events on `topic`.
    #[must_use]
    pub fn subscribe_board(&self, topic: &str) -> MeshSubscription {
        self.mesh.subscribe(&MeshTopic::from(topic))
    }

    // --------------------------------------------------- Deliberation

    /// Start a bounded multi-agent plan deliberation session wired to `mesh:deliberation`.
    pub fn start_deliberation(
        &self,
        deliberation_id: Option<String>,
        config: DeliberationConfig,
    ) -> Result<DeliberationSnapshot> {
        let id = deliberation_id
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("delib_{}", Uuid::new_v4().simple()));
        let delib =
            Deliberation::new(id.clone(), config, Arc::clone(&self.mesh) as Arc<dyn TeammateMesh>, now_ms() as i64)
                .map_err(|e| SwarmError::InvalidRequest(e.to_string()))?;
        let snap = DeliberationSnapshot {
            deliberation_id: id.clone(),
            phase: delib.phase(),
            approvals: delib.approval_count(),
            turns_count: delib.history().len(),
        };
        let mut map = self.deliberations.lock();
        if map.contains_key(&id) {
            return Err(SwarmError::InvalidRequest(format!("deliberation `{id}` already exists")));
        }
        map.insert(id, delib);
        Ok(snap)
    }

    /// Submit an initial proposal to a deliberation session.
    pub fn propose_deliberation(
        &self,
        deliberation_id: &str,
        agent_id: &str,
        proposer_family: Option<&str>,
        dag: TaskDag,
        rationale: &str,
    ) -> Result<DeliberationSnapshot> {
        let mut map = self.deliberations.lock();
        let d = map
            .get_mut(deliberation_id)
            .ok_or_else(|| SwarmError::InvalidRequest(format!("unknown deliberation `{deliberation_id}`")))?;
        d.propose(agent_id, proposer_family, dag, rationale, now_ms() as i64)
            .map_err(|e| SwarmError::InvalidRequest(e.to_string()))?;
        Ok(DeliberationSnapshot {
            deliberation_id: deliberation_id.to_owned(),
            phase: d.phase(),
            approvals: d.approval_count(),
            turns_count: d.history().len(),
        })
    }

    /// Submit a critic verdict on a deliberation session.
    pub fn critique_deliberation(
        &self,
        deliberation_id: &str,
        critic_id: &str,
        critic_family: Option<&str>,
        verdict: CritiqueVerdict,
        comments: &str,
    ) -> Result<DeliberationSnapshot> {
        let mut map = self.deliberations.lock();
        let d = map
            .get_mut(deliberation_id)
            .ok_or_else(|| SwarmError::InvalidRequest(format!("unknown deliberation `{deliberation_id}`")))?;
        d.critique(critic_id, critic_family, verdict, comments, now_ms() as i64)
            .map_err(|e| SwarmError::InvalidRequest(e.to_string()))?;
        Ok(DeliberationSnapshot {
            deliberation_id: deliberation_id.to_owned(),
            phase: d.phase(),
            approvals: d.approval_count(),
            turns_count: d.history().len(),
        })
    }

    /// Materialize an approved deliberation's DAG into `SqliteTaskQueueStore`.
    pub fn execute_deliberation(&self, deliberation_id: &str) -> Result<DeliberationSnapshot> {
        let mut map = self.deliberations.lock();
        let d = map
            .get_mut(deliberation_id)
            .ok_or_else(|| SwarmError::InvalidRequest(format!("unknown deliberation `{deliberation_id}`")))?;
        d.execute(self.queue.as_ref(), now_ms() as i64).map_err(|e| SwarmError::InvalidRequest(e.to_string()))?;
        Ok(DeliberationSnapshot {
            deliberation_id: deliberation_id.to_owned(),
            phase: d.phase(),
            approvals: d.approval_count(),
            turns_count: d.history().len(),
        })
    }

    // --------------------------------------------------- Memory & Knowledge

    /// Propose a durable memory entry (secret-scanned fail-closed by [`SecretGuard`]).
    #[allow(clippy::too_many_arguments)]
    pub fn propose_memory(
        &self,
        namespace: &str,
        scope: MemoryScope,
        key: &str,
        title: &str,
        content: &str,
        tags: Vec<String>,
        source_task_id: Option<String>,
        auto_accept: bool,
    ) -> Result<(MemoryProposal, Option<MemoryRecord>)> {
        // Explicit fail-closed SecretGuard scan before entering memory store.
        SecretGuard::new().reject_fields(&[namespace, key, title, content])?;
        let ts = now_ms();
        let prop = self.memory.propose_memory(
            MemoryProposalRequest {
                namespace: namespace.to_owned(),
                scope,
                key: key.to_owned(),
                title: title.to_owned(),
                content: content.to_owned(),
                tags,
                source_task_id,
                ttl_ms: None,
                valid_from_ms: Some(ts),
                valid_until_ms: None,
                embedding: None,
            },
            ts,
        )?;
        let accepted = if auto_accept { Some(self.memory.accept_proposal(&prop.proposal_id, ts)?) } else { None };
        Ok((prop, accepted))
    }

    /// Search bi-temporal durable memories in `namespace`.
    pub fn query_memory(&self, namespace: &str, text: &str, limit: usize) -> Result<Vec<MemorySearchHit>> {
        self.memory.search(&MemorySearchQuery {
            namespace: Some(namespace.to_owned()),
            text: text.trim().to_owned(),
            query_embedding: None,
            as_of_ms: None,
            limit: limit.clamp(1, 50),
            vector_weight: 0.4,
        })
    }

    /// Ingest a document into the 32 KiB smart [`KnowledgeBase`] (secret-scanned).
    pub fn ingest_knowledge(&self, doc: KnowledgeDocumentInput) -> Result<IngestReport> {
        self.knowledge.ingest(doc, None, now_ms())
    }

    /// Retrieve inline or chunked context from the [`KnowledgeBase`].
    pub fn retrieve_knowledge(
        &self,
        namespace: &str,
        doc_id: &str,
        query: &str,
        limit: usize,
    ) -> Result<KnowledgeContext> {
        self.knowledge.retrieve_context(namespace, doc_id, query, None, limit.clamp(1, 20))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_swarm_workflow::DagTaskSpec;

    #[tokio::test]
    async fn dag_mesh_deliberation_memory_and_coordinator_wake_work_end_to_end() {
        let state_store = Arc::new(OrchestratorStateStore::open_in_memory().unwrap());
        let runner = DagRunner::open_in_memory(state_store).unwrap();

        let run =
            runner.create_run(Some("run-e2e".into()), Some("t1".into()), None, None, serde_json::Map::new()).unwrap();
        let mut wake_rx = runner.subscribe_coordinator_wake(&run.run_id);

        // Deliberation -> Approve -> Materialize DAG into SQLite queue.
        let mut dag = TaskDag::new("plan-e2e");
        dag.add_task(DagTaskSpec::new("step-1", "plan-e2e", "Build").with_priority(10));
        dag.add_task(DagTaskSpec::new("step-2", "plan-e2e", "Verify").with_dependencies(["step-1"]));
        let delib = runner
            .start_deliberation(
                Some("delib-1".into()),
                DeliberationConfig { require_cross_family_critic: true, ..Default::default() },
            )
            .unwrap();
        assert_eq!(delib.phase, DeliberationPhase::Propose);
        runner.propose_deliberation("delib-1", "planner", Some("family-a"), dag, "initial plan").unwrap();
        // Same-family critic rejected; cross-family critic approves.
        assert!(
            runner.critique_deliberation("delib-1", "c1", Some("family-a"), CritiqueVerdict::Approve, "ok").is_err()
        );
        let approved =
            runner.critique_deliberation("delib-1", "c2", Some("family-b"), CritiqueVerdict::Approve, "lgtm").unwrap();
        assert_eq!(approved.phase, DeliberationPhase::Approved);
        runner.execute_deliberation("delib-1").unwrap();

        // Claim + complete step-1 -> wakes coordinator via push event (no polling).
        let t1 = runner.claim_task("worker-1", None, 10_000).unwrap().unwrap();
        assert_eq!(t1.task_id, "step-1");
        runner.complete_task(Some(&run.run_id), "step-1", "worker-1", t1.attempt, &json!({"ok": true})).unwrap();
        let wake = wake_rx.recv().await.unwrap();
        assert_eq!(wake.kind, "worker_done");
        assert_eq!(wake.run_id, "run-e2e");

        // Secret-bearing memory proposal fails closed; clean proposal succeeds and is searchable.
        assert!(
            runner
                .propose_memory(
                    "run-e2e",
                    MemoryScope::Project,
                    "secret-key",
                    "creds",
                    "OPENAI_API_KEY=sk-proj-0123456789abcdefghij0123456789",
                    vec![],
                    None,
                    true,
                )
                .is_err()
        );
        let (_prop, rec) = runner
            .propose_memory(
                "run-e2e",
                MemoryScope::Project,
                "arch-note",
                "WAL Durability",
                "Always reconcile active dispatches to stop_unknown on restart",
                vec!["durability".into()],
                Some("step-1".into()),
                true,
            )
            .unwrap();
        assert!(rec.is_some());
        let hits = runner.query_memory("run-e2e", "stop_unknown", 5).unwrap();
        assert_eq!(hits.len(), 1);
    }
}
