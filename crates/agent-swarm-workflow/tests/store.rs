use std::collections::HashSet;
use std::sync::Arc;
use std::thread;

use agent_swarm_workflow::{DagTaskSpec, SqliteTaskQueueStore, TaskDag, TaskQueueStore, TaskStatus, WorkflowError};
use serde_json::json;

fn dag(plan: &str, tasks: &[(&str, &[&str], u8)]) -> TaskDag {
    let mut d = TaskDag::new(plan);
    for (id, deps, prio) in tasks {
        d.add_task(
            DagTaskSpec::new(*id, plan, format!("title {id}"))
                .with_dependencies(deps.iter().copied())
                .with_priority(*prio)
                .with_payload(json!({"id": id})),
        );
    }
    d
}

#[test]
fn invalid_dag_is_rejected_and_nothing_is_persisted() {
    let store = SqliteTaskQueueStore::open_in_memory().unwrap();
    let cyclic = dag("p", &[("a", &["b"], 0), ("b", &["a"], 0)]);
    assert!(matches!(store.enqueue_plan(&cyclic, 0), Err(WorkflowError::InvalidDag(_))));
    assert!(matches!(store.plan_progress("p"), Err(WorkflowError::NotFound(_))));
    assert!(store.get_task("a").unwrap().is_none());
}

#[test]
fn duplicate_plan_and_task_ids_are_rejected_atomically() {
    let store = SqliteTaskQueueStore::open_in_memory().unwrap();
    store.enqueue_plan(&dag("p1", &[("a", &[], 0)]), 0).unwrap();
    assert!(matches!(store.enqueue_plan(&dag("p1", &[("z", &[], 0)]), 1), Err(WorkflowError::DuplicatePlan(_))));
    // Task id `a` collides across plans; the whole second plan must roll back.
    let clash = dag("p2", &[("fresh", &[], 0), ("a", &[], 0)]);
    assert!(matches!(store.enqueue_plan(&clash, 2), Err(WorkflowError::DuplicateTask(_))));
    assert!(store.get_task("fresh").unwrap().is_none());
    assert!(store.plan_progress("p2").is_err());
}

#[test]
fn dependency_chain_unblocks_in_order_and_respects_priority() {
    let store = SqliteTaskQueueStore::open_in_memory().unwrap();
    store
        .enqueue_plan(
            &dag(
                "p",
                &[("a", &[], 1), ("low", &[], 1), ("high", &[], 200), ("b", &["a"], 255), ("c", &["b", "high"], 0)],
            ),
            10,
        )
        .unwrap();
    let first = store.claim_next_ready("w1", 1_000, 11).unwrap().unwrap();
    assert_eq!(first.task_id, "high");
    assert_eq!(first.status, TaskStatus::InProgress);
    assert_eq!(first.attempt, 1);
    assert_eq!(first.lease_expires_at_ms, Some(1_011));
    let second = store.claim_next_ready("w2", 1_000, 12).unwrap().unwrap();
    assert_eq!(second.task_id, "a"); // created first among equal priority; b is still blocked
    let third = store.claim_next_ready("w3", 1_000, 13).unwrap().unwrap();
    assert_eq!(third.task_id, "low");
    assert!(store.claim_next_ready("w4", 1_000, 14).unwrap().is_none(), "b and c are blocked");

    store.complete_task("a", "w2", 1, &json!({"ok": 1}), 20).unwrap();
    let b = store.claim_next_ready("w2", 1_000, 21).unwrap().unwrap();
    assert_eq!(b.task_id, "b");
    assert!(store.claim_next_ready("w4", 1_000, 22).unwrap().is_none(), "c needs b and high");
    store.complete_task("b", "w2", 1, &json!(null), 23).unwrap();
    store.complete_task("high", "w1", 1, &json!(null), 24).unwrap();
    store.complete_task("low", "w3", 1, &json!(null), 24).unwrap();
    let c = store.claim_next_ready("w1", 1_000, 25).unwrap().unwrap();
    assert_eq!(c.task_id, "c");
    store.complete_task("c", "w1", 1, &json!("done"), 26).unwrap();

    let progress = store.plan_progress("p").unwrap();
    assert_eq!((progress.total, progress.completed), (5, 5));
    assert!(progress.is_finished() && progress.is_success());
    assert_eq!(store.get_task("a").unwrap().unwrap().result, Some(json!({"ok": 1})));
}

#[test]
fn expired_lease_is_reclaimed_and_stale_holder_is_fenced_out() {
    let store = SqliteTaskQueueStore::open_in_memory().unwrap();
    store.enqueue_plan(&dag("p", &[("a", &[], 0)]), 0).unwrap();
    store.claim_next_ready("w1", 100, 0).unwrap().unwrap();
    assert!(store.claim_next_ready("w2", 100, 99).unwrap().is_none(), "lease still live");
    // Expired lease is rejected even before another worker reclaims it.
    assert!(matches!(store.complete_task("a", "w1", 1, &json!(0), 100), Err(WorkflowError::NotLeaseHolder { .. })));
    assert!(matches!(store.heartbeat_lease("a", "w1", 1, 50, 100), Err(WorkflowError::NotLeaseHolder { .. })));
    let reclaimed = store.claim_next_ready("w2", 100, 100).unwrap().unwrap();
    assert_eq!((reclaimed.task_id.as_str(), reclaimed.attempt), ("a", 2));
    assert_eq!(reclaimed.assigned_agent_id.as_deref(), Some("w2"));
    assert!(matches!(store.complete_task("a", "w1", 1, &json!(1), 101), Err(WorkflowError::NotLeaseHolder { .. })));
    assert!(matches!(store.heartbeat_lease("a", "w1", 1, 50, 101), Err(WorkflowError::NotLeaseHolder { .. })));
    // Stale attempt 1 from the same agent id (w2) is also rejected.
    assert!(matches!(store.complete_task("a", "w2", 1, &json!(9), 101), Err(WorkflowError::NotLeaseHolder { .. })));
    store.complete_task("a", "w2", 2, &json!(2), 102).unwrap();
}

#[test]
fn heartbeat_extends_lease_and_never_shortens_it() {
    let store = SqliteTaskQueueStore::open_in_memory().unwrap();
    store.enqueue_plan(&dag("p", &[("a", &[], 0)]), 0).unwrap();
    store.claim_next_ready("w1", 100, 0).unwrap().unwrap();
    assert_eq!(store.heartbeat_lease("a", "w1", 1, 500, 50).unwrap(), 550);
    assert_eq!(store.heartbeat_lease("a", "w1", 1, 10, 60).unwrap(), 550);
    assert!(store.claim_next_ready("w2", 100, 549).unwrap().is_none());
    assert!(store.claim_next_ready("w2", 100, 550).unwrap().is_some());
    assert!(store.heartbeat_lease("a", "w1", 1, 0, 551).is_err());
    assert!(matches!(store.heartbeat_lease("missing", "w1", 1, 5, 551), Err(WorkflowError::NotFound(_))));
}

#[test]
fn fail_task_requeues_until_max_attempts_then_cancels_dependents() {
    let store = SqliteTaskQueueStore::open_in_memory().unwrap().with_max_attempts(2);
    store.enqueue_plan(&dag("p", &[("a", &[], 0), ("b", &["a"], 0), ("c", &["b"], 0)]), 0).unwrap();
    store.claim_next_ready("w1", 100, 1).unwrap().unwrap();
    assert_eq!(store.fail_task("a", "w1", 1, "boom", true, 2).unwrap(), TaskStatus::Pending);
    let again = store.claim_next_ready("w2", 100, 3).unwrap().unwrap();
    assert_eq!((again.task_id.as_str(), again.attempt), ("a", 2));
    assert_eq!(store.fail_task("a", "w2", 2, "boom again", true, 4).unwrap(), TaskStatus::Failed);
    let a = store.get_task("a").unwrap().unwrap();
    assert_eq!(a.error_text.as_deref(), Some("boom again"));
    assert_eq!(store.get_task("b").unwrap().unwrap().status, TaskStatus::Cancelled);
    assert_eq!(store.get_task("c").unwrap().unwrap().status, TaskStatus::Cancelled);
    assert!(store.claim_next_ready("w3", 100, 5).unwrap().is_none());
    let p = store.plan_progress("p").unwrap();
    assert_eq!((p.failed, p.cancelled, p.completed), (1, 2, 0));
    assert!(p.is_finished() && !p.is_success());
}

#[test]
fn non_retryable_failure_is_permanent_and_lease_expiry_on_last_attempt_fails_task() {
    let store = SqliteTaskQueueStore::open_in_memory().unwrap().with_max_attempts(1);
    store.enqueue_plan(&dag("p", &[("a", &[], 0), ("b", &[], 0), ("c", &["b"], 0)]), 0).unwrap();
    store.claim_next_ready("w1", 10, 0).unwrap().unwrap(); // a
    assert_eq!(store.fail_task("a", "w1", 1, "fatal", false, 1).unwrap(), TaskStatus::Failed);
    store.claim_next_ready("w1", 10, 2).unwrap().unwrap(); // b, then the worker dies
    assert!(store.claim_next_ready("w2", 10, 12).unwrap().is_none());
    assert_eq!(store.get_task("b").unwrap().unwrap().status, TaskStatus::Failed);
    assert_eq!(store.get_task("c").unwrap().unwrap().status, TaskStatus::Cancelled);
}

#[test]
fn role_restricted_tasks_only_go_to_matching_agents() {
    let store = SqliteTaskQueueStore::open_in_memory().unwrap();
    let mut d = TaskDag::new("p");
    d.add_task(DagTaskSpec::new("rev", "p", "review").with_required_role("reviewer").with_priority(9));
    d.add_task(DagTaskSpec::new("gen", "p", "general"));
    store.enqueue_plan(&d, 0).unwrap();
    let got = store.claim_next_ready_for_role("w1", "coder", 100, 1).unwrap().unwrap();
    assert_eq!(got.task_id, "gen");
    assert!(store.claim_next_ready_for_role("w2", "coder", 100, 2).unwrap().is_none());
    let rev = store.claim_next_ready_for_role("w3", "reviewer", 100, 3).unwrap().unwrap();
    assert_eq!(rev.task_id, "rev");
}

#[test]
fn state_survives_reopening_the_database_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("queue.db");
    {
        let store = SqliteTaskQueueStore::open(&path).unwrap();
        store.enqueue_plan(&dag("p", &[("a", &[], 0), ("b", &["a"], 0)]), 0).unwrap();
        store.claim_next_ready("w1", 100, 1).unwrap().unwrap();
        store.complete_task("a", "w1", 1, &json!({"k": "v"}), 2).unwrap();
    }
    let store = SqliteTaskQueueStore::open(&path).unwrap();
    assert_eq!(store.get_task("a").unwrap().unwrap().status, TaskStatus::Completed);
    assert_eq!(store.claim_next_ready("w2", 100, 3).unwrap().unwrap().task_id, "b");
}

fn drain(store: &dyn TaskQueueStore, worker: &str) -> Vec<String> {
    let mut claimed = Vec::new();
    while let Some(task) = store.claim_next_ready(worker, 60_000, 1_000).unwrap() {
        store.complete_task(&task.task_id, worker, task.attempt, &json!(worker), 1_001).unwrap();
        claimed.push(task.task_id);
    }
    claimed
}

fn independent_dag(n: usize) -> TaskDag {
    let mut d = TaskDag::new("big");
    for i in 0..n {
        d.add_task(DagTaskSpec::new(format!("t{i:03}"), "big", "work").with_priority((i % 7) as u8));
    }
    d
}

#[test]
fn concurrent_claims_on_one_shared_store_never_double_assign() {
    let store = Arc::new(SqliteTaskQueueStore::open_in_memory().unwrap());
    store.enqueue_plan(&independent_dag(60), 0).unwrap();
    let handles: Vec<_> = (0..8)
        .map(|w| {
            let store = Arc::clone(&store);
            thread::spawn(move || drain(store.as_ref(), &format!("w{w}")))
        })
        .collect();
    assert_unique_and_complete(handles.into_iter().flat_map(|h| h.join().unwrap()).collect(), 60);
    assert!(store.plan_progress("big").unwrap().is_success());
}

#[test]
fn concurrent_claims_across_separate_connections_to_one_file_never_double_assign() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("shared.db");
    SqliteTaskQueueStore::open(&path).unwrap().enqueue_plan(&independent_dag(60), 0).unwrap();
    let handles: Vec<_> = (0..8)
        .map(|w| {
            let path = path.clone();
            thread::spawn(move || {
                let store = SqliteTaskQueueStore::open(&path).unwrap();
                drain(&store, &format!("w{w}"))
            })
        })
        .collect();
    assert_unique_and_complete(handles.into_iter().flat_map(|h| h.join().unwrap()).collect(), 60);
    let store = SqliteTaskQueueStore::open(&path).unwrap();
    assert!(store.plan_progress("big").unwrap().is_success());
}

fn assert_unique_and_complete(claimed: Vec<String>, expected: usize) {
    let unique: HashSet<_> = claimed.iter().collect();
    assert_eq!(claimed.len(), expected, "every task claimed exactly once");
    assert_eq!(unique.len(), expected, "no task claimed twice");
}

#[test]
fn depth_cap_four_circuit_breaker_three_and_proof_based_abandon() {
    use agent_swarm_core::{LivenessProof, SlotLifecyclePhase};

    let store = SqliteTaskQueueStore::open_in_memory().unwrap().with_max_attempts(10);

    // Nested spawn depth > 4 must be rejected fail-closed.
    let mut too_deep = TaskDag::new("deep-plan");
    too_deep.add_task(DagTaskSpec::new("d5", "deep-plan", "too deep").with_spawn_depth(5));
    assert!(matches!(store.enqueue_plan(&too_deep, 1), Err(WorkflowError::InvalidDag(_))));

    // Depth 4 is allowed.
    let mut ok_dag = TaskDag::new("safe-plan");
    ok_dag.add_task(DagTaskSpec::new("t-cb", "safe-plan", "circuit breaker").with_spawn_depth(4));
    ok_dag.add_task(DagTaskSpec::new("t-ab", "safe-plan", "abandon safety").with_spawn_depth(1));
    store.enqueue_plan(&ok_dag, 10).unwrap();

    // 3-failure per-task circuit breaker trips at failure 3 even when max_attempts = 10.
    for attempt in 1..=2 {
        let claimed = store.claim_next_ready("w1", 1_000, 10 + attempt as i64).unwrap().unwrap();
        assert_eq!(claimed.task_id, "t-cb");
        assert_eq!(
            store.fail_task("t-cb", "w1", attempt, "transient", true, 20 + attempt as i64).unwrap(),
            TaskStatus::Pending
        );
    }
    let third = store.claim_next_ready("w1", 1_000, 30).unwrap().unwrap();
    assert_eq!(third.task_id, "t-cb");
    assert_eq!(store.fail_task("t-cb", "w1", 3, "third failure", true, 31).unwrap(), TaskStatus::Failed);
    let broken = store.get_task("t-cb").unwrap().unwrap();
    assert!(broken.circuit_broken);
    assert_eq!(broken.failure_count, 3);

    // Abandon advances fence_token into StopUnknown and blocks blind re-claim.
    let ab = store.claim_next_ready("w2", 1_000, 40).unwrap().unwrap();
    assert_eq!(ab.task_id, "t-ab");
    let prev_fence = ab.fence_token;
    let abandoned = store.abandon_task_lease("t-ab", "w2", 1, "worker silent", 41).unwrap();
    assert_eq!(abandoned.fence_token, prev_fence + 1);
    assert_eq!(abandoned.lifecycle_phase, SlotLifecyclePhase::StopUnknown);
    assert!(store.claim_next_ready("w3", 1_000, 5_000).unwrap().is_none(), "StopUnknown must not blind-retry");

    // Silence/Unverifiable never prove Destroyed.
    assert!(store.mark_task_destroyed("t-ab", &LivenessProof::SilentTimeout { elapsed_ms: 9_000 }, 5_001).is_err());
    assert!(
        store.mark_task_destroyed("t-ab", &LivenessProof::Unverifiable { reason: "restarted".into() }, 5_002).is_err()
    );
    let destroyed = store
        .mark_task_destroyed(
            "t-ab",
            &LivenessProof::ExitConfirmed {
                exit_code: Some(137),
                signal: Some(9),
                source: "waitpid".into(),
                observed_at_ms: 5_003,
            },
            5_003,
        )
        .unwrap();
    assert_eq!(destroyed.lifecycle_phase, SlotLifecyclePhase::Destroyed);
    assert_eq!(destroyed.status, TaskStatus::Pending, "proven destruction unlocks safe re-claim");
    let reclaimed = store.claim_next_ready("w3", 1_000, 5_004).unwrap().expect("reclaimable after ExitConfirmed");
    assert_eq!(reclaimed.task_id, "t-ab");
    assert_eq!(reclaimed.attempt, 2);
    assert_eq!(store.list_tasks_for_plan("safe-plan").unwrap().len(), 2);
}
