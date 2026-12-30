//! Session close must preserve real wait evidence and never infer termination from an acknowledgement.

use agent_swarm_core::{FenceToken, HarnessKind, LivenessProof, ReleasePolicy, SlotLifecyclePhase, TaskRequest};
use agent_swarm_harnesses::{
    HarnessRegistry,
    custom::{CustomCliConfig, CustomCliDriver},
};
use agent_swarm_orchestrator::{DispatchRegistration, OrchestratorConfig, SwarmOrchestrator};
use agent_swarm_sandbox::{LocalProcessConfig, LocalProcessProvider};
use std::{sync::Arc, time::Duration};

#[tokio::test]
async fn clean_supervisor_close_requires_exit_evidence_for_that_generation() {
    let dir = tempfile::tempdir().unwrap();
    let mut registry = HarnessRegistry::new();
    let unavailable = dir.path().join("unavailable").to_string_lossy().into_owned();
    for (name, program, args) in
        [("nonzero", "/bin/sh", vec!["-c".into(), "exit 17".into()]), ("unavailable", unavailable.as_str(), vec![])]
    {
        registry.register(Arc::new(CustomCliDriver::new(CustomCliConfig::one_shot(name, program, args))));
    }
    let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join("sandbox"))).unwrap());
    let config = OrchestratorConfig { state_dir: Some(dir.path().to_owned()), ..Default::default() };
    let orch = SwarmOrchestrator::builder().registry(registry).provider(provider).config(config).build().unwrap();
    for (name, expected) in
        [("nonzero", SlotLifecyclePhase::Destroyed), ("unavailable", SlotLifecyclePhase::StopUnknown)]
    {
        let req = TaskRequest::new(HarnessKind::Custom(name.into()), "run");
        let task = req.task_id.clone();
        assert!(orch.run(req).await.is_err());
        let sid = orch.task(&task).unwrap().session_id.unwrap();
        let store = orch.state_store();
        let row = store.list_dispatches_for_session(sid.as_str()).unwrap().remove(0);
        let stale = format!("previous-{name}");
        orch.session_coordinator()
            .register_dispatch(DispatchRegistration {
                dispatch_id: stale.clone(),
                session_id: sid.as_str().into(),
                task_id: format!("previous-task-{name}"),
                run_id: None,
                slot_id: row.slot_id.clone(),
                fence: FenceToken(row.fence_token + 1),
                spawn_depth: 0,
            })
            .unwrap();
        assert!(orch.close_session(&sid).await.unwrap());
        assert_eq!(store.get_session(sid.as_str()).unwrap().unwrap().lifecycle_phase, expected);
        let row = store.get_dispatch(&row.dispatch_id).unwrap().unwrap();
        assert_eq!(row.lifecycle_phase, expected);
        assert_eq!(store.get_dispatch(&stale).unwrap().unwrap().lifecycle_phase, SlotLifecyclePhase::Active);
        if expected == SlotLifecyclePhase::Destroyed {
            assert!(matches!(
                row.liveness_proof,
                LivenessProof::ExitConfirmed { exit_code: Some(17), signal: None, .. }
            ));
        } else {
            assert!(matches!(row.liveness_proof, LivenessProof::Unverifiable { .. }));
            assert!(
                orch.session_coordinator().release_slot(&row.dispatch_id, true, true, ReleasePolicy::SafeOnly).is_err()
            );
        }
    }
    orch.shutdown(Duration::from_secs(2)).await;
}
