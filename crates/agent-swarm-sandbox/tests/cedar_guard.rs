// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC and agent-swarm contributors.

use agent_swarm_core::ReadOnlyMount;
use agent_swarm_sandbox::env_guard::validate_read_only_mount;
use agent_swarm_sandbox::{AgentGuardScope, EgressPolicy, EnvPolicy, SandboxCedarGuard};
use std::path::PathBuf;

#[test]
fn cedar_guard_enforces_sandbox_egress_tool_file_secret_and_delegation() {
    // Even a wildcard permit cannot bypass omni-policy immutable agent baseline forbids.
    let guard = SandboxCedarGuard::new("permit(principal, action, resource);").unwrap();
    let scope = AgentGuardScope {
        agent_id: "worker-1".into(),
        tenant_id: "tenant-a".into(),
        workspace_id: "ws-1".into(),
        delegation_depth: 1,
        max_delegation_depth: 2,
        shell_enabled: true,
        network_enabled: true,
    };

    // Egress: allowlisted permitted, unlisted and cross-tenant/cross-workspace blocked
    let allow = vec!["api.example.com".into()];
    assert!(guard.check_egress(&scope, "tenant-a", "ws-1", "api.example.com", &allow, Some(443)).is_ok());
    assert!(guard.check_egress(&scope, "tenant-a", "ws-1", "exfil.example.net", &allow, Some(443)).is_err());
    assert!(guard.check_egress(&scope, "tenant-b", "ws-1", "api.example.com", &allow, Some(443)).is_err());
    assert!(guard.check_egress(&scope, "tenant-a", "ws-2", "api.example.com", &allow, Some(443)).is_err());

    // EgressPolicy::check_host integrates omni-policy Cedar guard
    let ep = EgressPolicy { allowed_hosts: Some(vec!["api.example.com".into()]), ..EgressPolicy::with_defaults() };
    assert!(ep.check_host("api.example.com").is_ok());
    assert!(ep.check_host("blocked.example.org").is_err());

    // Tool approval gate: denied until human_approved=true
    assert!(guard.check_tool(&scope, "tenant-a", "ws-1", "deploy", true, false).is_err());
    assert!(guard.check_tool(&scope, "tenant-a", "ws-1", "deploy", true, true).is_ok());

    // Shell disabled blocks ExecShell
    let no_shell = AgentGuardScope { shell_enabled: false, ..scope.clone() };
    assert!(guard.check_exec_shell(&no_shell, "tenant-a", "ws-1", Some("ls"), false, false).is_err());
    assert!(guard.check_exec_shell(&scope, "tenant-a", "ws-1", Some("ls"), false, false).is_ok());

    // File path traversal and denied paths blocked
    let denied = vec![".env".into(), "/etc/shadow".into()];
    assert!(guard.check_file_access(&scope, "tenant-a", "ws-1", "src/main.rs", &denied, false, false, false).is_ok());
    assert!(guard.check_file_access(&scope, "tenant-a", "ws-1", "../escape", &denied, false, false, false).is_err());
    assert!(guard.check_file_access(&scope, "tenant-a", "ws-1", "/etc/shadow", &denied, false, false, false).is_err());

    // validate_read_only_mount rejects /etc/shadow via omni-policy default mount guard
    let bad_mount = ReadOnlyMount { host_path: PathBuf::from("/etc/shadow"), guest_path: "/mnt/shadow".into() };
    assert!(validate_read_only_mount(&bad_mount).is_err());

    // Secret access blocks forbidden env keys
    let env_policy = EnvPolicy::default();
    assert!(!env_policy.permits("AWS_SECRET_ACCESS_KEY"));
    assert!(guard.check_secret_access(&scope, "tenant-a", "ws-1", "PROD_KEY", true, false, false).is_err());
    assert!(guard.check_secret_access(&scope, "tenant-a", "ws-1", "SAFE_KEY", false, false, false).is_ok());

    // Delegation depth enforced
    assert!(guard.check_delegation(&scope, "sess-1", "tenant-a", "ws-1", 1, 2, 2).is_ok());
    assert!(guard.check_delegation(&scope, "sess-1", "tenant-a", "ws-1", 1, 2, 3).is_err());
    assert!(guard.check_delegation(&scope, "sess-1", "tenant-b", "ws-1", 1, 2, 2).is_err());

    // Task metadata delegation guard fails closed on overflow or malformed values
    let mut meta = std::collections::BTreeMap::new();
    meta.insert("delegation_depth".into(), "1".into());
    meta.insert("max_delegation_depth".into(), "3".into());
    assert!(agent_swarm_sandbox::check_task_delegation_metadata(Some("t1"), "task-1", &meta).is_ok());
    meta.insert("delegation_depth".into(), "3".into());
    assert!(agent_swarm_sandbox::check_task_delegation_metadata(Some("t1"), "task-1", &meta).is_err());
    meta.insert("delegation_depth".into(), "not-a-number".into());
    assert!(agent_swarm_sandbox::check_task_delegation_metadata(Some("t1"), "task-1", &meta).is_err());
}

#[test]
fn cedar_guard_constructors_reload_file_and_spawn_preflight_work() {
    // 1. `with_defaults()` + fluent `AgentGuardScope` builders.
    let guard = SandboxCedarGuard::with_defaults().unwrap();
    let hash_before = guard.bundle_hash();
    assert_eq!(hash_before.len(), 64);

    let scope = AgentGuardScope::new("worker-2", "tenant-x", "ws-main")
        .with_delegation(0, 4)
        .with_shell_enabled(false)
        .with_network_enabled(true);

    // Pre-flight spawn check permits valid workdir + allowlisted egress, blocks /etc/shadow & traversal & unlisted host.
    let allow = vec!["api.openai.com".into()];
    assert!(
        guard
            .check_spawn_preflight(&scope, "tenant-x", "ws-main", "src/lib.rs", Some("api.openai.com"), &allow)
            .is_ok()
    );
    assert!(guard.check_spawn_preflight(&scope, "tenant-x", "ws-main", "/etc/shadow", None, &allow).is_err());
    assert!(guard.check_spawn_preflight(&scope, "tenant-x", "ws-main", "../escape", None, &allow).is_err());
    assert!(
        guard
            .check_spawn_preflight(&scope, "tenant-x", "ws-main", "src/lib.rs", Some("evil.example.net"), &allow)
            .is_err()
    );
    assert!(guard.check_spawn_preflight(&scope, "tenant-other", "ws-main", "src/lib.rs", None, &allow).is_err());

    // 2. `deny_by_default()` denies everything until a permit policy is hot-reloaded.
    let strict = SandboxCedarGuard::deny_by_default().unwrap();
    assert!(strict.check_tool(&scope, "tenant-x", "ws-main", "read_file", false, false).is_err());
    let new_hash = strict.reload_custom_policies("permit(principal, action, resource);").unwrap();
    assert_eq!(new_hash.len(), 64);
    assert!(strict.check_tool(&scope, "tenant-x", "ws-main", "read_file", false, false).is_ok());

    // 3. `from_policy_file()` loads policy text from disk and rejects missing/invalid files.
    let dir = tempfile::tempdir().unwrap();
    let policy_path = dir.path().join("agent.cedar");
    std::fs::write(&policy_path, "permit(principal, action, resource);\n").unwrap();
    let from_file = SandboxCedarGuard::from_policy_file(&policy_path).unwrap();
    assert!(from_file.check_tool(&scope, "tenant-x", "ws-main", "search", false, false).is_ok());
    assert!(SandboxCedarGuard::from_policy_file(&dir.path().join("missing.cedar")).is_err());
}
