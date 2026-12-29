//! Fail-closed Cedar pre-flight policy enforcer wiring
//! [`agent_swarm_sandbox::SandboxCedarGuard`] into [`crate::SwarmOrchestrator`].
//!
//! Enforces tool invocation, shell execution, file access, network egress,
//! secret access, and nested subagent delegation (`<= 4` depth cap) before
//! execution proceeds.

use agent_swarm_core::{DEFAULT_MAX_NESTED_SPAWN_DEPTH, Result, SwarmError, TaskRequest, check_nested_spawn_depth};
use agent_swarm_sandbox::{AgentGuardScope, DEFAULT_DENIED_PATHS, SandboxCedarGuard, check_task_delegation_metadata};
use std::sync::Arc;

const DEFAULT_CUSTOM_PERMIT: &str = "permit(principal, action, resource);";
const DEFAULT_TENANT: &str = "default-tenant";
const DEFAULT_WORKSPACE: &str = "default-workspace";

/// Pre-flight policy enforcer backed by [`SandboxCedarGuard`].
#[derive(Debug, Clone)]
pub struct PolicyEnforcer {
    guard: Arc<SandboxCedarGuard>,
    denied_paths: Vec<String>,
    max_delegation_depth: u32,
}

impl PolicyEnforcer {
    /// Construct a fail-closed enforcer using the immutable `omni-policy` agent
    /// baseline `forbid`s plus optional custom Cedar policies.
    pub fn new(custom_policies: Option<&str>, max_delegation_depth: u32) -> Result<Self> {
        let cedar = custom_policies.map(str::trim).filter(|s| !s.is_empty()).unwrap_or(DEFAULT_CUSTOM_PERMIT);
        let guard = Arc::new(SandboxCedarGuard::new(cedar)?);
        let cap = if max_delegation_depth == 0 {
            DEFAULT_MAX_NESTED_SPAWN_DEPTH
        } else {
            max_delegation_depth.min(DEFAULT_MAX_NESTED_SPAWN_DEPTH)
        };
        Ok(Self {
            guard,
            denied_paths: DEFAULT_DENIED_PATHS.iter().map(|p| (*p).to_owned()).collect(),
            max_delegation_depth: cap,
        })
    }

    /// Hot-reload custom Cedar policies atomically while preserving baseline forbids.
    pub fn reload_custom_policies(&self, custom_policies: &str) -> Result<String> {
        self.guard.reload_custom_policies(custom_policies)
    }

    /// SHA-256 hex digest of the compiled Cedar policy bundle.
    #[must_use]
    pub fn bundle_hash(&self) -> String {
        self.guard.bundle_hash()
    }

    /// Configured nested spawn depth ceiling (default `4`).
    #[must_use]
    pub const fn max_delegation_depth(&self) -> u32 {
        self.max_delegation_depth
    }

    /// Pre-flight validation for an incoming [`TaskRequest`]: verifies optional
    /// delegation metadata and enforces nested spawn depth cap (`<= 4`).
    pub fn check_task_admission(&self, req: &TaskRequest) -> Result<()> {
        check_task_delegation_metadata(req.tenant_id.as_deref(), req.task_id.as_str(), &req.metadata)?;
        if let Some(raw_depth) = req.metadata.get("spawn_depth") {
            let depth = raw_depth
                .trim()
                .parse::<u32>()
                .map_err(|_| SwarmError::InvalidRequest(format!("invalid spawn_depth metadata `{raw_depth}`")))?;
            if depth > self.max_delegation_depth {
                return Err(SwarmError::Sandbox(format!(
                    "task `{}` spawn_depth {depth} exceeds nested depth cap {}",
                    req.task_id, self.max_delegation_depth
                )));
            }
        }
        Ok(())
    }

    /// Pre-flight authorization for spawning a nested worker from `parent_depth`.
    pub fn check_spawn_worker(
        &self,
        agent_id: &str,
        tenant_id: Option<&str>,
        workspace_id: Option<&str>,
        session_id: &str,
        parent_depth: u32,
    ) -> Result<u32> {
        let next_depth = check_nested_spawn_depth(parent_depth, self.max_delegation_depth)
            .map_err(|e| SwarmError::Sandbox(e.to_string()))?;
        let tenant = tenant_id.unwrap_or(DEFAULT_TENANT);
        let workspace = workspace_id.unwrap_or(DEFAULT_WORKSPACE);
        let scope = AgentGuardScope {
            agent_id: agent_id.to_owned(),
            tenant_id: tenant.to_owned(),
            workspace_id: workspace.to_owned(),
            delegation_depth: i64::from(parent_depth),
            max_delegation_depth: i64::from(self.max_delegation_depth),
            shell_enabled: false,
            network_enabled: false,
        };
        self.guard.check_delegation(
            &scope,
            session_id,
            tenant,
            workspace,
            i64::from(parent_depth),
            i64::from(self.max_delegation_depth),
            i64::from(next_depth),
        )?;
        Ok(next_depth)
    }

    /// Pre-flight authorization for invoking a tool or shell command.
    #[allow(clippy::too_many_arguments)]
    pub fn check_tool_invocation(
        &self,
        agent_id: &str,
        tenant_id: Option<&str>,
        workspace_id: Option<&str>,
        tool_name: &str,
        command: Option<&str>,
        shell_enabled: bool,
        requires_approval: bool,
        human_approved: bool,
    ) -> Result<()> {
        let tenant = tenant_id.unwrap_or(DEFAULT_TENANT);
        let workspace = workspace_id.unwrap_or(DEFAULT_WORKSPACE);
        let scope = AgentGuardScope {
            agent_id: agent_id.to_owned(),
            tenant_id: tenant.to_owned(),
            workspace_id: workspace.to_owned(),
            delegation_depth: 0,
            max_delegation_depth: i64::from(self.max_delegation_depth),
            shell_enabled,
            network_enabled: false,
        };
        self.guard.check_tool(&scope, tenant, workspace, tool_name, requires_approval, human_approved)?;
        if let Some(cmd) = command {
            self.guard.check_exec_shell(&scope, tenant, workspace, Some(cmd), requires_approval, human_approved)?;
        }
        Ok(())
    }

    /// Pre-flight authorization for reading or writing a path.
    #[allow(clippy::too_many_arguments)]
    pub fn check_file_access(
        &self,
        agent_id: &str,
        tenant_id: Option<&str>,
        workspace_id: Option<&str>,
        path: &str,
        write: bool,
        requires_approval: bool,
        human_approved: bool,
    ) -> Result<()> {
        let tenant = tenant_id.unwrap_or(DEFAULT_TENANT);
        let workspace = workspace_id.unwrap_or(DEFAULT_WORKSPACE);
        let scope = AgentGuardScope {
            agent_id: agent_id.to_owned(),
            tenant_id: tenant.to_owned(),
            workspace_id: workspace.to_owned(),
            delegation_depth: 0,
            max_delegation_depth: i64::from(self.max_delegation_depth),
            shell_enabled: false,
            network_enabled: false,
        };
        self.guard.check_file_access(
            &scope,
            tenant,
            workspace,
            path,
            &self.denied_paths,
            write,
            requires_approval,
            human_approved,
        )?;
        Ok(())
    }

    /// Pre-flight authorization for outbound network egress.
    pub fn check_egress(
        &self,
        agent_id: &str,
        tenant_id: Option<&str>,
        workspace_id: Option<&str>,
        destination_host: &str,
        allowed_hosts: &[String],
        port: Option<i64>,
    ) -> Result<()> {
        let tenant = tenant_id.unwrap_or(DEFAULT_TENANT);
        let workspace = workspace_id.unwrap_or(DEFAULT_WORKSPACE);
        let scope = AgentGuardScope {
            agent_id: agent_id.to_owned(),
            tenant_id: tenant.to_owned(),
            workspace_id: workspace.to_owned(),
            delegation_depth: 0,
            max_delegation_depth: i64::from(self.max_delegation_depth),
            shell_enabled: false,
            network_enabled: true,
        };
        self.guard.check_egress(&scope, tenant, workspace, destination_host, allowed_hosts, port)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_nested_depth_cap_denied_paths_and_egress() {
        let enforcer = PolicyEnforcer::new(None, 4).unwrap();
        assert!(!enforcer.bundle_hash().is_empty());

        // Depth 0 -> 1 .. 3 -> 4 succeeds; 4 -> 5 is denied.
        assert_eq!(enforcer.check_spawn_worker("a1", Some("t1"), Some("w1"), "s1", 0).unwrap(), 1);
        assert_eq!(enforcer.check_spawn_worker("a1", Some("t1"), Some("w1"), "s1", 3).unwrap(), 4);
        assert!(enforcer.check_spawn_worker("a1", Some("t1"), Some("w1"), "s1", 4).is_err());

        // Sensitive host paths are forbidden by baseline Cedar policy.
        assert!(enforcer.check_file_access("a1", Some("t1"), Some("w1"), "/etc/shadow", false, false, false).is_err());
        assert!(
            enforcer
                .check_file_access("a1", Some("t1"), Some("w1"), "/var/run/docker.sock", false, false, false)
                .is_err()
        );

        // Egress allowlist is enforced.
        let allowed = vec!["api.example.com".to_owned()];
        assert!(enforcer.check_egress("a1", Some("t1"), Some("w1"), "api.example.com", &allowed, Some(443)).is_ok());
        assert!(enforcer.check_egress("a1", Some("t1"), Some("w1"), "evil.example.net", &allowed, Some(443)).is_err());

        // Approval-required tools fail closed until human_approved == true.
        assert!(
            enforcer.check_tool_invocation("a1", Some("t1"), Some("w1"), "deploy", None, false, true, false).is_err()
        );
        assert!(
            enforcer.check_tool_invocation("a1", Some("t1"), Some("w1"), "deploy", None, false, true, true).is_ok()
        );
    }
}
