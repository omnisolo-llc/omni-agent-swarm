// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC and agent-swarm contributors.

//! Fail-closed AWS Cedar agent guardrail powered by `omni-policy` (`features = ["agent"]`).
//!
//! Enforces non-overridable baseline `forbid` policies for cross-tenant and cross-workspace
//! isolation, denied file paths (including traversal), denied secrets, delegation depth limits,
//! unauthorized network egress, shell execution toggles, and `@require_approval` gates.

use agent_swarm_core::{Result, SwarmError};
use omni_policy::PolicyDecision;
use omni_policy::packs::agent::{
    AgentActionContext, AgentPolicyEngine, AgentPrincipal, AgentSecret, AgentSession, AgentTool, AgentWorkspace,
};
use std::sync::OnceLock;

const DEFAULT_CUSTOM_PERMIT: &str = "permit(principal, action, resource);";
const DEFAULT_TENANT: &str = "default-tenant";
const DEFAULT_WORKSPACE: &str = "default-workspace";
const DEFAULT_AGENT: &str = "sandbox-agent";

/// Default denied sensitive host/workspace paths enforced by [`SandboxCedarGuard`].
pub const DEFAULT_DENIED_PATHS: &[&str] = &[
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/proc/kcore",
    "/proc/self/environ",
    "/proc/self/mem",
    "/proc/1/environ",
    "/dev/mem",
    "/dev/kmem",
    "/root",
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/run/containerd/containerd.sock",
    "/var/run/secrets/kubernetes.io",
    "/run/secrets/kubernetes.io",
];

static DEFAULT_GUARD: OnceLock<std::result::Result<SandboxCedarGuard, String>> = OnceLock::new();
static DEFAULT_DENIED_VEC: OnceLock<Vec<String>> = OnceLock::new();
static DEFAULT_PRINCIPAL: OnceLock<std::result::Result<AgentPrincipal, String>> = OnceLock::new();
static DEFAULT_NET_PRINCIPAL: OnceLock<std::result::Result<AgentPrincipal, String>> = OnceLock::new();

fn default_guard() -> Result<&'static SandboxCedarGuard> {
    match DEFAULT_GUARD.get_or_init(|| SandboxCedarGuard::new(DEFAULT_CUSTOM_PERMIT).map_err(|e| e.to_string())) {
        Ok(guard) => Ok(guard),
        Err(msg) => {
            Err(SwarmError::Sandbox(format!("omni-policy agent guard failed to initialize (fail-closed): {msg}")))
        }
    }
}

fn default_denied_vec() -> &'static [String] {
    DEFAULT_DENIED_VEC.get_or_init(|| DEFAULT_DENIED_PATHS.iter().map(|p| (*p).to_owned()).collect())
}

/// Scope identifying the acting agent, owning tenant, workspace, and delegation depth.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentGuardScope {
    pub agent_id: String,
    pub tenant_id: String,
    pub workspace_id: String,
    pub delegation_depth: i64,
    pub max_delegation_depth: i64,
    pub shell_enabled: bool,
    pub network_enabled: bool,
}

impl Default for AgentGuardScope {
    fn default() -> Self {
        Self {
            agent_id: DEFAULT_AGENT.to_owned(),
            tenant_id: DEFAULT_TENANT.to_owned(),
            workspace_id: DEFAULT_WORKSPACE.to_owned(),
            delegation_depth: 0,
            max_delegation_depth: 0,
            shell_enabled: false,
            network_enabled: false,
        }
    }
}

impl AgentGuardScope {
    /// Construct a fail-closed scope for `agent_id` inside `(tenant_id, workspace_id)`
    /// with shell and network access disabled and zero delegation depth by default.
    #[must_use]
    pub fn new(agent_id: impl Into<String>, tenant_id: impl Into<String>, workspace_id: impl Into<String>) -> Self {
        Self {
            agent_id: agent_id.into(),
            tenant_id: tenant_id.into(),
            workspace_id: workspace_id.into(),
            delegation_depth: 0,
            max_delegation_depth: 0,
            shell_enabled: false,
            network_enabled: false,
        }
    }

    /// Set delegation depth and maximum allowed delegation depth.
    #[must_use]
    pub fn with_delegation(mut self, depth: i64, max_depth: i64) -> Self {
        self.delegation_depth = depth;
        self.max_delegation_depth = max_depth;
        self
    }

    /// Enable or disable shell execution for this agent scope.
    #[must_use]
    pub fn with_shell_enabled(mut self, enabled: bool) -> Self {
        self.shell_enabled = enabled;
        self
    }

    /// Enable or disable network egress for this agent scope.
    #[must_use]
    pub fn with_network_enabled(mut self, enabled: bool) -> Self {
        self.network_enabled = enabled;
        self
    }

    fn to_principal(&self) -> Result<AgentPrincipal> {
        AgentPrincipal::new(&self.agent_id, &self.tenant_id, &self.workspace_id)
            .map(|p| {
                p.with_delegation(self.delegation_depth, self.max_delegation_depth)
                    .with_shell_enabled(self.shell_enabled)
                    .with_network_enabled(self.network_enabled)
            })
            .map_err(|e| SwarmError::InvalidRequest(format!("invalid agent scope: {e}")))
    }
}

/// Fail-closed Cedar authorization wrapper around [`AgentPolicyEngine`].
#[derive(Debug)]
pub struct SandboxCedarGuard {
    engine: AgentPolicyEngine,
}

impl SandboxCedarGuard {
    /// Compiles `custom_policies` on top of immutable `omni-policy` agent baseline `forbid`s.
    pub fn new(custom_policies: &str) -> Result<Self> {
        let engine = AgentPolicyEngine::new(custom_policies)
            .map_err(|e| SwarmError::InvalidRequest(format!("invalid Cedar agent policy: {e}")))?;
        Ok(Self { engine })
    }

    /// Construct a guard with the standard baseline permit plus all immutable
    /// `omni-policy` agent `forbid` rules (tenant/workspace isolation, denied
    /// paths, delegation caps, approval gates, shell/network toggles).
    pub fn with_defaults() -> Result<Self> {
        Self::new(DEFAULT_CUSTOM_PERMIT)
    }

    /// Construct a strict fail-closed guard with zero custom `permit` statements
    /// (every action is denied until explicit `permit` policies are loaded via
    /// [`Self::reload_custom_policies`]).
    pub fn deny_by_default() -> Result<Self> {
        Self::new("")
    }

    /// Load and compile custom Cedar policies from a UTF-8 file on disk on top
    /// of immutable `omni-policy` agent baseline `forbid`s.
    pub fn from_policy_file(path: &std::path::Path) -> Result<Self> {
        let policy_src = std::fs::read_to_string(path).map_err(|e| {
            SwarmError::InvalidRequest(format!("failed to read Cedar policy file `{}`: {e}", path.display()))
        })?;
        Self::new(&policy_src)
    }

    /// Pre-flight spawn admission helper for `SwarmOrchestrator`: validates that
    /// `workdir` does not violate denied paths/traversal rules within the target
    /// `(resource_tenant_id, resource_workspace_id)` and, when `egress_host` is
    /// provided, verifies egress admission against `allowed_egress_hosts`.
    pub fn check_spawn_preflight(
        &self,
        scope: &AgentGuardScope,
        resource_tenant_id: &str,
        resource_workspace_id: &str,
        workdir: &str,
        egress_host: Option<&str>,
        allowed_egress_hosts: &[String],
    ) -> Result<()> {
        let denied = default_denied_vec();
        self.check_file_access(scope, resource_tenant_id, resource_workspace_id, workdir, denied, false, false, false)?;
        if let Some(host) = egress_host {
            self.check_egress(scope, resource_tenant_id, resource_workspace_id, host, allowed_egress_hosts, Some(443))?;
        }
        Ok(())
    }

    /// Hot-reloads custom Cedar policies atomically while retaining immutable baseline `forbid`s.
    pub fn reload_custom_policies(&self, custom_policies: &str) -> Result<String> {
        self.engine
            .reload_custom_policies(custom_policies)
            .map_err(|e| SwarmError::InvalidRequest(format!("failed to reload Cedar policy: {e}")))
    }

    /// Returns the SHA-256 hex digest pinning the active compiled bundle.
    #[must_use]
    pub fn bundle_hash(&self) -> String {
        self.engine.engine().bundle_hash()
    }

    /// Authorizes `Agent::Action::"NetworkEgress"` against an explicit allowlist.
    pub fn check_egress(
        &self,
        scope: &AgentGuardScope,
        resource_tenant_id: &str,
        resource_workspace_id: &str,
        destination_host: &str,
        allowed_hosts: &[String],
        port: Option<i64>,
    ) -> Result<PolicyDecision> {
        let principal = scope.to_principal()?;
        let workspace = AgentWorkspace::new(resource_workspace_id, resource_tenant_id)
            .map_err(|e| SwarmError::EgressBlocked(format!("invalid workspace: {e}")))?
            .with_allowed_egress_hosts(allowed_hosts.iter().cloned());
        let decision = self
            .engine
            .authorize_network_egress(&principal, &workspace, destination_host, port, AgentActionContext::default())
            .map_err(|e| SwarmError::EgressBlocked(format!("omni-policy egress error: {e}")))?;
        if decision.is_allowed() {
            Ok(decision)
        } else {
            Err(SwarmError::EgressBlocked(format!(
                "egress to `{destination_host}` denied by omni-policy ({})",
                format_denial(&decision)
            )))
        }
    }

    /// Authorizes `Agent::Action::"InvokeTool"`.
    pub fn check_tool(
        &self,
        scope: &AgentGuardScope,
        resource_tenant_id: &str,
        resource_workspace_id: &str,
        tool_name: &str,
        requires_approval: bool,
        human_approved: bool,
    ) -> Result<PolicyDecision> {
        let principal = scope.to_principal()?;
        let tool = AgentTool::new(tool_name, resource_tenant_id, resource_workspace_id, tool_name)
            .map_err(|e| SwarmError::InvalidRequest(format!("invalid tool: {e}")))?
            .with_requires_approval(requires_approval);
        let decision = self
            .engine
            .authorize_invoke_tool(&principal, &tool, AgentActionContext { requires_approval, human_approved })
            .map_err(|e| SwarmError::Sandbox(format!("omni-policy tool error: {e}")))?;
        enforce_sandbox_decision("tool", tool_name, decision)
    }

    /// Authorizes `Agent::Action::"ExecShell"`.
    pub fn check_exec_shell(
        &self,
        scope: &AgentGuardScope,
        resource_tenant_id: &str,
        resource_workspace_id: &str,
        command: Option<&str>,
        requires_approval: bool,
        human_approved: bool,
    ) -> Result<PolicyDecision> {
        let principal = scope.to_principal()?;
        let workspace = AgentWorkspace::new(resource_workspace_id, resource_tenant_id)
            .map_err(|e| SwarmError::InvalidRequest(format!("invalid workspace: {e}")))?;
        let decision = self
            .engine
            .authorize_exec_shell(
                &principal,
                &workspace,
                command,
                AgentActionContext { requires_approval, human_approved },
            )
            .map_err(|e| SwarmError::Sandbox(format!("omni-policy shell error: {e}")))?;
        enforce_sandbox_decision("shell", command.unwrap_or("<exec>"), decision)
    }

    /// Authorizes `Agent::Action::"ReadFile"` or `Agent::Action::"WriteFile"`.
    #[allow(clippy::too_many_arguments)]
    pub fn check_file_access(
        &self,
        scope: &AgentGuardScope,
        resource_tenant_id: &str,
        resource_workspace_id: &str,
        path: &str,
        denied_paths: &[String],
        write: bool,
        requires_approval: bool,
        human_approved: bool,
    ) -> Result<PolicyDecision> {
        let principal = scope.to_principal()?;
        let workspace = AgentWorkspace::new(resource_workspace_id, resource_tenant_id)
            .map_err(|e| SwarmError::InvalidRequest(format!("invalid workspace: {e}")))?
            .with_denied_paths(denied_paths.iter().cloned());
        let decision = self
            .engine
            .authorize_file_access(
                &principal,
                &workspace,
                write,
                path,
                AgentActionContext { requires_approval, human_approved },
            )
            .map_err(|e| SwarmError::Sandbox(format!("omni-policy file error: {e}")))?;
        enforce_sandbox_decision("path", path, decision)
    }

    /// Authorizes `Agent::Action::"AccessSecret"`.
    #[allow(clippy::too_many_arguments)]
    pub fn check_secret_access(
        &self,
        scope: &AgentGuardScope,
        resource_tenant_id: &str,
        resource_workspace_id: &str,
        secret_name: &str,
        denied: bool,
        requires_approval: bool,
        human_approved: bool,
    ) -> Result<PolicyDecision> {
        let principal = scope.to_principal()?;
        let secret = AgentSecret::new(secret_name, resource_tenant_id, resource_workspace_id, secret_name)
            .map_err(|e| SwarmError::InvalidRequest(format!("invalid secret name: {e}")))?
            .with_denied(denied)
            .with_requires_approval(requires_approval);
        let decision = self
            .engine
            .authorize_access_secret(&principal, &secret, AgentActionContext { requires_approval, human_approved })
            .map_err(|e| SwarmError::Sandbox(format!("omni-policy secret error: {e}")))?;
        enforce_sandbox_decision("secret", secret_name, decision)
    }

    /// Authorizes `Agent::Action::"DelegateSubagent"` ensuring depth stays within bounds.
    #[allow(clippy::too_many_arguments)]
    pub fn check_delegation(
        &self,
        scope: &AgentGuardScope,
        session_id: &str,
        resource_tenant_id: &str,
        resource_workspace_id: &str,
        session_depth: i64,
        session_max_depth: i64,
        next_depth: i64,
    ) -> Result<PolicyDecision> {
        if session_depth < 0 || session_max_depth < 0 || next_depth <= session_depth || next_depth > session_max_depth {
            return Err(SwarmError::Sandbox("delegation depth out of bounds".into()));
        }
        let principal = scope.to_principal()?;
        let session =
            AgentSession::new(session_id, resource_tenant_id, resource_workspace_id, session_depth, session_max_depth)
                .map_err(|e| SwarmError::InvalidRequest(format!("invalid session: {e}")))?;
        let decision = self
            .engine
            .authorize_delegate_subagent(&principal, &session, next_depth, AgentActionContext::default())
            .map_err(|e| SwarmError::Sandbox(format!("omni-policy delegation error: {e}")))?;
        enforce_sandbox_decision("delegation", session_id, decision)
    }
}

fn default_principal(network_enabled: bool) -> Result<&'static AgentPrincipal> {
    let cell = if network_enabled { &DEFAULT_NET_PRINCIPAL } else { &DEFAULT_PRINCIPAL };
    cell.get_or_init(|| {
        AgentGuardScope { network_enabled, ..AgentGuardScope::default() }.to_principal().map_err(|e| e.to_string())
    })
    .as_ref()
    .map_err(|msg| SwarmError::Sandbox(format!("invalid default Cedar principal: {msg}")))
}

/// Evaluates `Agent::Action::"NetworkEgress"` via the default immutable Cedar guard for an explicit scope.
pub fn check_scoped_egress(
    scope: &AgentGuardScope,
    resource_tenant_id: &str,
    resource_workspace_id: &str,
    normalized_host: &str,
    host_matched_allowlist: bool,
) -> Result<()> {
    let guard = default_guard()?;
    let allow = if host_matched_allowlist { vec![normalized_host.to_owned()] } else { Vec::new() };
    guard.check_egress(scope, resource_tenant_id, resource_workspace_id, normalized_host, &allow, None)?;
    Ok(())
}

/// Evaluates `Agent::Action::"AccessSecret"` via the default immutable Cedar guard for an explicit scope.
pub fn check_scoped_secret(
    scope: &AgentGuardScope,
    resource_tenant_id: &str,
    resource_workspace_id: &str,
    key: &str,
    denied: bool,
) -> bool {
    if denied {
        return false;
    }
    let Ok(guard) = default_guard() else {
        return false;
    };
    guard.check_secret_access(scope, resource_tenant_id, resource_workspace_id, key, false, false, false).is_ok()
}

/// Evaluates `Agent::Action::"NetworkEgress"` via the default immutable Cedar guard after
/// [`crate::EgressPolicy`] domain matching.
pub(crate) fn check_default_egress(normalized_host: &str, host_matched_allowlist: bool) -> Result<()> {
    if !host_matched_allowlist {
        return Err(SwarmError::EgressBlocked(format!("egress to `{normalized_host}` denied (not in allowlist)")));
    }
    let guard = default_guard()?;
    let principal = default_principal(true)?;
    let workspace = AgentWorkspace::new(DEFAULT_WORKSPACE, DEFAULT_TENANT)
        .map_err(|e| SwarmError::EgressBlocked(format!("invalid workspace: {e}")))?
        .with_allowed_egress_hosts([normalized_host.to_owned()]);
    let decision = guard
        .engine
        .authorize_network_egress(principal, &workspace, normalized_host, None, AgentActionContext::default())
        .map_err(|e| SwarmError::EgressBlocked(format!("omni-policy egress error: {e}")))?;
    if decision.is_allowed() {
        Ok(())
    } else {
        Err(SwarmError::EgressBlocked(format!(
            "egress to `{normalized_host}` denied by omni-policy ({})",
            format_denial(&decision)
        )))
    }
}

/// Evaluates `Agent::Action::"AccessSecret"` via the default immutable Cedar guard for env filtering.
pub(crate) fn check_default_secret(key: &str, denied: bool) -> bool {
    if denied {
        return false;
    }
    let (Ok(guard), Ok(principal)) = (default_guard(), default_principal(false)) else {
        return false;
    };
    let Ok(secret) = AgentSecret::new(key, DEFAULT_TENANT, DEFAULT_WORKSPACE, key) else {
        return false;
    };
    guard
        .engine
        .authorize_access_secret(principal, &secret, AgentActionContext::default())
        .is_ok_and(|d| d.is_allowed())
}

/// Evaluates `Agent::Action::"ReadFile"` via the default immutable Cedar guard for mount paths.
pub(crate) fn check_default_mount_path(path: &str) -> Result<()> {
    let guard = default_guard()?;
    let principal = default_principal(false)?;
    let workspace = AgentWorkspace::new(DEFAULT_WORKSPACE, DEFAULT_TENANT)
        .map_err(|e| SwarmError::InvalidRequest(format!("invalid workspace: {e}")))?
        .with_denied_paths(default_denied_vec().iter().cloned());
    let decision = guard
        .engine
        .authorize_file_access(principal, &workspace, false, path, AgentActionContext::default())
        .map_err(|e| SwarmError::InvalidRequest(format!("omni-policy file error: {e}")))?;
    enforce_sandbox_decision("path", path, decision).map_err(|e| SwarmError::InvalidRequest(e.to_string()))?;
    Ok(())
}

/// Validates optional `delegation_depth` / `max_delegation_depth` task metadata fail-closed via
/// `omni-policy` `Agent::Action::"DelegateSubagent"`.
pub fn check_task_delegation_metadata(
    tenant_id: Option<&str>,
    session_id: &str,
    metadata: &std::collections::BTreeMap<String, String>,
) -> Result<()> {
    let raw_depth = metadata.get("delegation_depth");
    let raw_max = metadata.get("max_delegation_depth");
    if raw_depth.is_none() && raw_max.is_none() {
        return Ok(());
    }
    let parse_i64 = |field: &str, raw: Option<&String>| -> Result<i64> {
        let s = raw
            .ok_or_else(|| SwarmError::InvalidRequest(format!("missing `{field}` when delegation metadata is set")))?;
        s.trim().parse::<i64>().map_err(|_| SwarmError::InvalidRequest(format!("invalid integer `{field}`: `{s}`")))
    };
    let depth = parse_i64("delegation_depth", raw_depth)?;
    let max_depth = parse_i64("max_delegation_depth", raw_max)?;
    if depth < 0 || max_depth < 0 {
        return Err(SwarmError::InvalidRequest("delegation depth values must be non-negative".into()));
    }
    let next_depth =
        depth.checked_add(1).ok_or_else(|| SwarmError::InvalidRequest("delegation_depth integer overflow".into()))?;
    let tenant = tenant_id.unwrap_or(DEFAULT_TENANT);
    let guard = default_guard()?;
    let scope = AgentGuardScope {
        tenant_id: tenant.to_owned(),
        workspace_id: DEFAULT_WORKSPACE.to_owned(),
        delegation_depth: depth,
        max_delegation_depth: max_depth,
        ..AgentGuardScope::default()
    };
    guard.check_delegation(&scope, session_id, tenant, DEFAULT_WORKSPACE, depth, max_depth, next_depth)?;
    Ok(())
}

fn enforce_sandbox_decision(kind: &str, target: &str, decision: PolicyDecision) -> Result<PolicyDecision> {
    if decision.is_allowed() {
        return Ok(decision);
    }
    if decision.require_approval {
        return Err(SwarmError::Sandbox(format!(
            "{kind} `{target}` requires human approval: {}",
            decision.approval_reasons.join("; ")
        )));
    }
    Err(SwarmError::Sandbox(format!("{kind} `{target}` denied by omni-policy ({})", format_denial(&decision))))
}

fn format_denial(decision: &PolicyDecision) -> String {
    if !decision.matched_forbids.is_empty() {
        decision.matched_forbids.join(", ")
    } else if !decision.errors.is_empty() {
        decision.errors.join("; ")
    } else {
        "implicit deny".to_owned()
    }
}
