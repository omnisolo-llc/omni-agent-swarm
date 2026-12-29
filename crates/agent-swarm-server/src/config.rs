//! `agent-swarmd` JSON configuration.

use agent_swarm_core::{McpServerSpec, PayerMode, PermissionMode, Result, SwarmError, WorktreeBatchConfig};
use agent_swarm_harnesses::custom::{CustomCliConfig, CustomCliDriver};
use agent_swarm_harnesses::{
    AcpV1Config, AcpV1Driver, ClaudeCodeConfig, ClaudeCodeDriver, CodexConfig, CodexDriver, DirectApiConfig,
    DirectApiDriver, GooseConfig, GooseDriver, HarnessRegistry, OpenCodeDriver,
};
use agent_swarm_orchestrator::{
    BurstPolicy, ElasticBurstController, OrchestratorConfig, OrchestratorModeConfig, OrchestratorSentinelConfig,
    RemoteSwarmBurstTarget, SwarmOrchestrator, TaskRetryPolicy, TieredTaskDispatcher, WarmPoolSpec,
};
use agent_swarm_quota::{AuthPool, AuthSlot, BudgetScope, ModelCatalog, PlanQuotaBucket, PoolStrategy, UsageLedger};
use agent_swarm_sandbox::{
    DockerConfig, DockerProvider, K8sAgentSandboxProvider, K8sConfig, LocalProcessConfig, LocalProcessProvider,
    MicroVmConfig, MicroVmProvider, TierPolicy,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

/// One harness entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HarnessEntry {
    /// Built-in deterministic mock agent (`custom:<name>`), for smoke tests.
    Mock {
        /// Name.
        name: String,
    },
    /// Operator-defined custom CLI.
    Custom(CustomCliConfig),
    /// Generic ACP v1 agent.
    AcpV1 {
        /// Program.
        program: String,
        /// Arguments.
        #[serde(default)]
        args: Vec<String>,
        /// Extra workspace directories passed in ACP `session/new`/`session/load`.
        #[serde(default)]
        additional_dirs: Vec<String>,
        /// Explicit subdirectories (or canonical paths) the ACP `fs/read_text_file` bridge may read outside workspace.
        #[serde(default)]
        allowed_read_subpaths: Vec<String>,
    },
    /// Codex CLI.
    Codex {
        /// Program (default `codex`).
        #[serde(default)]
        program: Option<String>,
        /// Extra `exec` options forwarded to the Codex CLI driver.
        #[serde(default)]
        extra_args: Vec<String>,
    },
    /// Claude Code CLI (BYOK).
    ClaudeCode {
        /// Program (default `claude`).
        #[serde(default)]
        program: Option<String>,
    },
    /// OpenCode CLI (ACP mode).
    OpenCode {
        /// Program (default `opencode`).
        #[serde(default)]
        program: Option<String>,
    },
    /// Goose CLI (ACP mode, `goose acp`).
    Goose {
        /// Program (default `goose`).
        #[serde(default)]
        program: Option<String>,
        /// Optional default `GOOSE_PROVIDER` injected when absent from session env.
        #[serde(default)]
        default_provider: Option<String>,
        /// Optional default `GOOSE_MODEL` injected when absent from session env/model.
        #[serde(default)]
        default_model: Option<String>,
        /// Extra workspace directories passed in ACP `session/new`/`session/load`.
        #[serde(default)]
        additional_dirs: Vec<String>,
        /// Explicit subdirectories (or canonical paths) the ACP `fs/read_text_file` bridge may read outside workspace.
        #[serde(default)]
        allowed_read_subpaths: Vec<String>,
    },
    /// Direct OpenAI-compatible HTTP API (`/v1/responses` & `/v1/chat/completions`).
    DirectApi(Box<DirectApiConfig>),
}

/// Pool strategy selector.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum StrategyEntry {
    /// Exhaust-first with switchover threshold.
    ExhaustFirst {
        /// Switch at this used percentage.
        switch_at_pct: f64,
    },
    /// Most remaining quota first.
    MaxQuota,
    /// Round robin.
    RoundRobin,
    /// Prefer slots whose reset is imminent.
    PreResetBurst {
        /// Burst window.
        burst_window_ms: u64,
    },
}

impl From<StrategyEntry> for PoolStrategy {
    fn from(s: StrategyEntry) -> Self {
        match s {
            StrategyEntry::ExhaustFirst { switch_at_pct } => PoolStrategy::ExhaustFirst { switch_at_pct },
            StrategyEntry::MaxQuota => PoolStrategy::MaxQuota,
            StrategyEntry::RoundRobin => PoolStrategy::RoundRobin,
            StrategyEntry::PreResetBurst { burst_window_ms } => PoolStrategy::PreResetBurst { burst_window_ms },
        }
    }
}

/// Credential slot; secret values are read from the daemon environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthSlotEntry {
    /// Slot id.
    pub id: String,
    /// Provider (harness wire name, e.g. `codex`).
    pub provider: String,
    /// Account label.
    #[serde(default)]
    pub account: String,
    /// Payer mode.
    #[serde(default)]
    pub payer: PayerMode,
    /// Agent env var -> daemon env var holding the secret.
    #[serde(default)]
    pub env_from: BTreeMap<String, String>,
    /// Non-secret static per-slot env vars (e.g. an isolated profile dir path).
    /// Merged before `env_from` so daemon secrets always win.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Weight.
    #[serde(default = "one")]
    pub weight: u32,
}

fn one() -> u32 {
    1
}

/// Budget entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetEntry {
    /// Tenant.
    pub tenant: String,
    /// Payer mode.
    pub payer: PayerMode,
    /// Budget in micro-USD.
    pub micro_usd: u64,
}

/// Model tiering (`L1`..`L4`), Orchestrator Mode, and multi-plan bucket config.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelTieringConfig {
    /// Intelligence-indexed model catalog (defaults to an empty catalog until configured).
    #[serde(default)]
    pub catalog: ModelCatalog,
    /// Role-to-tier orchestrator mode rules and reset scheduler settings.
    #[serde(default)]
    pub orchestrator_mode: OrchestratorModeConfig,
    /// Initial subscription / API plan quota buckets.
    #[serde(default)]
    pub plan_buckets: Vec<PlanQuotaBucket>,
}

/// Elastic burst & multi-node federation configuration exposed in [`DaemonConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BurstDaemonConfig {
    /// Thresholds controlling local vs. remote offload and backpressure.
    #[serde(default)]
    pub policy: BurstPolicy,
    /// Optional remote `agent-swarmd` endpoint URL for overflow dispatches.
    #[serde(default)]
    pub target_endpoint: Option<String>,
    /// Optional daemon environment variable holding the remote bearer token.
    #[serde(default)]
    pub target_token_env: Option<String>,
    /// Allow public internet endpoints (default `false`, fail-closed SSRF guard).
    #[serde(default)]
    pub allow_public_hosts: bool,
}

/// Whole daemon configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonConfig {
    /// State directory (sandbox roots live below it).
    #[serde(default)]
    pub state_dir: Option<PathBuf>,
    /// Wrap local sandboxes in bubblewrap.
    #[serde(default)]
    pub bwrap: bool,
    /// Harnesses.
    #[serde(default = "default_harnesses")]
    pub harnesses: Vec<HarnessEntry>,
    /// Warm pools.
    #[serde(default)]
    pub warm_pools: Vec<WarmPoolSpec>,
    /// Credential pool strategy.
    #[serde(default)]
    pub strategy: Option<StrategyEntry>,
    /// Credential slots.
    #[serde(default)]
    pub auth_slots: Vec<AuthSlotEntry>,
    /// Budgets.
    #[serde(default)]
    pub budgets: Vec<BudgetEntry>,
    /// Max concurrent tasks.
    #[serde(default)]
    pub max_concurrent: Option<usize>,
    /// Queue capacity.
    #[serde(default)]
    pub queue_capacity: Option<usize>,
    /// Default maximum pooled slots for harnesses without an explicit warm-pool spec.
    #[serde(default)]
    pub default_max_slots: Option<usize>,
    /// Idle TTL (ms) before unused sessions and excess exclusive idle slots are reclaimed.
    #[serde(default)]
    pub session_idle_ttl_ms: Option<u64>,
    /// Maximum concurrent dedicated sandboxes (`FreshSandbox { teardown_on_complete: false }` / `PerSessionMicroVm`).
    #[serde(default)]
    pub max_dedicated_sandboxes: Option<usize>,
    /// Maximum time (ms) a task waits for a free sandbox slot before returning `NO_CAPACITY`.
    #[serde(default)]
    pub slot_wait_timeout_ms: Option<u64>,
    /// Default per-task timeout (ms) when `TaskRequest::timeout_ms` is omitted.
    #[serde(default)]
    pub default_task_timeout_ms: Option<u64>,
    /// Maximum per-task timeout (ms) clamping caller-supplied `TaskRequest::timeout_ms`.
    #[serde(default)]
    pub max_task_timeout_ms: Option<u64>,
    /// Maximum replay events retained per task.
    #[serde(default)]
    pub task_event_capacity: Option<usize>,
    /// Maximum serialized byte budget of retained replay events per task.
    #[serde(default)]
    pub max_event_bytes: Option<usize>,
    /// Maximum finished tasks retained in memory for status queries.
    #[serde(default)]
    pub finished_task_retention: Option<usize>,
    /// Maximum session capsules retained in memory for recovery.
    #[serde(default)]
    pub capsule_retention: Option<usize>,
    /// Embedded Sentinel egress proxy and surrogate-token settings.
    #[serde(default)]
    pub sentinel: Option<OrchestratorSentinelConfig>,
    /// Optional Docker / gVisor on-demand container provider.
    #[serde(default)]
    pub docker: Option<DockerConfig>,
    /// Optional Kubernetes / k3s on-demand sandbox provider.
    #[serde(default)]
    pub k8s: Option<K8sConfig>,
    /// Optional host MicroVM provider (Boxlite / Firecracker).
    #[serde(default)]
    pub microvm: Option<MicroVmConfig>,
    /// Optional fail-closed tier policy override.
    #[serde(default)]
    pub tier_policy: Option<TierPolicy>,
    /// Whether to register the local process provider (defaults to `true` when
    /// no remote container/k8s/microvm provider is configured).
    #[serde(default)]
    pub enable_local_provider: Option<bool>,
    /// Maximum concurrent isolated sessions inside one shared warm sandbox.
    #[serde(default)]
    pub max_sessions_per_shared_sandbox: Option<usize>,
    /// Grace window (ms) after sending cooperative cancel before force-closing a wedged session.
    #[serde(default)]
    pub cancel_grace_ms: Option<u64>,
    /// Optional 4-tier model catalog, Orchestrator Mode, and multi-plan quota buckets.
    #[serde(default)]
    pub model_tiering: Option<ModelTieringConfig>,
    /// Default MCP servers injected into sessions.
    #[serde(default)]
    pub default_mcp_servers: Vec<McpServerSpec>,
    /// Allowed URL prefixes for caller-supplied HTTP/SSE MCP servers.
    #[serde(default)]
    pub allowed_mcp_url_prefixes: Vec<String>,
    /// Governance mode applied to ACP permission requests.
    #[serde(default)]
    pub permission_mode: Option<PermissionMode>,
    /// Whether to prepend clear runtime permission instructions on the first prompt
    /// of restricted sessions (`read_only_and_mcp`, `workdir_write_and_mcp`). Defaults to `true`.
    #[serde(default)]
    pub inject_permission_instructions: Option<bool>,
    /// Default additional workspace directories passed to ACP drivers.
    #[serde(default)]
    pub additional_dirs: Vec<String>,
    /// Optional bounded automatic retry policy for recoverable task failures.
    #[serde(default)]
    pub task_retry: Option<TaskRetryPolicy>,
    /// Optional elastic burst / multi-node federation controller configuration.
    #[serde(default)]
    pub burst: Option<BurstDaemonConfig>,
    /// Optional parallel git/jj worktree batch configuration.
    #[serde(default)]
    pub worktree_batch: Option<WorktreeBatchConfig>,
    /// Optional custom Cedar policies layered on top of immutable baseline forbids.
    #[serde(default)]
    pub cedar_custom_policies: Option<String>,
    /// Automatically inject the per-session built-in loopback MCP bridge into sessions.
    #[serde(default)]
    pub enable_builtin_swarm_mcp: Option<bool>,
    /// Route non-preapproved ACP permission requests through async HITL `PermissionGate`.
    #[serde(default)]
    pub enable_hitl_permissions: Option<bool>,
}

fn default_harnesses() -> Vec<HarnessEntry> {
    vec![HarnessEntry::Mock { name: "echo".into() }]
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            state_dir: None,
            bwrap: false,
            harnesses: default_harnesses(),
            warm_pools: Vec::new(),
            strategy: None,
            auth_slots: Vec::new(),
            budgets: Vec::new(),
            max_concurrent: None,
            queue_capacity: None,
            default_max_slots: None,
            session_idle_ttl_ms: None,
            max_dedicated_sandboxes: None,
            slot_wait_timeout_ms: None,
            default_task_timeout_ms: None,
            max_task_timeout_ms: None,
            task_event_capacity: None,
            max_event_bytes: None,
            finished_task_retention: None,
            capsule_retention: None,
            sentinel: None,
            docker: None,
            k8s: None,
            microvm: None,
            tier_policy: None,
            enable_local_provider: None,
            max_sessions_per_shared_sandbox: None,
            cancel_grace_ms: None,
            model_tiering: None,
            default_mcp_servers: Vec::new(),
            allowed_mcp_url_prefixes: Vec::new(),
            permission_mode: None,
            inject_permission_instructions: None,
            additional_dirs: Vec::new(),
            task_retry: None,
            burst: None,
            worktree_batch: None,
            cedar_custom_policies: None,
            enable_builtin_swarm_mcp: None,
            enable_hitl_permissions: None,
        }
    }
}

/// Default state directory: `$XDG_STATE_HOME/agent-swarm` or `~/.local/state/agent-swarm`.
pub fn default_state_dir() -> PathBuf {
    if let Some(x) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(x).join("agent-swarm");
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(home).join(".local/state/agent-swarm");
    }
    PathBuf::from("./.agent-swarm-state")
}

impl DaemonConfig {
    /// Build the harness registry (writes the mock agent script when needed).
    pub fn registry(&self, state_dir: &std::path::Path) -> Result<HarnessRegistry> {
        let mut reg = HarnessRegistry::new();
        for entry in &self.harnesses {
            match entry {
                HarnessEntry::Mock { name } => {
                    let dir = state_dir.join("bin");
                    std::fs::create_dir_all(&dir)?;
                    let script = CustomCliDriver::write_mock_script(&dir)?;
                    reg.register(Arc::new(CustomCliDriver::mock_agent(name.clone(), script)));
                }
                HarnessEntry::Custom(cfg) => {
                    reg.register(Arc::new(CustomCliDriver::new(cfg.clone())));
                }
                other => crate::config::register_cli_driver(&mut reg, other)?,
            }
        }
        Ok(reg)
    }

    /// Build the credential pool, resolving secrets from the daemon environment.
    pub fn auth_pool(&self) -> Result<AuthPool> {
        let mut slots = Vec::new();
        for s in &self.auth_slots {
            let mut env = BTreeMap::new();
            for (agent_var, daemon_var) in &s.env_from {
                let value = std::env::var(daemon_var).map_err(|_| {
                    SwarmError::InvalidRequest(format!("auth slot `{}`: env var `{daemon_var}` is not set", s.id))
                })?;
                env.insert(agent_var.clone(), value);
            }
            slots.push(AuthSlot {
                id: s.id.clone(),
                provider: s.provider.clone(),
                account: s.account.clone(),
                payer: s.payer,
                env,
                config_env: s.env.clone(),
                weight: s.weight,
            });
        }
        Ok(AuthPool::new(self.strategy.map(Into::into).unwrap_or_default(), slots))
    }

    /// Build the orchestrator with all configured sandbox providers.
    pub async fn build(&self) -> Result<Arc<SwarmOrchestrator>> {
        let state_dir = self.state_dir.clone().unwrap_or_else(default_state_dir);
        agent_swarm_sandbox::create_dir_mode_0700(&state_dir)?;
        let ledger = UsageLedger::new();
        for b in &self.budgets {
            ledger.set_budget(BudgetScope { tenant: b.tenant.clone(), payer: b.payer }, b.micro_usd);
        }
        let mut cfg = OrchestratorConfig { warm_pools: self.warm_pools.clone(), ..OrchestratorConfig::default() };
        if let Some(n) = self.max_concurrent {
            cfg.max_concurrent = n;
        }
        if let Some(n) = self.queue_capacity {
            cfg.queue_capacity = n;
        }
        if let Some(n) = self.default_max_slots {
            cfg.default_max_slots = n;
        }
        if let Some(ms) = self.session_idle_ttl_ms {
            cfg.session_idle_ttl_ms = ms;
        }
        if let Some(n) = self.max_dedicated_sandboxes {
            cfg.max_dedicated_sandboxes = n;
        }
        if let Some(ms) = self.slot_wait_timeout_ms {
            cfg.slot_wait_timeout_ms = ms;
        }
        if let Some(ms) = self.max_task_timeout_ms {
            cfg.max_task_timeout_ms = ms.max(1);
        }
        if let Some(ms) = self.default_task_timeout_ms {
            cfg.default_task_timeout_ms = ms.max(1).min(cfg.max_task_timeout_ms);
        } else {
            cfg.default_task_timeout_ms = cfg.default_task_timeout_ms.min(cfg.max_task_timeout_ms);
        }
        if let Some(n) = self.task_event_capacity {
            cfg.task_event_capacity = n;
        }
        if let Some(n) = self.max_event_bytes {
            cfg.max_event_bytes = n;
        }
        if let Some(n) = self.finished_task_retention {
            cfg.finished_task_retention = n;
        }
        if let Some(n) = self.capsule_retention {
            cfg.capsule_retention = n;
        }
        if let Some(sentinel) = &self.sentinel {
            cfg.sentinel = sentinel.clone();
        }
        if let Some(tp) = self.tier_policy {
            cfg.tier_policy = tp;
        }
        if let Some(max_shared) = self.max_sessions_per_shared_sandbox {
            cfg.max_sessions_per_shared_sandbox = max_shared;
        }
        if let Some(grace_ms) = self.cancel_grace_ms {
            cfg.cancel_grace_ms = grace_ms;
        }
        cfg.default_mcp_servers = self.default_mcp_servers.clone();
        cfg.allowed_mcp_url_prefixes = self.allowed_mcp_url_prefixes.clone();
        if let Some(mode) = self.permission_mode {
            cfg.permission_mode = mode;
        }
        if let Some(inject) = self.inject_permission_instructions {
            cfg.inject_permission_instructions = inject;
        }
        cfg.additional_dirs = self.additional_dirs.clone();
        if let Some(retry) = self.task_retry {
            cfg.task_retry = retry;
        }
        cfg.state_dir = Some(state_dir.clone());
        cfg.worktree_batch = self.worktree_batch.clone();
        cfg.cedar_custom_policies = self.cedar_custom_policies.clone();
        if let Some(enable_mcp) = self.enable_builtin_swarm_mcp {
            cfg.enable_builtin_swarm_mcp = enable_mcp;
        }
        if let Some(enable_hitl) = self.enable_hitl_permissions {
            cfg.enable_hitl_permissions = enable_hitl;
        }
        let mut builder = SwarmOrchestrator::builder()
            .registry(self.registry(&state_dir)?)
            .auth_pool(Arc::new(self.auth_pool()?))
            .ledger(Arc::new(ledger))
            .config(cfg);
        if let Some(burst_cfg) = &self.burst {
            let target = match burst_cfg.target_endpoint.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(endpoint) => {
                    let mut ccfg = agent_swarm_client::SwarmClientConfig::new(endpoint);
                    ccfg.allow_public_hosts = burst_cfg.allow_public_hosts;
                    if let Some(ref env_var) = burst_cfg.target_token_env {
                        let tok = std::env::var(env_var).map_err(|_| {
                            SwarmError::InvalidRequest(format!("burst target_token_env `{env_var}` is not set"))
                        })?;
                        ccfg = ccfg.with_bearer_token(tok);
                    }
                    let remote = RemoteSwarmBurstTarget::new(ccfg)?.with_wait_timeout(
                        std::time::Duration::from_millis(burst_cfg.policy.remote_timeout_ms.max(50)),
                    );
                    Some(Arc::new(remote) as Arc<dyn agent_swarm_orchestrator::BurstTarget>)
                }
                None => None,
            };
            builder = builder.burst_controller(Arc::new(ElasticBurstController::new(burst_cfg.policy.clone(), target)));
        }
        if let Some(mt) = &self.model_tiering {
            builder = builder.tiered_dispatcher(Arc::new(TieredTaskDispatcher::new(
                mt.catalog.clone(),
                mt.orchestrator_mode.clone(),
                mt.plan_buckets.clone(),
            )));
        }

        let has_remote = self.docker.is_some() || self.k8s.is_some() || self.microvm.is_some();
        if self.enable_local_provider.unwrap_or(!has_remote) {
            let local =
                LocalProcessProvider::new(LocalProcessConfig::new(state_dir.join("sandboxes")).with_bwrap(self.bwrap))?;
            builder = builder.provider(Arc::new(local));
        }
        if let Some(docker) = &self.docker {
            builder = builder.provider(Arc::new(DockerProvider::new(docker.clone())));
        }
        if let Some(k8s) = &self.k8s {
            builder = builder.provider(Arc::new(K8sAgentSandboxProvider::new(k8s.clone())));
        }
        if let Some(microvm) = &self.microvm {
            builder = builder.provider(Arc::new(MicroVmProvider::new(microvm.clone())?));
        }
        let orch = builder.build()?;
        let _ = orch.run_maintenance().await?;
        Ok(orch)
    }
}

/// Register a real CLI harness driver (binaries are operator-supplied, never bundled).
pub fn register_cli_driver(reg: &mut HarnessRegistry, entry: &HarnessEntry) -> Result<()> {
    match entry {
        HarnessEntry::AcpV1 { program, args, additional_dirs, allowed_read_subpaths } => {
            let mut acp_cfg = AcpV1Config::new(program.clone(), args.clone());
            acp_cfg.additional_dirs = additional_dirs.clone();
            acp_cfg.allowed_read_subpaths = allowed_read_subpaths.clone();
            reg.register(Arc::new(AcpV1Driver::new(acp_cfg)));
        }
        HarnessEntry::Codex { program, extra_args } => {
            let mut cfg = program.as_ref().map_or_else(CodexConfig::default, |p| CodexConfig::new(p.clone()));
            if !extra_args.is_empty() {
                cfg = cfg.with_extra_args(extra_args.iter().cloned());
            }
            reg.register(Arc::new(CodexDriver::new(cfg)));
        }
        HarnessEntry::ClaudeCode { program } => {
            let cfg = program.as_ref().map_or_else(ClaudeCodeConfig::default, |p| ClaudeCodeConfig::new(p.clone()));
            reg.register(Arc::new(ClaudeCodeDriver::new(cfg)));
        }
        HarnessEntry::OpenCode { program } => {
            let driver = match program {
                Some(p) => OpenCodeDriver::with_config(AcpV1Config::new(p.clone(), vec!["acp".to_owned()])),
                None => OpenCodeDriver::new(),
            };
            reg.register(Arc::new(driver));
        }
        HarnessEntry::Goose { program, default_provider, default_model, additional_dirs, allowed_read_subpaths } => {
            let mut acp_cfg = match program {
                Some(p) => AcpV1Config::new(p.clone(), vec!["acp".to_owned()]).with_name("goose"),
                None => GooseDriver::default_config(),
            };
            acp_cfg.additional_dirs = additional_dirs.clone();
            acp_cfg.allowed_read_subpaths = allowed_read_subpaths.clone();
            let mut gcfg = GooseConfig::from_acp(acp_cfg);
            if let Some(provider) = default_provider {
                gcfg = gcfg.with_provider(provider.clone());
            }
            if let Some(model) = default_model {
                gcfg = gcfg.with_model(model.clone());
            }
            reg.register(Arc::new(GooseDriver::with_goose_config(gcfg)));
        }
        HarnessEntry::DirectApi(cfg) => {
            reg.register(Arc::new(DirectApiDriver::new((**cfg).clone())));
        }
        HarnessEntry::Mock { .. } | HarnessEntry::Custom(_) => {
            return Err(SwarmError::InvalidRequest("mock/custom entries are not CLI drivers".into()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_and_full_config() {
        let c: DaemonConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(c.harnesses, default_harnesses());
        assert_eq!(c.cancel_grace_ms, None);
        let full = r#"{
            "harnesses": [{"type":"mock","name":"echo"}],
            "warm_pools": [{"harness":"custom:echo","tier":"local_process","min_warm":1,"max_slots":2}],
            "strategy": {"type":"exhaust_first","switch_at_pct":98.0},
            "auth_slots": [{"id":"a","provider":"codex","env_from":{"OPENAI_API_KEY":"AGENT_SWARM_TEST_UNSET_VAR"}}],
            "budgets": [{"tenant":"t","payer":"managed_api","micro_usd":1000}],
            "cancel_grace_ms": 2500
        }"#;
        let c: DaemonConfig = serde_json::from_str(full).unwrap();
        assert_eq!(c.warm_pools.len(), 1);
        assert_eq!(c.cancel_grace_ms, Some(2500));
        assert!(c.auth_pool().is_err(), "missing secret env var must fail closed");
    }

    #[test]
    fn registers_real_cli_drivers() {
        let c: DaemonConfig = serde_json::from_str(
            r#"{"harnesses":[{"type":"codex"},{"type":"claude_code","program":"/opt/claude"},{"type":"open_code"},{"type":"goose","default_provider":"openai","default_model":"gpt-5"},{"type":"acp_v1","program":"goose","args":["acp"]}]}"#,
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let reg = c.registry(dir.path()).unwrap();
        let kinds = reg.kinds();
        for k in ["codex", "claude_code", "open_code", "goose", "acp_v1"] {
            assert!(kinds.iter().any(|h| h.as_wire() == k), "{k} registered");
        }
        let goose_caps = reg.capabilities(&agent_swarm_core::HarnessKind::Goose).expect("goose capabilities");
        assert!(goose_caps.streaming && goose_caps.native_resume && goose_caps.permission_requests);
    }

    #[test]
    fn parses_shipped_on_demand_config() {
        let raw = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/config.on-demand.json"),
        )
        .expect("deploy/config.on-demand.json exists");
        let c: DaemonConfig = serde_json::from_str(&raw).expect("valid DaemonConfig JSON");
        assert_eq!(c.enable_local_provider, Some(false));
        let sentinel = c.sentinel.expect("sentinel configured");
        assert!(sentinel.enabled);
        assert_eq!(sentinel.advertise_url.as_deref(), Some("http://agent-swarmd:3128"));
        let docker = c.docker.expect("docker configured");
        assert!(docker.deny_host_network);
        assert!(docker.deny_host_bind_mounts);
        assert!(docker.env_policy.ai_keys_only);
        assert_eq!(docker.proxy_network.as_deref(), Some("agent-llm-net"));
    }

    #[test]
    fn parses_auth_slot_non_secret_config_env() {
        let raw = r#"{
            "strategy": { "type": "exhaust_first", "switch_at_pct": 98.0 },
            "harnesses": [{ "type": "acp_v1", "program": "/usr/local/bin/agent", "args": ["acp", "--profile-dir", "${AGENT_PROFILE_DIR}"] }],
            "auth_slots": [
                { "id": "acct-a", "provider": "acp_v1", "account": "acct-a", "env": { "AGENT_PROFILE_DIR": "/var/tmp/slots/acct-a" } },
                { "id": "acct-b", "provider": "acp_v1", "account": "acct-b", "env": { "AGENT_PROFILE_DIR": "/var/tmp/slots/acct-b" } }
            ]
        }"#;
        let cfg: DaemonConfig = serde_json::from_str(raw).expect("valid config with slot env");
        let pool = cfg.auth_pool().expect("non-secret env requires no daemon secret var");
        assert!(pool.secret_values().is_empty(), "non-secret config_env must stay out of secret redaction list");
        let lease = pool.acquire("acp_v1", 1_000).expect("acquire first slot");
        assert_eq!(lease.slot_id, "acct-a");
        assert_eq!(lease.config_env.get("AGENT_PROFILE_DIR").map(String::as_str), Some("/var/tmp/slots/acct-a"));
    }

    #[test]
    fn acp_v1_forwards_allowed_read_subpaths_to_driver_config() {
        let raw = r#"{
            "harnesses": [{
                "type": "acp_v1",
                "program": "/usr/local/bin/agent",
                "args": ["acp"],
                "additional_dirs": ["/srv/extra"],
                "allowed_read_subpaths": [".agents/skills", "/usr/share/doc/manual"]
            }]
        }"#;
        let cfg: DaemonConfig = serde_json::from_str(raw).expect("valid acp_v1 config");
        match &cfg.harnesses[0] {
            HarnessEntry::AcpV1 { allowed_read_subpaths, additional_dirs, .. } => {
                assert_eq!(additional_dirs, &["/srv/extra"]);
                assert_eq!(allowed_read_subpaths, &[".agents/skills", "/usr/share/doc/manual"]);
            }
            other => panic!("unexpected harness entry: {other:?}"),
        }
        let dir = tempfile::tempdir().unwrap();
        let reg = cfg.registry(dir.path()).expect("registry builds with allowed_read_subpaths");
        assert!(reg.kinds().iter().any(|k| k.as_wire() == "acp_v1"));
    }

    #[tokio::test]
    async fn default_daemon_config_starts_with_empty_model_catalog_and_parses_custom_catalog() {
        let dir = tempfile::tempdir().unwrap();
        let def_cfg = DaemonConfig { state_dir: Some(dir.path().to_path_buf()), ..DaemonConfig::default() };
        assert!(def_cfg.model_tiering.is_none());
        let orch = def_cfg.build().await.expect("builds cleanly without model_tiering");
        assert!(orch.tiered_dispatcher().catalog().models.is_empty());
        orch.shutdown(std::time::Duration::from_secs(1)).await;

        let raw = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../deploy/config.tiered-orchestrator.example.json"),
        )
        .expect("deploy/config.tiered-orchestrator.example.json exists");
        let ex: DaemonConfig = serde_json::from_str(&raw).expect("valid tiered DaemonConfig JSON");
        let mt = ex.model_tiering.expect("model_tiering configured");
        assert!(!mt.catalog.models.is_empty());
        assert_eq!(mt.plan_buckets.len(), 4);
    }

    #[test]
    fn codex_entry_forwards_extra_args_without_failing() {
        let raw = r#"{
            "harnesses": [{
                "type": "codex",
                "program": "/usr/local/bin/codex",
                "extra_args": ["-c", "web_search=\"live\""]
            }]
        }"#;
        let cfg: DaemonConfig = serde_json::from_str(raw).expect("valid codex config");
        match &cfg.harnesses[0] {
            HarnessEntry::Codex { program, extra_args } => {
                assert_eq!(program.as_deref(), Some("/usr/local/bin/codex"));
                assert_eq!(extra_args, &["-c", "web_search=\"live\""]);
            }
            other => panic!("unexpected harness entry: {other:?}"),
        }
        let dir = tempfile::tempdir().unwrap();
        let reg = cfg.registry(dir.path()).expect("registry builds with codex extra_args");
        assert!(reg.kinds().iter().any(|k| k.as_wire() == "codex"));
    }

    #[tokio::test]
    async fn daemon_config_parses_and_applies_task_retry_policy() {
        let raw = r#"{
            "task_retry": {
                "max_retries": 3,
                "base_delay_ms": 1500,
                "max_delay_ms": 12000,
                "total_budget_ms": 45000,
                "min_remaining_ms": 20000
            }
        }"#;
        let dir = tempfile::tempdir().unwrap();
        let mut cfg: DaemonConfig = serde_json::from_str(raw).expect("valid task_retry JSON");
        cfg.state_dir = Some(dir.path().to_path_buf());
        let retry = cfg.task_retry.expect("task_retry configured");
        assert_eq!(retry.max_retries, 3);
        assert_eq!(retry.base_delay_ms, 1_500);
        assert_eq!(retry.max_delay_ms, 12_000);
        assert_eq!(retry.total_budget_ms, 45_000);
        assert_eq!(retry.min_remaining_ms, 20_000);
        let orch = cfg.build().await.expect("builds cleanly with task_retry");
        orch.shutdown(std::time::Duration::from_secs(1)).await;
    }

    #[tokio::test]
    async fn daemon_config_parses_workdir_write_and_mcp_permission_mode() {
        let raw = r#"{
            "permission_mode": "workdir_write_and_mcp",
            "additional_dirs": ["/opt/skills"],
            "task_retry": { "max_retries": 2 }
        }"#;
        let dir = tempfile::tempdir().unwrap();
        let mut cfg: DaemonConfig = serde_json::from_str(raw).expect("valid workdir_write_and_mcp JSON");
        cfg.state_dir = Some(dir.path().to_path_buf());
        assert_eq!(cfg.permission_mode, Some(PermissionMode::WorkdirWriteAndMcp));
        assert_eq!(cfg.inject_permission_instructions, None);
        let orch = cfg.build().await.expect("builds cleanly with workdir_write_and_mcp");
        let req = agent_swarm_core::TaskRequest::new(agent_swarm_core::HarnessKind::Custom("echo".into()), "hello")
            .with_policy(agent_swarm_core::SessionPolicy::fresh_session());
        let res = orch.run(req).await.expect("echo task succeeds under workdir_write_and_mcp");
        assert!(
            res.output.contains("[agent-swarm runtime permissions]")
                && res.output.contains("Permission mode: `workdir_write_and_mcp`")
                && res.output.contains("`/opt/skills`")
                && res.output.contains("hello"),
            "expected runtime permission instructions in built daemon output, got:\n{}",
            res.output
        );
        orch.shutdown(std::time::Duration::from_secs(1)).await;

        let raw_opt_out = r#"{
            "permission_mode": "workdir_write_and_mcp",
            "inject_permission_instructions": false
        }"#;
        let dir2 = tempfile::tempdir().unwrap();
        let mut cfg2: DaemonConfig = serde_json::from_str(raw_opt_out).expect("valid opt-out JSON");
        cfg2.state_dir = Some(dir2.path().to_path_buf());
        assert_eq!(cfg2.inject_permission_instructions, Some(false));
        let orch2 = cfg2.build().await.expect("builds cleanly with inject_permission_instructions=false");
        let req2 = agent_swarm_core::TaskRequest::new(agent_swarm_core::HarnessKind::Custom("echo".into()), "hello")
            .with_policy(agent_swarm_core::SessionPolicy::fresh_session());
        let res2 = orch2.run(req2).await.expect("echo task succeeds with opt-out");
        assert!(!res2.output.contains("[agent-swarm runtime permissions]"), "unexpected preamble:\n{}", res2.output);
        orch2.shutdown(std::time::Duration::from_secs(1)).await;
    }

    #[test]
    fn parses_shipped_cloudflare_ai_gateway_example_config() {
        let raw = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../deploy/config.cloudflare-ai-gateway.example.json"),
        )
        .expect("deploy/config.cloudflare-ai-gateway.example.json exists");
        let cfg: DaemonConfig = serde_json::from_str(&raw).expect("valid cloudflare_ai_gateway DaemonConfig JSON");
        assert_eq!(cfg.harnesses.len(), 1);
        match &cfg.harnesses[0] {
            HarnessEntry::DirectApi(d) => {
                let gw = d.cloudflare_ai_gateway.as_ref().expect("cloudflare_ai_gateway configured");
                assert!(gw.enabled);
                assert!(gw.free_tier_first);
                assert_eq!(gw.daily_free_neurons_budget, Some(8_500));
                assert_eq!(gw.cache_ttl_secs, Some(300));
                assert_eq!(gw.free_tier_models, vec!["@cf/meta/llama-3.3-70b-instruct-fp8-fast"]);
            }
            other => panic!("unexpected harness entry: {other:?}"),
        }
        let dir = tempfile::tempdir().unwrap();
        let reg = cfg.registry(dir.path()).expect("registry builds with cloudflare_ai_gateway");
        assert!(reg.kinds().iter().any(|k| k.as_wire() == "direct_api"));
    }
}
