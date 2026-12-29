//! Orchestrator configuration.

use crate::lifecycle::DEFAULT_MIN_RETRY_COOLDOWN_MS;
use crate::retry::TaskRetryPolicy;
use agent_swarm_core::{
    DEFAULT_MAX_NESTED_SPAWN_DEPTH, HarnessKind, McpServerSpec, PayerMode, PermissionMode, Result, SandboxTier,
    SwarmError, WorktreeBatchConfig,
};
use agent_swarm_sandbox::{Cidr, ProviderRoute, TierPolicy};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;

/// Embedded Sentinel egress proxy settings for [`SwarmOrchestrator`](crate::SwarmOrchestrator).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OrchestratorSentinelConfig {
    /// Bind an embedded `SentinelProxy`, route sandboxes through `ProxyOnly`,
    /// and substitute surrogate tokens for scoped auth-pool secrets.
    pub enabled: bool,
    /// Listen address (`127.0.0.1:0` picks an ephemeral loopback port).
    pub listen: SocketAddr,
    /// Optional proxy URL advertised to spawned sandboxes (e.g.
    /// `http://agent-swarmd:3128` when `listen` is `0.0.0.0:3128` inside a
    /// container network); defaults to `http://<bound-addr>`.
    #[serde(default)]
    pub advertise_url: Option<String>,
    /// Optional egress host allowlist.
    pub allowed_hosts: Option<Vec<String>>,
    /// Hosts restricted to read-only HTTP methods (`GET`, `HEAD`, `OPTIONS`).
    #[serde(default)]
    pub read_only_hosts: Vec<String>,
    /// Domains blocked by the proxy; `None` uses [`SentinelConfig::default`](agent_swarm_sandbox::SentinelConfig::default) blocked domains.
    pub blocked_domains: Option<Vec<String>>,
    /// Private CIDRs exempt from private-IP blocking (tests only; never deserialized from JSON).
    #[serde(skip_deserializing)]
    pub allow_private_for_tests: Vec<Cidr>,
    /// Mapping of auth-slot env variable name (e.g. `OPENAI_API_KEY`) to
    /// allowed upstream host domain suffixes for surrogate token swapping.
    pub surrogate_hosts: BTreeMap<String, Vec<String>>,
    /// Register built-in per-provider loopback reverse-proxy routes
    /// (`/openai`, `/anthropic`, `/gemini`) on the embedded Sentinel proxy.
    #[serde(default)]
    pub enable_default_provider_routes: bool,
    /// Additional (or overriding) per-provider loopback reverse-proxy routes
    /// forwarded to [`SentinelConfig::provider_routes`](agent_swarm_sandbox::SentinelConfig::provider_routes).
    #[serde(default)]
    pub provider_routes: Vec<ProviderRoute>,
    /// Additional DER-encoded CA root certificates trusted for upstream TLS
    /// connections on `provider_routes` (tests/enterprise CAs; never deserialized from JSON).
    #[serde(default, skip_serializing, skip_deserializing)]
    pub custom_root_certs_der: Vec<Vec<u8>>,
}

impl Default for OrchestratorSentinelConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            advertise_url: None,
            allowed_hosts: None,
            read_only_hosts: Vec::new(),
            blocked_domains: None,
            allow_private_for_tests: Vec::new(),
            surrogate_hosts: BTreeMap::new(),
            enable_default_provider_routes: false,
            provider_routes: Vec::new(),
            custom_root_certs_der: Vec::new(),
        }
    }
}

/// Warm pool sizing for one `(harness, tier)` pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarmPoolSpec {
    /// Harness served by the slots.
    pub harness: HarnessKind,
    /// Tier of the slots.
    pub tier: SandboxTier,
    /// Slots kept warm (pre-created sandboxes) at all times.
    pub min_warm: usize,
    /// Hard ceiling of non-dedicated slots.
    pub max_slots: usize,
}

/// Orchestrator tunables.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OrchestratorConfig {
    /// Warm pool specs.
    pub warm_pools: Vec<WarmPoolSpec>,
    /// Ceiling of non-dedicated slots for harnesses without a spec.
    pub default_max_slots: usize,
    /// Maximum queued (not yet running) tasks before `QUEUE_FULL`.
    pub queue_capacity: usize,
    /// Maximum queued tasks permitted simultaneously per tenant (clamped to `1..=queue_capacity`).
    #[serde(default = "default_max_queue_per_tenant")]
    pub max_queue_per_tenant: usize,
    /// Maximum concurrently running tasks.
    pub max_concurrent: usize,
    /// Fail-closed tier policy.
    pub tier_policy: TierPolicy,
    /// Replay ring per session supervisor.
    pub replay_capacity: usize,
    /// Events retained per task for SSE replay.
    pub task_event_capacity: usize,
    /// Maximum serialized byte budget of retained replay events per task.
    #[serde(default = "default_max_event_bytes")]
    pub max_event_bytes: usize,
    /// Global byte budget of retained replay events across finished tasks.
    #[serde(default = "default_max_total_retained_event_bytes")]
    pub max_total_retained_event_bytes: usize,
    /// Finished tasks retained for status queries.
    pub finished_task_retention: usize,
    /// Capsules retained for `ImportCapsuleToFresh` recovery.
    pub capsule_retention: usize,
    /// Maximum approximate byte size of a single stored session capsule.
    #[serde(default = "default_max_capsule_bytes")]
    pub max_capsule_bytes: usize,
    /// Default task timeout.
    pub default_task_timeout_ms: u64,
    /// Hard upper bound enforced on caller-supplied `TaskRequest::timeout_ms`.
    #[serde(default = "default_max_task_timeout_ms")]
    pub max_task_timeout_ms: u64,
    /// Default budget reservation per task (micro-USD) when the task sets none.
    pub default_reservation_micro_usd: u64,
    /// Minimum reservation per billed task (micro-USD, clamped to at least 1).
    #[serde(default = "default_min_reservation_micro_usd")]
    pub min_reservation_micro_usd: u64,
    /// Operator-configured payer mode applied when no `auth_pool` slot is leased.
    #[serde(default)]
    pub default_payer: PayerMode,
    /// Whether unpooled requests may honor caller-supplied `TaskRequest::payer` (default `false`, fail-closed).
    #[serde(default)]
    pub allow_caller_payer: bool,
    /// Maximum number of distinct unbudgeted `(tenant, payer)` scopes recorded in `UsageLedger`.
    #[serde(default = "default_max_ledger_scopes")]
    pub max_ledger_scopes: usize,
    /// Idle sessions older than this are exported + closed by maintenance.
    pub session_idle_ttl_ms: u64,
    /// Minimum cooldown between automatic session failovers (ms).
    #[serde(default = "default_min_recovery_cooldown_ms")]
    pub min_recovery_cooldown_ms: u64,
    /// Auth slot IDs designated as Arena pools (automatic recovery/failover is refused).
    #[serde(default)]
    pub arena_auth_slots: BTreeSet<String>,
    /// Maximum concurrent dedicated sandboxes (`FreshSandbox { teardown_on_complete: false }` / `PerSessionMicroVm`).
    #[serde(default = "default_max_dedicated_sandboxes")]
    pub max_dedicated_sandboxes: usize,
    /// How long a task waits for a free slot before `NO_CAPACITY`.
    pub slot_wait_timeout_ms: u64,
    /// Grace window after sending cooperative cancel before force-closing a wedged session.
    #[serde(default = "default_cancel_grace_ms")]
    pub cancel_grace_ms: u64,
    /// Prefix length used for KV-cache affinity hashing.
    pub kv_prefix_bytes: usize,
    /// Embedded Sentinel egress proxy and surrogate-token injection settings.
    #[serde(default)]
    pub sentinel: OrchestratorSentinelConfig,
    /// Maximum number of concurrent isolated sessions hosted inside a single
    /// shared warm sandbox (`IsolationMode::SharedSandbox`).
    #[serde(default = "default_max_sessions_per_shared_sandbox")]
    pub max_sessions_per_shared_sandbox: usize,
    /// Default MCP servers merged into every spawned session (`Stdio`, `Http`, `Sse`).
    #[serde(default)]
    pub default_mcp_servers: Vec<McpServerSpec>,
    /// Allowed URL prefixes (`scheme://host[:port]/path`) for caller-requested HTTP/SSE MCP servers.
    #[serde(default)]
    pub allowed_mcp_url_prefixes: Vec<String>,
    /// Governance mode applied to ACP permission requests.
    #[serde(default)]
    pub permission_mode: PermissionMode,
    /// Automatically prepend a one-shot runtime permission instruction block to the
    /// first prompt of every restricted session (`ReadOnlyAndMcp`, `WorkdirWriteAndMcp`)
    /// so the agent knows its exact allowed/denied tools, writable `workdir`, read-only
    /// roots, and configured MCP servers upfront. Defaults to `true`.
    #[serde(default = "default_true")]
    pub inject_permission_instructions: bool,
    /// Default additional directories forwarded to ACP `session/new`/`session/load`.
    #[serde(default)]
    pub additional_dirs: Vec<String>,
    /// Bounded automatic retry policy for recoverable task failures.
    #[serde(default)]
    pub task_retry: TaskRetryPolicy,
    /// Optional durable state directory for SQLite WAL databases and atomic `0600` checkpoints.
    #[serde(default)]
    pub state_dir: Option<PathBuf>,
    /// Optional custom Cedar policies layered on top of immutable `omni-policy` agent baseline forbids.
    #[serde(default)]
    pub cedar_custom_policies: Option<String>,
    /// Maximum nested subagent/worker spawn depth (default `4`, hard-capped at `4`).
    #[serde(default = "default_max_nested_spawn_depth")]
    pub max_nested_spawn_depth: u32,
    /// Optional parallel git/jj worktree batch configuration.
    #[serde(default)]
    pub worktree_batch: Option<WorktreeBatchConfig>,
    /// Automatically inject the per-session built-in loopback MCP bridge (`agent_swarm`) into spawned sessions.
    #[serde(default)]
    pub enable_builtin_swarm_mcp: bool,
    /// Route non-preapproved ACP permission requests through the async HITL `PermissionGate`.
    #[serde(default)]
    pub enable_hitl_permissions: bool,
}

fn default_max_nested_spawn_depth() -> u32 {
    DEFAULT_MAX_NESTED_SPAWN_DEPTH
}

fn default_true() -> bool {
    true
}

fn default_max_sessions_per_shared_sandbox() -> usize {
    16
}

fn default_cancel_grace_ms() -> u64 {
    5_000
}

fn default_max_event_bytes() -> usize {
    4 * 1024 * 1024
}

fn default_max_total_retained_event_bytes() -> usize {
    64 * 1024 * 1024
}

fn default_max_capsule_bytes() -> usize {
    512 * 1024
}

fn default_max_queue_per_tenant() -> usize {
    64
}

fn default_min_reservation_micro_usd() -> u64 {
    1
}

fn default_max_ledger_scopes() -> usize {
    1024
}

fn default_min_recovery_cooldown_ms() -> u64 {
    DEFAULT_MIN_RETRY_COOLDOWN_MS
}

fn default_max_task_timeout_ms() -> u64 {
    60 * 60 * 1000
}

fn default_max_dedicated_sandboxes() -> usize {
    16
}

impl Default for OrchestratorConfig {
    fn default() -> Self {
        Self {
            warm_pools: Vec::new(),
            default_max_slots: 4,
            queue_capacity: 256,
            max_queue_per_tenant: default_max_queue_per_tenant(),
            max_concurrent: 16,
            tier_policy: TierPolicy::default(),
            replay_capacity: agent_swarm_harnesses::DEFAULT_REPLAY_CAPACITY,
            task_event_capacity: 4096,
            max_event_bytes: default_max_event_bytes(),
            max_total_retained_event_bytes: default_max_total_retained_event_bytes(),
            finished_task_retention: 1024,
            capsule_retention: 1024,
            max_capsule_bytes: default_max_capsule_bytes(),
            default_task_timeout_ms: 30 * 60 * 1000,
            max_task_timeout_ms: default_max_task_timeout_ms(),
            default_reservation_micro_usd: 10_000,
            min_reservation_micro_usd: default_min_reservation_micro_usd(),
            default_payer: PayerMode::ManagedApi,
            allow_caller_payer: false,
            max_ledger_scopes: default_max_ledger_scopes(),
            session_idle_ttl_ms: 30 * 60 * 1000,
            min_recovery_cooldown_ms: default_min_recovery_cooldown_ms(),
            arena_auth_slots: BTreeSet::new(),
            max_dedicated_sandboxes: default_max_dedicated_sandboxes(),
            slot_wait_timeout_ms: 30_000,
            cancel_grace_ms: default_cancel_grace_ms(),
            kv_prefix_bytes: 2048,
            sentinel: OrchestratorSentinelConfig::default(),
            max_sessions_per_shared_sandbox: default_max_sessions_per_shared_sandbox(),
            default_mcp_servers: Vec::new(),
            allowed_mcp_url_prefixes: Vec::new(),
            permission_mode: PermissionMode::AllowOnce,
            inject_permission_instructions: true,
            additional_dirs: Vec::new(),
            task_retry: TaskRetryPolicy::default(),
            state_dir: None,
            cedar_custom_policies: None,
            max_nested_spawn_depth: DEFAULT_MAX_NESTED_SPAWN_DEPTH,
            worktree_batch: None,
            enable_builtin_swarm_mcp: false,
            enable_hitl_permissions: false,
        }
    }
}

impl OrchestratorConfig {
    /// Validate invariants that cannot be enforced by serde alone.
    pub fn validate(&self) -> Result<()> {
        let mut seen = BTreeSet::new();
        for spec in &self.warm_pools {
            let key = spec.harness.as_wire();
            if !seen.insert(key.clone()) {
                return Err(SwarmError::InvalidRequest(format!("duplicate warm_pools entry for harness `{key}`")));
            }
        }
        Ok(())
    }

    /// Warm spec for a harness, if any.
    pub fn spec_for(&self, harness: &HarnessKind) -> Option<&WarmPoolSpec> {
        self.warm_pools.iter().find(|s| &s.harness == harness)
    }

    /// Maximum non-dedicated slots for a harness (clamped to at least 1).
    pub fn max_slots_for(&self, harness: &HarnessKind) -> usize {
        self.spec_for(harness).map_or_else(|| self.default_max_slots.max(1), |s| s.max_slots.max(s.min_warm).max(1))
    }
}
