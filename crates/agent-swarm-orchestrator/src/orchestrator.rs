//! The swarm orchestrator: glue between policy routing, warm pool, quota and harnesses.

use crate::burst::{BurstDecision, BurstDispatchOutcome, ElasticBurstController, LocalPressure};
use crate::concurrency::AdaptiveConcurrencyLimiter;
use crate::config::OrchestratorConfig;
use crate::lifecycle::{RecoveryGuardContext, check_recovery_guards};
use crate::mcp_proxy::{McpProxyHub, McpRouteGuard};
use crate::queue::PriorityQueue;
use crate::retry::{RecoverableVerdict, TaskRetryDecision, classify_recoverable_error, task_jitter_seed};
use crate::router::{RouteDecision, SessionLookup, SessionPolicyRouter};
use crate::task::{TaskHandle, TaskRecord, TaskSnapshot};
use crate::tiered_mode::{OrchestratorModeConfig, TieredTaskDispatcher};
use crate::warm_pool::{SlotRecord, SlotSnapshot, SlotState, WarmPoolManager, WorkspaceKey};
use agent_swarm_core::{
    FenceCounter, FenceToken, HarnessKind, IsolationMode, LossReport, MAX_FALLBACK_HARNESSES, McpServerSpec,
    McpTransportSpec, NetworkMode, PayerMode, PermissionInstructionContext, PermissionMode, ProcessSpec, Result,
    SandboxHandle, SandboxSpec, SandboxTier, SessionCapsule, SessionId, SessionPolicy, SlotId, SwarmError, SwarmEvent,
    SwarmEventKind, TaskId, TaskRequest, TaskResult, TaskStatus, WorkspaceIsolation, collect_env_secrets, now_ms,
    validate_and_merge_mcp_servers, validate_identifier, validate_tenant_id,
};
use agent_swarm_harnesses::redact::{scrub_capsule, scrub_error};
use agent_swarm_harnesses::{
    AgentHarnessDriver, AllowReadOnlyAndMcpPolicy, HarnessRegistry, SessionContext, SessionSupervisor, TurnOutcome,
};
use agent_swarm_quota::{
    AuthPool, BudgetScope, KvPrefixRouter, MetricsRegistry, PoolStrategy, QuotaFrame, QuotaFrameParser, Reservation,
    ScopeSnapshot, SlotLease, SlotStatus, UsageLedger, render_prometheus,
};
use agent_swarm_sandbox::{
    EgressPolicy, LeakRedactor, MIN_SECRET_LEN, SandboxProcessWrapper, SandboxProvider, SentinelConfig, SentinelHandle,
    SentinelProxy, SentinelStats, new_surrogate_token,
};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::{Notify, broadcast};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// Pool status view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolStatus {
    /// Slots.
    pub slots: Vec<SlotSnapshot>,
    /// Tasks waiting in the queue.
    pub queue_depth: usize,
    /// Live sessions.
    pub live_sessions: usize,
}

/// Quota status view.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuotaStatusView {
    /// Credential slots.
    pub auth_slots: Vec<SlotStatus>,
    /// Budget ledger.
    pub ledger: Vec<ScopeSnapshot>,
}

/// Result of one maintenance pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceReport {
    /// Sessions whose agent process died.
    pub dead_sessions: usize,
    /// Idle sessions evicted by TTL.
    pub idle_evicted: usize,
    /// Warm slots created.
    pub warmed: usize,
    /// Unhealthy slots destroyed.
    pub unhealthy_slots: usize,
    /// Orphan sandboxes reaped by providers.
    pub orphans_reaped: usize,
}

struct SessionEntry {
    supervisor: Arc<SessionSupervisor>,
    slot_id: SlotId,
    harness: HarnessKind,
    tenant_id: Option<String>,
    fence: FenceToken,
    auth_slot: Option<String>,
    payer: Option<PayerMode>,
    last_used_ms: u64,
    busy: bool,
    shared_session: bool,
    is_arena_pool: bool,
    awaiting_permission: bool,
    awaiting_question_answer: bool,
    _mcp_route_guard: Option<McpRouteGuard>,
}

#[derive(Clone)]
struct StoredCapsule {
    capsule: SessionCapsule,
    tenant_id: Option<String>,
}

type SharedCreateKey = (HarnessKind, SandboxTier, Option<String>, bool, WorkspaceKey);

#[derive(Default)]
struct State {
    pool: WarmPoolManager,
    sessions: HashMap<SessionId, SessionEntry>,
    capsules: HashMap<SessionId, StoredCapsule>,
    capsule_order: VecDeque<SessionId>,
    retired_fences: HashMap<SessionId, FenceToken>,
    retired_fence_order: VecDeque<SessionId>,
    last_recovery_at_ms: HashMap<SessionId, u64>,
    last_recovery_order: VecDeque<SessionId>,
    pending_creates: HashMap<HarnessKind, usize>,
    pending_shared_creates: HashMap<SharedCreateKey, usize>,
    pending_dedicated_creates: usize,
    pending_session_spawns: HashMap<SessionId, Option<String>>,
}

struct QueuedTask {
    req: TaskRequest,
    record: Arc<TaskRecord>,
}

#[derive(Default)]
struct Tasks {
    map: HashMap<TaskId, Arc<TaskRecord>>,
    order: VecDeque<TaskId>,
}

/// Builder for [`SwarmOrchestrator`].
#[derive(Default)]
pub struct SwarmOrchestratorBuilder {
    registry: HarnessRegistry,
    providers: Vec<Arc<dyn SandboxProvider>>,
    auth_pool: Option<Arc<AuthPool>>,
    ledger: Option<Arc<UsageLedger>>,
    tiered_dispatcher: Option<Arc<TieredTaskDispatcher>>,
    burst_controller: Option<Arc<ElasticBurstController>>,
    config: OrchestratorConfig,
}

impl SwarmOrchestratorBuilder {
    /// Harness registry.
    #[must_use]
    pub fn registry(mut self, registry: HarnessRegistry) -> Self {
        self.registry = registry;
        self
    }

    /// Add a sandbox provider.
    #[must_use]
    pub fn provider(mut self, provider: Arc<dyn SandboxProvider>) -> Self {
        self.providers.push(provider);
        self
    }

    /// Credential pool.
    #[must_use]
    pub fn auth_pool(mut self, pool: Arc<AuthPool>) -> Self {
        self.auth_pool = Some(pool);
        self
    }

    /// Usage ledger.
    #[must_use]
    pub fn ledger(mut self, ledger: Arc<UsageLedger>) -> Self {
        self.ledger = Some(ledger);
        self
    }

    /// Tiered model & reset-scheduler dispatcher.
    #[must_use]
    pub fn tiered_dispatcher(mut self, dispatcher: Arc<TieredTaskDispatcher>) -> Self {
        self.tiered_dispatcher = Some(dispatcher);
        self
    }

    /// Optional elastic burst offload controller.
    #[must_use]
    pub fn burst_controller(mut self, controller: Arc<ElasticBurstController>) -> Self {
        self.burst_controller = Some(controller);
        self
    }

    /// Configuration.
    #[must_use]
    pub fn config(mut self, config: OrchestratorConfig) -> Self {
        self.config = config;
        self
    }

    /// Build and start the dispatcher (requires a Tokio runtime).
    pub fn build(self) -> Result<Arc<SwarmOrchestrator>> {
        if self.providers.is_empty() {
            return Err(SwarmError::InvalidRequest("at least one sandbox provider is required".into()));
        }
        let cfg = self.config;
        cfg.validate()?;
        let mut providers = self.providers;
        providers.sort_by_key(|p| p.tier());
        let auth_pool = self.auth_pool.unwrap_or_else(|| Arc::new(AuthPool::new(PoolStrategy::default(), Vec::new())));

        let mut surrogates = HashMap::new();
        let mut sentinel_secrets = Vec::new();
        let mut sentinel_proxy_url = None;
        let sentinel_handle = if cfg.sentinel.enabled {
            let mut scfg = SentinelConfig {
                listen: cfg.sentinel.listen,
                allowed_hosts: cfg.sentinel.allowed_hosts.clone(),
                read_only_hosts: cfg.sentinel.read_only_hosts.clone(),
                allow_private_for_tests: cfg.sentinel.allow_private_for_tests.clone(),
                ..SentinelConfig::default()
            };
            if let Some(blocked) = &cfg.sentinel.blocked_domains {
                scfg.blocked_domains = blocked.clone();
            }
            let allowlisted = scfg.allowed_hosts.as_ref().is_some_and(|h| !h.is_empty());
            for (slot_id, env_key, real_val) in auth_pool.slot_env_entries() {
                if real_val.len() < MIN_SECRET_LEN || real_val.bytes().any(|b| b.is_ascii_control() || b == b' ') {
                    continue;
                }
                let scoped_hosts = cfg.sentinel.surrogate_hosts.get(&env_key).filter(|h| !h.is_empty()).cloned();
                if scoped_hosts.is_none() && !allowlisted {
                    continue;
                }
                let sur = new_surrogate_token();
                surrogates.insert((slot_id, env_key), sur.clone());
                sentinel_secrets.push(sur.clone());
                sentinel_secrets.push(real_val.clone());
                if let Some(hosts) = scoped_hosts {
                    scfg = scfg.with_surrogate(sur, real_val, hosts);
                } else {
                    scfg.surrogates.insert(sur, real_val);
                }
            }
            let handle = SentinelProxy::bind_in_runtime(scfg)?;
            sentinel_proxy_url = Some(
                cfg.sentinel
                    .advertise_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .unwrap_or_else(|| handle.proxy_url()),
            );
            Some(handle)
        } else {
            None
        };

        let mut mcp_policy = EgressPolicy::with_defaults();
        mcp_policy.allowed_hosts = cfg.sentinel.allowed_hosts.clone();
        mcp_policy.read_only_hosts = cfg.sentinel.read_only_hosts.clone();
        if let Some(ref blocked) = cfg.sentinel.blocked_domains {
            mcp_policy.blocked_domains = blocked.clone();
        }
        mcp_policy.allow_private = cfg.sentinel.allow_private_for_tests.clone();

        let expanded_defaults =
            validate_and_merge_mcp_servers(&cfg.default_mcp_servers, &[], &cfg.allowed_mcp_url_prefixes, &|k| {
                std::env::var(k).ok()
            });
        let mut default_mcp_secrets = Vec::new();
        for spec in expanded_defaults.as_deref().unwrap_or(&cfg.default_mcp_servers) {
            default_mcp_secrets.extend(spec.secret_values());
        }

        let initial_secret_version = auth_pool.secret_version();
        let mut initial_secrets = auth_pool.secret_values();
        initial_secrets.extend(sentinel_secrets.iter().cloned());
        initial_secrets.extend(default_mcp_secrets.iter().cloned());
        let initial_redactor = LeakRedactor::new(initial_secrets);
        let mcp_proxy = McpProxyHub::bind_on_with_policy(&tokio::runtime::Handle::current(), mcp_policy)?;
        let ledger = self.ledger.unwrap_or_else(|| Arc::new(UsageLedger::new()));
        let known_ledger_scopes: HashMap<BudgetScope, ()> =
            ledger.snapshot().into_iter().map(|s| (s.scope, ())).collect();

        let orch = Arc::new(SwarmOrchestrator {
            kv: KvPrefixRouter::new(cfg.kv_prefix_bytes),
            queue: PriorityQueue::new(cfg.queue_capacity).with_per_tenant_capacity(cfg.max_queue_per_tenant),
            limiter: AdaptiveConcurrencyLimiter::new(cfg.max_concurrent.max(1)),
            registry: self.registry,
            providers,
            auth_pool,
            ledger,
            tiered_dispatcher: self.tiered_dispatcher.unwrap_or_else(|| {
                Arc::new(TieredTaskDispatcher::new(
                    agent_swarm_quota::ModelCatalog::default(),
                    OrchestratorModeConfig::default(),
                    Vec::new(),
                ))
            }),
            burst_controller: self.burst_controller,
            metrics: Arc::new(MetricsRegistry::default()),
            state: Arc::new(Mutex::new(State::default())),
            tasks: Mutex::new(Tasks::default()),
            slot_freed: Arc::new(Notify::new()),
            fences: FenceCounter::default(),
            sentinel: Mutex::new(sentinel_handle),
            mcp_proxy,
            surrogates,
            sentinel_proxy_url,
            sentinel_secrets,
            default_mcp_secrets,
            base_redactor: Mutex::new((initial_secret_version, initial_redactor)),
            known_ledger_scopes: Mutex::new(known_ledger_scopes.into_keys().collect()),
            in_flight_cleanups: Mutex::new(Vec::new()),
            in_flight_creates: AtomicUsize::new(0),
            cfg,
        });
        let dispatcher = Arc::clone(&orch);
        tokio::spawn(async move { dispatcher.dispatch_loop().await });
        Ok(orch)
    }
}

/// The swarm orchestrator.
pub struct SwarmOrchestrator {
    cfg: OrchestratorConfig,
    registry: HarnessRegistry,
    providers: Vec<Arc<dyn SandboxProvider>>,
    auth_pool: Arc<AuthPool>,
    ledger: Arc<UsageLedger>,
    tiered_dispatcher: Arc<TieredTaskDispatcher>,
    burst_controller: Option<Arc<ElasticBurstController>>,
    kv: KvPrefixRouter,
    metrics: Arc<MetricsRegistry>,
    state: Arc<Mutex<State>>,
    tasks: Mutex<Tasks>,
    queue: PriorityQueue<QueuedTask>,
    limiter: Arc<AdaptiveConcurrencyLimiter>,
    slot_freed: Arc<Notify>,
    fences: FenceCounter,
    sentinel: Mutex<Option<SentinelHandle>>,
    mcp_proxy: Arc<McpProxyHub>,
    surrogates: HashMap<(String, String), String>,
    sentinel_proxy_url: Option<String>,
    sentinel_secrets: Vec<String>,
    default_mcp_secrets: Vec<String>,
    base_redactor: Mutex<(u64, LeakRedactor)>,
    known_ledger_scopes: Mutex<std::collections::HashSet<BudgetScope>>,
    in_flight_cleanups: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    in_flight_creates: AtomicUsize,
}

impl std::fmt::Debug for SwarmOrchestrator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SwarmOrchestrator")
            .field("harnesses", &self.registry.kinds())
            .field("providers", &self.providers.iter().map(|p| p.name().to_owned()).collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

/// Build the failover routing decision used when a reused session's credential is unavailable.
fn build_failover_route_decision(
    req: &TaskRequest,
    session_id: &SessionId,
    shared_session: bool,
    capsule: Option<SessionCapsule>,
) -> RouteDecision {
    match req.isolation_mode {
        Some(IsolationMode::PerSessionMicroVm) => RouteDecision::Dedicated {
            session_id: session_id.clone(),
            min_tier: req.effective_min_tier(),
            teardown_on_complete: true,
            import: capsule,
        },
        Some(IsolationMode::SharedSandbox) => RouteDecision::Shared {
            session_id: session_id.clone(),
            min_tier: req.effective_min_tier(),
            workspace_mode: WorkspaceIsolation::CleanScratch,
            import: capsule,
        },
        None if shared_session => RouteDecision::Shared {
            session_id: session_id.clone(),
            min_tier: req.effective_min_tier(),
            workspace_mode: WorkspaceIsolation::CleanScratch,
            import: capsule,
        },
        None => RouteDecision::Fresh {
            session_id: session_id.clone(),
            reuse_warm_sandbox: true,
            workspace_mode: WorkspaceIsolation::CleanScratch,
            import: capsule,
        },
    }
}

/// Detect a quota-exhaustion frame in a harness error.
fn quota_frame(err: &SwarmError) -> Option<QuotaFrame> {
    match err {
        SwarmError::QuotaExhausted { retry_after_ms } => Some(QuotaFrame {
            retry_after_ms: retry_after_ms.unwrap_or(60_000),
            reset_at_ms: now_ms().saturating_add(retry_after_ms.unwrap_or(60_000)),
            clamped: false,
            reason: "quota exhausted".into(),
        }),
        SwarmError::Harness(msg) | SwarmError::Protocol(msg) => QuotaFrameParser::parse_text(msg, now_ms()),
        _ => None,
    }
}

/// Errors eligible to advance to the next configured fallback harness in
/// `TaskRequest::fallback_harnesses` (e.g. `acp_v1 -> codex -> direct_api`).
/// Terminal caller/policy/deadline errors never fail over.
fn is_fallback_eligible_error(err: &SwarmError) -> bool {
    matches!(
        err,
        SwarmError::QuotaExhausted { .. }
            | SwarmError::NoCapacity(_)
            | SwarmError::Harness(_)
            | SwarmError::Protocol(_)
            | SwarmError::Io(_)
    )
}

enum SlotPlan {
    Picked { pick: crate::warm_pool::Pick, evicted_entry: Option<(SessionId, Box<SessionEntry>)> },
    Create,
    EvictThenCreate(Option<Box<SlotRecord>>, Vec<(SessionId, SessionEntry)>),
    Wait,
}

enum SharedSlotPlan {
    Picked(SlotId),
    EvictedSession {
        slot_id: SlotId,
        evicted_sid: SessionId,
        evicted_entry: Box<SessionEntry>,
        provider: Arc<dyn SandboxProvider>,
        base_handle: Box<SandboxHandle>,
    },
    Create,
    EvictThenCreate(Option<Box<SlotRecord>>, Vec<(SessionId, SessionEntry)>),
    Wait,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiscardOutcome {
    NotFound,
    Busy,
    Discarded,
}

/// Atomically remove a victim idle slot from the pool and extract any bound
/// sessions from `st.sessions` so no concurrent task can claim them while the
/// slot is being destroyed.
fn extract_victim_slot(
    st: &mut State,
    victim_id: &SlotId,
) -> (Option<Box<SlotRecord>>, Vec<(SessionId, SessionEntry)>) {
    let Some(mut slot) = st.pool.remove(victim_id) else {
        return (None, Vec::new());
    };
    let mut sids = Vec::new();
    if let Some(sid) = slot.session.take() {
        sids.push(sid);
    }
    for sid in std::mem::take(&mut slot.active_sessions) {
        sids.push(sid);
    }
    let mut entries = Vec::with_capacity(sids.len());
    for sid in sids {
        if let Some(entry) = st.sessions.remove(&sid) {
            entries.push((sid, entry));
        }
    }
    (Some(Box::new(slot)), entries)
}

/// RAII guard for `pending_creates` (and optional `pending_shared_creates`).
struct PendingCreateGuard<'a> {
    state: &'a Mutex<State>,
    slot_freed: &'a Notify,
    harness: HarnessKind,
    shared_key: Option<SharedCreateKey>,
}

impl<'a> PendingCreateGuard<'a> {
    fn new(
        state: &'a Mutex<State>,
        slot_freed: &'a Notify,
        harness: HarnessKind,
        shared_key: Option<SharedCreateKey>,
    ) -> Self {
        Self { state, slot_freed, harness, shared_key }
    }
}

impl Drop for PendingCreateGuard<'_> {
    fn drop(&mut self) {
        {
            let mut st = self.state.lock();
            if let Some(n) = st.pending_creates.get_mut(&self.harness) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    st.pending_creates.remove(&self.harness);
                }
            }
            if let Some(ref key) = self.shared_key {
                if let Some(n) = st.pending_shared_creates.get_mut(key) {
                    *n = n.saturating_sub(1);
                    if *n == 0 {
                        st.pending_shared_creates.remove(key);
                    }
                }
            }
        }
        self.slot_freed.notify_waiters();
    }
}

/// RAII guard tracking an in-flight dedicated sandbox slot creation.
struct PendingDedicatedGuard<'a> {
    state: &'a Mutex<State>,
    slot_freed: &'a Notify,
}

impl Drop for PendingDedicatedGuard<'_> {
    fn drop(&mut self) {
        {
            let mut st = self.state.lock();
            st.pending_dedicated_creates = st.pending_dedicated_creates.saturating_sub(1);
        }
        self.slot_freed.notify_waiters();
    }
}

/// RAII guard preventing duplicate concurrent spawns for the same `SessionId`.
struct PendingSessionSpawnGuard<'a> {
    state: &'a Mutex<State>,
    session_id: SessionId,
}

impl Drop for PendingSessionSpawnGuard<'_> {
    fn drop(&mut self) {
        self.state.lock().pending_session_spawns.remove(&self.session_id);
    }
}

/// RAII guard tracking an in-flight `create_slot_inner` call (pooled or dedicated)
/// so `shutdown()` waits for all cancelled creates to register cleanup handles.
struct InFlightCreateGuard<'a>(&'a AtomicUsize);

impl<'a> InFlightCreateGuard<'a> {
    fn new(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self(counter)
    }
}

impl Drop for InFlightCreateGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// RAII guard ensuring a removed victim sandbox and all its evicted sessions
/// are closed and destroyed even if the evicting task is cancelled, aborted,
/// or panics before teardown completes.
struct VictimSlotGuard<'a> {
    orch: &'a SwarmOrchestrator,
    slot: Option<Box<SlotRecord>>,
    entries: Vec<(SessionId, SessionEntry)>,
}

impl<'a> VictimSlotGuard<'a> {
    fn new(
        orch: &'a SwarmOrchestrator,
        slot: Option<Box<SlotRecord>>,
        entries: Vec<(SessionId, SessionEntry)>,
    ) -> Self {
        Self { orch, slot, entries }
    }

    async fn finish(&mut self) {
        while let Some((sid, entry)) = self.entries.last() {
            self.orch.close_session_entry(sid, entry).await;
            self.entries.pop();
        }
        if let Some(slot) = self.slot.as_ref() {
            if let Err(e) = slot.provider.destroy(&slot.handle).await {
                tracing::warn!(slot = %slot.id, error = %e, "failed to destroy evicted sandbox");
            }
            self.slot = None;
        }
    }
}

impl Drop for VictimSlotGuard<'_> {
    fn drop(&mut self) {
        let slot = self.slot.take();
        let entries = std::mem::take(&mut self.entries);
        if slot.is_none() && entries.is_empty() {
            return;
        }
        let budget = self.orch.close_budget();
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let handle = rt.spawn(async move {
                for (sid, entry) in entries {
                    if tokio::time::timeout(budget, entry.supervisor.close()).await.is_err() {
                        tracing::warn!(session = %sid, "closing evicted session on drop exceeded budget");
                    }
                }
                if let Some(slot) = slot {
                    if let Err(e) = slot.provider.destroy(&slot.handle).await {
                        tracing::warn!(slot = %slot.id, error = %e, "failed to destroy evicted sandbox on drop");
                    }
                }
            });
            self.orch.track_cleanup(handle);
        }
    }
}

/// RAII guard ensuring an evicted session (and optional shared-sandbox session
/// directory cleanup / exclusive-slot release) always finishes even if the
/// evicting caller is cancelled or aborted mid-close.
struct EvictedSessionGuard<'a> {
    orch: &'a SwarmOrchestrator,
    evicted: Option<(SessionId, Box<SessionEntry>)>,
    shared_cleanup: Option<(Arc<dyn SandboxProvider>, Box<SandboxHandle>)>,
    release_exclusive_slot: Option<SlotId>,
}

impl<'a> EvictedSessionGuard<'a> {
    fn shared(
        orch: &'a SwarmOrchestrator,
        evicted_sid: SessionId,
        evicted_entry: Box<SessionEntry>,
        provider: Arc<dyn SandboxProvider>,
        base_handle: Box<SandboxHandle>,
    ) -> Self {
        Self {
            orch,
            evicted: Some((evicted_sid, evicted_entry)),
            shared_cleanup: Some((provider, base_handle)),
            release_exclusive_slot: None,
        }
    }

    fn exclusive(orch: &'a SwarmOrchestrator, evicted_sid: SessionId, evicted_entry: Box<SessionEntry>) -> Self {
        Self { orch, evicted: Some((evicted_sid, evicted_entry)), shared_cleanup: None, release_exclusive_slot: None }
    }

    /// Hand off releasing `slot_id` to the background cleanup task so the
    /// exclusive slot is not reset/reused until the evicted session finishes closing.
    fn release_exclusive_on_drop(&mut self, slot_id: SlotId) {
        self.release_exclusive_slot = Some(slot_id);
    }

    async fn finish(&mut self) {
        if let Some((sid, entry)) = self.evicted.as_ref() {
            self.orch.close_session_entry(sid, entry).await;
        }
        if let (Some((provider, base_handle)), Some((sid, _))) = (self.shared_cleanup.as_ref(), self.evicted.as_ref()) {
            if let Err(e) = provider.cleanup_session(base_handle, sid.as_str()).await {
                tracing::warn!(session = %sid, error = %e, "evicted shared session cleanup failed");
            }
        }
        self.evicted = None;
        self.shared_cleanup = None;
    }
}

impl Drop for EvictedSessionGuard<'_> {
    fn drop(&mut self) {
        let evicted = self.evicted.take();
        let shared_cleanup = self.shared_cleanup.take();
        let release_slot = self.release_exclusive_slot.take();
        if evicted.is_none() && shared_cleanup.is_none() && release_slot.is_none() {
            return;
        }
        let budget = self.orch.close_budget();
        let state = Arc::clone(&self.orch.state);
        let slot_freed = Arc::clone(&self.orch.slot_freed);
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let handle = rt.spawn(async move {
                let sid_for_cleanup = evicted.as_ref().map(|(sid, _)| sid.clone());
                if let Some((sid, entry)) = evicted {
                    if tokio::time::timeout(budget, entry.supervisor.close()).await.is_err() {
                        tracing::warn!(session = %sid, "closing evicted session on drop exceeded budget");
                    }
                }
                if let (Some((provider, base_handle)), Some(sid)) = (shared_cleanup, sid_for_cleanup) {
                    if let Err(e) = provider.cleanup_session(&base_handle, sid.as_str()).await {
                        tracing::warn!(session = %sid, error = %e, "evicted shared session cleanup on drop failed");
                    }
                }
                if let Some(slot_id) = release_slot {
                    {
                        let mut st = state.lock();
                        if let Some(slot) = st.pool.get_mut(&slot_id) {
                            if slot.state == SlotState::Busy {
                                slot.state = SlotState::Idle;
                            }
                            slot.session = None;
                            slot.dirty = true;
                            slot.last_used_ms = now_ms();
                        }
                    }
                    slot_freed.notify_waiters();
                }
            });
            self.orch.track_cleanup(handle);
        } else if let Some(slot_id) = release_slot {
            {
                let mut st = state.lock();
                if let Some(slot) = st.pool.get_mut(&slot_id) {
                    if slot.state == SlotState::Busy {
                        slot.state = SlotState::Idle;
                    }
                    slot.session = None;
                    slot.dirty = true;
                    slot.last_used_ms = now_ms();
                }
            }
            slot_freed.notify_waiters();
        }
    }
}

/// RAII guard ensuring an acquired auth lease is always released.
struct AuthLeaseGuard<'a> {
    auth_pool: &'a AuthPool,
    lease: Option<SlotLease>,
}

impl<'a> AuthLeaseGuard<'a> {
    fn new(auth_pool: &'a AuthPool, lease: Option<SlotLease>) -> Self {
        Self { auth_pool, lease }
    }

    fn as_ref(&self) -> Option<&SlotLease> {
        self.lease.as_ref()
    }

    fn release_now(&mut self) {
        if let Some(lease) = self.lease.take() {
            self.auth_pool.release(&lease);
        }
    }

    fn release_and_take_slot_id(&mut self) -> Option<String> {
        self.lease.take().map(|lease| {
            self.auth_pool.release(&lease);
            lease.slot_id
        })
    }
}

impl Drop for AuthLeaseGuard<'_> {
    fn drop(&mut self) {
        self.release_now();
    }
}

/// RAII guard ensuring a budget ledger reservation is always committed or released.
struct BudgetReservationGuard<'a> {
    ledger: &'a UsageLedger,
    reservation: Option<Reservation>,
}

impl<'a> BudgetReservationGuard<'a> {
    fn new(ledger: &'a UsageLedger, reservation: Option<Reservation>) -> Self {
        Self { ledger, reservation }
    }

    fn commit(&mut self, usage: &agent_swarm_core::Usage) {
        if let Some(res) = self.reservation.take() {
            if usage.cost_micro_usd > res.amount_micro_usd {
                tracing::warn!(
                    tenant = %res.scope.tenant,
                    reserved_micro_usd = res.amount_micro_usd,
                    actual_micro_usd = usage.cost_micro_usd,
                    "committed usage exceeded reserved budget"
                );
            }
            self.ledger.commit(res, usage);
        }
    }

    fn release_now(&mut self) {
        if let Some(res) = self.reservation.take() {
            self.ledger.release(res);
        }
    }
}

impl Drop for BudgetReservationGuard<'_> {
    fn drop(&mut self) {
        self.release_now();
    }
}

enum SlotGuardKind {
    ExclusiveReserved {
        slot_id: SlotId,
        dedicated: bool,
    },
    SharedReserved {
        slot_id: SlotId,
        session_id: SessionId,
        cleanup: Option<Box<(Arc<dyn SandboxProvider>, SandboxHandle)>>,
    },
    Active {
        slot_id: SlotId,
        session_id: SessionId,
        shared: bool,
        dedicated_teardown: bool,
        supervisor: Option<Arc<SessionSupervisor>>,
        in_turn: bool,
    },
}

/// RAII guard covering slot reservations and active turns across every early
/// return, cancellation, panic, or task abort.
struct SlotTurnGuard<'a> {
    orch: &'a SwarmOrchestrator,
    kind: Option<SlotGuardKind>,
}

impl<'a> SlotTurnGuard<'a> {
    fn exclusive_pre_session(orch: &'a SwarmOrchestrator, slot_id: SlotId, dedicated: bool) -> Self {
        Self { orch, kind: Some(SlotGuardKind::ExclusiveReserved { slot_id, dedicated }) }
    }

    fn shared_pre_session(orch: &'a SwarmOrchestrator, slot_id: SlotId, session_id: SessionId) -> Self {
        Self { orch, kind: Some(SlotGuardKind::SharedReserved { slot_id, session_id, cleanup: None }) }
    }

    fn active_session(
        orch: &'a SwarmOrchestrator,
        slot_id: SlotId,
        session_id: SessionId,
        shared: bool,
        dedicated_teardown: bool,
        supervisor: Option<Arc<SessionSupervisor>>,
    ) -> Self {
        Self {
            orch,
            kind: Some(SlotGuardKind::Active {
                slot_id,
                session_id,
                shared,
                dedicated_teardown,
                supervisor,
                in_turn: false,
            }),
        }
    }

    fn attach_shared_cleanup(&mut self, provider: Arc<dyn SandboxProvider>, base_handle: SandboxHandle) {
        if let Some(SlotGuardKind::SharedReserved { cleanup, .. }) = self.kind.as_mut() {
            *cleanup = Some(Box::new((provider, base_handle)));
        }
    }

    fn promote_to_active(
        &mut self,
        session_id: SessionId,
        dedicated_teardown: bool,
        supervisor: Arc<SessionSupervisor>,
    ) {
        if let Some(prev) = self.kind.take() {
            let (slot_id, shared) = match prev {
                SlotGuardKind::ExclusiveReserved { slot_id, .. } => (slot_id, false),
                SlotGuardKind::SharedReserved { slot_id, .. } => (slot_id, true),
                SlotGuardKind::Active { slot_id, shared, .. } => (slot_id, shared),
            };
            self.kind = Some(SlotGuardKind::Active {
                slot_id,
                session_id,
                shared,
                dedicated_teardown,
                supervisor: Some(supervisor),
                in_turn: false,
            });
        }
    }

    fn mark_in_turn(&mut self) {
        if let Some(SlotGuardKind::Active { in_turn, .. }) = self.kind.as_mut() {
            *in_turn = true;
        }
    }

    fn disarm(&mut self) {
        self.kind = None;
    }

    fn release_active(&mut self) {
        if let Some(SlotGuardKind::Active { slot_id, session_id, shared, .. }) = self.kind.take() {
            self.orch.finish_session_turn(&slot_id, &session_id, shared);
        }
    }

    /// Atomically remove and close an active session without exposing it as
    /// `Idle` to concurrent tasks before teardown completes.
    async fn discard_active(self) {
        let _ = self.discard_active_inner(false).await;
    }

    /// Like [`Self::discard_active`], and atomically registers `session_id` in
    /// `pending_session_spawns` under the same lock that removes it from
    /// `sessions`, preventing a duplicate concurrent spawn during failover.
    async fn discard_active_and_reserve_spawn(self) -> Option<PendingSessionSpawnGuard<'a>> {
        self.discard_active_inner(true).await
    }

    async fn discard_active_inner(mut self, reserve_spawn: bool) -> Option<PendingSessionSpawnGuard<'a>> {
        let Some(SlotGuardKind::Active { slot_id, session_id, shared, dedicated_teardown, .. }) = self.kind.take()
        else {
            return None;
        };
        let (entry, shared_cleanup, spawn_guard) = {
            let mut st = self.orch.state.lock();
            let entry = st.sessions.remove(&session_id);
            let owner = entry.as_ref().and_then(|e| e.tenant_id.clone());
            if let Some(ref e) = entry {
                record_retired_fence(&mut st, &session_id, e.fence, self.orch.cfg.capsule_retention);
            }
            let spawn_guard = if reserve_spawn {
                st.pending_session_spawns.insert(session_id.clone(), owner);
                Some(PendingSessionSpawnGuard { state: &self.orch.state, session_id: session_id.clone() })
            } else {
                None
            };
            let cleanup = if shared {
                st.pool.get(&slot_id).map(|slot| Box::new((Arc::clone(&slot.provider), slot.handle.clone())))
            } else {
                if let Some(slot) = st.pool.get_mut(&slot_id) {
                    if slot.session.as_ref() == Some(&session_id) {
                        slot.session = None;
                    }
                }
                None
            };
            (entry, cleanup, spawn_guard)
        };
        // Re-arm as pre-session reserved while closing `entry` so even an
        // abrupt abort mid-close still frees/destroys the slot and cleans dirs.
        self.kind = if shared {
            Some(SlotGuardKind::SharedReserved { slot_id, session_id: session_id.clone(), cleanup: shared_cleanup })
        } else {
            Some(SlotGuardKind::ExclusiveReserved { slot_id, dedicated: dedicated_teardown })
        };
        if let Some(entry) = entry {
            self.orch.close_session_entry(&session_id, &entry).await;
        }
        self.abort_pre_session().await;
        spawn_guard
    }

    async fn destroy_pre_session(mut self) {
        match self.kind.take() {
            Some(SlotGuardKind::ExclusiveReserved { slot_id, .. }) => {
                self.orch.retire_slot(&slot_id, true).await;
            }
            other => {
                self.kind = other;
                self.abort_pre_session().await;
            }
        }
    }

    async fn abort_pre_session(mut self) {
        match self.kind.take() {
            Some(SlotGuardKind::ExclusiveReserved { slot_id, dedicated }) => {
                self.orch.retire_slot(&slot_id, dedicated).await;
            }
            Some(SlotGuardKind::SharedReserved { slot_id, session_id, cleanup }) => {
                struct ReleaseSharedOnDrop<'b> {
                    orch: &'b SwarmOrchestrator,
                    slot_id: SlotId,
                    session_id: SessionId,
                }
                impl Drop for ReleaseSharedOnDrop<'_> {
                    fn drop(&mut self) {
                        self.orch.release_shared_reservation(&self.slot_id, &self.session_id);
                    }
                }
                let _release = ReleaseSharedOnDrop { orch: self.orch, slot_id, session_id: session_id.clone() };
                if let Some(boxed) = cleanup {
                    let (provider, base_handle) = *boxed;
                    let _ = provider.cleanup_session(&base_handle, session_id.as_str()).await;
                }
            }
            Some(SlotGuardKind::Active { slot_id, session_id, shared, .. }) => {
                self.orch.finish_session_turn(&slot_id, &session_id, shared);
            }
            None => {}
        }
    }
}

impl Drop for SlotTurnGuard<'_> {
    fn drop(&mut self) {
        let Some(kind) = self.kind.take() else { return };
        match kind {
            SlotGuardKind::ExclusiveReserved { slot_id, dedicated } => {
                let removed = {
                    let mut st = self.orch.state.lock();
                    if dedicated {
                        st.pool.remove(&slot_id)
                    } else {
                        if let Some(slot) = st.pool.get_mut(&slot_id) {
                            if slot.state == SlotState::Busy {
                                slot.state = SlotState::Idle;
                            }
                            slot.session = None;
                            slot.dirty = true;
                            slot.last_used_ms = now_ms();
                        }
                        None
                    }
                };
                self.orch.slot_freed.notify_waiters();
                if let Some(slot) = removed {
                    if let Ok(rt) = tokio::runtime::Handle::try_current() {
                        let handle = rt.spawn(async move {
                            let _ = slot.provider.destroy(&slot.handle).await;
                        });
                        self.orch.track_cleanup(handle);
                    }
                }
            }
            SlotGuardKind::SharedReserved { slot_id, session_id, cleanup } => {
                if let Some(boxed) = cleanup {
                    if let Ok(rt) = tokio::runtime::Handle::try_current() {
                        let (provider, base_handle) = *boxed;
                        let state = Arc::clone(&self.orch.state);
                        let slot_freed = Arc::clone(&self.orch.slot_freed);
                        let handle = rt.spawn(async move {
                            let _ = provider.cleanup_session(&base_handle, session_id.as_str()).await;
                            if let Some(slot) = state.lock().pool.get_mut(&slot_id) {
                                slot.active_sessions.remove(&session_id);
                                slot.last_used_ms = now_ms();
                            }
                            slot_freed.notify_waiters();
                        });
                        self.orch.track_cleanup(handle);
                        return;
                    }
                }
                self.orch.release_shared_reservation(&slot_id, &session_id);
            }
            SlotGuardKind::Active { slot_id, session_id, shared, dedicated_teardown, supervisor, in_turn } => {
                if !in_turn && !dedicated_teardown {
                    self.orch.finish_session_turn(&slot_id, &session_id, shared);
                    return;
                }
                if let Some(ref sup) = supervisor {
                    sup.cancel();
                }
                let (removed_entry, removed_slot, shared_cleanup) = {
                    let mut st = self.orch.state.lock();
                    let entry = st.sessions.remove(&session_id);
                    if dedicated_teardown {
                        let slot = st.pool.remove(&slot_id);
                        (entry, slot, None)
                    } else if shared {
                        let cleanup =
                            st.pool.get(&slot_id).map(|slot| (Arc::clone(&slot.provider), slot.handle.clone()));
                        (entry, None, cleanup)
                    } else {
                        if let Some(slot) = st.pool.get_mut(&slot_id) {
                            if slot.session.as_ref() == Some(&session_id) {
                                slot.session = None;
                            }
                            slot.dirty = true;
                        }
                        (entry, None, None)
                    }
                };
                if let Ok(rt) = tokio::runtime::Handle::try_current() {
                    let budget = self.orch.close_budget();
                    let state = Arc::clone(&self.orch.state);
                    let slot_freed = Arc::clone(&self.orch.slot_freed);
                    let handle = rt.spawn(async move {
                        if let Some(entry) = removed_entry {
                            let _ = tokio::time::timeout(budget, entry.supervisor.close()).await;
                        } else if let Some(sup) = supervisor {
                            let _ = tokio::time::timeout(budget, sup.close()).await;
                        }
                        if let Some(slot) = removed_slot {
                            let _ = slot.provider.destroy(&slot.handle).await;
                        } else if shared {
                            if let Some((provider, base_handle)) = shared_cleanup {
                                let _ = provider.cleanup_session(&base_handle, session_id.as_str()).await;
                            }
                            if let Some(slot) = state.lock().pool.get_mut(&slot_id) {
                                slot.active_sessions.remove(&session_id);
                                slot.last_used_ms = now_ms();
                            }
                        } else if let Some(slot) = state.lock().pool.get_mut(&slot_id) {
                            if slot.state == SlotState::Busy {
                                slot.state = SlotState::Idle;
                            }
                            slot.session = None;
                            slot.dirty = true;
                            slot.last_used_ms = now_ms();
                        }
                        slot_freed.notify_waiters();
                    });
                    self.orch.track_cleanup(handle);
                } else {
                    {
                        let mut st = self.orch.state.lock();
                        if let Some(slot) = st.pool.get_mut(&slot_id) {
                            if shared {
                                slot.active_sessions.remove(&session_id);
                            } else {
                                if slot.state == SlotState::Busy {
                                    slot.state = SlotState::Idle;
                                }
                                slot.session = None;
                                slot.dirty = true;
                            }
                            slot.last_used_ms = now_ms();
                        }
                    }
                    self.orch.slot_freed.notify_waiters();
                }
            }
        }
    }
}

impl SwarmOrchestrator {
    /// Start building an orchestrator.
    pub fn builder() -> SwarmOrchestratorBuilder {
        SwarmOrchestratorBuilder::default()
    }

    /// Credential pool.
    pub fn auth_pool(&self) -> &Arc<AuthPool> {
        &self.auth_pool
    }

    /// Usage ledger.
    pub fn ledger(&self) -> &Arc<UsageLedger> {
        &self.ledger
    }

    /// Metrics registry.
    pub fn metrics(&self) -> &Arc<MetricsRegistry> {
        &self.metrics
    }

    /// Configuration.
    pub fn config(&self) -> &OrchestratorConfig {
        &self.cfg
    }

    /// Embedded Sentinel egress proxy URL when enabled.
    pub fn sentinel_proxy_url(&self) -> Option<&str> {
        self.sentinel_proxy_url.as_deref()
    }

    /// Snapshot of embedded Sentinel proxy statistics when enabled.
    pub fn sentinel_stats(&self) -> Option<SentinelStats> {
        self.sentinel.lock().as_ref().map(SentinelHandle::stats)
    }

    /// Loopback socket address of the per-session HTTP MCP forwarder.
    pub fn mcp_proxy_addr(&self) -> std::net::SocketAddr {
        self.mcp_proxy.listen_addr()
    }

    /// Number of currently active per-session loopback MCP proxy routes.
    pub fn mcp_proxy_active_routes(&self) -> usize {
        self.mcp_proxy.active_route_count()
    }

    fn base_redactor(&self) -> LeakRedactor {
        let current_version = self.auth_pool.secret_version();
        {
            let cache = self.base_redactor.lock();
            if cache.0 == current_version {
                return cache.1.clone();
            }
        }
        let mut secrets = self.auth_pool.secret_values();
        secrets.extend(self.sentinel_secrets.iter().cloned());
        secrets.extend(self.default_mcp_secrets.iter().cloned());
        let rebuilt = LeakRedactor::new(secrets);
        let mut cache = self.base_redactor.lock();
        if current_version >= cache.0 {
            *cache = (current_version, rebuilt.clone());
        }
        rebuilt
    }

    /// Scrub a [`SwarmError`] with the orchestrator's full secret redactor
    /// (covering `auth_pool`, `sentinel_secrets`, and `default_mcp_servers`).
    #[must_use]
    pub fn scrub_error(&self, err: SwarmError) -> SwarmError {
        scrub_error(&self.base_redactor(), err)
    }

    /// Scrub arbitrary diagnostic or wire text with the orchestrator's full secret redactor.
    #[must_use]
    pub fn scrub_text(&self, text: &str) -> String {
        self.base_redactor().redact(text)
    }

    fn redactor_for(&self, req: Option<&TaskRequest>) -> LeakRedactor {
        let base = self.base_redactor();
        let mut extra = Vec::new();
        if let Some(req) = req {
            if !req.env.is_empty() {
                extra.extend(collect_env_secrets(&req.env));
            }
            for spec in &req.mcp_servers {
                extra.extend(spec.secret_values());
            }
        }
        if extra.is_empty() { base } else { base.with_secrets(extra) }
    }

    // ----------------------------------------------------------------- submit

    /// Enqueue a task (fails fast with `QUEUE_FULL` under backpressure).
    pub fn submit(&self, mut req: TaskRequest) -> Result<TaskHandle> {
        let redactor = self.redactor_for(Some(&req));
        let fail = |e: SwarmError| Err(scrub_error(&redactor, e));
        if let Err(e) = validate_identifier("task_id", req.task_id.as_str()) {
            return fail(e);
        }
        if let Some(raw_tenant) = req.tenant_id.as_deref() {
            let trimmed = raw_tenant.trim();
            if let Err(e) = validate_tenant_id(trimmed) {
                return fail(e);
            }
            req.tenant_id = Some(trimmed.to_owned());
        }
        if let SessionPolicy::ReuseSession { ref session_id, .. } = req.policy {
            if let Err(e) = validate_identifier("session_id", session_id.as_str()) {
                return fail(e);
            }
        }
        if req.fallback_harnesses.len() > MAX_FALLBACK_HARNESSES {
            return fail(SwarmError::InvalidRequest(format!(
                "fallback_harnesses exceeds maximum of {MAX_FALLBACK_HARNESSES} entries"
            )));
        }
        if req.budget_micro_usd == Some(0) {
            return fail(SwarmError::InvalidRequest("budget_micro_usd must be greater than zero".into()));
        }
        if req.prompt.trim().is_empty() {
            return fail(SwarmError::InvalidRequest("prompt must not be empty".into()));
        }
        if !req.harness_chain().iter().any(|h| self.registry.get(h).is_some()) {
            return fail(SwarmError::InvalidRequest(format!("no registered driver for harness `{}`", req.harness)));
        }
        if matches!(req.policy, SessionPolicy::ReuseSession { .. }) && !req.mcp_servers.is_empty() {
            return fail(SwarmError::InvalidRequest(
                "TaskRequest.mcp_servers cannot be combined with reuse_session; start a fresh_session or fresh_sandbox"
                    .into(),
            ));
        }
        let resolved_mcp = match validate_and_merge_mcp_servers(
            &self.cfg.default_mcp_servers,
            &req.mcp_servers,
            &self.cfg.allowed_mcp_url_prefixes,
            &|key| std::env::var(key).ok(),
        ) {
            Ok(v) => v,
            Err(e) => return fail(e),
        };
        for spec in &resolved_mcp {
            if let McpTransportSpec::Sse { headers, .. } = &spec.transport
                && !headers.is_empty()
            {
                return fail(SwarmError::InvalidRequest(format!(
                    "MCP server `{}`: SSE transport with headers is unsupported; use HTTP transport",
                    spec.name
                )));
            }
        }
        if let Err(e) = agent_swarm_sandbox::check_task_delegation_metadata(
            req.tenant_id.as_deref(),
            req.task_id.as_str(),
            &req.metadata,
        ) {
            return fail(e);
        }
        let record = Arc::new(TaskRecord::with_tenant_and_max_bytes(
            req.task_id.clone(),
            req.tenant_id.clone(),
            self.cfg.task_event_capacity,
            self.cfg.max_event_bytes,
            redactor.clone(),
        ));
        {
            let mut tasks = self.tasks.lock();
            if tasks.map.contains_key(&req.task_id) {
                return fail(SwarmError::InvalidRequest(format!("duplicate task id `{}`", req.task_id)));
            }
            tasks.map.insert(req.task_id.clone(), Arc::clone(&record));
            tasks.order.push_back(req.task_id.clone());
        }
        if let Some(ref burst) = self.burst_controller {
            let pressure = LocalPressure::from_pool_status(&self.pool_status());
            if let BurstDecision::RejectBackpressure { .. } = burst.evaluate(&pressure) {
                let mut tasks = self.tasks.lock();
                tasks.map.remove(&req.task_id);
                tasks.order.retain(|t| t != &req.task_id);
                self.metrics.inc_counter("agent_swarm_tasks_rejected_total", &[("reason", "QUEUE_FULL")], 1);
                return Err(scrub_error(&redactor, SwarmError::QueueFull { capacity: self.cfg.queue_capacity }));
            }
        }
        let priority = req.priority;
        let task_id = req.task_id.clone();
        let tenant_id = req.tenant_id.clone();
        match self.queue.push_for_tenant_with(
            tenant_id.as_deref(),
            priority,
            QueuedTask { req, record: Arc::clone(&record) },
            |position| {
                record.emit(SwarmEventKind::Queued { position });
            },
        ) {
            Ok(_) => {
                self.metrics.inc_counter("agent_swarm_tasks_submitted_total", &[], 1);
                self.trim_tasks();
                Ok(TaskHandle { task_id, record })
            }
            Err(e) => {
                let mut tasks = self.tasks.lock();
                tasks.map.remove(&task_id);
                tasks.order.retain(|t| t != &task_id);
                self.metrics.inc_counter("agent_swarm_tasks_rejected_total", &[("reason", e.code())], 1);
                Err(scrub_error(&redactor, e))
            }
        }
    }

    /// Submit and wait for the result.
    pub async fn run(&self, req: TaskRequest) -> std::result::Result<TaskResult, crate::task::TaskError> {
        let handle = self.submit(req)?;
        handle.wait().await
    }

    fn trim_tasks(&self) {
        let mut tasks = self.tasks.lock();
        let mut finished_total = 0usize;
        let mut finished_bytes = 0usize;
        for id in &tasks.order {
            if let Some(rec) = tasks.map.get(id) {
                if rec.state().is_terminal() {
                    finished_total += 1;
                    finished_bytes = finished_bytes.saturating_add(rec.retained_event_bytes());
                }
            }
        }
        let max_count = self.cfg.finished_task_retention;
        let max_bytes = self.cfg.max_total_retained_event_bytes;
        if finished_total <= max_count && finished_bytes <= max_bytes {
            return;
        }
        let mut kept = VecDeque::with_capacity(tasks.order.len());
        while let Some(id) = tasks.order.pop_front() {
            let need_drop = finished_total > max_count || finished_bytes > max_bytes;
            if need_drop {
                match tasks.map.get(&id) {
                    None => continue,
                    Some(rec) if rec.state().is_terminal() => {
                        let b = rec.retained_event_bytes();
                        tasks.map.remove(&id);
                        finished_total = finished_total.saturating_sub(1);
                        finished_bytes = finished_bytes.saturating_sub(b);
                        continue;
                    }
                    Some(_) => {}
                }
            }
            kept.push_back(id);
        }
        tasks.order = kept;
    }

    fn tenant_matches(owner: Option<&str>, caller: Option<&str>) -> bool {
        match caller {
            None => true,
            Some(c) => owner == Some(c),
        }
    }

    /// Task snapshot.
    pub fn task(&self, id: &TaskId) -> Option<TaskSnapshot> {
        self.task_for_tenant(id, None)
    }

    /// Task snapshot scoped to `caller_tenant` (`None` = privileged operator scope).
    pub fn task_for_tenant(&self, id: &TaskId, caller_tenant: Option<&str>) -> Option<TaskSnapshot> {
        self.tasks
            .lock()
            .map
            .get(id)
            .filter(|r| Self::tenant_matches(r.tenant_id.as_deref(), caller_tenant))
            .map(|r| r.snapshot())
    }

    /// Handle for an existing task.
    pub fn task_handle(&self, id: &TaskId) -> Option<TaskHandle> {
        self.tasks.lock().map.get(id).map(|r| TaskHandle { task_id: id.clone(), record: Arc::clone(r) })
    }

    /// Replay task events after `after_seq` without allocating a live broadcast channel.
    pub fn replay_events(&self, id: &TaskId, after_seq: u64) -> Option<Vec<SwarmEvent>> {
        self.replay_events_for_tenant(id, after_seq, None)
    }

    /// Replay task events scoped to `caller_tenant` without allocating a broadcast channel.
    pub fn replay_events_for_tenant(
        &self,
        id: &TaskId,
        after_seq: u64,
        caller_tenant: Option<&str>,
    ) -> Option<Vec<SwarmEvent>> {
        self.tasks
            .lock()
            .map
            .get(id)
            .filter(|r| Self::tenant_matches(r.tenant_id.as_deref(), caller_tenant))
            .map(|r| r.replay(after_seq))
    }

    /// Replay task events after `after_seq` and follow live ones.
    pub fn subscribe(&self, id: &TaskId, after_seq: u64) -> Option<(Vec<SwarmEvent>, broadcast::Receiver<SwarmEvent>)> {
        self.subscribe_for_tenant(id, after_seq, None)
    }

    /// Replay and subscribe to task events scoped to `caller_tenant`.
    pub fn subscribe_for_tenant(
        &self,
        id: &TaskId,
        after_seq: u64,
        caller_tenant: Option<&str>,
    ) -> Option<(Vec<SwarmEvent>, broadcast::Receiver<SwarmEvent>)> {
        self.tasks
            .lock()
            .map
            .get(id)
            .filter(|r| Self::tenant_matches(r.tenant_id.as_deref(), caller_tenant))
            .map(|r| r.subscribe(after_seq))
    }

    /// Cancel a queued or running task.
    pub fn cancel_task(&self, id: &TaskId) -> bool {
        self.cancel_task_for_tenant(id, None)
    }

    /// Cancel a queued or running task owned by `caller_tenant`.
    pub fn cancel_task_for_tenant(&self, id: &TaskId, caller_tenant: Option<&str>) -> bool {
        let Some(record) = self
            .tasks
            .lock()
            .map
            .get(id)
            .filter(|r| Self::tenant_matches(r.tenant_id.as_deref(), caller_tenant))
            .cloned()
        else {
            return false;
        };
        if record.state().is_terminal() {
            return false;
        }
        record.cancel.cancel();
        if let Some(q) = self.queue.remove_where(|q| &q.record.id == id) {
            q.record.finish(Err(SwarmError::Cancelled));
        }
        true
    }

    /// Cancel the in-flight turn of a session.
    pub fn cancel_session(&self, id: &SessionId) -> bool {
        self.cancel_session_for_tenant(id, None)
    }

    /// Cancel the in-flight turn of a session owned by `caller_tenant`.
    pub fn cancel_session_for_tenant(&self, id: &SessionId, caller_tenant: Option<&str>) -> bool {
        self.state
            .lock()
            .sessions
            .get(id)
            .filter(|e| Self::tenant_matches(e.tenant_id.as_deref(), caller_tenant))
            .is_some_and(|e| e.supervisor.cancel())
    }

    /// Record whether a live session is awaiting interactive permission approval.
    pub fn set_session_awaiting_permission(&self, id: &SessionId, awaiting: bool) -> bool {
        if let Some(e) = self.state.lock().sessions.get_mut(id) {
            e.awaiting_permission = awaiting;
            true
        } else {
            false
        }
    }

    /// Record whether a live session is awaiting an interactive question answer.
    pub fn set_session_awaiting_question(&self, id: &SessionId, awaiting: bool) -> bool {
        if let Some(e) = self.state.lock().sessions.get_mut(id) {
            e.awaiting_question_answer = awaiting;
            true
        } else {
            false
        }
    }

    // ------------------------------------------------------------- dispatcher

    /// Snapshot of `(in_flight, effective_limit, current_limit, memory_pressure_pct)`.
    #[must_use]
    pub fn concurrency_snapshot(&self) -> (usize, usize, usize, u8) {
        self.limiter.snapshot()
    }

    fn verify_recovery_guards(
        &self,
        session_id: &SessionId,
        failed_slot: &str,
        is_arena_pool: bool,
        awaiting_permission: bool,
        awaiting_question_answer: bool,
        record: &TaskRecord,
    ) -> Result<()> {
        let now = now_ms();
        let statuses = self.auth_pool.status(now);
        let failed_provider = statuses.iter().find(|s| s.slot_id == failed_slot).map(|s| s.provider.as_str());
        // Fail closed when the failed slot has been removed from auth_pool so
        // quota is never evaluated against unrelated providers.
        let target_remaining_pct = failed_provider.and_then(|provider| {
            statuses
                .iter()
                .filter(|s| {
                    s.slot_id != failed_slot && s.provider == provider && s.cooldown_until_ms.is_none_or(|t| t <= now)
                })
                .map(|s| (100.0 - s.used_pct).clamp(0.0, 100.0))
                .reduce(f64::max)
        });
        let last_retry_at_ms = self.state.lock().last_recovery_at_ms.get(session_id).copied();
        let ctx = RecoveryGuardContext {
            is_arena_pool: is_arena_pool || self.cfg.arena_auth_slots.contains(failed_slot),
            awaiting_permission,
            awaiting_question_answer,
            turn_manually_stopped: record.cancel.is_cancelled(),
            target_remaining_pct,
            last_retry_at_ms,
            min_retry_cooldown_ms: self.cfg.min_recovery_cooldown_ms,
            now_ms: now,
        };
        check_recovery_guards(&ctx).map_err(|refusals| {
            tracing::warn!(slot = failed_slot, ?refusals, "auto-recovery refused by lifecycle guards");
            SwarmError::QuotaExhausted { retry_after_ms: None }
        })?;
        let mut st = self.state.lock();
        record_last_recovery(&mut st, session_id, now, self.cfg.capsule_retention);
        Ok(())
    }

    async fn dispatch_loop(self: Arc<Self>) {
        loop {
            let Some(permit) = self.limiter.acquire().await else { return };
            let Some(qt) = self.queue.pop().await else { return };
            if qt.record.cancel.is_cancelled() {
                qt.record.finish(Err(SwarmError::Cancelled));
                continue;
            }
            let me = Arc::clone(&self);
            tokio::spawn(async move {
                let _permit = permit;
                me.execute_task(qt).await;
            });
        }
    }

    async fn execute_task(&self, qt: QueuedTask) {
        let QueuedTask { req, record } = qt;
        record.set_running();
        let timeout_ms =
            req.timeout_ms.unwrap_or(self.cfg.default_task_timeout_ms).min(self.cfg.max_task_timeout_ms).max(1);
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let started = Instant::now();
        let outcome = self.execute_with_retry(&req, &record, deadline, timeout_ms).await;
        let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
        let overloaded = matches!(&outcome, Err(SwarmError::NoCapacity(_) | SwarmError::Timeout(_)));
        self.limiter.record_sample(elapsed_ms, overloaded);
        let status = match &outcome {
            Ok(_) => "completed",
            Err(SwarmError::Cancelled) => "cancelled",
            Err(_) => "failed",
        };
        self.metrics.inc_counter("agent_swarm_tasks_finished_total", &[("status", status)], 1);
        record.finish(outcome);
        self.trim_tasks();
    }

    async fn execute_attempt(
        &self,
        req: &TaskRequest,
        record: &TaskRecord,
        deadline: Instant,
        timeout_ms: u64,
    ) -> Result<TaskResult> {
        if let Some(burst) =
            self.burst_controller.as_ref().filter(|_| !matches!(req.policy, SessionPolicy::ReuseSession { .. }))
        {
            let pressure = LocalPressure::from_pool_status(&self.pool_status());
            if matches!(burst.evaluate(&pressure), BurstDecision::OffloadRemote { .. }) {
                let mut reservation = BudgetReservationGuard::new(&self.ledger, self.reserve(req, None)?);
                let req_redactor = self.redactor_for(Some(req));
                let dispatched = tokio::select! {
                    biased;
                    _ = record.cancel.cancelled() => Err(SwarmError::Cancelled),
                    res = burst.dispatch_with_redactor(req.clone(), &pressure, Some(&req_redactor)) => res,
                };
                return match dispatched {
                    Ok(BurstDispatchOutcome::Offloaded { mut result, .. }) => {
                        reservation.commit(&result.usage);
                        result.task_id = req.task_id.clone();
                        self.metrics.inc_counter("agent_swarm_burst_offloads_total", &[], 1);
                        Ok(result)
                    }
                    Ok(BurstDispatchOutcome::LocalPending(local_req)) => {
                        reservation.release_now();
                        self.execute(&local_req, record, deadline, timeout_ms).await
                    }
                    Err(e) => Err(e),
                };
            }
        }
        self.execute(req, record, deadline, timeout_ms).await
    }

    async fn execute_with_retry(
        &self,
        req: &TaskRequest,
        record: &TaskRecord,
        deadline: Instant,
        timeout_ms: u64,
    ) -> Result<TaskResult> {
        let policy = self.cfg.task_retry;
        let jitter_seed = task_jitter_seed(req.task_id.as_str());
        let mut retries_made: u32 = 0;
        let mut first_failure_at: Option<Instant> = None;

        loop {
            match self.execute_attempt(req, record, deadline, timeout_ms).await {
                Ok(result) => return Ok(result),
                Err(err) => {
                    if record.cancel.is_cancelled() {
                        return Err(SwarmError::Cancelled);
                    }
                    let RecoverableVerdict::Recoverable { min_delay_ms } = classify_recoverable_error(&err) else {
                        return Err(err);
                    };

                    let now = Instant::now();
                    let first_at = *first_failure_at.get_or_insert(now);
                    let elapsed_ms =
                        now.saturating_duration_since(first_at).as_millis().min(u128::from(u64::MAX)) as u64;
                    let remaining_ms =
                        deadline.saturating_duration_since(now).as_millis().min(u128::from(u64::MAX)) as u64;

                    match policy.next(retries_made, elapsed_ms, remaining_ms, min_delay_ms, jitter_seed) {
                        TaskRetryDecision::Retry { attempt, delay_ms } => {
                            retries_made = attempt;
                            let code = err.code();
                            self.metrics.inc_counter("agent_swarm_task_retries_total", &[("code", code)], 1);
                            let safe_err = self.redactor_for(Some(req)).redact(&err.to_string());
                            let msg = format!(
                                "recoverable failure ({code}): {safe_err}; retrying attempt {attempt}/{} after {delay_ms}ms (remaining budget {remaining_ms}ms)",
                                policy.max_retries
                            );
                            tracing::warn!(
                                task_id = %req.task_id,
                                code,
                                attempt,
                                max_retries = policy.max_retries,
                                delay_ms,
                                remaining_ms,
                                error = %safe_err,
                                "retrying task after recoverable failure"
                            );
                            record.emit(SwarmEventKind::Log { level: "warn".into(), message: msg });

                            tokio::select! {
                                biased;
                                () = record.cancel.cancelled() => Err(SwarmError::Cancelled),
                                () = tokio::time::sleep_until(deadline) => Err(SwarmError::Timeout(timeout_ms)),
                                () = tokio::time::sleep(Duration::from_millis(delay_ms)) => Ok(()),
                            }?;
                        }
                        decision => {
                            tracing::debug!(
                                task_id = %req.task_id,
                                code = err.code(),
                                retries_made,
                                remaining_ms,
                                ?decision,
                                "stopping automatic task retries"
                            );
                            return Err(err);
                        }
                    }
                }
            }
        }
    }

    async fn execute(
        &self,
        req: &TaskRequest,
        record: &TaskRecord,
        deadline: Instant,
        timeout_ms: u64,
    ) -> Result<TaskResult> {
        if record.cancel.is_cancelled() {
            return Err(SwarmError::Cancelled);
        }
        let req_tenant = req.tenant_id.as_deref();
        let tenant_owns = |owner: Option<&str>| match req_tenant {
            Some(t) => owner == Some(t),
            None => true,
        };
        // A reuse target whose agent died is discarded first (its capsule is kept),
        // only when owned by the caller's tenant.
        if let agent_swarm_core::SessionPolicy::ReuseSession { session_id, .. } = &req.policy {
            let dead = self
                .state
                .lock()
                .sessions
                .get(session_id)
                .is_some_and(|e| tenant_owns(e.tenant_id.as_deref()) && !e.busy && !e.supervisor.is_alive());
            if dead {
                let _ = self.discard_session_if_idle(session_id).await;
            }
        }
        let (decision, _spawn_guard) = {
            let mut st = self.state.lock();
            if let agent_swarm_core::SessionPolicy::ReuseSession { session_id, expected_fence, .. } = &req.policy {
                if let Some(e) = st.sessions.get(session_id) {
                    if !tenant_owns(e.tenant_id.as_deref()) {
                        return Err(SwarmError::SessionNotFound(session_id.clone()));
                    }
                } else if let Some(pending_owner) = st.pending_session_spawns.get(session_id) {
                    if !tenant_owns(pending_owner.as_deref()) {
                        return Err(SwarmError::SessionNotFound(session_id.clone()));
                    }
                    return Err(SwarmError::SessionBusy(session_id.clone()));
                } else if let Some(stored) = st.capsules.get(session_id) {
                    if !tenant_owns(stored.tenant_id.as_deref()) {
                        return Err(SwarmError::SessionNotFound(session_id.clone()));
                    }
                } else if let (Some(presented), Some(&retired)) = (expected_fence, st.retired_fences.get(session_id)) {
                    if *presented != retired {
                        return Err(SwarmError::StaleFence {
                            session: session_id.clone(),
                            presented: *presented,
                            current: retired,
                        });
                    }
                }
            }
            let decision = SessionPolicyRouter::decide(
                req,
                |sid| match st.sessions.get(sid) {
                    Some(e) if tenant_owns(e.tenant_id.as_deref()) => SessionLookup::Live { fence: e.fence },
                    _ => SessionLookup::Missing,
                },
                |sid| st.capsules.get(sid).filter(|c| tenant_owns(c.tenant_id.as_deref())).map(|c| c.capsule.clone()),
            )?;
            let spawn_guard = match &decision {
                RouteDecision::Fresh { session_id, .. }
                | RouteDecision::Shared { session_id, .. }
                | RouteDecision::Dedicated { session_id, .. } => {
                    if st.pending_session_spawns.contains_key(session_id) || st.sessions.contains_key(session_id) {
                        return Err(SwarmError::SessionBusy(session_id.clone()));
                    }
                    st.pending_session_spawns.insert(session_id.clone(), req.tenant_id.clone());
                    Some(PendingSessionSpawnGuard { state: &self.state, session_id: session_id.clone() })
                }
                RouteDecision::Reuse { .. } => None,
            };
            (decision, spawn_guard)
        };
        match decision {
            RouteDecision::Reuse { session_id } => self.run_reuse(req, record, &session_id, deadline, timeout_ms).await,
            other => self.run_fresh(req, record, other, deadline, timeout_ms).await,
        }
    }

    // ----------------------------------------------------------------- reuse

    async fn run_reuse(
        &self,
        req: &TaskRequest,
        record: &TaskRecord,
        session_id: &SessionId,
        deadline: Instant,
        timeout_ms: u64,
    ) -> Result<TaskResult> {
        let expected_fence = match &req.policy {
            SessionPolicy::ReuseSession { expected_fence, .. } => *expected_fence,
            _ => None,
        };
        let req_tenant = req.tenant_id.as_deref();
        let claim = {
            let mut st = self.state.lock();
            let (sup, slot_id, harness, fence, auth_slot, payer, shared_session, is_arena, await_perm, await_q) = {
                let entry =
                    st.sessions.get_mut(session_id).ok_or_else(|| SwarmError::SessionNotFound(session_id.clone()))?;
                if let Some(t) = req_tenant {
                    if entry.tenant_id.as_deref() != Some(t) {
                        return Err(SwarmError::SessionNotFound(session_id.clone()));
                    }
                }
                if let Some(presented) = expected_fence {
                    if presented != entry.fence {
                        return Err(SwarmError::StaleFence {
                            session: session_id.clone(),
                            presented,
                            current: entry.fence,
                        });
                    }
                }
                if entry.busy {
                    return Err(SwarmError::SessionBusy(session_id.clone()));
                }
                (
                    Arc::clone(&entry.supervisor),
                    entry.slot_id.clone(),
                    entry.harness.clone(),
                    entry.fence,
                    entry.auth_slot.clone(),
                    entry.payer,
                    entry.shared_session,
                    entry.is_arena_pool,
                    entry.awaiting_permission,
                    entry.awaiting_question_answer,
                )
            };
            if !sup.is_alive() {
                None
            } else {
                let tier = {
                    let slot =
                        st.pool.get_mut(&slot_id).ok_or_else(|| SwarmError::SessionNotFound(session_id.clone()))?;
                    if !shared_session {
                        if slot.state != SlotState::Idle {
                            return Err(SwarmError::SessionBusy(session_id.clone()));
                        }
                        slot.state = SlotState::Busy;
                    }
                    slot.tier
                };
                if let Some(entry) = st.sessions.get_mut(session_id) {
                    entry.busy = true;
                }
                Some((
                    sup,
                    slot_id,
                    harness,
                    fence,
                    auth_slot,
                    payer,
                    tier,
                    shared_session,
                    is_arena,
                    await_perm,
                    await_q,
                ))
            }
        };
        let Some((sup, slot_id, harness, fence, auth_slot, payer, tier, shared_session, is_arena, await_perm, await_q)) =
            claim
        else {
            let _ = self.discard_session_if_idle(session_id).await;
            return Err(SwarmError::SessionNotFound(session_id.clone()));
        };
        let mut slot_guard = SlotTurnGuard::active_session(
            self,
            slot_id.clone(),
            session_id.clone(),
            shared_session,
            false,
            Some(Arc::clone(&sup)),
        );
        record.set_session(session_id);
        record.emit(SwarmEventKind::Routed {
            slot_id: slot_id.clone(),
            harness: harness.clone(),
            tier,
            policy: "reuse_session".into(),
        });
        record.emit(SwarmEventKind::SessionStarted { session_id: session_id.clone(), reused: true });
        let mut auth_lease = if let Some(ref auth_slot_id) = auth_slot {
            match self.auth_pool.acquire_slot(auth_slot_id, now_ms()) {
                Ok(lease) => AuthLeaseGuard::new(&self.auth_pool, Some(lease)),
                Err(SwarmError::QuotaExhausted { .. }) => {
                    if let Err(refusal) =
                        self.verify_recovery_guards(session_id, auth_slot_id, is_arena, await_perm, await_q, record)
                    {
                        slot_guard.release_active();
                        return Err(refusal);
                    }
                    // Bound credential slot entered cooldown since the previous
                    // turn: carry context into a fresh session on a healthy
                    // credential slot via a capsule while holding `pending_session_spawns`.
                    let capsule = tokio::time::timeout(self.close_budget(), sup.export_capsule(fence))
                        .await
                        .ok()
                        .and_then(Result::ok);
                    let _failover_spawn_guard = slot_guard.discard_active_and_reserve_spawn().await;
                    let decision = build_failover_route_decision(req, session_id, shared_session, capsule);
                    return self
                        .run_fresh_inner(
                            req,
                            record,
                            decision,
                            deadline,
                            timeout_ms,
                            Some((auth_slot_id.clone(), "bound credential slot cooling down".into())),
                        )
                        .await;
                }
                Err(err) => {
                    slot_guard.release_active();
                    return Err(err);
                }
            }
        } else {
            AuthLeaseGuard::new(&self.auth_pool, None)
        };
        let raw_reservation = match self.reserve(req, payer) {
            Ok(res) => res,
            Err(err) => {
                slot_guard.release_active();
                return Err(err);
            }
        };
        let mut reservation = BudgetReservationGuard::new(&self.ledger, raw_reservation);
        slot_guard.mark_in_turn();
        let outcome = self.run_turn(record, &sup, &req.prompt, deadline, timeout_ms).await;
        auth_lease.release_now();
        match outcome {
            Ok(turn) => {
                reservation.commit(&turn.usage);
                self.store_capsule(&sup, fence, req.tenant_id.as_deref()).await;
                {
                    let mut st = self.state.lock();
                    if let Some(e) = st.sessions.get_mut(session_id) {
                        e.last_used_ms = now_ms();
                    }
                    if let Some(s) = st.pool.get_mut(&slot_id) {
                        s.tasks_served += 1;
                        s.last_used_ms = now_ms();
                    }
                }
                if !sup.is_alive() {
                    slot_guard.discard_active().await;
                } else {
                    slot_guard.release_active();
                }
                Ok(self.result(req, record, session_id, &slot_id, harness, tier, turn, fence, auth_slot, None))
            }
            Err(err) => {
                reservation.release_now();
                let frame = auth_slot.as_ref().and_then(|_| quota_frame(&err));
                if let (Some(slot), Some(frame)) = (auth_slot.as_ref(), frame) {
                    // Credential exhausted mid-session: carry context into a fresh
                    // session on the next credential slot via a capsule while holding
                    // `pending_session_spawns`.
                    self.auth_pool.mark_exhausted(slot, &frame, now_ms());
                    if let Err(refusal) =
                        self.verify_recovery_guards(session_id, slot, is_arena, await_perm, await_q, record)
                    {
                        if !sup.is_alive() {
                            slot_guard.discard_active().await;
                        } else {
                            slot_guard.release_active();
                        }
                        return Err(refusal);
                    }
                    let capsule = tokio::time::timeout(self.close_budget(), sup.export_capsule(fence))
                        .await
                        .ok()
                        .and_then(Result::ok);
                    let _failover_spawn_guard = slot_guard.discard_active_and_reserve_spawn().await;
                    let decision = build_failover_route_decision(req, session_id, shared_session, capsule);
                    return self
                        .run_fresh_inner(
                            req,
                            record,
                            decision,
                            deadline,
                            timeout_ms,
                            Some((slot.clone(), frame.reason)),
                        )
                        .await;
                }
                if !sup.is_alive() {
                    slot_guard.discard_active().await;
                } else {
                    slot_guard.release_active();
                }
                Err(err)
            }
        }
    }

    // ----------------------------------------------------------------- fresh

    async fn run_fresh(
        &self,
        req: &TaskRequest,
        record: &TaskRecord,
        decision: RouteDecision,
        deadline: Instant,
        timeout_ms: u64,
    ) -> Result<TaskResult> {
        self.run_fresh_inner(req, record, decision, deadline, timeout_ms, None).await
    }

    #[allow(clippy::too_many_lines)]
    async fn run_fresh_inner(
        &self,
        req: &TaskRequest,
        record: &TaskRecord,
        decision: RouteDecision,
        deadline: Instant,
        timeout_ms: u64,
        mut exhausted_from: Option<(String, String)>,
    ) -> Result<TaskResult> {
        let (session_id, reuse_warm, workspace_mode, mut import, dedicated, shared, teardown, min_tier) = match decision
        {
            RouteDecision::Fresh { session_id, reuse_warm_sandbox, workspace_mode, import } => {
                (session_id, reuse_warm_sandbox, workspace_mode, import, false, false, false, req.effective_min_tier())
            }
            RouteDecision::Shared { session_id, min_tier, workspace_mode, import } => {
                (session_id, true, workspace_mode, import, false, true, false, min_tier)
            }
            RouteDecision::Dedicated { session_id, min_tier, teardown_on_complete, import } => (
                session_id,
                false,
                WorkspaceIsolation::CleanScratch,
                import,
                true,
                false,
                teardown_on_complete,
                min_tier,
            ),
            RouteDecision::Reuse { session_id } => return Err(SwarmError::SessionBusy(session_id)),
        };
        let workspace: WorkspaceKey = (workspace_mode, req.workspace.clone());
        let mut last_err: Option<SwarmError> = None;
        let mut previous: Option<HarnessKind> = None;

        let harness_chain = req.harness_chain();
        for (chain_idx, harness) in harness_chain.iter().cloned().enumerate() {
            let Some(driver) = self.registry.get(&harness) else { continue };
            let has_more_harnesses = harness_chain[chain_idx + 1..]
                .iter()
                .any(|h| self.registry.get(h).is_some_and(|d| d.capabilities().satisfies(&req.required_capabilities)));
            if !driver.capabilities().satisfies(&req.required_capabilities) {
                last_err = Some(SwarmError::NoCapacity(format!("harness `{harness}` lacks required capabilities")));
                continue;
            }
            if let Some(prev) = previous.replace(harness.clone()) {
                let reason = last_err.as_ref().map_or_else(|| "unavailable".to_owned(), ToString::to_string);
                record.emit(SwarmEventKind::HarnessFallback { from: prev, to: harness.clone(), reason });
                self.metrics.inc_counter("agent_swarm_harness_fallbacks_total", &[("to", &harness.as_wire())], 1);
            }
            let wire = harness.as_wire();
            let pooled = self.auth_pool.has_provider(&wire);
            let attempts = if pooled {
                self.auth_pool.status(now_ms()).iter().filter(|s| s.provider == wire).count() + 1
            } else {
                1
            };

            for _attempt in 0..attempts {
                if record.cancel.is_cancelled() {
                    return Err(SwarmError::Cancelled);
                }
                if Instant::now() >= deadline {
                    return Err(SwarmError::Timeout(timeout_ms));
                }
                let raw_lease: Option<SlotLease> = if pooled {
                    match self.auth_pool.acquire(&wire, now_ms()) {
                        Ok(lease) => Some(lease),
                        Err(e @ SwarmError::QuotaExhausted { .. }) => {
                            last_err = Some(e);
                            break;
                        }
                        Err(e) => return Err(e),
                    }
                } else {
                    None
                };
                let mut auth_lease = AuthLeaseGuard::new(&self.auth_pool, raw_lease);
                if let (Some((from, reason)), Some(lease)) = (exhausted_from.take(), auth_lease.as_ref()) {
                    record.emit(SwarmEventKind::QuotaRotated {
                        from_slot: from,
                        to_slot: lease.slot_id.clone(),
                        reason,
                    });
                    self.metrics.inc_counter("agent_swarm_quota_rotations_total", &[("provider", &wire)], 1);
                }
                let payer = auth_lease.as_ref().map(|l| l.payer);
                let mut reservation = BudgetReservationGuard::new(&self.ledger, self.reserve(req, payer)?);
                let (slot_id, mut slot_guard) = if shared {
                    match self
                        .obtain_shared_slot(
                            &harness,
                            min_tier,
                            req,
                            &workspace,
                            &session_id,
                            &record.cancel,
                            deadline,
                            timeout_ms,
                        )
                        .await
                    {
                        Ok(pair) => pair,
                        Err(e) => {
                            if matches!(e, SwarmError::NoCapacity(_)) {
                                last_err = Some(e);
                                break;
                            }
                            return Err(e);
                        }
                    }
                } else {
                    match self
                        .obtain_slot(
                            &harness,
                            min_tier,
                            req,
                            dedicated,
                            reuse_warm,
                            &workspace,
                            &record.cancel,
                            deadline,
                            timeout_ms,
                        )
                        .await
                    {
                        Ok(pair) => pair,
                        Err(e) => {
                            if matches!(e, SwarmError::NoCapacity(_)) {
                                last_err = Some(e);
                                break;
                            }
                            return Err(e);
                        }
                    }
                };
                if record.cancel.is_cancelled() {
                    slot_guard.abort_pre_session().await;
                    return Err(SwarmError::Cancelled);
                }
                if Instant::now() >= deadline {
                    slot_guard.abort_pre_session().await;
                    return Err(SwarmError::Timeout(timeout_ms));
                }

                let mut session_handle_override: Option<SandboxHandle> = None;
                if shared {
                    let target = {
                        let st = self.state.lock();
                        st.pool.get(&slot_id).map(|slot| (Arc::clone(&slot.provider), slot.handle.clone()))
                    };
                    let Some((provider, base_handle)) = target else {
                        slot_guard.abort_pre_session().await;
                        return Err(SwarmError::Sandbox(format!("slot `{slot_id}` vanished")));
                    };
                    // Register cleanup before running `prepare_session` so even a
                    // mid-flight cancellation removes any partially created dirs.
                    slot_guard.attach_shared_cleanup(Arc::clone(&provider), base_handle.clone());
                    let prep_fut = provider.prepare_session(&base_handle, session_id.as_str());
                    tokio::pin!(prep_fut);
                    let prepared = tokio::select! {
                        biased;
                        () = record.cancel.cancelled() => Err(SwarmError::Cancelled),
                        () = tokio::time::sleep_until(deadline) => Err(SwarmError::Timeout(timeout_ms)),
                        res = &mut prep_fut => res,
                    };
                    match prepared {
                        Ok(scoped) => {
                            session_handle_override = Some(scoped);
                        }
                        Err(e) => {
                            slot_guard.abort_pre_session().await;
                            return Err(e);
                        }
                    }
                    if record.cancel.is_cancelled() {
                        slot_guard.abort_pre_session().await;
                        return Err(SwarmError::Cancelled);
                    }
                    if Instant::now() >= deadline {
                        slot_guard.abort_pre_session().await;
                        return Err(SwarmError::Timeout(timeout_ms));
                    }
                }

                let tier = self.state.lock().pool.get(&slot_id).map_or(SandboxTier::LocalProcess, |s| s.tier);
                record.emit(SwarmEventKind::Routed {
                    slot_id: slot_id.clone(),
                    harness: harness.clone(),
                    tier,
                    policy: req.policy.label().into(),
                });

                let started = {
                    let start_fut = self.start_session(
                        &driver,
                        &slot_id,
                        &session_id,
                        req,
                        auth_lease.as_ref(),
                        import.as_ref(),
                        session_handle_override.as_ref(),
                    );
                    tokio::pin!(start_fut);
                    let res = tokio::select! {
                        biased;
                        () = record.cancel.cancelled() => Err(SwarmError::Cancelled),
                        () = tokio::time::sleep_until(deadline) => Err(SwarmError::Timeout(timeout_ms)),
                        res = &mut start_fut => res,
                    };
                    match res {
                        Ok((sup, report, mcp_guard)) => {
                            if record.cancel.is_cancelled() {
                                let _ = tokio::time::timeout(self.close_budget(), sup.close()).await;
                                drop(mcp_guard);
                                Err(SwarmError::Cancelled)
                            } else if Instant::now() >= deadline {
                                let _ = tokio::time::timeout(self.close_budget(), sup.close()).await;
                                drop(mcp_guard);
                                Err(SwarmError::Timeout(timeout_ms))
                            } else {
                                Ok((sup, report, mcp_guard))
                            }
                        }
                        Err(e) => Err(e),
                    }
                };
                let (sup, report, mcp_guard) = match started {
                    Ok(x) => x,
                    Err(e) => {
                        reservation.release_now();
                        let quota_hit =
                            auth_lease.as_ref().and_then(|l| quota_frame(&e).map(|f| (l.slot_id.clone(), f)));
                        auth_lease.release_now();
                        slot_guard.abort_pre_session().await;
                        if let Some((auth_slot_id, frame)) = quota_hit {
                            self.auth_pool.mark_exhausted(&auth_slot_id, &frame, now_ms());
                            exhausted_from = Some((auth_slot_id, frame.reason));
                            last_err = Some(e);
                            continue;
                        }
                        if has_more_harnesses && is_fallback_eligible_error(&e) {
                            last_err = Some(e);
                            break;
                        }
                        return Err(e);
                    }
                };
                let fence = self.fences.issue();
                {
                    let mut st = self.state.lock();
                    if let Some(slot) = st.pool.get_mut(&slot_id) {
                        if !shared {
                            slot.session = Some(session_id.clone());
                        }
                        slot.dirty = true;
                    }
                    let bound_auth_slot = auth_lease.as_ref().map(|l| l.slot_id.clone());
                    let is_arena_pool =
                        bound_auth_slot.as_deref().is_some_and(|s| self.cfg.arena_auth_slots.contains(s));
                    st.sessions.insert(
                        session_id.clone(),
                        SessionEntry {
                            supervisor: Arc::clone(&sup),
                            slot_id: slot_id.clone(),
                            harness: harness.clone(),
                            tenant_id: req.tenant_id.clone(),
                            fence,
                            auth_slot: bound_auth_slot,
                            payer,
                            last_used_ms: now_ms(),
                            busy: true,
                            shared_session: shared,
                            is_arena_pool,
                            awaiting_permission: false,
                            awaiting_question_answer: false,
                            _mcp_route_guard: mcp_guard,
                        },
                    );
                }
                slot_guard.promote_to_active(session_id.clone(), dedicated && teardown, Arc::clone(&sup));
                record.set_session(&session_id);
                record.emit(SwarmEventKind::SessionStarted { session_id: session_id.clone(), reused: false });
                if let Some(report) = &report {
                    record.emit(SwarmEventKind::CapsuleImported { report: report.clone() });
                }

                slot_guard.mark_in_turn();
                let outcome = self.run_turn(record, &sup, &req.prompt, deadline, timeout_ms).await;
                match outcome {
                    Ok(turn) => {
                        reservation.commit(&turn.usage);
                        let auth = auth_lease.release_and_take_slot_id();
                        self.store_capsule(&sup, fence, req.tenant_id.as_deref()).await;
                        {
                            let mut st = self.state.lock();
                            if let Some(s) = st.pool.get_mut(&slot_id) {
                                s.tasks_served += 1;
                                s.last_used_ms = now_ms();
                            }
                            if let Some(e) = st.sessions.get_mut(&session_id) {
                                e.last_used_ms = now_ms();
                            }
                        }
                        if (dedicated && teardown) || !sup.is_alive() {
                            slot_guard.discard_active().await;
                        } else {
                            slot_guard.release_active();
                        }
                        return Ok(self.result(
                            req,
                            record,
                            &session_id,
                            &slot_id,
                            harness,
                            tier,
                            turn,
                            fence,
                            auth,
                            report,
                        ));
                    }
                    Err(err) => {
                        reservation.release_now();
                        let quota_hit =
                            auth_lease.as_ref().and_then(|l| quota_frame(&err).map(|f| (l.slot_id.clone(), f)));
                        auth_lease.release_now();
                        if let Some((auth_slot_id, frame)) = quota_hit {
                            self.auth_pool.mark_exhausted(&auth_slot_id, &frame, now_ms());
                            if let Ok(Ok(capsule)) =
                                tokio::time::timeout(self.close_budget(), sup.export_capsule(fence)).await
                            {
                                if !capsule.turns.is_empty() {
                                    import = Some(capsule);
                                }
                            }
                            slot_guard.discard_active().await;
                            exhausted_from = Some((auth_slot_id, frame.reason));
                            last_err = Some(SwarmError::QuotaExhausted { retry_after_ms: Some(frame.retry_after_ms) });
                            continue;
                        }
                        let will_fallback = has_more_harnesses && is_fallback_eligible_error(&err);
                        if will_fallback || (dedicated && teardown) || !sup.is_alive() {
                            slot_guard.discard_active().await;
                        } else {
                            slot_guard.release_active();
                        }
                        if will_fallback {
                            last_err = Some(err);
                            break;
                        }
                        return Err(err);
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| SwarmError::NoCapacity("no eligible harness".into())))
    }

    #[allow(clippy::too_many_arguments)]
    fn result(
        &self,
        req: &TaskRequest,
        record: &TaskRecord,
        session_id: &SessionId,
        slot_id: &SlotId,
        harness: HarnessKind,
        tier: SandboxTier,
        turn: TurnOutcome,
        fence: FenceToken,
        auth_slot: Option<String>,
        loss_report: Option<LossReport>,
    ) -> TaskResult {
        if let Some(ref prov) = turn.provenance {
            let provider = match prov.provider_used.as_deref() {
                Some("cloudflare_workers_ai") => "cloudflare_workers_ai",
                Some("direct_api") => "direct_api",
                Some(p) if p.starts_with("cloudflare_ai_gateway:") => "cloudflare_ai_gateway",
                _ => "other",
            };
            let cache_hit = if prov.gateway_cache_hit { "true" } else { "false" };
            let exhausted = if prov.free_quota_exhausted { "true" } else { "false" };
            self.metrics.inc_counter(
                "agent_swarm_gateway_requests_total",
                &[("provider", provider), ("cache_hit", cache_hit), ("free_quota_exhausted", exhausted)],
                1,
            );
            if prov.fallback_reason.is_some() {
                self.metrics.inc_counter("agent_swarm_gateway_fallbacks_total", &[("provider", provider)], 1);
            }
        }
        TaskResult {
            task_id: req.task_id.clone(),
            session_id: session_id.clone(),
            slot_id: slot_id.clone(),
            harness,
            tier,
            status: TaskStatus::Completed,
            output: turn.text,
            error: None,
            fence,
            usage: turn.usage,
            auth_slot,
            loss_report,
            last_event_seq: record.last_seq(),
            tool_calls_count: turn.tool_calls_count,
            tool_names: turn.tool_names,
            web_searches_count: turn.web_searches_count,
            provenance: turn.provenance,
        }
    }

    fn reserve(&self, req: &TaskRequest, payer: Option<PayerMode>) -> Result<Option<Reservation>> {
        let effective_payer =
            payer.unwrap_or(if self.cfg.allow_caller_payer { req.payer } else { self.cfg.default_payer });
        let scope =
            BudgetScope { tenant: req.tenant_id.clone().unwrap_or_else(|| "default".into()), payer: effective_payer };
        let budgeted = self.ledger.snapshot().into_iter().any(|s| s.scope == scope && s.budget_micro_usd.is_some());
        if !budgeted {
            let mut known = self.known_ledger_scopes.lock();
            if !known.contains(&scope) {
                if known.len() >= self.cfg.max_ledger_scopes {
                    return Ok(None);
                }
                known.insert(scope.clone());
            }
        }
        let floor = self.cfg.min_reservation_micro_usd.max(1);
        let raw = req.budget_micro_usd.unwrap_or(self.cfg.default_reservation_micro_usd);
        let amount = if budgeted { raw.max(floor) } else { raw };
        self.ledger.reserve(&scope, amount).map(Some)
    }

    // ------------------------------------------------------------------ turn

    fn close_budget(&self) -> Duration {
        Duration::from_millis(self.cfg.cancel_grace_ms.max(5_000))
    }

    async fn run_turn(
        &self,
        record: &TaskRecord,
        sup: &Arc<SessionSupervisor>,
        prompt: &str,
        deadline: Instant,
        timeout_ms: u64,
    ) -> Result<TurnOutcome> {
        if record.cancel.is_cancelled() {
            return Err(SwarmError::Cancelled);
        }
        if Instant::now() >= deadline {
            return Err(SwarmError::Timeout(timeout_ms));
        }
        let (_, mut rx) = sup.subscribe(sup.last_seq());
        let grace = Duration::from_millis(self.cfg.cancel_grace_ms.max(1));
        let mut cancel_sent = false;
        let mut timed_out = false;
        let mut grace_expired = false;
        let mut grace_deadline: Option<Instant> = None;
        let result = {
            let fut = sup.prompt(prompt);
            tokio::pin!(fut);
            loop {
                tokio::select! {
                    biased;
                    () = async {
                        match grace_deadline {
                            Some(gd) => tokio::time::sleep_until(gd).await,
                            None => std::future::pending().await,
                        }
                    }, if grace_deadline.is_some() => {
                        grace_expired = true;
                        break if timed_out {
                            Err(SwarmError::Timeout(timeout_ms))
                        } else {
                            Err(SwarmError::Cancelled)
                        };
                    }
                    r = &mut fut => break r,
                    () = record.cancel.cancelled(), if !cancel_sent => {
                        cancel_sent = true;
                        grace_deadline = Some(Instant::now() + grace);
                        sup.cancel();
                    }
                    () = tokio::time::sleep_until(deadline), if !timed_out && !cancel_sent => {
                        timed_out = true;
                        cancel_sent = true;
                        grace_deadline = Some(Instant::now() + grace);
                        sup.cancel();
                    }
                    ev = rx.recv() => {
                        match ev {
                            Ok(ev) => {
                                record.emit(ev.kind);
                            }
                            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                                record.emit(SwarmEventKind::Log {
                                    level: "warn".into(),
                                    message: format!("event_buffer_gap: skipped {skipped} event(s)"),
                                });
                            }
                            Err(broadcast::error::RecvError::Closed) => {}
                        }
                    }
                }
            }
        };
        loop {
            match rx.try_recv() {
                Ok(ev) => {
                    record.emit(ev.kind);
                }
                Err(broadcast::error::TryRecvError::Lagged(skipped)) => {
                    record.emit(SwarmEventKind::Log {
                        level: "warn".into(),
                        message: format!("event_buffer_gap: skipped {skipped} event(s)"),
                    });
                }
                Err(broadcast::error::TryRecvError::Empty | broadcast::error::TryRecvError::Closed) => break,
            }
        }
        if grace_expired {
            // `fut` has been dropped above so `sup.slot` is unlocked; force-close
            // the wedged session so its child process group is terminated and
            // reaped and the slot is released immediately.
            let budget = Duration::from_millis(self.cfg.cancel_grace_ms.clamp(500, 5_000));
            if tokio::time::timeout(budget, sup.close()).await.is_err() {
                tracing::warn!(session = %sup.session_id(), "force-closing wedged session exceeded close budget");
            }
        }
        match result {
            Err(SwarmError::Cancelled) if timed_out => Err(SwarmError::Timeout(timeout_ms)),
            Ok(turn) => {
                if turn.usage != agent_swarm_core::Usage::default() {
                    record.emit(SwarmEventKind::UsageUpdate { usage: turn.usage });
                }
                Ok(turn)
            }
            other => other,
        }
    }

    // ----------------------------------------------------------------- slots

    fn track_cleanup(&self, handle: tokio::task::JoinHandle<()>) {
        let mut list = self.in_flight_cleanups.lock();
        list.retain(|h| !h.is_finished());
        list.push(handle);
    }

    fn provider_for(&self, min_tier: SandboxTier, multi_tenant: bool) -> Result<Arc<dyn SandboxProvider>> {
        let required = self.cfg.tier_policy.required(min_tier, multi_tenant);
        for p in &self.providers {
            if self.cfg.tier_policy.check(min_tier, multi_tenant, p.tier()).is_ok() {
                return Ok(Arc::clone(p));
            }
        }
        let offered = self.providers.last().map_or(SandboxTier::LocalProcess, |p| p.tier());
        Err(SwarmError::TierPolicyViolation { required, offered })
    }

    fn release_shared_reservation(&self, slot_id: &SlotId, session_id: &SessionId) {
        if let Some(slot) = self.state.lock().pool.get_mut(slot_id) {
            slot.active_sessions.remove(session_id);
            slot.last_used_ms = now_ms();
        }
        self.slot_freed.notify_waiters();
    }

    #[allow(clippy::too_many_arguments)]
    async fn create_slot(
        &self,
        harness: &HarnessKind,
        provider: Arc<dyn SandboxProvider>,
        req: Option<&TaskRequest>,
        workspace: &WorkspaceKey,
        dedicated: bool,
        shared: bool,
        initial_shared_session: Option<&SessionId>,
        state: SlotState,
    ) -> Result<SlotId> {
        self.create_slot_inner(
            harness,
            provider,
            req,
            workspace,
            dedicated,
            shared,
            initial_shared_session,
            state,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn create_slot_inner(
        &self,
        harness: &HarnessKind,
        provider: Arc<dyn SandboxProvider>,
        req: Option<&TaskRequest>,
        workspace: &WorkspaceKey,
        dedicated: bool,
        shared: bool,
        initial_shared_session: Option<&SessionId>,
        state: SlotState,
        cancel_guard: Option<(&CancellationToken, Instant, u64)>,
    ) -> Result<SlotId> {
        if let Some((cancel, deadline, timeout_ms)) = cancel_guard {
            if cancel.is_cancelled() {
                return Err(SwarmError::Cancelled);
            }
            if Instant::now() >= deadline {
                return Err(SwarmError::Timeout(timeout_ms));
            }
        }
        let _in_flight_create = InFlightCreateGuard::new(&self.in_flight_creates);
        let slot_id = SlotId::random();
        let mut labels = std::collections::BTreeMap::new();
        labels.insert("agent-swarm.slot".to_owned(), slot_id.to_string());
        labels.insert("agent-swarm.harness".to_owned(), harness.as_wire());
        let network = match &self.sentinel_proxy_url {
            Some(proxy_url) => NetworkMode::ProxyOnly { proxy_url: proxy_url.clone() },
            None => NetworkMode::None,
        };
        let tenant_id = req.and_then(|r| r.tenant_id.clone());
        let spec = SandboxSpec {
            sandbox_id: Some(dns_safe_sandbox_id(&slot_id)),
            tenant_id: tenant_id.clone(),
            min_tier: provider.tier(),
            multi_tenant: req.is_some_and(|r| r.multi_tenant),
            source_workspace: workspace.1.clone(),
            workspace_mode: workspace.0,
            network,
            labels,
            isolation_mode: req.and_then(|r| r.isolation_mode).unwrap_or_default(),
            ..SandboxSpec::default()
        };
        let handle = if let Some((cancel, deadline, timeout_ms)) = cancel_guard {
            struct CreateTaskDropGuard<'a> {
                orch: &'a SwarmOrchestrator,
                task: Option<tokio::task::JoinHandle<Result<SandboxHandle>>>,
                provider: Arc<dyn SandboxProvider>,
            }
            impl Drop for CreateTaskDropGuard<'_> {
                fn drop(&mut self) {
                    if let Some(task) = self.task.take() {
                        let provider = Arc::clone(&self.provider);
                        let cleanup = tokio::spawn(async move {
                            if let Ok(Ok(handle)) = task.await {
                                let _ = provider.destroy(&handle).await;
                            }
                        });
                        self.orch.track_cleanup(cleanup);
                    }
                }
            }
            let spawn_provider = Arc::clone(&provider);
            let cleanup_provider = Arc::clone(&provider);
            let mut guard = CreateTaskDropGuard {
                orch: self,
                task: Some(tokio::spawn(async move { spawn_provider.create(&spec).await })),
                provider: Arc::clone(&provider),
            };
            tokio::select! {
                biased;
                joined = async { guard.task.as_mut().expect("create task present").await } => {
                    guard.task = None;
                    let handle = joined.map_err(|e| SwarmError::Sandbox(format!("sandbox create task failed: {e}")))??;
                    if cancel.is_cancelled() {
                        let _ = cleanup_provider.destroy(&handle).await;
                        return Err(SwarmError::Cancelled);
                    }
                    if Instant::now() >= deadline {
                        let _ = cleanup_provider.destroy(&handle).await;
                        return Err(SwarmError::Timeout(timeout_ms));
                    }
                    handle
                }
                () = cancel.cancelled() => {
                    drop(guard);
                    return Err(SwarmError::Cancelled);
                }
                () = tokio::time::sleep_until(deadline) => {
                    drop(guard);
                    return Err(SwarmError::Timeout(timeout_ms));
                }
            }
        } else {
            provider.create(&spec).await?
        };
        let mut active_sessions = BTreeSet::new();
        if shared {
            if let Some(sid) = initial_shared_session {
                active_sessions.insert(sid.clone());
            }
        }
        let multi_tenant = req.is_some_and(|r| r.multi_tenant);
        let record = SlotRecord {
            id: slot_id.clone(),
            harness: harness.clone(),
            tier: handle.tier,
            provider,
            handle,
            state,
            session: None,
            tasks_served: 0,
            dedicated,
            tenant_id,
            multi_tenant,
            shared,
            active_sessions,
            dirty: false,
            last_used_ms: now_ms(),
            workspace: workspace.clone(),
        };
        self.state.lock().pool.insert(record);
        Ok(slot_id)
    }

    async fn close_session_entry(&self, session_id: &SessionId, entry: &SessionEntry) {
        let budget = self.close_budget();
        let _ = tokio::time::timeout(
            budget,
            self.store_capsule(&entry.supervisor, entry.fence, entry.tenant_id.as_deref()),
        )
        .await;
        match tokio::time::timeout(budget, entry.supervisor.close()).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::warn!(session = %session_id, error = %e, "session close failed"),
            Err(_) => tracing::warn!(session = %session_id, "session close exceeded budget"),
        }
    }

    async fn evict_victim_slot_cancellable(
        &self,
        victim_slot: Option<Box<SlotRecord>>,
        evicted_entries: Vec<(SessionId, SessionEntry)>,
        cancel: &CancellationToken,
        deadline: Instant,
        timeout_ms: u64,
    ) -> Result<()> {
        let mut victim_guard = VictimSlotGuard::new(self, victim_slot, evicted_entries);
        tokio::select! {
            biased;
            () = cancel.cancelled() => Err(SwarmError::Cancelled),
            () = tokio::time::sleep_until(deadline) => Err(SwarmError::Timeout(timeout_ms)),
            () = victim_guard.finish() => Ok(()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn obtain_shared_slot(
        &self,
        harness: &HarnessKind,
        min_tier: SandboxTier,
        req: &TaskRequest,
        workspace: &WorkspaceKey,
        session_id: &SessionId,
        cancel: &CancellationToken,
        deadline: Instant,
        timeout_ms: u64,
    ) -> Result<(SlotId, SlotTurnGuard<'_>)> {
        let provider = self.provider_for(min_tier, req.multi_tenant)?;
        let required = self.cfg.tier_policy.required(min_tier, req.multi_tenant);
        let max_per_slot = self.cfg.max_sessions_per_shared_sandbox.max(1);
        let max_slots = self.cfg.max_slots_for(harness);
        let tenant = req.tenant_id.clone();
        let multi_tenant = req.multi_tenant;
        let key: SharedCreateKey = (harness.clone(), provider.tier(), tenant.clone(), multi_tenant, workspace.clone());
        let wait_deadline = deadline.min(Instant::now() + Duration::from_millis(self.cfg.slot_wait_timeout_ms));
        loop {
            if cancel.is_cancelled() {
                return Err(SwarmError::Cancelled);
            }
            if Instant::now() >= deadline {
                return Err(SwarmError::Timeout(timeout_ms));
            }
            let notified = self.slot_freed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let plan = {
                let mut st = self.state.lock();
                if let Some(slot_id) = st.pool.pick_for_shared(
                    harness,
                    required,
                    tenant.as_deref(),
                    multi_tenant,
                    workspace,
                    max_per_slot,
                    session_id,
                ) {
                    SharedSlotPlan::Picked(slot_id)
                } else if let Some((slot_id, victim_sid)) = st.pool.pick_shared_for_session_eviction(
                    harness,
                    required,
                    tenant.as_deref(),
                    multi_tenant,
                    workspace,
                    |sid| {
                        st.sessions.get(sid).and_then(|e| {
                            if e.busy {
                                None
                            } else if !e.supervisor.is_alive() {
                                Some(0)
                            } else {
                                Some(e.last_used_ms.max(1))
                            }
                        })
                    },
                ) {
                    if let Some(evicted_entry) = st.sessions.remove(&victim_sid) {
                        if let Some(slot) = st.pool.get_mut(&slot_id) {
                            slot.active_sessions.remove(&victim_sid);
                            slot.active_sessions.insert(session_id.clone());
                            let prov = Arc::clone(&slot.provider);
                            let base_handle = slot.handle.clone();
                            SharedSlotPlan::EvictedSession {
                                slot_id,
                                evicted_sid: victim_sid,
                                evicted_entry: Box::new(evicted_entry),
                                provider: prov,
                                base_handle: Box::new(base_handle),
                            }
                        } else {
                            SharedSlotPlan::Wait
                        }
                    } else {
                        SharedSlotPlan::Wait
                    }
                } else if st.pending_shared_creates.get(&key).copied().unwrap_or(0) > 0 {
                    // Another concurrent shared_sandbox task is already booting a
                    // warm sandbox for this exact (harness, tier, tenant, workspace):
                    // wait and share it once ready.
                    SharedSlotPlan::Wait
                } else {
                    let pending = st.pending_creates.get(harness).copied().unwrap_or(0);
                    if st.pool.count_pooled(harness) + pending < max_slots {
                        *st.pending_creates.entry(harness.clone()).or_insert(0) += 1;
                        *st.pending_shared_creates.entry(key.clone()).or_insert(0) += 1;
                        SharedSlotPlan::Create
                    } else if let Some(victim_id) = st.pool.lru_evictable_idle(harness, |sid, is_shared| {
                        if is_shared {
                            st.sessions.get(sid).is_some_and(|e| !e.busy)
                        } else {
                            st.sessions.get(sid).is_none_or(|e| !e.busy)
                        }
                    }) {
                        let (victim_slot, evicted_entries) = extract_victim_slot(&mut st, &victim_id);
                        *st.pending_creates.entry(harness.clone()).or_insert(0) += 1;
                        *st.pending_shared_creates.entry(key.clone()).or_insert(0) += 1;
                        SharedSlotPlan::EvictThenCreate(victim_slot, evicted_entries)
                    } else {
                        SharedSlotPlan::Wait
                    }
                }
            };
            match plan {
                SharedSlotPlan::Picked(slot_id) => {
                    let guard = SlotTurnGuard::shared_pre_session(self, slot_id.clone(), session_id.clone());
                    return Ok((slot_id, guard));
                }
                SharedSlotPlan::EvictedSession { slot_id, evicted_sid, evicted_entry, provider, base_handle } => {
                    let guard = SlotTurnGuard::shared_pre_session(self, slot_id.clone(), session_id.clone());
                    let mut evicted_guard =
                        EvictedSessionGuard::shared(self, evicted_sid, evicted_entry, provider, base_handle);
                    let evict_res = tokio::select! {
                        biased;
                        () = cancel.cancelled() => Err(SwarmError::Cancelled),
                        () = tokio::time::sleep_until(deadline) => Err(SwarmError::Timeout(timeout_ms)),
                        () = evicted_guard.finish() => Ok(()),
                    };
                    if let Err(err) = evict_res {
                        drop(evicted_guard);
                        guard.abort_pre_session().await;
                        return Err(err);
                    }
                    if cancel.is_cancelled() {
                        guard.abort_pre_session().await;
                        return Err(SwarmError::Cancelled);
                    }
                    if Instant::now() >= deadline {
                        guard.abort_pre_session().await;
                        return Err(SwarmError::Timeout(timeout_ms));
                    }
                    return Ok((slot_id, guard));
                }
                SharedSlotPlan::Wait => {
                    if Instant::now() >= deadline {
                        return Err(SwarmError::Timeout(timeout_ms));
                    }
                    if Instant::now() >= wait_deadline {
                        return Err(SwarmError::NoCapacity(format!("no free shared slot for harness `{harness}`")));
                    }
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => return Err(SwarmError::Cancelled),
                        _ = tokio::time::timeout_at(wait_deadline, notified) => {}
                    }
                }
                SharedSlotPlan::Create => {
                    let _pending_guard =
                        PendingCreateGuard::new(&self.state, &self.slot_freed, harness.clone(), Some(key.clone()));
                    let slot_id = self
                        .create_slot_inner(
                            harness,
                            Arc::clone(&provider),
                            Some(req),
                            workspace,
                            false,
                            true,
                            Some(session_id),
                            SlotState::Idle,
                            Some((cancel, deadline, timeout_ms)),
                        )
                        .await?;
                    let guard = SlotTurnGuard::shared_pre_session(self, slot_id.clone(), session_id.clone());
                    return Ok((slot_id, guard));
                }
                SharedSlotPlan::EvictThenCreate(victim_slot, evicted_entries) => {
                    let _pending_guard =
                        PendingCreateGuard::new(&self.state, &self.slot_freed, harness.clone(), Some(key.clone()));
                    self.evict_victim_slot_cancellable(victim_slot, evicted_entries, cancel, deadline, timeout_ms)
                        .await?;
                    let slot_id = self
                        .create_slot_inner(
                            harness,
                            Arc::clone(&provider),
                            Some(req),
                            workspace,
                            false,
                            true,
                            Some(session_id),
                            SlotState::Idle,
                            Some((cancel, deadline, timeout_ms)),
                        )
                        .await?;
                    let guard = SlotTurnGuard::shared_pre_session(self, slot_id.clone(), session_id.clone());
                    return Ok((slot_id, guard));
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn obtain_slot(
        &self,
        harness: &HarnessKind,
        min_tier: SandboxTier,
        req: &TaskRequest,
        dedicated: bool,
        reuse_warm: bool,
        workspace: &WorkspaceKey,
        cancel: &CancellationToken,
        deadline: Instant,
        timeout_ms: u64,
    ) -> Result<(SlotId, SlotTurnGuard<'_>)> {
        let provider = self.provider_for(min_tier, req.multi_tenant)?;
        let required = self.cfg.tier_policy.required(min_tier, req.multi_tenant);
        if dedicated {
            let max_dedicated = self.cfg.max_dedicated_sandboxes;
            if max_dedicated == 0 {
                return Err(SwarmError::NoCapacity(
                    "dedicated sandboxes disabled (max_dedicated_sandboxes = 0)".into(),
                ));
            }
            let wait_deadline = deadline.min(Instant::now() + Duration::from_millis(self.cfg.slot_wait_timeout_ms));
            enum DedicatedPlan {
                Create,
                EvictThenCreate(Option<Box<SlotRecord>>, Vec<(SessionId, SessionEntry)>),
                Wait,
            }
            loop {
                if cancel.is_cancelled() {
                    return Err(SwarmError::Cancelled);
                }
                if Instant::now() >= deadline {
                    return Err(SwarmError::Timeout(timeout_ms));
                }
                let notified = self.slot_freed.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                let plan = {
                    let mut st = self.state.lock();
                    if st.pool.count_dedicated() + st.pending_dedicated_creates < max_dedicated {
                        st.pending_dedicated_creates += 1;
                        DedicatedPlan::Create
                    } else if let Some(victim_id) = st.pool.lru_evictable_dedicated(|sid, is_shared| {
                        if is_shared {
                            st.sessions.get(sid).is_some_and(|e| !e.busy)
                        } else {
                            st.sessions.get(sid).is_none_or(|e| !e.busy)
                        }
                    }) {
                        let (victim_slot, evicted_entries) = extract_victim_slot(&mut st, &victim_id);
                        st.pending_dedicated_creates += 1;
                        DedicatedPlan::EvictThenCreate(victim_slot, evicted_entries)
                    } else {
                        DedicatedPlan::Wait
                    }
                };
                match plan {
                    DedicatedPlan::Create => {
                        let _guard = PendingDedicatedGuard { state: &self.state, slot_freed: &self.slot_freed };
                        let slot_id = self
                            .create_slot_inner(
                                harness,
                                Arc::clone(&provider),
                                Some(req),
                                workspace,
                                true,
                                false,
                                None,
                                SlotState::Busy,
                                Some((cancel, deadline, timeout_ms)),
                            )
                            .await?;
                        let guard = SlotTurnGuard::exclusive_pre_session(self, slot_id.clone(), true);
                        return Ok((slot_id, guard));
                    }
                    DedicatedPlan::EvictThenCreate(victim_slot, evicted_entries) => {
                        let _guard = PendingDedicatedGuard { state: &self.state, slot_freed: &self.slot_freed };
                        self.evict_victim_slot_cancellable(victim_slot, evicted_entries, cancel, deadline, timeout_ms)
                            .await?;
                        let slot_id = self
                            .create_slot_inner(
                                harness,
                                Arc::clone(&provider),
                                Some(req),
                                workspace,
                                true,
                                false,
                                None,
                                SlotState::Busy,
                                Some((cancel, deadline, timeout_ms)),
                            )
                            .await?;
                        let guard = SlotTurnGuard::exclusive_pre_session(self, slot_id.clone(), true);
                        return Ok((slot_id, guard));
                    }
                    DedicatedPlan::Wait => {
                        if Instant::now() >= deadline {
                            return Err(SwarmError::Timeout(timeout_ms));
                        }
                        if Instant::now() >= wait_deadline {
                            return Err(SwarmError::NoCapacity(format!(
                                "dedicated sandbox pool saturated (max_dedicated_sandboxes = {max_dedicated})"
                            )));
                        }
                        tokio::select! {
                            biased;
                            () = cancel.cancelled() => return Err(SwarmError::Cancelled),
                            _ = tokio::time::timeout_at(wait_deadline, notified) => {}
                        }
                    }
                }
            }
        }
        let max_slots = self.cfg.max_slots_for(harness);
        let wait_deadline = deadline.min(Instant::now() + Duration::from_millis(self.cfg.slot_wait_timeout_ms));
        loop {
            if cancel.is_cancelled() {
                return Err(SwarmError::Cancelled);
            }
            if Instant::now() >= deadline {
                return Err(SwarmError::Timeout(timeout_ms));
            }
            let notified = self.slot_freed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let plan = {
                let mut st = self.state.lock();
                let picked = if reuse_warm {
                    st.pool.pick_for_fresh(
                        harness,
                        required,
                        req.tenant_id.as_deref(),
                        req.multi_tenant,
                        workspace,
                        &req.prompt,
                        &self.kv,
                    )
                } else {
                    None
                };
                if let Some(pick) = picked {
                    let evicted_entry =
                        pick.evict.as_ref().and_then(|old| st.sessions.remove(old).map(|e| (old.clone(), Box::new(e))));
                    SlotPlan::Picked { pick, evicted_entry }
                } else {
                    let pending = st.pending_creates.get(harness).copied().unwrap_or(0);
                    if st.pool.count_pooled(harness) + pending < max_slots {
                        *st.pending_creates.entry(harness.clone()).or_insert(0) += 1;
                        SlotPlan::Create
                    } else if let Some(victim_id) = st.pool.lru_evictable_idle(harness, |sid, is_shared| {
                        if is_shared {
                            st.sessions.get(sid).is_some_and(|e| !e.busy)
                        } else {
                            st.sessions.get(sid).is_none_or(|e| !e.busy)
                        }
                    }) {
                        let (victim_slot, evicted_entries) = extract_victim_slot(&mut st, &victim_id);
                        *st.pending_creates.entry(harness.clone()).or_insert(0) += 1;
                        SlotPlan::EvictThenCreate(victim_slot, evicted_entries)
                    } else {
                        SlotPlan::Wait
                    }
                }
            };
            match plan {
                SlotPlan::Picked { pick, evicted_entry } => {
                    let mut guard = SlotTurnGuard::exclusive_pre_session(self, pick.slot_id.clone(), false);
                    if let Some((old_sid, old_entry)) = evicted_entry {
                        let mut evicted_guard = EvictedSessionGuard::exclusive(self, old_sid, old_entry);
                        let evict_res = tokio::select! {
                            biased;
                            () = cancel.cancelled() => Err(SwarmError::Cancelled),
                            () = tokio::time::sleep_until(deadline) => Err(SwarmError::Timeout(timeout_ms)),
                            () = evicted_guard.finish() => Ok(()),
                        };
                        if let Err(err) = evict_res {
                            // Keep the exclusive slot busy until the evicted session finishes
                            // closing in the background so no concurrent task resets its dirs.
                            guard.disarm();
                            evicted_guard.release_exclusive_on_drop(pick.slot_id);
                            return Err(err);
                        }
                    }
                    if pick.needs_reset {
                        let target = {
                            let st = self.state.lock();
                            st.pool.get(&pick.slot_id).map(|s| (Arc::clone(&s.provider), s.handle.clone()))
                        };
                        if let Some((p, h)) = target {
                            let reset_fut = p.reset_slot(&h);
                            tokio::pin!(reset_fut);
                            let reset_res = tokio::select! {
                                biased;
                                () = cancel.cancelled() => Err(SwarmError::Cancelled),
                                () = tokio::time::sleep_until(deadline) => Err(SwarmError::Timeout(timeout_ms)),
                                res = &mut reset_fut => res,
                            };
                            if let Err(e) = reset_res {
                                guard.destroy_pre_session().await;
                                return Err(e);
                            }
                        }
                        if let Some(s) = self.state.lock().pool.get_mut(&pick.slot_id) {
                            s.dirty = false;
                        }
                    }
                    if cancel.is_cancelled() {
                        guard.abort_pre_session().await;
                        return Err(SwarmError::Cancelled);
                    }
                    if Instant::now() >= deadline {
                        guard.abort_pre_session().await;
                        return Err(SwarmError::Timeout(timeout_ms));
                    }
                    return Ok((pick.slot_id, guard));
                }
                SlotPlan::Create => {
                    let _pending_guard = PendingCreateGuard::new(&self.state, &self.slot_freed, harness.clone(), None);
                    let slot_id = self
                        .create_slot_inner(
                            harness,
                            Arc::clone(&provider),
                            Some(req),
                            workspace,
                            false,
                            false,
                            None,
                            SlotState::Busy,
                            Some((cancel, deadline, timeout_ms)),
                        )
                        .await?;
                    let guard = SlotTurnGuard::exclusive_pre_session(self, slot_id.clone(), false);
                    return Ok((slot_id, guard));
                }
                SlotPlan::EvictThenCreate(victim_slot, evicted_entries) => {
                    let _pending_guard = PendingCreateGuard::new(&self.state, &self.slot_freed, harness.clone(), None);
                    self.evict_victim_slot_cancellable(victim_slot, evicted_entries, cancel, deadline, timeout_ms)
                        .await?;
                    let slot_id = self
                        .create_slot_inner(
                            harness,
                            Arc::clone(&provider),
                            Some(req),
                            workspace,
                            false,
                            false,
                            None,
                            SlotState::Busy,
                            Some((cancel, deadline, timeout_ms)),
                        )
                        .await?;
                    let guard = SlotTurnGuard::exclusive_pre_session(self, slot_id.clone(), false);
                    return Ok((slot_id, guard));
                }
                SlotPlan::Wait => {
                    if Instant::now() >= deadline {
                        return Err(SwarmError::Timeout(timeout_ms));
                    }
                    if Instant::now() >= wait_deadline {
                        return Err(SwarmError::NoCapacity(format!("no free slot for harness `{harness}`")));
                    }
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => return Err(SwarmError::Cancelled),
                        _ = tokio::time::timeout_at(wait_deadline, notified) => {}
                    }
                }
            }
        }
    }

    /// Mark a turn finished on `session_id` and release the slot if non-shared.
    fn finish_session_turn(&self, slot_id: &SlotId, session_id: &SessionId, shared_session: bool) {
        if !shared_session {
            self.release_slot(slot_id, Some(session_id));
            return;
        }
        {
            let mut st = self.state.lock();
            if let Some(entry) = st.sessions.get_mut(session_id) {
                entry.busy = false;
            }
            if let Some(slot) = st.pool.get_mut(slot_id) {
                slot.last_used_ms = now_ms();
            }
        }
        self.slot_freed.notify_waiters();
    }

    /// Mark a slot idle again (keeping `session` bound on non-shared slots) and wake waiters.
    fn release_slot(&self, slot_id: &SlotId, session: Option<&SessionId>) {
        {
            let mut st = self.state.lock();
            if let Some(sid) = session {
                if let Some(entry) = st.sessions.get_mut(sid) {
                    entry.busy = false;
                }
            }
            let alive = session.is_some_and(|s| st.sessions.contains_key(s));
            if let Some(slot) = st.pool.get_mut(slot_id) {
                if slot.state == SlotState::Busy {
                    slot.state = SlotState::Idle;
                }
                if !slot.shared && alive {
                    slot.session = session.cloned();
                }
                slot.last_used_ms = now_ms();
            }
        }
        self.slot_freed.notify_waiters();
    }

    /// Destroy (or for pooled slots with `destroy == false`, just free) a slot.
    async fn retire_slot(&self, slot_id: &SlotId, destroy: bool) {
        let removed = {
            let mut st = self.state.lock();
            if destroy {
                st.pool.remove(slot_id)
            } else {
                if let Some(s) = st.pool.get_mut(slot_id) {
                    if s.state == SlotState::Busy {
                        s.state = SlotState::Idle;
                    }
                    s.session = None;
                    s.dirty = true;
                    s.last_used_ms = now_ms();
                }
                None
            }
        };
        if let Some(slot) = removed {
            if let Err(e) = slot.provider.destroy(&slot.handle).await {
                tracing::warn!(slot = %slot.id, error = %e, "failed to destroy sandbox");
            }
        }
        self.slot_freed.notify_waiters();
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_session(
        &self,
        driver: &Arc<dyn AgentHarnessDriver>,
        slot_id: &SlotId,
        session_id: &SessionId,
        req: &TaskRequest,
        lease: Option<&SlotLease>,
        import: Option<&SessionCapsule>,
        handle_override: Option<&SandboxHandle>,
    ) -> Result<(Arc<SessionSupervisor>, Option<LossReport>, Option<McpRouteGuard>)> {
        let (provider, handle) = {
            let st = self.state.lock();
            let slot = st.pool.get(slot_id).ok_or_else(|| SwarmError::Sandbox(format!("slot `{slot_id}` vanished")))?;
            (Arc::clone(&slot.provider), handle_override.cloned().unwrap_or_else(|| slot.handle.clone()))
        };
        let resolved_mcp = validate_and_merge_mcp_servers(
            &self.cfg.default_mcp_servers,
            &req.mcp_servers,
            &self.cfg.allowed_mcp_url_prefixes,
            &|key| std::env::var(key).ok(),
        )?;
        let mut mcp_secrets = Vec::new();
        let mut proxied_inputs = Vec::new();
        for spec in &resolved_mcp {
            mcp_secrets.extend(spec.secret_values());
            match &spec.transport {
                McpTransportSpec::Http { url, headers } => {
                    proxied_inputs.push((spec.name.clone(), url.clone(), headers.clone()));
                }
                McpTransportSpec::Sse { headers, .. } if !headers.is_empty() => {
                    return Err(SwarmError::InvalidRequest(format!(
                        "MCP server `{}`: SSE transport with headers is unsupported; use HTTP transport",
                        spec.name
                    )));
                }
                _ => {}
            }
        }
        let (proxy_urls, mcp_guard) = if proxied_inputs.is_empty() {
            (BTreeMap::new(), None)
        } else {
            let (urls, guard) = self.mcp_proxy.register_routes(session_id, &proxied_inputs)?;
            mcp_secrets.extend(guard.tokens().iter().cloned());
            (urls, Some(guard))
        };
        let sanitized_mcp_json: Vec<serde_json::Value> = resolved_mcp
            .iter()
            .map(|spec| match proxy_urls.get(&spec.name) {
                Some(proxy_url) => McpServerSpec {
                    name: spec.name.clone(),
                    transport: McpTransportSpec::Http { url: proxy_url.clone(), headers: BTreeMap::new() },
                }
                .to_acp_json(),
                None => spec.to_acp_json(),
            })
            .collect();

        let mut redactor = self.redactor_for(Some(req));
        if !mcp_secrets.is_empty() {
            redactor = redactor.with_secrets(mcp_secrets);
        }
        let wrapper = Arc::new(SandboxProcessWrapper::new(provider, handle.clone()));
        let mut ctx = SessionContext::new(session_id.clone(), handle.workdir.clone())
            .with_wrapper(wrapper)
            .with_additional_dirs(self.cfg.additional_dirs.clone())
            .with_redactor(redactor.clone());
        ctx.mcp_servers = sanitized_mcp_json;
        ctx.permission_mode = self.cfg.permission_mode;
        match self.cfg.permission_mode {
            PermissionMode::AllowOnce => {}
            PermissionMode::ReadOnlyAndMcp => {
                let server_names: Vec<String> = resolved_mcp.iter().map(|s| s.name.clone()).collect();
                ctx.permission_hook = Arc::new(AllowReadOnlyAndMcpPolicy::new(server_names));
            }
            PermissionMode::WorkdirWriteAndMcp => {
                let server_names: Vec<String> = resolved_mcp.iter().map(|s| s.name.clone()).collect();
                ctx.permission_hook = Arc::new(AllowReadOnlyAndMcpPolicy::new(server_names).with_workdir_writes(true));
            }
        }
        ctx.env = req.env.clone();
        ctx.metadata = req.metadata.clone();
        let is_direct_api = driver.kind() == HarnessKind::DirectApi;
        let use_surrogates = !is_direct_api;
        if let Some(lease) = lease {
            if is_direct_api {
                // A leased credential only ever goes to an operator-chosen endpoint: drop caller
                // URL overrides before the slot's own environment is merged in.
                ctx.env.retain(|k, _| !agent_swarm_harnesses::direct_api::is_url_override_env_key(k));
            }
            for (k, v) in &lease.config_env {
                ctx.env.insert(k.clone(), v.clone());
                if !req.env.contains_key(k)
                    || (is_direct_api && agent_swarm_harnesses::direct_api::is_url_override_env_key(k))
                {
                    ctx.non_secret_env_keys.insert(k.clone());
                }
            }
            for (k, v) in &lease.env {
                ctx.non_secret_env_keys.remove(k);
                if use_surrogates && let Some(surrogate) = self.surrogates.get(&(lease.slot_id.clone(), k.clone())) {
                    ctx.env.insert(k.clone(), surrogate.clone());
                } else if use_surrogates && self.sentinel_proxy_url.is_some() {
                    return Err(SwarmError::InvalidRequest(format!(
                        "sentinel egress proxy is enabled, but credential `{k}` on slot `{}` has no registered surrogate (configure sentinel.surrogate_hosts or sentinel.allowed_hosts before startup)",
                        lease.slot_id
                    )));
                } else {
                    // Nothing will swap a surrogate here: either no sentinel proxy is running, or
                    // this is `direct_api`, which calls the upstream in-process and bypasses it.
                    ctx.env.insert(k.clone(), v.clone());
                }
            }
            ctx.env.insert("SWARM_AUTH_SLOT".into(), lease.slot_id.clone());
        }
        ctx.model = req.model.clone();
        let permission_preamble = if self.cfg.inject_permission_instructions {
            let perm_ctx = PermissionInstructionContext {
                workdir: ctx.workdir.to_string_lossy().into_owned(),
                read_only_dirs: driver.session_read_roots(&ctx),
                mcp_servers: resolved_mcp.iter().map(|s| s.name.clone()).collect(),
                allow_sandboxed_shell: driver.allows_sandboxed_shell(&ctx),
            };
            self.cfg.permission_mode.render_instructions(&perm_ctx).map(|s| redactor.redact(&s))
        } else {
            None
        };
        match import {
            Some(capsule) => {
                let imported = driver.import_capsule(ctx, capsule).await.map_err(|e| scrub_error(&redactor, e))?;
                let sup = SessionSupervisor::new(imported.session, self.cfg.replay_capacity).with_redactor(redactor);
                sup.seed_transcript(capsule.turns.clone());
                let combined_preamble = match (permission_preamble, imported.preamble) {
                    (Some(perm), Some(cap)) => Some(format!("{perm}\n\n{cap}")),
                    (Some(perm), None) => Some(perm),
                    (None, Some(cap)) => Some(cap),
                    (None, None) => None,
                };
                if let Some(pre) = combined_preamble {
                    sup.set_preamble(pre);
                }
                Ok((Arc::new(sup), Some(imported.report), mcp_guard))
            }
            None => {
                let session = driver.start_session(ctx).await.map_err(|e| scrub_error(&redactor, e))?;
                let sup = SessionSupervisor::new(session, self.cfg.replay_capacity).with_redactor(redactor);
                if let Some(pre) = permission_preamble {
                    sup.set_preamble(pre);
                }
                Ok((Arc::new(sup), None, mcp_guard))
            }
        }
    }

    // -------------------------------------------------------------- sessions

    async fn store_capsule(&self, sup: &SessionSupervisor, fence: FenceToken, tenant_id: Option<&str>) {
        if let Ok(capsule) = sup.export_capsule(fence).await {
            let mut capsule = scrub_capsule(&self.redactor_for(None), capsule);
            truncate_capsule_to_budget(&mut capsule, self.cfg.max_capsule_bytes);
            let mut st = self.state.lock();
            let sid = capsule.session_id.clone();
            if st
                .capsules
                .insert(sid.clone(), StoredCapsule { capsule, tenant_id: tenant_id.map(str::to_owned) })
                .is_none()
            {
                st.capsule_order.push_back(sid);
            }
            while st.capsule_order.len() > self.cfg.capsule_retention {
                if let Some(old) = st.capsule_order.pop_front() {
                    st.capsules.remove(&old);
                }
            }
        }
    }

    /// Atomically remove and close an idle session without TOCTOU races against
    /// concurrent `run_reuse`, `obtain_slot`, or `run_maintenance`.
    async fn discard_session_if_idle(&self, session_id: &SessionId) -> DiscardOutcome {
        self.discard_session_if_idle_for_tenant(session_id, None).await
    }

    async fn discard_session_if_idle_for_tenant(
        &self,
        session_id: &SessionId,
        caller_tenant: Option<&str>,
    ) -> DiscardOutcome {
        let extracted = {
            let mut st = self.state.lock();
            let Some(e) = st.sessions.get(session_id) else {
                return DiscardOutcome::NotFound;
            };
            if !Self::tenant_matches(e.tenant_id.as_deref(), caller_tenant) {
                return DiscardOutcome::NotFound;
            }
            let busy =
                e.busy || (!e.shared_session && st.pool.get(&e.slot_id).is_some_and(|s| s.state != SlotState::Idle));
            if busy {
                return DiscardOutcome::Busy;
            }
            let Some(entry) = st.sessions.remove(session_id) else {
                return DiscardOutcome::NotFound;
            };
            record_retired_fence(&mut st, session_id, entry.fence, self.cfg.capsule_retention);
            let slot_id = entry.slot_id.clone();
            let shared_session = entry.shared_session;
            let (dedicated, shared_cleanup) = match st.pool.get_mut(&slot_id) {
                Some(slot) => {
                    if shared_session {
                        (slot.dedicated, Some((Arc::clone(&slot.provider), slot.handle.clone())))
                    } else {
                        slot.state = SlotState::Busy;
                        if slot.session.as_ref() == Some(session_id) {
                            slot.session = None;
                        }
                        (slot.dedicated, None)
                    }
                }
                None => (false, None),
            };
            (entry, slot_id, shared_session, dedicated, shared_cleanup)
        };
        let (entry, slot_id, shared_session, dedicated, shared_cleanup) = extracted;
        let guard = if shared_session {
            let mut g = SlotTurnGuard::shared_pre_session(self, slot_id, session_id.clone());
            if let Some((provider, base_handle)) = shared_cleanup {
                g.attach_shared_cleanup(provider, base_handle);
            }
            g
        } else {
            SlotTurnGuard::exclusive_pre_session(self, slot_id, dedicated)
        };
        self.close_session_entry(session_id, &entry).await;
        guard.abort_pre_session().await;
        DiscardOutcome::Discarded
    }

    /// Unconditionally remove a session (used by `shutdown()`): export its capsule,
    /// close the agent, clean up any per-session shared-sandbox dirs, and free
    /// (pooled) or destroy (dedicated) its slot.
    async fn discard_session(&self, session_id: &SessionId) {
        let entry = self.state.lock().sessions.remove(session_id);
        let Some(entry) = entry else { return };
        let slot_id = entry.slot_id.clone();
        let shared_session = entry.shared_session;
        self.close_session_entry(session_id, &entry).await;
        let (dedicated, shared_cleanup) = {
            let mut st = self.state.lock();
            match st.pool.get_mut(&slot_id) {
                Some(slot) => {
                    if slot.session.as_ref() == Some(session_id) {
                        slot.session = None;
                        if !slot.shared && slot.state == SlotState::Busy {
                            slot.state = SlotState::Idle;
                        }
                    }
                    let cleanup = if shared_session {
                        slot.active_sessions.remove(session_id);
                        slot.last_used_ms = now_ms();
                        Some((Arc::clone(&slot.provider), slot.handle.clone()))
                    } else {
                        None
                    };
                    (slot.dedicated, cleanup)
                }
                None => (false, None),
            }
        };
        if let Some((provider, base_handle)) = shared_cleanup {
            if let Err(e) = provider.cleanup_session(&base_handle, session_id.as_str()).await {
                tracing::warn!(session = %session_id, error = %e, "shared session cleanup failed");
            }
        }
        if dedicated {
            self.retire_slot(&slot_id, true).await;
        } else {
            self.slot_freed.notify_waiters();
        }
    }

    /// Export a portable capsule for a live or recently closed session.
    pub async fn export_capsule(&self, session_id: &SessionId) -> Result<SessionCapsule> {
        self.export_capsule_for_tenant(session_id, None).await
    }

    /// Export a portable capsule scoped to `caller_tenant`, bounded by `close_budget`.
    pub async fn export_capsule_for_tenant(
        &self,
        session_id: &SessionId,
        caller_tenant: Option<&str>,
    ) -> Result<SessionCapsule> {
        let redactor = self.redactor_for(None);
        let live = {
            let st = self.state.lock();
            st.sessions
                .get(session_id)
                .filter(|e| Self::tenant_matches(e.tenant_id.as_deref(), caller_tenant))
                .map(|e| (Arc::clone(&e.supervisor), e.fence))
        };
        if let Some((sup, fence)) = live {
            let budget = self.close_budget();
            let timeout_ms = budget.as_millis().min(u128::from(u64::MAX)) as u64;
            return match tokio::time::timeout(budget, sup.export_capsule(fence)).await {
                Ok(Ok(c)) => Ok(scrub_capsule(&redactor, c)),
                Ok(Err(e)) => Err(scrub_error(&redactor, e)),
                Err(_) => Err(SwarmError::Timeout(timeout_ms)),
            };
        }
        self.state
            .lock()
            .capsules
            .get(session_id)
            .filter(|c| Self::tenant_matches(c.tenant_id.as_deref(), caller_tenant))
            .map(|c| scrub_capsule(&redactor, c.capsule.clone()))
            .ok_or_else(|| SwarmError::SessionNotFound(session_id.clone()))
    }

    /// Close a live session (its capsule stays available for import).
    pub async fn close_session(&self, session_id: &SessionId) -> Result<bool> {
        self.close_session_for_tenant(session_id, None).await
    }

    /// Close a live session owned by `caller_tenant`.
    pub async fn close_session_for_tenant(&self, session_id: &SessionId, caller_tenant: Option<&str>) -> Result<bool> {
        match self.discard_session_if_idle_for_tenant(session_id, caller_tenant).await {
            DiscardOutcome::NotFound => Ok(false),
            DiscardOutcome::Busy => Err(SwarmError::SessionBusy(session_id.clone())),
            DiscardOutcome::Discarded => Ok(true),
        }
    }

    /// Current fence of a live session.
    pub fn session_fence(&self, session_id: &SessionId) -> Option<FenceToken> {
        self.state.lock().sessions.get(session_id).map(|e| e.fence)
    }

    // ---------------------------------------------------------------- status

    /// Pool status.
    pub fn pool_status(&self) -> PoolStatus {
        let st = self.state.lock();
        PoolStatus { slots: st.pool.snapshot(), queue_depth: self.queue.len(), live_sessions: st.sessions.len() }
    }

    /// Current in-flight slot creation counts `(total_pending, pending_shared)` across all harnesses.
    pub fn pending_create_counts(&self) -> (usize, usize) {
        let st = self.state.lock();
        let total = st.pending_creates.values().sum();
        let shared = st.pending_shared_creates.values().sum();
        (total, shared)
    }

    /// Quota status.
    pub fn quota_status(&self) -> QuotaStatusView {
        QuotaStatusView { auth_slots: self.auth_pool.status(now_ms()), ledger: self.ledger.snapshot() }
    }

    /// Tiered model selector, orchestrator-mode workflow planner, and reset scheduler.
    pub fn tiered_dispatcher(&self) -> &Arc<TieredTaskDispatcher> {
        &self.tiered_dispatcher
    }

    /// Prometheus text exposition.
    pub fn render_metrics(&self) -> String {
        let pool = self.pool_status();
        #[allow(clippy::cast_precision_loss)]
        {
            self.metrics.set_gauge("agent_swarm_queue_depth", &[], pool.queue_depth as f64);
            self.metrics.set_gauge("agent_swarm_live_sessions", &[], pool.live_sessions as f64);
            for state in ["idle", "busy", "draining"] {
                let n = pool
                    .slots
                    .iter()
                    .filter(|s| {
                        matches!(
                            (state, s.state),
                            ("idle", SlotState::Idle) | ("busy", SlotState::Busy) | ("draining", SlotState::Draining)
                        )
                    })
                    .count();
                self.metrics.set_gauge("agent_swarm_slots", &[("state", state)], n as f64);
            }
            let (in_flight, eff_limit, cur_limit, mem_pct) = self.limiter.snapshot();
            self.metrics.set_gauge("agent_swarm_concurrency_in_flight", &[], in_flight as f64);
            self.metrics.set_gauge("agent_swarm_concurrency_effective_limit", &[], eff_limit as f64);
            self.metrics.set_gauge("agent_swarm_concurrency_limit", &[], cur_limit as f64);
            self.metrics.set_gauge("agent_swarm_memory_pressure_pct", &[], f64::from(mem_pct));
        }
        let quota = self.quota_status();
        render_prometheus(&self.metrics, &quota.auth_slots, &quota.ledger)
    }

    // ----------------------------------------------------------- maintenance

    /// Pre-create warm slots up to each spec's `min_warm`.
    pub async fn warm_up(&self) -> Result<usize> {
        let mut created = 0;
        for spec in self.cfg.warm_pools.clone() {
            let provider = self.provider_for(spec.tier, false)?;
            loop {
                let reserved = {
                    let mut st = self.state.lock();
                    let pending = st.pending_creates.get(&spec.harness).copied().unwrap_or(0);
                    let have = st.pool.count_pooled(&spec.harness) + pending;
                    if have < spec.min_warm && have < self.cfg.max_slots_for(&spec.harness) {
                        *st.pending_creates.entry(spec.harness.clone()).or_insert(0) += 1;
                        true
                    } else {
                        false
                    }
                };
                if !reserved {
                    break;
                }
                let _pending_guard = PendingCreateGuard::new(&self.state, &self.slot_freed, spec.harness.clone(), None);
                let ws: WorkspaceKey = (WorkspaceIsolation::CleanScratch, None);
                self.create_slot(&spec.harness, Arc::clone(&provider), None, &ws, false, false, None, SlotState::Idle)
                    .await?;
                created += 1;
            }
        }
        if created > 0 {
            self.slot_freed.notify_waiters();
        }
        Ok(created)
    }

    /// One maintenance pass: reap dead sessions, evict idle sessions past TTL,
    /// repair orphaned busy slots, evict stale empty shared slots, health-probe
    /// clean idle slots, re-warm, and reap provider orphans.
    pub async fn run_maintenance(&self) -> Result<MaintenanceReport> {
        let mut report = MaintenanceReport::default();
        let now = now_ms();
        let (dead, idle): (Vec<SessionId>, Vec<SessionId>) = {
            let st = self.state.lock();
            let mut dead = Vec::new();
            let mut idle = Vec::new();
            for (sid, e) in &st.sessions {
                let busy = e.busy
                    || (!e.shared_session && st.pool.get(&e.slot_id).is_some_and(|s| s.state == SlotState::Busy));
                if busy {
                    continue;
                }
                if !e.supervisor.is_alive() {
                    dead.push(sid.clone());
                } else if now.saturating_sub(e.last_used_ms) > self.cfg.session_idle_ttl_ms {
                    idle.push(sid.clone());
                }
            }
            (dead, idle)
        };
        for sid in &dead {
            if self.discard_session_if_idle(sid).await == DiscardOutcome::Discarded {
                report.dead_sessions += 1;
            }
        }
        for sid in &idle {
            if self.discard_session_if_idle(sid).await == DiscardOutcome::Discarded {
                report.idle_evicted += 1;
            }
        }

        // Repair any orphaned Busy exclusive slots whose bound session is gone
        // or already marked non-busy, evict idle empty shared slots past TTL,
        // and scale idle exclusive pooled slots past TTL down to `min_warm`.
        let stale_shared: Vec<SlotRecord> = {
            let mut st = self.state.lock();
            let live_busy: HashMap<SessionId, bool> = st.sessions.iter().map(|(k, v)| (k.clone(), v.busy)).collect();
            let mut pooled_counts: HashMap<HarnessKind, usize> = HashMap::new();
            let mut exclusive_idle_candidates: Vec<(u64, SlotId, HarnessKind)> = Vec::new();
            let mut stale_ids = Vec::new();
            for s in st.pool.values_mut() {
                if !s.dedicated {
                    *pooled_counts.entry(s.harness.clone()).or_insert(0) += 1;
                }
                if s.shared {
                    // Shared slots must never hold an exclusive `slot.session` pointer.
                    if s.session.is_some() {
                        s.session = None;
                    }
                    if !s.dedicated
                        && s.state == SlotState::Idle
                        && s.active_sessions.is_empty()
                        && now.saturating_sub(s.last_used_ms) > self.cfg.session_idle_ttl_ms
                    {
                        stale_ids.push(s.id.clone());
                        if let Some(c) = pooled_counts.get_mut(&s.harness) {
                            *c = c.saturating_sub(1);
                        }
                    }
                } else if s.state == SlotState::Busy {
                    if let Some(ref sid) = s.session {
                        match live_busy.get(sid) {
                            None => {
                                s.state = SlotState::Idle;
                                s.session = None;
                                s.last_used_ms = now;
                            }
                            Some(false) => {
                                s.state = SlotState::Idle;
                                s.last_used_ms = now;
                            }
                            Some(true) => {}
                        }
                    }
                } else if !s.dedicated
                    && s.state == SlotState::Idle
                    && s.session.is_none()
                    && now.saturating_sub(s.last_used_ms) > self.cfg.session_idle_ttl_ms
                {
                    exclusive_idle_candidates.push((s.last_used_ms, s.id.clone(), s.harness.clone()));
                }
            }
            exclusive_idle_candidates.sort_by_key(|(last_used, id, _)| (*last_used, id.clone()));
            for (_last_used, id, harness) in exclusive_idle_candidates {
                let min_warm = self.cfg.spec_for(&harness).map_or(0, |sp| sp.min_warm);
                let count = pooled_counts.get_mut(&harness);
                if let Some(c) = count {
                    if *c > min_warm {
                        *c -= 1;
                        stale_ids.push(id);
                    }
                }
            }
            stale_ids.into_iter().filter_map(|id| st.pool.remove(&id)).collect()
        };
        let had_stale_shared = !stale_shared.is_empty();
        for slot in stale_shared {
            let mut guard = VictimSlotGuard::new(self, Some(Box::new(slot)), Vec::new());
            guard.finish().await;
        }
        if had_stale_shared {
            self.slot_freed.notify_waiters();
        }

        let candidate_ids: Vec<SlotId> = {
            let st = self.state.lock();
            st.pool
                .ids()
                .into_iter()
                .filter(|id| {
                    st.pool.get(id).is_some_and(|s| {
                        s.state == SlotState::Idle && s.session.is_none() && s.active_sessions.is_empty()
                    })
                })
                .collect()
        };
        // Probe in small bounded batches (4 at a time), transitioning each slot
        // to `Draining` only while its own probe executes and waking waiters
        // immediately as each healthy slot returns to `Idle`.
        const PROBE_BATCH_SIZE: usize = 4;
        for chunk in candidate_ids.chunks(PROBE_BATCH_SIZE) {
            let mut active_ids = Vec::with_capacity(chunk.len());
            let mut join_set = tokio::task::JoinSet::new();
            for id in chunk {
                let claimed = {
                    let mut st = self.state.lock();
                    st.pool.get_mut(id).and_then(|s| {
                        if s.state == SlotState::Idle && s.session.is_none() && s.active_sessions.is_empty() {
                            s.state = SlotState::Draining;
                            Some((id.clone(), Arc::clone(&s.provider), s.handle.clone()))
                        } else {
                            None
                        }
                    })
                };
                if let Some((slot_id, provider, handle)) = claimed {
                    active_ids.push(slot_id.clone());
                    join_set.spawn(async move {
                        let ok = provider
                            .exec(&handle, ProcessSpec::new("true"), Duration::from_secs(10))
                            .await
                            .is_ok_and(|o| o.exit_code == 0);
                        (slot_id, ok)
                    });
                }
            }
            struct BatchProbeGuard<'a> {
                state: &'a Mutex<State>,
                slot_freed: &'a Notify,
                ids: Vec<SlotId>,
            }
            impl Drop for BatchProbeGuard<'_> {
                fn drop(&mut self) {
                    if self.ids.is_empty() {
                        return;
                    }
                    {
                        let mut st = self.state.lock();
                        for id in &self.ids {
                            if let Some(s) = st.pool.get_mut(id) {
                                if s.state == SlotState::Draining {
                                    s.state = SlotState::Idle;
                                }
                            }
                        }
                    }
                    self.slot_freed.notify_waiters();
                }
            }
            let mut guard = BatchProbeGuard { state: &self.state, slot_freed: &self.slot_freed, ids: active_ids };
            while let Some(res) = join_set.join_next().await {
                if let Ok((slot_id, ok)) = res {
                    guard.ids.retain(|p| p != &slot_id);
                    if ok {
                        if let Some(s) = self.state.lock().pool.get_mut(&slot_id) {
                            if s.state == SlotState::Draining {
                                s.state = SlotState::Idle;
                            }
                        }
                        self.slot_freed.notify_waiters();
                    } else {
                        self.retire_slot(&slot_id, true).await;
                        report.unhealthy_slots += 1;
                    }
                }
            }
        }
        match self.warm_up().await {
            Ok(warmed) => report.warmed = warmed,
            Err(err) => {
                tracing::warn!(error = %self.scrub_error(err), "warm_up failed during maintenance; continuing to reap orphans");
            }
        }
        // NOTE: Do NOT call `tiered_dispatcher.tick_scheduler()` here without
        // executing its returned `ProbeRecovery`/`Prewarm` actions, because
        // `tick()` mutates `last_probe_at_epoch_ms` and would silently steal
        // due probes from the external driver/poller.
        for p in &self.providers {
            report.orphans_reaped += p.reap_orphans().await.unwrap_or(0);
        }
        Ok(report)
    }

    /// Graceful drain: stop accepting work, cancel queued tasks, wait for
    /// running tasks (up to `grace`), then close every session and destroy
    /// every sandbox.
    pub async fn shutdown(&self, grace: Duration) {
        self.queue.close();
        self.limiter.close();
        while let Some(q) = self.queue.try_pop() {
            q.record.finish(Err(SwarmError::Cancelled));
        }
        let capped_grace = grace.min(Duration::from_secs(3600));
        let deadline = Instant::now().checked_add(capped_grace).unwrap_or_else(Instant::now);
        while {
            let st = self.state.lock();
            st.pool.busy_count() > 0 || st.sessions.values().any(|e| e.busy)
        } && Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let records: Vec<Arc<TaskRecord>> = self.tasks.lock().map.values().cloned().collect();
        for r in records {
            r.cancel.cancel();
        }
        // Wait briefly for any cancelled in-flight slot creations (pooled or
        // dedicated) to unwind and register their background destroy handles
        // before draining slots.
        let unwind_deadline =
            Instant::now().checked_add(capped_grace.max(Duration::from_secs(5))).unwrap_or_else(Instant::now);
        while (self.pending_create_counts().0 > 0 || self.in_flight_creates.load(Ordering::SeqCst) > 0)
            && Instant::now() < unwind_deadline
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let sessions: Vec<SessionId> = self.state.lock().sessions.keys().cloned().collect();
        for sid in sessions {
            self.discard_session(&sid).await;
        }
        let slots = self.state.lock().pool.ids();
        for id in slots {
            self.retire_slot(&id, true).await;
        }
        let cleanup_deadline =
            Instant::now().checked_add(capped_grace.max(Duration::from_secs(10))).unwrap_or_else(Instant::now);
        loop {
            let pending: Vec<_> = {
                let mut list = self.in_flight_cleanups.lock();
                std::mem::take(&mut *list)
            };
            if pending.is_empty() {
                break;
            }
            for handle in pending {
                let remaining = cleanup_deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let _ = tokio::time::timeout(remaining, handle).await;
            }
            if Instant::now() >= cleanup_deadline {
                break;
            }
        }
        self.mcp_proxy.shutdown();
        let sentinel = self.sentinel.lock().take();
        if let Some(sentinel) = sentinel {
            sentinel.shutdown().await;
        }
    }
}

fn record_retired_fence(st: &mut State, sid: &SessionId, fence: FenceToken, cap: usize) {
    let cap = cap.max(64);
    if st.retired_fences.insert(sid.clone(), fence).is_none() {
        st.retired_fence_order.push_back(sid.clone());
    }
    while st.retired_fence_order.len() > cap {
        if let Some(old) = st.retired_fence_order.pop_front() {
            st.retired_fences.remove(&old);
        }
    }
}

fn record_last_recovery(st: &mut State, sid: &SessionId, now: u64, cap: usize) {
    let cap = cap.max(64);
    if st.last_recovery_at_ms.insert(sid.clone(), now).is_none() {
        st.last_recovery_order.push_back(sid.clone());
    }
    while st.last_recovery_order.len() > cap {
        if let Some(old) = st.last_recovery_order.pop_front() {
            st.last_recovery_at_ms.remove(&old);
        }
    }
}

fn truncate_capsule_to_budget(capsule: &mut SessionCapsule, max_bytes: usize) {
    let budget = max_bytes.max(1024);
    let est = |c: &SessionCapsule| -> usize {
        let mut n = c.session_id.as_str().len()
            + c.summary.as_ref().map_or(0, String::len)
            + c.workspace_ref.as_ref().map_or(0, String::len);
        for (k, v) in &c.metadata {
            n = n.saturating_add(k.len()).saturating_add(v.len());
        }
        for t in &c.turns {
            n = n.saturating_add(t.content.len()).saturating_add(16);
        }
        n
    };
    while est(capsule) > budget && !capsule.turns.is_empty() {
        capsule.turns.remove(0);
    }
}

/// Normalize a [`SlotId`] (e.g. `slot_<hex>`) into a DNS-1123-safe sandbox id
/// (`slot-<hex>`, `<= 55` bytes so providers can append suffixes like `-egress`
/// within Kubernetes's 63-byte DNS-1123 label limit).
fn dns_safe_sandbox_id(slot_id: &SlotId) -> String {
    let mut out = String::with_capacity(slot_id.as_str().len());
    for b in slot_id.as_str().bytes() {
        if b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' {
            out.push(b as char);
        } else if b.is_ascii_uppercase() {
            out.push(b.to_ascii_lowercase() as char);
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    let mut s = if trimmed.is_empty() { "sbx-0".to_owned() } else { trimmed.to_owned() };
    s.truncate(55);
    while s.ends_with('-') {
        s.pop();
    }
    if s.is_empty() { "sbx-0".to_owned() } else { s }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_swarm_quota::AuthSlot;
    use agent_swarm_sandbox::{LocalProcessConfig, LocalProcessProvider};

    #[tokio::test]
    async fn redactor_cache_reuses_base_and_invalidates_on_auth_pool_update() {
        let dir = tempfile::tempdir().unwrap();
        let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join("sb"))).unwrap());
        let pool = Arc::new(AuthPool::new(
            PoolStrategy::default(),
            vec![
                AuthSlot::new("s1", "codex", "a@example.test", PayerMode::NativeSubscription)
                    .with_env("API_KEY", "canary-initial-pool-secret-1111"),
            ],
        ));
        let orch = SwarmOrchestrator::builder().provider(provider).auth_pool(Arc::clone(&pool)).build().unwrap();

        let v_initial = pool.secret_version();
        let req_plain = TaskRequest::new(HarnessKind::Codex, "hello");
        let r1 = orch.redactor_for(Some(&req_plain));
        assert!(r1.contains_leak("canary-initial-pool-secret-1111"));
        assert_eq!(orch.base_redactor.lock().0, v_initial);

        // Request with its own env secret extends base without poisoning base cache.
        let mut req_extra = TaskRequest::new(HarnessKind::Codex, "hello");
        req_extra.env.insert("REQ_TOKEN".into(), "canary-per-request-secret-2222".into());
        let r_extra = orch.redactor_for(Some(&req_extra));
        assert!(r_extra.contains_leak("canary-initial-pool-secret-1111"));
        assert!(r_extra.contains_leak("canary-per-request-secret-2222"));
        assert!(!orch.redactor_for(None).contains_leak("canary-per-request-secret-2222"));

        // Dynamic auth_pool update bumps secret_version and refreshes cached base redactor.
        pool.add_slot(
            AuthSlot::new("s2", "codex", "b@example.test", PayerMode::NativeSubscription)
                .with_env("API_KEY", "canary-rotated-pool-secret-3333"),
        );
        let r_updated = orch.redactor_for(Some(&req_plain));
        assert!(r_updated.contains_leak("canary-initial-pool-secret-1111"));
        assert!(r_updated.contains_leak("canary-rotated-pool-secret-3333"));
        assert_eq!(orch.base_redactor.lock().0, pool.secret_version());

        orch.shutdown(Duration::from_secs(1)).await;
    }

    #[test]
    fn dns_safe_sandbox_id_produces_valid_dns_1123_label() {
        let id = dns_safe_sandbox_id(&SlotId::random());
        assert!(id.starts_with("slot-"));
        assert!(id.len() <= 55);
        assert!(id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'));
        assert!(!id.starts_with('-') && !id.ends_with('-'));
        assert_eq!(dns_safe_sandbox_id(&SlotId::from("Slot_ABC_123")), "slot-abc-123");
    }

    #[tokio::test]
    async fn aborting_execute_mid_turn_cleans_up_exclusive_and_shared_sessions() {
        use crate::config::WarmPoolSpec;
        use agent_swarm_harnesses::custom::CustomCliDriver;

        let dir = tempfile::tempdir().unwrap();
        let script = CustomCliDriver::write_mock_script(dir.path()).unwrap();
        let mock = HarnessKind::Custom("mock".into());
        let mut reg = HarnessRegistry::new();
        reg.register(Arc::new(CustomCliDriver::mock_agent("mock", &script)));

        let provider = Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join("sb"))).unwrap());
        let cfg = OrchestratorConfig {
            warm_pools: vec![WarmPoolSpec {
                harness: mock.clone(),
                tier: SandboxTier::LocalProcess,
                min_warm: 0,
                max_slots: 1,
            }],
            max_sessions_per_shared_sandbox: 1,
            slot_wait_timeout_ms: 5_000,
            default_task_timeout_ms: 60_000,
            cancel_grace_ms: 250,
            ..OrchestratorConfig::default()
        };
        let orch = SwarmOrchestrator::builder().registry(reg).provider(provider.clone()).config(cfg).build().unwrap();

        // (a) Abort an in-flight exclusive pooled turn via JoinHandle::abort().
        let req_ex = TaskRequest::new(mock.clone(), "sleep 30");
        let rec_ex = Arc::new(TaskRecord::new(req_ex.task_id.clone(), 64, LeakRedactor::default()));
        let orch_ex = Arc::clone(&orch);
        let jh_ex = tokio::spawn(async move {
            orch_ex.execute_task(QueuedTask { req: req_ex, record: rec_ex }).await;
        });
        for _ in 0..200 {
            if orch.pool_status().live_sessions == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(orch.pool_status().live_sessions, 1);
        jh_ex.abort();
        let _ = jh_ex.await;

        // Wait for SlotTurnGuard::drop's tracked cleanup task to close the aborted session and free the slot.
        for _ in 0..200 {
            let st = orch.pool_status();
            if st.live_sessions == 0 && st.slots.iter().all(|s| s.state == SlotState::Idle) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(orch.pool_status().live_sessions, 0, "aborted exclusive session must be removed");
        assert_eq!(orch.pool_status().slots[0].state, SlotState::Idle);
        let ok_ex = orch.run(TaskRequest::new(mock.clone(), "after-ex-abort")).await.unwrap();
        assert_eq!(ok_ex.output, "echo: after-ex-abort");

        // (b) Abort an in-flight SharedSandbox turn via JoinHandle::abort().
        let req_sh = TaskRequest::new(mock.clone(), "sleep 30")
            .with_tenant("t-abort")
            .with_isolation_mode(IsolationMode::SharedSandbox);
        let rec_sh = Arc::new(TaskRecord::new(req_sh.task_id.clone(), 64, LeakRedactor::default()));
        let orch_sh = Arc::clone(&orch);
        let jh_sh = tokio::spawn(async move {
            orch_sh.execute_task(QueuedTask { req: req_sh, record: rec_sh }).await;
        });
        for _ in 0..200 {
            if orch.state.lock().sessions.values().any(|e| e.shared_session && e.busy) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(orch.state.lock().sessions.values().any(|e| e.shared_session && e.busy));
        jh_sh.abort();
        let _ = jh_sh.await;

        for _ in 0..200 {
            let empty_shared = {
                let st = orch.state.lock();
                st.sessions.is_empty()
                    && st.pool.ids().iter().all(|id| st.pool.get(id).is_none_or(|s| s.active_sessions.is_empty()))
            };
            if empty_shared {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(orch.pool_status().live_sessions, 0, "aborted shared session must be removed");
        let ok_sh = orch
            .run(
                TaskRequest::new(mock.clone(), "after-sh-abort")
                    .with_tenant("t-abort")
                    .with_isolation_mode(IsolationMode::SharedSandbox),
            )
            .await
            .unwrap();
        assert_eq!(ok_sh.output, "echo: after-sh-abort");

        orch.shutdown(Duration::from_secs(2)).await;
        assert_eq!(provider.live_count(), 0);
    }
}
