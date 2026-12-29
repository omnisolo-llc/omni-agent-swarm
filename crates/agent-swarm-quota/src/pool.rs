//! Credential slot pool with quota-aware rotation.
//!
//! An [`AuthPool`] holds any number of [`AuthSlot`]s per provider. Callers
//! [`acquire`](AuthPool::acquire) a [`SlotLease`] before launching an agent,
//! inject its `env` into the agent process, and
//! [`release`](AuthPool::release) it when the turn finishes. When a provider
//! reports exhaustion the caller converts the signal into a
//! [`QuotaFrame`] and calls [`mark_exhausted`](AuthPool::mark_exhausted); the
//! slot then cools down until the frame's reset time and the next acquire
//! rotates to another slot.

use crate::frames::{MAX_HORIZON_MS, QuotaFrame};
use crate::readers::{AgentQuotaDisposition, AgentQuotaSnapshot};
use agent_swarm_core::{PayerMode, SwarmError};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

fn default_weight() -> u32 {
    1
}

use agent_swarm_core::RedactedMap as RedactedEnv;

/// One credential (account / API key / subscription seat) for a provider.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthSlot {
    /// Unique slot identifier.
    pub id: String,
    /// Provider key, typically a harness wire name such as `codex`.
    pub provider: String,
    /// Account label (non-secret).
    pub account: String,
    /// Who pays for usage through this slot.
    #[serde(default)]
    pub payer: PayerMode,
    /// Environment injected into the agent process. Values are secrets: they
    /// are redacted from `Debug` and never serialized.
    #[serde(default, skip_serializing)]
    pub env: BTreeMap<String, String>,
    /// Non-secret per-slot configuration environment variables (for example,
    /// an isolated profile directory path). Applied before [`Self::env`] so
    /// secret entries always take precedence, and excluded from surrogate
    /// secret substitution.
    #[serde(default)]
    pub config_env: BTreeMap<String, String>,
    /// Relative weight for [`PoolStrategy::RoundRobin`] and a tie-breaker
    /// elsewhere (`0` is treated as `1`).
    #[serde(default = "default_weight")]
    pub weight: u32,
}

impl AuthSlot {
    /// Slot with weight 1 and no env.
    pub fn new(
        id: impl Into<String>,
        provider: impl Into<String>,
        account: impl Into<String>,
        payer: PayerMode,
    ) -> Self {
        AuthSlot {
            id: id.into(),
            provider: provider.into(),
            account: account.into(),
            payer,
            env: BTreeMap::new(),
            config_env: BTreeMap::new(),
            weight: 1,
        }
    }

    /// Add one env var.
    #[must_use]
    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }

    /// Add one non-secret configuration env var (e.g. a per-slot profile directory).
    #[must_use]
    pub fn with_config_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.config_env.insert(key.into(), value.into());
        self
    }

    /// Set the weight.
    #[must_use]
    pub fn with_weight(mut self, weight: u32) -> Self {
        self.weight = weight;
        self
    }
}

impl fmt::Debug for AuthSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthSlot")
            .field("id", &self.id)
            .field("provider", &self.provider)
            .field("account", &self.account)
            .field("payer", &self.payer)
            .field("env", &RedactedEnv(&self.env))
            .field("weight", &self.weight)
            .finish()
    }
}

/// How the pool picks among healthy slots of one provider.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PoolStrategy {
    /// Use slots in insertion order, moving on once a slot's usage reaches
    /// `switch_at_pct` or it is cooling down.
    ExhaustFirst {
        /// Usage percentage at which the next slot is preferred.
        switch_at_pct: f64,
    },
    /// Pick the slot with the lowest usage (ties: fewest in-flight leases).
    MaxQuota,
    /// Smooth weighted rotation across healthy slots.
    RoundRobin,
    /// Prefer slots whose window resets within `burst_window_ms` (their
    /// remaining quota is about to be refunded anyway); else lowest usage.
    PreResetBurst {
        /// Look-ahead window in milliseconds.
        burst_window_ms: u64,
    },
}

impl Default for PoolStrategy {
    fn default() -> Self {
        PoolStrategy::ExhaustFirst { switch_at_pct: 98.0 }
    }
}

/// A granted slot. Return it with [`AuthPool::release`].
#[derive(Clone, PartialEq, Eq)]
pub struct SlotLease {
    /// Slot identifier.
    pub slot_id: String,
    /// Provider key.
    pub provider: String,
    /// Account label.
    pub account: String,
    /// Payer mode of the slot.
    pub payer: PayerMode,
    /// Env to inject into the agent process (secret values).
    pub env: BTreeMap<String, String>,
    /// Non-secret configuration env vars injected before [`Self::env`].
    pub config_env: BTreeMap<String, String>,
}

impl fmt::Debug for SlotLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlotLease")
            .field("slot_id", &self.slot_id)
            .field("provider", &self.provider)
            .field("account", &self.account)
            .field("payer", &self.payer)
            .field("env", &RedactedEnv(&self.env))
            .finish()
    }
}

/// Point-in-time view of one slot (safe to expose: contains no secrets).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SlotStatus {
    /// Slot identifier.
    pub slot_id: String,
    /// Provider key.
    pub provider: String,
    /// Account label.
    pub account: String,
    /// Payer mode.
    pub payer: PayerMode,
    /// Last reported usage of the current quota window (0–100).
    pub used_pct: f64,
    /// Active cooldown end (ms epoch), if cooling down.
    pub cooldown_until_ms: Option<u64>,
    /// Known quota-window reset time (ms epoch).
    pub reset_at_ms: Option<u64>,
    /// Outstanding leases.
    pub in_flight: u32,
    /// Leases granted since creation.
    pub total_leases: u64,
    /// Exhaustion signals received since creation.
    pub exhaustions: u64,
    /// `true` when the slot can be leased right now.
    pub healthy: bool,
    /// Last time a live quota probe updated this slot (ms epoch), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probed_at_ms: Option<u64>,
    /// Rich multi-group / multi-window quota snapshot from a live probe, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_snapshot: Option<AgentQuotaSnapshot>,
}

#[derive(Debug)]
struct SlotState {
    slot: AuthSlot,
    used_pct: f64,
    reset_at_ms: Option<u64>,
    cooldown_until_ms: Option<u64>,
    in_flight: u32,
    total_leases: u64,
    exhaustions: u64,
    rr_current: i64,
    probed_at_ms: Option<u64>,
    quota_snapshot: Option<AgentQuotaSnapshot>,
}

impl SlotState {
    fn new(slot: AuthSlot) -> Self {
        SlotState {
            slot,
            used_pct: 0.0,
            reset_at_ms: None,
            cooldown_until_ms: None,
            in_flight: 0,
            total_leases: 0,
            exhaustions: 0,
            rr_current: 0,
            probed_at_ms: None,
            quota_snapshot: None,
        }
    }

    /// Expire past cooldowns and quota windows.
    fn refresh(&mut self, now_ms: u64) {
        if self.cooldown_until_ms.is_some_and(|c| c <= now_ms) {
            self.cooldown_until_ms = None;
        }
        if self.reset_at_ms.is_some_and(|r| r <= now_ms) {
            self.reset_at_ms = None;
            self.used_pct = 0.0;
        }
    }

    /// When the slot is unusable, the time it becomes usable again.
    fn blocked_until(&self, now_ms: u64) -> Option<u64> {
        if let Some(c) = self.cooldown_until_ms.filter(|&c| c > now_ms) {
            return Some(c);
        }
        if self.used_pct >= 100.0 {
            return self.reset_at_ms.filter(|&r| r > now_ms);
        }
        None
    }

    fn weight(&self) -> i64 {
        i64::from(self.slot.weight.max(1))
    }

    fn status(&self, now_ms: u64) -> SlotStatus {
        SlotStatus {
            slot_id: self.slot.id.clone(),
            provider: self.slot.provider.clone(),
            account: self.slot.account.clone(),
            payer: self.slot.payer,
            used_pct: self.used_pct,
            cooldown_until_ms: self.cooldown_until_ms.filter(|&c| c > now_ms),
            reset_at_ms: self.reset_at_ms,
            in_flight: self.in_flight,
            total_leases: self.total_leases,
            exhaustions: self.exhaustions,
            healthy: self.blocked_until(now_ms).is_none(),
            probed_at_ms: self.probed_at_ms,
            quota_snapshot: self.quota_snapshot.clone(),
        }
    }

    fn lease(&self) -> SlotLease {
        SlotLease {
            slot_id: self.slot.id.clone(),
            provider: self.slot.provider.clone(),
            account: self.slot.account.clone(),
            payer: self.slot.payer,
            env: self.slot.env.clone(),
            config_env: self.slot.config_env.clone(),
        }
    }
}

/// Configuration for sticky session-to-slot affinity inside [`AuthPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StickyAffinityConfig {
    /// Time-to-live for a sticky session->slot pin in milliseconds (default 30 min).
    pub ttl_ms: u64,
    /// Maximum number of pinned sessions retained in memory (default 4096).
    pub max_entries: usize,
}

impl Default for StickyAffinityConfig {
    fn default() -> Self {
        Self { ttl_ms: 30 * 60 * 1000, max_entries: 4096 }
    }
}

#[derive(Debug)]
struct Inner {
    strategy: PoolStrategy,
    slots: Vec<SlotState>,
    sticky_cfg: StickyAffinityConfig,
    sticky: HashMap<String, (String, u64)>,
}

impl Inner {
    fn find_mut(&mut self, slot_id: &str) -> Option<&mut SlotState> {
        self.slots.iter_mut().find(|s| s.slot.id == slot_id)
    }

    fn acquire_locked(&mut self, provider: &str, now_ms: u64) -> Result<SlotLease, SwarmError> {
        let mut matching = Vec::new();
        for (i, s) in self.slots.iter_mut().enumerate() {
            if s.slot.provider == provider {
                s.refresh(now_ms);
                matching.push(i);
            }
        }
        if matching.is_empty() {
            return Err(SwarmError::QuotaExhausted { retry_after_ms: None });
        }
        let eligible: Vec<usize> =
            matching.iter().copied().filter(|&i| self.slots[i].blocked_until(now_ms).is_none()).collect();
        if eligible.is_empty() {
            let earliest = matching.iter().filter_map(|&i| self.slots[i].blocked_until(now_ms)).min();
            return Err(SwarmError::QuotaExhausted {
                retry_after_ms: earliest.map(|t| t.saturating_sub(now_ms).max(1)),
            });
        }

        let slots = &mut self.slots;
        let chosen = match self.strategy {
            PoolStrategy::ExhaustFirst { switch_at_pct } => eligible
                .iter()
                .copied()
                .find(|&i| slots[i].used_pct < switch_at_pct)
                .or_else(|| least_loaded(slots, &eligible)),
            PoolStrategy::MaxQuota => least_loaded(slots, &eligible),
            PoolStrategy::RoundRobin => {
                let total: i64 = eligible.iter().map(|&i| slots[i].weight()).sum();
                for &i in &eligible {
                    slots[i].rr_current = slots[i].rr_current.saturating_add(slots[i].weight());
                }
                let pick = eligible
                    .iter()
                    .copied()
                    .max_by(|&a, &b| slots[a].rr_current.cmp(&slots[b].rr_current).then(b.cmp(&a)));
                if let Some(p) = pick {
                    slots[p].rr_current = slots[p].rr_current.saturating_sub(total);
                }
                pick
            }
            PoolStrategy::PreResetBurst { burst_window_ms } => {
                let horizon = now_ms.saturating_add(burst_window_ms);
                eligible
                    .iter()
                    .copied()
                    .filter(|&i| slots[i].reset_at_ms.is_some_and(|r| r > now_ms && r <= horizon))
                    .min_by(|&a, &b| {
                        slots[a]
                            .reset_at_ms
                            .cmp(&slots[b].reset_at_ms)
                            .then(slots[a].used_pct.total_cmp(&slots[b].used_pct))
                            .then(a.cmp(&b))
                    })
                    .or_else(|| least_loaded(slots, &eligible))
            }
        };
        let Some(chosen) = chosen else {
            return Err(SwarmError::QuotaExhausted { retry_after_ms: None });
        };
        let state = &mut slots[chosen];
        state.in_flight = state.in_flight.saturating_add(1);
        state.total_leases = state.total_leases.saturating_add(1);
        Ok(state.lease())
    }
}

/// Thread-safe pool of credential slots.
#[derive(Debug)]
pub struct AuthPool {
    inner: Mutex<Inner>,
    secret_version: AtomicU64,
}

impl Default for AuthPool {
    fn default() -> Self {
        AuthPool::new(PoolStrategy::default(), Vec::new())
    }
}

/// Ordering on usage with lower-is-better semantics, then fewer in-flight,
/// then higher weight, then insertion order.
fn least_loaded(slots: &[SlotState], candidates: &[usize]) -> Option<usize> {
    candidates.iter().copied().min_by(|&a, &b| {
        let (sa, sb) = (&slots[a], &slots[b]);
        sa.used_pct
            .total_cmp(&sb.used_pct)
            .then(sa.in_flight.cmp(&sb.in_flight))
            .then(sb.weight().cmp(&sa.weight()))
            .then(a.cmp(&b))
    })
}

impl AuthPool {
    /// Create a pool. Slots with duplicate ids keep the last definition.
    pub fn new(strategy: PoolStrategy, slots: Vec<AuthSlot>) -> Self {
        let pool = AuthPool {
            inner: Mutex::new(Inner {
                strategy,
                slots: Vec::new(),
                sticky_cfg: StickyAffinityConfig::default(),
                sticky: HashMap::new(),
            }),
            secret_version: AtomicU64::new(0),
        };
        for slot in slots {
            pool.add_slot(slot);
        }
        pool
    }

    /// Monotonic version counter incremented whenever credential slots or
    /// their environment secrets change (safe for lock-free redactor caching).
    #[must_use]
    pub fn secret_version(&self) -> u64 {
        self.secret_version.load(Ordering::Acquire)
    }

    /// Override sticky session-affinity TTL and capacity.
    #[must_use]
    pub fn with_sticky_config(self, cfg: StickyAffinityConfig) -> Self {
        self.inner.lock().sticky_cfg = cfg;
        self
    }

    /// Deterministically seed smooth weighted round-robin cursors from an
    /// instance identity (e.g., pod name or hostname) so multiple replicas
    /// spread initial traffic across credential slots instead of converging on
    /// slot 0.
    pub fn seed_rr_offset(&self, instance_seed: &str) {
        let mut guard = self.inner.lock();
        let count = guard.slots.len();
        if count <= 1 {
            return;
        }
        let digest = Sha256::digest(instance_seed.as_bytes());
        let raw = u64::from_be_bytes(digest[..8].try_into().unwrap_or([0; 8]));
        let steps = (raw as usize) % count;
        let total: i64 = guard.slots.iter().map(SlotState::weight).sum();
        if total <= 0 {
            return;
        }
        for _ in 0..steps {
            for slot in &mut guard.slots {
                slot.rr_current = slot.rr_current.saturating_add(slot.weight());
            }
            if let Some((idx, _)) = guard
                .slots
                .iter()
                .enumerate()
                .max_by(|(ia, a), (ib, b)| a.rr_current.cmp(&b.rr_current).then(ib.cmp(ia)))
            {
                guard.slots[idx].rr_current = guard.slots[idx].rr_current.saturating_sub(total);
            }
        }
    }

    /// Add a slot, or replace the configuration of an existing slot with the
    /// same id (runtime counters are preserved).
    pub fn add_slot(&self, slot: AuthSlot) {
        let mut inner = self.inner.lock();
        if let Some(existing) = inner.find_mut(&slot.id) {
            existing.slot = slot;
        } else {
            inner.slots.push(SlotState::new(slot));
        }
        self.secret_version.fetch_add(1, Ordering::Release);
    }

    /// `true` when at least one slot serves `provider`.
    pub fn has_provider(&self, provider: &str) -> bool {
        self.inner.lock().slots.iter().any(|s| s.slot.provider == provider)
    }

    /// Current strategy.
    pub fn strategy(&self) -> PoolStrategy {
        self.inner.lock().strategy.clone()
    }

    /// Replace the strategy.
    pub fn set_strategy(&self, strategy: PoolStrategy) {
        self.inner.lock().strategy = strategy;
    }

    /// Lease a slot for `provider`.
    ///
    /// Errors with [`SwarmError::QuotaExhausted`]: `retry_after_ms` is the
    /// delay until the earliest slot recovers, or `None` when the provider
    /// has no slots at all.
    pub fn acquire(&self, provider: &str, now_ms: u64) -> Result<SlotLease, SwarmError> {
        self.inner.lock().acquire_locked(provider, now_ms)
    }

    /// Lease a specific credential slot by id (used by session reuse to keep
    /// in-flight/lease counters accurate and detect cooldowns before running
    /// a turn on a previously bound credential).
    ///
    /// Returns [`SwarmError::QuotaExhausted`] if the slot is unknown, cooling
    /// down, or at 100% usage with an active reset window.
    pub fn acquire_slot(&self, slot_id: &str, now_ms: u64) -> Result<SlotLease, SwarmError> {
        let mut guard = self.inner.lock();
        let Some(state) = guard.find_mut(slot_id) else {
            return Err(SwarmError::QuotaExhausted { retry_after_ms: None });
        };
        state.refresh(now_ms);
        if let Some(until) = state.blocked_until(now_ms) {
            return Err(SwarmError::QuotaExhausted { retry_after_ms: Some(until.saturating_sub(now_ms).max(1)) });
        }
        state.in_flight = state.in_flight.saturating_add(1);
        state.total_leases = state.total_leases.saturating_add(1);
        Ok(state.lease())
    }

    /// Lease a slot for `provider` with sticky session affinity.
    ///
    /// If `session_key` is pinned to a healthy slot for `provider` whose TTL
    /// has not expired, that slot is leased directly (maximizing upstream KV /
    /// prompt cache hit rate). Otherwise falls back to [`Self::acquire`] and
    /// pins `session_key` to the newly leased slot.
    pub fn acquire_sticky(&self, provider: &str, session_key: &str, now_ms: u64) -> Result<SlotLease, SwarmError> {
        if session_key.is_empty() {
            return self.acquire(provider, now_ms);
        }
        let mut guard = self.inner.lock();
        let inner = &mut *guard;
        let ttl_ms = inner.sticky_cfg.ttl_ms;

        let mut remove_stale = false;
        if let Some((slot_id, exp)) = inner.sticky.get(session_key) {
            if *exp > now_ms {
                if let Some(state) =
                    inner.slots.iter_mut().find(|s| s.slot.id == *slot_id && s.slot.provider == provider)
                {
                    state.refresh(now_ms);
                    if state.blocked_until(now_ms).is_none() {
                        state.in_flight = state.in_flight.saturating_add(1);
                        state.total_leases = state.total_leases.saturating_add(1);
                        let lease = state.lease();
                        if let Some((_, exp_mut)) = inner.sticky.get_mut(session_key) {
                            *exp_mut = now_ms.saturating_add(ttl_ms);
                        }
                        return Ok(lease);
                    }
                }
            }
            remove_stale = true;
        }
        if remove_stale {
            inner.sticky.remove(session_key);
        }

        let lease = inner.acquire_locked(provider, now_ms)?;
        let max_entries = inner.sticky_cfg.max_entries.max(1);
        if inner.sticky.len() >= max_entries && !inner.sticky.contains_key(session_key) {
            // Lazily evict expired entries before falling back to oldest-expiry eviction.
            inner.sticky.retain(|_, (_, exp)| *exp > now_ms);
            if inner.sticky.len() >= max_entries {
                if let Some(oldest_key) = inner.sticky.iter().min_by_key(|(_, (_, exp))| *exp).map(|(k, _)| k.clone()) {
                    inner.sticky.remove(&oldest_key);
                }
            }
        }
        inner.sticky.insert(session_key.to_owned(), (lease.slot_id.clone(), now_ms.saturating_add(ttl_ms)));
        Ok(lease)
    }

    /// Clear a sticky session pin (e.g. when a session closes).
    pub fn clear_sticky(&self, session_key: &str) {
        self.inner.lock().sticky.remove(session_key);
    }

    /// Return a lease (decrements the slot's in-flight count).
    pub fn release(&self, lease: &SlotLease) {
        if let Some(s) = self.inner.lock().find_mut(&lease.slot_id) {
            s.in_flight = s.in_flight.saturating_sub(1);
        }
    }

    /// Record provider-reported window usage. Non-finite values are ignored;
    /// usage is clamped to `0..=100`. `reset_at_ms = None` keeps the last
    /// known reset time.
    pub fn record_usage(&self, slot_id: &str, used_pct: f64, reset_at_ms: Option<u64>) {
        if !used_pct.is_finite() {
            return;
        }
        if let Some(s) = self.inner.lock().find_mut(slot_id) {
            s.used_pct = used_pct.clamp(0.0, 100.0);
            if reset_at_ms.is_some() {
                s.reset_at_ms = reset_at_ms;
            }
        }
    }

    /// Record a live probed multi-window [`AgentQuotaSnapshot`] for `slot_id`.
    ///
    /// Updates `used_pct`, `reset_at_ms`, `probed_at_ms`, and `quota_snapshot`.
    /// When `snapshot.disposition` is [`AgentQuotaDisposition::Exhausted`] with
    /// a future reset timestamp, the slot enters cooldown until that reset time
    /// (bounded to `now_ms + MAX_HORIZON_MS`).
    pub fn record_quota_snapshot(&self, slot_id: &str, snapshot: AgentQuotaSnapshot, probed_at_ms: u64) {
        if let Some(s) = self.inner.lock().find_mut(slot_id) {
            if let Some(rem) = snapshot.remaining_quota_pct.filter(|v| v.is_finite()) {
                s.used_pct = (100.0 - rem.clamp(0.0, 100.0)).clamp(0.0, 100.0);
            }
            let primary_reset_ms = snapshot
                .windows
                .iter()
                .filter(|w| !w.disabled)
                .min_by(|a, b| a.remaining_pct.unwrap_or(101.0).total_cmp(&b.remaining_pct.unwrap_or(101.0)))
                .and_then(|w| w.reset_at_epoch_secs)
                .or_else(|| {
                    snapshot.primary_reset_at_iso.as_deref().and_then(crate::frames::parse_iso8601_utc_epoch_secs)
                })
                .map(|secs| secs.saturating_mul(1_000));
            if let Some(r_ms) = primary_reset_ms {
                s.reset_at_ms = Some(r_ms);
            }
            match snapshot.disposition {
                AgentQuotaDisposition::Exhausted => {
                    let until = match primary_reset_ms {
                        Some(r_ms) if r_ms > probed_at_ms => r_ms.min(probed_at_ms.saturating_add(MAX_HORIZON_MS)),
                        _ => s
                            .cooldown_until_ms
                            .filter(|&c| c > probed_at_ms)
                            .unwrap_or_else(|| probed_at_ms.saturating_add(60_000)),
                    };
                    s.cooldown_until_ms = Some(until);
                }
                AgentQuotaDisposition::Available => {
                    s.cooldown_until_ms = None;
                }
                _ => {}
            }
            s.probed_at_ms = Some(probed_at_ms);
            s.quota_snapshot = Some(snapshot);
        }
    }

    /// Cool a slot down until `frame.reset_at_ms` (bounded to
    /// `now_ms + MAX_HORIZON_MS`, at least 1 ms in the future).
    pub fn mark_exhausted(&self, slot_id: &str, frame: &QuotaFrame, now_ms: u64) {
        if let Some(s) = self.inner.lock().find_mut(slot_id) {
            let until = frame.reset_at_ms.min(now_ms.saturating_add(MAX_HORIZON_MS)).max(now_ms.saturating_add(1));
            s.cooldown_until_ms = Some(until);
            s.reset_at_ms = Some(until);
            s.used_pct = 100.0;
            s.exhaustions = s.exhaustions.saturating_add(1);
        }
    }

    /// Snapshot every slot, in insertion order.
    pub fn status(&self, now_ms: u64) -> Vec<SlotStatus> {
        let mut inner = self.inner.lock();
        inner
            .slots
            .iter_mut()
            .map(|s| {
                s.refresh(now_ms);
                s.status(now_ms)
            })
            .collect()
    }

    /// Collect all non-empty environment values held by configured credential slots.
    ///
    /// Intended strictly for in-memory leak redactors; callers must never expose
    /// these values in logs, telemetry, errors, or wire responses.
    pub fn secret_values(&self) -> Vec<String> {
        let inner = self.inner.lock();
        let mut out: Vec<String> =
            inner.slots.iter().flat_map(|s| s.slot.env.values().filter(|v| !v.is_empty()).cloned()).collect();
        out.sort();
        out.dedup();
        out
    }

    /// Return `(slot_id, env_key, env_value)` triples for every configured slot env var.
    ///
    /// Intended strictly for binding in-memory surrogate mappings.
    pub fn slot_env_entries(&self) -> Vec<(String, String, String)> {
        let inner = self.inner.lock();
        inner
            .slots
            .iter()
            .flat_map(|s| s.slot.env.iter().map(move |(k, v)| (s.slot.id.clone(), k.clone(), v.clone())))
            .collect()
    }

    /// Export a secret-free [`AuthPoolCooldownSnapshot`] capturing per-slot
    /// cooldowns, reset timestamps, usage percentages, and exhaustion counters
    /// for durable SQLite persistence across daemon restarts.
    #[must_use]
    pub fn export_cooldown_snapshot(&self, now_ms: u64) -> AuthPoolCooldownSnapshot {
        let mut inner = self.inner.lock();
        let slots = inner
            .slots
            .iter_mut()
            .map(|s| {
                s.refresh(now_ms);
                SlotCooldownRecord {
                    slot_id: s.slot.id.clone(),
                    provider: s.slot.provider.clone(),
                    used_pct: s.used_pct,
                    cooldown_until_ms: s.cooldown_until_ms.filter(|&u| u > now_ms),
                    reset_at_ms: s.reset_at_ms.filter(|&r| r > now_ms),
                    exhaustions: s.exhaustions,
                    total_leases: s.total_leases,
                }
            })
            .collect();
        AuthPoolCooldownSnapshot { version: 1, captured_at_ms: now_ms, slots }
    }

    /// Restore persisted cooldown and quota-usage metadata onto matching slots
    /// already registered in this pool. Unknown slots, unsupported schema versions,
    /// or slots whose provider changed across restart are ignored; expired
    /// cooldowns and passed reset windows are cleared automatically via `now_ms`.
    pub fn restore_cooldown_snapshot(&self, snapshot: &AuthPoolCooldownSnapshot, now_ms: u64) {
        if snapshot.version != 1 {
            return;
        }
        let mut inner = self.inner.lock();
        for rec in &snapshot.slots {
            if let Some(state) = inner.find_mut(&rec.slot_id) {
                if state.slot.provider != rec.provider {
                    continue;
                }
                if rec.used_pct.is_finite() {
                    state.used_pct = rec.used_pct.clamp(0.0, 100.0);
                }
                state.cooldown_until_ms = rec.cooldown_until_ms.map(|u| u.min(now_ms.saturating_add(MAX_HORIZON_MS)));
                state.reset_at_ms = rec.reset_at_ms.map(|r| r.min(now_ms.saturating_add(MAX_HORIZON_MS)));
                state.exhaustions = rec.exhaustions;
                state.total_leases = rec.total_leases;
                state.refresh(now_ms);
            }
        }
    }
}

/// Serializable per-slot cooldown and quota-usage state (strictly zero secrets)
/// for durable SQLite persistence across daemon restarts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SlotCooldownRecord {
    /// Slot identifier.
    pub slot_id: String,
    /// Provider name.
    pub provider: String,
    /// Observed usage percentage (`0.0..=100.0`).
    pub used_pct: f64,
    /// Cooldown expiration epoch ms, if currently cooling down.
    pub cooldown_until_ms: Option<u64>,
    /// Next quota reset epoch ms, if known.
    pub reset_at_ms: Option<u64>,
    /// Cumulative exhaustion count.
    pub exhaustions: u64,
    /// Cumulative leases granted.
    pub total_leases: u64,
}

/// Versioned serializable snapshot of [`AuthPool`] cooldown/usage state.
/// Contains ZERO credential `env` secrets.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuthPoolCooldownSnapshot {
    /// Schema version (`1`).
    pub version: u32,
    /// Snapshot timestamp in epoch ms.
    pub captured_at_ms: u64,
    /// Per-slot cooldown and usage records.
    pub slots: Vec<SlotCooldownRecord>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frames::QuotaFrameParser;

    const NOW: u64 = 1_764_000_000_000;

    fn slot(id: &str) -> AuthSlot {
        AuthSlot::new(id, "codex", format!("{id}@example.test"), PayerMode::NativeSubscription)
            .with_env("API_TOKEN", format!("secret-{id}"))
    }

    fn pool(strategy: PoolStrategy, ids: &[&str]) -> AuthPool {
        AuthPool::new(strategy, ids.iter().map(|i| slot(i)).collect())
    }

    fn pick(p: &AuthPool, now: u64) -> String {
        let lease = p.acquire("codex", now).unwrap();
        p.release(&lease);
        lease.slot_id
    }

    fn frame_429(retry_secs: u64) -> QuotaFrame {
        let headers = vec![("Retry-After".to_owned(), retry_secs.to_string())];
        QuotaFrameParser::parse_http(429, &headers, "", NOW).unwrap()
    }

    #[test]
    fn secrets_never_leak_through_debug_or_serde() {
        let s = slot("a");
        let dbg = format!("{s:?}");
        assert!(dbg.contains("API_TOKEN"));
        assert!(!dbg.contains("secret-a"));
        let json = serde_json::to_string(&s).unwrap();
        assert!(!json.contains("secret-a"));
        assert!(!json.contains("API_TOKEN"));
        let p = pool(PoolStrategy::default(), &["a"]);
        let lease = p.acquire("codex", NOW).unwrap();
        assert_eq!(lease.env.get("API_TOKEN").map(String::as_str), Some("secret-a"));
        assert!(!format!("{lease:?}").contains("secret-a"));
        let status = serde_json::to_string(&p.status(NOW)).unwrap();
        assert!(!status.contains("secret-a"));
        // deserializing config with env works
        let back: AuthSlot =
            serde_json::from_str(r#"{"id":"x","provider":"codex","account":"x","env":{"K":"v"}}"#).unwrap();
        assert_eq!(back.weight, 1);
        assert_eq!(back.payer, PayerMode::ManagedApi);
        assert_eq!(back.env.get("K").map(String::as_str), Some("v"));
    }

    #[test]
    fn unknown_provider_is_quota_exhausted_without_hint() {
        let p = pool(PoolStrategy::default(), &["a"]);
        assert!(p.has_provider("codex"));
        assert!(!p.has_provider("goose"));
        match p.acquire("goose", NOW) {
            Err(SwarmError::QuotaExhausted { retry_after_ms }) => assert_eq!(retry_after_ms, None),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn rotates_on_429_and_recovers_after_cooldown() {
        let p = pool(PoolStrategy::default(), &["a", "b", "c"]);
        assert_eq!(pick(&p, NOW), "a");
        p.mark_exhausted("a", &frame_429(60), NOW);
        assert_eq!(pick(&p, NOW), "b");

        let resource = QuotaFrameParser::parse_http(
            503,
            &[],
            r#"{"error":{"status":"RESOURCE_EXHAUSTED","details":[{"retryDelay":"30s"}]}}"#,
            NOW,
        )
        .unwrap();
        p.mark_exhausted("b", &resource, NOW);
        assert_eq!(pick(&p, NOW), "c");
        p.mark_exhausted("c", &frame_429(120), NOW);

        match p.acquire("codex", NOW + 1_000) {
            Err(SwarmError::QuotaExhausted { retry_after_ms }) => {
                // b recovers first: NOW + 30s
                assert_eq!(retry_after_ms, Some(29_000));
            }
            other => panic!("unexpected {other:?}"),
        }
        let st = p.status(NOW + 1_000);
        assert!(st.iter().all(|s| !s.healthy));
        assert_eq!(st[0].exhaustions, 1);
        assert_eq!(st[1].cooldown_until_ms, Some(NOW + 30_000));

        // b's cooldown expires and its usage is cleared
        assert_eq!(pick(&p, NOW + 30_000), "b");
        let st = p.status(NOW + 30_000);
        assert!(st[1].healthy);
        assert_eq!(st[1].used_pct, 0.0);
        assert_eq!(st[1].cooldown_until_ms, None);
        // after a's cooldown, exhaust-first sticks to a again
        assert_eq!(pick(&p, NOW + 60_000), "a");
    }

    #[test]
    fn text_frames_rotate_too() {
        let p = pool(PoolStrategy::MaxQuota, &["a", "b"]);
        let lease = p.acquire("codex", NOW).unwrap();
        let frame = QuotaFrameParser::parse_text("You've hit your usage limit. Try again in 2h 5m.", NOW).unwrap();
        p.mark_exhausted(&lease.slot_id, &frame, NOW);
        p.release(&lease);
        let next = p.acquire("codex", NOW).unwrap();
        assert_ne!(next.slot_id, lease.slot_id);
    }

    #[test]
    fn absurd_frames_never_brick_a_slot_beyond_horizon() {
        let p = pool(PoolStrategy::default(), &["a"]);
        let bogus =
            QuotaFrame { retry_after_ms: u64::MAX, reset_at_ms: u64::MAX, clamped: false, reason: "corrupt".into() };
        p.mark_exhausted("a", &bogus, NOW);
        assert_eq!(p.status(NOW)[0].cooldown_until_ms, Some(NOW + MAX_HORIZON_MS));
        assert!(p.acquire("codex", NOW + MAX_HORIZON_MS - 1).is_err());
        assert_eq!(pick(&p, NOW + MAX_HORIZON_MS), "a");

        // a frame already in the past still cools down briefly but recovers
        let stale = QuotaFrame { retry_after_ms: 0, reset_at_ms: 5, clamped: false, reason: "past".into() };
        p.mark_exhausted("a", &stale, NOW);
        assert!(p.acquire("codex", NOW).is_err());
        assert_eq!(pick(&p, NOW + 1), "a");
    }

    #[test]
    fn exhaust_first_switches_at_threshold() {
        let p = pool(PoolStrategy::ExhaustFirst { switch_at_pct: 98.0 }, &["a", "b"]);
        p.record_usage("a", 97.9, Some(NOW + 3_600_000));
        assert_eq!(pick(&p, NOW), "a");
        p.record_usage("a", 98.0, None);
        assert_eq!(pick(&p, NOW), "b");
        // both above threshold: least used wins
        p.record_usage("b", 99.5, None);
        assert_eq!(pick(&p, NOW), "a");
        // a's window resets: back to a with usage cleared
        p.record_usage("a", 99.9, None);
        assert_eq!(pick(&p, NOW), "b");
        assert_eq!(pick(&p, NOW + 3_600_000), "a");
        assert_eq!(p.status(NOW + 3_600_000)[0].used_pct, 0.0);
    }

    #[test]
    fn full_usage_with_reset_blocks_until_reset() {
        let p = pool(PoolStrategy::MaxQuota, &["a"]);
        p.record_usage("a", 100.0, Some(NOW + 10_000));
        match p.acquire("codex", NOW) {
            Err(SwarmError::QuotaExhausted { retry_after_ms }) => assert_eq!(retry_after_ms, Some(10_000)),
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(pick(&p, NOW + 10_000), "a");
        // full usage without a known reset stays leasable (cannot brick)
        p.record_usage("a", 250.0, None);
        assert_eq!(p.status(NOW + 10_000)[0].used_pct, 100.0);
        assert_eq!(pick(&p, NOW + 10_000), "a");
        p.record_usage("a", f64::NAN, None);
        assert_eq!(p.status(NOW + 10_000)[0].used_pct, 100.0);
    }

    #[test]
    fn max_quota_picks_lowest_usage_then_fewest_in_flight() {
        let p = pool(PoolStrategy::MaxQuota, &["a", "b", "c"]);
        p.record_usage("a", 50.0, None);
        p.record_usage("b", 10.0, None);
        p.record_usage("c", 10.0, None);
        let first = p.acquire("codex", NOW).unwrap();
        assert_eq!(first.slot_id, "b");
        // b now has one in flight; c ties on usage with fewer in flight
        let second = p.acquire("codex", NOW).unwrap();
        assert_eq!(second.slot_id, "c");
        let st = p.status(NOW);
        assert_eq!(st[1].in_flight, 1);
        assert_eq!(st[2].in_flight, 1);
        p.release(&first);
        p.release(&second);
        p.release(&second); // double release saturates
        assert_eq!(p.status(NOW)[2].in_flight, 0);
        assert_eq!(p.status(NOW)[1].total_leases, 1);
    }

    #[test]
    fn round_robin_rotates_and_skips_cooling_slots() {
        let p = pool(PoolStrategy::RoundRobin, &["a", "b", "c"]);
        let seq: Vec<String> = (0..6).map(|_| pick(&p, NOW)).collect();
        assert_eq!(seq, ["a", "b", "c", "a", "b", "c"]);
        p.mark_exhausted("b", &frame_429(60), NOW);
        let seq: Vec<String> = (0..4).map(|_| pick(&p, NOW)).collect();
        assert!(!seq.contains(&"b".to_owned()));
        assert_eq!(seq.iter().filter(|s| *s == "a").count(), 2);
    }

    #[test]
    fn round_robin_respects_weights() {
        let p = AuthPool::new(PoolStrategy::RoundRobin, vec![slot("a").with_weight(3), slot("b").with_weight(1)]);
        let seq: Vec<String> = (0..8).map(|_| pick(&p, NOW)).collect();
        assert_eq!(seq.iter().filter(|s| *s == "a").count(), 6);
        assert_eq!(seq.iter().filter(|s| *s == "b").count(), 2);
    }

    #[test]
    fn pre_reset_burst_prefers_soon_resetting_slots() {
        let p = pool(PoolStrategy::PreResetBurst { burst_window_ms: 600_000 }, &["a", "b", "c"]);
        p.record_usage("a", 5.0, Some(NOW + 3 * 3_600_000));
        p.record_usage("b", 80.0, Some(NOW + 300_000));
        p.record_usage("c", 70.0, Some(NOW + 500_000));
        assert_eq!(pick(&p, NOW), "b");
        // b exhausted: next soonest within window
        p.mark_exhausted("b", &frame_429(300), NOW);
        assert_eq!(pick(&p, NOW), "c");
        // nothing within window: lowest usage
        let p2 = pool(PoolStrategy::PreResetBurst { burst_window_ms: 1_000 }, &["a", "b"]);
        p2.record_usage("a", 40.0, Some(NOW + 3_600_000));
        p2.record_usage("b", 20.0, Some(NOW + 3_600_000));
        assert_eq!(pick(&p2, NOW), "b");
    }

    #[test]
    fn providers_are_isolated_and_slots_replaceable() {
        let p = pool(PoolStrategy::default(), &["a"]);
        p.add_slot(AuthSlot::new("z", "claude_code", "z", PayerMode::ByokApi));
        assert_eq!(p.acquire("claude_code", NOW).unwrap().slot_id, "z");
        p.mark_exhausted("a", &frame_429(60), NOW);
        assert!(p.acquire("codex", NOW).is_err());
        assert!(p.acquire("claude_code", NOW).is_ok());
        // replacing a slot keeps counters but updates config
        p.add_slot(slot("a").with_env("API_TOKEN", "rotated"));
        let st = p.status(NOW);
        assert_eq!(st.len(), 2);
        assert_eq!(st[0].exhaustions, 1);
        assert_eq!(p.acquire("codex", NOW + 60_000).unwrap().env["API_TOKEN"], "rotated");
    }

    #[test]
    fn strategy_serde_and_default() {
        assert_eq!(PoolStrategy::default(), PoolStrategy::ExhaustFirst { switch_at_pct: 98.0 });
        let json = serde_json::to_string(&PoolStrategy::PreResetBurst { burst_window_ms: 5 }).unwrap();
        assert_eq!(json, r#"{"kind":"pre_reset_burst","burst_window_ms":5}"#);
        let back: PoolStrategy = serde_json::from_str(r#"{"kind":"round_robin"}"#).unwrap();
        assert_eq!(back, PoolStrategy::RoundRobin);
        let p = AuthPool::default();
        p.set_strategy(PoolStrategy::MaxQuota);
        assert_eq!(p.strategy(), PoolStrategy::MaxQuota);
    }

    #[test]
    fn concurrent_acquire_release_is_consistent() {
        let p = std::sync::Arc::new(pool(PoolStrategy::RoundRobin, &["a", "b", "c", "d"]));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let p = p.clone();
                std::thread::spawn(move || {
                    for _ in 0..500 {
                        let l = p.acquire("codex", NOW).unwrap();
                        p.release(&l);
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let st = p.status(NOW);
        assert!(st.iter().all(|s| s.in_flight == 0));
        assert_eq!(st.iter().map(|s| s.total_leases).sum::<u64>(), 4_000);
        assert!(st.iter().all(|s| s.total_leases == 1_000));
    }

    #[test]
    fn acquire_slot_enforces_cooldown_and_tracks_leases() {
        let p = pool(PoolStrategy::RoundRobin, &["a", "b"]);
        let l = p.acquire_slot("a", NOW).unwrap();
        assert_eq!(l.slot_id, "a");
        assert_eq!(p.status(NOW)[0].in_flight, 1);
        assert_eq!(p.status(NOW)[0].total_leases, 1);
        p.release(&l);
        assert_eq!(p.status(NOW)[0].in_flight, 0);

        p.mark_exhausted("a", &frame_429(60), NOW);
        assert!(matches!(
            p.acquire_slot("a", NOW + 1_000),
            Err(SwarmError::QuotaExhausted { retry_after_ms: Some(59_000) })
        ));
        assert!(matches!(p.acquire_slot("missing", NOW), Err(SwarmError::QuotaExhausted { retry_after_ms: None })));
        let recovered = p.acquire_slot("a", NOW + 60_000).unwrap();
        assert_eq!(recovered.slot_id, "a");
        p.release(&recovered);
    }

    #[test]
    fn sticky_affinity_pins_rotates_on_exhaustion_and_respects_ttl() {
        let p = pool(PoolStrategy::RoundRobin, &["a", "b", "c"])
            .with_sticky_config(StickyAffinityConfig { ttl_ms: 10_000, max_entries: 2 });
        let first = p.acquire_sticky("codex", "sess-1", NOW).unwrap();
        assert_eq!(first.slot_id, "a");
        p.release(&first);
        // Subsequent turns stick to `a` despite RoundRobin.
        let second = p.acquire_sticky("codex", "sess-1", NOW + 1_000).unwrap();
        assert_eq!(second.slot_id, "a");
        p.release(&second);

        // Exhausting `a` rotates sticky session onto a healthy slot and updates the pin.
        p.mark_exhausted("a", &frame_429(60), NOW + 2_000);
        let third = p.acquire_sticky("codex", "sess-1", NOW + 2_000).unwrap();
        assert_ne!(third.slot_id, "a");
        p.release(&third);

        // Capacity bound evicts oldest pin.
        let _ = p.acquire_sticky("codex", "sess-2", NOW + 3_000).unwrap();
        let _ = p.acquire_sticky("codex", "sess-3", NOW + 4_000).unwrap();
        assert!(p.inner.lock().sticky.len() <= 2);
        p.clear_sticky("sess-3");
        assert!(!p.inner.lock().sticky.contains_key("sess-3"));
    }

    #[test]
    fn seed_rr_offset_is_deterministic() {
        let p1 = pool(PoolStrategy::RoundRobin, &["a", "b", "c", "d"]);
        let p2 = pool(PoolStrategy::RoundRobin, &["a", "b", "c", "d"]);
        p1.seed_rr_offset("pod-worker-7");
        p2.seed_rr_offset("pod-worker-7");
        assert_eq!(pick(&p1, NOW), pick(&p2, NOW));
    }

    #[test]
    fn sticky_lazy_expiry_eviction_and_secret_version_monotonicity() {
        let p = pool(PoolStrategy::RoundRobin, &["a", "b", "c"])
            .with_sticky_config(StickyAffinityConfig { ttl_ms: 5_000, max_entries: 2 });
        let v0 = p.secret_version();
        assert!(v0 >= 3);
        p.add_slot(slot("d").with_env("API_TOKEN", "secret-d-new"));
        let v1 = p.secret_version();
        assert!(v1 > v0, "adding a slot bumps secret_version");
        p.add_slot(slot("a").with_env("API_TOKEN", "secret-a-rotated"));
        let v2 = p.secret_version();
        assert!(v2 > v1, "updating a slot bumps secret_version");

        // Pin sess-old at NOW (expires at NOW + 5_000) and sess-live at NOW + 4_000 (expires at NOW + 9_000).
        let l1 = p.acquire_sticky("codex", "sess-old", NOW).unwrap();
        p.release(&l1);
        let l2 = p.acquire_sticky("codex", "sess-live", NOW + 4_000).unwrap();
        p.release(&l2);

        // At NOW + 6_000, sess-old is expired while sess-live is still valid.
        // Adding sess-new must lazily evict sess-old and retain sess-live.
        let l3 = p.acquire_sticky("codex", "sess-new", NOW + 6_000).unwrap();
        p.release(&l3);
        let guard = p.inner.lock();
        assert_eq!(guard.sticky.len(), 2);
        assert!(!guard.sticky.contains_key("sess-old"));
        assert!(guard.sticky.contains_key("sess-live"));
        assert!(guard.sticky.contains_key("sess-new"));
        drop(guard);

        // Expired pin for sess-live (at NOW + 20_000) re-acquires cleanly instead of sticking.
        let l4 = p.acquire_sticky("codex", "sess-live", NOW + 20_000).unwrap();
        p.release(&l4);
        assert_eq!(p.inner.lock().sticky.get("sess-live").map(|(_, exp)| *exp), Some(NOW + 25_000));
    }

    #[test]
    fn cooldown_snapshot_persists_across_restart_without_leaking_secrets() {
        let p1 = pool(PoolStrategy::default(), &["a", "b"]);
        p1.mark_exhausted("a", &frame_429(120), NOW);
        p1.record_usage("b", 42.5, Some(NOW + 300_000));

        let snap = p1.export_cooldown_snapshot(NOW);
        let json = serde_json::to_string(&snap).unwrap();
        assert!(!json.contains("secret-a"));
        assert!(!json.contains("secret-b"));

        let decoded: AuthPoolCooldownSnapshot = serde_json::from_str(&json).unwrap();
        let p2 = pool(PoolStrategy::default(), &["a", "b"]);
        p2.restore_cooldown_snapshot(&decoded, NOW + 10_000);

        // Slot `a` must still be cooling down on the restarted pool -> `b` is selected.
        assert_eq!(pick(&p2, NOW + 10_000), "b");
        let statuses = p2.status(NOW + 10_000);
        assert!(statuses[0].cooldown_until_ms.is_some());
        assert_eq!(statuses[0].exhaustions, 1);
        assert!((statuses[1].used_pct - 42.5).abs() < f64::EPSILON);

        // Restoring after cooldown expiration clears cooldown automatically.
        let p3 = pool(PoolStrategy::default(), &["a", "b"]);
        p3.restore_cooldown_snapshot(&decoded, NOW + 200_000);
        assert_eq!(pick(&p3, NOW + 200_000), "a");

        // Reconfigured slot with a different provider must NOT inherit another provider's cooldown.
        let reconfigured = AuthPool::new(
            PoolStrategy::default(),
            vec![AuthSlot::new("a", "anthropic", "a@example.test", PayerMode::NativeSubscription)],
        );
        reconfigured.restore_cooldown_snapshot(&decoded, NOW + 10_000);
        let st = reconfigured.status(NOW + 10_000);
        assert!(st[0].cooldown_until_ms.is_none());
        assert_eq!(st[0].exhaustions, 0);
    }
}
