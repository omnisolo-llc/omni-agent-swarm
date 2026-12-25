//! Deterministic UTC-day free-tier quota tracker and circuit breaker.
//!
//! Vendor-neutral state machine shared across in-process inference sessions to
//! enforce free-quota-first routing with `$0`-overage protection and `~0ms`
//! inline hot-path latency:
//!
//! - Tracks UTC day boundaries (`00:00Z` rollover) using explicit `now_ms`.
//! - Enforces an 85% default safety cap (`8,500` of `10,000` daily Neurons)
//!   with per-model Neuron pricing (including a `1.15x` safety factor) and
//!   conservative unknown-model fallback (`45` in / `300` out per 1k tokens).
//! - Atomically reserves in-flight units via RAII [`FreeTierReservation`]
//!   permits before dispatch so concurrent calls cannot race past the cap;
//!   permits settle to actual `usage` (or `0` on gateway cache `HIT`) and
//!   auto-release on drop/cancellation.
//! - Supports monotonic high-water-mark reconciliation from asynchronous
//!   background remote analytics (`units = max(units, remote_units)`), so
//!   reporting lag never lowers local consumption and live requests never wait
//!   on remote analytics I/O.
//! - Distinguishes **daily quota exhaustion** (circuit-breaks until next
//!   `00:00Z` UTC midnight) from **transient upstream failures** (short
//!   exponential backoff that never poisons the rest of the UTC day).

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Milliseconds in one UTC calendar day (`24 * 60 * 60 * 1000`).
pub const UTC_DAY_MS: u64 = 86_400_000;
/// Default local daily free-tier safety cap (`8,500` = 85% of `10,000` daily free Neurons).
pub const DEFAULT_DAILY_FREE_BUDGET_UNITS: u64 = 8_500;
/// Conservative unknown-model fallback units per 1,000 input tokens (includes 1.15x safety factor).
pub const DEFAULT_UNITS_PER_1K_INPUT_TOKENS: u64 = 45;
/// Conservative unknown-model fallback units per 1,000 output tokens (includes 1.15x safety factor).
pub const DEFAULT_UNITS_PER_1K_OUTPUT_TOKENS: u64 = 300;
/// Default minimum units charged per non-cached free-tier request.
pub const DEFAULT_MIN_UNITS_PER_REQUEST: u64 = 10;
/// Default conservative in-flight reservation floor per concurrent call before dispatch.
pub const DEFAULT_IN_FLIGHT_RESERVE_UNITS: u64 = 250;
/// Default initial backoff for transient gateway/upstream errors (15 seconds).
pub const DEFAULT_TRANSIENT_COOLDOWN_BASE_MS: u64 = 15_000;
/// Default maximum backoff for transient gateway/upstream errors (5 minutes).
pub const DEFAULT_TRANSIENT_COOLDOWN_MAX_MS: u64 = 300_000;
/// Minimum floor applied to any cooldown hint (1 second).
const MIN_COOLDOWN_MS: u64 = 1_000;

/// Per-model token-to-unit conversion rates (per 1,000 input / output tokens).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelUnitRates {
    /// Units per 1,000 input tokens (ceiling-rounded).
    pub units_per_1k_input_tokens: u64,
    /// Units per 1,000 output tokens (ceiling-rounded).
    pub units_per_1k_output_tokens: u64,
}

impl ModelUnitRates {
    /// Construct a new rate pair.
    #[must_use]
    pub const fn new(units_per_1k_input_tokens: u64, units_per_1k_output_tokens: u64) -> Self {
        Self { units_per_1k_input_tokens, units_per_1k_output_tokens }
    }

    /// Deterministic ceiling estimate of units for `(input_tokens, output_tokens)` without floor.
    #[must_use]
    pub const fn estimate_raw_units(self, input_tokens: u64, output_tokens: u64) -> u64 {
        let in_units = input_tokens.saturating_mul(self.units_per_1k_input_tokens).saturating_add(999) / 1_000;
        let out_units = output_tokens.saturating_mul(self.units_per_1k_output_tokens).saturating_add(999) / 1_000;
        in_units.saturating_add(out_units)
    }
}

/// Normalize a model identifier for pricing table lookup (trimmed, lowercase,
/// optional `workers-ai/` prefix stripped).
fn normalize_model_key(model: &str) -> String {
    let trimmed = model.trim();
    let stripped =
        trimmed.strip_prefix("workers-ai/").or_else(|| trimmed.strip_prefix("WORKERS-AI/")).unwrap_or(trimmed);
    stripped.to_ascii_lowercase()
}

/// Built-in Workers AI per-model Neuron pricing table with a `1.15x` safety
/// factor applied (ceiling-rounded per 1,000 tokens).
///
/// Returns `None` for unknown models so callers fall back to conservative
/// fallback rates (`45` in / `300` out per 1k tokens).
#[must_use]
pub fn builtin_model_unit_rates(model: &str) -> Option<ModelUnitRates> {
    let norm = normalize_model_key(model);
    if norm.is_empty() {
        return None;
    }
    // Ordered specific-first; matches both full `@cf/...` and short family IDs.
    if norm.contains("llama-3.3-70b") {
        // Official: 26,668 in / 204,805 out per 1M -> x1.15 = 30.67 / 235.53 -> 31 / 236
        Some(ModelUnitRates::new(31, 236))
    } else if norm.contains("llama-3.1-8b") {
        // Official: 4,119 in / 34,868 out per 1M -> x1.15 = 4.74 / 40.10 -> 5 / 41
        Some(ModelUnitRates::new(5, 41))
    } else if norm.contains("qwen3-30b") {
        // Official: 4,625 in / 30,475 out per 1M -> x1.15 = 5.32 / 35.05 -> 6 / 36
        Some(ModelUnitRates::new(6, 36))
    } else if norm.contains("llama-3.2-1b") {
        // Official: 2,457 in / 18,252 out per 1M -> x1.15 = 2.83 / 20.99 -> 3 / 21
        Some(ModelUnitRates::new(3, 21))
    } else if norm.contains("gpt-oss-20b") {
        // Official: 18,182 in / 27,273 out per 1M -> x1.15 = 20.91 / 31.36 -> 21 / 32
        Some(ModelUnitRates::new(21, 32))
    } else if norm.contains("llama-4-scout-17b") {
        // Official: 24,545 in / 77,273 out per 1M -> x1.15 = 28.23 / 88.86 -> 29 / 89
        Some(ModelUnitRates::new(29, 89))
    } else if norm.contains("gpt-oss-120b") {
        // Official: 31,818 in / 68,182 out per 1M -> x1.15 = 36.59 / 78.41 -> 37 / 79
        Some(ModelUnitRates::new(37, 79))
    } else if norm.contains("qwen3.8-27b") {
        // Official: 40,909 in / 290,909 out per 1M -> x1.15 = 47.05 / 334.55 -> 48 / 335
        Some(ModelUnitRates::new(48, 335))
    } else {
        None
    }
}

/// Zero-based UTC calendar day index for a Unix epoch timestamp in ms.
#[must_use]
pub const fn utc_day_index(now_ms: u64) -> u64 {
    now_ms / UTC_DAY_MS
}

/// Format the UTC calendar date (`YYYY-MM-DD`) for `now_ms`.
#[must_use]
pub fn format_utc_date(now_ms: u64) -> String {
    let iso = crate::time_parse::format_epoch_secs_iso_utc(now_ms / 1_000);
    iso[..10].to_owned()
}

/// Unix epoch timestamp (ms) of the next `00:00:00Z` UTC midnight strictly after `now_ms`.
#[must_use]
pub const fn next_utc_midnight_ms(now_ms: u64) -> u64 {
    utc_day_index(now_ms).saturating_add(1).saturating_mul(UTC_DAY_MS)
}

/// Configuration for [`FreeTierQuotaTracker`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreeTierQuotaConfig {
    /// Optional local daily free unit budget cap (`None` or `Some(0)` disables
    /// local budgeting and relies solely on observed upstream exhaustion).
    /// Defaults to `Some(8_500)` (85% safety cap of 10,000 daily free Neurons).
    #[serde(default = "default_daily_budget")]
    pub daily_budget_units: Option<u64>,
    /// Conservative fallback unit estimate per 1,000 input tokens for unknown models
    /// (or calls without a model name). Defaults to `45`.
    #[serde(default = "default_units_per_1k_input")]
    pub units_per_1k_input_tokens: u64,
    /// Conservative fallback unit estimate per 1,000 output tokens for unknown models
    /// (or calls without a model name). Defaults to `300`.
    #[serde(default = "default_units_per_1k_output")]
    pub units_per_1k_output_tokens: u64,
    /// Explicit per-model rate overrides (highest priority over built-in table and fallback).
    #[serde(default)]
    pub model_unit_rates: BTreeMap<String, ModelUnitRates>,
    /// Whether to consult [`builtin_model_unit_rates`] when a model is not in
    /// `model_unit_rates` (default `true`).
    #[serde(default = "default_true")]
    pub use_builtin_model_rates: bool,
    /// Minimum units charged per non-cached request (also used when upstream omits usage).
    #[serde(default = "default_min_units")]
    pub min_units_per_request: u64,
    /// Optional explicit per-call in-flight reservation floor before dispatch.
    /// When `None`, defaults to `DEFAULT_IN_FLIGHT_RESERVE_UNITS` (`250`), capped
    /// to `daily_budget_units` when a smaller explicit cap is configured.
    #[serde(default)]
    pub in_flight_reserve_units: Option<u64>,
    /// Initial backoff in ms after a transient upstream error (e.g. HTTP 502/503/timeout).
    #[serde(default = "default_transient_base_ms")]
    pub transient_cooldown_base_ms: u64,
    /// Maximum backoff in ms for repeated transient upstream errors.
    #[serde(default = "default_transient_max_ms")]
    pub transient_cooldown_max_ms: u64,
}

fn default_daily_budget() -> Option<u64> {
    Some(DEFAULT_DAILY_FREE_BUDGET_UNITS)
}

fn default_units_per_1k_input() -> u64 {
    DEFAULT_UNITS_PER_1K_INPUT_TOKENS
}

fn default_units_per_1k_output() -> u64 {
    DEFAULT_UNITS_PER_1K_OUTPUT_TOKENS
}

fn default_true() -> bool {
    true
}

fn default_min_units() -> u64 {
    DEFAULT_MIN_UNITS_PER_REQUEST
}

fn default_transient_base_ms() -> u64 {
    DEFAULT_TRANSIENT_COOLDOWN_BASE_MS
}

fn default_transient_max_ms() -> u64 {
    DEFAULT_TRANSIENT_COOLDOWN_MAX_MS
}

impl Default for FreeTierQuotaConfig {
    fn default() -> Self {
        Self {
            daily_budget_units: Some(DEFAULT_DAILY_FREE_BUDGET_UNITS),
            units_per_1k_input_tokens: DEFAULT_UNITS_PER_1K_INPUT_TOKENS,
            units_per_1k_output_tokens: DEFAULT_UNITS_PER_1K_OUTPUT_TOKENS,
            model_unit_rates: BTreeMap::new(),
            use_builtin_model_rates: true,
            min_units_per_request: DEFAULT_MIN_UNITS_PER_REQUEST,
            in_flight_reserve_units: None,
            transient_cooldown_base_ms: DEFAULT_TRANSIENT_COOLDOWN_BASE_MS,
            transient_cooldown_max_ms: DEFAULT_TRANSIENT_COOLDOWN_MAX_MS,
        }
    }
}

impl FreeTierQuotaConfig {
    /// Resolve the effective `(input, output)` unit rates per 1,000 tokens for `model`.
    ///
    /// Precedence:
    /// 1. Explicit entry in `self.model_unit_rates` (exact or normalized without `workers-ai/`).
    /// 2. Built-in per-model table (`builtin_model_unit_rates`, when `use_builtin_model_rates = true`).
    /// 3. Fallback rates (`units_per_1k_input_tokens` / `units_per_1k_output_tokens`, default `45`/`300`).
    #[must_use]
    pub fn resolve_model_rates(&self, model: Option<&str>) -> ModelUnitRates {
        if let Some(raw_model) = model {
            let trimmed = raw_model.trim();
            if !trimmed.is_empty() {
                if let Some(&rates) = self.model_unit_rates.get(trimmed) {
                    return rates;
                }
                let norm = normalize_model_key(trimmed);
                if let Some(&rates) =
                    self.model_unit_rates.iter().find(|(k, _)| normalize_model_key(k) == norm).map(|(_, v)| v)
                {
                    return rates;
                }
                if self.use_builtin_model_rates
                    && let Some(rates) = builtin_model_unit_rates(trimmed)
                {
                    return rates;
                }
            }
        }
        ModelUnitRates::new(self.units_per_1k_input_tokens, self.units_per_1k_output_tokens)
    }

    /// Deterministic ceiling estimate of free-tier units consumed by one non-cached call
    /// using the fallback rates.
    #[must_use]
    pub fn estimate_units(&self, input_tokens: u64, output_tokens: u64) -> u64 {
        self.estimate_units_for_model(None, input_tokens, output_tokens)
    }

    /// Deterministic ceiling estimate of free-tier units consumed by one non-cached call
    /// for a specific `model`.
    #[must_use]
    pub fn estimate_units_for_model(&self, model: Option<&str>, input_tokens: u64, output_tokens: u64) -> u64 {
        let rates = self.resolve_model_rates(model);
        rates.estimate_raw_units(input_tokens, output_tokens).max(self.min_units_per_request)
    }

    /// Deterministic pre-dispatch in-flight reservation estimate for `model` and
    /// `estimated_input_tokens`. Pure integer math (`~0ms`).
    #[must_use]
    pub fn estimate_reservation_units(&self, model: Option<&str>, estimated_input_tokens: u64) -> u64 {
        let rates = self.resolve_model_rates(model);
        let prompt_units = rates.estimate_raw_units(estimated_input_tokens, 0);
        let base_reserve = match self.in_flight_reserve_units {
            Some(explicit) => explicit,
            None => match self.effective_daily_cap() {
                Some(cap) => DEFAULT_IN_FLIGHT_RESERVE_UNITS.min(cap),
                None => DEFAULT_IN_FLIGHT_RESERVE_UNITS,
            },
        };
        prompt_units.max(base_reserve).max(self.min_units_per_request)
    }

    fn effective_daily_cap(&self) -> Option<u64> {
        self.daily_budget_units.filter(|&cap| cap > 0)
    }

    fn transient_bounds_ms(&self) -> (u64, u64) {
        let base = self.transient_cooldown_base_ms.max(MIN_COOLDOWN_MS);
        let max = self.transient_cooldown_max_ms.max(base);
        (base, max)
    }
}

/// Immediate pre-call routing availability of the free-tier provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FreeTierAvailability {
    /// Free tier is healthy and eligible to be attempted first.
    Available,
    /// Daily free quota is exhausted (or remaining headroom is saturated by
    /// in-flight reservations); skip free tier until `reset_at_ms` (`00:00Z`)
    /// or until in-flight permits settle.
    DailyQuotaExhausted {
        /// Next UTC midnight (ms epoch) when the daily quota resets.
        reset_at_ms: u64,
        /// Redacted reason describing why the circuit breaker tripped.
        reason: String,
    },
    /// Short transient backoff is active; skip free tier until `retry_at_ms`.
    TransientCooldown {
        /// Epoch ms when the transient backoff expires.
        retry_at_ms: u64,
        /// Redacted reason describing the transient error.
        reason: String,
    },
}

/// Serializable observability snapshot of [`FreeTierQuotaTracker`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreeTierQuotaSnapshot {
    /// Active UTC day index (`epoch_ms / 86_400_000`).
    pub utc_day: u64,
    /// `true` when the free tier is currently eligible to handle requests.
    pub available: bool,
    /// `true` when the daily free allocation is exhausted for the active UTC day.
    pub daily_exhausted: bool,
    /// Epoch ms when daily exhaustion clears (`00:00Z`), if exhausted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exhausted_until_ms: Option<u64>,
    /// Epoch ms when short transient backoff clears, if cooling down.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transient_cooldown_until_ms: Option<u64>,
    /// Consecutive transient failures since last success.
    pub consecutive_transient_failures: u32,
    /// Estimated units consumed today (monotonic high-water mark with remote analytics; cache hits add zero).
    pub units_consumed_today: u64,
    /// Units currently reserved by active in-flight free-tier calls.
    #[serde(default)]
    pub in_flight_reserved_units: u64,
    /// Highest remote reconciled usage observed today (monotonic high-water mark).
    #[serde(default)]
    pub remote_high_water_units: u64,
    /// Epoch ms of the most recent successful remote analytics reconciliation, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reconciled_at_ms: Option<u64>,
    /// Configured local daily unit cap, if enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daily_budget_units: Option<u64>,
    /// Total free-tier requests fulfilled in the current UTC day.
    pub requests_succeeded: u64,
    /// Total gateway cache hits observed in the current UTC day.
    pub cache_hits: u64,
    /// Total gateway cache misses (live free-tier executions) in the current UTC day.
    pub cache_misses: u64,
    /// Total fallbacks to own-token provider recorded in the current UTC day.
    pub fallback_count: u64,
    /// Most recent redacted exhaustion or cooldown reason, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reason: Option<String>,
}

#[derive(Debug, Default)]
struct InnerState {
    initialized: bool,
    utc_day: u64,
    units_consumed_today: u64,
    in_flight_reserved_units: u64,
    remote_high_water_units: u64,
    last_reconciled_at_ms: Option<u64>,
    exhausted_until_ms: Option<u64>,
    exhausted_reason: Option<String>,
    transient_cooldown_until_ms: Option<u64>,
    transient_reason: Option<String>,
    consecutive_transient_failures: u32,
    requests_succeeded: u64,
    cache_hits: u64,
    cache_misses: u64,
    fallback_count: u64,
    last_reason: Option<String>,
}

/// RAII permit representing atomically reserved in-flight free-tier quota units.
///
/// Dropping a permit without calling one of its `settle_*` methods releases
/// the reserved units automatically, preventing leaks on task cancellation or
/// early returns.
#[derive(Debug)]
pub struct FreeTierReservation {
    tracker: Arc<FreeTierQuotaTracker>,
    utc_day: u64,
    reserved_units: u64,
    settled: bool,
}

impl FreeTierReservation {
    /// Number of units reserved by this in-flight permit.
    #[must_use]
    pub const fn reserved_units(&self) -> u64 {
        self.reserved_units
    }

    /// Release this reservation and atomically record a successful completion
    /// (`0` units if `cache_hit = true`, else per-model actual `usage`).
    pub fn settle_success(
        mut self,
        now_ms: u64,
        model: Option<&str>,
        cache_hit: bool,
        input_tokens: u64,
        output_tokens: u64,
    ) -> u64 {
        self.settled = true;
        self.tracker.settle_reservation_success(
            self.utc_day,
            self.reserved_units,
            now_ms,
            model,
            cache_hit,
            input_tokens,
            output_tokens,
        )
    }

    /// Release this reservation and atomically trip daily exhaustion until `00:00Z`.
    pub fn settle_daily_exhaustion(mut self, now_ms: u64, reason: impl Into<String>) -> u64 {
        self.settled = true;
        self.tracker.settle_reservation_daily_exhaustion(self.utc_day, self.reserved_units, now_ms, reason.into())
    }

    /// Release this reservation and atomically apply a short transient backoff.
    pub fn settle_transient_failure(
        mut self,
        now_ms: u64,
        retry_after_ms: Option<u64>,
        reason: impl Into<String>,
    ) -> u64 {
        self.settled = true;
        self.tracker.settle_reservation_transient_failure(
            self.utc_day,
            self.reserved_units,
            now_ms,
            retry_after_ms,
            reason.into(),
        )
    }

    /// Release this reservation and record a non-poisoning per-request fallback.
    pub fn settle_fallback(mut self, now_ms: u64, reason: impl Into<String>) {
        self.settled = true;
        self.tracker.settle_reservation_fallback(self.utc_day, self.reserved_units, now_ms, reason.into());
    }

    /// Explicitly release this reservation without charging any usage.
    pub fn release(mut self) {
        self.settled = true;
        self.tracker.release_reservation_raw(self.utc_day, self.reserved_units);
    }
}

impl Drop for FreeTierReservation {
    fn drop(&mut self) {
        if !self.settled {
            self.settled = true;
            self.tracker.release_reservation_raw(self.utc_day, self.reserved_units);
        }
    }
}

/// Thread-safe, zero-I/O free-tier quota tracker and circuit breaker.
#[derive(Debug)]
pub struct FreeTierQuotaTracker {
    cfg: FreeTierQuotaConfig,
    state: Mutex<InnerState>,
}

impl FreeTierQuotaTracker {
    /// Construct a new tracker from `cfg`.
    #[must_use]
    pub fn new(cfg: FreeTierQuotaConfig) -> Self {
        Self { cfg, state: Mutex::new(InnerState::default()) }
    }

    /// Active tracker configuration.
    #[must_use]
    pub fn config(&self) -> &FreeTierQuotaConfig {
        &self.cfg
    }

    fn sync_clock(&self, st: &mut InnerState, now_ms: u64) {
        let day = utc_day_index(now_ms);
        if !st.initialized || day > st.utc_day {
            st.initialized = true;
            st.utc_day = day;
            st.units_consumed_today = 0;
            st.in_flight_reserved_units = 0;
            st.remote_high_water_units = 0;
            st.last_reconciled_at_ms = None;
            st.exhausted_until_ms = None;
            st.exhausted_reason = None;
            st.requests_succeeded = 0;
            st.cache_hits = 0;
            st.cache_misses = 0;
            st.fallback_count = 0;
            // Clear stale daily exhaustion note on UTC rollover; preserve an active
            // transient backoff only if its window hasn't expired yet.
            if st.transient_cooldown_until_ms.is_none_or(|until| now_ms >= until) {
                st.transient_cooldown_until_ms = None;
                st.transient_reason = None;
                st.consecutive_transient_failures = 0;
                st.last_reason = None;
            }
            return;
        }
        if st.exhausted_until_ms.is_some_and(|until| now_ms >= until) {
            st.exhausted_until_ms = None;
            st.exhausted_reason = None;
        }
        if st.transient_cooldown_until_ms.is_some_and(|until| now_ms >= until) {
            st.transient_cooldown_until_ms = None;
            st.transient_reason = None;
        }
    }

    fn release_locked(st: &mut InnerState, permit_utc_day: u64, reserved_units: u64) {
        if st.initialized && st.utc_day == permit_utc_day {
            st.in_flight_reserved_units = st.in_flight_reserved_units.saturating_sub(reserved_units);
        }
    }

    fn release_reservation_raw(&self, permit_utc_day: u64, reserved_units: u64) {
        let mut st = self.state.lock();
        Self::release_locked(&mut st, permit_utc_day, reserved_units);
    }

    fn apply_success_locked(
        &self,
        st: &mut InnerState,
        now_ms: u64,
        model: Option<&str>,
        cache_hit: bool,
        input_tokens: u64,
        output_tokens: u64,
    ) -> u64 {
        st.requests_succeeded = st.requests_succeeded.saturating_add(1);
        st.consecutive_transient_failures = 0;
        st.transient_cooldown_until_ms = None;
        st.transient_reason = None;

        if cache_hit {
            st.cache_hits = st.cache_hits.saturating_add(1);
            return 0;
        }

        st.cache_misses = st.cache_misses.saturating_add(1);
        let units = self.cfg.estimate_units_for_model(model, input_tokens, output_tokens);
        st.units_consumed_today = st.units_consumed_today.saturating_add(units);

        if let Some(cap) = self.cfg.effective_daily_cap()
            && st.units_consumed_today >= cap
        {
            let reset_at_ms = next_utc_midnight_ms(now_ms);
            let reason = format!("local_daily_free_budget_reached({}/{})", st.units_consumed_today, cap);
            st.exhausted_until_ms = Some(reset_at_ms);
            st.exhausted_reason = Some(reason.clone());
            st.last_reason = Some(reason);
        }
        units
    }

    #[allow(clippy::too_many_arguments)]
    fn settle_reservation_success(
        &self,
        permit_utc_day: u64,
        reserved_units: u64,
        now_ms: u64,
        model: Option<&str>,
        cache_hit: bool,
        input_tokens: u64,
        output_tokens: u64,
    ) -> u64 {
        let mut st = self.state.lock();
        self.sync_clock(&mut st, now_ms);
        Self::release_locked(&mut st, permit_utc_day, reserved_units);
        self.apply_success_locked(&mut st, now_ms, model, cache_hit, input_tokens, output_tokens)
    }

    fn settle_reservation_daily_exhaustion(
        &self,
        permit_utc_day: u64,
        reserved_units: u64,
        now_ms: u64,
        reason: String,
    ) -> u64 {
        let mut st = self.state.lock();
        self.sync_clock(&mut st, now_ms);
        Self::release_locked(&mut st, permit_utc_day, reserved_units);
        let reset_at_ms = next_utc_midnight_ms(now_ms);
        st.exhausted_until_ms = Some(reset_at_ms);
        st.exhausted_reason = Some(reason.clone());
        st.last_reason = Some(reason);
        st.fallback_count = st.fallback_count.saturating_add(1);
        reset_at_ms
    }

    fn settle_reservation_transient_failure(
        &self,
        permit_utc_day: u64,
        reserved_units: u64,
        now_ms: u64,
        retry_after_ms: Option<u64>,
        reason: String,
    ) -> u64 {
        let mut st = self.state.lock();
        self.sync_clock(&mut st, now_ms);
        Self::release_locked(&mut st, permit_utc_day, reserved_units);

        let (base_ms, max_ms) = self.cfg.transient_bounds_ms();
        let shift = st.consecutive_transient_failures.min(10);
        let exp_backoff = base_ms.saturating_mul(1_u64 << shift).min(max_ms);
        let delay_ms = retry_after_ms.map_or(exp_backoff, |hint| hint.clamp(MIN_COOLDOWN_MS, max_ms));
        let retry_at_ms = now_ms.saturating_add(delay_ms);

        st.consecutive_transient_failures = st.consecutive_transient_failures.saturating_add(1);
        st.transient_cooldown_until_ms = Some(retry_at_ms);
        st.transient_reason = Some(reason.clone());
        st.last_reason = Some(reason);
        st.fallback_count = st.fallback_count.saturating_add(1);
        retry_at_ms
    }

    fn settle_reservation_fallback(&self, permit_utc_day: u64, reserved_units: u64, now_ms: u64, reason: String) {
        let mut st = self.state.lock();
        self.sync_clock(&mut st, now_ms);
        Self::release_locked(&mut st, permit_utc_day, reserved_units);
        st.fallback_count = st.fallback_count.saturating_add(1);
        st.last_reason = Some(reason);
    }

    /// Check whether the free-tier route should be attempted at `now_ms`.
    #[must_use]
    pub fn check_availability(&self, now_ms: u64) -> FreeTierAvailability {
        let mut st = self.state.lock();
        self.sync_clock(&mut st, now_ms);

        if let Some(until) = st.exhausted_until_ms {
            let reason = st.exhausted_reason.clone().unwrap_or_else(|| "daily_free_quota_exhausted".into());
            return FreeTierAvailability::DailyQuotaExhausted { reset_at_ms: until, reason };
        }
        if let Some(cap) = self.cfg.effective_daily_cap()
            && st.units_consumed_today >= cap
        {
            let reset_at_ms = next_utc_midnight_ms(now_ms);
            let reason = format!("local_daily_free_budget_reached({}/{})", st.units_consumed_today, cap);
            st.exhausted_until_ms = Some(reset_at_ms);
            st.exhausted_reason = Some(reason.clone());
            st.last_reason = Some(reason.clone());
            return FreeTierAvailability::DailyQuotaExhausted { reset_at_ms, reason };
        }
        if let Some(until) = st.transient_cooldown_until_ms {
            let reason = st.transient_reason.clone().unwrap_or_else(|| "transient_gateway_cooldown".into());
            return FreeTierAvailability::TransientCooldown { retry_at_ms: until, reason };
        }
        FreeTierAvailability::Available
    }

    /// Atomically check availability and reserve `reserve_units` of in-flight
    /// daily free-tier headroom before dispatching a live request (`~0ms`,
    /// strictly in-memory, zero network I/O).
    ///
    /// Prevents concurrent calls from racing past the daily safety cap: if
    /// `units_consumed_today + in_flight_reserved_units + reserve_units > cap`,
    /// returns `Err(FreeTierAvailability::DailyQuotaExhausted { .. })` without
    /// permanently poisoning the UTC day when in-flight calls may still settle
    /// as cache hits or consume fewer units than reserved.
    pub fn reserve_units(
        self: &Arc<Self>,
        now_ms: u64,
        reserve_units: u64,
    ) -> std::result::Result<FreeTierReservation, FreeTierAvailability> {
        let mut st = self.state.lock();
        self.sync_clock(&mut st, now_ms);

        if let Some(until) = st.exhausted_until_ms {
            let reason = st.exhausted_reason.clone().unwrap_or_else(|| "daily_free_quota_exhausted".into());
            return Err(FreeTierAvailability::DailyQuotaExhausted { reset_at_ms: until, reason });
        }
        if let Some(until) = st.transient_cooldown_until_ms {
            let reason = st.transient_reason.clone().unwrap_or_else(|| "transient_gateway_cooldown".into());
            return Err(FreeTierAvailability::TransientCooldown { retry_at_ms: until, reason });
        }
        if let Some(cap) = self.cfg.effective_daily_cap() {
            if st.units_consumed_today >= cap {
                let reset_at_ms = next_utc_midnight_ms(now_ms);
                let reason = format!("local_daily_free_budget_reached({}/{})", st.units_consumed_today, cap);
                st.exhausted_until_ms = Some(reset_at_ms);
                st.exhausted_reason = Some(reason.clone());
                st.last_reason = Some(reason.clone());
                return Err(FreeTierAvailability::DailyQuotaExhausted { reset_at_ms, reason });
            }
            let projected =
                st.units_consumed_today.saturating_add(st.in_flight_reserved_units).saturating_add(reserve_units);
            if projected > cap {
                let reset_at_ms = next_utc_midnight_ms(now_ms);
                let reason = format!(
                    "local_daily_free_budget_reserved({}+{}+{}/{})",
                    st.units_consumed_today, st.in_flight_reserved_units, reserve_units, cap
                );
                // Only latch UTC-day exhaustion if no in-flight permits could free up
                // headroom AND even a minimal request cannot fit in the remaining cap.
                if st.in_flight_reserved_units == 0
                    && st.units_consumed_today.saturating_add(self.cfg.min_units_per_request) > cap
                {
                    st.exhausted_until_ms = Some(reset_at_ms);
                    st.exhausted_reason = Some(reason.clone());
                }
                st.last_reason = Some(reason.clone());
                return Err(FreeTierAvailability::DailyQuotaExhausted { reset_at_ms, reason });
            }
        }

        st.in_flight_reserved_units = st.in_flight_reserved_units.saturating_add(reserve_units);
        let utc_day = st.utc_day;
        Ok(FreeTierReservation { tracker: Arc::clone(self), utc_day, reserved_units: reserve_units, settled: false })
    }

    /// Record a successful free-tier completion using fallback token rates.
    ///
    /// Cache hits (`cache_hit = true`) do not consume upstream quota and add `0` units.
    /// Returns the number of quota units charged for this call.
    pub fn record_success(&self, now_ms: u64, cache_hit: bool, input_tokens: u64, output_tokens: u64) -> u64 {
        self.record_success_for_model(now_ms, None, cache_hit, input_tokens, output_tokens)
    }

    /// Record a successful free-tier completion using per-model token rates.
    ///
    /// Cache hits (`cache_hit = true`) do not consume upstream quota and add `0` units.
    /// Returns the number of quota units charged for this call.
    pub fn record_success_for_model(
        &self,
        now_ms: u64,
        model: Option<&str>,
        cache_hit: bool,
        input_tokens: u64,
        output_tokens: u64,
    ) -> u64 {
        let mut st = self.state.lock();
        self.sync_clock(&mut st, now_ms);
        self.apply_success_locked(&mut st, now_ms, model, cache_hit, input_tokens, output_tokens)
    }

    /// Reconcile local consumption with an asynchronous remote analytics reading
    /// for the UTC day of `now_ms` using a **monotonic high-water mark**
    /// (`units = max(units, remote_units_today)`).
    ///
    /// Because remote analytics lag 1–5 minutes behind live traffic, a lower
    /// remote reading never reduces local consumption; a higher reading (from
    /// pre-restart usage or sibling hosts) pulls local consumption up and trips
    /// the local cap immediately if reached.
    pub fn reconcile_remote_usage(&self, now_ms: u64, remote_units_today: u64) -> u64 {
        self.reconcile_remote_usage_for_day(now_ms, utc_day_index(now_ms), remote_units_today)
    }

    /// Like [`Self::reconcile_remote_usage`], but explicitly binds the reading
    /// to `remote_utc_day` so an in-flight GraphQL query spanning UTC midnight
    /// (`00:00Z`) never stamps yesterday's usage onto the fresh UTC day.
    pub fn reconcile_remote_usage_for_day(&self, now_ms: u64, remote_utc_day: u64, remote_units: u64) -> u64 {
        let mut st = self.state.lock();
        self.sync_clock(&mut st, now_ms);
        if remote_utc_day != st.utc_day {
            return st.units_consumed_today;
        }
        st.remote_high_water_units = st.remote_high_water_units.max(remote_units);
        st.last_reconciled_at_ms = Some(now_ms);
        if remote_units > st.units_consumed_today {
            st.units_consumed_today = remote_units;
        }
        if let Some(cap) = self.cfg.effective_daily_cap()
            && st.units_consumed_today >= cap
        {
            let reset_at_ms = next_utc_midnight_ms(now_ms);
            let reason = format!("remote_reconciled_daily_free_budget_reached({}/{})", st.units_consumed_today, cap);
            st.exhausted_until_ms = Some(reset_at_ms);
            st.exhausted_reason = Some(reason.clone());
            st.last_reason = Some(reason);
        }
        st.units_consumed_today
    }

    /// Record an observed daily free-quota exhaustion error (e.g. HTTP 429/402
    /// or Workers AI daily allocation exhausted) and circuit-break until `00:00Z`.
    ///
    /// Returns the UTC midnight reset timestamp (ms epoch).
    pub fn record_daily_exhaustion(&self, now_ms: u64, reason: impl Into<String>) -> u64 {
        let mut st = self.state.lock();
        self.sync_clock(&mut st, now_ms);

        let reset_at_ms = next_utc_midnight_ms(now_ms);
        let reason = reason.into();
        st.exhausted_until_ms = Some(reset_at_ms);
        st.exhausted_reason = Some(reason.clone());
        st.last_reason = Some(reason);
        st.fallback_count = st.fallback_count.saturating_add(1);
        reset_at_ms
    }

    /// Record a transient gateway/upstream failure (e.g. HTTP 502/503/504 or
    /// network timeout) and apply a short exponential backoff without poisoning
    /// the rest of the UTC day.
    ///
    /// Returns the backoff expiry timestamp (ms epoch).
    pub fn record_transient_failure(&self, now_ms: u64, retry_after_ms: Option<u64>, reason: impl Into<String>) -> u64 {
        let mut st = self.state.lock();
        self.sync_clock(&mut st, now_ms);

        let (base_ms, max_ms) = self.cfg.transient_bounds_ms();
        let shift = st.consecutive_transient_failures.min(10);
        let exp_backoff = base_ms.saturating_mul(1_u64 << shift).min(max_ms);
        let delay_ms = retry_after_ms.map_or(exp_backoff, |hint| hint.clamp(MIN_COOLDOWN_MS, max_ms));
        let retry_at_ms = now_ms.saturating_add(delay_ms);

        st.consecutive_transient_failures = st.consecutive_transient_failures.saturating_add(1);
        st.transient_cooldown_until_ms = Some(retry_at_ms);
        let reason = reason.into();
        st.transient_reason = Some(reason.clone());
        st.last_reason = Some(reason);
        st.fallback_count = st.fallback_count.saturating_add(1);
        retry_at_ms
    }

    /// Record a per-request fallback that does not poison the free tier (for
    /// example an unsupported capability or a pre-skipped cooldown check).
    pub fn record_fallback(&self, now_ms: u64, reason: impl Into<String>) {
        let mut st = self.state.lock();
        self.sync_clock(&mut st, now_ms);
        st.fallback_count = st.fallback_count.saturating_add(1);
        st.last_reason = Some(reason.into());
    }

    /// Return a point-in-time snapshot evaluated at `now_ms`.
    #[must_use]
    pub fn snapshot(&self, now_ms: u64) -> FreeTierQuotaSnapshot {
        let mut st = self.state.lock();
        self.sync_clock(&mut st, now_ms);

        let daily_exhausted = st.exhausted_until_ms.is_some();
        let available = !daily_exhausted && st.transient_cooldown_until_ms.is_none();
        FreeTierQuotaSnapshot {
            utc_day: st.utc_day,
            available,
            daily_exhausted,
            exhausted_until_ms: st.exhausted_until_ms,
            transient_cooldown_until_ms: st.transient_cooldown_until_ms,
            consecutive_transient_failures: st.consecutive_transient_failures,
            units_consumed_today: st.units_consumed_today,
            in_flight_reserved_units: st.in_flight_reserved_units,
            remote_high_water_units: st.remote_high_water_units,
            last_reconciled_at_ms: st.last_reconciled_at_ms,
            daily_budget_units: self.cfg.effective_daily_cap(),
            requests_succeeded: st.requests_succeeded,
            cache_hits: st.cache_hits,
            cache_misses: st.cache_misses,
            fallback_count: st.fallback_count,
            last_reason: st.last_reason.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;

    const DAY0_NOON: u64 = 1_767_225_600_000 + 12 * 3_600 * 1_000; // 2026-01-01T12:00:00Z
    const DAY1_START: u64 = 1_767_225_600_000 + UTC_DAY_MS; // 2026-01-02T00:00:00Z

    #[test]
    fn utc_midnight_math_and_date_formatting_are_exact() {
        assert_eq!(utc_day_index(DAY0_NOON) + 1, utc_day_index(DAY1_START));
        assert_eq!(next_utc_midnight_ms(DAY0_NOON), DAY1_START);
        assert_eq!(next_utc_midnight_ms(DAY1_START - 1), DAY1_START);
        assert_eq!(next_utc_midnight_ms(DAY1_START), DAY1_START + UTC_DAY_MS);
        assert_eq!(format_utc_date(DAY0_NOON), "2026-01-01");
        assert_eq!(format_utc_date(DAY1_START), "2026-01-02");
    }

    #[test]
    fn default_safety_cap_and_per_model_neuron_pricing_with_overrides() {
        let cfg = FreeTierQuotaConfig::default();
        assert_eq!(cfg.daily_budget_units, Some(8_500));
        assert_eq!(cfg.units_per_1k_input_tokens, 45);
        assert_eq!(cfg.units_per_1k_output_tokens, 300);

        // Built-in per-model table (1.15x safety factor)
        assert_eq!(
            cfg.resolve_model_rates(Some("@cf/meta/llama-3.3-70b-instruct-fp8-fast")),
            ModelUnitRates::new(31, 236)
        );
        assert_eq!(
            cfg.resolve_model_rates(Some("workers-ai/@cf/meta/llama-3.3-70b-instruct-fp8-fast")),
            ModelUnitRates::new(31, 236)
        );
        assert_eq!(
            cfg.resolve_model_rates(Some("@cf/meta/llama-3.1-8b-instruct-fp8-fast")),
            ModelUnitRates::new(5, 41)
        );
        assert_eq!(cfg.resolve_model_rates(Some("@cf/qwen/qwen3-30b-a3b-fp8")), ModelUnitRates::new(6, 36));
        assert_eq!(cfg.resolve_model_rates(Some("@cf/unknown/future-model")), ModelUnitRates::new(45, 300));

        // 1k in + 1k out on llama-3.3-70b = 31 + 236 = 267 Neurons (vs old buggy 125!)
        assert_eq!(cfg.estimate_units_for_model(Some("@cf/meta/llama-3.3-70b-instruct-fp8-fast"), 1_000, 1_000), 267);
        assert_eq!(cfg.estimate_units_for_model(Some("@cf/meta/llama-3.1-8b-instruct-fp8-fast"), 1_000, 1_000), 46);
        assert_eq!(cfg.estimate_units_for_model(Some("@cf/qwen/qwen3-30b-a3b-fp8"), 1_000, 1_000), 42);
        assert_eq!(cfg.estimate_units_for_model(Some("@cf/unknown/custom"), 1_000, 1_000), 345);

        // Explicit config override takes precedence over built-in table
        let mut custom = cfg.clone();
        custom.model_unit_rates.insert("@cf/meta/llama-3.3-70b-instruct-fp8-fast".into(), ModelUnitRates::new(50, 400));
        assert_eq!(
            custom.resolve_model_rates(Some("workers-ai/@cf/meta/llama-3.3-70b-instruct-fp8-fast")),
            ModelUnitRates::new(50, 400)
        );
        assert_eq!(
            custom.estimate_units_for_model(Some("@cf/meta/llama-3.3-70b-instruct-fp8-fast"), 1_000, 1_000),
            450
        );
    }

    #[test]
    fn cache_hits_consume_zero_quota_and_misses_track_local_budget() {
        let tracker = FreeTierQuotaTracker::new(FreeTierQuotaConfig {
            daily_budget_units: Some(100),
            units_per_1k_input_tokens: 50,
            units_per_1k_output_tokens: 100,
            min_units_per_request: 10,
            ..FreeTierQuotaConfig::default()
        });

        assert_eq!(tracker.check_availability(DAY0_NOON), FreeTierAvailability::Available);
        assert_eq!(tracker.record_success(DAY0_NOON, true, 5_000, 5_000), 0);
        let snap = tracker.snapshot(DAY0_NOON);
        assert_eq!(snap.cache_hits, 1);
        assert_eq!(snap.cache_misses, 0);
        assert_eq!(snap.units_consumed_today, 0);
        assert!(snap.available);

        // 1,000 input (50 units) + 500 output (50 units) = 100 units -> hits local cap
        let charged = tracker.record_success(DAY0_NOON + 1_000, false, 1_000, 500);
        assert_eq!(charged, 100);
        assert!(matches!(
            tracker.check_availability(DAY0_NOON + 2_000),
            FreeTierAvailability::DailyQuotaExhausted { reset_at_ms, .. } if reset_at_ms == DAY1_START
        ));

        // Rolls over cleanly at UTC 00:00Z next day
        assert_eq!(tracker.check_availability(DAY1_START), FreeTierAvailability::Available);
        let next_day = tracker.snapshot(DAY1_START);
        assert_eq!(next_day.units_consumed_today, 0);
        assert!(!next_day.daily_exhausted);
        assert_eq!(next_day.cache_hits, 0);
    }

    #[test]
    fn concurrent_in_flight_reservations_cannot_race_past_daily_cap() {
        let tracker = Arc::new(FreeTierQuotaTracker::new(FreeTierQuotaConfig {
            daily_budget_units: Some(1_000),
            in_flight_reserve_units: Some(250),
            ..FreeTierQuotaConfig::default()
        }));

        // 12 concurrent threads race to reserve 250 units each against a 1,000 cap ->
        // strictly 4 permits granted, 8 denied!
        let threads = 12;
        let barrier = Arc::new(Barrier::new(threads));
        let mut handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            let t = Arc::clone(&tracker);
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                t.reserve_units(DAY0_NOON, 250)
            }));
        }

        let mut permits = Vec::new();
        let mut denied = 0usize;
        for h in handles {
            match h.join().unwrap() {
                Ok(p) => permits.push(p),
                Err(FreeTierAvailability::DailyQuotaExhausted { .. }) => denied += 1,
                Err(other) => panic!("unexpected reserve error: {other:?}"),
            }
        }
        assert_eq!(permits.len(), 4, "at most 4 x 250 = 1,000 units may be reserved concurrently");
        assert_eq!(denied, 8);
        assert_eq!(tracker.snapshot(DAY0_NOON).in_flight_reserved_units, 1_000);

        // If 2 permits turn out to be cache HITs and 1 is dropped (cancelled), headroom returns!
        let p0 = permits.pop().unwrap();
        let p1 = permits.pop().unwrap();
        let p2 = permits.pop().unwrap();
        let p3 = permits.pop().unwrap();
        assert_eq!(
            p0.settle_success(DAY0_NOON + 100, Some("@cf/meta/llama-3.3-70b-instruct-fp8-fast"), true, 2_000, 1_000),
            0
        );
        assert_eq!(
            p1.settle_success(DAY0_NOON + 100, Some("@cf/meta/llama-3.3-70b-instruct-fp8-fast"), true, 2_000, 1_000),
            0
        );
        drop(p2); // auto-releases via Drop without charging usage
        // p3 settles as a real miss using llama-3.3-70b: 1k in (31) + 1k out (236) = 267 units
        assert_eq!(
            p3.settle_success(DAY0_NOON + 200, Some("@cf/meta/llama-3.3-70b-instruct-fp8-fast"), false, 1_000, 1_000),
            267
        );

        let snap = tracker.snapshot(DAY0_NOON + 300);
        assert_eq!(snap.in_flight_reserved_units, 0);
        assert_eq!(snap.units_consumed_today, 267);
        assert!(snap.available, "in-flight saturation must not poison the UTC day after permits release");

        // Another 250-unit reservation now succeeds (267 + 250 = 517 <= 1,000)
        let next = tracker.reserve_units(DAY0_NOON + 400, 250).expect("headroom available");
        next.release();
        assert_eq!(tracker.snapshot(DAY0_NOON + 400).in_flight_reserved_units, 0);
    }

    #[test]
    fn monotonic_high_water_reconciliation_never_decreases_and_guards_midnight() {
        let tracker = FreeTierQuotaTracker::new(FreeTierQuotaConfig::default()); // 8,500 cap
        // Local records 3,000 Neurons
        tracker.reconcile_remote_usage(DAY0_NOON, 3_000);
        assert_eq!(tracker.snapshot(DAY0_NOON).units_consumed_today, 3_000);

        // Lagged GraphQL response reporting 1,200 MUST NOT lower local count
        let after_lag = tracker.reconcile_remote_usage(DAY0_NOON + 60_000, 1_200);
        assert_eq!(after_lag, 3_000);
        assert_eq!(tracker.snapshot(DAY0_NOON + 60_000).units_consumed_today, 3_000);
        assert_eq!(tracker.snapshot(DAY0_NOON + 60_000).remote_high_water_units, 3_000);

        // Higher remote count from sibling host pulls local count UP to 8,600 -> trips 8,500 cap immediately
        let after_pull = tracker.reconcile_remote_usage(DAY0_NOON + 120_000, 8_600);
        assert_eq!(after_pull, 8_600);
        assert!(matches!(
            tracker.check_availability(DAY0_NOON + 120_000),
            FreeTierAvailability::DailyQuotaExhausted { reset_at_ms, .. } if reset_at_ms == DAY1_START
        ));

        // Stale Day-0 GraphQL response arriving after Day-1 UTC midnight is ignored!
        let day0_index = utc_day_index(DAY0_NOON);
        assert_eq!(tracker.reconcile_remote_usage_for_day(DAY1_START + 1_000, day0_index, 9_500), 0);
        assert_eq!(tracker.check_availability(DAY1_START + 1_000), FreeTierAvailability::Available);
        assert_eq!(tracker.snapshot(DAY1_START + 1_000).units_consumed_today, 0);
    }

    #[test]
    fn daily_exhaustion_skips_until_utc_midnight_then_recovers() {
        let tracker = FreeTierQuotaTracker::new(FreeTierQuotaConfig::default());
        let reset = tracker.record_daily_exhaustion(DAY0_NOON, "workers_ai_4006");
        assert_eq!(reset, DAY1_START);

        match tracker.check_availability(DAY0_NOON + 60_000) {
            FreeTierAvailability::DailyQuotaExhausted { reset_at_ms, reason } => {
                assert_eq!(reset_at_ms, DAY1_START);
                assert_eq!(reason, "workers_ai_4006");
            }
            other => panic!("expected DailyQuotaExhausted, got {other:?}"),
        }

        // One ms before midnight: still exhausted
        assert!(matches!(tracker.check_availability(DAY1_START - 1), FreeTierAvailability::DailyQuotaExhausted { .. }));
        // Exactly at midnight: recovered
        assert_eq!(tracker.check_availability(DAY1_START), FreeTierAvailability::Available);
    }

    #[test]
    fn transient_failure_uses_short_exponential_backoff_without_poisoning_day() {
        let tracker = FreeTierQuotaTracker::new(FreeTierQuotaConfig {
            transient_cooldown_base_ms: 10_000,
            transient_cooldown_max_ms: 40_000,
            ..FreeTierQuotaConfig::default()
        });

        let r1 = tracker.record_transient_failure(DAY0_NOON, None, "http_502");
        assert_eq!(r1, DAY0_NOON + 10_000);
        let snap1 = tracker.snapshot(DAY0_NOON + 1_000);
        assert!(!snap1.daily_exhausted);
        assert!(!snap1.available);
        assert_eq!(snap1.consecutive_transient_failures, 1);

        // After 10s, available again (did NOT poison the UTC day)
        assert_eq!(tracker.check_availability(DAY0_NOON + 10_000), FreeTierAvailability::Available);

        // Second consecutive transient failure doubles backoff to 20s
        let r2 = tracker.record_transient_failure(DAY0_NOON + 10_000, None, "http_503");
        assert_eq!(r2, DAY0_NOON + 30_000);

        // Third caps at 40s
        let r3 = tracker.record_transient_failure(DAY0_NOON + 30_000, None, "timeout");
        assert_eq!(r3, DAY0_NOON + 70_000);

        // Success clears consecutive transient failure counter
        tracker.record_success(DAY0_NOON + 70_000, false, 100, 50);
        assert_eq!(tracker.snapshot(DAY0_NOON + 70_000).consecutive_transient_failures, 0);
    }

    #[test]
    fn disabling_local_budget_cap_relies_solely_on_upstream_signals() {
        let tracker = FreeTierQuotaTracker::new(FreeTierQuotaConfig {
            daily_budget_units: Some(0),
            ..FreeTierQuotaConfig::default()
        });
        tracker.record_success(DAY0_NOON, false, 1_000_000, 1_000_000);
        assert_eq!(tracker.check_availability(DAY0_NOON + 1), FreeTierAvailability::Available);
    }
}
