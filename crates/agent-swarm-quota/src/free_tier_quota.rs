//! Deterministic UTC-day free-tier quota tracker and circuit breaker.
//!
//! Vendor-neutral state machine shared across in-process inference sessions to
//! enforce free-quota-first routing with zero wasted calls once a daily free
//! allocation is exhausted:
//!
//! - Tracks UTC day boundaries (`00:00Z` rollover) using explicit `now_ms`.
//! - Distinguishes **daily quota exhaustion** (circuit-breaks until next
//!   `00:00Z` UTC midnight) from **transient upstream failures** (short
//!   exponential backoff that never poisons the rest of the UTC day).
//! - Counts gateway cache hits (`cf-aig-cache-status: HIT` or equivalent) as
//!   zero upstream quota units consumed.
//! - Supports an optional local daily unit budget cap (e.g., 10,000 daily
//!   Neurons) in addition to observed upstream exhaustion signals.

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

/// Milliseconds in one UTC calendar day (`24 * 60 * 60 * 1000`).
pub const UTC_DAY_MS: u64 = 86_400_000;
/// Default local daily free-tier unit budget (10,000 daily free units).
pub const DEFAULT_DAILY_FREE_BUDGET_UNITS: u64 = 10_000;
/// Default conservative unit estimate per 1,000 input tokens.
pub const DEFAULT_UNITS_PER_1K_INPUT_TOKENS: u64 = 25;
/// Default conservative unit estimate per 1,000 output tokens.
pub const DEFAULT_UNITS_PER_1K_OUTPUT_TOKENS: u64 = 100;
/// Default minimum units charged per non-cached free-tier request.
pub const DEFAULT_MIN_UNITS_PER_REQUEST: u64 = 10;
/// Default initial backoff for transient gateway/upstream errors (15 seconds).
pub const DEFAULT_TRANSIENT_COOLDOWN_BASE_MS: u64 = 15_000;
/// Default maximum backoff for transient gateway/upstream errors (5 minutes).
pub const DEFAULT_TRANSIENT_COOLDOWN_MAX_MS: u64 = 300_000;
/// Minimum floor applied to any cooldown hint (1 second).
const MIN_COOLDOWN_MS: u64 = 1_000;

/// Zero-based UTC calendar day index for a Unix epoch timestamp in ms.
#[must_use]
pub const fn utc_day_index(now_ms: u64) -> u64 {
    now_ms / UTC_DAY_MS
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
    #[serde(default = "default_daily_budget")]
    pub daily_budget_units: Option<u64>,
    /// Conservative unit estimate per 1,000 input tokens when usage is reported.
    #[serde(default = "default_units_per_1k_input")]
    pub units_per_1k_input_tokens: u64,
    /// Conservative unit estimate per 1,000 output tokens when usage is reported.
    #[serde(default = "default_units_per_1k_output")]
    pub units_per_1k_output_tokens: u64,
    /// Minimum units charged per non-cached request (also used when upstream omits usage).
    #[serde(default = "default_min_units")]
    pub min_units_per_request: u64,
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
            min_units_per_request: DEFAULT_MIN_UNITS_PER_REQUEST,
            transient_cooldown_base_ms: DEFAULT_TRANSIENT_COOLDOWN_BASE_MS,
            transient_cooldown_max_ms: DEFAULT_TRANSIENT_COOLDOWN_MAX_MS,
        }
    }
}

impl FreeTierQuotaConfig {
    /// Deterministic ceiling estimate of free-tier units consumed by one non-cached call.
    #[must_use]
    pub fn estimate_units(&self, input_tokens: u64, output_tokens: u64) -> u64 {
        let in_units = input_tokens.saturating_mul(self.units_per_1k_input_tokens).saturating_add(999) / 1_000;
        let out_units = output_tokens.saturating_mul(self.units_per_1k_output_tokens).saturating_add(999) / 1_000;
        in_units.saturating_add(out_units).max(self.min_units_per_request)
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
    /// Daily free quota is exhausted; skip free tier until `reset_at_ms` (`00:00Z`).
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
    /// Estimated units consumed today (cache hits add zero).
    pub units_consumed_today: u64,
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

    /// Record a successful free-tier completion.
    ///
    /// Cache hits (`cache_hit = true`) do not consume upstream quota and add `0` units.
    /// Returns the number of quota units charged for this call.
    pub fn record_success(&self, now_ms: u64, cache_hit: bool, input_tokens: u64, output_tokens: u64) -> u64 {
        let mut st = self.state.lock();
        self.sync_clock(&mut st, now_ms);

        st.requests_succeeded = st.requests_succeeded.saturating_add(1);
        st.consecutive_transient_failures = 0;
        st.transient_cooldown_until_ms = None;
        st.transient_reason = None;

        if cache_hit {
            st.cache_hits = st.cache_hits.saturating_add(1);
            return 0;
        }

        st.cache_misses = st.cache_misses.saturating_add(1);
        let units = self.cfg.estimate_units(input_tokens, output_tokens);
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

    const DAY0_NOON: u64 = 1_767_225_600_000 + 12 * 3_600 * 1_000; // 2026-01-01T12:00:00Z
    const DAY1_START: u64 = 1_767_225_600_000 + UTC_DAY_MS; // 2026-01-02T00:00:00Z

    #[test]
    fn utc_midnight_math_is_exact() {
        assert_eq!(utc_day_index(DAY0_NOON) + 1, utc_day_index(DAY1_START));
        assert_eq!(next_utc_midnight_ms(DAY0_NOON), DAY1_START);
        assert_eq!(next_utc_midnight_ms(DAY1_START - 1), DAY1_START);
        assert_eq!(next_utc_midnight_ms(DAY1_START), DAY1_START + UTC_DAY_MS);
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
