//! Quota, credential and budget management for agent-swarm.
//!
//! Everything in this crate is synchronous, deterministic and free of I/O:
//! wall-clock time is always passed in explicitly as `now_ms` (milliseconds
//! since the Unix epoch), and all shared state is guarded by `parking_lot`
//! locks so every type is `Send + Sync`.
//!
//! * [`AuthPool`] — rotates credential slots per provider using a
//!   [`PoolStrategy`], cooling slots down when a provider reports exhaustion.
//! * [`QuotaFrameParser`] — turns HTTP responses or free-form agent error
//!   text into a bounded [`QuotaFrame`] (never more than [`MAX_HORIZON_MS`]
//!   into the future).
//! * [`UsageLedger`] — atomic check-and-reserve micro-USD budgets per
//!   tenant and payer mode.
//! * [`KvPrefixRouter`] / [`FallbackChain`] — sticky prompt-prefix affinity
//!   (rendezvous hashing) and ordered harness fallback.
//! * [`MetricsRegistry`] / [`render_prometheus`] — Prometheus text exposition.
//! * [`LatencyWindowTracker`] / [`evaluate_latency_switch`] — rolling HDR
//!   latency triage and same-tier latency auto-switch.

pub mod acp_frames;
pub mod auto_retry;
pub mod budget;
pub mod congestion;
pub mod cow;
pub mod frames;
pub mod free_tier_quota;
pub mod ledger;
pub mod metrics;
pub mod model_tiers;
pub mod oauth_profiles;
pub mod pool;
pub mod pool_routing;
pub mod readers;
pub mod reset_scheduler;
pub mod router;
pub mod shared_cache;
pub mod time_parse;
pub mod tokenomics;
pub mod triage;
pub mod warmer;

pub use acp_frames::{
    MAX_QUOTA_RESET_HORIZON_SECS, WEEKLY_QUOTA_WINDOW_SECS, extract_acp_quota_metadata, extract_acp_session_id,
    extract_acp_usage_tokens, format_epoch_secs_iso_utc, format_reset_in, is_untrusted_acp_session_update,
    minutes_until_iso_reset, normalize_reset_epoch_secs, parse_json_timestamp_epoch_ms,
    parse_json_timestamp_epoch_secs, parse_quota_reset_duration_secs,
};

pub use auto_retry::{
    AutoRetryPlanState, AutoRetryTaskEntry, AutoRetryTaskStatus, ProbeEvaluation, evaluate_probe_text,
    is_external_lease_active, is_probe_due, reset_key,
};
pub use budget::{
    BudgetAction, BudgetTracker, DEFAULT_COMPRESS_PCT, DEFAULT_WARN_PCT, TokenBudgetDecision, check_token_budget,
};
pub use congestion::{
    CANONICAL_STAGE_SERIES, CongestionStat, CongestionWindow, DEFAULT_S_PLOT_THRESHOLDS_SEC,
    DecomposedStageSeriesGroup, EvaluatedStageSeries, FourZoneQueueBars, NewRollOdds, SPlotPoint, SmoothingInterval,
    StageSeriesCategory, StageSeriesSpec, build_decomposed_stage_series, compute_four_zone_queue_bars,
    compute_new_roll_odds, compute_percentile, compute_s_plot_exceedance, compute_trimmed_mean, smooth_series,
};
pub use cow::{CowCloneOptions, CowCloneOutcome, CowCloneStats, clone_file_cow, clone_tree_cow};
pub use frames::{
    DEFAULT_BACKOFF_MS, MAX_HORIZON_MS, MIN_BACKOFF_MS, MultiWindowQuotaMetadata, QuotaFrame, QuotaFrameParser,
    QuotaWindowMetadata, acp_frame_indicates_quota_exhausted, extract_multi_window_quota_from_json,
    line_indicates_quota_exhausted, parse_iso8601_utc_epoch_secs, parse_terminal_quota_banner,
    reason_mentions_five_hour_limit,
};
pub use free_tier_quota::{
    DEFAULT_DAILY_FREE_BUDGET_UNITS, DEFAULT_IN_FLIGHT_RESERVE_UNITS, DEFAULT_MIN_UNITS_PER_REQUEST,
    DEFAULT_TRANSIENT_COOLDOWN_BASE_MS, DEFAULT_TRANSIENT_COOLDOWN_MAX_MS, DEFAULT_UNITS_PER_1K_INPUT_TOKENS,
    DEFAULT_UNITS_PER_1K_OUTPUT_TOKENS, FreeTierAvailability, FreeTierQuotaConfig, FreeTierQuotaSnapshot,
    FreeTierQuotaTracker, FreeTierReservation, ModelUnitRates, UTC_DAY_MS, builtin_model_unit_rates, format_utc_date,
    next_utc_midnight_ms, utc_day_index,
};
pub use ledger::{
    BudgetScope, LedgerEntry, LedgerPersistenceSnapshot, RateCard, Reservation, ScopeSnapshot, TokenCounts, UsageLedger,
};
pub use metrics::{MetricsRegistry, render_prometheus};
pub use model_tiers::{
    BucketUtilizationReport, ModelCatalog, ModelCostBasis, ModelSpec, ModelTier, PlanQuotaBucket,
    PlanUtilizationSummary, TierFallbackDirection, TierRoutingStrategy, TierScoreThresholds, TierSelectionDecision,
    TierSelectionPolicy, TieredModelCandidate, compute_plan_utilization, select_tiered_model,
};
pub use oauth_profiles::{
    CachedRefreshFailure, OAuthTokenMetadata, RefreshBackoffCache, TokenFileFingerprint, inspect_oauth_token_file,
    inspect_oauth_token_json, inspect_oauth_token_value, token_file_fingerprint,
};
pub use pool::{
    AuthPool, AuthPoolCooldownSnapshot, AuthSlot, PoolStrategy, SlotCooldownRecord, SlotLease, SlotStatus,
    StickyAffinityConfig,
};
pub use pool_routing::{
    CapabilityTier, GatewayConfigError, LoopbackStickyGatewayConfig, LoopbackStickyRouter, PoolLoadBalanceStrategy,
    QuickPriorityMode, QuotaPoolCandidate, QuotaWindowKind, ReasoningEffortLevel, SessionTierPolicy,
    VariantFilterConfig, VariantResolutionAction, VariantSessionPhase, VariantSessionState, VariantTransitionOutcome,
    advance_variant_state_machine, compute_prompt_prefix_hash, default_reasoning_effort, evaluate_variant_filter,
    pre_reset_burst_score, schedule_auto_resume_on_reset, select_pool, select_pool_at, select_pool_with_quick_mode,
    select_pool_with_quick_mode_at,
};
pub use readers::{
    AgentQuotaDisposition, AgentQuotaGroup, AgentQuotaSnapshot, AgentQuotaWindow, CodingAgentKind,
    extract_claude_cached_quota, group_matches_model, normalize_quota_window_label, parse_agy_usage_json,
    parse_claude_transcript_quota, parse_codex_rate_limits_json, parse_summary_and_models_quota,
    parse_summary_and_models_quota_for_agent, read_claude_quota, read_claude_quota_with_cached_json, read_codex_quota,
};
pub use reset_scheduler::{
    BucketResetState, ExhaustionDisposition, ExhaustionEvent, QuotaResetScheduler, ResetPrewarmConfig,
    ScheduledQuotaAction,
};
pub use router::{FallbackChain, KvPrefixRouter};
pub use shared_cache::{
    DEFAULT_SNAPSHOT_CACHE_TTL_SECS, SharedQuotaCache, SourceFileFingerprint, claude_source_fingerprints,
    codex_source_fingerprints, compute_source_fingerprints, default_shared_cache_dir, source_file_fingerprint,
};
pub use tokenomics::{
    BillingEntityScope, CostKpiSummary, CostTimeWindow, DEFAULT_OTEL_METRIC_PREFIX, DoctorDiagnosticItem,
    HourlyBurnBar, OtelMetricSample, QuotaDepletionPoint, RankedSessionEfficiency, SessionTokenRecord, SkillAuditEntry,
    SkillAuditReport, SkillObservation, SkillScope, SkillUsageTier, TagDoctorDryRunReport, apply_tag_doctor_cleanup,
    audit_skills, build_hourly_burn_histogram, compute_cost_kpi_summary, compute_scoped_cost_kpi_summary,
    export_otel_metrics, export_otel_metrics_with_prefix, rank_sessions_by_spend, run_tag_doctor_dry_run,
};
pub use triage::{
    COARSE_BUCKET_MS, DEFAULT_LATENCY_SWITCH_THRESHOLD_MS, FINE_BUCKET_MS, LatencyAutoSwitchPolicy, LatencyKey,
    LatencyMetric, LatencyPercentiles, LatencyStayReason, LatencySwitchDecision, LatencySwitchInput, LatencySwitchPool,
    LatencyTrackerConfig, LatencyWindowTracker, RollingWindow, SlownessReport, SlownessThresholds, SlownessVerdict,
    classify_pool_slowness, evaluate_latency_switch,
};
pub use warmer::{
    DEFAULT_ROLLING_WINDOW_MINUTES, DEFAULT_WARMER_PING_COST_MICRO_USD, WarmerConfig, WarmerDecision,
    WarmerScheduleEntry, WarmerTarget, compute_warmer_fire_minute, estimate_warmer_cost_micro_usd,
    evaluate_warmer_window, plan_warmer_schedule,
};

use agent_swarm_core::PayerMode;

/// Stable snake_case wire name of a payer mode (matches its serde form).
pub fn payer_wire(payer: PayerMode) -> &'static str {
    match payer {
        PayerMode::ManagedApi => "managed_api",
        PayerMode::ByokApi => "byok_api",
        PayerMode::NativeSubscription => "native_subscription",
        PayerMode::Local => "local",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payer_wire_matches_serde() {
        for p in [PayerMode::ManagedApi, PayerMode::ByokApi, PayerMode::NativeSubscription, PayerMode::Local] {
            let json = serde_json::to_string(&p).unwrap();
            assert_eq!(json, format!("\"{}\"", payer_wire(p)));
        }
    }

    #[test]
    fn public_types_are_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<AuthPool>();
        assert_send_sync::<UsageLedger>();
        assert_send_sync::<MetricsRegistry>();
        assert_send_sync::<KvPrefixRouter>();
        assert_send_sync::<FallbackChain>();
    }
}
