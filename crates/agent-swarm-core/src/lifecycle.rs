//! Session lifecycle policies, recovery safety guards, warm-cache compaction,
//! rollover handoff packets, durable memory extraction, and canonical runtime
//! state machines.
//!
//! Everything in this module is pure, deterministic, and I/O-free so it can be
//! shared across orchestrators, daemons, desktop agents, and middleware layers.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use thiserror::Error;

// ---------------------------------------------------------------------------
// Part A: Recovery pre-flight, zero-loss failover, compaction, rollover, memory
// ---------------------------------------------------------------------------

/// Default stall detection threshold in minutes.
pub const DEFAULT_STALL_THRESHOLD_MINUTES: u64 = 15;
/// Default retry delay for transient upstream overloads (seconds).
pub const TRANSIENT_OVERLOAD_RETRY_DELAY_SECONDS: u64 = 30;
/// Warm-cache compaction trigger: minimum context fill ratio (85%).
pub const WARM_CACHE_FILL_THRESHOLD: f64 = 0.85;
/// Warm-cache compaction trigger: maximum idle seconds before cache cools (3.5m).
pub const WARM_CACHE_MAX_IDLE_SECONDS: u64 = 210;
/// Session rollover suggestion threshold: token budget fill ratio (88%).
pub const ROLLOVER_FILL_THRESHOLD: f64 = 0.88;
/// Session rollover suggestion threshold: minimum assistant turns.
pub const ROLLOVER_MIN_TURNS: usize = 40;

/// Pre-flight safety violation that blocks automated destructive recovery.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SafetyGuardViolation {
    /// Target workspace has uncommitted modifications without an isolated snapshot/stash.
    DirtyWorkspaceWithoutSnapshot { modified_files: usize },
    /// Session has a pending interactive permission or user approval prompt.
    PendingInteractiveApproval { approval_id: String },
    /// Maximum automatic recovery attempts exceeded for this session.
    RecoveryAttemptCapReached { attempts: u32, max_attempts: u32 },
    /// Caller disabled automated failover / recovery for this session.
    AutoRecoveryDisabled,
}

/// Inputs evaluated by [`check_recovery_safety`] prior to failover or restart.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryPreFlightInput {
    /// Whether automated recovery is enabled.
    pub auto_recovery_enabled: bool,
    /// Number of uncommitted modified files in the active workspace.
    pub dirty_file_count: usize,
    /// Whether a reversible snapshot / worktree / stash already exists.
    pub has_workspace_snapshot: bool,
    /// Pending approval identifier, if any.
    pub pending_approval_id: Option<String>,
    /// Automatic recovery attempts already executed for this session.
    pub prior_recovery_attempts: u32,
    /// Upper bound on automatic recovery attempts.
    pub max_recovery_attempts: u32,
}

/// Validate whether automated recovery can safely proceed without losing work
/// or bypassing pending human approval.
pub fn check_recovery_safety(input: &RecoveryPreFlightInput) -> Result<(), Vec<SafetyGuardViolation>> {
    let mut violations = Vec::new();
    if !input.auto_recovery_enabled {
        violations.push(SafetyGuardViolation::AutoRecoveryDisabled);
    }
    if input.dirty_file_count > 0 && !input.has_workspace_snapshot {
        violations.push(SafetyGuardViolation::DirtyWorkspaceWithoutSnapshot { modified_files: input.dirty_file_count });
    }
    if let Some(ref approval_id) = input.pending_approval_id {
        if !approval_id.trim().is_empty() {
            violations
                .push(SafetyGuardViolation::PendingInteractiveApproval { approval_id: approval_id.trim().to_owned() });
        }
    }
    if input.prior_recovery_attempts >= input.max_recovery_attempts {
        violations.push(SafetyGuardViolation::RecoveryAttemptCapReached {
            attempts: input.prior_recovery_attempts,
            max_attempts: input.max_recovery_attempts,
        });
    }
    if violations.is_empty() { Ok(()) } else { Err(violations) }
}

/// Classification of a live session failure for failover planning.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionFailureKind {
    /// Upstream rate limit / quota exhaustion (HTTP 429 or equivalent).
    QuotaExhausted,
    /// Transient 5xx / overload / network hiccup.
    TransientOverload,
    /// No progress beyond the stall threshold.
    Stalled,
    /// Subprocess exited unexpectedly or died via signal.
    ProcessCrashed,
    /// Context window limit reached.
    ContextWindowFull,
    /// Authentication credential revoked or invalid.
    AuthenticationFailed,
}

/// Planned action produced by [`plan_zero_loss_failover`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ZeroLossFailoverAction {
    /// Retry on the same session/pool after `delay_seconds`.
    RetrySamePool { delay_seconds: u64 },
    /// Export a lossless capsule / handoff packet and rotate to another healthy pool/harness.
    RotateWithCapsule { target_pool_id: String, preserve_workspace: bool },
    /// Compact warm context in place before retrying.
    CompactAndContinue,
    /// Roll over into a fresh session carrying a structured handoff packet.
    RolloverSession { preserve_modified_files: bool },
    /// Pause and surface to the operator (safety guard or no healthy target).
    PauseForOperator { reason: String },
}

/// Return `true` when `idle_seconds` meets or exceeds the configured stall
/// threshold in minutes (defaults to [`DEFAULT_STALL_THRESHOLD_MINUTES`] when 0).
#[must_use]
pub fn is_session_stalled(idle_seconds: u64, threshold_minutes: u64) -> bool {
    let mins = if threshold_minutes == 0 { DEFAULT_STALL_THRESHOLD_MINUTES } else { threshold_minutes };
    idle_seconds >= mins.saturating_mul(60)
}

/// Decide the zero-loss failover action for a failed session given pre-flight
/// safety inputs and an optional healthy fallback pool identifier.
#[must_use]
pub fn plan_zero_loss_failover(
    failure: SessionFailureKind,
    preflight: &RecoveryPreFlightInput,
    healthy_fallback_pool: Option<&str>,
) -> ZeroLossFailoverAction {
    if let Err(violations) = check_recovery_safety(preflight) {
        return ZeroLossFailoverAction::PauseForOperator {
            reason: format!("safety guard blocked automatic recovery: {violations:?}"),
        };
    }

    match failure {
        SessionFailureKind::TransientOverload => {
            ZeroLossFailoverAction::RetrySamePool { delay_seconds: TRANSIENT_OVERLOAD_RETRY_DELAY_SECONDS }
        }
        SessionFailureKind::QuotaExhausted | SessionFailureKind::AuthenticationFailed => {
            if let Some(target) = healthy_fallback_pool.map(str::trim).filter(|s| !s.is_empty()) {
                ZeroLossFailoverAction::RotateWithCapsule {
                    target_pool_id: target.to_owned(),
                    preserve_workspace: true,
                }
            } else {
                ZeroLossFailoverAction::PauseForOperator {
                    reason: format!("no healthy fallback pool available for {failure:?}"),
                }
            }
        }
        SessionFailureKind::ContextWindowFull => {
            ZeroLossFailoverAction::RolloverSession { preserve_modified_files: true }
        }
        SessionFailureKind::Stalled => {
            if let Some(target) = healthy_fallback_pool.map(str::trim).filter(|s| !s.is_empty()) {
                ZeroLossFailoverAction::RotateWithCapsule {
                    target_pool_id: target.to_owned(),
                    preserve_workspace: true,
                }
            } else {
                ZeroLossFailoverAction::CompactAndContinue
            }
        }
        SessionFailureKind::ProcessCrashed => {
            if let Some(target) = healthy_fallback_pool.map(str::trim).filter(|s| !s.is_empty()) {
                ZeroLossFailoverAction::RotateWithCapsule {
                    target_pool_id: target.to_owned(),
                    preserve_workspace: true,
                }
            } else {
                ZeroLossFailoverAction::RolloverSession { preserve_modified_files: true }
            }
        }
    }
}

/// Inputs for [`should_warm_cache_compact`].
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct WarmCompactionCheck {
    /// Current context tokens used.
    pub used_tokens: u64,
    /// Maximum context window tokens.
    pub max_tokens: u64,
    /// Seconds elapsed since the last LLM request (prompt cache freshness).
    pub seconds_since_last_turn: u64,
    /// Whether the session is currently mid-turn / streaming.
    pub turn_in_flight: bool,
}

/// Return `true` when the prompt cache is still warm and context utilization
/// has crossed [`WARM_CACHE_FILL_THRESHOLD`], making compaction cheap and fast.
#[must_use]
pub fn should_warm_cache_compact(check: WarmCompactionCheck) -> bool {
    if check.turn_in_flight || check.max_tokens == 0 {
        return false;
    }
    let fill = check.used_tokens as f64 / check.max_tokens as f64;
    fill >= WARM_CACHE_FILL_THRESHOLD && check.seconds_since_last_turn <= WARM_CACHE_MAX_IDLE_SECONDS
}

/// Return `true` when a session should offer a clean rollover into a fresh
/// successor session with a structured handoff packet.
#[must_use]
pub fn should_offer_session_rollover(used_tokens: u64, max_tokens: u64, completed_turns: usize) -> bool {
    let fill_hit = max_tokens > 0 && (used_tokens as f64 / max_tokens as f64) >= ROLLOVER_FILL_THRESHOLD;
    fill_hit || completed_turns >= ROLLOVER_MIN_TURNS
}

/// Portable handoff packet carried across a session rollover.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RolloverHandoffPacket {
    /// Source session identifier.
    pub source_session_id: String,
    /// High-level objective being pursued.
    pub objective: String,
    /// Completed milestones.
    pub completed_steps: Vec<String>,
    /// Remaining next steps.
    pub pending_steps: Vec<String>,
    /// Key workspace files touched or relevant.
    pub key_files: Vec<String>,
    /// Compact prompt-ready markdown rendering.
    pub rendered_markdown: String,
}

/// Construct a deterministic, compact rollover handoff packet.
#[must_use]
pub fn build_rollover_handoff_packet(
    source_session_id: impl Into<String>,
    objective: impl Into<String>,
    completed_steps: Vec<String>,
    pending_steps: Vec<String>,
    key_files: Vec<String>,
) -> RolloverHandoffPacket {
    let source_session_id = source_session_id.into();
    let objective = objective.into();
    let mut md = String::new();
    md.push_str("# Session Rollover Handoff\n\n");
    md.push_str(&format!("- Source session: `{source_session_id}`\n"));
    md.push_str(&format!("- Objective: {}\n", objective.trim()));
    if !completed_steps.is_empty() {
        md.push_str("\n## Completed\n");
        for step in &completed_steps {
            let trimmed = step.trim();
            if !trimmed.is_empty() {
                md.push_str(&format!("- {trimmed}\n"));
            }
        }
    }
    if !pending_steps.is_empty() {
        md.push_str("\n## Pending\n");
        for step in &pending_steps {
            let trimmed = step.trim();
            if !trimmed.is_empty() {
                md.push_str(&format!("- {trimmed}\n"));
            }
        }
    }
    if !key_files.is_empty() {
        md.push_str("\n## Key Files\n");
        for f in &key_files {
            let trimmed = f.trim();
            if !trimmed.is_empty() {
                md.push_str(&format!("- `{trimmed}`\n"));
            }
        }
    }
    RolloverHandoffPacket {
        source_session_id,
        objective,
        completed_steps,
        pending_steps,
        key_files,
        rendered_markdown: md,
    }
}

/// Classification of an extracted durable memory fact.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryFactCategory {
    Decision,
    Constraint,
    Preference,
    Architecture,
    BugFix,
}

/// Candidate durable memory fact distilled from session transcript turns.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedMemoryCandidate {
    /// Fact category.
    pub category: MemoryFactCategory,
    /// Normalized single-line fact statement.
    pub statement: String,
    /// Turn index where the fact was observed.
    pub source_turn: usize,
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn contains_aws_access_key(line: &str) -> bool {
    let bytes = line.as_bytes();
    if bytes.len() < 20 {
        return false;
    }
    for i in 0..=bytes.len() - 20 {
        if (&bytes[i..i + 4] == b"AKIA" || &bytes[i..i + 4] == b"ASIA")
            && (i == 0 || !is_word_byte(bytes[i - 1]))
            && (i + 20 == bytes.len() || !is_word_byte(bytes[i + 20]))
            && bytes[i + 4..i + 20].iter().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            return true;
        }
    }
    false
}

fn contains_credential_assignment(lower: &str) -> bool {
    const KEYS: &[&str] = &[
        "api_key",
        "apikey",
        "api-key",
        "x-api-key",
        "secret",
        "client_secret",
        "webhook_secret",
        "signing_key",
        "private_key",
        "password",
        "passwd",
        "token",
        "access_token",
        "refresh_token",
        "oauth_token",
        "auth_token",
        "session_token",
        "authorization",
    ];
    let bytes = lower.as_bytes();
    for key in KEYS {
        let mut start = 0;
        while let Some(rel) = lower[start..].find(key) {
            let idx = start + rel;
            let end = idx + key.len();
            start = end;
            if idx > 0 && is_word_byte(bytes[idx - 1]) {
                continue;
            }
            if end < bytes.len() && is_word_byte(bytes[end]) {
                continue;
            }
            let rest = lower[end..].trim_start();
            if let Some(after_sep) = rest.strip_prefix('=').or_else(|| rest.strip_prefix(':')) {
                let val = after_sep.trim_start().trim_start_matches(['"', '\'']);
                let tok_len = val
                    .bytes()
                    .take_while(|b| !b.is_ascii_whitespace() && !matches!(b, b'"' | b'\'' | b',' | b';' | b')'))
                    .count();
                if tok_len >= 4 {
                    return true;
                }
            }
        }
    }
    for scheme in ["bearer ", "oauth ", "basic "] {
        let mut start = 0;
        while let Some(rel) = lower[start..].find(scheme) {
            let idx = start + rel;
            let end = idx + scheme.len();
            start = end;
            if idx > 0 && is_word_byte(bytes[idx - 1]) {
                continue;
            }
            let val = lower[end..].trim_start();
            let tok_len = val
                .bytes()
                .take_while(|b| !b.is_ascii_whitespace() && !matches!(b, b'"' | b'\'' | b',' | b';'))
                .count();
            if tok_len >= 6 {
                return true;
            }
        }
    }
    false
}

fn looks_like_secret_line(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    if lower.contains("-----begin ") && lower.contains("private key-----") {
        return true;
    }
    if contains_aws_access_key(line) {
        return true;
    }
    for prefix in [
        "sk-proj-",
        "sk-ant-",
        "sk-live-",
        "sk-test-",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "xoxs-",
        "eyj",
    ] {
        if prefix == "eyj" {
            // Require three dot-separated JWT segments starting with `eyJ`.
            if line.split_whitespace().any(|w| {
                let mut parts = w.split('.');
                matches!(
                    (parts.next(), parts.next(), parts.next(), parts.next()),
                    (Some(h), Some(p), Some(_), None) if h.starts_with("eyJ") && p.starts_with("eyJ")
                )
            }) {
                return true;
            }
        } else if lower.contains(prefix) {
            return true;
        }
    }
    contains_credential_assignment(&lower)
}

/// Extract deduplicated durable memory candidates from transcript lines while
/// automatically skipping credential-bearing lines so secrets are never written
/// to long-term memory.
#[must_use]
pub fn extract_durable_memory_facts(turns: &[String]) -> Vec<ExtractedMemoryCandidate> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for (idx, turn) in turns.iter().enumerate() {
        for raw_line in turn.lines() {
            let line = raw_line.trim().trim_start_matches(['-', '*', ' ']).trim();
            if line.len() < 12 || looks_like_secret_line(line) {
                continue;
            }
            let lower = line.to_ascii_lowercase();
            let category =
                if lower.starts_with("decision:") || lower.contains("decided to ") || lower.contains("we chose ") {
                    Some(MemoryFactCategory::Decision)
                } else if lower.starts_with("constraint:")
                    || lower.contains("must never ")
                    || lower.contains("always require ")
                {
                    Some(MemoryFactCategory::Constraint)
                } else if lower.starts_with("preference:") || lower.contains("user prefers ") {
                    Some(MemoryFactCategory::Preference)
                } else if lower.starts_with("architecture:") || lower.contains("architecture:") {
                    Some(MemoryFactCategory::Architecture)
                } else if lower.starts_with("fix:") || lower.contains("root cause:") {
                    Some(MemoryFactCategory::BugFix)
                } else {
                    None
                };
            if let Some(category) = category {
                let norm = line.to_ascii_lowercase();
                if seen.insert(norm) {
                    out.push(ExtractedMemoryCandidate { category, statement: line.to_owned(), source_turn: idx });
                }
            }
        }
    }
    out
}

/// Accounting entry for a single context-compaction event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionSavingsLog {
    /// Session identifier.
    pub session_id: String,
    /// Tokens before compaction.
    pub tokens_before: u64,
    /// Tokens after compaction.
    pub tokens_after: u64,
    /// Net tokens saved (`tokens_before.saturating_sub(tokens_after)`).
    pub tokens_saved: u64,
    /// Reduction percentage in basis points (`0..=10_000`, where `5000` = 50.00%).
    pub reduction_bps: u32,
    /// Observation timestamp (ms since Unix epoch).
    pub recorded_at_ms: u64,
}

/// Record token savings from a compaction pass.
#[must_use]
pub fn record_compaction_savings(
    session_id: impl Into<String>,
    tokens_before: u64,
    tokens_after: u64,
    recorded_at_ms: u64,
) -> CompactionSavingsLog {
    let tokens_saved = tokens_before.saturating_sub(tokens_after);
    let reduction_bps = if tokens_before == 0 {
        0
    } else {
        ((u128::from(tokens_saved) * 10_000) / u128::from(tokens_before)).min(10_000) as u32
    };
    CompactionSavingsLog {
        session_id: session_id.into(),
        tokens_before,
        tokens_after,
        tokens_saved,
        reduction_bps,
        recorded_at_ms,
    }
}

/// File modification status in a rollover handoff.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModifiedFileStatus {
    Added,
    Modified,
    Deleted,
    Renamed,
}

/// Single workspace file change included in a rollover packet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModifiedFileEntry {
    /// Workspace-relative path.
    pub path: String,
    /// Change kind.
    pub status: ModifiedFileStatus,
    /// Optional brief summary of the change.
    pub summary: Option<String>,
}

/// Workspace file delta carried into a rolled-over session.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModifiedFilesHandoffPacket {
    /// Git branch name, if known.
    pub branch: Option<String>,
    /// Base commit SHA, if known.
    pub base_commit: Option<String>,
    /// Modified files list.
    pub files: Vec<ModifiedFileEntry>,
}

/// Structured summary combining rollover context, durable facts, and modified files.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuredRolloverSummary {
    /// Core rollover packet.
    pub packet: RolloverHandoffPacket,
    /// Distilled memory facts.
    pub durable_facts: Vec<ExtractedMemoryCandidate>,
    /// Modified workspace files.
    pub modified_files: ModifiedFilesHandoffPacket,
}

/// Assemble a [`StructuredRolloverSummary`] from turns, steps, and workspace changes.
#[must_use]
pub fn build_structured_rollover_packet(
    source_session_id: impl Into<String>,
    objective: impl Into<String>,
    completed_steps: Vec<String>,
    pending_steps: Vec<String>,
    turns: &[String],
    modified_files: ModifiedFilesHandoffPacket,
) -> StructuredRolloverSummary {
    let key_files = modified_files.files.iter().map(|f| f.path.clone()).collect();
    let packet = build_rollover_handoff_packet(source_session_id, objective, completed_steps, pending_steps, key_files);
    let durable_facts = extract_durable_memory_facts(turns);
    StructuredRolloverSummary { packet, durable_facts, modified_files }
}

/// Configuration for the periodic auto-memory scribe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoMemoryScribeConfig {
    /// Whether the scribe is active.
    pub enabled: bool,
    /// Minimum number of turns between extraction passes.
    pub every_n_turns: usize,
    /// Maximum facts stored per session.
    pub max_facts: usize,
}

impl Default for AutoMemoryScribeConfig {
    fn default() -> Self {
        Self { enabled: true, every_n_turns: 5, max_facts: 64 }
    }
}

/// Mutable state for the incremental auto-memory scribe.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoMemoryScribeState {
    /// Total turns observed so far.
    pub turns_observed: usize,
    /// Turn index last scanned.
    pub last_scanned_turn: usize,
    /// Accumulated unique durable facts.
    pub facts: Vec<ExtractedMemoryCandidate>,
}

/// Advance the auto-memory scribe by a batch of new turns and return newly
/// extracted facts (if the turn cadence triggered a scan).
pub fn run_auto_memory_scribe_turn(
    cfg: AutoMemoryScribeConfig,
    state: &mut AutoMemoryScribeState,
    all_turns: &[String],
) -> Vec<ExtractedMemoryCandidate> {
    state.turns_observed = all_turns.len();
    if !cfg.enabled || cfg.every_n_turns == 0 {
        return Vec::new();
    }
    if all_turns.len().saturating_sub(state.last_scanned_turn) < cfg.every_n_turns {
        return Vec::new();
    }
    let slice = &all_turns[state.last_scanned_turn..];
    let offset = state.last_scanned_turn;
    state.last_scanned_turn = all_turns.len();

    let mut existing: BTreeSet<String> = state.facts.iter().map(|f| f.statement.to_ascii_lowercase()).collect();
    let mut newly_added = Vec::new();
    for mut fact in extract_durable_memory_facts(slice) {
        if state.facts.len() >= cfg.max_facts {
            break;
        }
        fact.source_turn = fact.source_turn.saturating_add(offset);
        if existing.insert(fact.statement.to_ascii_lowercase()) {
            state.facts.push(fact.clone());
            newly_added.push(fact);
        }
    }
    newly_added
}

// ---------------------------------------------------------------------------
// Part B: Canonical runtime lifecycle state machines & OCC VersionedState<S>
// ---------------------------------------------------------------------------

/// Lifecycle entity family for diagnostics and error reporting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleFamily {
    Session,
    Task,
    Turn,
    Attempt,
    ToolCall,
    Interaction,
    Process,
    Handoff,
    Binding,
    Dispatch,
}

impl fmt::Display for LifecycleFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Session => "session",
            Self::Task => "task",
            Self::Turn => "turn",
            Self::Attempt => "attempt",
            Self::ToolCall => "tool_call",
            Self::Interaction => "interaction",
            Self::Process => "process",
            Self::Handoff => "handoff",
            Self::Binding => "binding",
            Self::Dispatch => "dispatch",
        };
        f.write_str(s)
    }
}

/// Error returned when an illegal state transition or stale OCC version is attempted.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum LifecycleError {
    /// Transition `from -> to` is not permitted by the state machine.
    #[error("invalid {family} lifecycle transition: {from} -> {to}")]
    InvalidTransition { family: LifecycleFamily, from: String, to: String },
    /// Expected optimistic concurrency version did not match current version.
    #[error("stale {family} lifecycle version: expected {expected}, actual {actual}")]
    StaleVersion { family: LifecycleFamily, expected: u64, actual: u64 },
}

/// Trait implemented by every canonical lifecycle state enum.
pub trait LifecycleState: Copy + Eq + fmt::Debug + fmt::Display {
    /// Owning entity family.
    const FAMILY: LifecycleFamily;

    /// Whether this state is terminal (no outgoing transitions permitted).
    fn is_terminal(self) -> bool;

    /// Whether transitioning `self -> next` is valid.
    fn can_transition_to(self, next: Self) -> bool;

    /// Validate and return `next`, or [`LifecycleError::InvalidTransition`].
    fn transition(self, next: Self) -> Result<Self, LifecycleError> {
        if self.can_transition_to(next) {
            Ok(next)
        } else {
            Err(LifecycleError::InvalidTransition {
                family: Self::FAMILY,
                from: self.to_string(),
                to: next.to_string(),
            })
        }
    }
}

/// Optimistically versioned wrapper around any [`LifecycleState`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionedState<S> {
    /// Current state.
    pub state: S,
    /// Monotonically increasing version counter (starts at 1).
    pub version: u64,
}

impl<S: LifecycleState> VersionedState<S> {
    /// Create a new versioned state starting at version `1`.
    #[must_use]
    pub const fn new(state: S) -> Self {
        Self { state, version: 1 }
    }

    /// Reconstruct from persisted state and version.
    #[must_use]
    pub const fn from_parts(state: S, version: u64) -> Self {
        Self { state, version }
    }

    /// Atomically validate both `expected_version` and the state transition.
    pub fn transition_if_version(&mut self, expected_version: u64, next: S) -> Result<u64, LifecycleError> {
        if self.version != expected_version {
            return Err(LifecycleError::StaleVersion {
                family: S::FAMILY,
                expected: expected_version,
                actual: self.version,
            });
        }
        let target = self.state.transition(next)?;
        self.state = target;
        self.version = self.version.saturating_add(1);
        Ok(self.version)
    }

    /// Validate the state transition unconditionally and bump the version.
    pub fn transition(&mut self, next: S) -> Result<u64, LifecycleError> {
        let target = self.state.transition(next)?;
        self.state = target;
        self.version = self.version.saturating_add(1);
        Ok(self.version)
    }
}

/// Lifecycle state for a managed multi-turn agent session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedSessionState {
    Created,
    Active,
    Idle,
    Suspended,
    Closing,
    Closed,
    Failed,
}

impl fmt::Display for ManagedSessionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Created => "created",
            Self::Active => "active",
            Self::Idle => "idle",
            Self::Suspended => "suspended",
            Self::Closing => "closing",
            Self::Closed => "closed",
            Self::Failed => "failed",
        })
    }
}

impl LifecycleState for ManagedSessionState {
    const FAMILY: LifecycleFamily = LifecycleFamily::Session;

    fn is_terminal(self) -> bool {
        matches!(self, Self::Closed | Self::Failed)
    }

    fn can_transition_to(self, next: Self) -> bool {
        use ManagedSessionState::*;
        matches!(
            (self, next),
            (Created, Active | Closing | Failed)
                | (Active, Idle | Suspended | Closing | Failed)
                | (Idle, Active | Suspended | Closing | Failed)
                | (Suspended, Active | Closing | Failed)
                | (Closing, Closed | Failed)
        )
    }
}

/// Lifecycle state for a queued/scheduled unit of work.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedTaskState {
    Pending,
    Queued,
    Running,
    Paused,
    Completed,
    Failed,
    Cancelled,
}

impl fmt::Display for ManagedTaskState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Pending => "pending",
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Paused => "paused",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        })
    }
}

impl LifecycleState for ManagedTaskState {
    const FAMILY: LifecycleFamily = LifecycleFamily::Task;

    fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }

    fn can_transition_to(self, next: Self) -> bool {
        use ManagedTaskState::*;
        matches!(
            (self, next),
            (Pending, Queued | Running | Cancelled | Failed)
                | (Queued, Running | Cancelled | Failed)
                | (Running, Paused | Completed | Failed | Cancelled)
                | (Paused, Running | Cancelled | Failed)
        )
    }
}

/// Lifecycle state for an individual conversation turn.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedTurnState {
    Pending,
    Streaming,
    AwaitingTool,
    AwaitingApproval,
    Completed,
    Failed,
    Cancelled,
}

impl fmt::Display for ManagedTurnState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Pending => "pending",
            Self::Streaming => "streaming",
            Self::AwaitingTool => "awaiting_tool",
            Self::AwaitingApproval => "awaiting_approval",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        })
    }
}

impl LifecycleState for ManagedTurnState {
    const FAMILY: LifecycleFamily = LifecycleFamily::Turn;

    fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }

    fn can_transition_to(self, next: Self) -> bool {
        use ManagedTurnState::*;
        matches!(
            (self, next),
            (Pending, Streaming | Cancelled | Failed)
                | (Streaming, AwaitingTool | AwaitingApproval | Completed | Failed | Cancelled)
                | (AwaitingTool, Streaming | Failed | Cancelled)
                | (AwaitingApproval, Streaming | AwaitingTool | Failed | Cancelled)
        )
    }
}

/// Lifecycle state for a single execution attempt (e.g. across retries or rotations).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedAttemptState {
    Starting,
    Running,
    Succeeded,
    RetryableFailed,
    TerminalFailed,
    Cancelled,
}

impl fmt::Display for ManagedAttemptState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::RetryableFailed => "retryable_failed",
            Self::TerminalFailed => "terminal_failed",
            Self::Cancelled => "cancelled",
        })
    }
}

impl LifecycleState for ManagedAttemptState {
    const FAMILY: LifecycleFamily = LifecycleFamily::Attempt;

    fn is_terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::RetryableFailed | Self::TerminalFailed | Self::Cancelled)
    }

    fn can_transition_to(self, next: Self) -> bool {
        use ManagedAttemptState::*;
        matches!(
            (self, next),
            (Starting, Running | RetryableFailed | TerminalFailed | Cancelled)
                | (Running, Succeeded | RetryableFailed | TerminalFailed | Cancelled)
        )
    }
}

/// Lifecycle state for a single tool invocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolCallState {
    Proposed,
    PendingApproval,
    Approved,
    Running,
    Succeeded,
    Failed,
    Denied,
    Cancelled,
}

impl fmt::Display for ToolCallState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Proposed => "proposed",
            Self::PendingApproval => "pending_approval",
            Self::Approved => "approved",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Denied => "denied",
            Self::Cancelled => "cancelled",
        })
    }
}

impl LifecycleState for ToolCallState {
    const FAMILY: LifecycleFamily = LifecycleFamily::ToolCall;

    fn is_terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed | Self::Denied | Self::Cancelled)
    }

    fn can_transition_to(self, next: Self) -> bool {
        use ToolCallState::*;
        matches!(
            (self, next),
            (Proposed, PendingApproval | Approved | Running | Denied | Cancelled)
                | (PendingApproval, Approved | Denied | Cancelled)
                | (Approved, Running | Cancelled)
                | (Running, Succeeded | Failed | Cancelled)
        )
    }
}

/// Lifecycle state for a human-in-the-loop interaction / approval request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InteractionState {
    Pending,
    Resolved,
    Expired,
    Cancelled,
}

impl fmt::Display for InteractionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Pending => "pending",
            Self::Resolved => "resolved",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
        })
    }
}

impl LifecycleState for InteractionState {
    const FAMILY: LifecycleFamily = LifecycleFamily::Interaction;

    fn is_terminal(self) -> bool {
        matches!(self, Self::Resolved | Self::Expired | Self::Cancelled)
    }

    fn can_transition_to(self, next: Self) -> bool {
        use InteractionState::*;
        matches!((self, next), (Pending, Resolved | Expired | Cancelled))
    }
}

/// Lifecycle state for a supervised child or sandboxed process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessState {
    Spawning,
    Running,
    Stopping,
    Exited,
    Killed,
    FailedToStart,
}

impl fmt::Display for ProcessState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Spawning => "spawning",
            Self::Running => "running",
            Self::Stopping => "stopping",
            Self::Exited => "exited",
            Self::Killed => "killed",
            Self::FailedToStart => "failed_to_start",
        })
    }
}

impl LifecycleState for ProcessState {
    const FAMILY: LifecycleFamily = LifecycleFamily::Process;

    fn is_terminal(self) -> bool {
        matches!(self, Self::Exited | Self::Killed | Self::FailedToStart)
    }

    fn can_transition_to(self, next: Self) -> bool {
        use ProcessState::*;
        matches!(
            (self, next),
            (Spawning, Running | FailedToStart | Killed)
                | (Running, Stopping | Exited | Killed)
                | (Stopping, Exited | Killed)
        )
    }
}

/// Lifecycle state for cross-worker or cross-agent handoff.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandoffState {
    Initiated,
    Exported,
    Accepted,
    Completed,
    Rejected,
    Cancelled,
}

impl fmt::Display for HandoffState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Initiated => "initiated",
            Self::Exported => "exported",
            Self::Accepted => "accepted",
            Self::Completed => "completed",
            Self::Rejected => "rejected",
            Self::Cancelled => "cancelled",
        })
    }
}

impl LifecycleState for HandoffState {
    const FAMILY: LifecycleFamily = LifecycleFamily::Handoff;

    fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Rejected | Self::Cancelled)
    }

    fn can_transition_to(self, next: Self) -> bool {
        use HandoffState::*;
        matches!(
            (self, next),
            (Initiated, Exported | Rejected | Cancelled)
                | (Exported, Accepted | Rejected | Cancelled)
                | (Accepted, Completed | Rejected | Cancelled)
        )
    }
}

/// Lifecycle state for a session-to-slot / provider binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedBindingState {
    Unbound,
    Binding,
    Bound,
    Draining,
    Released,
    Revoked,
}

impl fmt::Display for ManagedBindingState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unbound => "unbound",
            Self::Binding => "binding",
            Self::Bound => "bound",
            Self::Draining => "draining",
            Self::Released => "released",
            Self::Revoked => "revoked",
        })
    }
}

impl LifecycleState for ManagedBindingState {
    const FAMILY: LifecycleFamily = LifecycleFamily::Binding;

    fn is_terminal(self) -> bool {
        matches!(self, Self::Released | Self::Revoked)
    }

    fn can_transition_to(self, next: Self) -> bool {
        use ManagedBindingState::*;
        matches!(
            (self, next),
            (Unbound, Binding | Revoked)
                | (Binding, Bound | Released | Revoked)
                | (Bound, Draining | Released | Revoked)
                | (Draining, Released | Revoked)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safety_guard_blocks_dirty_workspace_and_pending_approvals() {
        let bad = RecoveryPreFlightInput {
            auto_recovery_enabled: true,
            dirty_file_count: 3,
            has_workspace_snapshot: false,
            pending_approval_id: Some("appr-7".into()),
            prior_recovery_attempts: 3,
            max_recovery_attempts: 3,
        };
        let errs = check_recovery_safety(&bad).unwrap_err();
        assert_eq!(errs.len(), 3);

        let safe = RecoveryPreFlightInput {
            auto_recovery_enabled: true,
            dirty_file_count: 3,
            has_workspace_snapshot: true,
            pending_approval_id: None,
            prior_recovery_attempts: 1,
            max_recovery_attempts: 3,
        };
        assert!(check_recovery_safety(&safe).is_ok());
        assert_eq!(
            plan_zero_loss_failover(SessionFailureKind::QuotaExhausted, &safe, Some("pool-b")),
            ZeroLossFailoverAction::RotateWithCapsule { target_pool_id: "pool-b".into(), preserve_workspace: true }
        );
    }

    #[test]
    fn warm_cache_compaction_and_rollover_thresholds() {
        assert!(should_warm_cache_compact(WarmCompactionCheck {
            used_tokens: 170_000,
            max_tokens: 200_000,
            seconds_since_last_turn: 90,
            turn_in_flight: false,
        }));
        assert!(!should_warm_cache_compact(WarmCompactionCheck {
            used_tokens: 170_000,
            max_tokens: 200_000,
            seconds_since_last_turn: 300,
            turn_in_flight: false,
        }));
        assert!(should_offer_session_rollover(180_000, 200_000, 10));
        assert!(should_offer_session_rollover(50_000, 200_000, 40));
        assert!(!should_offer_session_rollover(50_000, 200_000, 10));
    }

    #[test]
    fn memory_extraction_skips_secrets_and_deduplicates() {
        let turns = vec![
            "Decision: use atomic temp-file writes for checkpoints.\nDecision: ghp_0123456789abcdefghijABCDEFGHIJ012345".into(),
            "Decision: use atomic temp-file writes for checkpoints.\nConstraint: must never bypass approval guards.".into(),
        ];
        let facts = extract_durable_memory_facts(&turns);
        assert_eq!(facts.len(), 2);
        assert_eq!(facts[0].category, MemoryFactCategory::Decision);
        assert_eq!(facts[1].category, MemoryFactCategory::Constraint);
        assert!(facts.iter().all(|f| !f.statement.contains("ghp_")));
    }

    #[test]
    fn compaction_savings_and_scribe_cadence() {
        let log = record_compaction_savings("s-1", 100_000, 35_000, 1_760_000_000_000);
        assert_eq!(log.tokens_saved, 65_000);
        assert_eq!(log.reduction_bps, 6_500);

        let mut scribe = AutoMemoryScribeState::default();
        let cfg = AutoMemoryScribeConfig { enabled: true, every_n_turns: 2, max_facts: 10 };
        let t1 = vec!["Decision: prefer deterministic parsers.".into()];
        assert!(run_auto_memory_scribe_turn(cfg, &mut scribe, &t1).is_empty());
        let t2 =
            vec!["Decision: prefer deterministic parsers.".into(), "Fix: root cause: missing lockfile release.".into()];
        let added = run_auto_memory_scribe_turn(cfg, &mut scribe, &t2);
        assert_eq!(added.len(), 2);
        assert_eq!(scribe.facts.len(), 2);
    }

    #[test]
    fn versioned_lifecycle_state_enforces_occ_and_transitions() {
        let mut s = VersionedState::new(ToolCallState::Proposed);
        assert_eq!(s.transition_if_version(1, ToolCallState::PendingApproval).unwrap(), 2);
        assert!(matches!(
            s.transition_if_version(1, ToolCallState::Approved),
            Err(LifecycleError::StaleVersion { expected: 1, actual: 2, .. })
        ));
        assert_eq!(s.transition_if_version(2, ToolCallState::Approved).unwrap(), 3);
        assert_eq!(s.transition_if_version(3, ToolCallState::Running).unwrap(), 4);
        assert_eq!(s.transition_if_version(4, ToolCallState::Succeeded).unwrap(), 5);
        assert!(s.state.is_terminal());
        assert!(matches!(s.transition(ToolCallState::Running), Err(LifecycleError::InvalidTransition { .. })));
    }

    #[test]
    fn all_state_machines_enforce_terminal_invariants() {
        assert!(ManagedSessionState::Closed.is_terminal());
        assert!(ManagedSessionState::Created.transition(ManagedSessionState::Active).is_ok());
        assert!(ManagedTaskState::Pending.transition(ManagedTaskState::Running).is_ok());
        assert!(ManagedTurnState::Pending.transition(ManagedTurnState::Streaming).is_ok());
        assert!(ManagedAttemptState::Starting.transition(ManagedAttemptState::Running).is_ok());
        assert!(InteractionState::Pending.transition(InteractionState::Resolved).is_ok());
        assert!(ProcessState::Spawning.transition(ProcessState::Running).is_ok());
        assert!(HandoffState::Initiated.transition(HandoffState::Exported).is_ok());
        assert!(ManagedBindingState::Unbound.transition(ManagedBindingState::Binding).is_ok());
        assert!(ProcessState::Exited.transition(ProcessState::Running).is_err());
    }
}
