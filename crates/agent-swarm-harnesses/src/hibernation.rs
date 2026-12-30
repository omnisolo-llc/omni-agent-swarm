// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC and agent-swarm contributors.

//! Conservative idle-hibernation eligibility evaluator and `--resume <id>` wake
//! helpers for `WarmPoolManager` integration.
//!
//! A session is eligible for hibernation **only** when every safety predicate
//! holds simultaneously:
//! 1. Normalized attention state is [`SessionAttentionState::IdleDone`].
//! 2. Zero active UI / SSE viewers are attached.
//! 3. Zero unsettled DAG dispatches reference the session.
//! 4. Zero live child workers / subagents belong to the session.
//! 5. Zero pending HITL permission requests remain open.
//! 6. Continuous idle duration has reached `policy.idle_ttl_ms`.
//! 7. A valid resume handle (or capsule fallback when enabled) is available.

use crate::driver::{AgentHarnessDriver, ImportedSession, SessionContext};
use crate::observability::SessionAttentionState;
use agent_swarm_core::{HarnessKind, Result, SessionCapsule, SessionId, SwarmError};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Default idle hibernation TTL (30 minutes).
pub const DEFAULT_HIBERNATION_IDLE_TTL_MS: u64 = 30 * 60 * 1_000;

/// Policy governing conservative idle hibernation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HibernationPolicy {
    /// Minimum continuous idle time before a session may be hibernated.
    pub idle_ttl_ms: u64,
    /// Require a non-empty native resume handle unless `allow_capsule_fallback` is true.
    pub require_resume_handle: bool,
    /// Allow hibernating via a persisted [`SessionCapsule`] when no native handle exists.
    pub allow_capsule_fallback: bool,
}

impl Default for HibernationPolicy {
    fn default() -> Self {
        Self { idle_ttl_ms: DEFAULT_HIBERNATION_IDLE_TTL_MS, require_resume_handle: true, allow_capsule_fallback: true }
    }
}

/// Snapshot of a live warm-pool session evaluated for hibernation eligibility.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HibernationCandidate {
    /// Logical session id.
    pub session_id: SessionId,
    /// Harness kind.
    pub harness: HarnessKind,
    /// Current dual-channel normalized attention state.
    pub attention_state: SessionAttentionState,
    /// Epoch milliseconds when the session entered `IdleDone`.
    pub idle_since_ms: u64,
    /// Active UI / SSE stream viewers attached to this session.
    pub active_viewers: usize,
    /// Unsettled DAG / orchestrator dispatches referencing this session.
    pub unsettled_dispatches: usize,
    /// Live child workers / subagents spawned by this session.
    pub live_child_workers: usize,
    /// Unresolved HITL permission prompts on this session.
    pub pending_permissions: usize,
    /// Native CLI resume handle (e.g. Claude `--resume` id, Codex thread id, ACP session id).
    pub native_handle: Option<String>,
    /// Whether a serializable [`SessionCapsule`] is available for fallback wake.
    pub has_capsule: bool,
}

/// Why a session is NOT eligible for idle hibernation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum HibernationBlockReason {
    /// A required source of session state could not be read.
    StateUnavailable,
    /// Session is still working or waiting on human action.
    NotIdleDone { state: SessionAttentionState },
    /// One or more UI / SSE viewers are attached.
    ActiveViewerAttached { count: usize },
    /// One or more DAG / orchestrator dispatches are unsettled.
    UnsettledDispatch { count: usize },
    /// One or more child worker sessions / subagents are still live.
    LiveChildWorkers { count: usize },
    /// One or more HITL permission prompts are still pending.
    PendingPermissions { count: usize },
    /// Session has not been continuously idle for `idle_ttl_ms`.
    IdleTtlNotElapsed { remaining_ms: u64 },
    /// Neither a valid native resume handle nor an allowed capsule fallback exists.
    MissingResumeHandle,
}

/// How a hibernated session will be woken on demand.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "strategy", rename_all = "snake_case")]
pub enum WakeStrategy {
    /// Resume natively via `--resume <handle>` / ACP `session/load`.
    NativeResume { handle: String },
    /// Reconstruct session state from its persisted [`SessionCapsule`].
    CapsuleImport,
}

/// Result of [`evaluate_hibernation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum HibernationDecision {
    /// Safe to hibernate right now.
    Eligible {
        /// Observed continuous idle duration in milliseconds.
        idle_duration_ms: u64,
        /// Selected wake-on-demand strategy.
        wake_strategy: WakeStrategy,
    },
    /// Must stay warm; every blocking condition is listed.
    Ineligible {
        /// Non-empty list of reasons blocking hibernation.
        reasons: Vec<HibernationBlockReason>,
    },
}

impl HibernationDecision {
    /// `true` when hibernation is permitted.
    #[must_use]
    pub fn is_eligible(&self) -> bool {
        matches!(self, Self::Eligible { .. })
    }
}

/// Validate a native CLI `--resume <id>` handle against empty strings, leading
/// option flags (`-`), whitespace, and control characters.
pub fn validate_resume_handle(handle: &str) -> Result<()> {
    let trimmed = handle.trim();
    if trimmed.is_empty() {
        return Err(SwarmError::InvalidRequest("resume handle must not be empty".into()));
    }
    if trimmed != handle {
        return Err(SwarmError::InvalidRequest("resume handle must not contain leading/trailing whitespace".into()));
    }
    if handle.starts_with('-') {
        return Err(SwarmError::InvalidRequest("resume handle must not start with `-`".into()));
    }
    if handle.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(SwarmError::InvalidRequest("resume handle must not contain whitespace or control bytes".into()));
    }
    Ok(())
}

/// Evaluate whether `candidate` is safely eligible for idle hibernation at `now_ms`.
///
/// Pure, deterministic, fail-closed: collects ALL blocking reasons so operators
/// and `WarmPoolManager` diagnostics can report exact causes.
#[must_use]
pub fn evaluate_hibernation(
    policy: &HibernationPolicy,
    candidate: &HibernationCandidate,
    now_ms: u64,
) -> HibernationDecision {
    let mut reasons = Vec::new();

    if candidate.attention_state != SessionAttentionState::IdleDone {
        reasons.push(HibernationBlockReason::NotIdleDone { state: candidate.attention_state });
    }
    if candidate.active_viewers > 0 {
        reasons.push(HibernationBlockReason::ActiveViewerAttached { count: candidate.active_viewers });
    }
    if candidate.unsettled_dispatches > 0 {
        reasons.push(HibernationBlockReason::UnsettledDispatch { count: candidate.unsettled_dispatches });
    }
    if candidate.live_child_workers > 0 {
        reasons.push(HibernationBlockReason::LiveChildWorkers { count: candidate.live_child_workers });
    }
    if candidate.pending_permissions > 0 {
        reasons.push(HibernationBlockReason::PendingPermissions { count: candidate.pending_permissions });
    }

    let idle_duration_ms = if now_ms < candidate.idle_since_ms {
        reasons.push(HibernationBlockReason::IdleTtlNotElapsed { remaining_ms: policy.idle_ttl_ms.max(1) });
        0
    } else {
        let dur = now_ms - candidate.idle_since_ms;
        if dur < policy.idle_ttl_ms {
            reasons.push(HibernationBlockReason::IdleTtlNotElapsed {
                remaining_ms: policy.idle_ttl_ms.saturating_sub(dur),
            });
        }
        dur
    };

    let valid_handle =
        candidate.native_handle.as_deref().filter(|h| validate_resume_handle(h).is_ok()).map(str::to_owned);

    let wake_strategy = match valid_handle {
        Some(handle) => Some(WakeStrategy::NativeResume { handle }),
        // A malformed supplied handle fails validation on wake even when
        // a capsule is present. Keep the live session in that case.
        None if candidate.native_handle.is_none()
            && candidate.has_capsule
            && (policy.allow_capsule_fallback || !policy.require_resume_handle) =>
        {
            Some(WakeStrategy::CapsuleImport)
        }
        None => {
            reasons.push(HibernationBlockReason::MissingResumeHandle);
            None
        }
    };

    if let (true, Some(strategy)) = (reasons.is_empty(), wake_strategy) {
        HibernationDecision::Eligible { idle_duration_ms, wake_strategy: strategy }
    } else {
        HibernationDecision::Ineligible { reasons }
    }
}

/// Serializable record persisted while a session is hibernated (e.g. in SQLite
/// or a checkpoint file) so it can be woken transparently on the next turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HibernatedSessionRecord {
    /// Logical session id.
    pub session_id: SessionId,
    /// Harness kind that owns the session.
    pub harness: HarnessKind,
    /// Native resume handle (`--resume <id>` or ACP session id), if captured.
    pub native_handle: Option<String>,
    /// Portable [`SessionCapsule`] exported prior to hibernation.
    pub capsule: Option<SessionCapsule>,
    /// Working directory to reattach upon wake.
    pub workdir: PathBuf,
    /// Optional model identifier to preserve across wake.
    pub model: Option<String>,
    /// Epoch milliseconds when hibernation took effect.
    pub hibernated_at_ms: u64,
}

/// Build validated CLI `--resume <id>` arguments for interactive PTY/CLI wake
/// per harness kind.
pub fn build_resume_cli_args(harness: &HarnessKind, native_handle: &str) -> Result<Vec<String>> {
    validate_resume_handle(native_handle)?;
    let handle = native_handle.to_owned();
    let args = match harness {
        HarnessKind::ClaudeCode => vec!["--resume".into(), handle],
        HarnessKind::Codex => vec!["resume".into(), handle],
        HarnessKind::Goose => vec!["session".into(), "--resume".into(), "--name".into(), handle],
        HarnessKind::OpenCode => vec!["--session".into(), handle],
        HarnessKind::AcpV1 | HarnessKind::Custom(_) => vec!["--resume".into(), handle],
        HarnessKind::DirectApi => {
            return Err(SwarmError::InvalidRequest("direct_api harness does not use CLI --resume arguments".into()));
        }
    };
    Ok(args)
}

/// Transparently wake a [`HibernatedSessionRecord`] through `driver`:
/// uses native [`AgentHarnessDriver::resume_session`] when a validated handle
/// is present and the driver supports `native_resume`, otherwise falls back to
/// [`AgentHarnessDriver::import_capsule`].
pub async fn wake_hibernated_session(
    driver: &dyn AgentHarnessDriver,
    mut ctx: SessionContext,
    record: &HibernatedSessionRecord,
) -> Result<ImportedSession> {
    if ctx.model.is_none() {
        ctx.model = record.model.clone();
    }
    if let Some(handle) = record.native_handle.as_deref() {
        // Native handles are strictly harness-scoped; cross-harness wakes must
        // fall back to portable capsule import instead of sending a foreign handle.
        if record.harness == driver.kind() && driver.capabilities().native_resume {
            validate_resume_handle(handle)?;
            let fallback_ctx = record.capsule.is_some().then(|| ctx.clone());
            match driver.resume_session(ctx, handle).await {
                Ok(session) => {
                    return Ok(ImportedSession {
                        session,
                        report: agent_swarm_core::LossReport {
                            source_harness: record.harness.clone(),
                            target_harness: driver.kind(),
                            mode: agent_swarm_core::ImportMode::NativeResume,
                            turns_carried: record.capsule.as_ref().map_or(0, |c| c.turns.len()),
                            turns_dropped: 0,
                            native_state_dropped: false,
                            notes: Vec::new(),
                        },
                        preamble: None,
                    });
                }
                Err(resume_err) => {
                    if let (Some(capsule), Some(fb_ctx)) = (&record.capsule, fallback_ctx) {
                        // Native resume already failed; clear `native_handle` so `import_capsule`
                        // performs a clean portable PromptEnvelope import rather than re-attempting
                        // a failed or mismatched `session/load`.
                        let mut fallback_capsule = capsule.clone();
                        fallback_capsule.native_handle = None;
                        let mut imported = driver.import_capsule(fb_ctx, &fallback_capsule).await?;
                        imported
                            .report
                            .notes
                            .push(format!("native resume failed ({resume_err}); fell back to capsule import"));
                        return Ok(imported);
                    }
                    return Err(resume_err);
                }
            }
        }
    }
    if let Some(capsule) = &record.capsule {
        return driver.import_capsule(ctx, capsule).await;
    }
    Err(SwarmError::InvalidRequest(format!(
        "hibernated session `{}` has neither a resumable native handle nor a capsule",
        record.session_id
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn idle_candidate() -> HibernationCandidate {
        HibernationCandidate {
            session_id: SessionId::new("sess-1"),
            harness: HarnessKind::ClaudeCode,
            attention_state: SessionAttentionState::IdleDone,
            idle_since_ms: 1_000,
            active_viewers: 0,
            unsettled_dispatches: 0,
            live_child_workers: 0,
            pending_permissions: 0,
            native_handle: Some("claude-sess-42".into()),
            has_capsule: true,
        }
    }

    #[test]
    fn conservative_hibernation_blocks_active_viewer_dispatch_child_worker_and_short_ttl() {
        let policy = HibernationPolicy { idle_ttl_ms: 60_000, ..HibernationPolicy::default() };
        let now = 61_000;

        // Clean idle candidate past TTL -> Eligible with NativeResume.
        let ok = evaluate_hibernation(&policy, &idle_candidate(), now);
        assert_eq!(
            ok,
            HibernationDecision::Eligible {
                idle_duration_ms: 60_000,
                wake_strategy: WakeStrategy::NativeResume { handle: "claude-sess-42".into() },
            }
        );

        // Active viewer blocks hibernation.
        let mut with_viewer = idle_candidate();
        with_viewer.active_viewers = 1;
        assert!(matches!(
            evaluate_hibernation(&policy, &with_viewer, now),
            HibernationDecision::Ineligible { ref reasons }
                if reasons == &[HibernationBlockReason::ActiveViewerAttached { count: 1 }]
        ));

        // Unsettled dispatch blocks hibernation.
        let mut with_dispatch = idle_candidate();
        with_dispatch.unsettled_dispatches = 2;
        assert!(matches!(
            evaluate_hibernation(&policy, &with_dispatch, now),
            HibernationDecision::Ineligible { ref reasons }
                if reasons == &[HibernationBlockReason::UnsettledDispatch { count: 2 }]
        ));

        // Live child worker blocks hibernation.
        let mut with_child = idle_candidate();
        with_child.live_child_workers = 1;
        assert!(matches!(
            evaluate_hibernation(&policy, &with_child, now),
            HibernationDecision::Ineligible { ref reasons }
                if reasons == &[HibernationBlockReason::LiveChildWorkers { count: 1 }]
        ));

        // Working or waiting state blocks hibernation.
        let mut working = idle_candidate();
        working.attention_state = SessionAttentionState::WaitingForApproval;
        assert!(matches!(
            evaluate_hibernation(&policy, &working, now),
            HibernationDecision::Ineligible { ref reasons }
                if reasons == &[HibernationBlockReason::NotIdleDone { state: SessionAttentionState::WaitingForApproval }]
        ));

        // TTL not yet elapsed blocks hibernation.
        assert!(matches!(
            evaluate_hibernation(&policy, &idle_candidate(), 30_000),
            HibernationDecision::Ineligible { ref reasons }
                if reasons == &[HibernationBlockReason::IdleTtlNotElapsed { remaining_ms: 31_000 }]
        ));

        // Missing handle falls back to capsule when allowed, or blocks when capsule absent.
        let mut no_handle = idle_candidate();
        no_handle.native_handle = None;
        assert_eq!(
            evaluate_hibernation(&policy, &no_handle, now),
            HibernationDecision::Eligible { idle_duration_ms: 60_000, wake_strategy: WakeStrategy::CapsuleImport }
        );
        no_handle.has_capsule = false;
        assert!(matches!(
            evaluate_hibernation(&policy, &no_handle, now),
            HibernationDecision::Ineligible { ref reasons } if reasons == &[HibernationBlockReason::MissingResumeHandle]
        ));
    }

    #[test]
    fn resume_cli_args_reject_flag_injection_and_format_per_harness() {
        assert_eq!(build_resume_cli_args(&HarnessKind::ClaudeCode, "abc-123").unwrap(), vec!["--resume", "abc-123"]);
        assert_eq!(build_resume_cli_args(&HarnessKind::Codex, "thr_99").unwrap(), vec!["resume", "thr_99"]);
        assert_eq!(
            build_resume_cli_args(&HarnessKind::Goose, "my_sess").unwrap(),
            vec!["session", "--resume", "--name", "my_sess"]
        );
        assert!(build_resume_cli_args(&HarnessKind::ClaudeCode, "--malicious").is_err());
        assert!(build_resume_cli_args(&HarnessKind::ClaudeCode, "has space").is_err());
        assert!(build_resume_cli_args(&HarnessKind::DirectApi, "id").is_err());
    }

    #[test]
    fn malformed_handle_cannot_hibernate_a_session_that_will_fail_to_wake() {
        let policy = HibernationPolicy { idle_ttl_ms: 0, ..Default::default() };
        for handle in ["--option", "", "two words", "two\u{00a0}words", "id\u{0080}control"] {
            let mut candidate = idle_candidate();
            candidate.native_handle = Some(handle.to_owned());
            assert!(build_resume_cli_args(&candidate.harness, handle).is_err());
            assert_eq!(
                evaluate_hibernation(&policy, &candidate, 2_000),
                HibernationDecision::Ineligible { reasons: vec![HibernationBlockReason::MissingResumeHandle] },
            );
        }
    }

    #[test]
    fn hibernation_fails_closed_on_future_idle_timestamp_and_missing_capsule() {
        let zero_ttl = HibernationPolicy { idle_ttl_ms: 0, require_resume_handle: false, allow_capsule_fallback: true };

        // Clock skew (`now_ms < idle_since_ms`) must NEVER allow hibernation even at ttl=0.
        let skewed = evaluate_hibernation(&zero_ttl, &idle_candidate(), 500);
        assert!(
            matches!(
                skewed,
                HibernationDecision::Ineligible { ref reasons }
                    if reasons == &[HibernationBlockReason::IdleTtlNotElapsed { remaining_ms: 1 }]
            ),
            "unexpected decision on clock skew: {skewed:?}"
        );

        // Missing both handle and capsule must NEVER return WakeStrategy::CapsuleImport.
        let mut neither = idle_candidate();
        neither.native_handle = None;
        neither.has_capsule = false;
        let dec = evaluate_hibernation(&zero_ttl, &neither, 2_000);
        assert!(
            matches!(
                dec,
                HibernationDecision::Ineligible { ref reasons }
                    if reasons == &[HibernationBlockReason::MissingResumeHandle]
            ),
            "unexpected decision with neither handle nor capsule: {dec:?}"
        );
    }
}
