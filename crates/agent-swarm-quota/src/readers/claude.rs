//! Symlink-safe local quota & rate-limit reader for Claude Code (`~/.claude`).
//!
//! Inspects `.credentials.json` (non-secret metadata only; raw credential bytes
//! are read into [`zeroize::Zeroizing`] buffers and wiped before drop),
//! `settings.json`, optional local `.claude.json` cached utilization inside
//! `claude_home`, and `projects/**/*.jsonl` transcript rate-limit/usage lines
//! relative to a caller-supplied `claude_home` directory. Parent-directory
//! traversal (`../.claude.json`) is intentionally disallowed by default for
//! containment; callers may opt into an explicit cached JSON path via
//! [`read_claude_quota_with_cached_json`].

use crate::acp_frames::{
    extract_acp_quota_metadata, format_epoch_secs_iso_utc, format_reset_in, parse_json_timestamp_epoch_secs,
};
use crate::frames::{MultiWindowQuotaMetadata, QuotaFrameParser, extract_multi_window_quota_from_json};
use crate::oauth_profiles::inspect_oauth_token_value;
use crate::readers::{
    AgentQuotaDisposition, AgentQuotaGroup, AgentQuotaSnapshot, AgentQuotaWindow, CodingAgentKind, MAX_DIR_DEPTH,
    MAX_LOCAL_QUOTA_FILE_BYTES, MAX_LOG_FILES_PER_AGENT, build_window, collect_recent_files_recursive,
    inspect_safe_json_zeroizing, read_safe_json_value, read_safe_regular_file_string,
    summary_models::normalize_quota_window_label,
};
use serde_json::Value;
use std::path::Path;

const CACHED_USAGE_MAX_AGE_SECS: u64 = 18_000;
const EXPIRY_SKEW_MS: u64 = 30_000;

/// Read local Claude Code quota & plan state from `claude_home` (e.g. `~/.claude`)
/// at `now_epoch_secs`.
///
/// Strictly contained inside `claude_home` (does not traverse to parent
/// directories) and refuses symlinked credential, config, and transcript files.
/// Returns `None` when no valid Claude Code artifacts exist under `claude_home`.
#[must_use]
pub fn read_claude_quota(claude_home: &Path, now_epoch_secs: u64) -> Option<AgentQuotaSnapshot> {
    read_claude_quota_with_cached_json(claude_home, None, now_epoch_secs)
}

/// Read local Claude Code quota & plan state from `claude_home` with an optional
/// caller-supplied `cached_json_path` (e.g. an explicit `~/.claude.json` path)
/// checked as a fallback if `claude_home/.claude.json` is absent.
#[must_use]
pub fn read_claude_quota_with_cached_json(
    claude_home: &Path,
    cached_json_path: Option<&Path>,
    now_epoch_secs: u64,
) -> Option<AgentQuotaSnapshot> {
    let cred_meta = inspect_safe_json_zeroizing(&claude_home.join(".credentials.json"), |creds| {
        (extract_subscription_type(creds), inspect_oauth_token_value(creds))
    });
    let has_settings = read_safe_json_value(&claude_home.join("settings.json")).is_some();
    let local_claude_json = read_safe_json_value(&claude_home.join(".claude.json"))
        .or_else(|| cached_json_path.and_then(read_safe_json_value));
    let project_files =
        collect_recent_files_recursive(&claude_home.join("projects"), "jsonl", MAX_DIR_DEPTH, MAX_LOG_FILES_PER_AGENT);

    if cred_meta.is_none() && !has_settings && local_claude_json.is_none() && project_files.is_empty() {
        return None;
    }

    let (sub_type, auth_meta) = match cred_meta {
        Some((sub, meta)) => (sub, Some(meta)),
        None => (None, None),
    };

    for (_, path) in project_files.iter().take(5) {
        let Some(text) = read_safe_regular_file_string(path, MAX_LOCAL_QUOTA_FILE_BYTES) else {
            continue;
        };
        if let Some(snapshot) = parse_claude_transcript_quota(&text, sub_type.as_deref(), now_epoch_secs) {
            return Some(snapshot);
        }
    }

    if let Some(ref cj) = local_claude_json {
        if let Some(snapshot) = extract_claude_cached_quota(cj, sub_type.as_deref(), now_epoch_secs) {
            return Some(snapshot);
        }
    }

    let now_ms = now_epoch_secs.saturating_mul(1_000);
    let (disposition, detail) = match auth_meta {
        Some(ref meta) if meta.is_expired_at(now_ms, EXPIRY_SKEW_MS) && !meta.has_refresh_token => {
            (AgentQuotaDisposition::AuthExpired, "OAuth token expired — sign in again".to_owned())
        }
        Some(ref meta) if meta.is_expired_at(now_ms, EXPIRY_SKEW_MS) && meta.has_refresh_token => {
            (AgentQuotaDisposition::AuthPending, "Token refresh pending".to_owned())
        }
        _ => (AgentQuotaDisposition::Unavailable, "BYOK / quota N/A".to_owned()),
    };

    Some(AgentQuotaSnapshot {
        agent: CodingAgentKind::Claude,
        plan_name: Some(format_claude_plan_name(sub_type.as_deref(), false)),
        disposition,
        remaining_quota_pct: None,
        primary_reset_at_iso: None,
        primary_reset_in: None,
        groups: Vec::new(),
        windows: Vec::new(),
        detail: Some(detail),
    })
}

/// Extract cached five-hour / seven-day utilization from a `.claude.json` payload
/// when `cachedUsageUtilization.fetchedAtMs` is fresh within 5 hours.
#[must_use]
pub fn extract_claude_cached_quota(
    claude_json: &Value,
    subscription_type: Option<&str>,
    now_epoch_secs: u64,
) -> Option<AgentQuotaSnapshot> {
    let cached = claude_json.get("cachedUsageUtilization").and_then(Value::as_object)?;
    let fetched_secs = parse_json_timestamp_epoch_secs(cached.get("fetchedAtMs").or_else(|| cached.get("fetchedAt")))?;
    if fetched_secs > now_epoch_secs.saturating_add(300)
        || now_epoch_secs.saturating_sub(fetched_secs) > CACHED_USAGE_MAX_AGE_SECS
    {
        return None;
    }

    let five_hour_used = cached
        .get("fiveHour")
        .or_else(|| cached.get("utilization"))
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite())?;
    let five_hour_rem = (100.0 - five_hour_used).clamp(0.0, 100.0);

    let mut windows = vec![build_window("5h".to_owned(), Some(five_hour_rem), None, Some(300))];
    if let Some(seven_day_used) = cached.get("sevenDay").and_then(Value::as_f64).filter(|v| v.is_finite()) {
        let seven_day_rem = (100.0 - seven_day_used).clamp(0.0, 100.0);
        windows.push(build_window("7d".to_owned(), Some(seven_day_rem), None, Some(10_080)));
    }

    let plan_name = format_claude_plan_name(subscription_type, true);
    let disposition =
        if five_hour_rem <= 0.0 { AgentQuotaDisposition::Exhausted } else { AgentQuotaDisposition::Available };

    let group = AgentQuotaGroup {
        id: "claude-cached".to_owned(),
        label: plan_name.clone(),
        remaining_pct: Some(five_hour_rem),
        reset_at_iso: None,
        reset_in: None,
        models: Vec::new(),
        windows: windows.clone(),
    };

    Some(AgentQuotaSnapshot {
        agent: CodingAgentKind::Claude,
        plan_name: Some(plan_name),
        disposition,
        remaining_quota_pct: Some(five_hour_rem),
        primary_reset_at_iso: None,
        primary_reset_in: None,
        groups: vec![group],
        windows,
        detail: Some(format!("5h: {:.0}% left", five_hour_rem.round())),
    })
}

/// Scan Claude Code JSONL transcript content (newest line first) for structured
/// rate-limit / quota records or API rate-limit error entries, reusing
/// [`crate::frames`] and [`crate::acp_frames`].
///
/// Prose-safe: ignores normal assistant/user message lines unless explicitly
/// flagged as an API error (`isApiErrorMessage`), system event, or structured
/// quota/rate-limit object.
#[must_use]
pub fn parse_claude_transcript_quota(
    transcript_jsonl: &str,
    subscription_type: Option<&str>,
    now_epoch_secs: u64,
) -> Option<AgentQuotaSnapshot> {
    let now_ms = now_epoch_secs.saturating_mul(1_000);
    for line in transcript_jsonl.lines().rev() {
        let trimmed = line.trim();
        if trimmed.is_empty() || !trimmed.starts_with('{') {
            continue;
        }
        let low = trimmed.to_ascii_lowercase();
        if !(low.contains("rate_limit")
            || low.contains("ratelimit")
            || low.contains("quota")
            || low.contains("usage_limit")
            || low.contains("five_hour")
            || low.contains("isapierrormessage"))
        {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let Some(obj) = val.as_object() else {
            continue;
        };

        let is_error_or_system = obj.get("isApiErrorMessage").and_then(Value::as_bool) == Some(true)
            || obj.get("error").is_some_and(|e| !e.is_null())
            || matches!(obj.get("type").and_then(Value::as_str), Some("system" | "error" | "rate_limit_event"));
        let has_structured_quota = obj.contains_key("rate_limits")
            || obj.contains_key("rateLimits")
            || obj.contains_key("quota")
            || obj.contains_key("quotas")
            || obj.contains_key("five_hour")
            || obj.contains_key("fiveHour");

        if !is_error_or_system && !has_structured_quota {
            continue;
        }

        // 1. Structured multi-window quota extraction via `acp_frames` / `frames`.
        if let Some(meta) = extract_acp_quota_metadata(trimmed, now_epoch_secs)
            .or_else(|| extract_multi_window_quota_from_json(&val, now_ms))
        {
            if let Some(snap) = snapshot_from_multi_window(meta, subscription_type, now_epoch_secs) {
                return Some(snap);
            }
        }

        // 2. API rate-limit error text inside error / message content.
        if is_error_or_system {
            let line_ts = parse_json_timestamp_epoch_secs(obj.get("timestamp")).unwrap_or(now_epoch_secs);
            let error_text = extract_claude_error_text(obj);
            let probe_target = if error_text.is_empty() { trimmed } else { error_text.as_str() };
            let anchor_ms = line_ts.saturating_mul(1_000);
            if let Some(frame) = QuotaFrameParser::parse_text(probe_target, anchor_ms) {
                let reset_secs = frame.reset_at_ms / 1_000;
                if reset_secs > now_epoch_secs {
                    let window = build_window("5h".to_owned(), Some(0.0), Some(reset_secs), Some(300));
                    let reset_iso = Some(format_epoch_secs_iso_utc(reset_secs));
                    let reset_in = format_reset_in(reset_secs, now_epoch_secs);
                    let plan_name = format_claude_plan_name(subscription_type, false);
                    let group = AgentQuotaGroup {
                        id: "claude-rate-limit".to_owned(),
                        label: plan_name.clone(),
                        remaining_pct: Some(0.0),
                        reset_at_iso: reset_iso.clone(),
                        reset_in: reset_in.clone(),
                        models: Vec::new(),
                        windows: vec![window.clone()],
                    };
                    return Some(AgentQuotaSnapshot {
                        agent: CodingAgentKind::Claude,
                        plan_name: Some(plan_name),
                        disposition: AgentQuotaDisposition::Exhausted,
                        remaining_quota_pct: Some(0.0),
                        primary_reset_at_iso: reset_iso,
                        primary_reset_in: reset_in,
                        groups: vec![group],
                        windows: vec![window],
                        detail: Some("5h: 0% left".to_owned()),
                    });
                }
            }
        }
    }
    None
}

fn snapshot_from_multi_window(
    meta: MultiWindowQuotaMetadata,
    subscription_type: Option<&str>,
    now_epoch_secs: u64,
) -> Option<AgentQuotaSnapshot> {
    let mut windows: Vec<AgentQuotaWindow> = meta
        .windows
        .into_iter()
        .filter(|w| w.reset_at_epoch_secs.is_none_or(|r| r > now_epoch_secs))
        .filter_map(|w| {
            let rem = w.remaining_pct.or_else(|| w.used_pct.map(|u| (100.0 - u).clamp(0.0, 100.0)))?;
            let mins = w.window_seconds.map(|s| s / 60);
            let label = match mins {
                Some(m) if m > 0 => normalize_quota_window_label(m),
                _ if w.window_label.contains("week") || w.window_label.contains("7d") => "7d".to_owned(),
                _ => "5h".to_owned(),
            };
            Some(build_window(label, Some(rem), w.reset_at_epoch_secs, mins))
        })
        .collect();

    if windows.is_empty() {
        return None;
    }

    windows.sort_by(|a, b| a.remaining_pct.unwrap_or(101.0).total_cmp(&b.remaining_pct.unwrap_or(101.0)));
    let primary = &windows[0];
    let rem_pct = primary.remaining_pct;
    let primary_reset_iso = primary.reset_at_iso.clone();
    let primary_reset_in = primary.reset_at_epoch_secs.and_then(|r| format_reset_in(r, now_epoch_secs));
    let disposition = match rem_pct {
        Some(p) if p <= 0.0 => AgentQuotaDisposition::Exhausted,
        Some(_) => AgentQuotaDisposition::Available,
        None => AgentQuotaDisposition::Unavailable,
    };

    let plan_name = format_claude_plan_name(subscription_type, false);
    let detail_parts: Vec<String> =
        windows.iter().filter_map(|w| w.remaining_pct.map(|p| format!("{}: {:.0}%", w.label, p.round()))).collect();
    let detail = (!detail_parts.is_empty()).then(|| detail_parts.join(" · "));

    let group = AgentQuotaGroup {
        id: "claude-transcript".to_owned(),
        label: plan_name.clone(),
        remaining_pct: rem_pct,
        reset_at_iso: primary_reset_iso.clone(),
        reset_in: primary_reset_in.clone(),
        models: Vec::new(),
        windows: windows.clone(),
    };

    Some(AgentQuotaSnapshot {
        agent: CodingAgentKind::Claude,
        plan_name: Some(plan_name),
        disposition,
        remaining_quota_pct: rem_pct,
        primary_reset_at_iso: primary_reset_iso,
        primary_reset_in,
        groups: vec![group],
        windows,
        detail,
    })
}

fn extract_claude_error_text(obj: &serde_json::Map<String, Value>) -> String {
    let mut parts = Vec::new();
    if let Some(err) = obj.get("error") {
        if let Some(s) = err.as_str() {
            parts.push(s.to_owned());
        } else if let Some(msg) = err.get("message").and_then(Value::as_str) {
            parts.push(msg.to_owned());
        } else {
            parts.push(err.to_string());
        }
    }
    if let Some(msg) = obj.get("message") {
        if let Some(s) = msg.as_str() {
            parts.push(s.to_owned());
        } else if let Some(content) = msg.get("content") {
            if let Some(s) = content.as_str() {
                parts.push(s.to_owned());
            } else if let Some(arr) = content.as_array() {
                for item in arr {
                    if let Some(t) = item.get("text").and_then(Value::as_str) {
                        parts.push(t.to_owned());
                    }
                }
            }
        }
    }
    parts.join(" ")
}

fn extract_subscription_type(creds: &Value) -> Option<String> {
    creds
        .get("claudeAiOauth")
        .and_then(Value::as_object)
        .and_then(|o| o.get("subscriptionType"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(capitalize_ascii)
}

fn format_claude_plan_name(subscription_type: Option<&str>, cached: bool) -> String {
    match subscription_type {
        Some(sub) => format!("Claude {sub}"),
        None if cached => "Claude Plan · Cached".to_owned(),
        None => "Claude Code · Metered / BYOK".to_owned(),
    }
}

fn capitalize_ascii(value: &str) -> String {
    let trimmed = value.trim();
    let mut chars = trimmed.chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    let mut out = String::with_capacity(trimmed.len());
    out.push(first.to_ascii_uppercase());
    for ch in chars {
        out.push(ch.to_ascii_lowercase());
    }
    out
}
