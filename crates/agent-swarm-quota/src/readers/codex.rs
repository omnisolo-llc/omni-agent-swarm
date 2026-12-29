//! Symlink-safe local quota reader for Codex (`~/.codex`).
//!
//! Reads `config.toml`, `auth.json` (metadata only — raw tokens are never
//! retained or exposed), and recent `sessions/**/*.jsonl` `rate_limits` events
//! relative to a caller-supplied `codex_home` directory.

use crate::acp_frames::{format_epoch_secs_iso_utc, format_reset_in, parse_json_timestamp_epoch_secs};
use crate::oauth_profiles::inspect_oauth_token_value;
use crate::readers::{
    AgentQuotaDisposition, AgentQuotaGroup, AgentQuotaSnapshot, CodingAgentKind, MAX_DIR_DEPTH,
    MAX_LOCAL_QUOTA_FILE_BYTES, MAX_LOG_FILES_PER_AGENT, build_window, collect_recent_files_recursive,
    inspect_safe_json_zeroizing, read_safe_regular_file_string, summary_models::normalize_quota_window_label,
};
use serde_json::Value;
use std::path::Path;

const EXPIRY_SKEW_MS: u64 = 30_000;

/// Read local Codex quota & plan metadata from `codex_home` (e.g. `~/.codex`)
/// at `now_epoch_secs`.
///
/// Refuses symlinked config, credential, and session files. Returns `None` when
/// no valid Codex artifacts exist under `codex_home`.
#[must_use]
pub fn read_codex_quota(codex_home: &Path, now_epoch_secs: u64) -> Option<AgentQuotaSnapshot> {
    let config_text = read_safe_regular_file_string(&codex_home.join("config.toml"), MAX_LOCAL_QUOTA_FILE_BYTES);
    let auth_extracted = inspect_safe_json_zeroizing(&codex_home.join("auth.json"), |auth_val| {
        (inspect_oauth_token_value(auth_val), extract_codex_plan_hint(auth_val))
    });
    let session_files =
        collect_recent_files_recursive(&codex_home.join("sessions"), "jsonl", MAX_DIR_DEPTH, MAX_LOG_FILES_PER_AGENT);

    if config_text.is_none() && auth_extracted.is_none() && session_files.is_empty() {
        return None;
    }

    let model = config_text.as_deref().and_then(extract_toml_top_level_model).unwrap_or_else(|| "codex".to_owned());

    let (auth_meta, auth_plan_type) = match auth_extracted {
        Some((meta, plan)) => (Some(meta), plan),
        None => (None, None),
    };

    for (_, path) in session_files.iter().take(5) {
        let Some(text) = read_safe_regular_file_string(path, MAX_LOCAL_QUOTA_FILE_BYTES) else {
            continue;
        };
        for line in text.lines().rev() {
            if !line.contains("\"rate_limits\"") {
                continue;
            }
            let Ok(val) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            if let Some(snapshot) =
                parse_codex_rate_limits_json(&val, Some(&model), auth_plan_type.as_deref(), now_epoch_secs)
            {
                return Some(snapshot);
            }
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
        _ => (AgentQuotaDisposition::Unavailable, "Metered / BYOK".to_owned()),
    };

    Some(AgentQuotaSnapshot {
        agent: CodingAgentKind::Codex,
        plan_name: Some(format_codex_plan_name(&model, auth_plan_type.as_deref())),
        disposition,
        remaining_quota_pct: None,
        primary_reset_at_iso: None,
        primary_reset_in: None,
        groups: Vec::new(),
        windows: Vec::new(),
        detail: Some(detail),
    })
}

/// Parse a single Codex session JSONL event containing `rate_limits` into an
/// [`AgentQuotaSnapshot`].
///
/// Returns `None` if `value` does not carry valid non-expired primary
/// `rate_limits` metadata.
#[must_use]
pub fn parse_codex_rate_limits_json(
    value: &Value,
    model: Option<&str>,
    plan_type: Option<&str>,
    now_epoch_secs: u64,
) -> Option<AgentQuotaSnapshot> {
    let obj = value.as_object()?;
    let payload = obj.get("payload").and_then(Value::as_object);
    let rls = payload
        .and_then(|pl| pl.get("rate_limits"))
        .and_then(Value::as_object)
        .or_else(|| obj.get("rate_limits").and_then(Value::as_object))?;

    let primary = rls.get("primary").or_else(|| rls.get("primary_window")).and_then(Value::as_object)?;
    let primary_rem = extract_window_remaining_pct(primary)?;
    let primary_reset = parse_json_timestamp_epoch_secs(primary.get("resets_at").or_else(|| primary.get("reset_at")))?;
    if primary_reset <= now_epoch_secs {
        return None;
    }

    let primary_mins = extract_window_minutes(primary, 300);
    let primary_label = normalize_quota_window_label(primary_mins);
    let mut windows = vec![build_window(primary_label, Some(primary_rem), Some(primary_reset), Some(primary_mins))];

    if let Some(secondary) = rls.get("secondary").or_else(|| rls.get("secondary_window")).and_then(Value::as_object) {
        if let Some(sec_rem) = extract_window_remaining_pct(secondary) {
            let sec_reset =
                parse_json_timestamp_epoch_secs(secondary.get("resets_at").or_else(|| secondary.get("reset_at")));
            if sec_reset.is_none_or(|t| t > now_epoch_secs) {
                let sec_mins = extract_window_minutes(secondary, 10_080);
                let sec_label = normalize_quota_window_label(sec_mins);
                windows.push(build_window(sec_label, Some(sec_rem), sec_reset, Some(sec_mins)));
            }
        }
    }

    let rls_plan = rls.get("plan_type").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).or(plan_type);

    let effective_model = model.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("codex");
    let primary_reset_iso = Some(format_epoch_secs_iso_utc(primary_reset));
    let primary_reset_in = format_reset_in(primary_reset, now_epoch_secs);

    let detail_parts: Vec<String> =
        windows.iter().filter_map(|w| w.remaining_pct.map(|p| format!("{}: {:.0}%", w.label, p.round()))).collect();
    let detail = (!detail_parts.is_empty()).then(|| detail_parts.join(" · "));

    let disposition =
        if primary_rem <= 0.0 { AgentQuotaDisposition::Exhausted } else { AgentQuotaDisposition::Available };

    let group = AgentQuotaGroup {
        id: "codex-session".to_owned(),
        label: effective_model.to_owned(),
        remaining_pct: Some(primary_rem),
        reset_at_iso: primary_reset_iso.clone(),
        reset_in: primary_reset_in.clone(),
        models: vec![effective_model.to_owned()],
        windows: windows.clone(),
    };

    Some(AgentQuotaSnapshot {
        agent: CodingAgentKind::Codex,
        plan_name: Some(format_codex_plan_name(effective_model, rls_plan)),
        disposition,
        remaining_quota_pct: Some(primary_rem),
        primary_reset_at_iso: primary_reset_iso,
        primary_reset_in,
        groups: vec![group],
        windows,
        detail,
    })
}

fn extract_window_remaining_pct(win: &serde_json::Map<String, Value>) -> Option<f64> {
    if let Some(used) = win.get("used_percent").or_else(|| win.get("usedPercent")).and_then(Value::as_f64) {
        if used.is_finite() {
            return Some((100.0 - used).clamp(0.0, 100.0));
        }
    }
    if let Some(rem) = win.get("remaining_percent").or_else(|| win.get("remainingPercent")).and_then(Value::as_f64) {
        if rem.is_finite() {
            return Some(rem.clamp(0.0, 100.0));
        }
    }
    None
}

fn extract_window_minutes(win: &serde_json::Map<String, Value>, default_mins: u64) -> u64 {
    let mins = win.get("window_minutes").and_then(Value::as_u64).unwrap_or(0);
    let secs_as_mins = win.get("limit_window_seconds").and_then(Value::as_u64).map_or(0, |s| s / 60);
    let combined = mins.max(secs_as_mins);
    if combined > 0 { combined } else { default_mins }
}

fn extract_codex_plan_hint(auth_val: &Value) -> Option<String> {
    let obj = auth_val.as_object()?;
    for key in ["plan_type", "planType", "auth_mode", "authMode"] {
        if let Some(s) = obj.get(key).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
            return Some(s.to_owned());
        }
    }
    None
}

fn format_codex_plan_name(model: &str, plan_type: Option<&str>) -> String {
    match plan_type.map(str::trim).filter(|s| !s.is_empty()) {
        Some(plan) => format!("Codex ({plan}) · {model}"),
        None => format!("OpenAI Codex · {model}"),
    }
}

fn extract_toml_top_level_model(toml_text: &str) -> Option<String> {
    for raw_line in toml_text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') {
            break;
        }
        let Some((lhs, rhs)) = trimmed.split_once('=') else {
            continue;
        };
        if lhs.trim() != "model" {
            continue;
        }
        let val = rhs.trim();
        if let Some(stripped) = strip_toml_string_literal(val) {
            let clean = stripped.trim();
            if !clean.is_empty() {
                return Some(clean.to_owned());
            }
        }
    }
    None
}

fn strip_toml_string_literal(raw: &str) -> Option<&str> {
    let first = raw.as_bytes().first().copied()?;
    if first != b'"' && first != b'\'' {
        return None;
    }
    let quote = first as char;
    let rest = &raw[1..];
    let end = rest.find(quote)?;
    Some(&rest[..end])
}
