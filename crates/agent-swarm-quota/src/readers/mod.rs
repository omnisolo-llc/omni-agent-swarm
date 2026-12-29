//! Normalized local and upstream coding-agent quota readers.
//!
//! All readers in this module are synchronous, deterministic with respect to an
//! explicit `now_epoch_secs` clock, symlink-safe (refusing symlinked config,
//! credential, and transcript files), and secret-safe (never retaining or
//! printing raw OAuth tokens).

pub mod claude;
pub mod codex;
pub mod summary_models;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;
use zeroize::{Zeroize, Zeroizing};

pub use claude::{
    extract_claude_cached_quota, parse_claude_transcript_quota, read_claude_quota, read_claude_quota_with_cached_json,
};
pub use codex::{parse_codex_rate_limits_json, read_codex_quota};
pub use summary_models::{
    group_matches_model, normalize_quota_window_label, parse_agy_usage_json, parse_summary_and_models_quota,
    parse_summary_and_models_quota_for_agent,
};

pub(crate) const MAX_LOCAL_QUOTA_FILE_BYTES: u64 = 8 * 1024 * 1024;
pub(crate) const MAX_LOG_FILES_PER_AGENT: usize = 60;
pub(crate) const MAX_DIR_DEPTH: usize = 10;

/// Supported coding-agent harness families.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodingAgentKind {
    /// ACP-compatible external CLI / IDE agent.
    Agy,
    /// OpenAI Codex CLI.
    Codex,
    /// Anthropic Claude Code CLI.
    Claude,
    /// OpenCode CLI.
    #[serde(rename = "opencode")]
    OpenCode,
    /// Caller-defined custom agent harness identifier.
    Custom(String),
}

impl CodingAgentKind {
    /// Stable lowercase identifier for this agent kind.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Agy => "agy",
            Self::Codex => "codex",
            Self::Claude => "claude",
            Self::OpenCode => "opencode",
            Self::Custom(name) => name.as_str(),
        }
    }
}

/// High-level availability/authentication state of a coding-agent quota snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentQuotaDisposition {
    /// Quota data is available and capacity remains.
    Available,
    /// Quota is present and exhausted (0% remaining or active rate-limit window).
    Exhausted,
    /// Local credential exists but is expired.
    AuthExpired,
    /// Credential refresh is pending or awaiting interactive completion.
    AuthPending,
    /// Credential refresh or upstream probe was explicitly rejected (e.g. HTTP 401 / invalid_grant).
    AuthRejected,
    /// Harness detected (or metered/BYOK) with no active quota window available.
    Unavailable,
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// A single rate-limit or quota window (e.g. `5h`, `7d`, `24h`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AgentQuotaWindow {
    /// Normalized window label (`"5h"`, `"7d"`, `"24h"`, `"20h"`, `"30d"`, etc.).
    pub label: String,
    /// Remaining capacity percentage in `0.0..=100.0`, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_pct: Option<f64>,
    /// Used capacity percentage in `0.0..=100.0`, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_pct: Option<f64>,
    /// ISO-8601 UTC timestamp when this window resets, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_at_iso: Option<String>,
    /// Reset timestamp as Unix epoch seconds, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_at_epoch_secs: Option<u64>,
    /// Window length in minutes, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_minutes: Option<u64>,
    /// Whether this window is currently superseded/disabled (e.g. short window paused while weekly limit is exhausted).
    #[serde(default, skip_serializing_if = "is_false")]
    pub disabled: bool,
}

/// A model-pool or plan-level quota group containing one or more windows.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AgentQuotaGroup {
    /// Stable slug identifier for this quota group.
    pub id: String,
    /// Human-readable group or model label.
    pub label: String,
    /// Minimum remaining percentage across `windows`, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_pct: Option<f64>,
    /// ISO-8601 UTC reset timestamp for the tightest window in this group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_at_iso: Option<String>,
    /// Human-readable countdown (`"Refreshes in 2h 0m"`) for the tightest window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_in: Option<String>,
    /// Model IDs covered by this group, when known.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub models: Vec<String>,
    /// Individual quota windows belonging to this group.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub windows: Vec<AgentQuotaWindow>,
}

/// Normalized quota snapshot for a coding agent or credential profile.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AgentQuotaSnapshot {
    /// Agent family this snapshot belongs to.
    pub agent: CodingAgentKind,
    /// Plan or subscription label (e.g. `"Pro · gpt-5.4"`), if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_name: Option<String>,
    /// Availability / authentication disposition.
    pub disposition: AgentQuotaDisposition,
    /// Headline remaining quota percentage in `0.0..=100.0`, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_quota_pct: Option<f64>,
    /// Primary ISO-8601 UTC reset timestamp, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_reset_at_iso: Option<String>,
    /// Primary human-readable reset countdown, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_reset_in: Option<String>,
    /// Per-model or per-pool quota groups.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<AgentQuotaGroup>,
    /// Flattened primary/summary windows.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub windows: Vec<AgentQuotaWindow>,
    /// Concise human-readable status summary, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

pub(crate) fn is_safe_regular_file(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o002 != 0 {
            return false;
        }
    }
    true
}

pub(crate) fn read_safe_regular_file_string(path: &Path, max_bytes: u64) -> Option<String> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = opts.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o002 != 0 {
            return None;
        }
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file).take(max_bytes + 1).read_to_end(&mut bytes).ok()?;
    if (bytes.len() as u64) > max_bytes {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

pub(crate) fn read_safe_regular_file_zeroizing(path: &Path, max_bytes: u64) -> Option<Zeroizing<String>> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = opts.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o002 != 0 {
            return None;
        }
    }
    let mut bytes = Zeroizing::new(Vec::new());
    Read::by_ref(&mut file).take(max_bytes + 1).read_to_end(&mut bytes).ok()?;
    if (bytes.len() as u64) > max_bytes {
        return None;
    }
    let raw = std::mem::take(&mut *bytes);
    let text = match String::from_utf8(raw) {
        Ok(s) => s,
        Err(err) => {
            let mut bad = err.into_bytes();
            let lossy = String::from_utf8_lossy(&bad).into_owned();
            bad.zeroize();
            lossy
        }
    };
    Some(Zeroizing::new(text))
}

pub(crate) fn inspect_safe_json_zeroizing<T>(path: &Path, f: impl FnOnce(&Value) -> T) -> Option<T> {
    let text = read_safe_regular_file_zeroizing(path, MAX_LOCAL_QUOTA_FILE_BYTES)?;
    let mut val = serde_json::from_str::<Value>(&text).ok()?;
    let out = f(&val);
    crate::oauth_profiles::zeroize_json_value(&mut val);
    Some(out)
}

pub(crate) fn read_safe_json_value(path: &Path) -> Option<Value> {
    let text = read_safe_regular_file_string(path, MAX_LOCAL_QUOTA_FILE_BYTES)?;
    serde_json::from_str::<Value>(&text).ok()
}

pub(crate) fn file_mtime_secs(meta: &fs::Metadata) -> u64 {
    meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0)
}

const MAX_VISITED_DIR_ENTRIES: usize = 20_000;

pub(crate) fn collect_recent_files_recursive(
    root: &Path,
    extension: &str,
    max_depth: usize,
    max_files: usize,
) -> Vec<(u64, PathBuf)> {
    use std::cmp::Reverse;
    use std::collections::BinaryHeap;
    if max_files == 0 {
        return Vec::new();
    }
    let mut heap: BinaryHeap<Reverse<(u64, PathBuf)>> = BinaryHeap::with_capacity(max_files.saturating_add(1));
    let mut visited = 0usize;
    visit_dir_bounded(root, extension, 0, max_depth, max_files, &mut visited, &mut heap);
    let mut out: Vec<(u64, PathBuf)> = heap.into_iter().map(|Reverse(item)| item).collect();
    out.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    out
}

fn visit_dir_bounded(
    dir: &Path,
    extension: &str,
    depth: usize,
    max_depth: usize,
    max_files: usize,
    visited: &mut usize,
    heap: &mut std::collections::BinaryHeap<std::cmp::Reverse<(u64, PathBuf)>>,
) {
    if depth > max_depth || *visited >= MAX_VISITED_DIR_ENTRIES {
        return;
    }
    let Ok(dir_meta) = fs::symlink_metadata(dir) else {
        return;
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        *visited += 1;
        if *visited > MAX_VISITED_DIR_ENTRIES {
            return;
        }
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() {
            continue;
        }
        let path = entry.path();
        if file_type.is_dir() {
            visit_dir_bounded(&path, extension, depth + 1, max_depth, max_files, visited, heap);
        } else if file_type.is_file() {
            let ext_matches =
                path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case(extension));
            if !ext_matches || !is_safe_regular_file(&path) {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.len() > MAX_LOCAL_QUOTA_FILE_BYTES {
                continue;
            }
            let item = (file_mtime_secs(&meta), path);
            if heap.len() < max_files {
                heap.push(std::cmp::Reverse(item));
            } else if heap.peek().is_some_and(|top| item > top.0) {
                heap.pop();
                heap.push(std::cmp::Reverse(item));
            }
        }
    }
}

pub(crate) fn sanitize_slug(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() { "pool".to_owned() } else { out }
}

pub(crate) fn build_window(
    label: String,
    remaining_pct: Option<f64>,
    reset_at_epoch_secs: Option<u64>,
    window_minutes: Option<u64>,
) -> AgentQuotaWindow {
    build_window_with_disabled(label, remaining_pct, reset_at_epoch_secs, window_minutes, false)
}

pub(crate) fn build_window_with_disabled(
    label: String,
    remaining_pct: Option<f64>,
    reset_at_epoch_secs: Option<u64>,
    window_minutes: Option<u64>,
    disabled: bool,
) -> AgentQuotaWindow {
    let rem = remaining_pct.map(|p| p.clamp(0.0, 100.0));
    let used = rem.map(|p| (100.0 - p).clamp(0.0, 100.0));
    let reset_epoch = reset_at_epoch_secs.filter(|&t| t > 0);
    let reset_at_iso = reset_epoch.map(crate::acp_frames::format_epoch_secs_iso_utc);
    AgentQuotaWindow {
        label,
        remaining_pct: rem,
        used_pct: used,
        reset_at_iso,
        reset_at_epoch_secs: reset_epoch,
        window_minutes,
        disabled,
    }
}
