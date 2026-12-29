//! Canonical, versioned trajectory view-model and deterministic [`SwarmEvent`] projector.
//!
//! Host applications consume [`TrajectoryDocument`] directly (via JSON from
//! `GET /v1/tasks/{id}/trajectory` or persisted storage) and render it using
//! `@omnisolo/agent-swarm-trajectory` without needing iframes or external URLs.

use crate::event::{SwarmEvent, SwarmEventKind};
use crate::task::{TaskResult, TaskStatus, Usage};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

/// Current canonical schema version for [`TrajectoryDocument`].
pub const TRAJECTORY_SCHEMA_VERSION: u32 = 1;

/// Default maximum UTF-8 bytes accumulated across all thought/message entries.
pub const DEFAULT_MAX_TEXT_BYTES: usize = 512 * 1024;

/// Default maximum bytes kept per individual coalesced entry.
pub const DEFAULT_MAX_ENTRY_BYTES: usize = 64 * 1024;

/// Default maximum number of projected entries retained.
pub const DEFAULT_MAX_ENTRIES: usize = 2_000;

/// Options controlling [`project_trajectory`] truncation and byte budgets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrajectoryProjectionOptions {
    /// Maximum number of entries emitted before setting `summary.truncated`.
    pub max_entries: usize,
    /// Maximum UTF-8 bytes for any single coalesced thought or message entry.
    pub max_entry_bytes: usize,
    /// Maximum cumulative UTF-8 bytes across all thought and message entries.
    pub max_total_text_bytes: usize,
}

impl Default for TrajectoryProjectionOptions {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_MAX_ENTRIES,
            max_entry_bytes: DEFAULT_MAX_ENTRY_BYTES,
            max_total_text_bytes: DEFAULT_MAX_TEXT_BYTES,
        }
    }
}

/// Correlated permission governance decision attached to a [`TrajectoryEntry::ToolCall`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionOutcome {
    /// Tool or action name from the permission event.
    pub tool: String,
    /// Decision label (e.g. `allow_once`, `reject_once`).
    pub decision: String,
    /// Sequence number of the correlated `PermissionDecision` frame.
    pub seq: u64,
}

/// Summary counters and metadata for a projected [`TrajectoryDocument`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TrajectorySummary {
    /// Executing harness label when known (e.g. `codex`, `claude`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    /// Sandbox isolation tier label when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<String>,
    /// Optional model identifier supplied by the host or result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Aggregated token and cost usage when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<Usage>,
    /// Total distinct tool calls observed.
    #[serde(default)]
    pub tool_calls_count: u32,
    /// Ordered, deduplicated distinct tool titles/names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_names: Vec<String>,
    /// Total web-search tool calls observed.
    #[serde(default)]
    pub web_searches_count: u32,
    /// Entry counts keyed by entry `kind` (`thought`, `message`, `tool_call`, etc.).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub counts_by_kind: BTreeMap<String, usize>,
    /// `true` when an `event_buffer_gap:` warning frame was observed.
    #[serde(default)]
    pub has_buffer_gap: bool,
    /// `true` when any entry or text budget clipped output.
    #[serde(default)]
    pub truncated: bool,
}

/// A single normalized timeline entry inside [`TrajectoryDocument`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TrajectoryEntry {
    /// Coalesced internal reasoning / thought text.
    Thought {
        /// Sequence number of the first frame in this block.
        seq: u64,
        /// Timestamp in epoch milliseconds.
        ts_ms: u64,
        /// Thought text.
        text: String,
    },
    /// Coalesced assistant output message.
    Message {
        /// Sequence number of the first frame in this block.
        seq: u64,
        /// Timestamp in epoch milliseconds.
        ts_ms: u64,
        /// Assistant message text.
        text: String,
    },
    /// Deduplicated tool invocation merged across `ToolCall` status updates.
    ///
    /// Note: raw `SwarmEventKind::ToolCall` intentionally omits tool stdout/stderr,
    /// so `output_preview` and `output_full` are `None` for standard event streams
    /// and may be populated by host-enriched adapters.
    ToolCall {
        /// Sequence number of the first frame for this call.
        seq: u64,
        /// Timestamp in epoch milliseconds.
        ts_ms: u64,
        /// Tool call identifier.
        call_id: String,
        /// Tool title or name.
        title: String,
        /// Latest status (`pending`, `in_progress`, `completed`, `failed`).
        status: String,
        /// Optional semantic kind (`read`, `search`, `mcp`, `execute`, `edit`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tool_kind: Option<String>,
        /// Optional bounded, redacted target summary.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<String>,
        /// Optional correlated permission decision.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        permission: Option<PermissionOutcome>,
        /// Optional concise output preview populated by host adapters.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output_preview: Option<String>,
        /// Optional full output populated by host adapters.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output_full: Option<String>,
    },
    /// Orchestrator / session lifecycle milestone.
    Lifecycle {
        /// Sequence number.
        seq: u64,
        /// Timestamp in epoch milliseconds.
        ts_ms: u64,
        /// Event tag (`queued`, `routed`, `session_started`, `quota_rotated`, `harness_fallback`, `capsule_imported`, `finished`, `permission_decision`).
        event: String,
        /// Human-readable summary detail.
        detail: String,
    },
    /// Diagnostic log line.
    Log {
        /// Sequence number.
        seq: u64,
        /// Timestamp in epoch milliseconds.
        ts_ms: u64,
        /// Log level (`debug`, `info`, `warn`, `error`).
        level: String,
        /// Redacted message body.
        message: String,
        /// `true` when this entry marks an evicted replay buffer gap.
        #[serde(default)]
        is_gap_warning: bool,
    },
    /// Error record emitted during task execution.
    Error {
        /// Sequence number.
        seq: u64,
        /// Timestamp in epoch milliseconds.
        ts_ms: u64,
        /// Optional structured error code.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
        /// Error message.
        message: String,
    },
}

impl TrajectoryEntry {
    fn kind_label(&self) -> &'static str {
        match self {
            Self::Thought { .. } => "thought",
            Self::Message { .. } => "message",
            Self::ToolCall { .. } => "tool_call",
            Self::Lifecycle { .. } => "lifecycle",
            Self::Log { .. } => "log",
            Self::Error { .. } => "error",
        }
    }
}

/// Canonical, self-contained trajectory view-model for a single agent run/task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrajectoryDocument {
    /// Schema version (`TRAJECTORY_SCHEMA_VERSION == 1`).
    pub schema_version: u32,
    /// Task or run identifier.
    pub task_id: String,
    /// Associated session identifier when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Optional human-readable task/run label supplied by host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_label: Option<String>,
    /// Lifecycle status (`queued`, `running`, `completed`, `failed`, `cancelled`).
    pub status: String,
    /// First observed event timestamp (epoch ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_ms: Option<u64>,
    /// Last observed / terminal event timestamp (epoch ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at_ms: Option<u64>,
    /// Aggregated run counters and metadata.
    pub summary: TrajectorySummary,
    /// Ordered projected timeline entries.
    pub entries: Vec<TrajectoryEntry>,
}

fn task_status_label(status: TaskStatus) -> &'static str {
    match status {
        TaskStatus::Completed => "completed",
        TaskStatus::Failed => "failed",
        TaskStatus::Cancelled => "cancelled",
    }
}

fn serde_enum_label<T: Serialize>(value: &T) -> String {
    serde_json::to_value(value).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_else(|| "unknown".to_owned())
}

fn append_bounded_utf8(
    dst: &mut String,
    chunk: &str,
    entry_cap: usize,
    total_used: &mut usize,
    total_cap: usize,
) -> bool {
    let entry_rem = entry_cap.saturating_sub(dst.len());
    let total_rem = total_cap.saturating_sub(*total_used);
    let allow = entry_rem.min(total_rem);
    if allow >= chunk.len() {
        dst.push_str(chunk);
        *total_used = total_used.saturating_add(chunk.len());
        return false;
    }
    if allow > 0 {
        let mut cut = allow;
        while cut > 0 && !chunk.is_char_boundary(cut) {
            cut -= 1;
        }
        if cut > 0 {
            dst.push_str(&chunk[..cut]);
            *total_used = total_used.saturating_add(cut);
        }
    }
    true
}

fn push_unique_tool_name(names: &mut Vec<String>, title: &str) {
    let clean = title.trim();
    if clean.is_empty() || names.len() >= 64 {
        return;
    }
    if !names.iter().any(|n| n == clean) {
        names.push(clean.to_owned());
    }
}

fn is_web_search_tool(title: &str, kind: Option<&str>) -> bool {
    if kind.is_some_and(|k| k.eq_ignore_ascii_case("search")) {
        return true;
    }
    let low = title.to_ascii_lowercase();
    low.contains("web_search") || low.contains("web search") || low == "search"
}

/// Deterministically project a replay slice of [`SwarmEvent`]s and optional terminal
/// [`TaskResult`] into a canonical [`TrajectoryDocument`].
#[must_use]
pub fn project_trajectory(
    events: &[SwarmEvent],
    result: Option<&TaskResult>,
    opts: TrajectoryProjectionOptions,
) -> TrajectoryDocument {
    let mut task_id = result.map(|r| r.task_id.as_str().to_owned()).unwrap_or_default();
    let mut session_id = result.map(|r| r.session_id.as_str().to_owned());
    let mut status = result.map(|r| task_status_label(r.status).to_owned()).unwrap_or_else(|| "running".to_owned());
    let mut started_at_ms: Option<u64> = None;
    let mut finished_at_ms: Option<u64> = None;
    let mut summary = TrajectorySummary::default();
    let mut usage_acc = Usage::default();
    let mut saw_usage = false;
    let mut entries: Vec<TrajectoryEntry> = Vec::new();
    let mut tool_index_by_id: HashMap<String, usize> = HashMap::new();
    let mut pending_permissions: HashMap<String, PermissionOutcome> = HashMap::new();
    let mut total_text_bytes: usize = 0;
    let mut last_seq: u64 = 0;
    let mut last_ts: u64 = 0;

    for ev in events {
        if task_id.is_empty() {
            task_id = ev.task_id.as_str().to_owned();
        }
        if session_id.is_none() {
            if let Some(ref sid) = ev.session_id {
                session_id = Some(sid.as_str().to_owned());
            }
        }
        started_at_ms = Some(started_at_ms.map_or(ev.ts_ms, |cur| cur.min(ev.ts_ms)));
        last_seq = last_seq.max(ev.seq);
        last_ts = last_ts.max(ev.ts_ms);

        match &ev.kind {
            SwarmEventKind::Heartbeat => continue,
            SwarmEventKind::UsageUpdate { usage } => {
                usage_acc = usage_acc.plus(*usage);
                saw_usage = true;
                continue;
            }
            SwarmEventKind::AgentThoughtChunk { text } => {
                if let Some(TrajectoryEntry::Thought { text: existing, .. }) = entries.last_mut() {
                    if append_bounded_utf8(
                        existing,
                        text,
                        opts.max_entry_bytes,
                        &mut total_text_bytes,
                        opts.max_total_text_bytes,
                    ) {
                        summary.truncated = true;
                    }
                    continue;
                }
                if entries.len() >= opts.max_entries {
                    summary.truncated = true;
                    continue;
                }
                let mut buf = String::new();
                if append_bounded_utf8(
                    &mut buf,
                    text,
                    opts.max_entry_bytes,
                    &mut total_text_bytes,
                    opts.max_total_text_bytes,
                ) {
                    summary.truncated = true;
                }
                entries.push(TrajectoryEntry::Thought { seq: ev.seq, ts_ms: ev.ts_ms, text: buf });
            }
            SwarmEventKind::AgentMessageChunk { text } => {
                if let Some(TrajectoryEntry::Message { text: existing, .. }) = entries.last_mut() {
                    if append_bounded_utf8(
                        existing,
                        text,
                        opts.max_entry_bytes,
                        &mut total_text_bytes,
                        opts.max_total_text_bytes,
                    ) {
                        summary.truncated = true;
                    }
                    continue;
                }
                if entries.len() >= opts.max_entries {
                    summary.truncated = true;
                    continue;
                }
                let mut buf = String::new();
                if append_bounded_utf8(
                    &mut buf,
                    text,
                    opts.max_entry_bytes,
                    &mut total_text_bytes,
                    opts.max_total_text_bytes,
                ) {
                    summary.truncated = true;
                }
                entries.push(TrajectoryEntry::Message { seq: ev.seq, ts_ms: ev.ts_ms, text: buf });
            }
            SwarmEventKind::ToolCall { id, title, status: tc_status, kind, target } => {
                let mut bound_text = |raw: &str| -> String {
                    let mut out = String::new();
                    if append_bounded_utf8(
                        &mut out,
                        raw,
                        opts.max_entry_bytes,
                        &mut total_text_bytes,
                        opts.max_total_text_bytes,
                    ) {
                        summary.truncated = true;
                    }
                    out
                };
                if !id.is_empty() {
                    if let Some(&idx) = tool_index_by_id.get(id) {
                        if let Some(TrajectoryEntry::ToolCall {
                            title: cur_title,
                            status: cur_status,
                            tool_kind: cur_kind,
                            target: cur_target,
                            ..
                        }) = entries.get_mut(idx)
                        {
                            if !title.is_empty() {
                                let bounded_title = bound_text(title);
                                *cur_title = bounded_title;
                                push_unique_tool_name(&mut summary.tool_names, title);
                            }
                            if !tc_status.is_empty() {
                                *cur_status = tc_status.clone();
                            }
                            if kind.is_some() {
                                *cur_kind = kind.clone();
                            }
                            if let Some(t) = target.as_deref() {
                                *cur_target = Some(bound_text(t));
                            }
                        }
                        continue;
                    }
                }
                if entries.len() >= opts.max_entries {
                    summary.truncated = true;
                    continue;
                }
                push_unique_tool_name(&mut summary.tool_names, title);
                summary.tool_calls_count = summary.tool_calls_count.saturating_add(1);
                if is_web_search_tool(title, kind.as_deref()) {
                    summary.web_searches_count = summary.web_searches_count.saturating_add(1);
                }
                let permission = if id.is_empty() { None } else { pending_permissions.remove(id) };
                let idx = entries.len();
                if !id.is_empty() {
                    tool_index_by_id.insert(id.clone(), idx);
                }
                let bounded_title = bound_text(title);
                let bounded_target = target.as_deref().map(&mut bound_text);
                entries.push(TrajectoryEntry::ToolCall {
                    seq: ev.seq,
                    ts_ms: ev.ts_ms,
                    call_id: id.clone(),
                    title: bounded_title,
                    status: tc_status.clone(),
                    tool_kind: kind.clone(),
                    target: bounded_target,
                    permission,
                    output_preview: None,
                    output_full: None,
                });
            }
            SwarmEventKind::PermissionDecision { tool, decision, tool_call_id } => {
                let outcome = PermissionOutcome { tool: tool.clone(), decision: decision.clone(), seq: ev.seq };
                if let Some(cid) = tool_call_id.as_deref().filter(|s| !s.is_empty()) {
                    if let Some(&idx) = tool_index_by_id.get(cid) {
                        if let Some(TrajectoryEntry::ToolCall { permission, .. }) = entries.get_mut(idx) {
                            *permission = Some(outcome);
                            continue;
                        }
                    } else {
                        pending_permissions.insert(cid.to_owned(), outcome);
                        continue;
                    }
                }
                if entries.len() >= opts.max_entries {
                    summary.truncated = true;
                    continue;
                }
                let raw = format!("{tool}: {decision}");
                let mut detail = String::new();
                if append_bounded_utf8(
                    &mut detail,
                    &raw,
                    opts.max_entry_bytes,
                    &mut total_text_bytes,
                    opts.max_total_text_bytes,
                ) {
                    summary.truncated = true;
                }
                entries.push(TrajectoryEntry::Lifecycle {
                    seq: ev.seq,
                    ts_ms: ev.ts_ms,
                    event: "permission_decision".to_owned(),
                    detail,
                });
            }
            SwarmEventKind::PermissionRequested { request_id, tool, input_digest, .. } => {
                if entries.len() >= opts.max_entries {
                    summary.truncated = true;
                    continue;
                }
                let raw = format!("request={request_id} tool={tool} digest={input_digest}");
                let mut detail = String::new();
                if append_bounded_utf8(
                    &mut detail,
                    &raw,
                    opts.max_entry_bytes,
                    &mut total_text_bytes,
                    opts.max_total_text_bytes,
                ) {
                    summary.truncated = true;
                }
                entries.push(TrajectoryEntry::Lifecycle {
                    seq: ev.seq,
                    ts_ms: ev.ts_ms,
                    event: "permission_requested".to_owned(),
                    detail,
                });
            }
            SwarmEventKind::QuestionAsked { question_id, prompt, .. } => {
                if entries.len() >= opts.max_entries {
                    summary.truncated = true;
                    continue;
                }
                let raw = format!("question={question_id}: {prompt}");
                let mut detail = String::new();
                if append_bounded_utf8(
                    &mut detail,
                    &raw,
                    opts.max_entry_bytes,
                    &mut total_text_bytes,
                    opts.max_total_text_bytes,
                ) {
                    summary.truncated = true;
                }
                entries.push(TrajectoryEntry::Lifecycle {
                    seq: ev.seq,
                    ts_ms: ev.ts_ms,
                    event: "question_asked".to_owned(),
                    detail,
                });
            }
            SwarmEventKind::SessionSteered { message_id, delivery_mode } => {
                if entries.len() >= opts.max_entries {
                    summary.truncated = true;
                    continue;
                }
                let raw = format!("message={message_id} mode={delivery_mode}");
                let mut detail = String::new();
                if append_bounded_utf8(
                    &mut detail,
                    &raw,
                    opts.max_entry_bytes,
                    &mut total_text_bytes,
                    opts.max_total_text_bytes,
                ) {
                    summary.truncated = true;
                }
                entries.push(TrajectoryEntry::Lifecycle {
                    seq: ev.seq,
                    ts_ms: ev.ts_ms,
                    event: "session_steered".to_owned(),
                    detail,
                });
            }
            SwarmEventKind::Queued { position } => {
                if result.is_none() && status == "running" {
                    status = "queued".to_owned();
                }
                if entries.len() < opts.max_entries {
                    let raw = format!("Queued at position {position}");
                    let mut detail = String::new();
                    if append_bounded_utf8(
                        &mut detail,
                        &raw,
                        opts.max_entry_bytes,
                        &mut total_text_bytes,
                        opts.max_total_text_bytes,
                    ) {
                        summary.truncated = true;
                    }
                    entries.push(TrajectoryEntry::Lifecycle {
                        seq: ev.seq,
                        ts_ms: ev.ts_ms,
                        event: "queued".to_owned(),
                        detail,
                    });
                } else {
                    summary.truncated = true;
                }
            }
            SwarmEventKind::Routed { slot_id, harness, tier, policy } => {
                let h_label = serde_enum_label(harness);
                let t_label = serde_enum_label(tier);
                summary.harness = Some(h_label.clone());
                summary.tier = Some(t_label.clone());
                if result.is_none() {
                    status = "running".to_owned();
                }
                if entries.len() < opts.max_entries {
                    let raw =
                        format!("Routed to slot {} ({h_label}, tier {t_label}, policy {policy})", slot_id.as_str());
                    let mut detail = String::new();
                    if append_bounded_utf8(
                        &mut detail,
                        &raw,
                        opts.max_entry_bytes,
                        &mut total_text_bytes,
                        opts.max_total_text_bytes,
                    ) {
                        summary.truncated = true;
                    }
                    entries.push(TrajectoryEntry::Lifecycle {
                        seq: ev.seq,
                        ts_ms: ev.ts_ms,
                        event: "routed".to_owned(),
                        detail,
                    });
                } else {
                    summary.truncated = true;
                }
            }
            SwarmEventKind::SessionStarted { session_id: sid, reused } => {
                session_id = Some(sid.as_str().to_owned());
                if entries.len() < opts.max_entries {
                    let raw = if *reused {
                        format!("Reused session {}", sid.as_str())
                    } else {
                        format!("Started session {}", sid.as_str())
                    };
                    let mut detail = String::new();
                    if append_bounded_utf8(
                        &mut detail,
                        &raw,
                        opts.max_entry_bytes,
                        &mut total_text_bytes,
                        opts.max_total_text_bytes,
                    ) {
                        summary.truncated = true;
                    }
                    entries.push(TrajectoryEntry::Lifecycle {
                        seq: ev.seq,
                        ts_ms: ev.ts_ms,
                        event: "session_started".to_owned(),
                        detail,
                    });
                } else {
                    summary.truncated = true;
                }
            }
            SwarmEventKind::QuotaRotated { from_slot, to_slot, reason } => {
                if entries.len() < opts.max_entries {
                    let raw = format!("{from_slot} -> {to_slot}: {reason}");
                    let mut detail = String::new();
                    if append_bounded_utf8(
                        &mut detail,
                        &raw,
                        opts.max_entry_bytes,
                        &mut total_text_bytes,
                        opts.max_total_text_bytes,
                    ) {
                        summary.truncated = true;
                    }
                    entries.push(TrajectoryEntry::Lifecycle {
                        seq: ev.seq,
                        ts_ms: ev.ts_ms,
                        event: "quota_rotated".to_owned(),
                        detail,
                    });
                } else {
                    summary.truncated = true;
                }
            }
            SwarmEventKind::HarnessFallback { from, to, reason } => {
                let from_l = serde_enum_label(from);
                let to_l = serde_enum_label(to);
                summary.harness = Some(to_l.clone());
                if entries.len() < opts.max_entries {
                    let raw = format!("{from_l} -> {to_l}: {reason}");
                    let mut detail = String::new();
                    if append_bounded_utf8(
                        &mut detail,
                        &raw,
                        opts.max_entry_bytes,
                        &mut total_text_bytes,
                        opts.max_total_text_bytes,
                    ) {
                        summary.truncated = true;
                    }
                    entries.push(TrajectoryEntry::Lifecycle {
                        seq: ev.seq,
                        ts_ms: ev.ts_ms,
                        event: "harness_fallback".to_owned(),
                        detail,
                    });
                } else {
                    summary.truncated = true;
                }
            }
            SwarmEventKind::CapsuleImported { report } => {
                if entries.len() < opts.max_entries {
                    let raw = serde_json::to_string(report).unwrap_or_else(|_| "Session capsule imported".to_owned());
                    let mut detail = String::new();
                    if append_bounded_utf8(
                        &mut detail,
                        &raw,
                        opts.max_entry_bytes,
                        &mut total_text_bytes,
                        opts.max_total_text_bytes,
                    ) {
                        summary.truncated = true;
                    }
                    entries.push(TrajectoryEntry::Lifecycle {
                        seq: ev.seq,
                        ts_ms: ev.ts_ms,
                        event: "capsule_imported".to_owned(),
                        detail,
                    });
                } else {
                    summary.truncated = true;
                }
            }
            SwarmEventKind::Log { level, message } => {
                let is_gap_warning = message.starts_with("event_buffer_gap:");
                if is_gap_warning {
                    summary.has_buffer_gap = true;
                }
                if entries.len() < opts.max_entries {
                    let mut bounded_msg = String::new();
                    if append_bounded_utf8(
                        &mut bounded_msg,
                        message,
                        opts.max_entry_bytes,
                        &mut total_text_bytes,
                        opts.max_total_text_bytes,
                    ) {
                        summary.truncated = true;
                    }
                    entries.push(TrajectoryEntry::Log {
                        seq: ev.seq,
                        ts_ms: ev.ts_ms,
                        level: level.clone(),
                        message: bounded_msg,
                        is_gap_warning,
                    });
                } else {
                    summary.truncated = true;
                }
            }
            SwarmEventKind::Finished { status: fin_status, error } => {
                let fin_label = task_status_label(*fin_status);
                status = fin_label.to_owned();
                finished_at_ms = Some(ev.ts_ms);
                if let Some(err_msg) = error.as_deref().filter(|s| !s.is_empty()) {
                    if entries.len() < opts.max_entries {
                        let mut bounded_err = String::new();
                        if append_bounded_utf8(
                            &mut bounded_err,
                            err_msg,
                            opts.max_entry_bytes,
                            &mut total_text_bytes,
                            opts.max_total_text_bytes,
                        ) {
                            summary.truncated = true;
                        }
                        entries.push(TrajectoryEntry::Error {
                            seq: ev.seq,
                            ts_ms: ev.ts_ms,
                            code: Some(fin_label.to_owned()),
                            message: bounded_err,
                        });
                    } else {
                        summary.truncated = true;
                    }
                }
                if entries.len() < opts.max_entries {
                    let raw = format!("Task finished with status {fin_label}");
                    let mut detail = String::new();
                    if append_bounded_utf8(
                        &mut detail,
                        &raw,
                        opts.max_entry_bytes,
                        &mut total_text_bytes,
                        opts.max_total_text_bytes,
                    ) {
                        summary.truncated = true;
                    }
                    entries.push(TrajectoryEntry::Lifecycle {
                        seq: ev.seq,
                        ts_ms: ev.ts_ms,
                        event: "finished".to_owned(),
                        detail,
                    });
                } else {
                    summary.truncated = true;
                }
            }
        }
    }

    // Flush any unmatched permission decisions as lifecycle entries so nothing is silently lost.
    if !pending_permissions.is_empty() {
        let mut orphans: Vec<PermissionOutcome> = pending_permissions.into_values().collect();
        orphans.sort_by_key(|p| p.seq);
        for perm in orphans {
            if entries.len() < opts.max_entries {
                let raw = format!("{}: {}", perm.tool, perm.decision);
                let mut detail = String::new();
                if append_bounded_utf8(
                    &mut detail,
                    &raw,
                    opts.max_entry_bytes,
                    &mut total_text_bytes,
                    opts.max_total_text_bytes,
                ) {
                    summary.truncated = true;
                }
                entries.push(TrajectoryEntry::Lifecycle {
                    seq: perm.seq,
                    ts_ms: last_ts,
                    event: "permission_decision".to_owned(),
                    detail,
                });
            } else {
                summary.truncated = true;
            }
        }
    }

    if let Some(res) = result {
        summary.harness = Some(serde_enum_label(&res.harness));
        summary.tier = Some(serde_enum_label(&res.tier));
        status = task_status_label(res.status).to_owned();
        if res.usage != Usage::default() || !saw_usage {
            summary.usage = Some(res.usage);
        } else {
            summary.usage = Some(usage_acc);
        }
        summary.tool_calls_count = summary.tool_calls_count.max(res.tool_calls_count);
        summary.web_searches_count = summary.web_searches_count.max(res.web_searches_count);
        for tn in &res.tool_names {
            push_unique_tool_name(&mut summary.tool_names, tn);
        }
        if finished_at_ms.is_none() && last_ts > 0 {
            finished_at_ms = Some(last_ts);
        }
        // Eviction fallback: synthesize final message from TaskResult.output if chunks were dropped.
        let has_message =
            entries.iter().any(|e| matches!(e, TrajectoryEntry::Message { text, .. } if !text.trim().is_empty()));
        if !has_message && !res.output.trim().is_empty() {
            if entries.len() < opts.max_entries {
                let mut buf = String::new();
                if append_bounded_utf8(
                    &mut buf,
                    &res.output,
                    opts.max_entry_bytes,
                    &mut total_text_bytes,
                    opts.max_total_text_bytes,
                ) {
                    summary.truncated = true;
                }
                entries.push(TrajectoryEntry::Message {
                    seq: last_seq.saturating_add(1),
                    ts_ms: finished_at_ms.unwrap_or(last_ts),
                    text: buf,
                });
            } else {
                summary.truncated = true;
            }
        }
        if let Some(err_msg) = res.error.as_deref().filter(|s| !s.is_empty()) {
            let has_err = entries.iter().any(|e| matches!(e, TrajectoryEntry::Error { .. }));
            if !has_err {
                if entries.len() < opts.max_entries {
                    let mut bounded_err = String::new();
                    if append_bounded_utf8(
                        &mut bounded_err,
                        err_msg,
                        opts.max_entry_bytes,
                        &mut total_text_bytes,
                        opts.max_total_text_bytes,
                    ) {
                        summary.truncated = true;
                    }
                    entries.push(TrajectoryEntry::Error {
                        seq: last_seq.saturating_add(2),
                        ts_ms: finished_at_ms.unwrap_or(last_ts),
                        code: Some(task_status_label(res.status).to_owned()),
                        message: bounded_err,
                    });
                } else {
                    summary.truncated = true;
                }
            }
        }
    } else if saw_usage {
        summary.usage = Some(usage_acc);
    }

    for entry in &entries {
        *summary.counts_by_kind.entry(entry.kind_label().to_owned()).or_insert(0) += 1;
    }

    TrajectoryDocument {
        schema_version: TRAJECTORY_SCHEMA_VERSION,
        task_id,
        session_id,
        run_label: None,
        status,
        started_at_ms,
        finished_at_ms,
        summary,
        entries,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::harness::HarnessKind;
    use crate::ids::{FenceToken, SessionId, SlotId, TaskId};
    use crate::sandbox::SandboxTier;

    fn mk_ev(seq: u64, ts_ms: u64, kind: SwarmEventKind) -> SwarmEvent {
        SwarmEvent { seq, task_id: TaskId::new("tsk_1"), session_id: Some(SessionId::new("ses_1")), ts_ms, kind }
    }

    #[test]
    fn coalesces_chunks_merges_tool_calls_correlates_permissions_and_drops_heartbeats() {
        let events = vec![
            mk_ev(1, 1000, SwarmEventKind::Queued { position: 0 }),
            mk_ev(
                2,
                1010,
                SwarmEventKind::Routed {
                    slot_id: SlotId::new("slot_a"),
                    harness: HarnessKind::Codex,
                    tier: SandboxTier::OsSandbox,
                    policy: "fresh".into(),
                },
            ),
            mk_ev(3, 1020, SwarmEventKind::AgentThoughtChunk { text: "Step ".into() }),
            mk_ev(4, 1025, SwarmEventKind::AgentThoughtChunk { text: "one.".into() }),
            mk_ev(5, 1030, SwarmEventKind::Heartbeat),
            mk_ev(
                6,
                1040,
                SwarmEventKind::ToolCall {
                    id: "tc_1".into(),
                    title: "web_search".into(),
                    status: "pending".into(),
                    kind: Some("search".into()),
                    target: Some("NVDA earnings".into()),
                },
            ),
            mk_ev(
                7,
                1045,
                SwarmEventKind::PermissionDecision {
                    tool: "web_search".into(),
                    decision: "allow_once".into(),
                    tool_call_id: Some("tc_1".into()),
                },
            ),
            mk_ev(
                8,
                1050,
                SwarmEventKind::ToolCall {
                    id: "tc_1".into(),
                    title: "web_search".into(),
                    status: "completed".into(),
                    kind: Some("search".into()),
                    target: Some("NVDA earnings".into()),
                },
            ),
            mk_ev(9, 1060, SwarmEventKind::AgentMessageChunk { text: "Done ".into() }),
            mk_ev(10, 1065, SwarmEventKind::AgentMessageChunk { text: "now.".into() }),
            mk_ev(11, 1070, SwarmEventKind::Finished { status: TaskStatus::Completed, error: None }),
        ];

        let doc = project_trajectory(&events, None, TrajectoryProjectionOptions::default());
        assert_eq!(doc.schema_version, TRAJECTORY_SCHEMA_VERSION);
        assert_eq!(doc.task_id, "tsk_1");
        assert_eq!(doc.session_id.as_deref(), Some("ses_1"));
        assert_eq!(doc.status, "completed");
        assert_eq!(doc.started_at_ms, Some(1000));
        assert_eq!(doc.finished_at_ms, Some(1070));
        assert_eq!(doc.summary.tool_calls_count, 1);
        assert_eq!(doc.summary.web_searches_count, 1);
        assert_eq!(doc.summary.tool_names, vec!["web_search"]);
        assert!(!doc.summary.truncated);
        assert!(!doc.summary.has_buffer_gap);

        assert!(matches!(&doc.entries[2], TrajectoryEntry::Thought { text, .. } if text == "Step one."));
        match &doc.entries[3] {
            TrajectoryEntry::ToolCall { call_id, status, permission, output_preview, .. } => {
                assert_eq!(call_id, "tc_1");
                assert_eq!(status, "completed");
                assert_eq!(permission.as_ref().map(|p| p.decision.as_str()), Some("allow_once"));
                assert!(output_preview.is_none());
            }
            other => panic!("expected merged ToolCall, got {other:?}"),
        }
        assert!(matches!(&doc.entries[4], TrajectoryEntry::Message { text, .. } if text == "Done now."));
        assert_eq!(doc.entries.len(), 6);
    }

    #[test]
    fn synthesizes_final_message_on_buffer_gap_and_enforces_byte_budget() {
        let events = vec![mk_ev(
            5,
            2000,
            SwarmEventKind::Log { level: "warn".into(), message: "event_buffer_gap: skipped 4 event(s)".into() },
        )];
        let res = TaskResult {
            task_id: TaskId::new("tsk_1"),
            session_id: SessionId::new("ses_1"),
            slot_id: SlotId::new("slot_a"),
            harness: HarnessKind::Codex,
            tier: SandboxTier::Container,
            status: TaskStatus::Completed,
            output: "Final synthesized answer".into(),
            error: None,
            fence: FenceToken(1),
            usage: Usage { input_tokens: 100, output_tokens: 20, cached_input_tokens: 10, cost_micro_usd: 500 },
            auth_slot: None,
            loss_report: None,
            last_event_seq: 6,
            tool_calls_count: 2,
            tool_names: vec!["quote_lookup".into()],
            web_searches_count: 0,
            provenance: None,
        };
        // Log entry ("event_buffer_gap: ...") and synthesized Message both share max_total_text_bytes (12 + 12).
        let opts = TrajectoryProjectionOptions { max_entries: 100, max_entry_bytes: 12, max_total_text_bytes: 24 };
        let doc = project_trajectory(&events, Some(&res), opts);
        assert!(doc.summary.has_buffer_gap);
        assert!(doc.summary.truncated);
        assert_eq!(doc.summary.tool_calls_count, 2);
        assert!(
            matches!(&doc.entries[0], TrajectoryEntry::Log { is_gap_warning: true, message, .. } if message.len() == 12)
        );
        assert!(matches!(&doc.entries[1], TrajectoryEntry::Message { text, .. } if text == "Final synthe"));
    }
}
