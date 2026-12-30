// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC and agent-swarm contributors.

//! Dual-channel agent observability: managed CLI lifecycle hooks (`PreToolUse`,
//! `Stop`, `Notification`, subagent events) + **OSC 7501 Program Status
//! Protocol** sequence parser emitting normalized [`SessionAttentionState`].

use agent_swarm_core::cockpit::SessionAttentionState as CockpitAttentionState;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Maximum buffered payload bytes inside a single OSC 7501 sequence before
/// discarding a malformed unclosed sequence.
pub const MAX_OSC_PAYLOAD_BYTES: usize = 4096;

// Treat child identifiers as untrusted diagnostics. Limit retained names to
// 256 KiB per session and keep hibernation blocked if tracking overflows.
const MAX_SUBAGENT_ID_BYTES: usize = 256;
const MAX_NAMED_SUBAGENTS: usize = 1024;

/// Normalized dual-channel attention state emitted by CLI hooks and OSC 7501.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionAttentionState {
    /// Agent is actively reasoning or running a tool.
    Working,
    /// Agent is blocked awaiting human approval for a tool/action.
    WaitingForApproval,
    /// Agent is blocked awaiting human free-form input / answer.
    WaitingForInput,
    /// Agent finished its turn and is idle/ready.
    IdleDone,
}

impl SessionAttentionState {
    /// Convert to `agent-swarm-core`'s cockpit [`CockpitAttentionState`].
    #[must_use]
    pub const fn to_cockpit_state(self) -> CockpitAttentionState {
        match self {
            Self::Working => CockpitAttentionState::Thinking,
            Self::WaitingForApproval => CockpitAttentionState::NeedsPermission,
            Self::WaitingForInput => CockpitAttentionState::WaitingForAnswer,
            Self::IdleDone => CockpitAttentionState::Completed,
        }
    }

    /// Parse a state token from an OSC 7501 `state=` field or hook status string.
    #[must_use]
    pub fn parse_wire(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "working" | "thinking" | "running" | "running_tool" | "busy" | "active" | "in_progress" => {
                Some(Self::Working)
            }
            "waiting_for_approval" | "waiting_approval" | "needs_permission" | "permission" | "approval" => {
                Some(Self::WaitingForApproval)
            }
            "waiting_for_input" | "waiting_input" | "needs_input" | "waiting_for_answer" | "question" | "input"
            | "prompt" => Some(Self::WaitingForInput),
            "idle" | "done" | "idle_done" | "completed" | "ready" | "stopped" => Some(Self::IdleDone),
            _ => None,
        }
    }
}

impl From<SessionAttentionState> for CockpitAttentionState {
    fn from(value: SessionAttentionState) -> Self {
        value.to_cockpit_state()
    }
}

/// Which observability channel produced an attention update.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservabilityChannel {
    /// Structured CLI lifecycle hook JSON payload.
    CliHook,
    /// Terminal OSC 7501 Program Status Protocol escape sequence.
    Osc7501,
}

/// Parsed managed CLI lifecycle hook event (Claude Code, Codex, OpenCode, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CliHookEvent {
    /// Tool invocation starting (may require approval).
    PreToolUse {
        tool_name: String,
        #[serde(default)]
        tool_input: serde_json::Value,
        #[serde(default)]
        session_id: Option<String>,
        #[serde(default)]
        requires_approval: bool,
    },
    /// Tool invocation completed.
    PostToolUse {
        tool_name: String,
        #[serde(default)]
        session_id: Option<String>,
        #[serde(default = "default_true")]
        ok: bool,
    },
    /// Turn or session stopped / became idle.
    Stop {
        #[serde(default)]
        session_id: Option<String>,
        #[serde(default)]
        stop_reason: Option<String>,
    },
    /// Notification raised by the CLI (e.g. `permission_prompt`, `idle_prompt`, `elicitation_dialog`).
    Notification {
        #[serde(default)]
        session_id: Option<String>,
        #[serde(default)]
        notification_type: Option<String>,
        message: String,
    },
    /// Child subagent spawned.
    SubagentStart {
        #[serde(default)]
        session_id: Option<String>,
        #[serde(default)]
        subagent_id: Option<String>,
    },
    /// Child subagent finished.
    SubagentStop {
        #[serde(default)]
        session_id: Option<String>,
        #[serde(default)]
        subagent_id: Option<String>,
    },
}

fn default_true() -> bool {
    true
}

impl CliHookEvent {
    /// Normalize this lifecycle hook event into a [`SessionAttentionState`].
    #[must_use]
    pub fn attention_state(&self) -> Option<SessionAttentionState> {
        match self {
            Self::PreToolUse { requires_approval: true, .. } => Some(SessionAttentionState::WaitingForApproval),
            Self::PreToolUse { requires_approval: false, .. }
            | Self::PostToolUse { .. }
            | Self::SubagentStart { .. } => Some(SessionAttentionState::Working),
            Self::SubagentStop { .. } => None,
            Self::Stop { .. } => Some(SessionAttentionState::IdleDone),
            Self::Notification { notification_type, message, .. } => {
                // Check structured `notification_type` first so free-text message
                // words (e.g. "fixed permission bug" on an `idle_prompt`) never
                // override an explicit hook subtype.
                if let Some(kind) = notification_type.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    let kind_lower = kind.to_ascii_lowercase();
                    if kind_lower.contains("permission") || kind_lower.contains("approval") {
                        return Some(SessionAttentionState::WaitingForApproval);
                    }
                    if kind_lower.contains("elicitation")
                        || kind_lower.contains("input")
                        || kind_lower.contains("question")
                    {
                        return Some(SessionAttentionState::WaitingForInput);
                    }
                    if kind_lower.contains("idle") || kind_lower.contains("done") || kind_lower.contains("complete") {
                        return Some(SessionAttentionState::IdleDone);
                    }
                }
                let msg_lower = message.to_ascii_lowercase();
                if msg_lower.contains("permission") || msg_lower.contains("approve") {
                    Some(SessionAttentionState::WaitingForApproval)
                } else {
                    Some(SessionAttentionState::WaitingForInput)
                }
            }
        }
    }
}

/// Parse a managed CLI hook JSON value into a [`CliHookEvent`].
#[must_use]
pub fn parse_cli_hook_event(raw: &serde_json::Value) -> Option<CliHookEvent> {
    let event_name = raw
        .get("hook_event_name")
        .or_else(|| raw.get("hookEventName"))
        .or_else(|| raw.get("event"))
        .or_else(|| raw.get("type"))
        .and_then(serde_json::Value::as_str)?
        .trim();

    let session_id =
        raw.get("session_id").or_else(|| raw.get("sessionId")).and_then(serde_json::Value::as_str).map(str::to_owned);

    match event_name {
        "PreToolUse" | "pre_tool_use" | "tool.pre" | "PermissionRequest" | "permission_request" => {
            let tool_name = raw
                .get("tool_name")
                .or_else(|| raw.get("toolName"))
                .or_else(|| raw.get("tool"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unknown")
                .to_owned();
            let tool_input = raw
                .get("tool_input")
                .or_else(|| raw.get("toolInput"))
                .or_else(|| raw.get("input"))
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            let requires_approval = matches!(event_name, "PermissionRequest" | "permission_request")
                || raw.get("requires_approval").and_then(serde_json::Value::as_bool).unwrap_or(false)
                || raw.get("requiresApproval").and_then(serde_json::Value::as_bool).unwrap_or(false);
            Some(CliHookEvent::PreToolUse { tool_name, tool_input, session_id, requires_approval })
        }
        "PostToolUse" | "post_tool_use" | "tool.post" | "PostToolUseFailure" | "post_tool_use_failure" => {
            let tool_name = raw
                .get("tool_name")
                .or_else(|| raw.get("toolName"))
                .or_else(|| raw.get("tool"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unknown")
                .to_owned();
            let ok = if matches!(event_name, "PostToolUseFailure" | "post_tool_use_failure") {
                false
            } else {
                raw.get("ok")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or_else(|| raw.get("error").is_none_or(serde_json::Value::is_null))
            };
            Some(CliHookEvent::PostToolUse { tool_name, session_id, ok })
        }
        "Stop" | "stop" | "turn.completed" | "agent-turn-complete" => {
            let stop_reason = raw
                .get("stop_reason")
                .or_else(|| raw.get("stopReason"))
                .or_else(|| raw.get("reason"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            Some(CliHookEvent::Stop { session_id, stop_reason })
        }
        "Notification" | "notification" => {
            let notification_type = raw
                .get("notification_type")
                .or_else(|| raw.get("notificationType"))
                .or_else(|| raw.get("subtype"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            let message = raw
                .get("message")
                .or_else(|| raw.get("title"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_owned();
            Some(CliHookEvent::Notification { session_id, notification_type, message })
        }
        "SubagentStart" | "subagent_start" | "subagent.start" => {
            let subagent_id = raw
                .get("subagent_id")
                .or_else(|| raw.get("subagentId"))
                .or_else(|| raw.get("agent_id"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            Some(CliHookEvent::SubagentStart { session_id, subagent_id })
        }
        "SubagentStop" | "subagent_stop" | "subagent.stop" => {
            let subagent_id = raw
                .get("subagent_id")
                .or_else(|| raw.get("subagentId"))
                .or_else(|| raw.get("agent_id"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            Some(CliHookEvent::SubagentStop { session_id, subagent_id })
        }
        _ => None,
    }
}

/// Parse a JSON line representing a managed CLI hook event.
#[must_use]
pub fn parse_cli_hook_json(line: &str) -> Option<CliHookEvent> {
    let value: serde_json::Value = serde_json::from_str(line.trim()).ok()?;
    parse_cli_hook_event(&value)
}

/// Parsed OSC 7501 Program Status Protocol event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Osc7501Event {
    /// Normalized attention state.
    pub state: SessionAttentionState,
    /// Raw state string reported in the OSC sequence.
    pub raw_state: String,
    /// Optional detail/message text.
    pub detail: Option<String>,
    /// Optional active tool name.
    pub tool: Option<String>,
    /// Optional session identifier.
    pub session_id: Option<String>,
    /// All parsed `key=value` fields from the OSC 7501 payload.
    pub fields: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OscState {
    Ground,
    SawEsc,
    OscCode,
    Osc7501Payload,
    Osc7501PayloadEsc,
    OscIgnore,
    OscIgnoreEsc,
}

/// Incremental, bounded byte-stream parser for **OSC 7501 Program Status
/// Protocol** sequences (`ESC ] 7501 ; <payload> BEL` and `ESC ] 7501 ; <payload> ESC \`).
///
/// Handles arbitrary chunk boundaries, ignores non-7501 OSC/ANSI traffic, and
/// caps in-flight payload length at [`MAX_OSC_PAYLOAD_BYTES`].
#[derive(Debug, Clone)]
pub struct Osc7501Parser {
    state: OscState,
    code_buf: Vec<u8>,
    payload_buf: Vec<u8>,
}

impl Default for Osc7501Parser {
    fn default() -> Self {
        Self::new()
    }
}

impl Osc7501Parser {
    /// Construct a fresh parser.
    #[must_use]
    pub fn new() -> Self {
        Self { state: OscState::Ground, code_buf: Vec::with_capacity(8), payload_buf: Vec::with_capacity(128) }
    }

    /// Feed an arbitrary byte chunk and return every complete OSC 7501 event found.
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<Osc7501Event> {
        let mut out = Vec::new();
        for &b in bytes {
            match self.state {
                OscState::Ground => {
                    if b == 0x1b {
                        self.state = OscState::SawEsc;
                    }
                }
                OscState::SawEsc => {
                    if b == b']' {
                        self.code_buf.clear();
                        self.state = OscState::OscCode;
                    } else if b == 0x1b {
                        self.state = OscState::SawEsc;
                    } else {
                        self.state = OscState::Ground;
                    }
                }
                OscState::OscCode => {
                    if b == b';' {
                        if self.code_buf == b"7501" {
                            self.payload_buf.clear();
                            self.state = OscState::Osc7501Payload;
                        } else {
                            self.state = OscState::OscIgnore;
                        }
                    } else if b.is_ascii_digit() && self.code_buf.len() < 8 {
                        self.code_buf.push(b);
                    } else if b == 0x07 {
                        self.state = OscState::Ground;
                    } else if b == 0x1b {
                        self.state = OscState::SawEsc;
                    } else {
                        self.state = OscState::OscIgnore;
                    }
                }
                OscState::Osc7501Payload => {
                    if b == 0x07 {
                        if let Some(ev) = parse_osc_7501_payload(&self.payload_buf) {
                            out.push(ev);
                        }
                        self.payload_buf.clear();
                        self.state = OscState::Ground;
                    } else if b == 0x1b {
                        self.state = OscState::Osc7501PayloadEsc;
                    } else if self.payload_buf.len() < MAX_OSC_PAYLOAD_BYTES {
                        self.payload_buf.push(b);
                    } else {
                        // Oversized/unterminated sequence: discard safely and resync.
                        self.payload_buf.clear();
                        self.state = OscState::OscIgnore;
                    }
                }
                OscState::Osc7501PayloadEsc => {
                    if b == b'\\' {
                        if let Some(ev) = parse_osc_7501_payload(&self.payload_buf) {
                            out.push(ev);
                        }
                        self.payload_buf.clear();
                        self.state = OscState::Ground;
                    } else if b == b']' {
                        // New OSC started abruptly without closing the previous one.
                        self.payload_buf.clear();
                        self.code_buf.clear();
                        self.state = OscState::OscCode;
                    } else if b == 0x1b {
                        // Consecutive ESC: discard incomplete payload and treat this ESC as fresh.
                        self.payload_buf.clear();
                        self.state = OscState::SawEsc;
                    } else {
                        self.payload_buf.clear();
                        self.state = OscState::Ground;
                    }
                }
                OscState::OscIgnore => {
                    if b == 0x07 {
                        self.state = OscState::Ground;
                    } else if b == 0x1b {
                        self.state = OscState::OscIgnoreEsc;
                    }
                }
                OscState::OscIgnoreEsc => {
                    if b == b'\\' || b == 0x07 {
                        self.state = OscState::Ground;
                    } else if b == b']' {
                        self.code_buf.clear();
                        self.state = OscState::OscCode;
                    } else if b == 0x1b {
                        self.state = OscState::OscIgnoreEsc;
                    } else {
                        self.state = OscState::OscIgnore;
                    }
                }
            }
        }
        out
    }

    /// Reset internal parser state.
    pub fn reset(&mut self) {
        self.state = OscState::Ground;
        self.code_buf.clear();
        self.payload_buf.clear();
    }
}

/// Parse an OSC 7501 payload body (after `7501;`).
///
/// Supports both semicolon-delimited `key=value` pairs (e.g.
/// `state=waiting_approval;tool=bash;detail=rm -rf`) and bare state tokens
/// (e.g. `working` or `idle_done`).
#[must_use]
pub fn parse_osc_7501_payload(payload: &[u8]) -> Option<Osc7501Event> {
    let text = std::str::from_utf8(payload).ok()?.trim();
    if text.is_empty() {
        return None;
    }

    let mut fields = BTreeMap::new();
    let mut bare_state: Option<String> = None;

    if text.starts_with('{') {
        if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(text) {
            for (k, v) in map {
                let key = k.trim().to_ascii_lowercase();
                if key.is_empty() {
                    continue;
                }
                if let Some(s) = v.as_str() {
                    fields.insert(key, s.trim().to_owned());
                } else if v.is_boolean() || v.is_number() {
                    fields.insert(key, v.to_string());
                }
            }
        } else {
            return None;
        }
    } else {
        for segment in text.split(';') {
            let seg = segment.trim();
            if seg.is_empty() {
                continue;
            }
            if let Some((k, v)) = seg.split_once('=') {
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim().to_owned();
                if !key.is_empty() {
                    fields.insert(key, val);
                }
            } else if bare_state.is_none() {
                bare_state = Some(seg.to_owned());
            }
        }
    }

    let raw_state = fields.get("state").or_else(|| fields.get("status")).cloned().or(bare_state)?;
    let state = SessionAttentionState::parse_wire(&raw_state)?;

    let detail = fields.get("detail").or_else(|| fields.get("message")).cloned().filter(|s| !s.is_empty());
    let tool = fields.get("tool").cloned().filter(|s| !s.is_empty());
    let session_id = fields.get("session").or_else(|| fields.get("session_id")).cloned().filter(|s| !s.is_empty());

    Some(Osc7501Event { state, raw_state, detail, tool, session_id, fields })
}

/// Normalized attention transition emitted by [`DualChannelObserver`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttentionUpdate {
    /// New normalized attention state.
    pub state: SessionAttentionState,
    /// Channel that produced this update.
    pub channel: ObservabilityChannel,
    /// Optional human-readable detail or tool name.
    pub detail: Option<String>,
    /// Number of currently live child subagents observed via lifecycle hooks.
    pub active_subagents: usize,
}

/// Stateful dual-channel observer fusing managed CLI lifecycle hooks and
/// streaming OSC 7501 terminal output into one normalized [`SessionAttentionState`].
#[derive(Debug, Clone)]
pub struct DualChannelObserver {
    state: SessionAttentionState,
    last_channel: Option<ObservabilityChannel>,
    named_subagents: BTreeSet<String>,
    anonymous_subagents: usize,
    tracking_overflow: bool,
    osc_parser: Osc7501Parser,
}

impl Default for DualChannelObserver {
    fn default() -> Self {
        Self::new()
    }
}

impl DualChannelObserver {
    /// Construct an observer starting in [`SessionAttentionState::IdleDone`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: SessionAttentionState::IdleDone,
            last_channel: None,
            named_subagents: BTreeSet::new(),
            anonymous_subagents: 0,
            tracking_overflow: false,
            osc_parser: Osc7501Parser::new(),
        }
    }

    /// Current normalized attention state.
    #[must_use]
    pub fn state(&self) -> SessionAttentionState {
        self.state
    }

    /// Most recent channel that updated the state.
    #[must_use]
    pub fn last_channel(&self) -> Option<ObservabilityChannel> {
        self.last_channel
    }

    /// Current active child subagent count tracked from `SubagentStart`/`SubagentStop`.
    #[must_use]
    pub fn active_subagents(&self) -> usize {
        self.named_subagents
            .len()
            .saturating_add(self.anonymous_subagents)
            .saturating_add(usize::from(self.tracking_overflow))
    }

    /// Ingest one managed CLI lifecycle hook event.
    pub fn ingest_cli_hook(&mut self, event: &CliHookEvent) -> Option<AttentionUpdate> {
        let detail = match event {
            CliHookEvent::PreToolUse { tool_name, .. } | CliHookEvent::PostToolUse { tool_name, .. } => {
                Some(tool_name.clone())
            }
            CliHookEvent::Stop { stop_reason, .. } => stop_reason.clone(),
            CliHookEvent::Notification { message, .. } => (!message.is_empty()).then(|| message.clone()),
            CliHookEvent::SubagentStart { subagent_id, .. } => {
                match subagent_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    Some(id) => {
                        if id.len() > MAX_SUBAGENT_ID_BYTES
                            || (self.named_subagents.len() == MAX_NAMED_SUBAGENTS && !self.named_subagents.contains(id))
                        {
                            self.tracking_overflow = true;
                        } else {
                            self.named_subagents.insert(id.to_owned());
                        }
                    }
                    None => {
                        self.anonymous_subagents = self.anonymous_subagents.saturating_add(1);
                    }
                }
                subagent_id.clone()
            }
            CliHookEvent::SubagentStop { subagent_id, .. } => {
                match subagent_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    Some(id) => {
                        self.named_subagents.remove(id);
                    }
                    None => {
                        self.anonymous_subagents = self.anonymous_subagents.saturating_sub(1);
                    }
                }
                subagent_id.clone()
            }
        };

        let next = event.attention_state()?;
        self.state = next;
        self.last_channel = Some(ObservabilityChannel::CliHook);
        Some(AttentionUpdate {
            state: next,
            channel: ObservabilityChannel::CliHook,
            detail,
            active_subagents: self.active_subagents(),
        })
    }

    /// Feed raw PTY/terminal output bytes through the OSC 7501 parser and emit
    /// normalized updates for every recognized sequence.
    pub fn ingest_terminal_bytes(&mut self, bytes: &[u8]) -> Vec<AttentionUpdate> {
        let events = self.osc_parser.feed(bytes);
        let mut updates = Vec::with_capacity(events.len());
        for ev in events {
            self.state = ev.state;
            self.last_channel = Some(ObservabilityChannel::Osc7501);
            updates.push(AttentionUpdate {
                state: ev.state,
                channel: ObservabilityChannel::Osc7501,
                detail: ev.detail.or(ev.tool),
                active_subagents: self.active_subagents(),
            });
        }
        updates
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn osc_7501_parses_bel_st_chunked_and_ignores_other_osc() {
        let mut parser = Osc7501Parser::new();
        let stream = concat!(
            "plain stdout \x1b]0;window title\x07",
            "\x1b]7501;state=working;tool=cargo\x07",
            "more output ",
            "\x1b]7501;state=waiting_approval;tool=bash;detail=needs ok\x1b\\",
            "\x1b]7501;waiting_input\x07",
            "\x1b]7501;state=idle_done;session=s-1\x1b\\"
        )
        .as_bytes();

        // Feed 1 byte at a time to torture chunk boundary handling.
        let mut events = Vec::new();
        for b in stream {
            events.extend(parser.feed(&[*b]));
        }
        assert_eq!(events.len(), 4);
        assert_eq!(events[0].state, SessionAttentionState::Working);
        assert_eq!(events[0].tool.as_deref(), Some("cargo"));
        assert_eq!(events[1].state, SessionAttentionState::WaitingForApproval);
        assert_eq!(events[1].detail.as_deref(), Some("needs ok"));
        assert_eq!(events[2].state, SessionAttentionState::WaitingForInput);
        assert_eq!(events[3].state, SessionAttentionState::IdleDone);
        assert_eq!(events[3].session_id.as_deref(), Some("s-1"));
    }

    #[test]
    fn cli_hooks_and_dual_channel_observer_normalize_attention_and_subagents() {
        let mut obs = DualChannelObserver::new();
        assert_eq!(obs.state(), SessionAttentionState::IdleDone);

        let pre = parse_cli_hook_event(&json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "bash",
            "requires_approval": true,
            "session_id": "s-1"
        }))
        .unwrap();
        let u1 = obs.ingest_cli_hook(&pre).unwrap();
        assert_eq!(u1.state, SessionAttentionState::WaitingForApproval);
        assert_eq!(u1.state.to_cockpit_state(), CockpitAttentionState::NeedsPermission);

        let sub_start = parse_cli_hook_event(&json!({
            "hook_event_name": "SubagentStart",
            "subagent_id": "sub-1"
        }))
        .unwrap();
        let u2 = obs.ingest_cli_hook(&sub_start).unwrap();
        assert_eq!(u2.state, SessionAttentionState::Working);
        assert_eq!(obs.active_subagents(), 1);

        let notif = parse_cli_hook_event(&json!({
            "hook_event_name": "Notification",
            "notification_type": "elicitation_dialog",
            "message": "Choose target environment"
        }))
        .unwrap();
        let u3 = obs.ingest_cli_hook(&notif).unwrap();
        assert_eq!(u3.state, SessionAttentionState::WaitingForInput);

        let sub_stop = parse_cli_hook_event(&json!({
            "hook_event_name": "SubagentStop",
            "subagent_id": "sub-1"
        }))
        .unwrap();
        assert!(obs.ingest_cli_hook(&sub_stop).is_none());
        assert_eq!(obs.active_subagents(), 0);

        let stop = parse_cli_hook_event(&json!({
            "hook_event_name": "Stop",
            "stop_reason": "end_turn"
        }))
        .unwrap();
        let u4 = obs.ingest_cli_hook(&stop).unwrap();
        assert_eq!(u4.state, SessionAttentionState::IdleDone);
        assert_eq!(u4.state.to_cockpit_state(), CockpitAttentionState::Completed);

        // OSC 7501 fallback updates the same unified observer state.
        let osc_updates = obs.ingest_terminal_bytes(b"\x1b]7501;state=working;detail=compiling\x07");
        assert_eq!(osc_updates.len(), 1);
        assert_eq!(obs.state(), SessionAttentionState::Working);
        assert_eq!(obs.last_channel(), Some(ObservabilityChannel::Osc7501));
    }

    #[test]
    fn oversized_unterminated_osc_7501_recovers_cleanly() {
        let mut parser = Osc7501Parser::new();
        let mut garbage = b"\x1b]7501;".to_vec();
        garbage.extend(std::iter::repeat_n(b'a', MAX_OSC_PAYLOAD_BYTES + 256));
        garbage.push(0x07);
        garbage.extend_from_slice(b"\x1b]7501;state=idle_done\x07");

        let events = parser.feed(&garbage);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].state, SessionAttentionState::IdleDone);
    }

    #[test]
    fn osc_7501_resyncs_after_double_esc_and_supports_json_payloads() {
        let mut parser = Osc7501Parser::new();
        // Double-ESC inside ignored OSC, ESC+BEL inside ignored OSC, and aborted OSC 7501 must resync cleanly.
        let bytes = concat!(
            "\x1b]0;title\x1b\x1b\\",
            "\x1b]7501;state=working\x07",
            "\x1b]0;esc-bel\x1b\x07",
            "\x1b]7501;partial\x1b\x1b]7501;{\"state\":\"waiting_approval\",\"tool\":\"bash\"}\x07"
        )
        .as_bytes();
        let events = parser.feed(bytes);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].state, SessionAttentionState::Working);
        assert_eq!(events[1].state, SessionAttentionState::WaitingForApproval);
        assert_eq!(events[1].tool.as_deref(), Some("bash"));
    }

    #[test]
    fn structured_notification_type_takes_precedence_and_subagent_ids_are_idempotent() {
        let idle_notif = parse_cli_hook_event(&json!({
            "hook_event_name": "Notification",
            "notification_type": "idle_prompt",
            "message": "Finished fixing permission validation bug"
        }))
        .unwrap();
        assert_eq!(idle_notif.attention_state(), Some(SessionAttentionState::IdleDone));

        let mut obs = DualChannelObserver::new();
        let start = parse_cli_hook_event(&json!({
            "hook_event_name": "SubagentStart",
            "subagent_id": "worker-dup"
        }))
        .unwrap();
        obs.ingest_cli_hook(&start);
        obs.ingest_cli_hook(&start);
        assert_eq!(obs.active_subagents(), 1, "duplicate SubagentStart for same id must not double-count");
        let stop = parse_cli_hook_event(&json!({
            "hook_event_name": "SubagentStop",
            "subagent_id": "worker-dup"
        }))
        .unwrap();
        obs.ingest_cli_hook(&stop);
        assert_eq!(obs.active_subagents(), 0);
    }
}
