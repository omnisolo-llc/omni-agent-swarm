//! Cockpit primitives: digest-bound human-only permission gate, command
//! pattern synthesis, attention states, priority inbox, and queued-message
//! delivery modes.
//!
//! Permission approvals are cryptographically bound to the exact tool input
//! via [`canonical_tool_input_digest`] and may only be granted by a human
//! through the UI ([`ApprovalActor::HumanUi`]) presenting the nonce issued
//! for that request. Background agents and coordinators are always rejected.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use subtle::ConstantTimeEq;
use thiserror::Error;

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_unstable();
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(k.clone()).to_string());
                out.push(':');
                write_canonical(&map[k], out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        scalar => out.push_str(&scalar.to_string()),
    }
}

/// Canonical compact JSON with object keys sorted recursively.
#[must_use]
pub fn canonical_tool_input_json(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

/// Lowercase hex SHA-256 of [`canonical_tool_input_json`]. Key order and
/// whitespace never change the digest; any value change always does.
#[must_use]
pub fn canonical_tool_input_digest(value: &Value) -> String {
    hex::encode(Sha256::digest(canonical_tool_input_json(value).as_bytes()))
}

/// Who is attempting to resolve a permission request.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApprovalActor {
    /// A human acting through the UI, echoing the nonce rendered with the prompt.
    HumanUi { ui_nonce: String },
    /// An autonomous background agent (never allowed to approve).
    BackgroundAgent { agent_id: String },
    /// A coordinating agent (never allowed to approve).
    Coordinator { coordinator_id: String },
}

impl std::fmt::Debug for ApprovalActor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HumanUi { .. } => f.debug_struct("HumanUi").field("ui_nonce", &"[REDACTED]").finish(),
            Self::BackgroundAgent { agent_id } => {
                f.debug_struct("BackgroundAgent").field("agent_id", agent_id).finish()
            }
            Self::Coordinator { coordinator_id } => {
                f.debug_struct("Coordinator").field("coordinator_id", coordinator_id).finish()
            }
        }
    }
}

/// How broadly an approval applies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "scope", rename_all = "snake_case")]
pub enum PermissionScope {
    /// Only this exact request.
    Once,
    /// This tool for the rest of the session.
    ForThisSession,
    /// Commands matching `pattern` (see [`command_matches_pattern`]) forever.
    Always { pattern: String },
}

/// A permission prompt awaiting a human decision.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingPermissionRequest {
    pub request_id: String,
    pub session_id: String,
    pub tool_name: String,
    /// [`canonical_tool_input_digest`] of the tool input shown to the human.
    pub input_digest: String,
    /// Shell command, when the tool executes one.
    pub command: Option<String>,
    /// Nonce rendered alongside the prompt in the UI (redacted from `Debug`).
    pub ui_nonce: String,
    pub created_at_ms: u64,
}

impl std::fmt::Debug for PendingPermissionRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingPermissionRequest")
            .field("request_id", &self.request_id)
            .field("session_id", &self.session_id)
            .field("tool_name", &self.tool_name)
            .field("input_digest", &self.input_digest)
            .field("command", &self.command)
            .field("ui_nonce", &"[REDACTED]")
            .field("created_at_ms", &self.created_at_ms)
            .finish()
    }
}

/// Approval submitted for a pending request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionApproval {
    pub request_id: String,
    pub actor: ApprovalActor,
    pub input_digest: String,
    pub scope: PermissionScope,
}

/// Grant produced by a successful approval.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionGrant {
    pub request_id: String,
    pub session_id: String,
    pub tool_name: String,
    pub input_digest: String,
    pub scope: PermissionScope,
}

/// Denial recorded when a human or coordinator rejects a pending permission request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionDenial {
    pub request_id: String,
    pub session_id: String,
    pub tool_name: String,
    pub input_digest: String,
    /// Actor kind (`"human_ui"` or `"coordinator"`).
    pub actor_kind: String,
    /// Optional coordinator id when denied by a coordinator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coordinator_id: Option<String>,
    /// Reason explaining the denial / worker redirection.
    pub reason: String,
}

/// Fail-closed permission gate rejections.
#[derive(Clone, Debug, PartialEq, Eq, Error, Serialize, Deserialize)]
#[serde(tag = "error", rename_all = "snake_case")]
pub enum PermissionGateError {
    #[error("only a human acting through the UI may resolve permission requests")]
    NonHumanActor,
    #[error("UI nonce is missing or empty")]
    MissingUiNonce,
    #[error("UI nonce does not match the nonce issued for this request")]
    UiNonceMismatch,
    #[error("unknown permission request {0}")]
    UnknownRequest(String),
    #[error("duplicate permission request {0}")]
    DuplicateRequest(String),
    #[error("approved input digest does not match the pending tool input")]
    DigestMismatch,
    #[error("invalid permission request: {0}")]
    InvalidRequest(String),
    #[error("refused command pattern: {0}")]
    RefusedPattern(String),
    #[error("coordinator denial requires a non-empty reason")]
    EmptyDenialReason,
}

fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// Human-only, digest-bound permission gate.
#[derive(Clone, Debug, Default)]
pub struct PermissionGate {
    pending: BTreeMap<String, PendingPermissionRequest>,
    session_grants: BTreeSet<(String, String)>,
    always_patterns: BTreeMap<String, BTreeSet<String>>,
}

impl PermissionGate {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a new pending request.
    pub fn register(&mut self, request: PendingPermissionRequest) -> Result<(), PermissionGateError> {
        for (name, v) in [
            ("request_id", &request.request_id),
            ("session_id", &request.session_id),
            ("tool_name", &request.tool_name),
            ("ui_nonce", &request.ui_nonce),
        ] {
            if v.trim().is_empty() {
                return Err(PermissionGateError::InvalidRequest(format!("{name} is empty")));
            }
        }
        if request.input_digest.len() != 64
            || !request.input_digest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(PermissionGateError::InvalidRequest("input_digest must be lowercase hex sha-256".into()));
        }
        if self.pending.contains_key(&request.request_id) {
            return Err(PermissionGateError::DuplicateRequest(request.request_id));
        }
        self.pending.insert(request.request_id.clone(), request);
        Ok(())
    }

    /// Pending request lookup.
    #[must_use]
    pub fn pending(&self, request_id: &str) -> Option<&PendingPermissionRequest> {
        self.pending.get(request_id)
    }

    /// List all pending permission requests sorted by `(created_at_ms, request_id)`.
    #[must_use]
    pub fn list_pending(&self) -> Vec<PendingPermissionRequest> {
        let mut out: Vec<PendingPermissionRequest> = self.pending.values().cloned().collect();
        out.sort_by(|a, b| a.created_at_ms.cmp(&b.created_at_ms).then_with(|| a.request_id.cmp(&b.request_id)));
        out
    }

    /// List pending permission requests for one session.
    #[must_use]
    pub fn list_pending_for_session(&self, session_id: &str) -> Vec<PendingPermissionRequest> {
        self.list_pending().into_iter().filter(|r| r.session_id == session_id).collect()
    }

    /// Idempotently restore a persisted pending permission request on daemon startup.
    pub fn restore_pending(&mut self, request: PendingPermissionRequest) -> Result<(), PermissionGateError> {
        if self.pending.contains_key(&request.request_id) {
            return Ok(());
        }
        self.register(request)
    }

    /// Number of pending requests.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    fn authorize(
        &self,
        request_id: &str,
        actor: &ApprovalActor,
    ) -> Result<&PendingPermissionRequest, PermissionGateError> {
        let ApprovalActor::HumanUi { ui_nonce } = actor else {
            return Err(PermissionGateError::NonHumanActor);
        };
        if ui_nonce.trim().is_empty() {
            return Err(PermissionGateError::MissingUiNonce);
        }
        let req =
            self.pending.get(request_id).ok_or_else(|| PermissionGateError::UnknownRequest(request_id.to_owned()))?;
        if !ct_eq(ui_nonce, &req.ui_nonce) {
            return Err(PermissionGateError::UiNonceMismatch);
        }
        Ok(req)
    }

    /// Approve a pending request. On any error the request stays pending.
    pub fn approve(&mut self, approval: PermissionApproval) -> Result<PermissionGrant, PermissionGateError> {
        let req = self.authorize(&approval.request_id, &approval.actor)?;
        if !ct_eq(&approval.input_digest, &req.input_digest) {
            return Err(PermissionGateError::DigestMismatch);
        }
        if let PermissionScope::Always { pattern } = &approval.scope {
            if is_dangerous_command_pattern(pattern) {
                return Err(PermissionGateError::RefusedPattern(pattern.clone()));
            }
            if !req.command.as_deref().is_some_and(|c| command_matches_pattern(pattern, c)) {
                return Err(PermissionGateError::RefusedPattern(format!("{pattern} does not cover the request")));
            }
        }
        let req = self
            .pending
            .remove(&approval.request_id)
            .ok_or(PermissionGateError::UnknownRequest(approval.request_id))?;
        match &approval.scope {
            PermissionScope::Once => {}
            PermissionScope::ForThisSession => {
                self.session_grants.insert((req.session_id.clone(), req.tool_name.clone()));
            }
            PermissionScope::Always { pattern } => {
                self.always_patterns.entry(req.tool_name.clone()).or_default().insert(pattern.trim().to_owned());
            }
        }
        Ok(PermissionGrant {
            request_id: req.request_id,
            session_id: req.session_id,
            tool_name: req.tool_name,
            input_digest: req.input_digest,
            scope: approval.scope,
        })
    }

    /// Deny a pending request (same human-only authorization as approval).
    pub fn deny(
        &mut self,
        request_id: &str,
        actor: &ApprovalActor,
    ) -> Result<PendingPermissionRequest, PermissionGateError> {
        self.authorize(request_id, actor)?;
        self.pending.remove(request_id).ok_or_else(|| PermissionGateError::UnknownRequest(request_id.to_owned()))
    }

    /// Deny a pending request with a reason.
    ///
    /// * [`ApprovalActor::HumanUi`] must present the matching `ui_nonce`.
    /// * [`ApprovalActor::Coordinator`] may deny (never approve) with a non-empty
    ///   `coordinator_id` and non-empty `reason` to redirect a worker safely.
    /// * [`ApprovalActor::BackgroundAgent`] is always rejected.
    pub fn deny_with_reason(
        &mut self,
        request_id: &str,
        actor: &ApprovalActor,
        reason: &str,
    ) -> Result<PermissionDenial, PermissionGateError> {
        let trimmed_reason = reason.trim();
        let (actor_kind, coordinator_id) = match actor {
            ApprovalActor::HumanUi { .. } => {
                self.authorize(request_id, actor)?;
                ("human_ui".to_owned(), None)
            }
            ApprovalActor::Coordinator { coordinator_id } => {
                let cid = coordinator_id.trim();
                if cid.is_empty() {
                    return Err(PermissionGateError::InvalidRequest("coordinator_id is empty".into()));
                }
                if trimmed_reason.is_empty() {
                    return Err(PermissionGateError::EmptyDenialReason);
                }
                if !self.pending.contains_key(request_id) {
                    return Err(PermissionGateError::UnknownRequest(request_id.to_owned()));
                }
                ("coordinator".to_owned(), Some(cid.to_owned()))
            }
            ApprovalActor::BackgroundAgent { .. } => {
                return Err(PermissionGateError::NonHumanActor);
            }
        };
        let req = self
            .pending
            .remove(request_id)
            .ok_or_else(|| PermissionGateError::UnknownRequest(request_id.to_owned()))?;
        Ok(PermissionDenial {
            request_id: req.request_id,
            session_id: req.session_id,
            tool_name: req.tool_name,
            input_digest: req.input_digest,
            actor_kind,
            coordinator_id,
            reason: if trimmed_reason.is_empty() { "denied by human".to_owned() } else { trimmed_reason.to_owned() },
        })
    }

    /// Whether a future call is already covered by a session or pattern grant.
    #[must_use]
    pub fn is_preapproved(&self, session_id: &str, tool_name: &str, command: Option<&str>) -> bool {
        if self.session_grants.contains(&(session_id.to_owned(), tool_name.to_owned())) {
            return true;
        }
        match (command, self.always_patterns.get(tool_name)) {
            (Some(cmd), Some(patterns)) => patterns.iter().any(|p| command_matches_pattern(p, cmd)),
            _ => false,
        }
    }
}

const SHELL_METACHARS: &[&str] = &[
    "|", ";", "&", ">", "<", "`", "$(", "${", "$", "\n", "\r", "\0", "\\", "'", "\"", "?", "[", "]", "=", "~", "{",
    "}", "(", ")", "!",
];
const DANGEROUS_PROGRAMS: &[&str] = &[
    "rm",
    "sudo",
    "su",
    "doas",
    "dd",
    "shred",
    "mkfs",
    "chmod",
    "chown",
    "eval",
    "exec",
    "sh",
    "bash",
    "dash",
    "ash",
    "ksh",
    "csh",
    "tcsh",
    "mksh",
    "zsh",
    "fish",
    "busybox",
    "env",
    "xargs",
    "kill",
    "pkill",
    "killall",
    "reboot",
    "shutdown",
    "find",
    "python",
    "node",
    "nodejs",
    "deno",
    "bun",
    "perl",
    "ruby",
    "php",
    "lua",
    "pwsh",
    "powershell",
    "cmd",
    "timeout",
    "nohup",
    "command",
    "builtin",
    "nice",
    "ionice",
    "stdbuf",
    "time",
    "watch",
    "strace",
    "ltrace",
    "chroot",
    "nsenter",
    "unshare",
    "setarch",
    "setsid",
    "awk",
    "gawk",
    "mawk",
    "nawk",
    "sed",
    "socat",
    "nc",
    "netcat",
    "curl",
    "wget",
    "tee",
    "cp",
    "mv",
    "ln",
    "tar",
    "zip",
    "unzip",
    "rsync",
    "scp",
    "ssh",
    "docker",
    "podman",
    "kubectl",
    "systemctl",
    "service",
    "mount",
    "umount",
    "fdisk",
    "parted",
    "wipefs",
    "passwd",
    "useradd",
    "usermod",
    "visudo",
];

const DANGEROUS_PREFIXES: &[&str] = &["mkfs", "python", "perl", "ruby", "php", "lua"];

/// Why a command could not be generalized into a safe pattern.
#[derive(Clone, Debug, PartialEq, Eq, Error, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandPatternError {
    #[error("command is empty")]
    Empty,
    #[error("compound commands with shell operators cannot be generalized")]
    ShellOperators,
    #[error("program {0} is too dangerous to wildcard")]
    DangerousProgram(String),
}

fn program_name(token: &str) -> &str {
    let base = token.rsplit(['/', '\\']).next().unwrap_or(token);
    base.strip_suffix(".exe").or_else(|| base.strip_suffix(".EXE")).unwrap_or(base)
}

fn has_forbidden_shell_chars(s: &str) -> bool {
    s.bytes().any(|b| b.is_ascii_control()) || SHELL_METACHARS.iter().any(|m| s.contains(m))
}

fn is_dangerous_program(token: &str) -> bool {
    let prog = program_name(token).to_ascii_lowercase();
    if prog.is_empty() {
        return true;
    }
    DANGEROUS_PROGRAMS.contains(&prog.as_str()) || DANGEROUS_PREFIXES.iter().any(|p| prog.starts_with(p))
}

/// Returns `true` for patterns that must never be auto-approved: bare
/// wildcards, shell operators/quotes/globs/control chars, env-var prefixes,
/// mid-pattern `*`, or privileged/destructive/interpreter/wrapper programs.
#[must_use]
pub fn is_dangerous_command_pattern(pattern: &str) -> bool {
    let trimmed = pattern.trim();
    if trimmed.is_empty() || has_forbidden_shell_chars(trimmed) {
        return true;
    }
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    let Some((&first, rest)) = tokens.split_first() else { return true };
    if first.contains('*') || is_dangerous_program(first) {
        return true;
    }
    // Only a single standalone trailing `*` token is permitted.
    for (idx, tok) in rest.iter().enumerate() {
        let is_last = idx + 1 == rest.len();
        if tok.contains('*') && !(is_last && *tok == "*") {
            return true;
        }
    }
    false
}

/// Generalize a concrete command into a reusable prefix pattern, e.g.
/// `cargo test -p foo -- --nocapture` -> `cargo test *`.
pub fn synthesize_command_pattern(command: &str) -> Result<String, CommandPatternError> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return Err(CommandPatternError::Empty);
    }
    if has_forbidden_shell_chars(trimmed) || trimmed.contains('*') {
        return Err(CommandPatternError::ShellOperators);
    }
    let mut tokens = trimmed.split_whitespace();
    let program = tokens.next().unwrap_or_default();
    let mut parts = vec![program];
    if let Some(sub) = tokens.next() {
        let is_subcommand = sub.chars().next().is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_uppercase())
            && sub.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == ':');
        if is_subcommand {
            parts.push(sub);
        }
    }
    parts.push("*");
    let pattern = parts.join(" ");
    if is_dangerous_command_pattern(&pattern) {
        return Err(CommandPatternError::DangerousProgram(program_name(program).to_owned()));
    }
    Ok(pattern)
}

/// Token-prefix match: `cargo test *` matches `cargo test` plus any trailing
/// arguments; a pattern without a trailing `*` must match exactly. Commands
/// with shell operators never match a pattern.
#[must_use]
pub fn command_matches_pattern(pattern: &str, command: &str) -> bool {
    if has_forbidden_shell_chars(command) || command.contains('*') || is_dangerous_command_pattern(pattern) {
        return false;
    }
    let pat: Vec<&str> = pattern.split_whitespace().collect();
    let cmd: Vec<&str> = command.split_whitespace().collect();
    match pat.split_last() {
        Some((&"*", prefix)) => !prefix.is_empty() && cmd.len() >= prefix.len() && cmd[..prefix.len()] == *prefix,
        Some(_) => pat == cmd,
        None => false,
    }
}

/// Attention ring state rendered per session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionAttentionState {
    Thinking,
    RunningTool,
    NeedsPermission,
    WaitingForAnswer,
    Stalled,
    Completed,
    Errored,
}

impl SessionAttentionState {
    /// Session is blocked on a human.
    #[must_use]
    pub const fn needs_human(self) -> bool {
        matches!(self, Self::NeedsPermission | Self::WaitingForAnswer)
    }

    /// A turn is in flight (including blocked or stalled turns).
    #[must_use]
    pub const fn is_turn_active(self) -> bool {
        !matches!(self, Self::Completed | Self::Errored)
    }

    /// Inbox category for this state, if it warrants attention.
    #[must_use]
    pub const fn inbox_category(self) -> Option<PriorityInboxCategory> {
        match self {
            Self::NeedsPermission => Some(PriorityInboxCategory::PermissionRequest),
            Self::WaitingForAnswer => Some(PriorityInboxCategory::Question),
            Self::Stalled | Self::Errored => Some(PriorityInboxCategory::Failure),
            Self::Completed => Some(PriorityInboxCategory::ReadyForReview),
            Self::Thinking | Self::RunningTool => None,
        }
    }
}

/// Five priority inbox categories, most urgent first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PriorityInboxCategory {
    PermissionRequest,
    Question,
    Failure,
    ReadyForReview,
    Informational,
}

impl PriorityInboxCategory {
    /// Urgency rank (0 = most urgent).
    #[must_use]
    pub const fn urgency_rank(self) -> u8 {
        match self {
            Self::PermissionRequest => 0,
            Self::Question => 1,
            Self::Failure => 2,
            Self::ReadyForReview => 3,
            Self::Informational => 4,
        }
    }
}

/// One inbox entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriorityInboxItem {
    pub item_id: String,
    pub session_id: String,
    pub category: PriorityInboxCategory,
    pub created_at_ms: u64,
}

/// Deterministic ranking: category urgency, then longest-waiting, then id.
pub fn rank_priority_inbox(items: &mut [PriorityInboxItem]) {
    items.sort_by(|a, b| {
        a.category
            .urgency_rank()
            .cmp(&b.category.urgency_rank())
            .then(a.created_at_ms.cmp(&b.created_at_ms))
            .then_with(|| a.item_id.cmp(&b.item_id))
    });
}

/// When a message queued by the user is delivered to a working session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueuedMessageDelivery {
    /// Inject at the next step boundary (between tool calls) of the active turn.
    #[default]
    DeliverOnNextStep,
    /// Hold until the session is idle.
    DeliverWhenIdle,
}

/// Whether a queued message may be delivered now. Messages never satisfy a
/// pending permission prompt or question; those require explicit UI answers.
#[must_use]
pub const fn should_deliver_queued_message(
    mode: QueuedMessageDelivery,
    state: SessionAttentionState,
    at_step_boundary: bool,
) -> bool {
    if state.needs_human() {
        return false;
    }
    if !state.is_turn_active() {
        return true;
    }
    matches!(mode, QueuedMessageDelivery::DeliverOnNextStep)
        && at_step_boundary
        && matches!(state, SessionAttentionState::Thinking | SessionAttentionState::RunningTool)
}

#[cfg(test)]
mod tests;
