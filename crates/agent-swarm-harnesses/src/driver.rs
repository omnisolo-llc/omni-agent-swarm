//! Harness driver and live session traits.

use crate::read_policy::{
    extract_request_paths, extract_web_search_paths, is_path_strictly_within_workdir, is_path_within_roots,
    is_web_fetch_tool, is_web_search_tool, normalize_root,
};
use crate::redact::{RedactedMcpList, extend_redactor};
use agent_swarm_core::{
    ExecutionProvenance, FenceToken, HarnessCapabilities, HarnessKind, IdentityWrapper, LossReport, PermissionMode,
    ProcessWrapper, RedactedMap, Result, SessionCapsule, SessionId, SwarmEventKind, Usage,
};
use agent_swarm_sandbox::LeakRedactor;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

/// Default byte budget for capsule prompt envelopes.
pub const DEFAULT_ENVELOPE_BYTES: usize = 64 * 1024;

/// One selectable answer to a permission request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionOption {
    /// Option id echoed back to the agent (e.g. `allow-once`).
    pub option_id: String,
    /// Option kind (`allow_once`, `allow_always`, `reject_once`, `reject_always`).
    pub kind: String,
    /// Human-readable label.
    pub name: String,
}

/// A tool permission request raised by an agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionRequest {
    /// Session raising the request.
    pub session_id: SessionId,
    /// Tool / action title.
    pub tool: String,
    /// Raw tool call payload.
    pub raw: serde_json::Value,
    /// Options offered by the agent.
    pub options: Vec<PermissionOption>,
}

/// Boxed future returned by [`PermissionHook::decide_async`].
pub type PermissionDecisionFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Option<String>> + Send + 'a>>;

/// Governance hook answering agent permission requests.
///
/// Synchronous policies implement [`Self::decide`]. Asynchronous HITL hooks
/// (such as [`crate::PermissionGateHook`], which suspends on a
/// `tokio::sync::oneshot` while waiting for human approval) override
/// [`Self::is_async`] (returning `true`) and [`Self::decide_async`], or
/// implement [`AsyncPermissionHook`] and wrap with [`AsyncPermissionHookAdapter`].
pub trait PermissionHook: Send + Sync + std::fmt::Debug {
    /// Return the chosen `option_id`, or `None` to cancel the request (sync path).
    fn decide(&self, request: &PermissionRequest) -> Option<String> {
        let _ = request;
        None
    }

    /// Returns `true` when [`Self::decide_async`] should be awaited directly on
    /// the async runtime rather than dispatching [`Self::decide`] onto a
    /// blocking thread pool.
    fn is_async(&self) -> bool {
        false
    }

    /// Async-capable governance decision. Defaults to resolving [`Self::decide`].
    fn decide_async<'a>(&'a self, request: &'a PermissionRequest) -> PermissionDecisionFuture<'a> {
        let decision = self.decide(request);
        Box::pin(async move { decision })
    }

    /// Optionally derive a session-scoped hook bound to `workdir` and
    /// `allowed_read_roots`. Returns `None` by default to keep the hook as-is.
    fn scope_to_session(&self, _workdir: &Path, _allowed_read_roots: &[PathBuf]) -> Option<Arc<dyn PermissionHook>> {
        None
    }
}

/// Ergonomic `#[async_trait]` companion for implementing async [`PermissionHook`]s.
#[async_trait]
pub trait AsyncPermissionHook: Send + Sync + std::fmt::Debug {
    /// Asynchronously return the chosen `option_id`, or `None` to cancel.
    async fn decide(&self, request: &PermissionRequest) -> Option<String>;

    /// Optionally derive a session-scoped hook bound to `workdir` and
    /// `allowed_read_roots`.
    fn scope_to_session(&self, _workdir: &Path, _allowed_read_roots: &[PathBuf]) -> Option<Arc<dyn PermissionHook>> {
        None
    }
}

/// Adapter exposing any [`AsyncPermissionHook`] as an async-native [`PermissionHook`].
#[derive(Debug, Clone)]
pub struct AsyncPermissionHookAdapter<T> {
    inner: T,
}

impl<T: AsyncPermissionHook> AsyncPermissionHookAdapter<T> {
    /// Wrap an [`AsyncPermissionHook`] for use in [`SessionContext::permission_hook`].
    pub fn new(inner: T) -> Self {
        Self { inner }
    }

    /// Borrow the wrapped async hook.
    pub fn inner(&self) -> &T {
        &self.inner
    }
}

impl<T: AsyncPermissionHook + 'static> PermissionHook for AsyncPermissionHookAdapter<T> {
    fn is_async(&self) -> bool {
        true
    }

    fn decide_async<'a>(&'a self, request: &'a PermissionRequest) -> PermissionDecisionFuture<'a> {
        self.inner.decide(request)
    }

    fn scope_to_session(&self, workdir: &Path, allowed_read_roots: &[PathBuf]) -> Option<Arc<dyn PermissionHook>> {
        self.inner.scope_to_session(workdir, allowed_read_roots)
    }
}

/// Closure-backed async [`PermissionHook`] adapter.
pub struct FnAsyncPermissionHook<F> {
    func: F,
}

impl<F> fmt::Debug for FnAsyncPermissionHook<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FnAsyncPermissionHook").finish_non_exhaustive()
    }
}

impl<F, Fut> PermissionHook for FnAsyncPermissionHook<F>
where
    F: Fn(PermissionRequest) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Option<String>> + Send + 'static,
{
    fn is_async(&self) -> bool {
        true
    }

    fn decide_async<'a>(&'a self, request: &'a PermissionRequest) -> PermissionDecisionFuture<'a> {
        let fut = (self.func)(request.clone());
        Box::pin(fut)
    }
}

/// Build an async [`PermissionHook`] directly from an async closure.
pub fn async_permission_hook<F, Fut>(func: F) -> Arc<dyn PermissionHook>
where
    F: Fn(PermissionRequest) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Option<String>> + Send + 'static,
{
    Arc::new(FnAsyncPermissionHook { func })
}

/// Default governance: grant each request exactly once (`allow_once`), never
/// `allow_always`; falls back to rejecting when no once-option exists.
#[derive(Debug, Clone, Copy, Default)]
pub struct AllowOncePolicy;

impl PermissionHook for AllowOncePolicy {
    fn decide(&self, request: &PermissionRequest) -> Option<String> {
        request
            .options
            .iter()
            .find(|o| o.kind == "allow_once")
            .or_else(|| request.options.iter().find(|o| o.kind == "reject_once"))
            .map(|o| o.option_id.clone())
    }
}

/// Fail-closed governance permitting only read-only ACP operations (`read`,
/// `search`, `fetch`, `think`) contained within allowed filesystem roots and
/// MCP tools belonging to configured servers. Mutating or execution tools
/// (`execute`, `shell`, `edit`, `write`, `delete`, `move`, `patch`, `remove`),
/// unrecognized tools, and local reads outside allowed roots are rejected.
#[derive(Debug, Clone, Default)]
pub struct AllowReadOnlyAndMcpPolicy {
    mcp_servers: BTreeSet<String>,
    workdir: Option<PathBuf>,
    allowed_read_roots: Vec<PathBuf>,
    allow_workdir_writes: bool,
}

impl AllowReadOnlyAndMcpPolicy {
    /// Construct a policy allowing registered MCP servers and non-local
    /// read-only operations. Local filesystem reads fail closed until scoped
    /// via [`Self::with_workdir`], [`Self::with_allowed_read_roots`], or
    /// [`PermissionHook::scope_to_session`].
    pub fn new<I, S>(mcp_servers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let normalized =
            mcp_servers.into_iter().map(|s| s.into().trim().to_ascii_lowercase()).filter(|s| !s.is_empty()).collect();
        Self { mcp_servers: normalized, workdir: None, allowed_read_roots: Vec::new(), allow_workdir_writes: false }
    }

    /// Enable or disable file writes/edits/patches/deletes strictly contained inside
    /// the session's own isolated `workdir` (never `allowed_read_roots`).
    #[must_use]
    pub fn with_workdir_writes(mut self, allow: bool) -> Self {
        self.allow_workdir_writes = allow;
        self
    }

    /// Bind the session working directory (used both to resolve relative paths
    /// and as an allowed read root).
    #[must_use]
    pub fn with_workdir(mut self, workdir: impl Into<PathBuf>) -> Self {
        let wd = workdir.into();
        if let Some(norm) = normalize_root(&wd, None) {
            self.workdir = Some(norm.clone());
            if !self.allowed_read_roots.contains(&norm) {
                self.allowed_read_roots.push(norm);
            }
        }
        self
    }

    /// Add additional allowed read-only root directories.
    #[must_use]
    pub fn with_allowed_read_roots<I, P>(mut self, roots: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: Into<PathBuf>,
    {
        let wd = self.workdir.as_deref();
        for root in roots {
            let path = root.into();
            if let Some(norm) = normalize_root(&path, wd)
                && !self.allowed_read_roots.contains(&norm)
            {
                self.allowed_read_roots.push(norm);
            }
        }
        self
    }

    /// Bind `workdir` plus extra `allowed_read_roots` for a concrete session.
    #[must_use]
    pub fn with_session_roots(self, workdir: impl Into<PathBuf>, extra_roots: &[PathBuf]) -> Self {
        self.with_workdir(workdir).with_allowed_read_roots(extra_roots.iter().cloned())
    }

    /// Returns `true` if `request` represents an allowed read-only or registered-MCP operation.
    #[must_use]
    pub fn is_allowed(&self, request: &PermissionRequest) -> bool {
        let kind = request.raw.get("kind").and_then(serde_json::Value::as_str).map(|s| s.trim().to_ascii_lowercase());
        if matches!(kind.as_deref(), Some("shell" | "bash" | "terminal" | "command")) {
            return false;
        }
        let structured_write_tool = structured_write_tool_name(&request.raw);
        let is_file_mutation_kind =
            matches!(kind.as_deref(), Some("edit" | "write" | "delete" | "move" | "patch" | "remove"))
                || (matches!(kind.as_deref(), None | Some("other")) && structured_write_tool.is_some());
        if is_file_mutation_kind && !self.allow_workdir_writes {
            return false;
        }

        let candidates: Vec<&str> = [
            Some(request.tool.as_str()),
            request.raw.get("title").and_then(serde_json::Value::as_str),
            request.raw.get("name").and_then(serde_json::Value::as_str),
            request.raw.get("toolName").and_then(serde_json::Value::as_str),
        ]
        .into_iter()
        .flatten()
        .collect();

        let structured_tool_ids: Vec<&str> = [
            request.raw.get("name").and_then(serde_json::Value::as_str),
            request.raw.get("toolName").and_then(serde_json::Value::as_str),
            request.raw.get("serverName").and_then(serde_json::Value::as_str),
        ]
        .into_iter()
        .flatten()
        .collect();

        let raw_title = request.raw.get("title").and_then(serde_json::Value::as_str);
        let title_for_web_check = raw_title.unwrap_or(&request.tool);
        let is_web_search =
            kind.as_deref() == Some("search") && is_web_search_tool(Some("search"), title_for_web_check, &request.raw);
        let is_web_fetch = is_web_fetch_tool(kind.as_deref(), &request.tool, raw_title, &request.raw);

        // Fail closed before any allow decision if any checked candidate contains
        // shell metacharacters or explicit execution/mutation tool tokens. When
        // `kind == "search"` is a verified external web search:
        // - inspect `structured_tool_ids` (`name`, `toolName`, `serverName`) with the
        //   full token + pipe check;
        // - inspect free-form query text (`request.tool`, `title`) for shell-injection
        //   metacharacters (`;`, `` ` ``, `$(`, `&&`, newlines) and shell/exec
        //   tools (`bash`, `sh`, `curl`, etc.), while permitting normal prose
        //   search words ("move", "write", "edit", "delete") and single `|`.
        let allow_query_angle_chars = matches!(kind.as_deref(), Some("search" | "fetch"));
        if is_file_mutation_kind {
            // For workdir-scoped file mutations, still block ALL shell metacharacters
            // and ALL shell/exec/privilege tokens (`bash`, `sh`, `run_command`, `rm`, `mv`, `chmod`, `chown`).
            if candidates.iter().any(|c| contains_unsafe_shell_or_exec_for_write(c)) {
                return false;
            }
            let Some(ref wd) = self.workdir else {
                return false;
            };
            let effective_write_kind =
                if matches!(kind.as_deref(), Some("edit" | "write" | "delete" | "move" | "patch" | "remove")) {
                    kind.as_deref()
                } else {
                    Some("write")
                };
            let extracted = extract_request_paths(effective_write_kind, &request.tool, &request.raw);
            if extracted.malformed || extracted.paths.is_empty() {
                return false;
            }
            let forbid_root_itself = matches!(kind.as_deref(), Some("delete" | "remove" | "move"))
                || matches!(structured_write_tool.as_deref(), Some("delete_file" | "delete" | "remove" | "move"));
            return extracted.paths.iter().all(|p| is_path_strictly_within_workdir(p, wd, forbid_root_itself));
        }
        if is_web_search {
            if structured_tool_ids.iter().any(|c| contains_unsafe_shell_or_exec_token(c, true))
                || [Some(request.tool.as_str()), request.raw.get("title").and_then(serde_json::Value::as_str)]
                    .into_iter()
                    .flatten()
                    .any(|s| contains_unsafe_web_query_injection(s) || has_matching_token(s, is_web_query_exec_token))
            {
                return false;
            }
        } else if is_web_fetch {
            if structured_tool_ids.iter().any(|c| contains_unsafe_shell_or_exec_token(c, true))
                || [Some(request.tool.as_str()), request.raw.get("title").and_then(serde_json::Value::as_str)]
                    .into_iter()
                    .flatten()
                    .any(contains_unsafe_web_fetch_title)
            {
                return false;
            }
        } else if candidates.iter().any(|c| contains_unsafe_shell_or_exec_token(c, allow_query_angle_chars)) {
            return false;
        }

        // Some ACP runtimes dispatch configured MCP tools through an explicit
        // `call_mcp_tool` wrapper with `kind: "execute"` and structured server/tool
        // fields in `rawInput`/`args`. Check that tightly scoped wrapper BEFORE
        // rejecting general `kind == "execute"`.
        if self.matches_explicit_call_mcp_tool(&request.raw, kind.as_deref()) {
            return true;
        }

        if matches!(kind.as_deref(), Some("execute")) {
            return false;
        }

        if self.matches_configured_mcp(&request.raw, &structured_tool_ids) {
            return true;
        }

        if is_web_fetch {
            return true;
        }

        match kind.as_deref() {
            Some("read") => {
                let extracted = extract_request_paths(Some("read"), &request.tool, &request.raw);
                if extracted.malformed || extracted.paths.is_empty() {
                    return false;
                }
                extracted
                    .paths
                    .iter()
                    .all(|p| is_path_within_roots(p, self.workdir.as_deref(), &self.allowed_read_roots))
            }
            Some("search") => {
                if is_web_search {
                    let extracted = extract_web_search_paths(&request.tool, &request.raw);
                    if extracted.malformed {
                        return false;
                    }
                    return extracted
                        .paths
                        .iter()
                        .all(|p| is_path_within_roots(p, self.workdir.as_deref(), &self.allowed_read_roots));
                }
                let extracted = extract_request_paths(Some("search"), &request.tool, &request.raw);
                if extracted.malformed || extracted.paths.is_empty() {
                    return false;
                }
                extracted
                    .paths
                    .iter()
                    .all(|p| is_path_within_roots(p, self.workdir.as_deref(), &self.allowed_read_roots))
            }
            Some("think") => {
                let extracted = extract_request_paths(kind.as_deref(), &request.tool, &request.raw);
                if extracted.malformed {
                    return false;
                }
                extracted
                    .paths
                    .iter()
                    .all(|p| is_path_within_roots(p, self.workdir.as_deref(), &self.allowed_read_roots))
            }
            Some("fetch") => false,
            _ => false,
        }
    }

    fn matches_explicit_call_mcp_tool(&self, raw: &serde_json::Value, kind: Option<&str>) -> bool {
        if self.mcp_servers.is_empty() {
            return false;
        }
        if !matches!(kind, None | Some("other" | "execute" | "read" | "search" | "fetch" | "think")) {
            return false;
        }
        let Some(name) = raw.get("name").and_then(serde_json::Value::as_str) else {
            return false;
        };
        if name != "call_mcp_tool" {
            return false;
        }
        if let Some(tool_name) = raw.get("toolName")
            && tool_name.as_str() != Some("call_mcp_tool")
        {
            return false;
        }

        let Ok((ri_server, ri_tool)) = extract_call_mcp_pair(raw.get("rawInput")) else {
            return false;
        };
        let Ok((ag_server, ag_tool)) = extract_call_mcp_pair(raw.get("args")) else {
            return false;
        };

        let server = match (ri_server, ag_server) {
            (Some(a), Some(b)) => {
                if !a.trim().eq_ignore_ascii_case(b.trim()) {
                    return false;
                }
                a
            }
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => return false,
        };
        let tool = match (ri_tool, ag_tool) {
            (Some(a), Some(b)) => {
                if a != b {
                    return false;
                }
                a
            }
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => return false,
        };

        self.mcp_servers.contains(&server.trim().to_ascii_lowercase()) && is_valid_mcp_tool_name(tool)
    }

    fn matches_configured_mcp(&self, raw: &serde_json::Value, candidates: &[&str]) -> bool {
        if self.mcp_servers.is_empty() {
            return false;
        }
        let kind = raw.get("kind").and_then(serde_json::Value::as_str).map(|s| s.trim().to_ascii_lowercase());
        let allows_server_name_match = matches!(kind.as_deref(), None | Some("other" | "mcp"));
        if allows_server_name_match
            && let Some(server) = raw.get("serverName").and_then(serde_json::Value::as_str)
            && self.mcp_servers.contains(&server.trim().to_ascii_lowercase())
        {
            return true;
        }
        for candidate in candidates {
            let trimmed = candidate.trim();
            let Some(after_prefix) = trimmed.strip_prefix("mcp__") else {
                continue;
            };
            let Some((server, tool)) = after_prefix.split_once("__") else {
                continue;
            };
            if self.mcp_servers.contains(&server.to_ascii_lowercase()) && is_valid_mcp_tool_name(tool) {
                return true;
            }
        }
        let structured_name = match (raw.get("name"), raw.get("toolName")) {
            (Some(a), Some(b)) => match (a.as_str(), b.as_str()) {
                (Some(a), Some(b)) if a.eq_ignore_ascii_case(b) => Some(a),
                _ => None,
            },
            (Some(a), None) => a.as_str(),
            (None, Some(b)) => b.as_str(),
            (None, None) => None,
        };
        if let Some(candidate) = structured_name {
            let lower = candidate.trim().to_ascii_lowercase();
            for server in &self.mcp_servers {
                let prefix = format!("mcp_{server}_");
                if let Some(tool) = lower.strip_prefix(&prefix)
                    && is_valid_mcp_tool_name(tool)
                {
                    return true;
                }
            }
        }
        false
    }
}

fn is_valid_mcp_tool_name(tool: &str) -> bool {
    !tool.is_empty() && tool.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn extract_call_mcp_pair(input: Option<&serde_json::Value>) -> std::result::Result<(Option<&str>, Option<&str>), ()> {
    let Some(val) = input else {
        return Ok((None, None));
    };
    if val.is_null() {
        return Ok((None, None));
    }
    let Some(map) = val.as_object() else {
        return Err(());
    };

    let server_pascal = match map.get("ServerName") {
        Some(v) => Some(v.as_str().ok_or(())?),
        None => None,
    };
    let server_camel = match map.get("serverName") {
        Some(v) => Some(v.as_str().ok_or(())?),
        None => None,
    };
    let server = match (server_pascal, server_camel) {
        (Some(a), Some(b)) => {
            if !a.trim().eq_ignore_ascii_case(b.trim()) {
                return Err(());
            }
            Some(a)
        }
        (a, b) => a.or(b),
    };

    let tool_pascal = match map.get("ToolName") {
        Some(v) => Some(v.as_str().ok_or(())?),
        None => None,
    };
    let tool_camel = match map.get("toolName") {
        Some(v) => Some(v.as_str().ok_or(())?),
        None => None,
    };
    let tool = match (tool_pascal, tool_camel) {
        (Some(a), Some(b)) => {
            if a != b {
                return Err(());
            }
            Some(a)
        }
        (a, b) => a.or(b),
    };

    Ok((server, tool))
}

fn contains_unsafe_shell_or_exec_token(raw: &str, allow_query_angle_chars: bool) -> bool {
    if raw.contains(['|', ';', '`', '\n', '\r']) || raw.contains("$(") || raw.contains("&&") {
        return true;
    }
    if !allow_query_angle_chars && raw.contains(['&', '>', '<']) {
        return true;
    }
    has_matching_token(raw, is_explicit_unsafe_tool_token)
}

fn contains_unsafe_shell_or_exec_for_write(raw: &str) -> bool {
    if raw.contains(['|', ';', '`', '\n', '\r', '&', '>', '<']) || raw.contains("$(") || raw.contains("&&") {
        return true;
    }
    has_matching_token(raw, |tok| is_explicit_exec_tool_token(tok) || matches!(tok, "rm" | "mv" | "chmod" | "chown"))
}

fn contains_unsafe_web_query_injection(raw: &str) -> bool {
    raw.contains([';', '`', '\n', '\r', '\0']) || raw.contains("$(") || raw.contains("&&") || raw.contains("||")
}

fn is_web_query_exec_token(tok: &str) -> bool {
    matches!(
        tok,
        "bash"
            | "zsh"
            | "fish"
            | "dash"
            | "ksh"
            | "csh"
            | "tcsh"
            | "powershell"
            | "pwsh"
            | "run_command"
            | "execute_command"
            | "command_execution"
            | "curl"
            | "wget"
            | "busybox"
            | "socat"
            | "netcat"
            | "xargs"
    )
}

fn structured_write_tool_name(raw: &serde_json::Value) -> Option<String> {
    let candidate = match (raw.get("name"), raw.get("toolName")) {
        (Some(a), Some(b)) => match (a.as_str(), b.as_str()) {
            (Some(a), Some(b)) if a.trim().eq_ignore_ascii_case(b.trim()) => a.trim().to_ascii_lowercase(),
            _ => return None,
        },
        (Some(a), None) => a.as_str()?.trim().to_ascii_lowercase(),
        (None, Some(b)) => b.as_str()?.trim().to_ascii_lowercase(),
        (None, None) => return None,
    };
    matches!(
        candidate.as_str(),
        "write_file"
            | "write_to_file"
            | "edit_file"
            | "replace_file_content"
            | "multi_replace_file_content"
            | "delete_file"
            | "apply_patch"
            | "patch"
            | "create_file"
    )
    .then_some(candidate)
}

fn contains_unsafe_web_fetch_title(raw: &str) -> bool {
    if contains_unsafe_web_query_injection(raw) || raw.contains(['|', '<', '>']) || raw.chars().any(char::is_control) {
        return true;
    }
    raw.split_whitespace().any(|word| {
        let cleaned = word.trim_matches(|c| matches!(c, '"' | '\'' | '`' | '(' | ')' | ',' | ';'));
        let lower = cleaned.to_ascii_lowercase();
        if lower.starts_with("http://") || lower.starts_with("https://") {
            return !agent_swarm_core::validate_web_fetch_url(cleaned);
        }
        if let Some((head, rest)) = cleaned.split_once(':') {
            let rest_lower = rest.to_ascii_lowercase();
            if rest_lower.starts_with("http://") || rest_lower.starts_with("https://") {
                return has_matching_token(head, is_explicit_exec_tool_token)
                    || !agent_swarm_core::validate_web_fetch_url(rest);
            }
        }
        has_matching_token(cleaned, is_explicit_exec_tool_token)
    })
}

fn has_matching_token(raw: &str, pred: fn(&str) -> bool) -> bool {
    raw.split(|c: char| c.is_whitespace() || matches!(c, ':' | '(' | ')' | '/' | ',' | '='))
        .map(str::trim)
        .filter(|tok| !tok.is_empty())
        .any(|tok| pred(&tok.to_ascii_lowercase()))
}

fn is_explicit_exec_tool_token(token: &str) -> bool {
    matches!(
        token,
        "bash"
            | "sh"
            | "zsh"
            | "ksh"
            | "dash"
            | "fish"
            | "shell"
            | "terminal"
            | "cmd"
            | "powershell"
            | "pwsh"
            | "execute"
            | "exec"
            | "execute_command"
            | "run_command"
            | "command_execution"
            | "curl"
            | "wget"
            | "python"
            | "python3"
            | "node"
            | "perl"
            | "ruby"
            | "env"
            | "xargs"
            | "busybox"
            | "ash"
            | "socat"
            | "ssh"
            | "nc"
            | "tee"
            | "ln"
            | "dd"
    )
}

fn is_explicit_unsafe_tool_token(token: &str) -> bool {
    is_explicit_exec_tool_token(token)
        || matches!(
            token,
            "write"
                | "write_file"
                | "write_to_file"
                | "edit"
                | "edit_file"
                | "replace_file_content"
                | "multi_replace_file_content"
                | "patch"
                | "apply_patch"
                | "delete"
                | "delete_file"
                | "remove"
                | "move"
                | "rm"
                | "mv"
                | "chmod"
                | "chown"
        )
}

impl PermissionHook for AllowReadOnlyAndMcpPolicy {
    fn decide(&self, request: &PermissionRequest) -> Option<String> {
        let preferred_kinds: &[&str] = if self.is_allowed(request) {
            &["allow_once", "reject_once", "reject_always"]
        } else {
            &["reject_once", "reject_always"]
        };
        for kind in preferred_kinds {
            if let Some(opt) = request.options.iter().find(|o| o.kind == *kind) {
                return Some(opt.option_id.clone());
            }
        }
        None
    }

    fn scope_to_session(&self, workdir: &Path, allowed_read_roots: &[PathBuf]) -> Option<Arc<dyn PermissionHook>> {
        Some(Arc::new(self.clone().with_session_roots(workdir, allowed_read_roots)))
    }
}

/// Everything a driver needs to launch a session inside a sandbox.
#[derive(Clone)]
pub struct SessionContext {
    /// Logical session id assigned by the orchestrator.
    pub session_id: SessionId,
    /// Working directory as seen by the agent.
    pub workdir: PathBuf,
    /// Agent environment (merged on top of the sandbox baseline by the wrapper).
    pub env: BTreeMap<String, String>,
    /// Keys within [`Self::env`] explicitly marked as non-secret configuration
    /// variables (for example `AuthSlot.config_env` profile paths) so
    /// [`Self::effective_redactor`] does not treat their values as exact secrets.
    /// Default token patterns (API keys, Bearer tokens, PEM blocks) still apply.
    pub non_secret_env_keys: BTreeSet<String>,
    /// Optional model override.
    pub model: Option<String>,
    /// Sandbox-aware process wrapper (adds `bwrap` / `docker exec` / env baseline).
    pub wrapper: Arc<dyn ProcessWrapper>,
    /// Governance hook for permission requests.
    pub permission_hook: Arc<dyn PermissionHook>,
    /// MCP server descriptors forwarded to agents that accept them.
    pub mcp_servers: Vec<serde_json::Value>,
    /// Additional workspace directories passed to ACP `session/new`/`session/load`.
    pub additional_dirs: Vec<String>,
    /// Governance permission mode configured for the runtime (e.g. `ReadOnlyAndMcp`).
    pub permission_mode: PermissionMode,
    /// Outbound leak redactor seeded by the orchestrator (plus harness-local secrets).
    pub redactor: Option<LeakRedactor>,
    /// Non-secret caller metadata forwarded from `TaskRequest::metadata`
    /// (for example `system_prompt`, `user_prompt`, `reasoning_effort`, `json_schema`).
    pub metadata: BTreeMap<String, String>,
}

impl fmt::Debug for SessionContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionContext")
            .field("session_id", &self.session_id)
            .field("workdir", &self.workdir)
            .field("env", &RedactedMap(&self.env))
            .field("model", &self.model)
            .field("wrapper", &self.wrapper)
            .field("permission_hook", &self.permission_hook)
            .field("permission_mode", &self.permission_mode)
            .field("mcp_servers", &RedactedMcpList(&self.mcp_servers))
            .field("additional_dirs", &self.additional_dirs)
            .field("has_redactor", &self.redactor.is_some())
            .field("metadata_keys", &self.metadata.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl SessionContext {
    /// Minimal context with identity wrapping and `allow_once` governance.
    pub fn new(session_id: SessionId, workdir: impl Into<PathBuf>) -> Self {
        Self {
            session_id,
            workdir: workdir.into(),
            env: BTreeMap::new(),
            non_secret_env_keys: BTreeSet::new(),
            model: None,
            wrapper: Arc::new(IdentityWrapper),
            permission_hook: Arc::new(AllowOncePolicy),
            permission_mode: PermissionMode::AllowOnce,
            mcp_servers: Vec::new(),
            additional_dirs: Vec::new(),
            redactor: None,
            metadata: BTreeMap::new(),
        }
    }

    /// Attach non-secret caller metadata (e.g. `system_prompt`, `reasoning_effort`, `json_schema`).
    #[must_use]
    pub fn with_metadata(mut self, metadata: BTreeMap<String, String>) -> Self {
        self.metadata = metadata;
        self
    }

    /// Set the governance permission mode forwarded to harness drivers.
    #[must_use]
    pub fn with_permission_mode(mut self, mode: PermissionMode) -> Self {
        self.permission_mode = mode;
        self
    }

    /// Set additional directories passed to ACP sessions.
    #[must_use]
    pub fn with_additional_dirs(mut self, dirs: Vec<String>) -> Self {
        self.additional_dirs = dirs;
        self
    }

    /// Set the wrapper.
    #[must_use]
    pub fn with_wrapper(mut self, wrapper: Arc<dyn ProcessWrapper>) -> Self {
        self.wrapper = wrapper;
        self
    }

    /// Add one environment variable.
    #[must_use]
    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }

    /// Attach a base leak redactor (e.g. seeded with all auth-pool credentials).
    #[must_use]
    pub fn with_redactor(mut self, redactor: LeakRedactor) -> Self {
        self.redactor = Some(redactor);
        self
    }

    /// Build the effective leak redactor covering any attached base redactor,
    /// `extra_env`, secret entries of `self.env` (excluding `non_secret_env_keys`),
    /// `self.mcp_servers`, and default token patterns.
    pub fn effective_redactor(&self, extra_env: Option<&BTreeMap<String, String>>) -> LeakRedactor {
        let base = self.redactor.clone().unwrap_or_default();
        if self.non_secret_env_keys.is_empty() {
            extend_redactor(&base, extra_env.into_iter().chain(std::iter::once(&self.env)), &self.mcp_servers)
        } else {
            let secret_env: BTreeMap<String, String> = self
                .env
                .iter()
                .filter(|(k, _)| {
                    if !self.non_secret_env_keys.contains(k.as_str()) {
                        return true;
                    }
                    let upper = k.to_ascii_uppercase();
                    agent_swarm_sandbox::DEFAULT_AI_SECRET_ENV_KEYS.contains(&k.as_str())
                        || ["SECRET", "TOKEN", "PASSWORD", "PASSWD", "CREDENTIAL", "API_KEY", "PRIVATE_KEY"]
                            .iter()
                            .any(|pat| upper.contains(pat))
                })
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            extend_redactor(&base, extra_env.into_iter().chain(std::iter::once(&secret_env)), &self.mcp_servers)
        }
    }
}

/// Result of one prompt turn.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TurnOutcome {
    /// Final assistant text for the turn.
    pub text: String,
    /// Stop reason (`end_turn`, `cancelled`, `max_tokens`, ...).
    pub stop_reason: String,
    /// Usage for the turn.
    pub usage: Usage,
    /// Total distinct tool calls observed during the turn.
    #[serde(default)]
    pub tool_calls_count: u32,
    /// Redacted, deduplicated tool names observed during the turn (capped at 64).
    #[serde(default)]
    pub tool_names: Vec<String>,
    /// Distinct web-search tool invocations observed during the turn.
    #[serde(default)]
    pub web_searches_count: u32,
    /// Optional routing / gateway provenance (provider used, cache hit, fallback reason).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<ExecutionProvenance>,
}

/// A live agent session (one agent process / protocol session).
#[async_trait]
pub trait LiveSession: Send + Sync {
    /// Logical session id.
    fn session_id(&self) -> &SessionId;
    /// Harness kind.
    fn kind(&self) -> HarnessKind;
    /// Harness-native resume handle (ACP session id, `--resume` id, thread id).
    fn native_handle(&self) -> Option<String>;
    /// Subscribe to optional status hints from this session's managed process.
    /// These observations cannot grant permissions or settle dispatches.
    fn subscribe_attention(&self) -> Option<tokio::sync::watch::Receiver<Option<crate::AttentionUpdate>>> {
        None
    }
    /// Process-exit evidence supplied by the OS, independent of child-generated status messages.
    fn subscribe_exit(&self) -> Option<tokio::sync::watch::Receiver<Option<agent_swarm_core::LivenessProof>>> {
        None
    }
    /// Run one prompt turn to completion, streaming events via [`LiveSession::events`].
    ///
    /// If the token returned by [`LiveSession::cancel_token`] fires during the
    /// turn, drivers send a cooperative cancel (e.g. `session/cancel`), then
    /// escalate to `SIGTERM` and finally `SIGKILL` of the process group, and
    /// return [`agent_swarm_core::SwarmError::Cancelled`].
    async fn prompt(&mut self, text: &str) -> Result<TurnOutcome>;
    /// Token governing the current/next turn. Drivers replace it with a fresh
    /// token after a cancelled turn, so callers fetch it right before prompting.
    fn cancel_token(&self) -> CancellationToken;
    /// Request cancellation of the in-flight turn.
    async fn cancel(&self) -> Result<()> {
        self.cancel_token().cancel();
        Ok(())
    }
    /// Subscribe to streaming events emitted by the session.
    fn events(&self) -> broadcast::Receiver<SwarmEventKind>;
    /// Export a portable capsule (native handle + whatever history the driver tracks).
    async fn export_capsule(&self) -> Result<SessionCapsule> {
        let mut capsule = SessionCapsule::new(self.session_id().clone(), self.kind(), FenceToken::ZERO);
        capsule.native_handle = self.native_handle();
        Ok(capsule)
    }
    /// Whether the underlying agent process is still alive.
    fn is_alive(&mut self) -> bool;
    /// Gracefully close the session and reap the process group.
    async fn close(self: Box<Self>) -> Result<()>;
}

/// A session produced by importing a capsule.
pub struct ImportedSession {
    /// The new live session.
    pub session: Box<dyn LiveSession>,
    /// What was preserved / lost.
    pub report: LossReport,
    /// Envelope to prepend to the first prompt (prompt-envelope imports).
    pub preamble: Option<String>,
}

impl std::fmt::Debug for ImportedSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportedSession")
            .field("session_id", self.session.session_id())
            .field("report", &self.report)
            .field("preamble_bytes", &self.preamble.as_ref().map(String::len))
            .finish()
    }
}

/// A driver able to start, resume and import sessions for one harness kind.
#[async_trait]
pub trait AgentHarnessDriver: Send + Sync {
    /// Harness kind served by this driver.
    fn kind(&self) -> HarnessKind;
    /// Static capabilities.
    fn capabilities(&self) -> HarnessCapabilities;
    /// Resolve effective additional read-only roots configured for `ctx` (e.g.
    /// `ctx.additional_dirs` plus driver-level `additional_dirs` and expanded
    /// `allowed_read_subpaths`) so runtime permission instructions accurately
    /// reflect what the driver allows.
    fn session_read_roots(&self, ctx: &SessionContext) -> Vec<String> {
        ctx.additional_dirs.clone()
    }
    /// Whether this driver enforces restricted permission modes via an OS-level
    /// filesystem sandbox (allowing sandboxed shell commands within `workdir`,
    /// e.g. Codex `--sandbox read-only` / `workspace-write`) rather than per-tool
    /// ACP hooks that reject all shell commands.
    fn allows_sandboxed_shell(&self, _ctx: &SessionContext) -> bool {
        false
    }
    /// Launch a brand-new session.
    async fn start_session(&self, ctx: SessionContext) -> Result<Box<dyn LiveSession>>;
    /// Resume a native session by handle.
    async fn resume_session(&self, ctx: SessionContext, native_handle: &str) -> Result<Box<dyn LiveSession>>;
    /// Import a capsule: native resume when lossless, otherwise a prompt envelope.
    async fn import_capsule(&self, ctx: SessionContext, capsule: &SessionCapsule) -> Result<ImportedSession> {
        let caps = self.capabilities();
        let (report, envelope) = capsule.plan_import(&self.kind(), caps.native_resume, DEFAULT_ENVELOPE_BYTES);
        match (&report.mode, &capsule.native_handle) {
            (agent_swarm_core::ImportMode::NativeResume, Some(handle)) => {
                let session = self.resume_session(ctx, handle).await?;
                Ok(ImportedSession { session, report, preamble: None })
            }
            _ => {
                let session = self.start_session(ctx).await?;
                Ok(ImportedSession { session, report, preamble: envelope })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allow_once_prefers_once_options() {
        let req = PermissionRequest {
            session_id: "s".into(),
            tool: "shell".into(),
            raw: serde_json::Value::Null,
            options: vec![
                PermissionOption { option_id: "a".into(), kind: "allow_always".into(), name: "Always".into() },
                PermissionOption { option_id: "o".into(), kind: "allow_once".into(), name: "Once".into() },
                PermissionOption { option_id: "r".into(), kind: "reject_once".into(), name: "No".into() },
            ],
        };
        assert_eq!(AllowOncePolicy.decide(&req).as_deref(), Some("o"));
        let only_always = PermissionRequest { options: req.options[..1].to_vec(), ..req };
        assert_eq!(AllowOncePolicy.decide(&only_always), None);
    }
}
