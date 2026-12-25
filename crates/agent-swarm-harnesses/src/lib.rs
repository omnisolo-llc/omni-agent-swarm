//! # agent-swarm-harnesses
//!
//! Drivers that launch **full CLI agents** (with their own workspace, skills
//! and MCP tools) rather than calling raw model SDKs:
//!
//! * [`acp::AcpV1Driver`] — generic Agent Client Protocol v1 (JSON-RPC 2.0 over stdio).
//! * [`codex::CodexDriver`] — Codex CLI (`codex exec --json` / `codex app-server`).
//! * [`claude::ClaudeCodeDriver`] — Claude Code CLI (`claude -p --output-format stream-json`), BYOK only.
//! * [`opencode::OpenCodeDriver`] — OpenCode CLI (ACP mode).
//! * [`custom::CustomCliDriver`] — configurable command template, plus a
//!   deterministic mock agent for tests.
//!
//! [`supervisor::SessionSupervisor`] wraps any [`LiveSession`] with a bounded
//! replay ring buffer, graceful cancellation and transcript tracking.

pub mod acp;
pub mod claude;
pub mod codex;
pub mod custom;
pub mod direct_api;
pub mod driver;
pub mod framing;
pub mod opencode;
pub mod process;
mod read_policy;
pub mod redact;
pub mod registry;
pub mod supervisor;

pub use acp::{AcpV1Config, AcpV1Driver};
pub use claude::{ClaudeCodeConfig, ClaudeCodeDriver};
pub use codex::{CodexConfig, CodexDriver};
pub use direct_api::cloudflare_ai_gateway::{
    self, CloudflareAiGatewayConfig, CloudflareGatewayEndpointMode, DEFAULT_CLOUDFLARE_AI_GATEWAY_BASE_URL,
    DEFAULT_CLOUDFLARE_FREE_MODEL, DEFAULT_CLOUDFLARE_GRAPHQL_URL, GatewayFailureClass, HEADER_CF_AIG_AUTHORIZATION,
    HEADER_CF_AIG_CACHE_KEY, HEADER_CF_AIG_CACHE_STATUS, HEADER_CF_AIG_CACHE_TTL, HEADER_CF_AIG_COLLECT_LOG,
    HEADER_CF_AIG_METADATA, HEADER_CF_AIG_SKIP_CACHE, META_CF_AIG_CACHE_KEY, META_CF_AIG_CACHE_TTL,
    META_CF_AIG_COLLECT_LOG, META_CF_AIG_SKIP_CACHE, PROVIDER_CLOUDFLARE_WORKERS_AI, PROVIDER_DIRECT_API,
};
pub use direct_api::{DirectApiConfig, DirectApiDriver, DirectApiWireApi};
pub use driver::{
    AgentHarnessDriver, AllowOncePolicy, AllowReadOnlyAndMcpPolicy, DEFAULT_ENVELOPE_BYTES, ImportedSession,
    LiveSession, PermissionHook, PermissionOption, PermissionRequest, SessionContext, TurnOutcome,
};
pub use framing::{
    DEFAULT_MAX_LINE_BYTES, DEFAULT_MAX_STDERR_LINE_BYTES, FramingError, read_bounded_json_line_into,
    read_bounded_line, read_bounded_line_into, read_bounded_lossy_line, write_bounded_line,
};
pub use opencode::OpenCodeDriver;
pub use process::{ChildIo, ManagedChild, ZombieReaperGuard};
pub use registry::HarnessRegistry;
pub use supervisor::{DEFAULT_REPLAY_CAPACITY, ReplaySubscription, SessionSupervisor, SupervisedEvent};
