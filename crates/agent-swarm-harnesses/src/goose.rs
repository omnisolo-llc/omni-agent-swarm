// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC and agent-swarm contributors.

//! Goose CLI driver (`HarnessKind::Goose`).
//!
//! Goose speaks the Agent Client Protocol (ACP) over stdio when launched as
//! `goose acp`, supporting persistent multi-turn sessions, streaming updates,
//! permission hooks, cooperative cancellation, and `session/load` resume.

use crate::acp::{AcpV1Config, AcpV1Driver};
use crate::driver::{AgentHarnessDriver, ImportedSession, LiveSession, SessionContext};
use agent_swarm_core::{HarnessCapabilities, HarnessKind, Result, SessionCapsule};
use async_trait::async_trait;

/// Configuration for [`GooseDriver`].
#[derive(Debug, Clone)]
pub struct GooseConfig {
    /// Underlying ACP v1 spawn configuration (defaults to `goose acp`).
    pub acp: AcpV1Config,
    /// Optional default `GOOSE_PROVIDER` injected when absent from session env.
    pub default_provider: Option<String>,
    /// Optional default `GOOSE_MODEL` injected when absent from session env/model.
    pub default_model: Option<String>,
}

impl Default for GooseConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl GooseConfig {
    /// Default Goose ACP configuration (`goose acp`).
    #[must_use]
    pub fn new() -> Self {
        Self { acp: AcpV1Config::new("goose", ["acp"]).with_name("goose"), default_provider: None, default_model: None }
    }

    /// Build from a custom [`AcpV1Config`] (e.g. an absolute binary path).
    #[must_use]
    pub fn from_acp(acp: AcpV1Config) -> Self {
        Self { acp, default_provider: None, default_model: None }
    }

    /// Set the default `GOOSE_PROVIDER` environment variable.
    #[must_use]
    pub fn with_provider(mut self, provider: impl Into<String>) -> Self {
        self.default_provider = Some(provider.into());
        self
    }

    /// Set the default `GOOSE_MODEL` environment variable.
    #[must_use]
    pub fn with_model(mut self, model: impl Into<String>) -> Self {
        self.default_model = Some(model.into());
        self
    }
}

/// First-class driver for the Goose CLI in ACP mode (`HarnessKind::Goose`).
#[derive(Debug, Clone)]
pub struct GooseDriver {
    inner: AcpV1Driver,
    default_provider: Option<String>,
    default_model: Option<String>,
}

impl Default for GooseDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl GooseDriver {
    /// `goose acp` resolved from the session `PATH`.
    #[must_use]
    pub fn new() -> Self {
        Self::with_goose_config(GooseConfig::new())
    }

    /// Default ACP command configuration (`goose acp`).
    #[must_use]
    pub fn default_config() -> AcpV1Config {
        GooseConfig::new().acp
    }

    /// Custom ACP command configuration (e.g. an absolute binary path or test agent).
    #[must_use]
    pub fn with_config(cfg: AcpV1Config) -> Self {
        Self::with_goose_config(GooseConfig::from_acp(cfg))
    }

    /// Full [`GooseConfig`] constructor.
    #[must_use]
    pub fn with_goose_config(cfg: GooseConfig) -> Self {
        Self {
            inner: AcpV1Driver::with_kind(cfg.acp, HarnessKind::Goose),
            default_provider: cfg.default_provider,
            default_model: cfg.default_model,
        }
    }

    /// Underlying ACP command configuration.
    #[must_use]
    pub fn config(&self) -> &AcpV1Config {
        self.inner.config()
    }

    /// Configured default `GOOSE_PROVIDER`, if any.
    #[must_use]
    pub fn default_provider(&self) -> Option<&str> {
        self.default_provider.as_deref()
    }

    /// Configured default `GOOSE_MODEL`, if any.
    #[must_use]
    pub fn default_model(&self) -> Option<&str> {
        self.default_model.as_deref()
    }

    fn enrich_context(&self, mut ctx: SessionContext) -> SessionContext {
        if let Some(provider) = &self.default_provider {
            ctx.env.entry("GOOSE_PROVIDER".to_owned()).or_insert_with(|| provider.clone());
            ctx.non_secret_env_keys.insert("GOOSE_PROVIDER".to_owned());
        }
        let effective_model = ctx.model.clone().or_else(|| self.default_model.clone());
        if let Some(model) = effective_model {
            ctx.env.entry("GOOSE_MODEL".to_owned()).or_insert(model);
            ctx.non_secret_env_keys.insert("GOOSE_MODEL".to_owned());
        }
        ctx
    }
}

#[async_trait]
impl AgentHarnessDriver for GooseDriver {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Goose
    }

    fn capabilities(&self) -> HarnessCapabilities {
        self.inner.capabilities()
    }

    fn session_read_roots(&self, ctx: &SessionContext) -> Vec<String> {
        self.inner.session_read_roots(ctx)
    }

    fn allows_sandboxed_shell(&self, ctx: &SessionContext) -> bool {
        self.inner.allows_sandboxed_shell(ctx)
    }

    async fn start_session(&self, ctx: SessionContext) -> Result<Box<dyn LiveSession>> {
        self.inner.start_session(self.enrich_context(ctx)).await
    }

    async fn resume_session(&self, ctx: SessionContext, native_handle: &str) -> Result<Box<dyn LiveSession>> {
        self.inner.resume_session(self.enrich_context(ctx), native_handle).await
    }

    async fn import_capsule(&self, ctx: SessionContext, capsule: &SessionCapsule) -> Result<ImportedSession> {
        self.inner.import_capsule(self.enrich_context(ctx), capsule).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_swarm_core::SessionId;

    #[test]
    fn defaults_to_goose_acp_and_enriches_env() {
        let d = GooseDriver::with_goose_config(GooseConfig::new().with_provider("openai").with_model("gpt-5"));
        assert_eq!(d.kind(), HarnessKind::Goose);
        assert_eq!(d.config().program, "goose");
        assert_eq!(d.config().args, ["acp"]);
        assert!(d.capabilities().streaming);
        assert!(d.capabilities().native_resume);
        assert!(d.capabilities().permission_requests);
        assert!(d.capabilities().cooperative_cancel);

        let ctx = d.enrich_context(SessionContext::new(SessionId::new("s-1"), "/tmp"));
        assert_eq!(ctx.env.get("GOOSE_PROVIDER").map(String::as_str), Some("openai"));
        assert_eq!(ctx.env.get("GOOSE_MODEL").map(String::as_str), Some("gpt-5"));
        assert!(ctx.non_secret_env_keys.contains("GOOSE_PROVIDER"));
        assert!(ctx.non_secret_env_keys.contains("GOOSE_MODEL"));
    }
}
