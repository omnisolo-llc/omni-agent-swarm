//! `agent-swarmd` — agent-swarm control-plane daemon.

use agent_swarm_server::config::{DaemonConfig, default_state_dir};
use agent_swarm_server::{AppState, validate_bind};
use clap::Parser;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// agent-swarm control-plane daemon (HTTP/SSE).
#[derive(Debug, Parser)]
#[command(name = "agent-swarmd", version, about)]
struct Args {
    /// Address to bind (loopback by default).
    #[arg(long, default_value = "127.0.0.1:7878", env = "AGENT_SWARM_BIND")]
    bind: SocketAddr,
    /// Name of the environment variable holding the bearer token.
    #[arg(long, default_value = "AGENT_SWARM_TOKEN")]
    token_env: String,
    /// Allow binding non-loopback addresses (requires a token).
    #[arg(long)]
    allow_remote: bool,
    /// JSON configuration file.
    #[arg(long, env = "AGENT_SWARM_CONFIG")]
    config: Option<PathBuf>,
    /// State directory (overrides the config file).
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Maintenance interval in seconds.
    #[arg(long, default_value_t = 30)]
    maintenance_secs: u64,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let args = Args::parse();
    let token = match std::env::var(&args.token_env) {
        Ok(raw) if raw.is_empty() => None,
        Ok(raw) => {
            if !agent_swarm_server::is_valid_configured_token(&raw) {
                return Err(format!(
                    "{} must not be whitespace-only, padded with whitespace, or contain control characters",
                    args.token_env
                )
                .into());
            }
            Some(raw)
        }
        Err(std::env::VarError::NotPresent) => None,
        Err(e) => return Err(e.into()),
    };
    validate_bind(&args.bind, token.as_deref(), args.allow_remote)?;
    let admin_token = read_optional_token("AGENT_SWARM_ADMIN_TOKEN")?;
    let human_ui_token = read_optional_token("AGENT_SWARM_HUMAN_UI_TOKEN")?;
    let tenant_tokens = read_tenant_tokens("AGENT_SWARM_TENANT_TOKENS_JSON")?;
    if let Some(human) = &human_ui_token
        && (Some(human) == token.as_ref() || Some(human) == admin_token.as_ref() || tenant_tokens.contains_key(human))
    {
        return Err("the human UI token must be distinct from other bearer tokens".into());
    }
    if token.is_none() && admin_token.is_none() && human_ui_token.is_none() && tenant_tokens.is_empty() {
        tracing::warn!("no bearer token configured; serving unauthenticated on loopback only");
    }

    let mut cfg: DaemonConfig = match &args.config {
        Some(path) => serde_json::from_slice(&std::fs::read(path)?)?,
        None => DaemonConfig::default(),
    };
    if let Some(dir) = args.state_dir {
        cfg.state_dir = Some(dir);
    }
    if cfg.state_dir.is_none() {
        cfg.state_dir = Some(default_state_dir());
    }
    let orch = cfg.build().await?;

    #[cfg(unix)]
    if agent_swarm_sandbox::is_pid1_or_subreaper() {
        tokio::spawn(async {
            let Ok(mut sigchld) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::child()) else {
                return;
            };
            while sigchld.recv().await.is_some() {
                // Brief yield so direct children can claim exit status before orphan reaping.
                tokio::time::sleep(Duration::from_millis(50)).await;
                let tracked = agent_swarm_sandbox::tracked_child_pids();
                let reaped = agent_swarm_sandbox::reap_orphan_zombies(&tracked);
                if reaped > 0 {
                    tracing::debug!(reaped, "reaped orphan zombie children");
                }
            }
        });
    }

    let maint = Arc::clone(&orch);
    let interval = Duration::from_secs(args.maintenance_secs.max(1));
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tick.tick().await;
        loop {
            tick.tick().await;
            match maint.run_maintenance().await {
                Ok(r) => tracing::debug!(?r, "maintenance"),
                Err(e) => tracing::warn!(error = %maint.scrub_error(e), "maintenance failed"),
            }
            if agent_swarm_sandbox::is_pid1_or_subreaper() {
                let tracked = agent_swarm_sandbox::tracked_child_pids();
                let _ = agent_swarm_sandbox::reap_orphan_zombies(&tracked);
            }
        }
    });

    let allowed_hosts: Vec<String> = std::env::var("AGENT_SWARM_ALLOWED_HOSTS")
        .ok()
        .map(|raw| raw.split(',').map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()).collect())
        .unwrap_or_default();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let opts = agent_swarm_server::RouterOptions {
        admin_token: admin_token.map(Arc::from),
        human_ui_token: human_ui_token.map(Arc::from),
        tenant_tokens,
        allowed_hosts,
        allow_remote_hosts: args.allow_remote,
        require_explicit_admin_token: token.is_some(),
        shutdown: Some(shutdown_rx),
        ..Default::default()
    };
    let app = agent_swarm_server::router_with_options(
        AppState { orchestrator: Arc::clone(&orch), token: token.map(Arc::from) },
        opts,
    );
    let listener = tokio::net::TcpListener::bind(args.bind).await?;
    tracing::info!(addr = %listener.local_addr()?, "agent-swarmd listening");
    let (sig_tx, sig_rx) = tokio::sync::oneshot::channel::<()>();
    let mut serve_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = sig_rx.await;
            })
            .await;
    });
    tokio::select! {
        _ = &mut serve_handle => {}
        () = shutdown_signal() => {
            let _ = shutdown_tx.send(true);
            let _ = sig_tx.send(());
            if tokio::time::timeout(Duration::from_secs(10), &mut serve_handle).await.is_err() {
                tracing::warn!("HTTP server drain exceeded 10s; aborting remaining connections");
                serve_handle.abort();
            }
        }
    }
    let _ = shutdown_tx.send(true);
    tracing::info!("draining");
    orch.shutdown(Duration::from_secs(10)).await;
    Ok(())
}

fn read_optional_token(var: &str) -> Result<Option<String>, Box<dyn std::error::Error>> {
    match std::env::var(var) {
        Ok(raw) if raw.is_empty() => Ok(None),
        Ok(raw) => {
            if !agent_swarm_server::is_valid_configured_token(&raw) || raw.len() < 16 {
                return Err(
                    format!("{var} must be >= 16 characters with no whitespace padding or control chars").into()
                );
            }
            Ok(Some(raw))
        }
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn read_tenant_tokens(var: &str) -> Result<std::collections::HashMap<String, String>, Box<dyn std::error::Error>> {
    match std::env::var(var) {
        Ok(raw) if raw.trim().is_empty() => Ok(std::collections::HashMap::new()),
        Ok(raw) => {
            let map: std::collections::HashMap<String, String> = serde_json::from_str(&raw)?;
            let mut out = std::collections::HashMap::with_capacity(map.len());
            for (tok, tenant) in map {
                if !agent_swarm_server::is_valid_configured_token(&tok) || tok.len() < 16 {
                    return Err(format!("{var} contains an invalid tenant bearer token").into());
                }
                let trimmed = tenant.trim().to_owned();
                agent_swarm_core::validate_tenant_id(&trimmed)?;
                out.insert(tok, trimmed);
            }
            Ok(out)
        }
        Err(std::env::VarError::NotPresent) => Ok(std::collections::HashMap::new()),
        Err(e) => Err(e.into()),
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}
