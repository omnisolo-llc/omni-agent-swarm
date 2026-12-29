//! # agent-swarm-sandbox
//!
//! * [`SandboxProvider`] — async provider trait (`create`, `exec`,
//!   `reset_slot`, `pause`, `resume`, `destroy`, `reap_orphans`).
//! * [`TierPolicy`] — fail-closed isolation tier enforcement (multi-tenant
//!   work requires `>= Container`).
//! * [`local::LocalProcessProvider`] — scrubbed-env local processes with
//!   isolated `0700` `HOME`/`TMPDIR`/`XDG_*`, optional bubblewrap wrapping.
//! * [`docker::DockerProvider`] — hardened OCI containers via the container CLI.
//! * [`microvm::MicroVmProvider`] / [`k8s::K8sAgentSandboxProvider`] —
//!   pluggable microVM and Kubernetes agent-sandbox adapters.
//! * [`proxy::SentinelProxy`] — JIT surrogate-token swapping egress proxy.
//! * [`redact::StreamingLeakRedactor`] — exact-secret + token-pattern redaction.

pub mod cedar_guard;
pub mod docker;
pub mod env_guard;
pub(crate) mod http_client;
pub mod k8s;
pub mod local;
pub mod microvm;
pub mod process_utils;
pub mod provider;
pub mod proxy;
pub mod redact;

pub use cedar_guard::{
    AgentGuardScope, DEFAULT_DENIED_PATHS, SandboxCedarGuard, check_scoped_egress, check_scoped_secret,
    check_task_delegation_metadata,
};
pub use docker::{DockerConfig, DockerProvider, DockerResetMode, DockerTransport, exec_docker_stdio};
pub use env_guard::{
    DEFAULT_AI_SECRET_ENV_KEYS, EnvPolicy, PROTECTED_KEYS, is_forbidden_env_key, is_protected_env_key,
    is_swarm_mcp_env_key, validate_image_allowlist,
};
pub use k8s::{K8sAgentSandboxProvider, K8sConfig, K8sProxyTarget, K8sSandboxMode, K8sTransport};
pub use local::{LocalProcessConfig, LocalProcessProvider};
pub use microvm::{
    BoxliteConfig, CommandTemplate, E2bConfig, FirecrackerConfig, MicroVmBackendConfig, MicroVmConfig, MicroVmProvider,
};
pub use process_utils::{
    TrackedChildGuard, copy_file_mode_0600, create_dir_mode_0700, host_matches_allowlist, is_explicit_loopback_host,
    is_pid1_or_subreaper, normalize_host, reap_orphan_zombies, reap_process_group_zombies, resolve_path_best_effort,
    resolve_path_strict, safe_resolve_under, signal_process_group, tracked_child_pids, truncate_chars,
};
pub use provider::{ExecOutput, ProcessGroupGuard, SandboxProcessWrapper, SandboxProvider, TierPolicy};
pub use proxy::{
    Cidr, DEFAULT_PROVIDER_ROUTES, EgressPolicy, ProviderRoute, SentinelConfig, SentinelHandle, SentinelProxy,
    SentinelStats, new_surrogate_token,
};
pub use redact::{LeakRedactor, MIN_SECRET_LEN, REDACTED, StreamingLeakRedactor, expand_encoded_variants};
