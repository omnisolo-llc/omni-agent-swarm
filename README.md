# agent-swarm

**Run full CLI coding agents in isolated sandboxes, behind one orchestrator.**

`agent-swarm` is an Apache-2.0 licensed Rust control plane (with
thin Protobuf-first Python and TypeScript SDKs) that launches **complete agent harnesses** — Agent Client
Protocol (ACP) agents, Codex CLI, Claude Code, OpenCode, Goose or any custom
CLI — inside local processes, OS sandboxes, containers, microVMs or Kubernetes
sandbox pods. Each harness keeps its own tools, skills, MCP servers and shell
access, instead of your application calling raw model APIs through a narrow
tool loop.

The orchestrator handles the parts every team ends up rewriting:

- **Warm pool** of pre-initialized slots with deterministic reset, drain and
  orphan reaping (no leaked processes, containers or temp dirs).
- **Per-task session control**: the caller decides whether a task continues a
  live session, gets a fresh session on a warm slot, or gets a brand-new
  sandbox (see [Session policies](#session-policies)).
- **Load balancing**: session-sticky, capability-aware, least-loaded routing
  with a bounded priority queue, backpressure and cancellation.
- **Quota management**: credential-slot rotation on `429`/exhaustion, harness
  fallback chains, `L1`..`L4` model tiering + reset scheduler, per-tenant budgets
  in micro-USD, Prometheus metrics.
- **Multi-agent workflow & memory**: durable SQLite WAL `TaskDag`, lease-locked
  `SqliteTaskQueueStore`, `TeammateMesh` shared board with push/wake coordinator
  delivery, cross-family `Deliberation`, bi-temporal `MemoryStore` + 32 KiB
  smart `KnowledgeBase` protected by `SecretGuard`.
- **Durable daemon state & proof-based safety**: SQLite WAL persistence for
  `Run`, `Task`, `Dispatch`, `Session`, `SessionCapsule`, `retired_fences`,
  `PermissionRequest`, `DecisionGate`, `UsageLedger`, `AuthPool` cooldowns, and
  federation tables (`FederatedDispatch`, `RemoteDispatchAttachment`) with
  startup reconciliation. Proof-based `Settled` / `Ended` / `StopUnknown` /
  `Destroyed` separation ensures silence or timeout never proves destruction or
  triggers automatic worktree deletion; `AbandonDispatch` advances `FenceToken`,
  `ReleaseSlot` archives trajectory before teardown, nested spawns cap at depth
  `4`, and a 3-failure per-task circuit breaker stops runaway retry loops.
- **Async HITL & mid-turn steering**: `PermissionGate` queues non-preapproved
  tool calls behind `ApprovalActor::HumanUi { ui_nonce }` + canonical SHA-256
  `input_digest` (coordinators may only deny with reason, never approve), paired
  with `DecisionGate` questions, mid-turn `SteerSession`, `QueueFollowUp`,
  and atomic `0600` CAS session checkpoints (`ForkSession` / `RewindSession`).
- **Per-session loopback MCP bridge**: `McpProxyHub` hosts an ephemeral
  `/mcp/builtin/{token}` JSON-RPC 2.0 server scoped to each session's `Run` and
  `FenceToken` (`swarm_board_{post,read}`, `swarm_task_{claim,update}`,
  `swarm_spawn_worker`, `swarm_ask_human`, `swarm_memory_{query,propose}`).
- **Fail-closed isolation & declarative RPC admission**: `TierPolicy`, AWS Cedar
  pre-flight admission (`SandboxCedarGuard`), Sentinel egress proxy with
  just-in-time credential swapping, streaming secret redaction, and a
  compile-time declarative RPC caller-admission matrix (`Admin`, `DataPlane`,
  `Tenant`, `HumanUi`, `SandboxedAgent`) enforced in Axum middleware before
  handler dispatch.

> [!NOTE]
> agent-swarm never bundles or redistributes third-party agent binaries.
> Operators install harness CLIs themselves under the vendors' terms and
> supply their own keys or subscriptions (BYOK).

## Architecture

```mermaid
flowchart LR
    subgraph Clients
        PY["Python SDK (agent-swarm-py)"]
        TS["TypeScript SDK (@omnisolo/agent-swarm)"]
        RS["Rust crates (direct embedding)"]
    end

    PY -- "Protobuf / JSON + SSE" --> API
    TS -- "Protobuf / JSON + SSE" --> API
    RS --> ORCH

    subgraph Daemon["agent-swarmd"]
        API["HTTP API (bearer auth)"]
        ORCH["Orchestrator: queue, router, warm pool, reaper"]
        QUOTA["Quota: auth slots, budgets, fallback"]
        API --> ORCH
        ORCH <--> QUOTA
    end

    ORCH --> SBX["SandboxProvider + TierPolicy"]
    SBX --> T1["Local process / OS sandbox"]
    SBX --> T2["Container"]
    SBX --> T3["MicroVM"]
    SBX --> T4["K8s sandbox pod"]

    subgraph Slot["Sandbox slot"]
        DRV["Harness driver (ACP v1, Codex, Claude Code, OpenCode, custom)"]
        AGENT["Full CLI agent: tools, skills, MCP"]
        DRV <--> AGENT
    end

    T1 --> Slot
    T2 --> Slot
    T3 --> Slot
    T4 --> Slot

    AGENT -- "all egress" --> PROXY["Sentinel egress proxy (JIT credential swap, redaction)"]
    PROXY --> UP["Model / API upstreams"]
```

## Crate map

| Crate / package | Purpose |
| --- | --- |
| `crates/agent-swarm-core` | Wire types shared by everything: `TaskRequest`, `SessionPolicy`, `SessionCapsule`, `LossReport`, `SwarmEvent`, `TaskResult`, `SandboxTier`, `FenceToken`, `SwarmError`, digest-bound `PermissionGate`, proof-based `Settled`/`Ended`/`StopUnknown`/`Destroyed` `DispatchSafetyState`, `TrajectoryDocument`, atomic `0600` `SessionCheckpointStore`, and `WorktreeBatchManager` (`git` & `jj`). |
| `crates/agent-swarm-proto` | Compiled `agent_swarm.v1` Protobuf wire types (`proto/agent_swarm/v1/swarm.proto`) and lossless conversions to/from `agent-swarm-core` domain types. |
| `crates/agent-swarm-client` | SSRF-hardened async Protobuf HTTP client (`AgentSwarmClient`, `validate_swarm_endpoint`) covering tasks, trajectory, tiering, workflow, HITL, checkpoints, memory, and federation RPCs. |
| `crates/agent-swarm-workflow` | `TaskDag` (with nested depth cap `4`), lease-locked `SqliteTaskQueueStore` (with 3-failure circuit breaker and `abandon_task_lease`), `TeammateMesh`, and bounded cross-family `Deliberation`. |
| `crates/agent-swarm-memory` | Secret-scanned (`SecretGuard`) bi-temporal `MemoryStore` (FTS5 BM25 + cosine similarity), 32 KiB smart `KnowledgeBase`, and `MemoryConsolidator`. |
| `crates/agent-swarm-room` | Signed WebSocket/HTTP room client for external multi-agent collaboration rooms. |
| `crates/agent-swarm-harnesses` | `AgentHarnessDriver` trait and drivers: generic ACP v1 (JSON-RPC 2.0 over stdio), Codex CLI, Claude Code (BYOK), OpenCode, Direct OpenAI-compatible HTTP API (with Cloudflare AI Gateway free-tier-first routing), custom command templates, bounded cancellation-safe stdio framing, and `SessionSupervisor`. |
| `crates/agent-swarm-sandbox` | `SandboxProvider` trait (`create`, `exec`, `reset_slot`, `pause`, `resume`, `destroy`, `reap_orphans`), fail-closed `TierPolicy`, `SandboxCedarGuard` (`omni-policy`), local/bubblewrap, Docker/gVisor, microVM and Kubernetes adapters, `SentinelProxy`, `StreamingLeakRedactor`. |
| `crates/agent-swarm-quota` | Credential-slot pool with cooldown and rotation, `L1`..`L4` model catalog & `QuotaResetScheduler`, budget ledger per tenant / payer mode, harness fallback decisions. |
| `crates/agent-swarm-orchestrator` | Decomposed runtime: `SwarmOrchestrator`, `OrchestratorStateStore` (SQLite WAL + startup reconciliation), `DagRunner`, `HitlBroker`, `SessionCoordinator`, `WorktreeProvisioner`, `PolicyEnforcer`, `SwarmMcpBridge`, `McpProxyHub`, `WarmPoolManager`, `TieredTaskDispatcher`, `ElasticBurstController`. |
| `crates/agent-swarm-server` | `agent-swarmd`: unified HTTP/Protobuf + JSON/SSE control plane with compile-time declarative RPC caller-admission middleware (`Admin`/`DataPlane`/`Tenant`/`HumanUi`/`SandboxedAgent`), bearer auth, Prometheus `/metrics`. |
| `proto/agent_swarm/v1/swarm.proto` | Canonical self-contained `proto3` contract (`application/x-protobuf` + JSON mirror) covering tasks, trajectory, tiering, workflow, HITL, steering, checkpoints, memory, and federation. |
| `sdks/python` | `agent-swarm-py` (`v0.6.0`): thin async Protobuf/HTTP client on `httpx`, typed dicts, policy builders. |
| `sdks/ts` | `@omnisolo/agent-swarm` (`v0.6.0`): zero-dependency ESM Protobuf/HTTP client with streaming and SSE parsers. |

## Session policies

Every `TaskRequest` carries a `policy`. It is the caller's explicit choice of
**context continuity** versus **isolation**:

| Policy | What runs the task | Context | Startup | Typical use |
| --- | --- | --- | --- | --- |
| `reuse_session` | The exact same live agent process/session that served an earlier task | Preserved (full conversation, workspace, native harness state) | Instant | Multi-turn chat, iterative coding, follow-up questions |
| `fresh_session` (default) | A new agent session on a **warm** slot after a deterministic `HOME`/`TMPDIR` wipe | Empty — zero bleed from previous tenants/tasks | Fast | Independent tasks from the same trust domain |
| `fresh_sandbox` | A dedicated **cold** sandbox of at least `min_tier`, torn down on completion | Empty, plus a fresh filesystem/network namespace | Slowest | Untrusted input, multi-tenant work, risky repos |

### `reuse_session`

```json
{"mode": "reuse_session", "session_id": "ses_…", "expected_fence": 3, "on_missing": "import_capsule_to_fresh"}
```

- `session_id` comes from a previous `TaskResult.session_id`.
- `expected_fence` (optional) is the session's current ownership fence from a
  previous `TaskResult.fence`. The fence advances when a session is created,
  recovered from a capsule, or replaced by a new live owner (staying constant
  across turns on the same live session); presenting a stale fence fails with
  `STALE_FENCE` (`409`), preventing stale writers from hijacking a recovered
  session.
- `on_missing` decides what happens if the session is gone (slot crashed,
  evicted, daemon restarted):
  - `fail` (default) → `SESSION_NOT_FOUND` (`404`).
  - `import_capsule_to_fresh` → start a fresh session and import the last
    exported capsule (native resume when the harness supports it, otherwise a
    bounded prompt envelope); the result carries a `loss_report`.
  - `start_fresh` → silently start an empty session.
- A session that is mid-turn rejects concurrent work with `SESSION_BUSY`.

### `fresh_session`

```json
{"mode": "fresh_session", "reuse_warm_sandbox": true, "workspace_mode": "clean_scratch"}
```

- `reuse_warm_sandbox: false` forces a cold slot instead of a reset warm one.
- `workspace_mode`: `clean_scratch` (empty dir, default),
  `ephemeral_worktree` (throwaway copy/worktree of `TaskRequest.workspace`,
  removed afterwards) or `shared_read_only` (caller workspace mounted
  read-only).

### `fresh_sandbox`

```json
{"mode": "fresh_sandbox", "min_tier": "container", "teardown_on_complete": true}
```

Tiers, weakest to strongest: `local_process` → `os_sandbox` → `container` →
`gvisor` → `micro_vm` → `k8s_sandbox`. The effective tier is the maximum of the
policy's `min_tier`, `TaskRequest.min_tier`, `TaskRequest.sandbox_tier`, and —
when `multi_tenant: true` — `container`. If no provider can satisfy it the task
fails with `TIER_POLICY_VIOLATION` (`403`); there is no silent downgrade.

### User-configurable isolation mode (`shared_sandbox` vs `per_session_microvm`)

Every `TaskRequest` also supports explicit `isolation_mode` and `sandbox_tier`
fields (available over binary Protobuf, JSON, and both SDKs):

- `isolation_mode: "shared_sandbox"` — reuses a warm MicroVM or gVisor/OCI
  container and launches each concurrent session as a fresh ephemeral process
  with its own isolated `0700` `HOME`, `TMPDIR`, `XDG_*`, and `workdir`
  subdirectories (zero cross-contamination between concurrent sessions).
- `isolation_mode: "per_session_microvm"` — boots a fresh dedicated MicroVM or
  sandbox exclusively for the session and destroys it immediately on exit,
  error, or cancellation.
- `sandbox_tier: "container" | "gvisor" | "micro_vm" | "k8s_sandbox"` —
  strictly fail-closed. If the requested tier or its backend binary is
  unavailable, the request fails immediately instead of silently downgrading.

### On-demand sandbox deployment (Docker, k3s, and host MicroVMs)

- **Hardened local Docker / gVisor (`deploy/docker-compose.on-demand.yml`)**:
  `DockerProvider` supports both the container CLI and direct Docker Engine API
  requests over a Unix socket or a restricted socket proxy
  (`DOCKER_HOST=http://docker-socket-proxy:2375`). Hardened on-demand mode
  enforces an explicit image allowlist, `CapDrop: ["ALL"]`,
  `SecurityOpt: ["no-new-privileges:true"]`, `ReadonlyRootfs: true`,
  `PidsLimit`/memory/CPU ceilings, optional gVisor `Runtime: "runsc"`
  (`SandboxTier::Gvisor`), pinned `agent-llm-net` networking, zero arbitrary
  host bind mounts, unconditional internal/gateway env scrubbing with
  AI-key-only secret injection, max-concurrency caps, TTL reaping, and
  guaranteed container removal on finish, error, or cancellation.
- **Hardened k3s / Kubernetes (`deploy/k8s/rbac-on-demand-sandboxes.yaml`)**:
  `K8sAgentSandboxProvider` supports both `kubectl` and direct Kubernetes REST
  API transport (`K8sTransport::HttpApi`) for core `v1/Pod` spawning as well as
  `Sandbox`/`SandboxClaim` CRDs, enforcing dedicated non-system namespaces,
  image allowlists, optional `runtimeClassName: gvisor`,
  `automountServiceAccountToken: false`, `runAsNonRoot: true`,
  `capabilities.drop: ["ALL"]`, read-only rootfs, `activeDeadlineSeconds` TTL,
  zero sensitive backend env vars, least-privilege namespace-scoped RBAC (zero
  `cluster-admin`), and a default-deny `CiliumNetworkPolicy`.
- **Host MicroVMs with full tool/skill capability (`Boxlite` & `Firecracker`)**:
  `MicroVmProvider` supports both `shared_sandbox` (concurrent isolated session
  processes inside one warm VM) and `per_session_microvm` (fresh VM per session
  destroyed on exit), mounting read-only host skills/tools (`ReadOnlyMount`)
  into the guest while routing all outbound traffic through `SentinelProxy`
  (allowlisting only LLM + read-only API endpoints while blocking LAN, RFC1918,
  ULA, IMDS `169.254.169.254`, internal gateways, and restricted example domains).

### Capsules and handoff

`GET /v1/sessions/{id}/capsule` exports a harness-neutral `SessionCapsule`
(ordered turns, optional summary, optional native resume handle). Pass it as
`TaskRequest.capsule` to continue on another worker or another harness. The
`TaskResult.loss_report` states exactly what carried over (`turns_carried`,
`turns_dropped`, `native_state_dropped`, `mode: native_resume | prompt_envelope`).

## Quickstart

```bash
git clone https://github.com/omnisolo-llc/omni-agent-swarm && cd omni-agent-swarm

# Keep build output off tmpfs.
export CARGO_TARGET_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/agent-swarm/cargo-target"

export AGENT_SWARM_TOKEN="$(openssl rand -hex 32)"
cargo run -p agent-swarm-server --bin agent-swarmd -- \
  --bind 127.0.0.1:7878 --token-env AGENT_SWARM_TOKEN
```

```bash
curl -s localhost:7878/healthz
# {"status":"ok","version":"0.6.0"}

curl -s -X POST 'localhost:7878/v1/tasks?wait=true' \
  -H "Authorization: Bearer $AGENT_SWARM_TOKEN" -H 'content-type: application/json' \
  -d '{"harness":"codex","prompt":"Write hello.py","policy":{"mode":"fresh_session"}}'
```

### HTTP / Protobuf API

All control-plane endpoints support binary Protobuf (`Content-Type: application/x-protobuf` / `Accept: application/x-protobuf`) as well as JSON compatibility, and require `Authorization: Bearer <token>` except `/healthz`.

| Method & path | Returns |
| --- | --- |
| `POST /v1/tasks` | `202` `SubmitTaskResponse` (`{task_id, events_url, status_url}`) |
| `POST /v1/tasks?wait=true` | `200` `TaskResult` (blocks until the task finishes) |
| `GET /v1/tasks/{id}` | `TaskStatusResponse` (`{task_id, state, result, error}`; `state` ∈ `queued, running, completed, failed, cancelled`) |
| `GET /v1/tasks/{id}/events?after_seq=N` | Binary varint-framed `SwarmEvent` stream (`Accept: application/x-protobuf`) or SSE (`Accept: text/event-stream`, JSON or base64-Protobuf via `X-Swarm-Format: protobuf`); honours `Last-Event-ID`; closes after `finished` |
| `GET /v1/tasks/{id}/trajectory` | Projected `TrajectoryDocument` (replay-only) |
| `POST /v1/tasks/{id}/cancel` | `{cancelled}` |
| `POST /v1/sessions/{id}/cancel` | `{cancelled}` (cooperative cancel of the in-flight turn) |
| `GET /v1/sessions/{id}/capsule` | `SessionCapsule` |
| `DELETE /v1/sessions/{id}` | `{closed}` |
| `POST /v1/sessions/{id}/{steer,follow-up}` | Queue mid-turn steering (`DeliverOnNextStep`) or idle follow-up (`DeliverWhenIdle`) |
| `POST /v1/sessions/{id}/{fork,rewind}` | Atomic `0600` CAS session checkpoint fork (depth cap `4`) and rewind |
| `POST /v1/workflow/{runs,dags,tasks/claim,tasks/update}` | Multi-agent `Run` / `TaskDag` / lease-locked SQLite queue (3-failure circuit breaker) |
| `POST /v1/dispatches/{abandon,release}` | `AbandonDispatch` (advances `FenceToken` → `stop_unknown`) & `ReleaseSlot` (archive guard) |
| `POST /v1/workflow/board/{messages,read}` | TeammateMesh board pub/sub with push/wake coordinator delivery |
| `GET /v1/hitl/permissions`, `POST /v1/hitl/{permissions/resolve,decision-gates,questions/answer}` | Async HITL `PermissionGate` (`HumanUi { ui_nonce }` approves; coordinators deny with reason) & `DecisionGate` |
| `POST /v1/memory/{query,propose}` | Bi-temporal `MemoryStore` search & `SecretGuard`-scanned memory proposals |
| `GET /v1/models/tiers`, `POST /v1/models/{select,plan-workflow,buckets}`, `POST /v1/quota/scheduler/{tick,probe-result}` | `L1`..`L4` model tiering, Orchestrator Mode workflow planning, and reset scheduler |
| `GET /v1/federation/dispatches` | Durable federated burst dispatch history (`FederatedDispatch` + `RemoteDispatchAttachment`) |
| `GET /v1/pool/status` | `{slots: [{slot_id, harness, tier, state, session_id, tasks_served, dedicated}], queue_depth, live_sessions}` |
| `GET /v1/quota/status` | `{auth_slots: [...], ledger: [...]}` (never exposes secrets) |
| `GET /metrics` | Prometheus text |
| `GET /healthz` | `{status, version}` |

Every route above also has a canonical binary Protobuf RPC under
`/agent_swarm.v1.AgentSwarmService/*` governed by the compile-time declarative
caller-admission matrix (`RPC_ADMISSION_MATRIX`).

Set `AGENT_SWARM_ADMIN_TOKEN` for quota mutations. Set a distinct
`AGENT_SWARM_HUMAN_UI_TOKEN` to reserve permission nonces and approvals for
the human client. With no separate human token the admin retains this role.
Send probe results as a tagged object such as `{"outcome":"quota_available"}`
in JSON, or its JSON encoding in the Protobuf `evaluation` string. The Rust
client's `stream_events(&task_id, after_seq)` returns a subscription whose
`next_event()` reads one bounded frame at a time.

Errors are `{"error": {"code", "message"}}` with a matching HTTP status, e.g.
`TASK_NOT_FOUND`/`SESSION_NOT_FOUND` 404, `STALE_FENCE`/`SESSION_BUSY` 409,
`RESOURCE_EXHAUSTED`/`QUEUE_FULL` 429, `BUDGET_EXCEEDED` 402,
`TIER_POLICY_VIOLATION`/`EGRESS_BLOCKED` 403, `NO_CAPACITY` 503,
`INVALID_REQUEST` 400, `UNAUTHORIZED` 401, `TIMEOUT` 504.

Events are flat JSON objects: `{seq, task_id, session_id, ts_ms, type, …}`
where `type` is one of `queued`, `routed`, `session_started`,
`agent_message_chunk`, `agent_thought_chunk`, `tool_call`,
`permission_decision`, `permission_requested`, `question_asked`,
`session_steered`, `usage_update`, `quota_rotated`, `harness_fallback`,
`capsule_imported`, `log`, `heartbeat`, `finished`.

## Usage

### Rust

Embed the orchestrator directly (this is what `agent-swarmd` does internally):

```rust
use std::sync::Arc;
use agent_swarm_core::{HarnessKind, OnMissing, SandboxTier, SessionPolicy, TaskRequest};
use agent_swarm_harnesses::{CodexConfig, CodexDriver, HarnessRegistry, OpenCodeDriver};
use agent_swarm_orchestrator::{OrchestratorConfig, SwarmOrchestrator, WarmPoolSpec};
use agent_swarm_quota::{AuthPool, PoolStrategy, UsageLedger};
use agent_swarm_sandbox::{LocalProcessConfig, LocalProcessProvider};

async fn demo() -> Result<(), Box<dyn std::error::Error>> {
let registry = HarnessRegistry::new()
    .with(Arc::new(CodexDriver::new(CodexConfig::default())))
    .with(Arc::new(OpenCodeDriver::new()));
let sandboxes = LocalProcessProvider::new(
    LocalProcessConfig::new("/var/lib/agent-swarm/sandboxes").with_bwrap(true),
)?;
let orch = SwarmOrchestrator::builder()
    .registry(registry)
    .provider(Arc::new(sandboxes))
    .auth_pool(Arc::new(AuthPool::new(PoolStrategy::ExhaustFirst { switch_at_pct: 98.0 }, vec![])))
    .ledger(Arc::new(UsageLedger::new()))
    .config(OrchestratorConfig {
        warm_pools: vec![WarmPoolSpec {
            harness: HarnessKind::Codex, tier: SandboxTier::OsSandbox, min_warm: 2, max_slots: 8,
        }],
        ..OrchestratorConfig::default()
    })
    .build()?;
orch.warm_up().await?;

// Turn 1: fresh session in a reset warm slot.
let first = orch.run(TaskRequest::new(HarnessKind::Codex, "Create hello.rs")).await?;

// Turn 2: the exact same live agent process; recover from a capsule if it died.
let next = orch
    .run(TaskRequest::new(HarnessKind::Codex, "Add tests").with_policy(
        SessionPolicy::ReuseSession {
            session_id: first.session_id.clone(),
            expected_fence: Some(first.fence),
            on_missing: OnMissing::ImportCapsuleToFresh,
        },
    ))
    .await?;

// Untrusted work: dedicated sandbox, destroyed on completion, with a fallback harness.
let audit = TaskRequest::new(HarnessKind::OpenCode, "Audit this repo")
    .with_policy(SessionPolicy::fresh_sandbox(SandboxTier::OsSandbox))
    .with_fallbacks([HarnessKind::Codex])
    .with_budget_micro_usd(500_000);
let report = orch.run(audit).await?;
Ok(())
}
```

`TaskRequest` serializes to the exact JSON accepted by `POST /v1/tasks`
(`serde_json::to_string(&request)`), so the same types work over HTTP.

### Python

```python
import asyncio, os
from agent_swarm import AsyncSwarmClient, fresh_sandbox, reuse, task_request

async def main() -> None:
    async with AsyncSwarmClient("http://127.0.0.1:7878", os.environ["AGENT_SWARM_TOKEN"]) as swarm:
        first = await swarm.run(task_request("codex", "Create hello.py"))
        second = await swarm.run(task_request(
            "codex", "Add a unit test",
            policy=reuse(first["session_id"], expected_fence=first["fence"]),
        ))

        sub = await swarm.submit(task_request("open_code", "Audit this repo",
                                              policy=fresh_sandbox("container"), multi_tenant=True))
        async for ev in swarm.stream_events(sub["task_id"]):
            if ev["type"] == "agent_message_chunk":
                print(ev["text"], end="")

asyncio.run(main())
```

### TypeScript

```ts
import { SessionPolicy, SwarmClient, taskRequest } from "@omnisolo/agent-swarm";

const swarm = new SwarmClient({ baseUrl: "http://127.0.0.1:7878", token: process.env.AGENT_SWARM_TOKEN });

const first = await swarm.run(taskRequest("codex", "Create hello.ts"));
const second = await swarm.run(
  taskRequest("codex", "Add tests", {
    policy: SessionPolicy.reuse(first.session_id, { expectedFence: first.fence }),
  }),
);

const { task_id } = await swarm.submit(
  taskRequest("open_code", "Audit this repo", {
    policy: SessionPolicy.freshSandbox({ minTier: "container" }),
    multi_tenant: true,
  }),
);
for await (const ev of swarm.streamEvents(task_id)) {
  if (ev.type === "agent_message_chunk") process.stdout.write(ev.text);
}
```

## Security model

- **Fail-closed tier policy.** Every task resolves to an effective minimum
  tier; multi-tenant work always requires `>= container`. Providers that
  cannot meet it are skipped; if none can, the task fails with
  `TIER_POLICY_VIOLATION`. There is no silent downgrade.
- **Clean environments.** Agents never inherit the daemon's environment.
  Each slot gets private `0700` `HOME`, `TMPDIR` and `XDG_*` directories that
  are wiped deterministically on reset; only explicitly provided `env` keys
  are injected.
- **Sentinel egress proxy.** Sandboxes run with `network: proxy_only`. Agents
  only ever see a **surrogate token**; the proxy validates the destination
  against an allowlist, blocks private / link-local / metadata ranges, swaps
  in the real credential just in time, and redacts secrets from streamed
  responses. Real keys never enter the sandbox.
- **`egress_guard` `LD_PRELOAD` shim.** Inside Linux sandboxes an optional
  preload library refuses direct (non-proxy) TCP and DNS sockets, as a second
  layer behind network policy, so a misconfigured tool cannot bypass the proxy.
- **Streaming redaction.** `StreamingLeakRedactor` scrubs exact known secrets
  and common token patterns from logs, events and outputs before they leave
  the daemon.
- **Bearer auth with constant-time comparison** on every endpoint except
  `/healthz`; the token is read from an environment variable (`--token-env`),
  never from argv.
- **BYOK for proprietary CLIs.** Drivers launch only binaries the operator has
  installed and configured. agent-swarm never bundles proprietary agent
  binaries, images or credentials. `payer` (`managed_api`, `byok_api`,
  `native_subscription`, `local`) keeps cost accounting explicit.
- **Supply chain.** Rust dependencies are restricted to permissive licenses
  and known registries via `cargo deny` (`deny.toml`); the TypeScript SDK has
  zero runtime dependencies and the Python SDK depends only on `httpx`.

## Adopting agent-swarm

Teams replacing bespoke agent subprocess bridges, session supervisors, or
guardrail proxies can adopt `agent-swarm` incrementally:

1. Deploy `agent-swarmd` next to your application (sidecar or shared service)
   with a bearer token from your secret store.
2. Call `agent-swarmd` from Python (`agent-swarm-py`), TypeScript
   (`@omnisolo/agent-swarm`), or any Protobuf client generated from
   `proto/agent_swarm/v1/swarm.proto` — or embed the Rust crates directly.
3. Default to `fresh_session`, use `reuse_session` (with `expected_fence`) for
   sticky multi-turn sessions, and enforce `fresh_sandbox` (`min_tier: container`)
   for untrusted or multi-tenant workloads.
4. Move provider credentials into quota auth slots behind the Sentinel proxy
   and preload `egress_guard.so` inside Linux sandboxes so real keys never
   enter agent workspaces.
5. Consume task progress from `/v1/tasks/{id}/events` (`after_seq` /
   `Last-Event-ID` resume) and export Prometheus metrics from `/metrics`.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) (DCO sign-off, permissive-license
policy, build rules) and [AGENTS.md](AGENTS.md).

## License

Licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE)
and [TRADEMARKS.md](TRADEMARKS.md). Third-party agent CLIs are not part of
this distribution and are governed by their own licenses.
