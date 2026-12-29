"""Typed wire contract for agent-swarm v1.

These ``TypedDict`` definitions mirror the Rust serde types in
``crates/agent-swarm-core`` exactly: every JSON key is snake_case and values
are passed through unchanged, so a response dict can be re-sent verbatim
(for example, an exported capsule can be placed in ``TaskRequest.capsule``).
"""

from __future__ import annotations

from typing import Dict, List, Literal, Optional, TypedDict, Union

__all__ = [
    "HarnessKind",
    "SandboxTier",
    "IsolationMode",
    "WorkspaceIsolation",
    "PayerMode",
    "OnMissing",
    "TaskStatus",
    "TaskState",
    "TurnRole",
    "ImportMode",
    "SlotState",
    "ReuseSessionPolicy",
    "FreshSessionPolicy",
    "FreshSandboxPolicy",
    "SessionPolicy",
    "HarnessCapabilities",
    "CapsuleTurn",
    "SessionCapsule",
    "LossReport",
    "Usage",
    "TaskRequest",
    "McpStdioTransport",
    "McpHttpTransport",
    "McpSseTransport",
    "McpTransportSpec",
    "McpServerSpec",
    "TaskResult",
    "ErrorBody",
    "TaskStatusResponse",
    "SubmitResponse",
    "SwarmEvent",
    "SlotStatus",
    "PoolStatus",
    "AuthSlotStatus",
    "BudgetScope",
    "ScopeSnapshot",
    "QuotaStatus",
    "Health",
    "HARNESS_KINDS",
    "SANDBOX_TIERS",
    "ISOLATION_MODES",
    "WORKSPACE_MODES",
    "ON_MISSING",
    "PAYER_MODES",
    "TERMINAL_EVENT",
]

# ---------------------------------------------------------------------------
# Scalars / enums (string literals on the wire)
# ---------------------------------------------------------------------------

#: ``acp_v1 | codex | claude_code | open_code | goose | direct_api | custom:<name>``
HarnessKind = str

SandboxTier = Literal["local_process", "os_sandbox", "container", "gvisor", "micro_vm", "k8s_sandbox"]
IsolationMode = Literal["shared_sandbox", "per_session_microvm"]
WorkspaceIsolation = Literal["ephemeral_worktree", "clean_scratch", "shared_read_only"]
PayerMode = Literal["managed_api", "byok_api", "native_subscription", "local"]
OnMissing = Literal["fail", "import_capsule_to_fresh", "start_fresh"]
TaskStatus = Literal["completed", "failed", "cancelled"]
TaskState = Literal["queued", "running", "completed", "failed", "cancelled"]
TurnRole = Literal["system", "user", "assistant", "tool"]
ImportMode = Literal["native_resume", "prompt_envelope"]
SlotState = Literal["idle", "busy", "draining"]

HARNESS_KINDS: tuple[str, ...] = ("acp_v1", "codex", "claude_code", "open_code", "goose", "direct_api")
#: Ordered weakest -> strongest.
SANDBOX_TIERS: tuple[str, ...] = ("local_process", "os_sandbox", "container", "gvisor", "micro_vm", "k8s_sandbox")
ISOLATION_MODES: tuple[str, ...] = ("shared_sandbox", "per_session_microvm")
WORKSPACE_MODES: tuple[str, ...] = ("ephemeral_worktree", "clean_scratch", "shared_read_only")
ON_MISSING: tuple[str, ...] = ("fail", "import_capsule_to_fresh", "start_fresh")
PAYER_MODES: tuple[str, ...] = ("managed_api", "byok_api", "native_subscription", "local")
TERMINAL_EVENT = "finished"

# ---------------------------------------------------------------------------
# Session policy (internally tagged by ``mode``)
# ---------------------------------------------------------------------------


# Optional keys use the ``total=False`` subclass idiom (no third-party
# ``typing_extensions`` dependency on Python 3.10).


class _ReuseSessionBase(TypedDict):
    mode: Literal["reuse_session"]
    session_id: str


class ReuseSessionPolicy(_ReuseSessionBase, total=False):
    expected_fence: Optional[int]
    on_missing: OnMissing


class _FreshSessionBase(TypedDict):
    mode: Literal["fresh_session"]


class FreshSessionPolicy(_FreshSessionBase, total=False):
    reuse_warm_sandbox: bool
    workspace_mode: WorkspaceIsolation


class _FreshSandboxBase(TypedDict):
    mode: Literal["fresh_sandbox"]


class FreshSandboxPolicy(_FreshSandboxBase, total=False):
    min_tier: SandboxTier
    teardown_on_complete: bool


SessionPolicy = Union[ReuseSessionPolicy, FreshSessionPolicy, FreshSandboxPolicy]

# ---------------------------------------------------------------------------
# Capsules
# ---------------------------------------------------------------------------


class HarnessCapabilities(TypedDict):
    streaming: bool
    native_resume: bool
    persistent_process: bool
    cooperative_cancel: bool
    permission_requests: bool
    mcp_servers: bool
    native_capsule_import: bool


class CapsuleTurn(TypedDict):
    role: TurnRole
    content: str


class SessionCapsule(TypedDict):
    version: int
    session_id: str
    source_harness: HarnessKind
    fence: int
    exported_at_ms: int
    turns: List[CapsuleTurn]
    summary: Optional[str]
    native_handle: Optional[str]
    workspace_ref: Optional[str]
    metadata: Dict[str, str]


class LossReport(TypedDict):
    source_harness: HarnessKind
    target_harness: HarnessKind
    mode: ImportMode
    turns_carried: int
    turns_dropped: int
    native_state_dropped: bool
    notes: List[str]


# ---------------------------------------------------------------------------
# Tasks
# ---------------------------------------------------------------------------


class Usage(TypedDict):
    input_tokens: int
    output_tokens: int
    cached_input_tokens: int
    cost_micro_usd: int


class _McpStdioTransportBase(TypedDict):
    type: Literal["stdio"]
    command: str


class McpStdioTransport(_McpStdioTransportBase, total=False):
    args: List[str]
    env: Dict[str, str]


class _McpHttpTransportBase(TypedDict):
    type: Literal["http"]
    url: str


class McpHttpTransport(_McpHttpTransportBase, total=False):
    headers: Dict[str, str]


class _McpSseTransportBase(TypedDict):
    type: Literal["sse"]
    url: str


class McpSseTransport(_McpSseTransportBase, total=False):
    headers: Dict[str, str]


McpTransportSpec = Union[McpStdioTransport, McpHttpTransport, McpSseTransport]


class McpServerSpec(TypedDict):
    name: str
    transport: McpTransportSpec


class _TaskRequestBase(TypedDict):
    harness: HarnessKind
    prompt: str


class TaskRequest(_TaskRequestBase, total=False):
    task_id: str
    tenant_id: Optional[str]
    fallback_harnesses: List[HarnessKind]
    policy: SessionPolicy
    multi_tenant: bool
    min_tier: Optional[SandboxTier]
    required_capabilities: HarnessCapabilities
    priority: int
    model: Optional[str]
    workspace: Optional[str]
    env: Dict[str, str]
    timeout_ms: Optional[int]
    budget_micro_usd: Optional[int]
    payer: PayerMode
    capsule: Optional[SessionCapsule]
    metadata: Dict[str, str]
    isolation_mode: Optional[IsolationMode]
    sandbox_tier: Optional[SandboxTier]
    mcp_servers: List[McpServerSpec]


class _TaskResultBase(TypedDict):
    task_id: str
    session_id: str
    slot_id: str
    harness: HarnessKind
    tier: SandboxTier
    status: TaskStatus
    output: str
    error: Optional[str]
    fence: int
    usage: Usage
    auth_slot: Optional[str]
    loss_report: Optional[LossReport]
    last_event_seq: int


class ExecutionProvenance(TypedDict, total=False):
    provider_used: Optional[str]
    model_used: Optional[str]
    gateway_cache_hit: bool
    gateway_cache_status: Optional[str]
    fallback_reason: Optional[str]
    free_quota_exhausted: bool


class TaskResult(_TaskResultBase, total=False):
    tool_calls_count: int
    tool_names: List[str]
    web_searches_count: int
    provenance: Optional[ExecutionProvenance]


class ErrorBody(TypedDict):
    code: str
    message: str


class TaskStatusResponse(TypedDict):
    task_id: str
    state: TaskState
    result: Optional[TaskResult]
    error: Optional[ErrorBody]


class SubmitResponse(TypedDict):
    task_id: str
    events_url: str
    status_url: str


# ---------------------------------------------------------------------------
# Events (flat: common header + ``type`` + payload fields)
# ---------------------------------------------------------------------------


class SwarmEvent(TypedDict, total=False):
    """A sequenced event frame.

    Always present: ``seq``, ``task_id``, ``session_id``, ``ts_ms``, ``type``.
    The remaining keys depend on ``type``:

    ============================  =============================================
    ``queued``                    ``position``
    ``routed``                    ``slot_id``, ``harness``, ``tier``, ``policy``
    ``session_started``           ``session_id``, ``reused``
    ``agent_message_chunk``       ``text``
    ``agent_thought_chunk``       ``text``
    ``tool_call``                 ``id``, ``title``, ``status``
    ``permission_decision``       ``tool``, ``decision``
    ``usage_update``              ``usage``
    ``quota_rotated``             ``from_slot``, ``to_slot``, ``reason``
    ``harness_fallback``          ``from``, ``to``, ``reason``
    ``capsule_imported``          ``report``
    ``log``                       ``level``, ``message``
    ``heartbeat``                 (none)
    ``finished``                  ``status``, ``error``
    ============================  =============================================
    """

    seq: int
    task_id: str
    session_id: Optional[str]
    ts_ms: int
    type: str
    position: int
    slot_id: str
    harness: HarnessKind
    tier: SandboxTier
    policy: str
    reused: bool
    text: str
    id: str
    title: str
    status: str
    kind: Optional[str]
    target: Optional[str]
    tool: str
    decision: str
    tool_call_id: Optional[str]
    request_id: str
    input_digest: str
    ui_nonce: str
    command: Optional[str]
    question_id: str
    prompt: str
    options: List[str]
    message_id: str
    delivery_mode: str
    usage: Usage
    from_slot: str
    to_slot: str
    reason: str
    to: HarnessKind
    report: LossReport
    level: str
    message: str
    error: Optional[str]


# ---------------------------------------------------------------------------
# Pool / quota / health
# ---------------------------------------------------------------------------


class SlotStatus(TypedDict):
    """A warm-pool slot (``GET /v1/pool/status``)."""

    slot_id: str
    harness: HarnessKind
    tier: SandboxTier
    state: SlotState
    session_id: Optional[str]
    tasks_served: int
    #: Dedicated (``fresh_sandbox``) slot; never returned to the warm pool.
    dedicated: bool


class PoolStatus(TypedDict):
    slots: List[SlotStatus]
    queue_depth: int
    live_sessions: int


class AuthSlotStatus(TypedDict):
    """One credential slot (the secret itself is never exposed)."""

    slot_id: str
    #: Provider key (harness wire string, e.g. ``codex``).
    provider: str
    #: Account label.
    account: str
    payer: PayerMode
    #: Last reported usage of the current quota window (0-100).
    used_pct: float
    #: Active cooldown end (ms epoch), if cooling down.
    cooldown_until_ms: Optional[int]
    #: Known quota-window reset time (ms epoch).
    reset_at_ms: Optional[int]
    in_flight: int
    total_leases: int
    exhaustions: int
    #: ``True`` when the slot can be leased right now.
    healthy: bool


class BudgetScope(TypedDict):
    tenant: str
    payer: PayerMode


class ScopeSnapshot(TypedDict):
    """Per-scope (tenant x payer) ledger totals."""

    scope: BudgetScope
    budget_micro_usd: Optional[int]
    #: ``budget - reserved - spent`` (saturating), if budgeted.
    remaining_micro_usd: Optional[int]
    reserved_micro_usd: int
    spent_micro_usd: int
    input_tokens: int
    output_tokens: int
    cached_input_tokens: int
    tasks: int


class QuotaStatus(TypedDict):
    auth_slots: List[AuthSlotStatus]
    ledger: List[ScopeSnapshot]


class Health(TypedDict):
    status: str
    version: str
