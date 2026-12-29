/**
 * Typed wire contract for agent-swarm v1.
 *
 * Mirrors the Rust serde types in `crates/agent-swarm-core` exactly: every
 * JSON key is snake_case and values pass through unchanged, so a response can
 * be re-sent verbatim (e.g. an exported capsule placed in `TaskRequest.capsule`).
 */

/** Built-in harness wire names. */
export const HARNESS_KINDS = ["acp_v1", "codex", "claude_code", "open_code", "goose", "direct_api"] as const;
export type BuiltinHarness = (typeof HARNESS_KINDS)[number];
/** `acp_v1 | codex | claude_code | open_code | goose | direct_api | custom:<name>` */
export type HarnessKind = BuiltinHarness | `custom:${string}`;

/** Isolation tiers, ordered weakest -> strongest. */
export const SANDBOX_TIERS = ["local_process", "os_sandbox", "container", "gvisor", "micro_vm", "k8s_sandbox"] as const;
export type SandboxTier = (typeof SANDBOX_TIERS)[number];

export const ISOLATION_MODES = ["shared_sandbox", "per_session_microvm"] as const;
export type IsolationMode = (typeof ISOLATION_MODES)[number];

export const WORKSPACE_MODES = ["ephemeral_worktree", "clean_scratch", "shared_read_only"] as const;
export type WorkspaceIsolation = (typeof WORKSPACE_MODES)[number];

export const PAYER_MODES = ["managed_api", "byok_api", "native_subscription", "local"] as const;
export type PayerMode = (typeof PAYER_MODES)[number];

export const ON_MISSING = ["fail", "import_capsule_to_fresh", "start_fresh"] as const;
export type OnMissing = (typeof ON_MISSING)[number];

export type TaskStatus = "completed" | "failed" | "cancelled";
export type TaskState = "queued" | "running" | TaskStatus;
export type TurnRole = "system" | "user" | "assistant" | "tool";
export type ImportMode = "native_resume" | "prompt_envelope";
export type SlotState = "idle" | "busy" | "draining";

// ---------------------------------------------------------------------------
// Session policy (internally tagged by `mode`)
// ---------------------------------------------------------------------------

export interface ReuseSessionPolicy {
  mode: "reuse_session";
  session_id: string;
  expected_fence?: number | null;
  on_missing?: OnMissing;
}

export interface FreshSessionPolicy {
  mode: "fresh_session";
  reuse_warm_sandbox?: boolean;
  workspace_mode?: WorkspaceIsolation;
}

export interface FreshSandboxPolicy {
  mode: "fresh_sandbox";
  min_tier?: SandboxTier;
  teardown_on_complete?: boolean;
}

export type SessionPolicyJson = ReuseSessionPolicy | FreshSessionPolicy | FreshSandboxPolicy;

// ---------------------------------------------------------------------------
// Capsules
// ---------------------------------------------------------------------------

export interface HarnessCapabilities {
  streaming: boolean;
  native_resume: boolean;
  persistent_process: boolean;
  cooperative_cancel: boolean;
  permission_requests: boolean;
  mcp_servers: boolean;
  native_capsule_import: boolean;
}

export interface CapsuleTurn {
  role: TurnRole;
  content: string;
}

export interface SessionCapsule {
  version: number;
  session_id: string;
  source_harness: HarnessKind;
  fence: number;
  exported_at_ms: number;
  turns: CapsuleTurn[];
  summary: string | null;
  native_handle: string | null;
  workspace_ref: string | null;
  metadata: Record<string, string>;
}

export interface LossReport {
  source_harness: HarnessKind;
  target_harness: HarnessKind;
  mode: ImportMode;
  turns_carried: number;
  turns_dropped: number;
  native_state_dropped: boolean;
  notes: string[];
}

// ---------------------------------------------------------------------------
// Tasks
// ---------------------------------------------------------------------------

export interface Usage {
  input_tokens: number;
  output_tokens: number;
  cached_input_tokens: number;
  cost_micro_usd: number;
}

export interface McpStdioTransport {
  type: "stdio";
  command: string;
  args?: string[];
  env?: Record<string, string>;
}

export interface McpHttpTransport {
  type: "http";
  url: string;
  headers?: Record<string, string>;
}

export interface McpSseTransport {
  type: "sse";
  url: string;
  headers?: Record<string, string>;
}

export type McpTransportSpec = McpStdioTransport | McpHttpTransport | McpSseTransport;

export interface McpServerSpec {
  name: string;
  transport: McpTransportSpec;
}

export interface TaskRequest {
  harness: HarnessKind;
  prompt: string;
  task_id?: string;
  tenant_id?: string | null;
  fallback_harnesses?: HarnessKind[];
  policy?: SessionPolicyJson;
  multi_tenant?: boolean;
  min_tier?: SandboxTier | null;
  required_capabilities?: HarnessCapabilities;
  priority?: number;
  model?: string | null;
  workspace?: string | null;
  env?: Record<string, string>;
  timeout_ms?: number | null;
  budget_micro_usd?: number | null;
  payer?: PayerMode;
  capsule?: SessionCapsule | null;
  metadata?: Record<string, string>;
  isolation_mode?: IsolationMode | null;
  sandbox_tier?: SandboxTier | null;
  mcp_servers?: McpServerSpec[];
}

export interface ExecutionProvenance {
  provider_used?: string | null;
  model_used?: string | null;
  gateway_cache_hit?: boolean;
  gateway_cache_status?: string | null;
  fallback_reason?: string | null;
  free_quota_exhausted?: boolean;
}

export interface TaskResult {
  task_id: string;
  session_id: string;
  slot_id: string;
  harness: HarnessKind;
  tier: SandboxTier;
  status: TaskStatus;
  output: string;
  error: string | null;
  fence: number;
  usage: Usage;
  auth_slot: string | null;
  loss_report: LossReport | null;
  last_event_seq: number;
  tool_calls_count?: number;
  tool_names?: string[];
  web_searches_count?: number;
  provenance?: ExecutionProvenance | null;
}

export interface ErrorBody {
  code: string;
  message: string;
}

export interface TaskStatusResponse {
  task_id: string;
  state: TaskState;
  result: TaskResult | null;
  error: ErrorBody | null;
}

export interface SubmitResponse {
  task_id: string;
  events_url: string;
  status_url: string;
  result?: TaskResult;
}

// ---------------------------------------------------------------------------
// Events (flat: common header + `type` + payload fields)
// ---------------------------------------------------------------------------

export interface EventHeader {
  seq: number;
  task_id: string;
  session_id: string | null;
  ts_ms: number;
}

export type SwarmEventPayload =
  | { type: "queued"; position: number }
  | { type: "routed"; slot_id: string; harness: HarnessKind; tier: SandboxTier; policy: string }
  | { type: "session_started"; session_id: string; reused: boolean }
  | { type: "agent_message_chunk"; text: string }
  | { type: "agent_thought_chunk"; text: string }
  | { type: "tool_call"; id: string; title: string; status: string; kind?: string; target?: string }
  | { type: "permission_decision"; tool: string; decision: string; tool_call_id?: string }
  | {
      type: "permission_requested";
      request_id: string;
      tool: string;
      input_digest: string;
      ui_nonce: string;
      command?: string;
    }
  | { type: "question_asked"; question_id: string; prompt: string; options: string[] }
  | { type: "session_steered"; message_id: string; delivery_mode: string }
  | { type: "usage_update"; usage: Usage }
  | { type: "quota_rotated"; from_slot: string; to_slot: string; reason: string }
  | { type: "harness_fallback"; from: HarnessKind; to: HarnessKind; reason: string }
  | { type: "capsule_imported"; report: LossReport }
  | { type: "log"; level: string; message: string }
  | { type: "heartbeat" }
  | { type: "finished"; status: TaskStatus; error: string | null };

/** A sequenced event frame; narrow on `type`. */
export type SwarmEvent = EventHeader & SwarmEventPayload;
export type SwarmEventType = SwarmEventPayload["type"];

/** The terminal event type; streams close after it. */
export const TERMINAL_EVENT = "finished" as const;

// ---------------------------------------------------------------------------
// Pool / quota / health
// ---------------------------------------------------------------------------

/** A warm-pool slot (`GET /v1/pool/status`). */
export interface SlotStatus {
  slot_id: string;
  harness: HarnessKind;
  tier: SandboxTier;
  state: SlotState;
  session_id: string | null;
  tasks_served: number;
  /** Dedicated (`fresh_sandbox`) slot; never returned to the warm pool. */
  dedicated: boolean;
}

export interface PoolStatus {
  slots: SlotStatus[];
  queue_depth: number;
  live_sessions: number;
}

/** One credential slot (the secret itself is never exposed). */
export interface AuthSlotStatus {
  slot_id: string;
  /** Provider key (harness wire string, e.g. `codex`). */
  provider: string;
  /** Account label. */
  account: string;
  payer: PayerMode;
  /** Last reported usage of the current quota window (0-100). */
  used_pct: number;
  /** Active cooldown end (ms epoch), if cooling down. */
  cooldown_until_ms: number | null;
  /** Known quota-window reset time (ms epoch). */
  reset_at_ms: number | null;
  in_flight: number;
  total_leases: number;
  exhaustions: number;
  /** `true` when the slot can be leased right now. */
  healthy: boolean;
}

/** Budget scope: one tenant under one payer mode. */
export interface BudgetScope {
  tenant: string;
  payer: PayerMode;
}

/** Per-scope ledger totals. */
export interface ScopeSnapshot {
  scope: BudgetScope;
  budget_micro_usd: number | null;
  /** `budget - reserved - spent` (saturating), if budgeted. */
  remaining_micro_usd: number | null;
  reserved_micro_usd: number;
  spent_micro_usd: number;
  input_tokens: number;
  output_tokens: number;
  cached_input_tokens: number;
  tasks: number;
}

export interface QuotaStatus {
  auth_slots: AuthSlotStatus[];
  ledger: ScopeSnapshot[];
}

export interface Health {
  status: string;
  version: string;
}

/** Stable server error codes (unknown codes pass through as plain strings). */
export type SwarmErrorCode =
  | "TASK_NOT_FOUND"
  | "SESSION_NOT_FOUND"
  | "STALE_FENCE"
  | "SESSION_BUSY"
  | "NO_CAPACITY"
  | "QUEUE_FULL"
  | "RESOURCE_EXHAUSTED"
  | "BUDGET_EXCEEDED"
  | "TIER_POLICY_VIOLATION"
  | "HARNESS_ERROR"
  | "PROTOCOL_ERROR"
  | "SANDBOX_ERROR"
  | "EGRESS_BLOCKED"
  | "UNSUPPORTED"
  | "INVALID_REQUEST"
  | "UNAUTHORIZED"
  | "CANCELLED"
  | "TIMEOUT"
  | "NOT_FOUND"
  | (string & {});
