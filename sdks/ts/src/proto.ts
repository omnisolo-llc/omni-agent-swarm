/**
 * Zero-dependency pure-TypeScript proto3 wire codec for
 * `proto/agent_swarm/v1/swarm.proto`.
 *
 * Verified byte-for-byte against the Rust `prost` compiler output.
 */

import type {
  AuthSlotStatus,
  BudgetScope,
  CapsuleTurn,
  ErrorBody,
  ExecutionProvenance,
  HarnessCapabilities,
  HarnessKind,
  ImportMode,
  IsolationMode,
  LossReport,
  McpServerSpec,
  McpTransportSpec,
  OnMissing,
  PayerMode,
  PoolStatus,
  QuotaStatus,
  SandboxTier,
  ScopeSnapshot,
  SessionCapsule,
  SessionPolicyJson,
  SlotState,
  SlotStatus,
  SubmitResponse,
  SwarmEvent,
  TaskRequest,
  TaskResult,
  TaskState,
  TaskStatus,
  TaskStatusResponse,
  TurnRole,
  Usage,
  WorkspaceIsolation,
} from "./types.js";

export const PROTOBUF_CONTENT_TYPE = "application/x-protobuf";

const WIRE_VARINT = 0;
const WIRE_FIXED64 = 1;
const WIRE_BYTES = 2;
const WIRE_START_GROUP = 3;
const WIRE_END_GROUP = 4;
const WIRE_FIXED32 = 5;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

export class ProtoDecodeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ProtoDecodeError";
  }
}

// ---------------------------------------------------------------------------
// Enum tables
// ---------------------------------------------------------------------------

const HARNESS_TO_NUM: Record<string, number> = {
  acp_v1: 1,
  codex: 2,
  claude_code: 3,
  open_code: 4,
  goose: 5,
  direct_api: 7,
};
const NUM_TO_HARNESS: Record<number, HarnessKind> = {
  1: "acp_v1",
  2: "codex",
  3: "claude_code",
  4: "open_code",
  5: "goose",
  7: "direct_api",
};

const TIER_TO_NUM: Record<SandboxTier, number> = {
  local_process: 1,
  os_sandbox: 2,
  container: 3,
  micro_vm: 4,
  k8s_sandbox: 5,
  gvisor: 6,
};
const NUM_TO_TIER: Record<number, SandboxTier> = {
  0: "local_process",
  1: "local_process",
  2: "os_sandbox",
  3: "container",
  4: "micro_vm",
  5: "k8s_sandbox",
  6: "gvisor",
};

const ISOLATION_TO_NUM: Record<IsolationMode, number> = {
  shared_sandbox: 1,
  per_session_microvm: 2,
};
const NUM_TO_ISOLATION: Record<number, IsolationMode> = {
  0: "shared_sandbox",
  1: "shared_sandbox",
  2: "per_session_microvm",
};

const WORKSPACE_TO_NUM: Record<WorkspaceIsolation, number> = {
  ephemeral_worktree: 1,
  clean_scratch: 2,
  shared_read_only: 3,
};
const NUM_TO_WORKSPACE: Record<number, WorkspaceIsolation> = {
  0: "clean_scratch",
  1: "ephemeral_worktree",
  2: "clean_scratch",
  3: "shared_read_only",
};

const PAYER_TO_NUM: Record<PayerMode, number> = {
  managed_api: 1,
  byok_api: 2,
  native_subscription: 3,
  local: 4,
};
const NUM_TO_PAYER: Record<number, PayerMode> = {
  0: "managed_api",
  1: "managed_api",
  2: "byok_api",
  3: "native_subscription",
  4: "local",
};

const ON_MISSING_TO_NUM: Record<OnMissing, number> = {
  fail: 1,
  import_capsule_to_fresh: 2,
  start_fresh: 3,
};
const NUM_TO_ON_MISSING: Record<number, OnMissing> = {
  0: "fail",
  1: "fail",
  2: "import_capsule_to_fresh",
  3: "start_fresh",
};

const TASK_STATUS_TO_NUM: Record<TaskStatus, number> = {
  completed: 1,
  failed: 2,
  cancelled: 3,
};
const NUM_TO_TASK_STATUS: Record<number, TaskStatus> = {
  0: "completed",
  1: "completed",
  2: "failed",
  3: "cancelled",
};

const TASK_STATE_TO_NUM: Record<TaskState, number> = {
  queued: 1,
  running: 2,
  completed: 3,
  failed: 4,
  cancelled: 5,
};
const NUM_TO_TASK_STATE: Record<number, TaskState> = {
  0: "queued",
  1: "queued",
  2: "running",
  3: "completed",
  4: "failed",
  5: "cancelled",
};

const TURN_ROLE_TO_NUM: Record<TurnRole, number> = {
  system: 1,
  user: 2,
  assistant: 3,
  tool: 4,
};
const NUM_TO_TURN_ROLE: Record<number, TurnRole> = {
  0: "user",
  1: "system",
  2: "user",
  3: "assistant",
  4: "tool",
};

const IMPORT_MODE_TO_NUM: Record<ImportMode, number> = {
  native_resume: 1,
  prompt_envelope: 2,
};
const NUM_TO_IMPORT_MODE: Record<number, ImportMode> = {
  0: "prompt_envelope",
  1: "native_resume",
  2: "prompt_envelope",
};

const SLOT_STATE_TO_NUM: Record<SlotState, number> = {
  idle: 1,
  busy: 2,
  draining: 3,
};
const NUM_TO_SLOT_STATE: Record<number, SlotState> = {
  0: "idle",
  1: "idle",
  2: "busy",
  3: "draining",
};

// ---------------------------------------------------------------------------
// Low-level proto3 wire primitives
// ---------------------------------------------------------------------------

export const MAX_FRAME_BYTES = 16 * 1024 * 1024;
const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);

class Writer {
  private buf = new Uint8Array(256);
  private len = 0;

  private grow(extra: number): void {
    const needed = this.len + extra;
    if (needed <= this.buf.length) return;
    let cap = this.buf.length;
    while (cap < needed) cap *= 2;
    const next = new Uint8Array(cap);
    next.set(this.buf.subarray(0, this.len), 0);
    this.buf = next;
  }

  private pushByte(b: number): void {
    this.grow(1);
    this.buf[this.len++] = b;
  }

  varint(value: number | bigint): void {
    let v: bigint;
    if (typeof value === "bigint") {
      v = BigInt.asUintN(64, value);
    } else {
      if (!Number.isFinite(value)) {
        throw new ProtoDecodeError("varint value must be finite");
      }
      v = BigInt.asUintN(64, BigInt(Math.trunc(value)));
    }
    this.grow(10);
    for (;;) {
      const byte = Number(v & 0x7fn);
      v >>= 7n;
      if (v !== 0n) {
        this.buf[this.len++] = byte | 0x80;
      } else {
        this.buf[this.len++] = byte;
        break;
      }
    }
  }

  tag(fieldNo: number, wireType: number): void {
    this.varint((fieldNo << 3) | wireType);
  }

  uintField(fieldNo: number, value: number, force = false): void {
    if (force || value !== 0) {
      this.tag(fieldNo, WIRE_VARINT);
      this.varint(value);
    }
  }

  int32Field(fieldNo: number, value: number, force = false): void {
    if (force || value !== 0) {
      if (!Number.isFinite(value)) {
        throw new ProtoDecodeError("int32 value must be finite");
      }
      this.tag(fieldNo, WIRE_VARINT);
      this.varint(BigInt.asUintN(64, BigInt(Math.trunc(value))));
    }
  }

  boolField(fieldNo: number, value: boolean, force = false): void {
    if (force || value) {
      this.tag(fieldNo, WIRE_VARINT);
      this.pushByte(value ? 1 : 0);
    }
  }

  doubleField(fieldNo: number, value: number, force = false): void {
    if (force || value !== 0) {
      this.tag(fieldNo, WIRE_FIXED64);
      this.grow(8);
      new DataView(this.buf.buffer, this.buf.byteOffset + this.len, 8).setFloat64(0, value, true);
      this.len += 8;
    }
  }

  bytesField(fieldNo: number, data: Uint8Array, force = false): void {
    if (force || data.length > 0) {
      this.tag(fieldNo, WIRE_BYTES);
      this.varint(data.length);
      this.grow(data.length);
      this.buf.set(data, this.len);
      this.len += data.length;
    }
  }

  stringField(fieldNo: number, text: string, force = false): void {
    if (force || text !== "") {
      this.bytesField(fieldNo, textEncoder.encode(text), force);
    }
  }

  mapStringString(fieldNo: number, map?: Record<string, string>): void {
    if (!map) return;
    const keys = Object.keys(map).sort();
    for (const k of keys) {
      const entry = new Writer();
      entry.stringField(1, k);
      entry.stringField(2, map[k] ?? "");
      this.bytesField(fieldNo, entry.finish(), true);
    }
  }

  finish(): Uint8Array {
    return this.buf.slice(0, this.len);
  }
}

export function encodeVarint(value: number | bigint): Uint8Array {
  const w = new Writer();
  w.varint(value);
  return w.finish();
}

export function decodeVarint(buf: Uint8Array, pos: number): [bigint, number] {
  let result = 0n;
  let shift = 0n;
  const end = buf.length;
  while (pos < end) {
    const b = buf[pos]!;
    pos += 1;
    if (shift === 63n && b > 0x01) throw new ProtoDecodeError("varint overflow");
    result |= BigInt(b & 0x7f) << shift;
    if ((b & 0x80) === 0) return [result, pos];
    shift += 7n;
    if (shift >= 70n) throw new ProtoDecodeError("varint overflow");
  }
  throw new ProtoDecodeError("truncated varint");
}

function asSafeNumber(v: bigint): number {
  if (v < 0n || v > MAX_SAFE_BIGINT) {
    throw new ProtoDecodeError("integer exceeds safe JS range");
  }
  return Number(v);
}

function setMapEntry(target: Record<string, string>, k: string, v: string): void {
  if (k === "__proto__" || k === "constructor" || k === "prototype") {
    throw new ProtoDecodeError(`forbidden map key ${JSON.stringify(k)}`);
  }
  Object.defineProperty(target, k, { value: v, enumerable: true, writable: true, configurable: true });
}

function asInt32(v: bigint): number {
  const low = Number(v & 0xffffffffn);
  return (low & 0x80000000) !== 0 ? low - 0x100000000 : low;
}

interface Field {
  fieldNo: number;
  wireType: number;
  varint?: bigint;
  bytes?: Uint8Array;
}

function iterFields(buf: Uint8Array): Field[] {
  const out: Field[] = [];
  let pos = 0;
  const end = buf.length;
  while (pos < end) {
    const [tag, nextPos] = decodeVarint(buf, pos);
    pos = nextPos;
    const fieldNo = Number(tag >> 3n);
    const wireType = Number(tag & 7n);
    if (fieldNo === 0) throw new ProtoDecodeError("invalid field number 0");
    if (wireType === WIRE_VARINT) {
      const [v, p2] = decodeVarint(buf, pos);
      pos = p2;
      out.push({ fieldNo, wireType, varint: v });
    } else if (wireType === WIRE_FIXED64) {
      if (pos + 8 > end) throw new ProtoDecodeError("truncated fixed64");
      out.push({ fieldNo, wireType, bytes: buf.subarray(pos, pos + 8) });
      pos += 8;
    } else if (wireType === WIRE_BYTES) {
      const [lenBig, p2] = decodeVarint(buf, pos);
      if (lenBig > BigInt(MAX_FRAME_BYTES)) throw new ProtoDecodeError("length-delimited field exceeds maximum size");
      const len = Number(lenBig);
      pos = p2;
      if (pos + len > end) throw new ProtoDecodeError("truncated length-delimited field");
      out.push({ fieldNo, wireType, bytes: buf.subarray(pos, pos + len) });
      pos += len;
    } else if (wireType === WIRE_FIXED32) {
      if (pos + 4 > end) throw new ProtoDecodeError("truncated fixed32");
      out.push({ fieldNo, wireType, bytes: buf.subarray(pos, pos + 4) });
      pos += 4;
    } else if (wireType === WIRE_START_GROUP || wireType === WIRE_END_GROUP) {
      throw new ProtoDecodeError("deprecated group wire type unsupported");
    } else {
      throw new ProtoDecodeError(`unknown wire type ${wireType}`);
    }
  }
  return out;
}

function expectBytes(f: Field): Uint8Array {
  if (f.wireType !== WIRE_BYTES || f.bytes === undefined) {
    throw new ProtoDecodeError(`expected length-delimited wire type, got ${f.wireType}`);
  }
  return f.bytes;
}

function expectVarint(f: Field): bigint {
  if (f.wireType !== WIRE_VARINT || f.varint === undefined) {
    throw new ProtoDecodeError(`expected varint wire type, got ${f.wireType}`);
  }
  return f.varint;
}

function expectDouble(f: Field): number {
  if (f.wireType !== WIRE_FIXED64 || f.bytes === undefined) {
    throw new ProtoDecodeError(`expected fixed64 wire type, got ${f.wireType}`);
  }
  const view = new DataView(f.bytes.buffer, f.bytes.byteOffset, 8);
  return view.getFloat64(0, true);
}

function decodeStr(f: Field): string {
  try {
    return textDecoder.decode(expectBytes(f));
  } catch (err) {
    throw new ProtoDecodeError(`invalid UTF-8 string: ${String(err)}`);
  }
}

function decodeMapEntry(buf: Uint8Array): [string, string] {
  let k = "";
  let v = "";
  for (const f of iterFields(buf)) {
    if (f.fieldNo === 1) k = decodeStr(f);
    else if (f.fieldNo === 2) v = decodeStr(f);
  }
  return [k, v];
}

export class LengthDelimitedFrameDecoder {
  private buf = new Uint8Array(0);
  private head = 0;
  private tail = 0;

  constructor(private readonly maxFrameBytes = MAX_FRAME_BYTES) {}

  get hasPending(): boolean {
    return this.tail > this.head;
  }

  private append(chunk: Uint8Array): void {
    const unread = this.tail - this.head;
    const needed = unread + chunk.length;
    if (needed > this.maxFrameBytes + 16) {
      throw new ProtoDecodeError("protobuf frame exceeds maximum size");
    }
    if (this.buf.length - this.tail < chunk.length) {
      if (this.buf.length >= needed) {
        this.buf.copyWithin(0, this.head, this.tail);
      } else {
        let cap = Math.max(256, this.buf.length);
        while (cap < needed) cap *= 2;
        const next = new Uint8Array(cap);
        next.set(this.buf.subarray(this.head, this.tail), 0);
        this.buf = next;
      }
      this.head = 0;
      this.tail = unread;
    }
    this.buf.set(chunk, this.tail);
    this.tail += chunk.length;
  }

  push(chunk: Uint8Array): Uint8Array[] {
    if (chunk.length > 0) this.append(chunk);
    const frames: Uint8Array[] = [];
    const view = this.buf.subarray(this.head, this.tail);
    let pos = 0;
    while (pos < view.length) {
      let lengthBig: bigint;
      let bodyStart: number;
      try {
        [lengthBig, bodyStart] = decodeVarint(view, pos);
      } catch (err) {
        if (err instanceof ProtoDecodeError && err.message.includes("truncated")) break;
        throw err;
      }
      if (lengthBig > BigInt(this.maxFrameBytes)) {
        throw new ProtoDecodeError("protobuf frame length exceeds maximum size");
      }
      const len = Number(lengthBig);
      const bodyEnd = bodyStart + len;
      if (bodyEnd > view.length) break;
      frames.push(view.slice(bodyStart, bodyEnd));
      pos = bodyEnd;
    }
    this.head += pos;
    if (this.head === this.tail) {
      this.head = 0;
      this.tail = 0;
    } else if (this.head > 4096 && this.head * 2 >= this.buf.length) {
      const unread = this.tail - this.head;
      this.buf.copyWithin(0, this.head, this.tail);
      this.head = 0;
      this.tail = unread;
    }
    return frames;
  }
}

export function encodeLengthDelimitedFrame(payload: Uint8Array): Uint8Array {
  const prefix = encodeVarint(payload.length);
  const out = new Uint8Array(prefix.length + payload.length);
  out.set(prefix, 0);
  out.set(payload, prefix.length);
  return out;
}

// ---------------------------------------------------------------------------
// Sub-message codecs
// ---------------------------------------------------------------------------

export function encodeHarness(harness: HarnessKind): Uint8Array {
  const w = new Writer();
  const num = HARNESS_TO_NUM[harness];
  if (num !== undefined) {
    w.uintField(1, num);
  } else if (harness.startsWith("custom:") && harness.length > "custom:".length) {
    w.uintField(1, 6);
    w.stringField(2, harness.slice("custom:".length));
  } else {
    throw new TypeError(`invalid harness ${JSON.stringify(harness)}`);
  }
  return w.finish();
}

export function decodeHarness(buf: Uint8Array): HarnessKind {
  let kind = 0;
  let customName = "";
  for (const f of iterFields(buf)) {
    if (f.fieldNo === 1) kind = asSafeNumber(expectVarint(f));
    else if (f.fieldNo === 2) customName = decodeStr(f);
  }
  if (kind === 6) {
    if (!customName) throw new ProtoDecodeError("custom harness missing custom_name");
    return `custom:${customName}`;
  }
  const resolved = NUM_TO_HARNESS[kind];
  if (!resolved) throw new ProtoDecodeError(`unknown harness kind ${kind}`);
  return resolved;
}

export function encodeHarnessCapabilities(caps: HarnessCapabilities): Uint8Array {
  const w = new Writer();
  w.boolField(1, Boolean(caps.streaming));
  w.boolField(2, Boolean(caps.native_resume));
  w.boolField(3, Boolean(caps.persistent_process));
  w.boolField(4, Boolean(caps.cooperative_cancel));
  w.boolField(5, Boolean(caps.permission_requests));
  w.boolField(6, Boolean(caps.mcp_servers));
  w.boolField(7, Boolean(caps.native_capsule_import));
  return w.finish();
}

export function decodeHarnessCapabilities(buf: Uint8Array): HarnessCapabilities {
  const caps: HarnessCapabilities = {
    streaming: false,
    native_resume: false,
    persistent_process: false,
    cooperative_cancel: false,
    permission_requests: false,
    mcp_servers: false,
    native_capsule_import: false,
  };
  for (const f of iterFields(buf)) {
    const v = expectVarint(f) !== 0n;
    switch (f.fieldNo) {
      case 1:
        caps.streaming = v;
        break;
      case 2:
        caps.native_resume = v;
        break;
      case 3:
        caps.persistent_process = v;
        break;
      case 4:
        caps.cooperative_cancel = v;
        break;
      case 5:
        caps.permission_requests = v;
        break;
      case 6:
        caps.mcp_servers = v;
        break;
      case 7:
        caps.native_capsule_import = v;
        break;
    }
  }
  return caps;
}

export function encodeSessionPolicy(policy: SessionPolicyJson): Uint8Array {
  const w = new Writer();
  if (policy.mode === "reuse_session") {
    const sub = new Writer();
    sub.stringField(1, policy.session_id);
    if (policy.expected_fence != null) sub.uintField(2, policy.expected_fence, true);
    if (policy.on_missing !== undefined) sub.uintField(3, ON_MISSING_TO_NUM[policy.on_missing]);
    w.bytesField(1, sub.finish(), true);
  } else if (policy.mode === "fresh_session") {
    const sub = new Writer();
    if (policy.reuse_warm_sandbox !== undefined) sub.boolField(1, policy.reuse_warm_sandbox, true);
    if (policy.workspace_mode !== undefined) sub.uintField(2, WORKSPACE_TO_NUM[policy.workspace_mode]);
    w.bytesField(2, sub.finish(), true);
  } else if (policy.mode === "fresh_sandbox") {
    const sub = new Writer();
    if (policy.min_tier !== undefined) sub.uintField(1, TIER_TO_NUM[policy.min_tier]);
    if (policy.teardown_on_complete !== undefined) sub.boolField(2, policy.teardown_on_complete, true);
    w.bytesField(3, sub.finish(), true);
  } else {
    throw new TypeError(`unknown session policy mode`);
  }
  return w.finish();
}

export function decodeSessionPolicy(buf: Uint8Array): SessionPolicyJson {
  for (const f of iterFields(buf)) {
    const raw = expectBytes(f);
    if (f.fieldNo === 1) {
      let sessionId = "";
      let expectedFence: number | undefined;
      let onMissing: OnMissing = "fail";
      for (const sf of iterFields(raw)) {
        if (sf.fieldNo === 1) sessionId = decodeStr(sf);
        else if (sf.fieldNo === 2) expectedFence = asSafeNumber(expectVarint(sf));
        else if (sf.fieldNo === 3) onMissing = NUM_TO_ON_MISSING[asSafeNumber(expectVarint(sf))] ?? "fail";
      }
      return expectedFence !== undefined
        ? { mode: "reuse_session", session_id: sessionId, expected_fence: expectedFence, on_missing: onMissing }
        : { mode: "reuse_session", session_id: sessionId, on_missing: onMissing };
    }
    if (f.fieldNo === 2) {
      let reuseWarm = true;
      let workspaceMode: WorkspaceIsolation = "clean_scratch";
      for (const sf of iterFields(raw)) {
        if (sf.fieldNo === 1) reuseWarm = expectVarint(sf) !== 0n;
        else if (sf.fieldNo === 2) workspaceMode = NUM_TO_WORKSPACE[asSafeNumber(expectVarint(sf))] ?? "clean_scratch";
      }
      return { mode: "fresh_session", reuse_warm_sandbox: reuseWarm, workspace_mode: workspaceMode };
    }
    if (f.fieldNo === 3) {
      let minTier: SandboxTier = "local_process";
      let teardown = true;
      for (const sf of iterFields(raw)) {
        if (sf.fieldNo === 1) minTier = NUM_TO_TIER[asSafeNumber(expectVarint(sf))] ?? "local_process";
        else if (sf.fieldNo === 2) teardown = expectVarint(sf) !== 0n;
      }
      return { mode: "fresh_sandbox", min_tier: minTier, teardown_on_complete: teardown };
    }
  }
  return { mode: "fresh_session", reuse_warm_sandbox: true, workspace_mode: "clean_scratch" };
}

function encodeCapsuleTurn(turn: CapsuleTurn): Uint8Array {
  const w = new Writer();
  w.uintField(1, TURN_ROLE_TO_NUM[turn.role]);
  w.stringField(2, turn.content);
  return w.finish();
}

function decodeCapsuleTurn(buf: Uint8Array): CapsuleTurn {
  let role: TurnRole = "user";
  let content = "";
  for (const f of iterFields(buf)) {
    if (f.fieldNo === 1) role = NUM_TO_TURN_ROLE[asSafeNumber(expectVarint(f))] ?? "user";
    else if (f.fieldNo === 2) content = decodeStr(f);
  }
  return { role, content };
}

export function encodeSessionCapsule(capsule: SessionCapsule): Uint8Array {
  const w = new Writer();
  w.uintField(1, capsule.version);
  w.stringField(2, capsule.session_id);
  w.bytesField(3, encodeHarness(capsule.source_harness), true);
  w.uintField(4, capsule.fence);
  w.uintField(5, capsule.exported_at_ms);
  for (const t of capsule.turns) w.bytesField(6, encodeCapsuleTurn(t), true);
  if (capsule.summary != null) w.stringField(7, capsule.summary, true);
  if (capsule.native_handle != null) w.stringField(8, capsule.native_handle, true);
  if (capsule.workspace_ref != null) w.stringField(9, capsule.workspace_ref, true);
  w.mapStringString(10, capsule.metadata);
  return w.finish();
}

export function decodeSessionCapsule(buf: Uint8Array): SessionCapsule {
  const out: SessionCapsule = {
    version: 0,
    session_id: "",
    source_harness: "acp_v1",
    fence: 0,
    exported_at_ms: 0,
    turns: [],
    summary: null,
    native_handle: null,
    workspace_ref: null,
    metadata: {},
  };
  for (const f of iterFields(buf)) {
    if (f.fieldNo === 1) out.version = asSafeNumber(expectVarint(f));
    else if (f.fieldNo === 2) out.session_id = decodeStr(f);
    else if (f.fieldNo === 3) out.source_harness = decodeHarness(expectBytes(f));
    else if (f.fieldNo === 4) out.fence = asSafeNumber(expectVarint(f));
    else if (f.fieldNo === 5) out.exported_at_ms = asSafeNumber(expectVarint(f));
    else if (f.fieldNo === 6) out.turns.push(decodeCapsuleTurn(expectBytes(f)));
    else if (f.fieldNo === 7) out.summary = decodeStr(f);
    else if (f.fieldNo === 8) out.native_handle = decodeStr(f);
    else if (f.fieldNo === 9) out.workspace_ref = decodeStr(f);
    else if (f.fieldNo === 10) {
      const [k, v] = decodeMapEntry(expectBytes(f));
      setMapEntry(out.metadata, k, v);
    }
  }
  return out;
}

export function encodeLossReport(report: LossReport): Uint8Array {
  const w = new Writer();
  w.bytesField(1, encodeHarness(report.source_harness), true);
  w.bytesField(2, encodeHarness(report.target_harness), true);
  w.uintField(3, IMPORT_MODE_TO_NUM[report.mode]);
  w.uintField(4, report.turns_carried);
  w.uintField(5, report.turns_dropped);
  w.boolField(6, report.native_state_dropped);
  for (const note of report.notes) w.stringField(7, note, true);
  return w.finish();
}

export function decodeLossReport(buf: Uint8Array): LossReport {
  const out: LossReport = {
    source_harness: "acp_v1",
    target_harness: "acp_v1",
    mode: "prompt_envelope",
    turns_carried: 0,
    turns_dropped: 0,
    native_state_dropped: false,
    notes: [],
  };
  for (const f of iterFields(buf)) {
    if (f.fieldNo === 1) out.source_harness = decodeHarness(expectBytes(f));
    else if (f.fieldNo === 2) out.target_harness = decodeHarness(expectBytes(f));
    else if (f.fieldNo === 3) out.mode = NUM_TO_IMPORT_MODE[asSafeNumber(expectVarint(f))] ?? "prompt_envelope";
    else if (f.fieldNo === 4) out.turns_carried = asSafeNumber(expectVarint(f));
    else if (f.fieldNo === 5) out.turns_dropped = asSafeNumber(expectVarint(f));
    else if (f.fieldNo === 6) out.native_state_dropped = expectVarint(f) !== 0n;
    else if (f.fieldNo === 7) out.notes.push(decodeStr(f));
  }
  return out;
}

export function encodeUsage(usage: Usage): Uint8Array {
  const w = new Writer();
  w.uintField(1, usage.input_tokens);
  w.uintField(2, usage.output_tokens);
  w.uintField(3, usage.cached_input_tokens);
  w.uintField(4, usage.cost_micro_usd);
  return w.finish();
}

export function decodeUsage(buf: Uint8Array): Usage {
  const u: Usage = { input_tokens: 0, output_tokens: 0, cached_input_tokens: 0, cost_micro_usd: 0 };
  for (const f of iterFields(buf)) {
    if (f.fieldNo === 1) u.input_tokens = asSafeNumber(expectVarint(f));
    else if (f.fieldNo === 2) u.output_tokens = asSafeNumber(expectVarint(f));
    else if (f.fieldNo === 3) u.cached_input_tokens = asSafeNumber(expectVarint(f));
    else if (f.fieldNo === 4) u.cost_micro_usd = asSafeNumber(expectVarint(f));
  }
  return u;
}

// ---------------------------------------------------------------------------
// Primary API message codecs
// ---------------------------------------------------------------------------

export function encodeMcpServerSpec(spec: McpServerSpec): Uint8Array {
  const w = new Writer();
  w.stringField(1, spec.name);
  const t = spec.transport;
  if (!t || typeof t !== "object") {
    throw new TypeError("mcp_server transport is required");
  }
  if (t.type === "stdio") {
    const sub = new Writer();
    sub.stringField(1, t.command);
    if (t.args) {
      for (const arg of t.args) sub.stringField(2, arg, true);
    }
    sub.mapStringString(3, t.env);
    w.bytesField(2, sub.finish(), true);
  } else if (t.type === "http") {
    const sub = new Writer();
    sub.stringField(1, t.url);
    sub.mapStringString(2, t.headers);
    w.bytesField(3, sub.finish(), true);
  } else if (t.type === "sse") {
    const sub = new Writer();
    sub.stringField(1, t.url);
    sub.mapStringString(2, t.headers);
    w.bytesField(4, sub.finish(), true);
  } else {
    throw new TypeError(`unsupported mcp_server transport.type ${JSON.stringify((t as { type?: unknown }).type)}`);
  }
  return w.finish();
}

export function decodeMcpServerSpec(buf: Uint8Array): McpServerSpec {
  let name = "";
  let transport: McpTransportSpec | undefined;
  for (const f of iterFields(buf)) {
    if (f.fieldNo === 1) name = decodeStr(f);
    else if (f.fieldNo === 2) {
      let command = "";
      const args: string[] = [];
      const env: Record<string, string> = {};
      for (const sf of iterFields(expectBytes(f))) {
        if (sf.fieldNo === 1) command = decodeStr(sf);
        else if (sf.fieldNo === 2) args.push(decodeStr(sf));
        else if (sf.fieldNo === 3) {
          const [k, v] = decodeMapEntry(expectBytes(sf));
          setMapEntry(env, k, v);
        }
      }
      transport = {
        type: "stdio",
        command,
        ...(args.length > 0 ? { args } : {}),
        ...(Object.keys(env).length > 0 ? { env } : {}),
      };
    } else if (f.fieldNo === 3 || f.fieldNo === 4) {
      let url = "";
      const headers: Record<string, string> = {};
      for (const sf of iterFields(expectBytes(f))) {
        if (sf.fieldNo === 1) url = decodeStr(sf);
        else if (sf.fieldNo === 2) {
          const [k, v] = decodeMapEntry(expectBytes(sf));
          setMapEntry(headers, k, v);
        }
      }
      transport = {
        type: f.fieldNo === 3 ? "http" : "sse",
        url,
        ...(Object.keys(headers).length > 0 ? { headers } : {}),
      };
    }
  }
  if (!transport) {
    throw new ProtoDecodeError("mcp_server missing transport");
  }
  return { name, transport };
}

export function encodeTaskRequest(req: TaskRequest): Uint8Array {
  const w = new Writer();
  if (req.task_id) w.stringField(1, req.task_id);
  if (req.tenant_id != null) w.stringField(2, req.tenant_id, true);
  w.bytesField(3, encodeHarness(req.harness), true);
  if (req.fallback_harnesses) {
    for (const fb of req.fallback_harnesses) w.bytesField(4, encodeHarness(fb), true);
  }
  w.stringField(5, req.prompt);
  if (req.policy !== undefined) w.bytesField(6, encodeSessionPolicy(req.policy), true);
  if (req.multi_tenant !== undefined) w.boolField(7, req.multi_tenant);
  if (req.min_tier != null) w.uintField(8, TIER_TO_NUM[req.min_tier], true);
  if (req.required_capabilities !== undefined) {
    w.bytesField(9, encodeHarnessCapabilities(req.required_capabilities), true);
  }
  if (req.priority !== undefined) w.int32Field(10, req.priority);
  if (req.model != null) w.stringField(11, req.model, true);
  if (req.workspace != null) w.stringField(12, req.workspace, true);
  w.mapStringString(13, req.env);
  if (req.timeout_ms != null) w.uintField(14, req.timeout_ms, true);
  if (req.budget_micro_usd != null) w.uintField(15, req.budget_micro_usd, true);
  if (req.payer !== undefined) w.uintField(16, PAYER_TO_NUM[req.payer]);
  if (req.capsule != null) w.bytesField(17, encodeSessionCapsule(req.capsule), true);
  w.mapStringString(18, req.metadata);
  if (req.isolation_mode != null) w.uintField(19, ISOLATION_TO_NUM[req.isolation_mode], true);
  if (req.sandbox_tier != null) w.uintField(20, TIER_TO_NUM[req.sandbox_tier], true);
  if (req.mcp_servers) {
    for (const srv of req.mcp_servers) w.bytesField(21, encodeMcpServerSpec(srv), true);
  }
  return w.finish();
}

export function decodeTaskRequest(buf: Uint8Array): TaskRequest {
  const out: Record<string, unknown> = { prompt: "" };
  const fallbacks: HarnessKind[] = [];
  const env: Record<string, string> = {};
  const metadata: Record<string, string> = {};
  const mcpServers: McpServerSpec[] = [];
  for (const f of iterFields(buf)) {
    if (f.fieldNo === 1) {
      const s = decodeStr(f);
      if (s) out["task_id"] = s;
    } else if (f.fieldNo === 2) out["tenant_id"] = decodeStr(f);
    else if (f.fieldNo === 3) out["harness"] = decodeHarness(expectBytes(f));
    else if (f.fieldNo === 4) fallbacks.push(decodeHarness(expectBytes(f)));
    else if (f.fieldNo === 5) out["prompt"] = decodeStr(f);
    else if (f.fieldNo === 6) out["policy"] = decodeSessionPolicy(expectBytes(f));
    else if (f.fieldNo === 7) out["multi_tenant"] = expectVarint(f) !== 0n;
    else if (f.fieldNo === 8) {
      const t = asSafeNumber(expectVarint(f));
      if (t !== 0) out["min_tier"] = NUM_TO_TIER[t];
    } else if (f.fieldNo === 9) out["required_capabilities"] = decodeHarnessCapabilities(expectBytes(f));
    else if (f.fieldNo === 10) out["priority"] = asInt32(expectVarint(f));
    else if (f.fieldNo === 11) out["model"] = decodeStr(f);
    else if (f.fieldNo === 12) out["workspace"] = decodeStr(f);
    else if (f.fieldNo === 13) {
      const [k, v] = decodeMapEntry(expectBytes(f));
      setMapEntry(env, k, v);
    } else if (f.fieldNo === 14) out["timeout_ms"] = asSafeNumber(expectVarint(f));
    else if (f.fieldNo === 15) out["budget_micro_usd"] = asSafeNumber(expectVarint(f));
    else if (f.fieldNo === 16) out["payer"] = NUM_TO_PAYER[asSafeNumber(expectVarint(f))] ?? "managed_api";
    else if (f.fieldNo === 17) out["capsule"] = decodeSessionCapsule(expectBytes(f));
    else if (f.fieldNo === 18) {
      const [k, v] = decodeMapEntry(expectBytes(f));
      setMapEntry(metadata, k, v);
    } else if (f.fieldNo === 19) {
      const m = asSafeNumber(expectVarint(f));
      if (m !== 0) {
        const mode = NUM_TO_ISOLATION[m];
        if (!mode) throw new ProtoDecodeError(`unknown isolation_mode enum value ${m}`);
        out["isolation_mode"] = mode;
      }
    } else if (f.fieldNo === 20) {
      const t = asSafeNumber(expectVarint(f));
      if (t !== 0) {
        const tier = NUM_TO_TIER[t];
        if (!tier) throw new ProtoDecodeError(`unknown sandbox_tier enum value ${t}`);
        out["sandbox_tier"] = tier;
      }
    } else if (f.fieldNo === 21) {
      mcpServers.push(decodeMcpServerSpec(expectBytes(f)));
    }
  }
  if (fallbacks.length > 0) out["fallback_harnesses"] = fallbacks;
  if (Object.keys(env).length > 0) out["env"] = env;
  if (Object.keys(metadata).length > 0) out["metadata"] = metadata;
  if (mcpServers.length > 0) out["mcp_servers"] = mcpServers;
  return out as unknown as TaskRequest;
}

function encodeProvenance(p: ExecutionProvenance): Uint8Array {
  const w = new Writer();
  if (p.provider_used != null) w.stringField(1, p.provider_used, true);
  if (p.model_used != null) w.stringField(2, p.model_used, true);
  if (p.gateway_cache_hit) w.boolField(3, true);
  if (p.gateway_cache_status != null) w.stringField(4, p.gateway_cache_status, true);
  if (p.fallback_reason != null) w.stringField(5, p.fallback_reason, true);
  if (p.free_quota_exhausted) w.boolField(6, true);
  return w.finish();
}

function decodeProvenance(buf: Uint8Array): ExecutionProvenance {
  const out: ExecutionProvenance = {
    gateway_cache_hit: false,
    free_quota_exhausted: false,
  };
  for (const f of iterFields(buf)) {
    if (f.fieldNo === 1) out.provider_used = decodeStr(f);
    else if (f.fieldNo === 2) out.model_used = decodeStr(f);
    else if (f.fieldNo === 3) out.gateway_cache_hit = expectVarint(f) !== 0n;
    else if (f.fieldNo === 4) out.gateway_cache_status = decodeStr(f);
    else if (f.fieldNo === 5) out.fallback_reason = decodeStr(f);
    else if (f.fieldNo === 6) out.free_quota_exhausted = expectVarint(f) !== 0n;
  }
  return out;
}

export function encodeTaskResult(res: TaskResult): Uint8Array {
  const w = new Writer();
  w.stringField(1, res.task_id);
  w.stringField(2, res.session_id);
  w.stringField(3, res.slot_id);
  w.bytesField(4, encodeHarness(res.harness), true);
  w.uintField(5, TIER_TO_NUM[res.tier]);
  w.uintField(6, TASK_STATUS_TO_NUM[res.status]);
  w.stringField(7, res.output);
  if (res.error != null) w.stringField(8, res.error, true);
  w.uintField(9, res.fence);
  w.bytesField(10, encodeUsage(res.usage), true);
  if (res.auth_slot != null) w.stringField(11, res.auth_slot, true);
  if (res.loss_report != null) w.bytesField(12, encodeLossReport(res.loss_report), true);
  w.uintField(13, res.last_event_seq);
  if (res.tool_calls_count) w.uintField(14, res.tool_calls_count);
  if (res.tool_names) {
    for (const name of res.tool_names) w.stringField(15, name, true);
  }
  if (res.web_searches_count) w.uintField(16, res.web_searches_count);
  if (res.provenance != null) w.bytesField(17, encodeProvenance(res.provenance), true);
  return w.finish();
}

export function decodeTaskResult(buf: Uint8Array): TaskResult {
  const out: TaskResult = {
    task_id: "",
    session_id: "",
    slot_id: "",
    harness: "acp_v1",
    tier: "local_process",
    status: "completed",
    output: "",
    error: null,
    fence: 0,
    usage: { input_tokens: 0, output_tokens: 0, cached_input_tokens: 0, cost_micro_usd: 0 },
    auth_slot: null,
    loss_report: null,
    last_event_seq: 0,
  };
  const toolNames: string[] = [];
  for (const f of iterFields(buf)) {
    if (f.fieldNo === 1) out.task_id = decodeStr(f);
    else if (f.fieldNo === 2) out.session_id = decodeStr(f);
    else if (f.fieldNo === 3) out.slot_id = decodeStr(f);
    else if (f.fieldNo === 4) out.harness = decodeHarness(expectBytes(f));
    else if (f.fieldNo === 5) out.tier = NUM_TO_TIER[asSafeNumber(expectVarint(f))] ?? "local_process";
    else if (f.fieldNo === 6) out.status = NUM_TO_TASK_STATUS[asSafeNumber(expectVarint(f))] ?? "completed";
    else if (f.fieldNo === 7) out.output = decodeStr(f);
    else if (f.fieldNo === 8) out.error = decodeStr(f);
    else if (f.fieldNo === 9) out.fence = asSafeNumber(expectVarint(f));
    else if (f.fieldNo === 10) out.usage = decodeUsage(expectBytes(f));
    else if (f.fieldNo === 11) out.auth_slot = decodeStr(f);
    else if (f.fieldNo === 12) out.loss_report = decodeLossReport(expectBytes(f));
    else if (f.fieldNo === 13) out.last_event_seq = asSafeNumber(expectVarint(f));
    else if (f.fieldNo === 14) out.tool_calls_count = asSafeNumber(expectVarint(f));
    else if (f.fieldNo === 15) toolNames.push(decodeStr(f));
    else if (f.fieldNo === 16) out.web_searches_count = asSafeNumber(expectVarint(f));
    else if (f.fieldNo === 17) out.provenance = decodeProvenance(expectBytes(f));
  }
  if (toolNames.length > 0) out.tool_names = toolNames;
  return out;
}

export function encodeApiError(err: ErrorBody): Uint8Array {
  const w = new Writer();
  w.stringField(1, err.code);
  w.stringField(2, err.message);
  return w.finish();
}

export function decodeApiError(buf: Uint8Array): ErrorBody {
  let code = "";
  let message = "";
  for (const f of iterFields(buf)) {
    if (f.fieldNo === 1) code = decodeStr(f);
    else if (f.fieldNo === 2) message = decodeStr(f);
  }
  return { code, message };
}

export function encodeSubmitResponse(resp: SubmitResponse): Uint8Array {
  const w = new Writer();
  w.stringField(1, resp.task_id);
  w.stringField(2, resp.events_url);
  w.stringField(3, resp.status_url);
  if (resp.result != null) w.bytesField(4, encodeTaskResult(resp.result), true);
  return w.finish();
}

export function decodeSubmitResponse(buf: Uint8Array): SubmitResponse {
  const out: SubmitResponse = { task_id: "", events_url: "", status_url: "" };
  for (const f of iterFields(buf)) {
    if (f.fieldNo === 1) out.task_id = decodeStr(f);
    else if (f.fieldNo === 2) out.events_url = decodeStr(f);
    else if (f.fieldNo === 3) out.status_url = decodeStr(f);
    else if (f.fieldNo === 4) out.result = decodeTaskResult(expectBytes(f));
  }
  return out;
}

export function encodeTaskStatusResponse(status: TaskStatusResponse): Uint8Array {
  const w = new Writer();
  w.stringField(1, status.task_id);
  w.uintField(2, TASK_STATE_TO_NUM[status.state]);
  if (status.result != null) w.bytesField(3, encodeTaskResult(status.result), true);
  if (status.error != null) w.bytesField(4, encodeApiError(status.error), true);
  return w.finish();
}

export function decodeTaskStatusResponse(buf: Uint8Array): TaskStatusResponse {
  const out: TaskStatusResponse = { task_id: "", state: "queued", result: null, error: null };
  for (const f of iterFields(buf)) {
    if (f.fieldNo === 1) out.task_id = decodeStr(f);
    else if (f.fieldNo === 2) out.state = NUM_TO_TASK_STATE[asSafeNumber(expectVarint(f))] ?? "queued";
    else if (f.fieldNo === 3) out.result = decodeTaskResult(expectBytes(f));
    else if (f.fieldNo === 4) out.error = decodeApiError(expectBytes(f));
  }
  return out;
}

export function encodeCancelResponse(cancelled: boolean): Uint8Array {
  const w = new Writer();
  w.boolField(1, cancelled);
  return w.finish();
}

export function decodeCancelResponse(buf: Uint8Array): { cancelled: boolean } {
  let cancelled = false;
  for (const f of iterFields(buf)) {
    if (f.fieldNo === 1) cancelled = expectVarint(f) !== 0n;
  }
  return { cancelled };
}

export function encodeCloseSessionResponse(closed: boolean): Uint8Array {
  const w = new Writer();
  w.boolField(1, closed);
  return w.finish();
}

export function decodeCloseSessionResponse(buf: Uint8Array): { closed: boolean } {
  let closed = false;
  for (const f of iterFields(buf)) {
    if (f.fieldNo === 1) closed = expectVarint(f) !== 0n;
  }
  return { closed };
}

export function encodeSwarmEvent(ev: SwarmEvent): Uint8Array {
  const w = new Writer();
  w.uintField(1, ev.seq);
  w.stringField(2, ev.task_id);
  if (ev.session_id != null) w.stringField(3, ev.session_id, true);
  w.uintField(4, ev.ts_ms);

  const sub = new Writer();
  switch (ev.type) {
    case "queued":
      sub.uintField(1, ev.position);
      w.bytesField(10, sub.finish(), true);
      break;
    case "routed":
      sub.stringField(1, ev.slot_id);
      sub.bytesField(2, encodeHarness(ev.harness), true);
      sub.uintField(3, TIER_TO_NUM[ev.tier]);
      sub.stringField(4, ev.policy);
      w.bytesField(11, sub.finish(), true);
      break;
    case "session_started":
      sub.stringField(1, ev.session_id);
      sub.boolField(2, ev.reused);
      w.bytesField(12, sub.finish(), true);
      break;
    case "agent_message_chunk":
      sub.stringField(1, ev.text);
      w.bytesField(13, sub.finish(), true);
      break;
    case "agent_thought_chunk":
      sub.stringField(1, ev.text);
      w.bytesField(14, sub.finish(), true);
      break;
    case "tool_call":
      sub.stringField(1, ev.id);
      sub.stringField(2, ev.title);
      sub.stringField(3, ev.status);
      if (ev.kind !== undefined) sub.stringField(4, ev.kind, true);
      if (ev.target !== undefined) sub.stringField(5, ev.target, true);
      w.bytesField(15, sub.finish(), true);
      break;
    case "permission_decision":
      sub.stringField(1, ev.tool);
      sub.stringField(2, ev.decision);
      if (ev.tool_call_id !== undefined) sub.stringField(3, ev.tool_call_id, true);
      w.bytesField(16, sub.finish(), true);
      break;
    case "usage_update":
      sub.bytesField(1, encodeUsage(ev.usage), true);
      w.bytesField(17, sub.finish(), true);
      break;
    case "quota_rotated":
      sub.stringField(1, ev.from_slot);
      sub.stringField(2, ev.to_slot);
      sub.stringField(3, ev.reason);
      w.bytesField(18, sub.finish(), true);
      break;
    case "harness_fallback":
      sub.bytesField(1, encodeHarness(ev.from), true);
      sub.bytesField(2, encodeHarness(ev.to), true);
      sub.stringField(3, ev.reason);
      w.bytesField(19, sub.finish(), true);
      break;
    case "capsule_imported":
      sub.bytesField(1, encodeLossReport(ev.report), true);
      w.bytesField(20, sub.finish(), true);
      break;
    case "log":
      sub.stringField(1, ev.level);
      sub.stringField(2, ev.message);
      w.bytesField(21, sub.finish(), true);
      break;
    case "heartbeat":
      w.bytesField(22, new Uint8Array(0), true);
      break;
    case "finished":
      sub.uintField(1, TASK_STATUS_TO_NUM[ev.status]);
      if (ev.error != null) sub.stringField(2, ev.error, true);
      w.bytesField(23, sub.finish(), true);
      break;
    case "permission_requested":
      sub.stringField(1, ev.request_id);
      sub.stringField(2, ev.tool);
      sub.stringField(3, ev.input_digest);
      sub.stringField(4, ev.ui_nonce);
      if (ev.command !== undefined) sub.stringField(5, ev.command, true);
      w.bytesField(24, sub.finish(), true);
      break;
    case "question_asked":
      sub.stringField(1, ev.question_id);
      sub.stringField(2, ev.prompt);
      for (const opt of ev.options) sub.stringField(3, opt, true);
      w.bytesField(25, sub.finish(), true);
      break;
    case "session_steered":
      sub.stringField(1, ev.message_id);
      sub.stringField(2, ev.delivery_mode);
      w.bytesField(26, sub.finish(), true);
      break;
  }
  return w.finish();
}

export function decodeSwarmEvent(buf: Uint8Array): SwarmEvent {
  const header: Record<string, unknown> = { seq: 0, task_id: "", session_id: null, ts_ms: 0 };
  for (const f of iterFields(buf)) {
    if (f.fieldNo === 1) header["seq"] = asSafeNumber(expectVarint(f));
    else if (f.fieldNo === 2) header["task_id"] = decodeStr(f);
    else if (f.fieldNo === 3) header["session_id"] = decodeStr(f);
    else if (f.fieldNo === 4) header["ts_ms"] = asSafeNumber(expectVarint(f));
    else if (f.fieldNo === 10) {
      let position = 0;
      for (const sf of iterFields(expectBytes(f))) if (sf.fieldNo === 1) position = asSafeNumber(expectVarint(sf));
      Object.assign(header, { type: "queued", position });
    } else if (f.fieldNo === 11) {
      let slot_id = "";
      let harness: HarnessKind = "acp_v1";
      let tier: SandboxTier = "local_process";
      let policy = "";
      for (const sf of iterFields(expectBytes(f))) {
        if (sf.fieldNo === 1) slot_id = decodeStr(sf);
        else if (sf.fieldNo === 2) harness = decodeHarness(expectBytes(sf));
        else if (sf.fieldNo === 3) tier = NUM_TO_TIER[asSafeNumber(expectVarint(sf))] ?? "local_process";
        else if (sf.fieldNo === 4) policy = decodeStr(sf);
      }
      Object.assign(header, { type: "routed", slot_id, harness, tier, policy });
    } else if (f.fieldNo === 12) {
      let session_id = "";
      let reused = false;
      for (const sf of iterFields(expectBytes(f))) {
        if (sf.fieldNo === 1) session_id = decodeStr(sf);
        else if (sf.fieldNo === 2) reused = expectVarint(sf) !== 0n;
      }
      Object.assign(header, { type: "session_started", session_id, reused });
    } else if (f.fieldNo === 13 || f.fieldNo === 14) {
      let text = "";
      for (const sf of iterFields(expectBytes(f))) if (sf.fieldNo === 1) text = decodeStr(sf);
      Object.assign(header, { type: f.fieldNo === 13 ? "agent_message_chunk" : "agent_thought_chunk", text });
    } else if (f.fieldNo === 15) {
      let id = "";
      let title = "";
      let status = "";
      let kind: string | undefined;
      let target: string | undefined;
      for (const sf of iterFields(expectBytes(f))) {
        if (sf.fieldNo === 1) id = decodeStr(sf);
        else if (sf.fieldNo === 2) title = decodeStr(sf);
        else if (sf.fieldNo === 3) status = decodeStr(sf);
        else if (sf.fieldNo === 4) kind = decodeStr(sf);
        else if (sf.fieldNo === 5) target = decodeStr(sf);
      }
      Object.assign(header, {
        type: "tool_call",
        id,
        title,
        status,
        ...(kind !== undefined ? { kind } : {}),
        ...(target !== undefined ? { target } : {}),
      });
    } else if (f.fieldNo === 16) {
      let tool = "";
      let decision = "";
      let tool_call_id: string | undefined;
      for (const sf of iterFields(expectBytes(f))) {
        if (sf.fieldNo === 1) tool = decodeStr(sf);
        else if (sf.fieldNo === 2) decision = decodeStr(sf);
        else if (sf.fieldNo === 3) tool_call_id = decodeStr(sf);
      }
      Object.assign(header, {
        type: "permission_decision",
        tool,
        decision,
        ...(tool_call_id !== undefined ? { tool_call_id } : {}),
      });
    } else if (f.fieldNo === 17) {
      let usage = decodeUsage(new Uint8Array(0));
      for (const sf of iterFields(expectBytes(f))) if (sf.fieldNo === 1) usage = decodeUsage(expectBytes(sf));
      Object.assign(header, { type: "usage_update", usage });
    } else if (f.fieldNo === 18) {
      let from_slot = "";
      let to_slot = "";
      let reason = "";
      for (const sf of iterFields(expectBytes(f))) {
        if (sf.fieldNo === 1) from_slot = decodeStr(sf);
        else if (sf.fieldNo === 2) to_slot = decodeStr(sf);
        else if (sf.fieldNo === 3) reason = decodeStr(sf);
      }
      Object.assign(header, { type: "quota_rotated", from_slot, to_slot, reason });
    } else if (f.fieldNo === 19) {
      let from: HarnessKind = "acp_v1";
      let to: HarnessKind = "acp_v1";
      let reason = "";
      for (const sf of iterFields(expectBytes(f))) {
        if (sf.fieldNo === 1) from = decodeHarness(expectBytes(sf));
        else if (sf.fieldNo === 2) to = decodeHarness(expectBytes(sf));
        else if (sf.fieldNo === 3) reason = decodeStr(sf);
      }
      Object.assign(header, { type: "harness_fallback", from, to, reason });
    } else if (f.fieldNo === 20) {
      let report: LossReport | undefined;
      for (const sf of iterFields(expectBytes(f))) if (sf.fieldNo === 1) report = decodeLossReport(expectBytes(sf));
      Object.assign(header, { type: "capsule_imported", report });
    } else if (f.fieldNo === 21) {
      let level = "";
      let message = "";
      for (const sf of iterFields(expectBytes(f))) {
        if (sf.fieldNo === 1) level = decodeStr(sf);
        else if (sf.fieldNo === 2) message = decodeStr(sf);
      }
      Object.assign(header, { type: "log", level, message });
    } else if (f.fieldNo === 22) {
      expectBytes(f);
      Object.assign(header, { type: "heartbeat" });
    } else if (f.fieldNo === 23) {
      let status: TaskStatus = "completed";
      let error: string | null = null;
      for (const sf of iterFields(expectBytes(f))) {
        if (sf.fieldNo === 1) status = NUM_TO_TASK_STATUS[asSafeNumber(expectVarint(sf))] ?? "completed";
        else if (sf.fieldNo === 2) error = decodeStr(sf);
      }
      Object.assign(header, { type: "finished", status, error });
    } else if (f.fieldNo === 24) {
      let request_id = "";
      let tool = "";
      let input_digest = "";
      let ui_nonce = "";
      let command: string | undefined;
      for (const sf of iterFields(expectBytes(f))) {
        if (sf.fieldNo === 1) request_id = decodeStr(sf);
        else if (sf.fieldNo === 2) tool = decodeStr(sf);
        else if (sf.fieldNo === 3) input_digest = decodeStr(sf);
        else if (sf.fieldNo === 4) ui_nonce = decodeStr(sf);
        else if (sf.fieldNo === 5) command = decodeStr(sf);
      }
      Object.assign(header, {
        type: "permission_requested",
        request_id,
        tool,
        input_digest,
        ui_nonce,
        ...(command !== undefined ? { command } : {}),
      });
    } else if (f.fieldNo === 25) {
      let question_id = "";
      let prompt = "";
      const options: string[] = [];
      for (const sf of iterFields(expectBytes(f))) {
        if (sf.fieldNo === 1) question_id = decodeStr(sf);
        else if (sf.fieldNo === 2) prompt = decodeStr(sf);
        else if (sf.fieldNo === 3) options.push(decodeStr(sf));
      }
      Object.assign(header, { type: "question_asked", question_id, prompt, options });
    } else if (f.fieldNo === 26) {
      let message_id = "";
      let delivery_mode = "";
      for (const sf of iterFields(expectBytes(f))) {
        if (sf.fieldNo === 1) message_id = decodeStr(sf);
        else if (sf.fieldNo === 2) delivery_mode = decodeStr(sf);
      }
      Object.assign(header, { type: "session_steered", message_id, delivery_mode });
    }
  }
  return header as unknown as SwarmEvent;
}

export function encodeSlotStatus(slot: SlotStatus): Uint8Array {
  const w = new Writer();
  w.stringField(1, slot.slot_id);
  w.bytesField(2, encodeHarness(slot.harness), true);
  w.uintField(3, TIER_TO_NUM[slot.tier]);
  w.uintField(4, SLOT_STATE_TO_NUM[slot.state]);
  if (slot.session_id != null) w.stringField(5, slot.session_id, true);
  w.uintField(6, slot.tasks_served);
  w.boolField(7, slot.dedicated);
  return w.finish();
}

export function decodeSlotStatus(buf: Uint8Array): SlotStatus {
  const out: SlotStatus = {
    slot_id: "",
    harness: "acp_v1",
    tier: "local_process",
    state: "idle",
    session_id: null,
    tasks_served: 0,
    dedicated: false,
  };
  for (const f of iterFields(buf)) {
    if (f.fieldNo === 1) out.slot_id = decodeStr(f);
    else if (f.fieldNo === 2) out.harness = decodeHarness(expectBytes(f));
    else if (f.fieldNo === 3) out.tier = NUM_TO_TIER[asSafeNumber(expectVarint(f))] ?? "local_process";
    else if (f.fieldNo === 4) out.state = NUM_TO_SLOT_STATE[asSafeNumber(expectVarint(f))] ?? "idle";
    else if (f.fieldNo === 5) out.session_id = decodeStr(f);
    else if (f.fieldNo === 6) out.tasks_served = asSafeNumber(expectVarint(f));
    else if (f.fieldNo === 7) out.dedicated = expectVarint(f) !== 0n;
  }
  return out;
}

export function encodePoolStatus(pool: PoolStatus): Uint8Array {
  const w = new Writer();
  for (const s of pool.slots) w.bytesField(1, encodeSlotStatus(s), true);
  w.uintField(2, pool.queue_depth);
  w.uintField(3, pool.live_sessions);
  return w.finish();
}

export function decodePoolStatus(buf: Uint8Array): PoolStatus {
  const out: PoolStatus = { slots: [], queue_depth: 0, live_sessions: 0 };
  for (const f of iterFields(buf)) {
    if (f.fieldNo === 1) out.slots.push(decodeSlotStatus(expectBytes(f)));
    else if (f.fieldNo === 2) out.queue_depth = asSafeNumber(expectVarint(f));
    else if (f.fieldNo === 3) out.live_sessions = asSafeNumber(expectVarint(f));
  }
  return out;
}

export function encodeAuthSlotStatus(slot: AuthSlotStatus): Uint8Array {
  const w = new Writer();
  w.stringField(1, slot.slot_id);
  w.stringField(2, slot.provider);
  w.stringField(3, slot.account);
  w.uintField(4, PAYER_TO_NUM[slot.payer]);
  w.doubleField(5, slot.used_pct);
  if (slot.cooldown_until_ms != null) w.uintField(6, slot.cooldown_until_ms, true);
  if (slot.reset_at_ms != null) w.uintField(7, slot.reset_at_ms, true);
  w.uintField(8, slot.in_flight);
  w.uintField(9, slot.total_leases);
  w.uintField(10, slot.exhaustions);
  w.boolField(11, slot.healthy);
  return w.finish();
}

export function decodeAuthSlotStatus(buf: Uint8Array): AuthSlotStatus {
  const out: AuthSlotStatus = {
    slot_id: "",
    provider: "",
    account: "",
    payer: "managed_api",
    used_pct: 0,
    cooldown_until_ms: null,
    reset_at_ms: null,
    in_flight: 0,
    total_leases: 0,
    exhaustions: 0,
    healthy: false,
  };
  for (const f of iterFields(buf)) {
    if (f.fieldNo === 1) out.slot_id = decodeStr(f);
    else if (f.fieldNo === 2) out.provider = decodeStr(f);
    else if (f.fieldNo === 3) out.account = decodeStr(f);
    else if (f.fieldNo === 4) out.payer = NUM_TO_PAYER[asSafeNumber(expectVarint(f))] ?? "managed_api";
    else if (f.fieldNo === 5) out.used_pct = expectDouble(f);
    else if (f.fieldNo === 6) out.cooldown_until_ms = asSafeNumber(expectVarint(f));
    else if (f.fieldNo === 7) out.reset_at_ms = asSafeNumber(expectVarint(f));
    else if (f.fieldNo === 8) out.in_flight = asSafeNumber(expectVarint(f));
    else if (f.fieldNo === 9) out.total_leases = asSafeNumber(expectVarint(f));
    else if (f.fieldNo === 10) out.exhaustions = asSafeNumber(expectVarint(f));
    else if (f.fieldNo === 11) out.healthy = expectVarint(f) !== 0n;
  }
  return out;
}

function encodeBudgetScope(scope: BudgetScope): Uint8Array {
  const w = new Writer();
  w.stringField(1, scope.tenant);
  w.uintField(2, PAYER_TO_NUM[scope.payer]);
  return w.finish();
}

function decodeBudgetScope(buf: Uint8Array): BudgetScope {
  let tenant = "";
  let payer: PayerMode = "managed_api";
  for (const f of iterFields(buf)) {
    if (f.fieldNo === 1) tenant = decodeStr(f);
    else if (f.fieldNo === 2) payer = NUM_TO_PAYER[asSafeNumber(expectVarint(f))] ?? "managed_api";
  }
  return { tenant, payer };
}

export function encodeScopeSnapshot(entry: ScopeSnapshot): Uint8Array {
  const w = new Writer();
  w.bytesField(1, encodeBudgetScope(entry.scope), true);
  if (entry.budget_micro_usd != null) w.uintField(2, entry.budget_micro_usd, true);
  if (entry.remaining_micro_usd != null) w.uintField(3, entry.remaining_micro_usd, true);
  w.uintField(4, entry.reserved_micro_usd);
  w.uintField(5, entry.spent_micro_usd);
  w.uintField(6, entry.input_tokens);
  w.uintField(7, entry.output_tokens);
  w.uintField(8, entry.cached_input_tokens);
  w.uintField(9, entry.tasks);
  return w.finish();
}

export function decodeScopeSnapshot(buf: Uint8Array): ScopeSnapshot {
  const out: ScopeSnapshot = {
    scope: { tenant: "", payer: "managed_api" },
    budget_micro_usd: null,
    remaining_micro_usd: null,
    reserved_micro_usd: 0,
    spent_micro_usd: 0,
    input_tokens: 0,
    output_tokens: 0,
    cached_input_tokens: 0,
    tasks: 0,
  };
  for (const f of iterFields(buf)) {
    if (f.fieldNo === 1) out.scope = decodeBudgetScope(expectBytes(f));
    else if (f.fieldNo === 2) out.budget_micro_usd = asSafeNumber(expectVarint(f));
    else if (f.fieldNo === 3) out.remaining_micro_usd = asSafeNumber(expectVarint(f));
    else if (f.fieldNo === 4) out.reserved_micro_usd = asSafeNumber(expectVarint(f));
    else if (f.fieldNo === 5) out.spent_micro_usd = asSafeNumber(expectVarint(f));
    else if (f.fieldNo === 6) out.input_tokens = asSafeNumber(expectVarint(f));
    else if (f.fieldNo === 7) out.output_tokens = asSafeNumber(expectVarint(f));
    else if (f.fieldNo === 8) out.cached_input_tokens = asSafeNumber(expectVarint(f));
    else if (f.fieldNo === 9) out.tasks = asSafeNumber(expectVarint(f));
  }
  return out;
}

export function encodeQuotaStatus(quota: QuotaStatus): Uint8Array {
  const w = new Writer();
  for (const s of quota.auth_slots) w.bytesField(1, encodeAuthSlotStatus(s), true);
  for (const l of quota.ledger) w.bytesField(2, encodeScopeSnapshot(l), true);
  return w.finish();
}

export function decodeQuotaStatus(buf: Uint8Array): QuotaStatus {
  const out: QuotaStatus = { auth_slots: [], ledger: [] };
  for (const f of iterFields(buf)) {
    if (f.fieldNo === 1) out.auth_slots.push(decodeAuthSlotStatus(expectBytes(f)));
    else if (f.fieldNo === 2) out.ledger.push(decodeScopeSnapshot(expectBytes(f)));
  }
  return out;
}
