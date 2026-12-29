import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

import { SessionPolicy, taskRequest } from "../src/index.js";
import {
  LengthDelimitedFrameDecoder,
  ProtoDecodeError,
  decodeApiError,
  decodeCancelResponse,
  decodeCloseSessionResponse,
  decodeMcpServerSpec,
  decodePoolStatus,
  decodeQuotaStatus,
  decodeSessionCapsule,
  decodeSubmitResponse,
  decodeSwarmEvent,
  decodeTaskRequest,
  decodeTaskResult,
  decodeTaskStatusResponse,
  encodeApiError,
  encodeCancelResponse,
  encodeCloseSessionResponse,
  encodeLengthDelimitedFrame,
  encodeMcpServerSpec,
  encodePoolStatus,
  encodeQuotaStatus,
  encodeSessionCapsule,
  encodeSubmitResponse,
  encodeSwarmEvent,
  encodeTaskRequest,
  encodeTaskResult,
  encodeTaskStatusResponse,
} from "../src/proto.js";
import type { McpServerSpec, PoolStatus, QuotaStatus, SessionCapsule, SwarmEvent, TaskResult, TaskStatusResponse } from "../src/types.js";

describe("TypeScript Proto3 Wire Codec", () => {
  it("round-trips TaskRequest with negative int32 priority, optional fields, and sorted maps", () => {
    const capsule: SessionCapsule = {
      version: 1,
      session_id: "ses_abc",
      source_harness: "claude_code",
      fence: 7,
      exported_at_ms: 1_700_000_000_000,
      turns: [
        { role: "system", content: "be concise" },
        { role: "user", content: "hi" },
        { role: "assistant", content: "hello" },
        { role: "tool", content: "ok" },
      ],
      summary: "",
      native_handle: "nh-1",
      workspace_ref: null,
      metadata: { z: "last", a: "first", empty: "" },
    };
    const req = taskRequest("custom:echo", "do work", {
      task_id: "tsk_custom",
      tenant_id: "tenant-1",
      fallback_harnesses: ["codex", "open_code", "goose", "acp_v1"],
      policy: SessionPolicy.freshSession({ reuseWarmSandbox: false, workspaceMode: "ephemeral_worktree" }),
      multi_tenant: true,
      min_tier: "micro_vm",
      required_capabilities: {
        streaming: true,
        native_resume: false,
        persistent_process: true,
        cooperative_cancel: true,
        permission_requests: false,
        mcp_servers: true,
        native_capsule_import: false,
      },
      priority: -5,
      model: "model-x",
      workspace: "/work/repo",
      env: { B_KEY: "2", A_KEY: "1" },
      timeout_ms: 0,
      budget_micro_usd: 42_000,
      payer: "byok_api",
      capsule,
      metadata: { b: "2", a: "1" },
    });

    const wire = encodeTaskRequest(req);
    const back = decodeTaskRequest(wire);
    expect(back).toEqual(req);
    // Deterministic map ordering (A_KEY before B_KEY)
    const idxA = Buffer.from(wire).indexOf("A_KEY");
    const idxB = Buffer.from(wire).indexOf("B_KEY");
    expect(idxA).toBeGreaterThan(-1);
    expect(idxB).toBeGreaterThan(idxA);
  });

  it("round-trips isolation_mode and gvisor sandbox_tier", () => {
    const req = taskRequest("codex", "isolate me", {
      isolation_mode: "per_session_microvm",
      sandbox_tier: "gvisor",
    });
    expect(decodeTaskRequest(encodeTaskRequest(req))).toEqual(req);

    const shared = taskRequest("acp_v1", "share warm vm", {
      isolation_mode: "shared_sandbox",
      sandbox_tier: "micro_vm",
    });
    expect(decodeTaskRequest(encodeTaskRequest(shared))).toEqual(shared);

    // Unknown enum values for field 19 (isolation_mode) and field 20 (sandbox_tier) fail closed.
    expect(() => decodeTaskRequest(new Uint8Array([0x98, 0x01, 99]))).toThrow(ProtoDecodeError);
    expect(() => decodeTaskRequest(new Uint8Array([0xa0, 0x01, 99]))).toThrow(ProtoDecodeError);
  });

  it("round-trips TaskResult, TaskStatusResponse, SubmitResponse, Cancel/Close, ApiError", () => {
    const res: TaskResult = {
      task_id: "tsk_1",
      session_id: "ses_1",
      slot_id: "slot_0",
      harness: "codex",
      tier: "k8s_sandbox",
      status: "failed",
      output: "",
      error: "boom",
      fence: 9,
      usage: { input_tokens: 100, output_tokens: 50, cached_input_tokens: 25, cost_micro_usd: 1200 },
      auth_slot: "slot-a",
      loss_report: {
        source_harness: "codex",
        target_harness: "open_code",
        mode: "native_resume",
        turns_carried: 3,
        turns_dropped: 1,
        native_state_dropped: true,
        notes: ["truncated oldest"],
      },
      last_event_seq: 14,
    };
    expect(decodeTaskResult(encodeTaskResult(res))).toEqual(res);

    const status: TaskStatusResponse = {
      task_id: "tsk_1",
      state: "failed",
      result: res,
      error: { code: "HARNESS_ERROR", message: "boom" },
    };
    expect(decodeTaskStatusResponse(encodeTaskStatusResponse(status))).toEqual(status);

    const sub = { task_id: "tsk_1", events_url: "/v1/tasks/tsk_1/events", status_url: "/v1/tasks/tsk_1" };
    expect(decodeSubmitResponse(encodeSubmitResponse(sub))).toEqual(sub);
    expect(decodeCancelResponse(encodeCancelResponse(true))).toEqual({ cancelled: true });
    expect(decodeCloseSessionResponse(encodeCloseSessionResponse(true))).toEqual({ closed: true });
    expect(decodeApiError(encodeApiError({ code: "STALE_FENCE", message: "stale" }))).toEqual({
      code: "STALE_FENCE",
      message: "stale",
    });
    expect(decodeSessionCapsule(encodeSessionCapsule({
      version: 1,
      session_id: "s",
      source_harness: "goose",
      fence: 1,
      exported_at_ms: 10,
      turns: [],
      summary: null,
      native_handle: null,
      workspace_ref: null,
      metadata: {},
    }))).toEqual({
      version: 1,
      session_id: "s",
      source_harness: "goose",
      fence: 1,
      exported_at_ms: 10,
      turns: [],
      summary: null,
      native_handle: null,
      workspace_ref: null,
      metadata: {},
    });
  });

  it("round-trips all 14 SwarmEvent variants and length-delimited chunked frames", () => {
    const events: SwarmEvent[] = [
      { seq: 1, task_id: "t", session_id: null, ts_ms: 10, type: "queued", position: 0 },
      { seq: 2, task_id: "t", session_id: "s", ts_ms: 11, type: "routed", slot_id: "sl", harness: "codex", tier: "container", policy: "fresh_session" },
      { seq: 3, task_id: "t", session_id: "s", ts_ms: 12, type: "session_started", reused: true },
      { seq: 4, task_id: "t", session_id: "s", ts_ms: 13, type: "agent_message_chunk", text: "hello" },
      { seq: 5, task_id: "t", session_id: "s", ts_ms: 14, type: "agent_thought_chunk", text: "hmm" },
      { seq: 6, task_id: "t", session_id: "s", ts_ms: 15, type: "tool_call", id: "c1", title: "bash", status: "completed" },
      { seq: 7, task_id: "t", session_id: "s", ts_ms: 16, type: "permission_decision", tool: "fs", decision: "allow_once" },
      { seq: 8, task_id: "t", session_id: "s", ts_ms: 17, type: "usage_update", usage: { input_tokens: 1, output_tokens: 2, cached_input_tokens: 0, cost_micro_usd: 3 } },
      { seq: 9, task_id: "t", session_id: "s", ts_ms: 18, type: "quota_rotated", from_slot: "a", to_slot: "b", reason: "429" },
      { seq: 10, task_id: "t", session_id: "s", ts_ms: 19, type: "harness_fallback", from: "codex", to: "custom:echo", reason: "exhausted" },
      { seq: 11, task_id: "t", session_id: "s", ts_ms: 20, type: "capsule_imported", report: { source_harness: "codex", target_harness: "open_code", mode: "prompt_envelope", turns_carried: 2, turns_dropped: 0, native_state_dropped: false, notes: [] } },
      { seq: 12, task_id: "t", session_id: "s", ts_ms: 21, type: "log", level: "info", message: "ok" },
      { seq: 13, task_id: "t", session_id: null, ts_ms: 22, type: "heartbeat" },
      { seq: 14, task_id: "t", session_id: "s", ts_ms: 23, type: "finished", status: "cancelled", error: "user" },
    ];
    const framed = Buffer.concat(events.map((e) => Buffer.from(encodeLengthDelimitedFrame(encodeSwarmEvent(e)))));
    const decoder = new LengthDelimitedFrameDecoder();
    const decoded: SwarmEvent[] = [];
    for (let i = 0; i < framed.length; i += 3) {
      for (const frame of decoder.push(new Uint8Array(framed.subarray(i, i + 3)))) {
        decoded.push(decodeSwarmEvent(frame));
      }
    }
    expect(decoded).toEqual(events);
  });

  it("round-trips PoolStatus and QuotaStatus including IEEE-754 double and optional zero remaining", () => {
    const pool: PoolStatus = {
      slots: [
        { slot_id: "sl1", harness: "acp_v1", tier: "os_sandbox", state: "draining", session_id: null, tasks_served: 5, dedicated: true },
      ],
      queue_depth: 3,
      live_sessions: 0,
    };
    expect(decodePoolStatus(encodePoolStatus(pool))).toEqual(pool);

    const quota: QuotaStatus = {
      auth_slots: [
        {
          slot_id: "s1",
          provider: "codex",
          account: "acct",
          payer: "native_subscription",
          used_pct: 42.125,
          cooldown_until_ms: 0,
          reset_at_ms: null,
          in_flight: 2,
          total_leases: 99,
          exhaustions: 1,
          healthy: false,
        },
      ],
      ledger: [
        {
          scope: { tenant: "t1", payer: "managed_api" },
          budget_micro_usd: 1000,
          remaining_micro_usd: 0,
          reserved_micro_usd: 1000,
          spent_micro_usd: 0,
          input_tokens: 1,
          output_tokens: 2,
          cached_input_tokens: 3,
          tasks: 4,
        },
      ],
    };
    expect(decodeQuotaStatus(encodeQuotaStatus(quota))).toEqual(quota);
  });

  it("matches Rust prost golden wire vectors byte-for-byte across all messages", () => {
    const here = dirname(fileURLToPath(import.meta.url));
    const vectorsPath = resolve(here, "../../../proto/agent_swarm/v1/testdata/wire_vectors.json");
    const vectors = JSON.parse(readFileSync(vectorsPath, "utf8")) as Record<string, string>;

    const capsule: SessionCapsule = {
      version: 1,
      session_id: "ses_abc",
      source_harness: "claude_code",
      fence: 7,
      exported_at_ms: 1_700_000_000_000,
      turns: [
        { role: "system", content: "be concise" },
        { role: "user", content: "hi" },
        { role: "assistant", content: "hello" },
        { role: "tool", content: "ok" },
      ],
      summary: "",
      native_handle: "nh-1",
      workspace_ref: null,
      metadata: { a: "first", empty: "", z: "last" },
    };
    const req = taskRequest("custom:echo", "do work", {
      task_id: "tsk_custom",
      tenant_id: "tenant-1",
      fallback_harnesses: ["codex", "open_code", "goose", "acp_v1"],
      policy: SessionPolicy.freshSession({ reuseWarmSandbox: false, workspaceMode: "ephemeral_worktree" }),
      multi_tenant: true,
      min_tier: "micro_vm",
      required_capabilities: {
        streaming: true,
        native_resume: false,
        persistent_process: true,
        cooperative_cancel: true,
        permission_requests: false,
        mcp_servers: true,
        native_capsule_import: false,
      },
      priority: -5,
      model: "model-x",
      workspace: "/work/repo",
      env: { A_KEY: "1", B_KEY: "2" },
      timeout_ms: 0,
      budget_micro_usd: 42_000,
      payer: "byok_api",
      capsule,
      metadata: { a: "1", b: "2" },
    });
    const res: TaskResult = {
      task_id: "tsk_1",
      session_id: "ses_1",
      slot_id: "slot_0",
      harness: "codex",
      tier: "k8s_sandbox",
      status: "failed",
      output: "",
      error: "boom",
      fence: 9,
      usage: { input_tokens: 100, output_tokens: 50, cached_input_tokens: 25, cost_micro_usd: 1200 },
      auth_slot: "slot-a",
      loss_report: {
        source_harness: "codex",
        target_harness: "open_code",
        mode: "prompt_envelope",
        turns_carried: 3,
        turns_dropped: 1,
        native_state_dropped: true,
        notes: ["truncated tool output"],
      },
      last_event_seq: 42,
    };
    const status: TaskStatusResponse = {
      task_id: "tsk_1",
      state: "failed",
      result: res,
      error: { code: "TASK_NOT_FOUND", message: "missing" },
    };
    const sub = {
      task_id: "tsk_1",
      events_url: "/v1/tasks/tsk_1/events",
      status_url: "/v1/tasks/tsk_1",
      result: res,
    };
    const events: SwarmEvent[] = [
      { seq: 1, task_id: "t", session_id: null, ts_ms: 10, type: "queued", position: 2 },
      { seq: 2, task_id: "t", session_id: null, ts_ms: 11, type: "routed", slot_id: "sl1", harness: "custom:echo", tier: "container", policy: "fresh_session" },
      { seq: 3, task_id: "t", session_id: "s", ts_ms: 12, type: "session_started", reused: true },
      { seq: 4, task_id: "t", session_id: "s", ts_ms: 13, type: "agent_message_chunk", text: "hello" },
      { seq: 5, task_id: "t", session_id: "s", ts_ms: 14, type: "agent_thought_chunk", text: "hmm" },
      { seq: 6, task_id: "t", session_id: "s", ts_ms: 15, type: "tool_call", id: "c1", title: "bash", status: "completed" },
      { seq: 7, task_id: "t", session_id: "s", ts_ms: 16, type: "permission_decision", tool: "fs", decision: "allow_once" },
      { seq: 8, task_id: "t", session_id: "s", ts_ms: 17, type: "usage_update", usage: { input_tokens: 1, output_tokens: 2, cached_input_tokens: 0, cost_micro_usd: 3 } },
      { seq: 9, task_id: "t", session_id: "s", ts_ms: 18, type: "quota_rotated", from_slot: "a", to_slot: "b", reason: "429" },
      { seq: 10, task_id: "t", session_id: "s", ts_ms: 19, type: "harness_fallback", from: "codex", to: "custom:echo", reason: "exhausted" },
      { seq: 11, task_id: "t", session_id: "s", ts_ms: 20, type: "capsule_imported", report: { source_harness: "codex", target_harness: "open_code", mode: "prompt_envelope", turns_carried: 2, turns_dropped: 0, native_state_dropped: false, notes: [] } },
      { seq: 12, task_id: "t", session_id: "s", ts_ms: 21, type: "log", level: "info", message: "ok" },
      { seq: 13, task_id: "t", session_id: null, ts_ms: 22, type: "heartbeat" },
      { seq: 14, task_id: "t", session_id: "s", ts_ms: 23, type: "finished", status: "cancelled", error: "user" },
    ];
    const pool: PoolStatus = {
      slots: [
        { slot_id: "sl1", harness: "acp_v1", tier: "os_sandbox", state: "draining", session_id: null, tasks_served: 5, dedicated: true },
      ],
      queue_depth: 3,
      live_sessions: 0,
    };
    const quota: QuotaStatus = {
      auth_slots: [
        {
          slot_id: "s1",
          provider: "codex",
          account: "acct",
          payer: "native_subscription",
          used_pct: 42.125,
          cooldown_until_ms: 0,
          reset_at_ms: null,
          in_flight: 2,
          total_leases: 99,
          exhaustions: 1,
          healthy: false,
        },
      ],
      ledger: [
        {
          scope: { tenant: "t1", payer: "managed_api" },
          budget_micro_usd: 1000,
          remaining_micro_usd: 0,
          reserved_micro_usd: 1000,
          spent_micro_usd: 0,
          input_tokens: 1,
          output_tokens: 2,
          cached_input_tokens: 3,
          tasks: 4,
        },
      ],
    };

    const assertVector = <T>(name: string, encoded: Uint8Array, decode: (b: Uint8Array) => T, expected: T): void => {
      const hex = vectors[name];
      expect(hex, `${name} missing from wire_vectors.json`).toBeDefined();
      expect(Buffer.from(encoded).toString("hex"), `${name} wire mismatch`).toBe(hex);
      expect(decode(new Uint8Array(Buffer.from(hex ?? "", "hex")))).toEqual(expected);
    };

    assertVector("task_request", encodeTaskRequest(req), decodeTaskRequest, req);
    assertVector("session_capsule", encodeSessionCapsule(capsule), decodeSessionCapsule, capsule);
    assertVector("task_result", encodeTaskResult(res), decodeTaskResult, res);
    assertVector("task_status_response", encodeTaskStatusResponse(status), decodeTaskStatusResponse, status);
    assertVector("submit_response", encodeSubmitResponse(sub), decodeSubmitResponse, sub);
    assertVector("pool_status", encodePoolStatus(pool), decodePoolStatus, pool);
    assertVector("quota_status", encodeQuotaStatus(quota), decodeQuotaStatus, quota);
    assertVector("cancel_response", encodeCancelResponse(true), decodeCancelResponse, { cancelled: true });
    assertVector("close_session_response", encodeCloseSessionResponse(true), decodeCloseSessionResponse, { closed: true });
    assertVector(
      "api_error",
      encodeApiError({ code: "TASK_NOT_FOUND", message: "missing" }),
      decodeApiError,
      { code: "TASK_NOT_FOUND", message: "missing" },
    );

    const framedHex = vectors.swarm_events_framed;
    expect(framedHex).toBeDefined();
    const framed = Buffer.concat(events.map((e) => Buffer.from(encodeLengthDelimitedFrame(encodeSwarmEvent(e)))));
    expect(framed.toString("hex")).toBe(framedHex);
    const dec = new LengthDelimitedFrameDecoder();
    const decodedEvents = dec.push(new Uint8Array(Buffer.from(framedHex ?? "", "hex"))).map(decodeSwarmEvent);
    expect(decodedEvents).toEqual(events);
  });

  it("round-trips TaskRequest mcp_servers (http, sse, stdio) and TaskResult tool telemetry with empty-default compatibility", () => {
    const mcpServers: McpServerSpec[] = [
      {
        name: "platform",
        transport: {
          type: "http",
          url: "http://platform-api.example.svc.cluster.local:8501/api/v1/platform/mcp",
          headers: {
            Authorization: "Bearer mcp-canary-secret-1234",
            "X-Tenant": "t1",
          },
        },
      },
      {
        name: "events",
        transport: {
          type: "sse",
          url: "https://mcp.example.com/sse",
          headers: { "X-Api-Key": "sse-canary-secret" },
        },
      },
      {
        name: "local-tool",
        transport: {
          type: "stdio",
          command: "/usr/local/bin/mcp-helper",
          args: ["--stdio", "--read-only"],
          env: { MCP_SECRET: "stdio-canary-secret" },
        },
      },
    ];
    const req = taskRequest("acp_v1", "inspect market", {
      mcp_servers: mcpServers,
    });
    expect(decodeTaskRequest(encodeTaskRequest(req))).toEqual(req);

    // Empty mcp_servers encodes identically to omitted mcp_servers
    const reqEmptyMcp = taskRequest("acp_v1", "inspect market", { mcp_servers: [] });
    const reqOmittedMcp = taskRequest("acp_v1", "inspect market");
    expect(encodeTaskRequest(reqEmptyMcp)).toEqual(encodeTaskRequest(reqOmittedMcp));
    expect(decodeTaskRequest(encodeTaskRequest(reqEmptyMcp)).mcp_servers).toBeUndefined();

    // Missing transport rejects fail-closed; invalid transport.type never leaks secrets
    expect(() => decodeMcpServerSpec(new Uint8Array([0x0a, 0x01, 0x61]))).toThrow(ProtoDecodeError);
    expect(() =>
      encodeMcpServerSpec({
        name: "bad",
        transport: { type: "grpc", headers: { Authorization: "Bearer never-leak-this" } } as unknown as McpServerSpec["transport"],
      }),
    ).toThrow(/unsupported mcp_server transport\.type/);

    const baseRes: TaskResult = {
      task_id: "tsk_tools",
      session_id: "ses_tools",
      slot_id: "slot_0",
      harness: "acp_v1",
      tier: "gvisor",
      status: "completed",
      output: "ok",
      error: null,
      fence: 2,
      usage: { input_tokens: 10, output_tokens: 20, cached_input_tokens: 0, cost_micro_usd: 5 },
      auth_slot: null,
      loss_report: null,
      last_event_seq: 9,
    };
    const resWithTools: TaskResult = {
      ...baseRes,
      tool_calls_count: 4,
      tool_names: ["read_file", "ping_quote"],
      web_searches_count: 2,
      provenance: {
        provider_used: "cloudflare_workers_ai",
        model_used: "@cf/meta/llama-3.3-70b-instruct-fp8-fast",
        gateway_cache_hit: true,
        gateway_cache_status: "HIT",
        free_quota_exhausted: false,
      },
    };
    expect(decodeTaskResult(encodeTaskResult(resWithTools))).toEqual(resWithTools);

    // Zero/empty tool telemetry fields preserve byte-for-byte compatibility with omitted defaults
    const resZeroTools: TaskResult = {
      ...baseRes,
      tool_calls_count: 0,
      tool_names: [],
      web_searches_count: 0,
    };
    expect(encodeTaskResult(resZeroTools)).toEqual(encodeTaskResult(baseRes));
    expect(decodeTaskResult(encodeTaskResult(resZeroTools))).toEqual(baseRes);
  });

  it("round-trips ToolCall kind/target and PermissionDecision tool_call_id", () => {
    const tc = {
      seq: 3,
      task_id: "tsk_1",
      session_id: "ses_1",
      ts_ms: 1700000000000,
      type: "tool_call" as const,
      id: "tc_42",
      title: "web_search",
      status: "completed",
      kind: "search",
      target: "NVDA",
    };
    expect(decodeSwarmEvent(encodeSwarmEvent(tc))).toEqual(tc);

    const perm = {
      seq: 4,
      task_id: "tsk_1",
      session_id: "ses_1",
      ts_ms: 1700000000001,
      type: "permission_decision" as const,
      tool: "web_search",
      decision: "allow_once",
      tool_call_id: "tc_42",
    };
    expect(decodeSwarmEvent(encodeSwarmEvent(perm))).toEqual(perm);
  });

  it("round-trips PermissionRequested, QuestionAsked, and SessionSteered events", () => {
    const events: SwarmEvent[] = [
      {
        seq: 10,
        task_id: "tsk_hitl",
        session_id: "ses_1",
        ts_ms: 1700000000010,
        type: "permission_requested",
        request_id: "perm_1",
        tool: "shell",
        input_digest: "a".repeat(64),
        ui_nonce: "nonce_1",
        command: "cargo test",
      },
      {
        seq: 11,
        task_id: "tsk_hitl",
        session_id: "ses_1",
        ts_ms: 1700000000011,
        type: "question_asked",
        question_id: "gate_1",
        prompt: "Proceed?",
        options: ["yes", "no"],
      },
      {
        seq: 12,
        task_id: "tsk_hitl",
        session_id: "ses_1",
        ts_ms: 1700000000012,
        type: "session_steered",
        message_id: "msg_1",
        delivery_mode: "deliver_on_next_step",
      },
    ];
    for (const ev of events) {
      expect(decodeSwarmEvent(encodeSwarmEvent(ev))).toEqual(ev);
    }
  });
});
