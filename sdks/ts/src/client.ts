import { SwarmApiError, SwarmError, SwarmStreamError } from "./errors.js";
import {
  LengthDelimitedFrameDecoder,
  PROTOBUF_CONTENT_TYPE,
  ProtoDecodeError,
  decodeApiError,
  decodeCancelResponse,
  decodeCloseSessionResponse,
  decodePoolStatus,
  decodeQuotaStatus,
  decodeSessionCapsule,
  decodeSubmitResponse,
  decodeSwarmEvent,
  decodeTaskResult,
  decodeTaskStatusResponse,
  encodeTaskRequest,
} from "./proto.js";
import { parseSseStream } from "./sse.js";
import {
  TERMINAL_EVENT,
  type Health,
  type PoolStatus,
  type QuotaStatus,
  type SessionCapsule,
  type SubmitResponse,
  type SwarmEvent,
  type TaskRequest,
  type TaskResult,
  type TaskStatusResponse,
} from "./types.js";

/** A `fetch`-compatible function (global `fetch` by default). */
export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

/** Wire encoding negotiated with `agent-swarmd`. */
export type WireFormat = "protobuf" | "json";

export interface SwarmClientOptions {
  /** Server root, e.g. `http://127.0.0.1:7878`. */
  baseUrl: string;
  /** Bearer token. Omit only for `/healthz`. */
  token?: string;
  /** Custom fetch implementation (defaults to `globalThis.fetch`). */
  fetch?: FetchLike;
  /** Extra headers on every request. */
  headers?: Record<string, string>;
  /** Default per-request timeout in ms (default 30 000). Not applied to `run` or streams. */
  timeoutMs?: number;
  /** Wire transport format (`"protobuf"` by default, or `"json"`). */
  wireFormat?: WireFormat;
}

export interface RequestOptions {
  /** Abort the request. */
  signal?: AbortSignal;
}

export interface RunOptions extends RequestOptions {
  /** Client-side timeout in ms (default: none; rely on `timeout_ms`). */
  timeoutMs?: number;
}

export interface StreamOptions extends RequestOptions {
  /** Skip events with `seq <= afterSeq` and resume from there (default 0). */
  afterSeq?: number;
  /** Reconnect transparently if the stream drops before `finished` (default true). */
  reconnect?: boolean;
  /** Consecutive reconnects without progress before giving up (default 5). */
  maxReconnects?: number;
  /** Base delay between reconnects in ms (default 250). */
  reconnectDelayMs?: number;
}

const USER_AGENT = "agent-swarm-ts/0.6.0";
const MAX_BODY_BYTES = 16 * 1024 * 1024;

function isLoopbackHost(host: string): boolean {
  const h = host.trim().toLowerCase().replace(/^\[|\]$/g, "");
  return h === "localhost" || h === "127.0.0.1" || h === "::1" || h.startsWith("127.");
}

function validateBaseUrl(raw: string, hasToken: boolean): string {
  if (!raw || /[\u0000-\u001f\u007f]/.test(raw)) {
    throw new TypeError("baseUrl must be a valid URL without control characters");
  }
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new TypeError("baseUrl must be a valid URL");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new TypeError(`unsupported baseUrl scheme ${parsed.protocol}`);
  }
  if (parsed.search || parsed.hash || parsed.username || parsed.password) {
    throw new TypeError("baseUrl must not contain credentials, query, or fragment");
  }
  if (hasToken && parsed.protocol === "http:" && !isLoopbackHost(parsed.hostname)) {
    throw new TypeError("refusing to send bearer token over plaintext http:// to a non-loopback host");
  }
  return raw.replace(/\/+$/, "");
}

function seg(id: string): string {
  if (!id || id === "." || id === ".." || id.includes("/") || id.includes("\\") || /[\u0000-\u001f\u007f]/.test(id)) {
    throw new TypeError("identifier must be a single safe path segment");
  }
  return encodeURIComponent(id);
}

function mediaType(resp: Response): string {
  return (resp.headers.get("content-type") ?? "").split(";")[0]?.trim().toLowerCase() ?? "";
}

function isProtobufType(media: string): boolean {
  return media === PROTOBUF_CONTENT_TYPE || media === "application/protobuf";
}

function decodeBase64(b64: string): Uint8Array {
  const bin = atob(b64.trim());
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function readBoundedBytes(resp: Response, maxBytes = MAX_BODY_BYTES): Promise<Uint8Array> {
  if (!resp.body) {
    const raw = new Uint8Array(await resp.arrayBuffer());
    if (raw.byteLength > maxBytes) {
      throw new SwarmApiError("PROTOCOL_ERROR", "response body exceeds maximum size", resp.status);
    }
    return raw;
  }
  const reader = resp.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        void reader.cancel().catch(() => undefined);
        throw new SwarmApiError("PROTOCOL_ERROR", "response body exceeds maximum size", resp.status);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason);
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = (): void => {
      clearTimeout(timer);
      reject(signal?.reason);
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

function combineSignals(signals: Array<AbortSignal | undefined>): AbortSignal | undefined {
  const list = signals.filter((s): s is AbortSignal => s !== undefined);
  if (list.length === 0) return undefined;
  if (list.length === 1) return list[0];
  return AbortSignal.any(list);
}

/**
 * Zero-dependency Protobuf/HTTP client for the agent-swarm v1 API.
 *
 * ```ts
 * const swarm = new SwarmClient({ baseUrl: "http://127.0.0.1:7878", token });
 * const first = await swarm.run(taskRequest("codex", "Create hello.ts"));
 * const next = await swarm.run(taskRequest("codex", "Add tests", {
 *   policy: SessionPolicy.reuse(first.session_id, { expectedFence: first.fence }),
 * }));
 * ```
 */
export class SwarmClient {
  private readonly baseUrl: string;
  private readonly fetchImpl: FetchLike;
  private readonly headers: Record<string, string>;
  private readonly timeoutMs: number;
  private readonly wireFormat: WireFormat;

  constructor(opts: SwarmClientOptions & { allowInsecureHttpToken?: boolean }) {
    if (!opts.baseUrl) throw new TypeError("baseUrl is required");
    this.baseUrl = validateBaseUrl(opts.baseUrl, Boolean(opts.token) && !opts.allowInsecureHttpToken);
    const f = opts.fetch ?? (globalThis.fetch as FetchLike | undefined);
    if (!f) throw new SwarmError("no fetch implementation available; pass options.fetch");
    this.fetchImpl = f;
    this.timeoutMs = opts.timeoutMs ?? 30_000;
    this.wireFormat = opts.wireFormat ?? "protobuf";
    if (this.wireFormat !== "protobuf" && this.wireFormat !== "json") {
      throw new TypeError(`invalid wireFormat ${JSON.stringify(this.wireFormat)}`);
    }
    const defaultAccept = this.wireFormat === "protobuf" ? PROTOBUF_CONTENT_TYPE : "application/json";
    const hdrs: Record<string, string> = { accept: defaultAccept, "user-agent": USER_AGENT };
    if (opts.headers) {
      for (const [k, v] of Object.entries(opts.headers)) {
        hdrs[k.toLowerCase()] = v;
      }
    }
    if (opts.token) hdrs["authorization"] = `Bearer ${opts.token}`;
    this.headers = hdrs;
  }

  // -- plumbing -------------------------------------------------------------

  private async request<T>(
    method: string,
    path: string,
    init: {
      body?: TaskRequest;
      pbDecoder?: (buf: Uint8Array) => T;
      acceptOverride?: string;
      includeAuth?: boolean;
      signal?: AbortSignal | undefined;
      timeoutMs?: number | null;
    } = {},
  ): Promise<T> {
    const headers: Record<string, string> = { ...this.headers };
    if (init.includeAuth === false) delete headers["authorization"];
    if (init.acceptOverride !== undefined) headers["accept"] = init.acceptOverride;
    const req: RequestInit = { method, headers, redirect: "error" };
    if (init.body !== undefined) {
      if (this.wireFormat === "protobuf") {
        headers["content-type"] = PROTOBUF_CONTENT_TYPE;
        const encoded = encodeTaskRequest(init.body);
        const bodyCopy = new Uint8Array(encoded.byteLength);
        bodyCopy.set(encoded);
        req.body = bodyCopy;
      } else {
        headers["content-type"] = "application/json";
        req.body = JSON.stringify(init.body);
      }
    }
    const timeout = init.timeoutMs === undefined ? this.timeoutMs : init.timeoutMs;
    const signal = combineSignals([
      init.signal,
      timeout != null && Number.isFinite(timeout) && timeout > 0 ? AbortSignal.timeout(timeout) : undefined,
    ]);
    if (signal) req.signal = signal;
    const resp = await this.fetchImpl(this.baseUrl + path, req);
    return (await SwarmClient.decode(resp, init.pbDecoder)) as T;
  }

  private static async decode<T>(resp: Response, pbDecoder?: (buf: Uint8Array) => T): Promise<unknown> {
    const raw = await readBoundedBytes(resp);
    if (isProtobufType(mediaType(resp))) {
      if (resp.ok) {
        if (!pbDecoder) {
          throw new SwarmApiError("PROTOCOL_ERROR", "unexpected protobuf response body", resp.status);
        }
        try {
          return pbDecoder(raw);
        } catch (err) {
          if (err instanceof ProtoDecodeError) {
            throw new SwarmApiError("PROTOCOL_ERROR", `malformed protobuf response: ${err.message}`, resp.status);
          }
          throw err;
        }
      }
      try {
        const err = decodeApiError(raw);
        return Promise.reject(
          new SwarmApiError(err.code || `HTTP_${resp.status}`, err.message.trim().slice(0, 512), resp.status),
        );
      } catch {
        return Promise.reject(new SwarmApiError(`HTTP_${resp.status}`, "", resp.status));
      }
    }

    const text = new TextDecoder("utf-8").decode(raw);
    let body: unknown = undefined;
    if (text) {
      try {
        body = JSON.parse(text);
      } catch {
        body = undefined;
      }
    }
    if (resp.ok) {
      if (body === undefined && text) {
        throw new SwarmApiError("PROTOCOL_ERROR", "expected a JSON response body", resp.status);
      }
      return body;
    }
    throw SwarmApiError.fromBody(resp.status, body, text);
  }

  // -- tasks ----------------------------------------------------------------

  /** Enqueue a task (HTTP 202). */
  submit(task: TaskRequest, opts: RequestOptions = {}): Promise<SubmitResponse> {
    return this.request("POST", "/v1/tasks", {
      body: task,
      pbDecoder: decodeSubmitResponse,
      signal: opts.signal,
    });
  }

  /**
   * Submit and block until the task finishes (`?wait=true`). Failed/cancelled
   * tasks resolve normally (inspect `status`/`error`); admission failures such
   * as `STALE_FENCE` reject with {@link SwarmApiError}.
   */
  run(task: TaskRequest, opts: RunOptions = {}): Promise<TaskResult> {
    return this.request("POST", "/v1/tasks?wait=true", {
      body: task,
      pbDecoder: decodeTaskResult,
      signal: opts.signal,
      timeoutMs: opts.timeoutMs ?? null,
    });
  }

  /** Task state and result. */
  getTask(taskId: string, opts: RequestOptions = {}): Promise<TaskStatusResponse> {
    return this.request("GET", `/v1/tasks/${seg(taskId)}`, {
      pbDecoder: decodeTaskStatusResponse,
      signal: opts.signal,
    });
  }

  /** Cancel a queued or running task. */
  async cancelTask(taskId: string, opts: RequestOptions = {}): Promise<boolean> {
    const r = await this.request<{ cancelled?: boolean }>("POST", `/v1/tasks/${seg(taskId)}/cancel`, {
      pbDecoder: decodeCancelResponse,
      signal: opts.signal,
    });
    return Boolean(r?.cancelled);
  }

  /**
   * Iterate a task's events (length-delimited Protobuf or SSE) until the terminal
   * `finished` event. If the connection drops, reconnects with `after_seq` =
   * last seen seq (and `Last-Event-ID`), so each event is yielded once in order.
   */
  async *streamEvents(taskId: string, opts: StreamOptions = {}): AsyncGenerator<SwarmEvent, void, undefined> {
    const rawAfter = opts.afterSeq ?? 0;
    let lastSeq = Number.isFinite(rawAfter) ? Math.max(0, Math.trunc(rawAfter)) : 0;
    const reconnect = opts.reconnect ?? true;
    const maxReconnects = opts.maxReconnects ?? 5;
    const delay = opts.reconnectDelayMs ?? 250;
    let attempts = 0;
    for (;;) {
      const headers: Record<string, string> = {
        ...this.headers,
        accept:
          this.wireFormat === "protobuf"
            ? `${PROTOBUF_CONTENT_TYPE}, text/event-stream;q=0.9`
            : "text/event-stream",
        "cache-control": "no-cache",
      };
      if (lastSeq > 0) headers["last-event-id"] = String(lastSeq);
      const controller = new AbortController();
      const signal = combineSignals([opts.signal, controller.signal]);
      let progressed = false;
      let failure: string;
      let cause: unknown;
      try {
        const init: RequestInit = { method: "GET", headers, redirect: "error" };
        if (signal) init.signal = signal;
        const resp = await this.fetchImpl(
          `${this.baseUrl}/v1/tasks/${seg(taskId)}/events?after_seq=${lastSeq}`,
          init,
        );
        if (!resp.ok) {
          await SwarmClient.decode(resp);
        }
        if (!resp.body) throw new SwarmStreamError("response has no body", lastSeq);

        if (isProtobufType(mediaType(resp))) {
          const reader = resp.body.getReader();
          const framer = new LengthDelimitedFrameDecoder();
          const onAbort = (): void => {
            void reader.cancel().catch(() => undefined);
          };
          signal?.addEventListener("abort", onAbort, { once: true });
          try {
            for (;;) {
              const { done, value } = await reader.read();
              if (done) break;
              let frames: Uint8Array[];
              try {
                frames = framer.push(value);
              } catch (err) {
                throw new SwarmStreamError("malformed protobuf frame", lastSeq, { cause: err });
              }
              for (const frame of frames) {
                let event: SwarmEvent;
                try {
                  event = decodeSwarmEvent(frame);
                } catch (err) {
                  throw new SwarmStreamError("malformed protobuf event", lastSeq, { cause: err });
                }
                const seq = typeof event.seq === "number" && Number.isFinite(event.seq) ? event.seq : 0;
                if (seq && seq <= lastSeq) continue;
                if (seq > lastSeq) {
                  lastSeq = seq;
                  progressed = true;
                }
                yield event;
                if (event.type === TERMINAL_EVENT) {
                  controller.abort();
                  return;
                }
              }
            }
            if (framer.hasPending) {
              throw new SwarmStreamError("truncated protobuf event frame", lastSeq);
            }
          } finally {
            signal?.removeEventListener("abort", onAbort);
            try {
              await reader.cancel();
            } catch {
              /* already closed */
            }
            reader.releaseLock();
          }
        } else {
          const pbSse = (resp.headers.get("x-swarm-format") ?? "").trim().toLowerCase() === "protobuf";
          try {
            for await (const msg of parseSseStream(resp.body, signal)) {
              if (!msg.data) continue;
              let event: Record<string, unknown>;
              if (pbSse) {
                try {
                  event = decodeSwarmEvent(decodeBase64(msg.data)) as unknown as Record<string, unknown>;
                } catch (err) {
                  throw new SwarmStreamError("malformed protobuf SSE event", lastSeq, { cause: err });
                }
              } else {
                try {
                  event = JSON.parse(msg.data) as Record<string, unknown>;
                } catch (err) {
                  throw new SwarmStreamError("malformed event JSON", lastSeq, { cause: err });
                }
              }
              if (event === null || typeof event !== "object") continue;
              if (event["type"] === undefined && msg.event !== "message") event["type"] = msg.event;
              const rawSeq = event["seq"];
              const seq = typeof rawSeq === "number" && Number.isFinite(rawSeq) ? rawSeq : 0;
              if (seq && seq <= lastSeq) continue;
              if (seq > lastSeq) {
                lastSeq = seq;
                progressed = true;
              }
              yield event as unknown as SwarmEvent;
              if (event["type"] === TERMINAL_EVENT) {
                controller.abort();
                return;
              }
            }
          } catch (err) {
            if (err instanceof SwarmStreamError) throw err;
            if (err instanceof RangeError) {
              throw new SwarmStreamError("malformed SSE event: exceeds maximum size", lastSeq, { cause: err });
            }
            throw err;
          }
        }
        if (opts.signal?.aborted) throw opts.signal.reason;
        failure = "event stream ended before 'finished'";
      } catch (err) {
        if (err instanceof SwarmApiError || err instanceof SwarmStreamError) throw err;
        if (opts.signal?.aborted) throw err;
        failure = "event stream failed";
        cause = err;
      }
      attempts = progressed ? 0 : attempts + 1;
      if (!reconnect || attempts > maxReconnects) {
        throw new SwarmStreamError(failure, lastSeq, cause === undefined ? undefined : { cause });
      }
      await sleep(delay * Math.max(1, attempts), opts.signal);
    }
  }

  // -- sessions -------------------------------------------------------------

  /** Cooperatively cancel the in-flight turn of a live session. */
  async cancelSession(sessionId: string, opts: RequestOptions = {}): Promise<boolean> {
    const r = await this.request<{ cancelled?: boolean }>("POST", `/v1/sessions/${seg(sessionId)}/cancel`, {
      pbDecoder: decodeCancelResponse,
      signal: opts.signal,
    });
    return Boolean(r?.cancelled);
  }

  /** Export a portable capsule (pass as `TaskRequest.capsule` to hand off). */
  exportCapsule(sessionId: string, opts: RequestOptions = {}): Promise<SessionCapsule> {
    return this.request("GET", `/v1/sessions/${seg(sessionId)}/capsule`, {
      pbDecoder: decodeSessionCapsule,
      signal: opts.signal,
    });
  }

  /** Terminate a live session and release its slot. */
  async closeSession(sessionId: string, opts: RequestOptions = {}): Promise<boolean> {
    const r = await this.request<{ closed?: boolean }>("DELETE", `/v1/sessions/${seg(sessionId)}`, {
      pbDecoder: decodeCloseSessionResponse,
      signal: opts.signal,
    });
    return Boolean(r?.closed);
  }

  // -- operations -----------------------------------------------------------

  /** Warm-pool slots, queue depth and live sessions. */
  poolStatus(opts: RequestOptions = {}): Promise<PoolStatus> {
    return this.request("GET", "/v1/pool/status", {
      pbDecoder: decodePoolStatus,
      signal: opts.signal,
    });
  }

  /** Credential-slot rotation state and budget ledger (no secrets). */
  quotaStatus(opts: RequestOptions = {}): Promise<QuotaStatus> {
    return this.request("GET", "/v1/quota/status", {
      pbDecoder: decodeQuotaStatus,
      signal: opts.signal,
    });
  }

  /** Liveness probe (`/healthz`, unauthenticated). */
  health(opts: RequestOptions = {}): Promise<Health> {
    return this.request("GET", "/healthz", {
      acceptOverride: "application/json",
      includeAuth: false,
      signal: opts.signal,
    });
  }

  private async requestJson<T = Record<string, unknown>>(
    method: string,
    path: string,
    body?: Record<string, unknown>,
    opts: RequestOptions = {},
  ): Promise<T> {
    const headers: Record<string, string> = { ...this.headers, accept: "application/json" };
    const req: RequestInit = { method, headers, redirect: "error" };
    if (body !== undefined) {
      headers["content-type"] = "application/json";
      req.body = JSON.stringify(body);
    }
    const signal = combineSignals([
      opts.signal,
      Number.isFinite(this.timeoutMs) && this.timeoutMs > 0 ? AbortSignal.timeout(this.timeoutMs) : undefined,
    ]);
    if (signal) req.signal = signal;
    const resp = await this.fetchImpl(this.baseUrl + path, req);
    return (await SwarmClient.decode(resp)) as T;
  }

  // -- trajectory, tiering, workflow, HITL, checkpoints, memory, federation --

  getTaskTrajectory(taskId: string, opts: RequestOptions = {}): Promise<Record<string, unknown>> {
    return this.requestJson("GET", `/v1/tasks/${seg(taskId)}/trajectory`, undefined, opts);
  }

  modelTiers(opts: RequestOptions = {}): Promise<Record<string, unknown>> {
    return this.requestJson("GET", "/v1/models/tiers", undefined, opts);
  }

  selectModel(request: Record<string, unknown>, opts: RequestOptions = {}): Promise<Record<string, unknown>> {
    return this.requestJson("POST", "/v1/models/select", request, opts);
  }

  planWorkflow(executorCount = 1, opts: RequestOptions = {}): Promise<Record<string, unknown>> {
    return this.requestJson("POST", "/v1/models/plan-workflow", { executor_count: executorCount }, opts);
  }

  /** Replace live plan quota buckets and return utilization (admin only). */
  updateBuckets(buckets: readonly Record<string, unknown>[], opts: RequestOptions = {}): Promise<Record<string, unknown>> {
    return this.requestJson("POST", "/v1/models/buckets", { buckets }, opts);
  }

  /** Evaluate quota scheduling on the daemon clock (admin only). */
  schedulerTick(opts: RequestOptions = {}): Promise<Record<string, unknown>> {
    return this.requestJson("POST", "/v1/quota/scheduler/tick", {}, opts);
  }

  /** Record a tagged recovery probe evaluation (admin only). */
  recordProbeResult(
    planId: string, bucketId: string, evaluation: Record<string, unknown>, opts: RequestOptions = {},
  ): Promise<Record<string, unknown>> {
    return this.requestJson("POST", "/v1/quota/scheduler/probe-result", {
      plan_id: planId, bucket_id: bucketId, evaluation,
    }, opts);
  }

  createRun(request: Record<string, unknown>, opts: RequestOptions = {}): Promise<Record<string, unknown>> {
    return this.requestJson("POST", "/v1/workflow/runs", request, opts);
  }

  submitDag(request: Record<string, unknown>, opts: RequestOptions = {}): Promise<Record<string, unknown>> {
    return this.requestJson("POST", "/v1/workflow/dags", request, opts);
  }

  claimTask(request: Record<string, unknown>, opts: RequestOptions = {}): Promise<Record<string, unknown>> {
    return this.requestJson("POST", "/v1/workflow/tasks/claim", request, opts);
  }

  updateWorkflowTask(request: Record<string, unknown>, opts: RequestOptions = {}): Promise<Record<string, unknown>> {
    return this.requestJson("POST", "/v1/workflow/tasks/update", request, opts);
  }

  abandonDispatch(request: Record<string, unknown>, opts: RequestOptions = {}): Promise<Record<string, unknown>> {
    return this.requestJson("POST", "/v1/dispatches/abandon", request, opts);
  }

  releaseSlot(request: Record<string, unknown>, opts: RequestOptions = {}): Promise<Record<string, unknown>> {
    return this.requestJson("POST", "/v1/dispatches/release", request, opts);
  }

  postMessage(request: Record<string, unknown>, opts: RequestOptions = {}): Promise<Record<string, unknown>> {
    return this.requestJson("POST", "/v1/workflow/board/messages", request, opts);
  }

  readBoard(topic: string, limit = 50, opts: RequestOptions = {}): Promise<Record<string, unknown>> {
    return this.requestJson("POST", "/v1/workflow/board/read", { topic, limit }, opts);
  }

  startDeliberation(request: Record<string, unknown>, opts: RequestOptions = {}): Promise<Record<string, unknown>> {
    return this.requestJson("POST", "/v1/workflow/deliberations/start", request, opts);
  }

  proposeDeliberation(request: Record<string, unknown>, opts: RequestOptions = {}): Promise<Record<string, unknown>> {
    return this.requestJson("POST", "/v1/workflow/deliberations/propose", request, opts);
  }

  critiqueDeliberation(request: Record<string, unknown>, opts: RequestOptions = {}): Promise<Record<string, unknown>> {
    return this.requestJson("POST", "/v1/workflow/deliberations/critique", request, opts);
  }

  executeDeliberation(deliberationId: string, opts: RequestOptions = {}): Promise<Record<string, unknown>> {
    return this.requestJson("POST", "/v1/workflow/deliberations/execute", { deliberation_id: deliberationId }, opts);
  }

  createDecisionGate(request: Record<string, unknown>, opts: RequestOptions = {}): Promise<Record<string, unknown>> {
    return this.requestJson("POST", "/v1/hitl/decision-gates", request, opts);
  }

  listPendingPermissions(sessionId?: string, opts: RequestOptions = {}): Promise<Record<string, unknown>> {
    const qs = sessionId ? `?session_id=${encodeURIComponent(sessionId)}` : "";
    return this.requestJson("GET", `/v1/hitl/permissions${qs}`, undefined, opts);
  }

  resolvePermission(request: Record<string, unknown>, opts: RequestOptions = {}): Promise<Record<string, unknown>> {
    return this.requestJson("POST", "/v1/hitl/permissions/resolve", request, opts);
  }

  steerSession(sessionId: string, content: string, opts: RequestOptions = {}): Promise<Record<string, unknown>> {
    return this.requestJson("POST", `/v1/sessions/${seg(sessionId)}/steer`, { content }, opts);
  }

  queueFollowUp(sessionId: string, content: string, opts: RequestOptions = {}): Promise<Record<string, unknown>> {
    return this.requestJson("POST", `/v1/sessions/${seg(sessionId)}/follow-up`, { content }, opts);
  }

  answerQuestion(request: Record<string, unknown>, opts: RequestOptions = {}): Promise<Record<string, unknown>> {
    return this.requestJson("POST", "/v1/hitl/questions/answer", request, opts);
  }

  forkSession(
    sessionId: string,
    request: Record<string, unknown> = {},
    opts: RequestOptions = {},
  ): Promise<Record<string, unknown>> {
    return this.requestJson("POST", `/v1/sessions/${seg(sessionId)}/fork`, request, opts);
  }

  rewindSession(
    sessionId: string,
    request: Record<string, unknown> = {},
    opts: RequestOptions = {},
  ): Promise<Record<string, unknown>> {
    return this.requestJson("POST", `/v1/sessions/${seg(sessionId)}/rewind`, request, opts);
  }

  queryMemory(request: Record<string, unknown>, opts: RequestOptions = {}): Promise<Record<string, unknown>> {
    return this.requestJson("POST", "/v1/memory/query", request, opts);
  }

  proposeMemory(request: Record<string, unknown>, opts: RequestOptions = {}): Promise<Record<string, unknown>> {
    return this.requestJson("POST", "/v1/memory/propose", request, opts);
  }

  listFederatedDispatches(opts: RequestOptions = {}): Promise<Record<string, unknown>> {
    return this.requestJson("GET", "/v1/federation/dispatches", undefined, opts);
  }

  /** Raw Prometheus text from `/metrics`. */
  async metrics(opts: RequestOptions = {}): Promise<string> {
    const init: RequestInit = { method: "GET", headers: { ...this.headers, accept: "text/plain" }, redirect: "error" };
    const signal = combineSignals([
      opts.signal,
      Number.isFinite(this.timeoutMs) && this.timeoutMs > 0 ? AbortSignal.timeout(this.timeoutMs) : undefined,
    ]);
    if (signal) init.signal = signal;
    const resp = await this.fetchImpl(`${this.baseUrl}/metrics`, init);
    if (!resp.ok) await SwarmClient.decode(resp);
    return new TextDecoder("utf-8").decode(await readBoundedBytes(resp));
  }
}
