"""Async HTTP/Protobuf client for ``agent-swarmd``."""

from __future__ import annotations

import asyncio
import base64
import json
from typing import Any, AsyncIterator, Callable, Dict, Literal, Mapping, Optional, Union
from urllib.parse import quote

import httpx

from .errors import SwarmApiError, SwarmStreamError
from .proto import (
    PROTOBUF_CONTENT_TYPE,
    ProtoDecodeError,
    decode_api_error,
    decode_cancel_response,
    decode_close_session_response,
    decode_length_delimited_frames,
    decode_pool_status,
    decode_quota_status,
    decode_session_capsule,
    decode_submit_response,
    decode_swarm_event,
    decode_task_result,
    decode_task_status_response,
    encode_task_request,
)
from .sse import parse_sse
from .types import (
    TERMINAL_EVENT,
    Health,
    PoolStatus,
    QuotaStatus,
    SessionCapsule,
    SubmitResponse,
    SwarmEvent,
    TaskRequest,
    TaskResult,
    TaskStatusResponse,
)

__all__ = ["AsyncSwarmClient", "DEFAULT_TIMEOUT"]

#: Default per-request timeout (seconds). Blocking calls (``run``) and event
#: streams disable the read timeout instead.
DEFAULT_TIMEOUT = 30.0

_USER_AGENT = "agent-swarm-py/0.6.0"
_MAX_BODY_BYTES = 16 * 1024 * 1024


def _is_loopback_host(host: str) -> bool:
    h = host.strip().lower().strip("[]")
    return h in ("localhost", "127.0.0.1", "::1") or h.startswith("127.")


def _validate_base_url(base_url: str, *, has_token: bool) -> str:
    from urllib.parse import urlsplit

    if not base_url or any(ord(c) < 32 or ord(c) == 127 for c in base_url):
        raise ValueError("base_url must be a valid URL without control characters")
    parsed = urlsplit(base_url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"unsupported base_url scheme {parsed.scheme!r}")
    if not parsed.hostname:
        raise ValueError("base_url must include a host")
    if parsed.query or parsed.fragment or parsed.username or parsed.password:
        raise ValueError("base_url must not contain credentials, query, or fragment")
    if has_token and parsed.scheme == "http" and not _is_loopback_host(parsed.hostname):
        raise ValueError("refusing to send bearer token over plaintext http:// to a non-loopback host")
    return base_url.rstrip("/")


def _seg(value: str) -> str:
    """Percent-encode one path segment (rejecting traversal and control characters)."""
    if (
        not value
        or value in (".", "..")
        or "/" in value
        or "\\" in value
        or any(ord(c) < 32 or ord(c) == 127 for c in value)
    ):
        raise ValueError("identifier must be a single safe path segment")
    return quote(value, safe="")


def _media_type(resp: httpx.Response) -> str:
    return resp.headers.get("content-type", "").split(";")[0].strip().lower()


def _is_protobuf_type(media: str) -> bool:
    return media in (PROTOBUF_CONTENT_TYPE, "application/protobuf")


class AsyncSwarmClient:
    """Thin async Protobuf/HTTP client for the agent-swarm v1 control-plane API.

    Communicates with ``agent-swarmd`` over binary Protobuf
    (``application/x-protobuf``) defined in ``proto/agent_swarm/v1/swarm.proto``
    by default, with optional JSON/SSE interoperability.

    Args:
        base_url: Server root, e.g. ``http://127.0.0.1:7878``.
        token: Bearer token (sent as ``Authorization: Bearer <token>``). ``None``
            sends no credentials (only ``/healthz`` is unauthenticated).
        transport: Optional ``httpx.AsyncBaseTransport`` (e.g. a custom
            ``httpx.AsyncHTTPTransport`` or Unix-socket transport).
        timeout: Default request timeout in seconds.
        headers: Extra headers added to every request.
        client: Bring your own ``httpx.AsyncClient`` (``base_url``/``transport``
            are then ignored and the client is not closed by :meth:`aclose`).
        wire_format: ``"protobuf"`` (default, ``application/x-protobuf``) or
            ``"json"``.
    """

    def __init__(
        self,
        base_url: str,
        token: Optional[str] = None,
        *,
        transport: Optional[httpx.AsyncBaseTransport] = None,
        timeout: float = DEFAULT_TIMEOUT,
        headers: Optional[Mapping[str, str]] = None,
        client: Optional[httpx.AsyncClient] = None,
        wire_format: Literal["protobuf", "json"] = "protobuf",
        allow_insecure_http_token: bool = False,
    ) -> None:
        if wire_format not in ("protobuf", "json"):
            raise ValueError(f"invalid wire_format {wire_format!r}; expected 'protobuf' or 'json'")
        self._wire_format = wire_format
        default_accept = PROTOBUF_CONTENT_TYPE if wire_format == "protobuf" else "application/json"
        hdrs: Dict[str, str] = {"accept": default_accept, "user-agent": _USER_AGENT}
        if headers:
            for k, v in headers.items():
                hdrs[k.lower()] = v
        if token:
            hdrs["authorization"] = f"Bearer {token}"
        self._headers = hdrs
        self._timeout = timeout
        if client is not None:
            self._http = client
            self._owns_client = False
        else:
            clean_url = _validate_base_url(base_url, has_token=bool(token) and not allow_insecure_http_token)
            self._http = httpx.AsyncClient(
                base_url=clean_url,
                transport=transport,
                timeout=timeout,
                follow_redirects=False,
            )
            self._owns_client = True

    # -- lifecycle ---------------------------------------------------------

    async def aclose(self) -> None:
        """Close the underlying HTTP client (if owned)."""
        if self._owns_client:
            await self._http.aclose()

    async def __aenter__(self) -> "AsyncSwarmClient":
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    def __repr__(self) -> str:
        return f"AsyncSwarmClient(base_url={str(self._http.base_url)!r}, wire_format={self._wire_format!r})"

    # -- plumbing ----------------------------------------------------------

    async def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: Any = None,
        pb_decoder: Optional[Callable[[bytes], Any]] = None,
        accept_override: Optional[str] = None,
        params: Optional[Mapping[str, Any]] = None,
        timeout: Union[float, httpx.Timeout, None, object] = ...,
        include_auth: bool = True,
    ) -> Any:
        headers = dict(self._headers)
        if not include_auth:
            headers.pop("authorization", None)
        if accept_override is not None:
            headers["accept"] = accept_override
        kwargs: Dict[str, Any] = {"headers": headers}
        if json_body is not None:
            if self._wire_format == "protobuf":
                headers["content-type"] = PROTOBUF_CONTENT_TYPE
                kwargs["content"] = encode_task_request(json_body)
            else:
                kwargs["json"] = json_body
        if params:
            kwargs["params"] = params
        if timeout is not ...:
            kwargs["timeout"] = timeout
        async with self._http.stream(method, path, **kwargs) as resp:
            raw = await self._read_bounded(resp)
            return self._decode_bytes(resp, raw, pb_decoder=pb_decoder)

    @staticmethod
    async def _read_bounded(resp: httpx.Response, *, max_bytes: int = _MAX_BODY_BYTES) -> bytes:
        chunks = bytearray()
        async for chunk in resp.aiter_bytes():
            if len(chunks) + len(chunk) > max_bytes:
                raise SwarmApiError("PROTOCOL_ERROR", "response body exceeds maximum size", resp.status_code)
            chunks.extend(chunk)
        return bytes(chunks)

    @staticmethod
    def _decode(resp: httpx.Response, *, pb_decoder: Optional[Callable[[bytes], Any]] = None) -> Any:
        raw = resp.content
        if len(raw) > _MAX_BODY_BYTES:
            raise SwarmApiError("PROTOCOL_ERROR", "response body exceeds maximum size", resp.status_code)
        return AsyncSwarmClient._decode_bytes(resp, raw, pb_decoder=pb_decoder)

    @staticmethod
    def _decode_bytes(
        resp: httpx.Response, raw: bytes, *, pb_decoder: Optional[Callable[[bytes], Any]] = None
    ) -> Any:
        media = _media_type(resp)
        if _is_protobuf_type(media):
            if resp.is_success:
                if pb_decoder is None:
                    raise SwarmApiError("PROTOCOL_ERROR", "unexpected protobuf response body", resp.status_code)
                try:
                    return pb_decoder(raw)
                except ProtoDecodeError as exc:
                    raise SwarmApiError("PROTOCOL_ERROR", f"malformed protobuf response: {exc}", resp.status_code) from exc
            try:
                err = decode_api_error(raw)
            except ProtoDecodeError:
                err = {"code": f"HTTP_{resp.status_code}", "message": ""}
            code = err.get("code") or f"HTTP_{resp.status_code}"
            raise SwarmApiError(code, str(err.get("message", "")).strip()[:512], resp.status_code)

        body: Any = None
        text = raw.decode("utf-8", errors="replace")
        if text:
            try:
                body = json.loads(text)
            except ValueError:
                body = None
        if resp.is_success:
            if body is None and text:
                raise SwarmApiError("PROTOCOL_ERROR", "expected a JSON response body", resp.status_code)
            return body
        raise SwarmApiError.from_body(resp.status_code, body, text)

    # -- tasks -------------------------------------------------------------

    async def submit(self, task: Union[TaskRequest, Mapping[str, Any]]) -> SubmitResponse:
        """Enqueue a task. Returns ``{task_id, events_url, status_url}`` (HTTP 202)."""
        return await self._request("POST", "/v1/tasks", json_body=dict(task), pb_decoder=decode_submit_response)

    async def run(
        self,
        task: Union[TaskRequest, Mapping[str, Any]],
        *,
        timeout: Optional[float] = None,
    ) -> TaskResult:
        """Submit a task and block until it finishes (``?wait=true``).

        A ``failed``/``cancelled`` task is returned as a normal ``TaskResult``
        (inspect ``status``/``error``); admission failures such as
        ``STALE_FENCE`` or ``BUDGET_EXCEEDED`` raise :class:`SwarmApiError`.

        Args:
            timeout: Client-side read timeout in seconds; ``None`` waits
                indefinitely (rely on the task's own ``timeout_ms``).
        """
        t = httpx.Timeout(self._timeout, read=timeout)
        return await self._request(
            "POST",
            "/v1/tasks",
            json_body=dict(task),
            pb_decoder=decode_task_result,
            params={"wait": "true"},
            timeout=t,
        )

    async def get_task(self, task_id: str) -> TaskStatusResponse:
        """Fetch task state (``queued|running|completed|failed|cancelled``) and result."""
        return await self._request("GET", f"/v1/tasks/{_seg(task_id)}", pb_decoder=decode_task_status_response)

    async def cancel_task(self, task_id: str) -> bool:
        """Cancel a queued or running task. Returns whether anything was cancelled."""
        body = await self._request(
            "POST", f"/v1/tasks/{_seg(task_id)}/cancel", pb_decoder=decode_cancel_response
        )
        return bool(body.get("cancelled", False))

    async def stream_events(
        self,
        task_id: str,
        *,
        after_seq: int = 0,
        reconnect: bool = True,
        max_reconnects: int = 5,
        reconnect_delay: float = 0.25,
    ) -> AsyncIterator[SwarmEvent]:
        """Iterate a task's events (length-delimited Protobuf or SSE) until ``finished``.

        Events with ``seq <= after_seq`` are skipped. If the connection drops
        before ``finished``, the client reconnects with ``after_seq`` set to
        the last seen sequence number (and ``Last-Event-ID``), so every event
        is delivered exactly once and in order.

        Raises:
            SwarmApiError: Non-2xx response (e.g. unknown task).
            SwarmStreamError: The stream ended early and reconnects were
                disabled or exhausted.
        """
        last_seq = max(0, int(after_seq))
        attempts = 0
        stream_timeout = httpx.Timeout(self._timeout, read=None)
        while True:
            headers = dict(self._headers)
            if self._wire_format == "protobuf":
                headers["accept"] = f"{PROTOBUF_CONTENT_TYPE}, text/event-stream;q=0.9"
            else:
                headers["accept"] = "text/event-stream"
            headers["cache-control"] = "no-cache"
            if last_seq > 0:
                headers["last-event-id"] = str(last_seq)
            got_progress = False
            try:
                async with self._http.stream(
                    "GET",
                    f"/v1/tasks/{_seg(task_id)}/events",
                    params={"after_seq": str(last_seq)},
                    headers=headers,
                    timeout=stream_timeout,
                ) as resp:
                    if not resp.is_success:
                        raw = await self._read_bounded(resp)
                        self._decode_bytes(resp, raw)
                    media = _media_type(resp)
                    if _is_protobuf_type(media):
                        buf = bytearray()
                        async for chunk in resp.aiter_bytes():
                            try:
                                frames = decode_length_delimited_frames(chunk, buf)
                            except ProtoDecodeError as exc:
                                raise SwarmStreamError(f"malformed protobuf frame: {exc}", last_seq) from exc
                            for frame in frames:
                                try:
                                    event = decode_swarm_event(frame)
                                except ProtoDecodeError as exc:
                                    raise SwarmStreamError(f"malformed protobuf event: {exc}", last_seq) from exc
                                try:
                                    seq = int(event.get("seq", 0) or 0)
                                except (ValueError, TypeError) as exc:
                                    raise SwarmStreamError("malformed event sequence number", last_seq) from exc
                                if seq < 0:
                                    raise SwarmStreamError("negative event sequence number", last_seq)
                                if seq and seq <= last_seq:
                                    continue
                                if seq > last_seq:
                                    last_seq = seq
                                    got_progress = True
                                yield event  # type: ignore[misc]
                                if event.get("type") == TERMINAL_EVENT:
                                    return
                        if buf:
                            raise SwarmStreamError("truncated protobuf event frame", last_seq)
                    else:
                        pb_sse = resp.headers.get("x-swarm-format", "").strip().lower() == "protobuf"
                        try:
                            async for msg in parse_sse(resp.aiter_lines()):
                                if not msg.data:
                                    continue
                                if pb_sse:
                                    try:
                                        event = decode_swarm_event(base64.b64decode(msg.data, validate=True))
                                    except (ValueError, ProtoDecodeError) as exc:
                                        raise SwarmStreamError(f"malformed protobuf SSE event: {exc}", last_seq) from exc
                                else:
                                    try:
                                        event = json.loads(msg.data)
                                    except ValueError as exc:
                                        raise SwarmStreamError(f"malformed event JSON: {exc}", last_seq) from exc
                                if not isinstance(event, dict):
                                    continue
                                if "type" not in event and msg.event != "message":
                                    event["type"] = msg.event
                                try:
                                    seq = int(event.get("seq", 0) or 0)
                                except (ValueError, TypeError) as exc:
                                    raise SwarmStreamError("malformed event sequence number", last_seq) from exc
                                if seq < 0:
                                    raise SwarmStreamError("negative event sequence number", last_seq)
                                if seq and seq <= last_seq:
                                    continue
                                if seq > last_seq:
                                    last_seq = seq
                                    got_progress = True
                                yield event  # type: ignore[misc]
                                if event.get("type") == TERMINAL_EVENT:
                                    return
                        except ValueError as exc:
                            raise SwarmStreamError(f"malformed SSE stream: {exc}", last_seq) from exc
            except (httpx.TransportError, httpx.StreamError) as exc:
                failure, cause = f"event stream failed: {exc}", exc
            else:
                failure, cause = "event stream ended before 'finished'", None
            attempts = 0 if got_progress else attempts + 1
            if not reconnect or attempts > max_reconnects:
                raise SwarmStreamError(failure, last_seq) from cause
            await asyncio.sleep(reconnect_delay * max(1, attempts))

    # -- sessions ----------------------------------------------------------

    async def cancel_session(self, session_id: str) -> bool:
        """Cooperatively cancel the in-flight turn of a live session."""
        body = await self._request(
            "POST", f"/v1/sessions/{_seg(session_id)}/cancel", pb_decoder=decode_cancel_response
        )
        return bool(body.get("cancelled", False))

    async def export_capsule(self, session_id: str) -> SessionCapsule:
        """Export a portable, harness-neutral capsule of a session.

        Pass it as ``TaskRequest.capsule`` to hand the conversation to another
        worker or harness (the result carries a ``loss_report``).
        """
        return await self._request(
            "GET", f"/v1/sessions/{_seg(session_id)}/capsule", pb_decoder=decode_session_capsule
        )

    async def close_session(self, session_id: str) -> bool:
        """Terminate a live session and release its slot."""
        body = await self._request(
            "DELETE", f"/v1/sessions/{_seg(session_id)}", pb_decoder=decode_close_session_response
        )
        return bool(body.get("closed", False))

    # -- operations --------------------------------------------------------

    async def pool_status(self) -> PoolStatus:
        """Warm-pool slots, queue depth and live session count."""
        return await self._request("GET", "/v1/pool/status", pb_decoder=decode_pool_status)

    async def quota_status(self) -> QuotaStatus:
        """Credential-slot rotation state and budget ledger (no secrets)."""
        return await self._request("GET", "/v1/quota/status", pb_decoder=decode_quota_status)

    async def health(self) -> Health:
        """Liveness probe (``/healthz``, unauthenticated)."""
        return await self._request("GET", "/healthz", accept_override="application/json", include_auth=False)

    async def _request_json(
        self,
        method: str,
        path: str,
        *,
        body: Optional[Mapping[str, Any]] = None,
        params: Optional[Mapping[str, Any]] = None,
    ) -> Any:
        headers = dict(self._headers)
        headers["accept"] = "application/json"
        kwargs: Dict[str, Any] = {"headers": headers}
        if body is not None:
            kwargs["json"] = dict(body)
        if params:
            kwargs["params"] = params
        async with self._http.stream(method, path, **kwargs) as resp:
            raw = await self._read_bounded(resp)
            return self._decode_bytes(resp, raw)

    # -- trajectory, tiering, workflow, HITL, checkpoints, memory, federation --

    async def get_task_trajectory(self, task_id: str) -> Dict[str, Any]:
        """Fetch projected trajectory document for ``task_id``."""
        return await self._request_json("GET", f"/v1/tasks/{_seg(task_id)}/trajectory")

    async def model_tiers(self) -> Dict[str, Any]:
        """Fetch model tiers (``L1``..``L4``) and plan utilization."""
        return await self._request_json("GET", "/v1/models/tiers")

    async def select_model(self, request: Mapping[str, Any]) -> Dict[str, Any]:
        """Select a model for a tier or workflow role."""
        return await self._request_json("POST", "/v1/models/select", body=request)

    async def plan_workflow(self, executor_count: int = 1) -> Dict[str, Any]:
        """Plan an Orchestrator Mode multi-stage pipeline."""
        return await self._request_json("POST", "/v1/models/plan-workflow", body={"executor_count": executor_count})

    async def update_buckets(self, buckets: list[Mapping[str, Any]]) -> Dict[str, Any]:
        """Replace live plan quota buckets and return utilization (admin only)."""
        return await self._request_json("POST", "/v1/models/buckets", body={"buckets": buckets})

    async def scheduler_tick(self) -> Dict[str, Any]:
        """Evaluate quota scheduling on the daemon clock (admin only)."""
        return await self._request_json("POST", "/v1/quota/scheduler/tick", body={})

    async def record_probe_result(
        self, plan_id: str, bucket_id: str, evaluation: Mapping[str, Any]
    ) -> Dict[str, Any]:
        """Record a tagged recovery probe evaluation (admin only)."""
        return await self._request_json(
            "POST", "/v1/quota/scheduler/probe-result",
            body={"plan_id": plan_id, "bucket_id": bucket_id, "evaluation": evaluation},
        )

    async def create_run(self, request: Mapping[str, Any]) -> Dict[str, Any]:
        """Create a durable multi-agent run."""
        return await self._request_json("POST", "/v1/workflow/runs", body=request)

    async def submit_dag(self, request: Mapping[str, Any]) -> Dict[str, Any]:
        """Validate and enqueue a workflow task DAG."""
        return await self._request_json("POST", "/v1/workflow/dags", body=request)

    async def claim_task(self, request: Mapping[str, Any]) -> Dict[str, Any]:
        """Claim the highest-priority ready workflow task."""
        return await self._request_json("POST", "/v1/workflow/tasks/claim", body=request)

    async def update_workflow_task(self, request: Mapping[str, Any]) -> Dict[str, Any]:
        """Complete, fail, or abandon a leased workflow task."""
        return await self._request_json("POST", "/v1/workflow/tasks/update", body=request)

    async def abandon_dispatch(self, request: Mapping[str, Any]) -> Dict[str, Any]:
        """Abandon an active dispatch (advancing fence token into ``stop_unknown``)."""
        return await self._request_json("POST", "/v1/dispatches/abandon", body=request)

    async def release_slot(self, request: Mapping[str, Any]) -> Dict[str, Any]:
        """Archive trajectory and release a dispatch slot."""
        return await self._request_json("POST", "/v1/dispatches/release", body=request)

    async def post_message(self, request: Mapping[str, Any]) -> Dict[str, Any]:
        """Post a message to the teammate mesh board."""
        return await self._request_json("POST", "/v1/workflow/board/messages", body=request)

    async def read_board(self, topic: str, *, limit: int = 50) -> Dict[str, Any]:
        """Read recent messages from the teammate mesh board."""
        return await self._request_json("POST", "/v1/workflow/board/read", body={"topic": topic, "limit": limit})

    async def start_deliberation(self, request: Mapping[str, Any]) -> Dict[str, Any]:
        """Start a bounded multi-agent plan deliberation session."""
        return await self._request_json("POST", "/v1/workflow/deliberations/start", body=request)

    async def propose_deliberation(self, request: Mapping[str, Any]) -> Dict[str, Any]:
        """Submit a DAG proposal to a deliberation session."""
        return await self._request_json("POST", "/v1/workflow/deliberations/propose", body=request)

    async def critique_deliberation(self, request: Mapping[str, Any]) -> Dict[str, Any]:
        """Submit a critic verdict on a deliberation session."""
        return await self._request_json("POST", "/v1/workflow/deliberations/critique", body=request)

    async def execute_deliberation(self, deliberation_id: str) -> Dict[str, Any]:
        """Materialize an approved deliberation's DAG into the workflow queue."""
        return await self._request_json(
            "POST", "/v1/workflow/deliberations/execute", body={"deliberation_id": deliberation_id}
        )

    async def create_decision_gate(self, request: Mapping[str, Any]) -> Dict[str, Any]:
        """Create a durable human decision gate / question."""
        return await self._request_json("POST", "/v1/hitl/decision-gates", body=request)

    async def list_pending_permissions(self, *, session_id: Optional[str] = None) -> Dict[str, Any]:
        """List pending async HITL permission requests."""
        params = {"session_id": session_id} if session_id else None
        return await self._request_json("GET", "/v1/hitl/permissions", params=params)

    async def resolve_permission(self, request: Mapping[str, Any]) -> Dict[str, Any]:
        """Resolve a pending permission request (human UI approves; coordinator may only deny with reason)."""
        return await self._request_json("POST", "/v1/hitl/permissions/resolve", body=request)

    async def steer_session(self, session_id: str, content: str) -> Dict[str, Any]:
        """Queue a mid-turn steering message for ``session_id``."""
        return await self._request_json("POST", f"/v1/sessions/{_seg(session_id)}/steer", body={"content": content})

    async def queue_follow_up(self, session_id: str, content: str) -> Dict[str, Any]:
        """Queue a follow-up message delivered when ``session_id`` becomes idle."""
        return await self._request_json("POST", f"/v1/sessions/{_seg(session_id)}/follow-up", body={"content": content})

    async def answer_question(self, request: Mapping[str, Any]) -> Dict[str, Any]:
        """Answer an open human question / decision gate."""
        return await self._request_json("POST", "/v1/hitl/questions/answer", body=request)

    async def fork_session(self, session_id: str, request: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
        """Fork a session checkpoint into a child session."""
        return await self._request_json("POST", f"/v1/sessions/{_seg(session_id)}/fork", body=request or {})

    async def rewind_session(self, session_id: str, request: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
        """Rewind a session checkpoint."""
        return await self._request_json("POST", f"/v1/sessions/{_seg(session_id)}/rewind", body=request or {})

    async def query_memory(self, request: Mapping[str, Any]) -> Dict[str, Any]:
        """Query durable bi-temporal memory."""
        return await self._request_json("POST", "/v1/memory/query", body=request)

    async def propose_memory(self, request: Mapping[str, Any]) -> Dict[str, Any]:
        """Propose a secret-scanned durable memory entry."""
        return await self._request_json("POST", "/v1/memory/propose", body=request)

    async def list_federated_dispatches(self) -> Dict[str, Any]:
        """List durable federated dispatches."""
        return await self._request_json("GET", "/v1/federation/dispatches")

    async def metrics(self) -> str:
        """Raw Prometheus text exposition from ``/metrics``."""
        async with self._http.stream("GET", "/metrics", headers={**self._headers, "accept": "text/plain"}) as resp:
            raw = await self._read_bounded(resp)
            if not resp.is_success:
                self._decode_bytes(resp, raw)
            return raw.decode("utf-8", errors="replace")
