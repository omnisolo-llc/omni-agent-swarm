"""Pure-Python proto3 wire codec for ``proto/agent_swarm/v1/swarm.proto``.

Zero external runtime dependencies and zero vendor-specific imports; verified
byte-for-byte against the Rust ``prost`` compiler output.
"""

from __future__ import annotations

import struct
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

PROTOBUF_CONTENT_TYPE = "application/x-protobuf"

# Wire types
_WIRE_VARINT = 0
_WIRE_FIXED64 = 1
_WIRE_BYTES = 2
_WIRE_START_GROUP = 3
_WIRE_END_GROUP = 4
_WIRE_FIXED32 = 5

# Enum maps (proto3 number <-> wire string)
_HARNESS_TO_NUM = {
    "acp_v1": 1,
    "codex": 2,
    "claude_code": 3,
    "open_code": 4,
    "goose": 5,
    "direct_api": 7,
}
_NUM_TO_HARNESS = {v: k for k, v in _HARNESS_TO_NUM.items()}

_TIER_TO_NUM = {
    "local_process": 1,
    "os_sandbox": 2,
    "container": 3,
    "micro_vm": 4,
    "k8s_sandbox": 5,
    "gvisor": 6,
}
_NUM_TO_TIER = {0: "local_process", **{v: k for k, v in _TIER_TO_NUM.items()}}

_ISOLATION_TO_NUM = {
    "shared_sandbox": 1,
    "per_session_microvm": 2,
}
_NUM_TO_ISOLATION = {0: "shared_sandbox", **{v: k for k, v in _ISOLATION_TO_NUM.items()}}

_WORKSPACE_TO_NUM = {
    "ephemeral_worktree": 1,
    "clean_scratch": 2,
    "shared_read_only": 3,
}
_NUM_TO_WORKSPACE = {0: "clean_scratch", **{v: k for k, v in _WORKSPACE_TO_NUM.items()}}

_PAYER_TO_NUM = {
    "managed_api": 1,
    "byok_api": 2,
    "native_subscription": 3,
    "local": 4,
}
_NUM_TO_PAYER = {0: "managed_api", **{v: k for k, v in _PAYER_TO_NUM.items()}}

_ON_MISSING_TO_NUM = {
    "fail": 1,
    "import_capsule_to_fresh": 2,
    "start_fresh": 3,
}
_NUM_TO_ON_MISSING = {0: "fail", **{v: k for k, v in _ON_MISSING_TO_NUM.items()}}

_TASK_STATUS_TO_NUM = {
    "completed": 1,
    "failed": 2,
    "cancelled": 3,
}
_NUM_TO_TASK_STATUS = {0: "completed", **{v: k for k, v in _TASK_STATUS_TO_NUM.items()}}

_TASK_STATE_TO_NUM = {
    "queued": 1,
    "running": 2,
    "completed": 3,
    "failed": 4,
    "cancelled": 5,
}
_NUM_TO_TASK_STATE = {0: "queued", **{v: k for k, v in _TASK_STATE_TO_NUM.items()}}

_TURN_ROLE_TO_NUM = {
    "system": 1,
    "user": 2,
    "assistant": 3,
    "tool": 4,
}
_NUM_TO_TURN_ROLE = {0: "user", **{v: k for k, v in _TURN_ROLE_TO_NUM.items()}}

_IMPORT_MODE_TO_NUM = {
    "native_resume": 1,
    "prompt_envelope": 2,
}
_NUM_TO_IMPORT_MODE = {0: "prompt_envelope", **{v: k for k, v in _IMPORT_MODE_TO_NUM.items()}}

_SLOT_STATE_TO_NUM = {
    "idle": 1,
    "busy": 2,
    "draining": 3,
}
_NUM_TO_SLOT_STATE = {0: "idle", **{v: k for k, v in _SLOT_STATE_TO_NUM.items()}}


class ProtoDecodeError(ValueError):
    """Raised when a binary Protobuf payload is malformed."""


# ---------------------------------------------------------------------------
# Low-level proto3 wire primitives
# ---------------------------------------------------------------------------


def encode_varint(value: int) -> bytes:
    """Encode an unsigned integer (or two's-complement 64-bit signed int) as varint."""
    v = value & 0xFFFFFFFFFFFFFFFF
    out = bytearray()
    while True:
        byte = v & 0x7F
        v >>= 7
        if v:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            break
    return bytes(out)


def decode_varint(buf: bytes, pos: int) -> Tuple[int, int]:
    """Decode an unsigned varint starting at ``pos``. Returns ``(value, next_pos)``."""
    result = 0
    shift = 0
    end = len(buf)
    while pos < end:
        b = buf[pos]
        pos += 1
        if shift == 63 and b > 0x01:
            raise ProtoDecodeError("varint overflow")
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
        if shift >= 70:
            raise ProtoDecodeError("varint overflow")
    raise ProtoDecodeError("truncated varint")


def _to_int32(raw: int) -> int:
    v = raw & 0xFFFFFFFF
    return v - 0x100000000 if v & 0x80000000 else v


def _emit_tag(buf: bytearray, field_no: int, wire_type: int) -> None:
    buf.extend(encode_varint((field_no << 3) | wire_type))


def _emit_varint_field(buf: bytearray, field_no: int, value: int, *, force: bool = False) -> None:
    if force or value != 0:
        _emit_tag(buf, field_no, _WIRE_VARINT)
        buf.extend(encode_varint(value))


def _emit_bool_field(buf: bytearray, field_no: int, value: bool, *, force: bool = False) -> None:
    if force or value:
        _emit_tag(buf, field_no, _WIRE_VARINT)
        buf.append(1 if value else 0)


def _emit_double_field(buf: bytearray, field_no: int, value: float, *, force: bool = False) -> None:
    if force or value != 0.0:
        _emit_tag(buf, field_no, _WIRE_FIXED64)
        buf.extend(struct.pack("<d", float(value)))


def _emit_bytes_field(buf: bytearray, field_no: int, data: bytes, *, force: bool = False) -> None:
    if force or data:
        _emit_tag(buf, field_no, _WIRE_BYTES)
        buf.extend(encode_varint(len(data)))
        buf.extend(data)


def _emit_string_field(buf: bytearray, field_no: int, text: str, *, force: bool = False) -> None:
    if force or text != "":
        raw = text.encode("utf-8")
        _emit_tag(buf, field_no, _WIRE_BYTES)
        buf.extend(encode_varint(len(raw)))
        buf.extend(raw)


def _emit_map_string_string(buf: bytearray, field_no: int, mapping: Optional[Mapping[str, str]]) -> None:
    if not mapping:
        return
    for key in sorted(mapping):
        val = mapping[key]
        entry = bytearray()
        _emit_string_field(entry, 1, str(key))
        _emit_string_field(entry, 2, str(val))
        _emit_bytes_field(buf, field_no, bytes(entry), force=True)


def _iter_fields(buf: bytes) -> Iterable[Tuple[int, int, Any]]:
    pos = 0
    end = len(buf)
    while pos < end:
        tag, pos = decode_varint(buf, pos)
        field_no = tag >> 3
        wire_type = tag & 0x07
        if field_no == 0:
            raise ProtoDecodeError("invalid field number 0")
        if wire_type == _WIRE_VARINT:
            val, pos = decode_varint(buf, pos)
            yield field_no, wire_type, val
        elif wire_type == _WIRE_FIXED64:
            if pos + 8 > end:
                raise ProtoDecodeError("truncated fixed64")
            val = buf[pos : pos + 8]
            pos += 8
            yield field_no, wire_type, val
        elif wire_type == _WIRE_BYTES:
            length, pos = decode_varint(buf, pos)
            if pos + length > end:
                raise ProtoDecodeError("truncated length-delimited field")
            val = buf[pos : pos + length]
            pos += length
            yield field_no, wire_type, val
        elif wire_type == _WIRE_FIXED32:
            if pos + 4 > end:
                raise ProtoDecodeError("truncated fixed32")
            val = buf[pos : pos + 4]
            pos += 4
            yield field_no, wire_type, val
        elif wire_type in (_WIRE_START_GROUP, _WIRE_END_GROUP):
            raise ProtoDecodeError("deprecated group wire type unsupported")
        else:
            raise ProtoDecodeError(f"unknown wire type {wire_type}")


def _expect_bytes(wire_type: int, raw: Any) -> bytes:
    if wire_type != _WIRE_BYTES:
        raise ProtoDecodeError(f"expected length-delimited wire type, got {wire_type}")
    return raw


def _expect_varint(wire_type: int, raw: Any) -> int:
    if wire_type != _WIRE_VARINT:
        raise ProtoDecodeError(f"expected varint wire type, got {wire_type}")
    return raw


def _expect_double(wire_type: int, raw: Any) -> float:
    if wire_type != _WIRE_FIXED64:
        raise ProtoDecodeError(f"expected fixed64 wire type, got {wire_type}")
    return float(struct.unpack("<d", raw)[0])


def _decode_str(wire_type: int, raw: Any) -> str:
    data = _expect_bytes(wire_type, raw)
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ProtoDecodeError(f"invalid UTF-8 string: {exc}") from exc


def _decode_map_entry(raw: bytes) -> Tuple[str, str]:
    k, v = "", ""
    for fn, wt, val in _iter_fields(raw):
        if fn == 1:
            k = _decode_str(wt, val)
        elif fn == 2:
            v = _decode_str(wt, val)
    return k, v


MAX_FRAME_BYTES = 16 * 1024 * 1024


def decode_length_delimited_frames(
    chunk: bytes, buffer: bytearray, *, max_frame_bytes: int = MAX_FRAME_BYTES
) -> List[bytes]:
    """Append ``chunk`` to ``buffer`` and extract all complete varint-delimited frames."""
    if len(buffer) + len(chunk) > max_frame_bytes + 16:
        raise ProtoDecodeError("protobuf frame exceeds maximum size")
    buffer.extend(chunk)
    frames: List[bytes] = []
    pos = 0
    end = len(buffer)
    while pos < end:
        try:
            length, body_start = decode_varint(buffer, pos)
        except ProtoDecodeError as exc:
            if "truncated" in str(exc):
                break
            raise
        if length > max_frame_bytes:
            raise ProtoDecodeError("protobuf frame length exceeds maximum size")
        body_end = body_start + length
        if body_end > end:
            break
        frames.append(bytes(buffer[body_start:body_end]))
        pos = body_end
    if pos > 0:
        del buffer[:pos]
    return frames


def encode_length_delimited_frame(payload: bytes) -> bytes:
    """Prefix ``payload`` with its varint32/64 byte length."""
    return encode_varint(len(payload)) + payload


# ---------------------------------------------------------------------------
# Sub-message codecs
# ---------------------------------------------------------------------------


def _enum_lookup(mapping: Mapping[str, int], value: Any, label: str) -> int:
    if isinstance(value, int):
        return value
    s = str(value)
    if s not in mapping:
        raise ValueError(f"unknown {label}: {value!r}")
    return mapping[s]


def encode_harness(harness: str) -> bytes:
    out = bytearray()
    if harness in _HARNESS_TO_NUM:
        _emit_varint_field(out, 1, _HARNESS_TO_NUM[harness])
    elif harness.startswith("custom:") and len(harness) > len("custom:"):
        _emit_varint_field(out, 1, 6)
        _emit_string_field(out, 2, harness[len("custom:") :])
    else:
        raise ValueError(f"invalid harness {harness!r}")
    return bytes(out)


def decode_harness(buf: bytes) -> str:
    kind = 0
    custom_name = ""
    for fn, wt, val in _iter_fields(buf):
        if fn == 1:
            kind = _expect_varint(wt, val)
        elif fn == 2:
            custom_name = _decode_str(wt, val)
    if kind == 6:
        if not custom_name:
            raise ProtoDecodeError("custom harness missing custom_name")
        return f"custom:{custom_name}"
    if kind in _NUM_TO_HARNESS:
        return _NUM_TO_HARNESS[kind]
    raise ProtoDecodeError(f"unknown harness kind {kind}")


def encode_harness_capabilities(caps: Mapping[str, Any]) -> bytes:
    out = bytearray()
    _emit_bool_field(out, 1, bool(caps.get("streaming", False)))
    _emit_bool_field(out, 2, bool(caps.get("native_resume", False)))
    _emit_bool_field(out, 3, bool(caps.get("persistent_process", False)))
    _emit_bool_field(out, 4, bool(caps.get("cooperative_cancel", False)))
    _emit_bool_field(out, 5, bool(caps.get("permission_requests", False)))
    _emit_bool_field(out, 6, bool(caps.get("mcp_servers", False)))
    _emit_bool_field(out, 7, bool(caps.get("native_capsule_import", False)))
    return bytes(out)


def decode_harness_capabilities(buf: bytes) -> Dict[str, bool]:
    caps = {
        "streaming": False,
        "native_resume": False,
        "persistent_process": False,
        "cooperative_cancel": False,
        "permission_requests": False,
        "mcp_servers": False,
        "native_capsule_import": False,
    }
    names = {
        1: "streaming",
        2: "native_resume",
        3: "persistent_process",
        4: "cooperative_cancel",
        5: "permission_requests",
        6: "mcp_servers",
        7: "native_capsule_import",
    }
    for fn, wt, val in _iter_fields(buf):
        if fn in names:
            caps[names[fn]] = bool(_expect_varint(wt, val))
    return caps


def encode_session_policy(policy: Mapping[str, Any]) -> bytes:
    mode = policy.get("mode", "fresh_session")
    out = bytearray()
    if mode == "reuse_session":
        sub = bytearray()
        _emit_string_field(sub, 1, str(policy.get("session_id", "")))
        if policy.get("expected_fence") is not None:
            _emit_varint_field(sub, 2, int(policy["expected_fence"]), force=True)
        if policy.get("on_missing") is not None:
            _emit_varint_field(sub, 3, _enum_lookup(_ON_MISSING_TO_NUM, policy["on_missing"], "on_missing"))
        _emit_bytes_field(out, 1, bytes(sub), force=True)
    elif mode == "fresh_session":
        sub = bytearray()
        if "reuse_warm_sandbox" in policy and policy["reuse_warm_sandbox"] is not None:
            _emit_bool_field(sub, 1, bool(policy["reuse_warm_sandbox"]), force=True)
        if policy.get("workspace_mode") is not None:
            _emit_varint_field(sub, 2, _enum_lookup(_WORKSPACE_TO_NUM, policy["workspace_mode"], "workspace_mode"))
        _emit_bytes_field(out, 2, bytes(sub), force=True)
    elif mode == "fresh_sandbox":
        sub = bytearray()
        if policy.get("min_tier") is not None:
            _emit_varint_field(sub, 1, _enum_lookup(_TIER_TO_NUM, policy["min_tier"], "min_tier"))
        if "teardown_on_complete" in policy and policy["teardown_on_complete"] is not None:
            _emit_bool_field(sub, 2, bool(policy["teardown_on_complete"]), force=True)
        _emit_bytes_field(out, 3, bytes(sub), force=True)
    else:
        raise ValueError(f"unknown session policy mode: {mode!r}")
    return bytes(out)


def decode_session_policy(buf: bytes) -> Dict[str, Any]:
    for fn, wt, val in _iter_fields(buf):
        raw = _expect_bytes(wt, val)
        if fn == 1:
            session_id = ""
            expected_fence: Optional[int] = None
            on_missing = "fail"
            for sfn, swt, sval in _iter_fields(raw):
                if sfn == 1:
                    session_id = _decode_str(swt, sval)
                elif sfn == 2:
                    expected_fence = _expect_varint(swt, sval)
                elif sfn == 3:
                    on_missing = _NUM_TO_ON_MISSING.get(_expect_varint(swt, sval), "fail")
            res: Dict[str, Any] = {"mode": "reuse_session", "session_id": session_id, "on_missing": on_missing}
            if expected_fence is not None:
                res["expected_fence"] = expected_fence
            return res
        if fn == 2:
            reuse_warm = True
            workspace_mode = "clean_scratch"
            for sfn, swt, sval in _iter_fields(raw):
                if sfn == 1:
                    reuse_warm = bool(_expect_varint(swt, sval))
                elif sfn == 2:
                    workspace_mode = _NUM_TO_WORKSPACE.get(_expect_varint(swt, sval), "clean_scratch")
            return {"mode": "fresh_session", "reuse_warm_sandbox": reuse_warm, "workspace_mode": workspace_mode}
        if fn == 3:
            min_tier = "local_process"
            teardown = True
            for sfn, swt, sval in _iter_fields(raw):
                if sfn == 1:
                    min_tier = _NUM_TO_TIER.get(_expect_varint(swt, sval), "local_process")
                elif sfn == 2:
                    teardown = bool(_expect_varint(swt, sval))
            return {"mode": "fresh_sandbox", "min_tier": min_tier, "teardown_on_complete": teardown}
    return {"mode": "fresh_session", "reuse_warm_sandbox": True, "workspace_mode": "clean_scratch"}


def encode_capsule_turn(turn: Mapping[str, Any]) -> bytes:
    out = bytearray()
    if turn.get("role") is not None:
        _emit_varint_field(out, 1, _enum_lookup(_TURN_ROLE_TO_NUM, turn["role"], "turn role"))
    _emit_string_field(out, 2, str(turn.get("content", "")))
    return bytes(out)


def decode_capsule_turn(buf: bytes) -> Dict[str, Any]:
    role = "user"
    content = ""
    for fn, wt, val in _iter_fields(buf):
        if fn == 1:
            role = _NUM_TO_TURN_ROLE.get(_expect_varint(wt, val), "user")
        elif fn == 2:
            content = _decode_str(wt, val)
    return {"role": role, "content": content}


def encode_session_capsule(capsule: Mapping[str, Any]) -> bytes:
    out = bytearray()
    _emit_varint_field(out, 1, int(capsule.get("version", 0)))
    _emit_string_field(out, 2, str(capsule.get("session_id", "")))
    if capsule.get("source_harness"):
        _emit_bytes_field(out, 3, encode_harness(str(capsule["source_harness"])), force=True)
    _emit_varint_field(out, 4, int(capsule.get("fence", 0)))
    _emit_varint_field(out, 5, int(capsule.get("exported_at_ms", 0)))
    for turn in capsule.get("turns", ()):
        _emit_bytes_field(out, 6, encode_capsule_turn(turn), force=True)
    if capsule.get("summary") is not None:
        _emit_string_field(out, 7, str(capsule["summary"]), force=True)
    if capsule.get("native_handle") is not None:
        _emit_string_field(out, 8, str(capsule["native_handle"]), force=True)
    if capsule.get("workspace_ref") is not None:
        _emit_string_field(out, 9, str(capsule["workspace_ref"]), force=True)
    _emit_map_string_string(out, 10, capsule.get("metadata"))
    return bytes(out)


def decode_session_capsule(buf: bytes) -> Dict[str, Any]:
    version = 0
    session_id = ""
    source_harness = "acp_v1"
    fence = 0
    exported_at_ms = 0
    turns: List[Dict[str, Any]] = []
    summary: Optional[str] = None
    native_handle: Optional[str] = None
    workspace_ref: Optional[str] = None
    metadata: Dict[str, str] = {}
    for fn, wt, val in _iter_fields(buf):
        if fn == 1:
            version = _expect_varint(wt, val)
        elif fn == 2:
            session_id = _decode_str(wt, val)
        elif fn == 3:
            source_harness = decode_harness(_expect_bytes(wt, val))
        elif fn == 4:
            fence = _expect_varint(wt, val)
        elif fn == 5:
            exported_at_ms = _expect_varint(wt, val)
        elif fn == 6:
            turns.append(decode_capsule_turn(_expect_bytes(wt, val)))
        elif fn == 7:
            summary = _decode_str(wt, val)
        elif fn == 8:
            native_handle = _decode_str(wt, val)
        elif fn == 9:
            workspace_ref = _decode_str(wt, val)
        elif fn == 10:
            k, v = _decode_map_entry(_expect_bytes(wt, val))
            metadata[k] = v
    return {
        "version": version,
        "session_id": session_id,
        "source_harness": source_harness,
        "fence": fence,
        "exported_at_ms": exported_at_ms,
        "turns": turns,
        "summary": summary,
        "native_handle": native_handle,
        "workspace_ref": workspace_ref,
        "metadata": metadata,
    }


def encode_loss_report(report: Mapping[str, Any]) -> bytes:
    out = bytearray()
    if report.get("source_harness"):
        _emit_bytes_field(out, 1, encode_harness(str(report["source_harness"])), force=True)
    if report.get("target_harness"):
        _emit_bytes_field(out, 2, encode_harness(str(report["target_harness"])), force=True)
    if report.get("mode") is not None:
        _emit_varint_field(out, 3, _enum_lookup(_IMPORT_MODE_TO_NUM, report["mode"], "import mode"))
    _emit_varint_field(out, 4, int(report.get("turns_carried", 0)))
    _emit_varint_field(out, 5, int(report.get("turns_dropped", 0)))
    _emit_bool_field(out, 6, bool(report.get("native_state_dropped", False)))
    for note in report.get("notes", ()):
        _emit_string_field(out, 7, str(note), force=True)
    return bytes(out)


def decode_loss_report(buf: bytes) -> Dict[str, Any]:
    source_harness = "acp_v1"
    target_harness = "acp_v1"
    mode = "prompt_envelope"
    turns_carried = 0
    turns_dropped = 0
    native_state_dropped = False
    notes: List[str] = []
    for fn, wt, val in _iter_fields(buf):
        if fn == 1:
            source_harness = decode_harness(_expect_bytes(wt, val))
        elif fn == 2:
            target_harness = decode_harness(_expect_bytes(wt, val))
        elif fn == 3:
            mode = _NUM_TO_IMPORT_MODE.get(_expect_varint(wt, val), "prompt_envelope")
        elif fn == 4:
            turns_carried = _expect_varint(wt, val)
        elif fn == 5:
            turns_dropped = _expect_varint(wt, val)
        elif fn == 6:
            native_state_dropped = bool(_expect_varint(wt, val))
        elif fn == 7:
            notes.append(_decode_str(wt, val))
    return {
        "source_harness": source_harness,
        "target_harness": target_harness,
        "mode": mode,
        "turns_carried": turns_carried,
        "turns_dropped": turns_dropped,
        "native_state_dropped": native_state_dropped,
        "notes": notes,
    }


def encode_usage(usage: Mapping[str, Any]) -> bytes:
    out = bytearray()
    _emit_varint_field(out, 1, int(usage.get("input_tokens", 0)))
    _emit_varint_field(out, 2, int(usage.get("output_tokens", 0)))
    _emit_varint_field(out, 3, int(usage.get("cached_input_tokens", 0)))
    _emit_varint_field(out, 4, int(usage.get("cost_micro_usd", 0)))
    return bytes(out)


def decode_usage(buf: bytes) -> Dict[str, int]:
    u = {"input_tokens": 0, "output_tokens": 0, "cached_input_tokens": 0, "cost_micro_usd": 0}
    fields = {1: "input_tokens", 2: "output_tokens", 3: "cached_input_tokens", 4: "cost_micro_usd"}
    for fn, wt, val in _iter_fields(buf):
        if fn in fields:
            u[fields[fn]] = _expect_varint(wt, val)
    return u


# ---------------------------------------------------------------------------
# Primary RPC / HTTP message codecs
# ---------------------------------------------------------------------------


def encode_mcp_server_spec(spec: Mapping[str, Any]) -> bytes:
    out = bytearray()
    _emit_string_field(out, 1, str(spec.get("name", "")))
    transport = spec.get("transport")
    if not isinstance(transport, Mapping):
        raise ValueError("mcp_server transport is required")
    kind = transport.get("type")
    sub = bytearray()
    if kind == "stdio":
        _emit_string_field(sub, 1, str(transport.get("command", "")))
        for arg in transport.get("args", ()):
            _emit_string_field(sub, 2, str(arg), force=True)
        _emit_map_string_string(sub, 3, transport.get("env"))
        _emit_bytes_field(out, 2, bytes(sub), force=True)
    elif kind == "http":
        _emit_string_field(sub, 1, str(transport.get("url", "")))
        _emit_map_string_string(sub, 2, transport.get("headers"))
        _emit_bytes_field(out, 3, bytes(sub), force=True)
    elif kind == "sse":
        _emit_string_field(sub, 1, str(transport.get("url", "")))
        _emit_map_string_string(sub, 2, transport.get("headers"))
        _emit_bytes_field(out, 4, bytes(sub), force=True)
    else:
        raise ValueError(f"unsupported mcp_server transport.type {kind!r}")
    return bytes(out)


def decode_mcp_server_spec(buf: bytes) -> Dict[str, Any]:
    name = ""
    transport: Optional[Dict[str, Any]] = None
    for fn, wt, val in _iter_fields(buf):
        if fn == 1:
            name = _decode_str(wt, val)
        elif fn == 2:
            command = ""
            args: List[str] = []
            env: Dict[str, str] = {}
            for sfn, swt, sval in _iter_fields(_expect_bytes(wt, val)):
                if sfn == 1:
                    command = _decode_str(swt, sval)
                elif sfn == 2:
                    args.append(_decode_str(swt, sval))
                elif sfn == 3:
                    k, v = _decode_map_entry(_expect_bytes(swt, sval))
                    env[k] = v
            t_stdio: Dict[str, Any] = {"type": "stdio", "command": command}
            if args:
                t_stdio["args"] = args
            if env:
                t_stdio["env"] = env
            transport = t_stdio
        elif fn in (3, 4):
            url = ""
            headers: Dict[str, str] = {}
            for sfn, swt, sval in _iter_fields(_expect_bytes(wt, val)):
                if sfn == 1:
                    url = _decode_str(swt, sval)
                elif sfn == 2:
                    k, v = _decode_map_entry(_expect_bytes(swt, sval))
                    headers[k] = v
            t_net: Dict[str, Any] = {"type": "http" if fn == 3 else "sse", "url": url}
            if headers:
                t_net["headers"] = headers
            transport = t_net
    if transport is None:
        raise ProtoDecodeError("mcp_server missing transport")
    return {"name": name, "transport": transport}


def encode_task_request(req: Mapping[str, Any]) -> bytes:
    out = bytearray()
    if req.get("task_id"):
        _emit_string_field(out, 1, str(req["task_id"]))
    if req.get("tenant_id") is not None:
        _emit_string_field(out, 2, str(req["tenant_id"]), force=True)
    if req.get("harness"):
        _emit_bytes_field(out, 3, encode_harness(str(req["harness"])), force=True)
    for fb in req.get("fallback_harnesses", ()):
        _emit_bytes_field(out, 4, encode_harness(str(fb)), force=True)
    _emit_string_field(out, 5, str(req.get("prompt", "")))
    if req.get("policy") is not None:
        _emit_bytes_field(out, 6, encode_session_policy(req["policy"]), force=True)
    _emit_bool_field(out, 7, bool(req.get("multi_tenant", False)))
    if req.get("min_tier") is not None:
        _emit_varint_field(out, 8, _enum_lookup(_TIER_TO_NUM, req["min_tier"], "min_tier"), force=True)
    if req.get("required_capabilities") is not None:
        _emit_bytes_field(out, 9, encode_harness_capabilities(req["required_capabilities"]), force=True)
    if req.get("priority") is not None:
        _emit_varint_field(out, 10, int(req["priority"]))
    if req.get("model") is not None:
        _emit_string_field(out, 11, str(req["model"]), force=True)
    if req.get("workspace") is not None:
        _emit_string_field(out, 12, str(req["workspace"]), force=True)
    _emit_map_string_string(out, 13, req.get("env"))
    if req.get("timeout_ms") is not None:
        _emit_varint_field(out, 14, int(req["timeout_ms"]), force=True)
    if req.get("budget_micro_usd") is not None:
        _emit_varint_field(out, 15, int(req["budget_micro_usd"]), force=True)
    if req.get("payer") is not None:
        _emit_varint_field(out, 16, _enum_lookup(_PAYER_TO_NUM, req["payer"], "payer"))
    if req.get("capsule") is not None:
        _emit_bytes_field(out, 17, encode_session_capsule(req["capsule"]), force=True)
    _emit_map_string_string(out, 18, req.get("metadata"))
    if req.get("isolation_mode") is not None:
        _emit_varint_field(out, 19, _enum_lookup(_ISOLATION_TO_NUM, req["isolation_mode"], "isolation_mode"), force=True)
    if req.get("sandbox_tier") is not None:
        _emit_varint_field(out, 20, _enum_lookup(_TIER_TO_NUM, req["sandbox_tier"], "sandbox_tier"), force=True)
    for srv in req.get("mcp_servers", ()):
        _emit_bytes_field(out, 21, encode_mcp_server_spec(srv), force=True)
    return bytes(out)


def decode_task_request(buf: bytes) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    fallbacks: List[str] = []
    env: Dict[str, str] = {}
    metadata: Dict[str, str] = {}
    mcp_servers: List[Dict[str, Any]] = []
    for fn, wt, val in _iter_fields(buf):
        if fn == 1:
            s = _decode_str(wt, val)
            if s:
                out["task_id"] = s
        elif fn == 2:
            out["tenant_id"] = _decode_str(wt, val)
        elif fn == 3:
            out["harness"] = decode_harness(_expect_bytes(wt, val))
        elif fn == 4:
            fallbacks.append(decode_harness(_expect_bytes(wt, val)))
        elif fn == 5:
            out["prompt"] = _decode_str(wt, val)
        elif fn == 6:
            out["policy"] = decode_session_policy(_expect_bytes(wt, val))
        elif fn == 7:
            out["multi_tenant"] = bool(_expect_varint(wt, val))
        elif fn == 8:
            t = _expect_varint(wt, val)
            if t != 0:
                out["min_tier"] = _NUM_TO_TIER[t]
        elif fn == 9:
            out["required_capabilities"] = decode_harness_capabilities(_expect_bytes(wt, val))
        elif fn == 10:
            out["priority"] = _to_int32(_expect_varint(wt, val))
        elif fn == 11:
            out["model"] = _decode_str(wt, val)
        elif fn == 12:
            out["workspace"] = _decode_str(wt, val)
        elif fn == 13:
            k, v = _decode_map_entry(_expect_bytes(wt, val))
            env[k] = v
        elif fn == 14:
            out["timeout_ms"] = _expect_varint(wt, val)
        elif fn == 15:
            out["budget_micro_usd"] = _expect_varint(wt, val)
        elif fn == 16:
            out["payer"] = _NUM_TO_PAYER.get(_expect_varint(wt, val), "managed_api")
        elif fn == 17:
            out["capsule"] = decode_session_capsule(_expect_bytes(wt, val))
        elif fn == 18:
            k, v = _decode_map_entry(_expect_bytes(wt, val))
            metadata[k] = v
        elif fn == 19:
            m = _expect_varint(wt, val)
            if m != 0:
                if m not in _NUM_TO_ISOLATION:
                    raise ProtoDecodeError(f"unknown isolation_mode enum value {m}")
                out["isolation_mode"] = _NUM_TO_ISOLATION[m]
        elif fn == 20:
            t = _expect_varint(wt, val)
            if t != 0:
                if t not in _NUM_TO_TIER:
                    raise ProtoDecodeError(f"unknown sandbox_tier enum value {t}")
                out["sandbox_tier"] = _NUM_TO_TIER[t]
        elif fn == 21:
            mcp_servers.append(decode_mcp_server_spec(_expect_bytes(wt, val)))
    if fallbacks:
        out["fallback_harnesses"] = fallbacks
    if env:
        out["env"] = env
    if metadata:
        out["metadata"] = metadata
    if mcp_servers:
        out["mcp_servers"] = mcp_servers
    out.setdefault("prompt", "")
    return out


def _encode_provenance(prov: Mapping[str, Any]) -> bytes:
    out = bytearray()
    if prov.get("provider_used") is not None:
        _emit_string_field(out, 1, str(prov["provider_used"]), force=True)
    if prov.get("model_used") is not None:
        _emit_string_field(out, 2, str(prov["model_used"]), force=True)
    if prov.get("gateway_cache_hit"):
        _emit_bool_field(out, 3, True)
    if prov.get("gateway_cache_status") is not None:
        _emit_string_field(out, 4, str(prov["gateway_cache_status"]), force=True)
    if prov.get("fallback_reason") is not None:
        _emit_string_field(out, 5, str(prov["fallback_reason"]), force=True)
    if prov.get("free_quota_exhausted"):
        _emit_bool_field(out, 6, True)
    return bytes(out)


def _decode_provenance(buf: bytes) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "gateway_cache_hit": False,
        "free_quota_exhausted": False,
    }
    for fn, wt, val in _iter_fields(buf):
        if fn == 1:
            out["provider_used"] = _decode_str(wt, val)
        elif fn == 2:
            out["model_used"] = _decode_str(wt, val)
        elif fn == 3:
            out["gateway_cache_hit"] = bool(_expect_varint(wt, val))
        elif fn == 4:
            out["gateway_cache_status"] = _decode_str(wt, val)
        elif fn == 5:
            out["fallback_reason"] = _decode_str(wt, val)
        elif fn == 6:
            out["free_quota_exhausted"] = bool(_expect_varint(wt, val))
    return out


def encode_task_result(res: Mapping[str, Any]) -> bytes:
    out = bytearray()
    _emit_string_field(out, 1, str(res.get("task_id", "")))
    _emit_string_field(out, 2, str(res.get("session_id", "")))
    _emit_string_field(out, 3, str(res.get("slot_id", "")))
    if res.get("harness"):
        _emit_bytes_field(out, 4, encode_harness(str(res["harness"])), force=True)
    if res.get("tier") is not None:
        _emit_varint_field(out, 5, _enum_lookup(_TIER_TO_NUM, res["tier"], "tier"))
    if res.get("status") is not None:
        _emit_varint_field(out, 6, _enum_lookup(_TASK_STATUS_TO_NUM, res["status"], "status"))
    _emit_string_field(out, 7, str(res.get("output", "")))
    if res.get("error") is not None:
        _emit_string_field(out, 8, str(res["error"]), force=True)
    _emit_varint_field(out, 9, int(res.get("fence", 0)))
    if res.get("usage") is not None:
        _emit_bytes_field(out, 10, encode_usage(res["usage"]), force=True)
    if res.get("auth_slot") is not None:
        _emit_string_field(out, 11, str(res["auth_slot"]), force=True)
    if res.get("loss_report") is not None:
        _emit_bytes_field(out, 12, encode_loss_report(res["loss_report"]), force=True)
    _emit_varint_field(out, 13, int(res.get("last_event_seq", 0)))
    if res.get("tool_calls_count"):
        _emit_varint_field(out, 14, int(res["tool_calls_count"]))
    for name in res.get("tool_names", ()):
        _emit_string_field(out, 15, str(name), force=True)
    if res.get("web_searches_count"):
        _emit_varint_field(out, 16, int(res["web_searches_count"]))
    if res.get("provenance") is not None:
        _emit_bytes_field(out, 17, _encode_provenance(res["provenance"]), force=True)
    return bytes(out)


def decode_task_result(buf: bytes) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "task_id": "",
        "session_id": "",
        "slot_id": "",
        "harness": "acp_v1",
        "tier": "local_process",
        "status": "completed",
        "output": "",
        "error": None,
        "fence": 0,
        "usage": {"input_tokens": 0, "output_tokens": 0, "cached_input_tokens": 0, "cost_micro_usd": 0},
        "auth_slot": None,
        "loss_report": None,
        "last_event_seq": 0,
    }
    tool_names: List[str] = []
    for fn, wt, val in _iter_fields(buf):
        if fn == 1:
            out["task_id"] = _decode_str(wt, val)
        elif fn == 2:
            out["session_id"] = _decode_str(wt, val)
        elif fn == 3:
            out["slot_id"] = _decode_str(wt, val)
        elif fn == 4:
            out["harness"] = decode_harness(_expect_bytes(wt, val))
        elif fn == 5:
            out["tier"] = _NUM_TO_TIER.get(_expect_varint(wt, val), "local_process")
        elif fn == 6:
            out["status"] = _NUM_TO_TASK_STATUS.get(_expect_varint(wt, val), "completed")
        elif fn == 7:
            out["output"] = _decode_str(wt, val)
        elif fn == 8:
            out["error"] = _decode_str(wt, val)
        elif fn == 9:
            out["fence"] = _expect_varint(wt, val)
        elif fn == 10:
            out["usage"] = decode_usage(_expect_bytes(wt, val))
        elif fn == 11:
            out["auth_slot"] = _decode_str(wt, val)
        elif fn == 12:
            out["loss_report"] = decode_loss_report(_expect_bytes(wt, val))
        elif fn == 13:
            out["last_event_seq"] = _expect_varint(wt, val)
        elif fn == 14:
            out["tool_calls_count"] = _expect_varint(wt, val)
        elif fn == 15:
            tool_names.append(_decode_str(wt, val))
        elif fn == 16:
            out["web_searches_count"] = _expect_varint(wt, val)
        elif fn == 17:
            out["provenance"] = _decode_provenance(_expect_bytes(wt, val))
    if tool_names:
        out["tool_names"] = tool_names
    return out


def encode_api_error(code: str, message: str) -> bytes:
    out = bytearray()
    _emit_string_field(out, 1, code)
    _emit_string_field(out, 2, message)
    return bytes(out)


def decode_api_error(buf: bytes) -> Dict[str, str]:
    code = ""
    message = ""
    for fn, wt, val in _iter_fields(buf):
        if fn == 1:
            code = _decode_str(wt, val)
        elif fn == 2:
            message = _decode_str(wt, val)
    return {"code": code, "message": message}


def encode_submit_task_request(req: Mapping[str, Any], *, wait: bool = False) -> bytes:
    out = bytearray()
    _emit_bytes_field(out, 1, encode_task_request(req), force=True)
    _emit_bool_field(out, 2, wait)
    return bytes(out)


def encode_submit_response(resp: Mapping[str, Any]) -> bytes:
    out = bytearray()
    _emit_string_field(out, 1, str(resp.get("task_id", "")))
    _emit_string_field(out, 2, str(resp.get("events_url", "")))
    _emit_string_field(out, 3, str(resp.get("status_url", "")))
    if resp.get("result") is not None:
        _emit_bytes_field(out, 4, encode_task_result(resp["result"]), force=True)
    return bytes(out)


def decode_submit_response(buf: bytes) -> Dict[str, Any]:
    out: Dict[str, Any] = {"task_id": "", "events_url": "", "status_url": ""}
    for fn, wt, val in _iter_fields(buf):
        if fn == 1:
            out["task_id"] = _decode_str(wt, val)
        elif fn == 2:
            out["events_url"] = _decode_str(wt, val)
        elif fn == 3:
            out["status_url"] = _decode_str(wt, val)
        elif fn == 4:
            out["result"] = decode_task_result(_expect_bytes(wt, val))
    return out


def encode_task_status_response(status: Mapping[str, Any]) -> bytes:
    out = bytearray()
    _emit_string_field(out, 1, str(status.get("task_id", "")))
    if status.get("state") is not None:
        _emit_varint_field(out, 2, _enum_lookup(_TASK_STATE_TO_NUM, status["state"], "task state"))
    if status.get("result") is not None:
        _emit_bytes_field(out, 3, encode_task_result(status["result"]), force=True)
    if status.get("error") is not None:
        err = status["error"]
        _emit_bytes_field(out, 4, encode_api_error(str(err.get("code", "")), str(err.get("message", ""))), force=True)
    return bytes(out)


def decode_task_status_response(buf: bytes) -> Dict[str, Any]:
    out: Dict[str, Any] = {"task_id": "", "state": "queued", "result": None, "error": None}
    for fn, wt, val in _iter_fields(buf):
        if fn == 1:
            out["task_id"] = _decode_str(wt, val)
        elif fn == 2:
            out["state"] = _NUM_TO_TASK_STATE.get(_expect_varint(wt, val), "queued")
        elif fn == 3:
            out["result"] = decode_task_result(_expect_bytes(wt, val))
        elif fn == 4:
            out["error"] = decode_api_error(_expect_bytes(wt, val))
    return out


def encode_cancel_response(cancelled: bool) -> bytes:
    out = bytearray()
    _emit_bool_field(out, 1, bool(cancelled))
    return bytes(out)


def decode_cancel_response(buf: bytes) -> Dict[str, bool]:
    cancelled = False
    for fn, wt, val in _iter_fields(buf):
        if fn == 1:
            cancelled = bool(_expect_varint(wt, val))
    return {"cancelled": cancelled}


def encode_close_session_response(closed: bool) -> bytes:
    out = bytearray()
    _emit_bool_field(out, 1, bool(closed))
    return bytes(out)


def decode_close_session_response(buf: bytes) -> Dict[str, bool]:
    closed = False
    for fn, wt, val in _iter_fields(buf):
        if fn == 1:
            closed = bool(_expect_varint(wt, val))
    return {"closed": closed}


def encode_swarm_event(ev: Mapping[str, Any]) -> bytes:
    out = bytearray()
    _emit_varint_field(out, 1, int(ev.get("seq", 0)))
    _emit_string_field(out, 2, str(ev.get("task_id", "")))
    if ev.get("session_id") is not None:
        _emit_string_field(out, 3, str(ev["session_id"]), force=True)
    _emit_varint_field(out, 4, int(ev.get("ts_ms", 0)))

    ev_type = ev.get("type", "")
    sub = bytearray()
    if ev_type == "queued":
        _emit_varint_field(sub, 1, int(ev.get("position", 0)))
        _emit_bytes_field(out, 10, bytes(sub), force=True)
    elif ev_type == "routed":
        _emit_string_field(sub, 1, str(ev.get("slot_id", "")))
        if ev.get("harness"):
            _emit_bytes_field(sub, 2, encode_harness(str(ev["harness"])), force=True)
        if ev.get("tier") is not None:
            _emit_varint_field(sub, 3, _enum_lookup(_TIER_TO_NUM, ev["tier"], "tier"))
        _emit_string_field(sub, 4, str(ev.get("policy", "")))
        _emit_bytes_field(out, 11, bytes(sub), force=True)
    elif ev_type == "session_started":
        _emit_string_field(sub, 1, str(ev.get("session_id", "")))
        _emit_bool_field(sub, 2, bool(ev.get("reused", False)))
        _emit_bytes_field(out, 12, bytes(sub), force=True)
    elif ev_type == "agent_message_chunk":
        _emit_string_field(sub, 1, str(ev.get("text", "")))
        _emit_bytes_field(out, 13, bytes(sub), force=True)
    elif ev_type == "agent_thought_chunk":
        _emit_string_field(sub, 1, str(ev.get("text", "")))
        _emit_bytes_field(out, 14, bytes(sub), force=True)
    elif ev_type == "tool_call":
        _emit_string_field(sub, 1, str(ev.get("id", "")))
        _emit_string_field(sub, 2, str(ev.get("title", "")))
        _emit_string_field(sub, 3, str(ev.get("status", "")))
        if ev.get("kind") is not None:
            _emit_string_field(sub, 4, str(ev["kind"]), force=True)
        if ev.get("target") is not None:
            _emit_string_field(sub, 5, str(ev["target"]), force=True)
        _emit_bytes_field(out, 15, bytes(sub), force=True)
    elif ev_type == "permission_decision":
        _emit_string_field(sub, 1, str(ev.get("tool", "")))
        _emit_string_field(sub, 2, str(ev.get("decision", "")))
        if ev.get("tool_call_id") is not None:
            _emit_string_field(sub, 3, str(ev["tool_call_id"]), force=True)
        _emit_bytes_field(out, 16, bytes(sub), force=True)
    elif ev_type == "usage_update":
        if ev.get("usage") is not None:
            _emit_bytes_field(sub, 1, encode_usage(ev["usage"]), force=True)
        _emit_bytes_field(out, 17, bytes(sub), force=True)
    elif ev_type == "quota_rotated":
        _emit_string_field(sub, 1, str(ev.get("from_slot", "")))
        _emit_string_field(sub, 2, str(ev.get("to_slot", "")))
        _emit_string_field(sub, 3, str(ev.get("reason", "")))
        _emit_bytes_field(out, 18, bytes(sub), force=True)
    elif ev_type == "harness_fallback":
        if ev.get("from"):
            _emit_bytes_field(sub, 1, encode_harness(str(ev["from"])), force=True)
        if ev.get("to"):
            _emit_bytes_field(sub, 2, encode_harness(str(ev["to"])), force=True)
        _emit_string_field(sub, 3, str(ev.get("reason", "")))
        _emit_bytes_field(out, 19, bytes(sub), force=True)
    elif ev_type == "capsule_imported":
        if ev.get("report") is not None:
            _emit_bytes_field(sub, 1, encode_loss_report(ev["report"]), force=True)
        _emit_bytes_field(out, 20, bytes(sub), force=True)
    elif ev_type == "log":
        _emit_string_field(sub, 1, str(ev.get("level", "")))
        _emit_string_field(sub, 2, str(ev.get("message", "")))
        _emit_bytes_field(out, 21, bytes(sub), force=True)
    elif ev_type == "heartbeat":
        _emit_bytes_field(out, 22, b"", force=True)
    elif ev_type == "finished":
        if ev.get("status") is not None:
            _emit_varint_field(sub, 1, _enum_lookup(_TASK_STATUS_TO_NUM, ev["status"], "task status"))
        if ev.get("error") is not None:
            _emit_string_field(sub, 2, str(ev["error"]), force=True)
        _emit_bytes_field(out, 23, bytes(sub), force=True)
    elif ev_type == "permission_requested":
        _emit_string_field(sub, 1, str(ev.get("request_id", "")))
        _emit_string_field(sub, 2, str(ev.get("tool", "")))
        _emit_string_field(sub, 3, str(ev.get("input_digest", "")))
        _emit_string_field(sub, 4, str(ev.get("ui_nonce", "")))
        if ev.get("command") is not None:
            _emit_string_field(sub, 5, str(ev["command"]), force=True)
        _emit_bytes_field(out, 24, bytes(sub), force=True)
    elif ev_type == "question_asked":
        _emit_string_field(sub, 1, str(ev.get("question_id", "")))
        _emit_string_field(sub, 2, str(ev.get("prompt", "")))
        for opt in ev.get("options", ()):
            _emit_string_field(sub, 3, str(opt), force=True)
        _emit_bytes_field(out, 25, bytes(sub), force=True)
    elif ev_type == "session_steered":
        _emit_string_field(sub, 1, str(ev.get("message_id", "")))
        _emit_string_field(sub, 2, str(ev.get("delivery_mode", "")))
        _emit_bytes_field(out, 26, bytes(sub), force=True)
    elif ev_type:
        raise ValueError(f"unknown event type {ev_type!r}")
    return bytes(out)


def decode_swarm_event(buf: bytes) -> Dict[str, Any]:
    ev: Dict[str, Any] = {"seq": 0, "task_id": "", "session_id": None, "ts_ms": 0}
    for fn, wt, val in _iter_fields(buf):
        if fn == 1:
            ev["seq"] = _expect_varint(wt, val)
        elif fn == 2:
            ev["task_id"] = _decode_str(wt, val)
        elif fn == 3:
            ev["session_id"] = _decode_str(wt, val)
        elif fn == 4:
            ev["ts_ms"] = _expect_varint(wt, val)
        elif fn == 10:
            pos_val = 0
            for sfn, swt, sval in _iter_fields(_expect_bytes(wt, val)):
                if sfn == 1:
                    pos_val = _expect_varint(swt, sval)
            ev["type"] = "queued"
            ev["position"] = pos_val
        elif fn == 11:
            slot_id, harness, tier, policy = "", "acp_v1", "local_process", ""
            for sfn, swt, sval in _iter_fields(_expect_bytes(wt, val)):
                if sfn == 1:
                    slot_id = _decode_str(swt, sval)
                elif sfn == 2:
                    harness = decode_harness(_expect_bytes(swt, sval))
                elif sfn == 3:
                    tier = _NUM_TO_TIER.get(_expect_varint(swt, sval), "local_process")
                elif sfn == 4:
                    policy = _decode_str(swt, sval)
            ev.update({"type": "routed", "slot_id": slot_id, "harness": harness, "tier": tier, "policy": policy})
        elif fn == 12:
            sid, reused = "", False
            for sfn, swt, sval in _iter_fields(_expect_bytes(wt, val)):
                if sfn == 1:
                    sid = _decode_str(swt, sval)
                elif sfn == 2:
                    reused = bool(_expect_varint(swt, sval))
            ev.update({"type": "session_started", "session_id": sid, "reused": reused})
        elif fn in (13, 14):
            text = ""
            for sfn, swt, sval in _iter_fields(_expect_bytes(wt, val)):
                if sfn == 1:
                    text = _decode_str(swt, sval)
            ev["type"] = "agent_message_chunk" if fn == 13 else "agent_thought_chunk"
            ev["text"] = text
        elif fn == 15:
            tid, title, status = "", "", ""
            tc_kind: Optional[str] = None
            tc_target: Optional[str] = None
            for sfn, swt, sval in _iter_fields(_expect_bytes(wt, val)):
                if sfn == 1:
                    tid = _decode_str(swt, sval)
                elif sfn == 2:
                    title = _decode_str(swt, sval)
                elif sfn == 3:
                    status = _decode_str(swt, sval)
                elif sfn == 4:
                    tc_kind = _decode_str(swt, sval)
                elif sfn == 5:
                    tc_target = _decode_str(swt, sval)
            tc_obj: dict[str, object] = {"type": "tool_call", "id": tid, "title": title, "status": status}
            if tc_kind is not None:
                tc_obj["kind"] = tc_kind
            if tc_target is not None:
                tc_obj["target"] = tc_target
            ev.update(tc_obj)
        elif fn == 16:
            tool, decision = "", ""
            perm_tc_id: Optional[str] = None
            for sfn, swt, sval in _iter_fields(_expect_bytes(wt, val)):
                if sfn == 1:
                    tool = _decode_str(swt, sval)
                elif sfn == 2:
                    decision = _decode_str(swt, sval)
                elif sfn == 3:
                    perm_tc_id = _decode_str(swt, sval)
            perm_obj: dict[str, object] = {"type": "permission_decision", "tool": tool, "decision": decision}
            if perm_tc_id is not None:
                perm_obj["tool_call_id"] = perm_tc_id
            ev.update(perm_obj)
        elif fn == 17:
            usage = decode_usage(b"")
            for sfn, swt, sval in _iter_fields(_expect_bytes(wt, val)):
                if sfn == 1:
                    usage = decode_usage(_expect_bytes(swt, sval))
            ev.update({"type": "usage_update", "usage": usage})
        elif fn == 18:
            from_slot, to_slot, reason = "", "", ""
            for sfn, swt, sval in _iter_fields(_expect_bytes(wt, val)):
                if sfn == 1:
                    from_slot = _decode_str(swt, sval)
                elif sfn == 2:
                    to_slot = _decode_str(swt, sval)
                elif sfn == 3:
                    reason = _decode_str(swt, sval)
            ev.update({"type": "quota_rotated", "from_slot": from_slot, "to_slot": to_slot, "reason": reason})
        elif fn == 19:
            frm, to, reason = "acp_v1", "acp_v1", ""
            for sfn, swt, sval in _iter_fields(_expect_bytes(wt, val)):
                if sfn == 1:
                    frm = decode_harness(_expect_bytes(swt, sval))
                elif sfn == 2:
                    to = decode_harness(_expect_bytes(swt, sval))
                elif sfn == 3:
                    reason = _decode_str(swt, sval)
            ev.update({"type": "harness_fallback", "from": frm, "to": to, "reason": reason})
        elif fn == 20:
            report: Optional[Dict[str, Any]] = None
            for sfn, swt, sval in _iter_fields(_expect_bytes(wt, val)):
                if sfn == 1:
                    report = decode_loss_report(_expect_bytes(swt, sval))
            ev.update({"type": "capsule_imported", "report": report})
        elif fn == 21:
            level, msg = "", ""
            for sfn, swt, sval in _iter_fields(_expect_bytes(wt, val)):
                if sfn == 1:
                    level = _decode_str(swt, sval)
                elif sfn == 2:
                    msg = _decode_str(swt, sval)
            ev.update({"type": "log", "level": level, "message": msg})
        elif fn == 22:
            _expect_bytes(wt, val)
            ev["type"] = "heartbeat"
        elif fn == 23:
            status_val = "completed"
            err_val: Optional[str] = None
            for sfn, swt, sval in _iter_fields(_expect_bytes(wt, val)):
                if sfn == 1:
                    status_val = _NUM_TO_TASK_STATUS.get(_expect_varint(swt, sval), "completed")
                elif sfn == 2:
                    err_val = _decode_str(swt, sval)
            ev.update({"type": "finished", "status": status_val, "error": err_val})
        elif fn == 24:
            req_id, tool, digest, ui_nonce = "", "", "", ""
            command: Optional[str] = None
            for sfn, swt, sval in _iter_fields(_expect_bytes(wt, val)):
                if sfn == 1:
                    req_id = _decode_str(swt, sval)
                elif sfn == 2:
                    tool = _decode_str(swt, sval)
                elif sfn == 3:
                    digest = _decode_str(swt, sval)
                elif sfn == 4:
                    ui_nonce = _decode_str(swt, sval)
                elif sfn == 5:
                    command = _decode_str(swt, sval)
            pr: Dict[str, Any] = {
                "type": "permission_requested",
                "request_id": req_id,
                "tool": tool,
                "input_digest": digest,
                "ui_nonce": ui_nonce,
            }
            if command is not None:
                pr["command"] = command
            ev.update(pr)
        elif fn == 25:
            q_id, prompt = "", ""
            opts: List[str] = []
            for sfn, swt, sval in _iter_fields(_expect_bytes(wt, val)):
                if sfn == 1:
                    q_id = _decode_str(swt, sval)
                elif sfn == 2:
                    prompt = _decode_str(swt, sval)
                elif sfn == 3:
                    opts.append(_decode_str(swt, sval))
            ev.update({"type": "question_asked", "question_id": q_id, "prompt": prompt, "options": opts})
        elif fn == 26:
            msg_id, mode = "", ""
            for sfn, swt, sval in _iter_fields(_expect_bytes(wt, val)):
                if sfn == 1:
                    msg_id = _decode_str(swt, sval)
                elif sfn == 2:
                    mode = _decode_str(swt, sval)
            ev.update({"type": "session_steered", "message_id": msg_id, "delivery_mode": mode})
    return ev


def encode_slot_status(slot: Mapping[str, Any]) -> bytes:
    out = bytearray()
    _emit_string_field(out, 1, str(slot.get("slot_id", "")))
    if slot.get("harness"):
        _emit_bytes_field(out, 2, encode_harness(str(slot["harness"])), force=True)
    if slot.get("tier") is not None:
        _emit_varint_field(out, 3, _enum_lookup(_TIER_TO_NUM, slot["tier"], "tier"))
    if slot.get("state") is not None:
        _emit_varint_field(out, 4, _enum_lookup(_SLOT_STATE_TO_NUM, slot["state"], "slot state"))
    if slot.get("session_id") is not None:
        _emit_string_field(out, 5, str(slot["session_id"]), force=True)
    _emit_varint_field(out, 6, int(slot.get("tasks_served", 0)))
    _emit_bool_field(out, 7, bool(slot.get("dedicated", False)))
    return bytes(out)


def decode_slot_status(buf: bytes) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "slot_id": "",
        "harness": "acp_v1",
        "tier": "local_process",
        "state": "idle",
        "session_id": None,
        "tasks_served": 0,
        "dedicated": False,
    }
    for fn, wt, val in _iter_fields(buf):
        if fn == 1:
            out["slot_id"] = _decode_str(wt, val)
        elif fn == 2:
            out["harness"] = decode_harness(_expect_bytes(wt, val))
        elif fn == 3:
            out["tier"] = _NUM_TO_TIER.get(_expect_varint(wt, val), "local_process")
        elif fn == 4:
            out["state"] = _NUM_TO_SLOT_STATE.get(_expect_varint(wt, val), "idle")
        elif fn == 5:
            out["session_id"] = _decode_str(wt, val)
        elif fn == 6:
            out["tasks_served"] = _expect_varint(wt, val)
        elif fn == 7:
            out["dedicated"] = bool(_expect_varint(wt, val))
    return out


def encode_pool_status(pool: Mapping[str, Any]) -> bytes:
    out = bytearray()
    for s in pool.get("slots", ()):
        _emit_bytes_field(out, 1, encode_slot_status(s), force=True)
    _emit_varint_field(out, 2, int(pool.get("queue_depth", 0)))
    _emit_varint_field(out, 3, int(pool.get("live_sessions", 0)))
    return bytes(out)


def decode_pool_status(buf: bytes) -> Dict[str, Any]:
    slots: List[Dict[str, Any]] = []
    queue_depth = 0
    live_sessions = 0
    for fn, wt, val in _iter_fields(buf):
        if fn == 1:
            slots.append(decode_slot_status(_expect_bytes(wt, val)))
        elif fn == 2:
            queue_depth = _expect_varint(wt, val)
        elif fn == 3:
            live_sessions = _expect_varint(wt, val)
    return {"slots": slots, "queue_depth": queue_depth, "live_sessions": live_sessions}


def encode_auth_slot_status(slot: Mapping[str, Any]) -> bytes:
    out = bytearray()
    _emit_string_field(out, 1, str(slot.get("slot_id", "")))
    _emit_string_field(out, 2, str(slot.get("provider", "")))
    _emit_string_field(out, 3, str(slot.get("account", "")))
    if slot.get("payer") is not None:
        _emit_varint_field(out, 4, _enum_lookup(_PAYER_TO_NUM, slot["payer"], "payer"))
    _emit_double_field(out, 5, float(slot.get("used_pct", 0.0)))
    if slot.get("cooldown_until_ms") is not None:
        _emit_varint_field(out, 6, int(slot["cooldown_until_ms"]), force=True)
    if slot.get("reset_at_ms") is not None:
        _emit_varint_field(out, 7, int(slot["reset_at_ms"]), force=True)
    _emit_varint_field(out, 8, int(slot.get("in_flight", 0)))
    _emit_varint_field(out, 9, int(slot.get("total_leases", 0)))
    _emit_varint_field(out, 10, int(slot.get("exhaustions", 0)))
    _emit_bool_field(out, 11, bool(slot.get("healthy", False)))
    return bytes(out)


def decode_auth_slot_status(buf: bytes) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "slot_id": "",
        "provider": "",
        "account": "",
        "payer": "managed_api",
        "used_pct": 0.0,
        "cooldown_until_ms": None,
        "reset_at_ms": None,
        "in_flight": 0,
        "total_leases": 0,
        "exhaustions": 0,
        "healthy": False,
    }
    for fn, wt, val in _iter_fields(buf):
        if fn == 1:
            out["slot_id"] = _decode_str(wt, val)
        elif fn == 2:
            out["provider"] = _decode_str(wt, val)
        elif fn == 3:
            out["account"] = _decode_str(wt, val)
        elif fn == 4:
            out["payer"] = _NUM_TO_PAYER.get(_expect_varint(wt, val), "managed_api")
        elif fn == 5:
            out["used_pct"] = _expect_double(wt, val)
        elif fn == 6:
            out["cooldown_until_ms"] = _expect_varint(wt, val)
        elif fn == 7:
            out["reset_at_ms"] = _expect_varint(wt, val)
        elif fn == 8:
            out["in_flight"] = _expect_varint(wt, val)
        elif fn == 9:
            out["total_leases"] = _expect_varint(wt, val)
        elif fn == 10:
            out["exhaustions"] = _expect_varint(wt, val)
        elif fn == 11:
            out["healthy"] = bool(_expect_varint(wt, val))
    return out


def encode_budget_scope(scope: Mapping[str, Any]) -> bytes:
    out = bytearray()
    _emit_string_field(out, 1, str(scope.get("tenant", "")))
    if scope.get("payer") is not None:
        _emit_varint_field(out, 2, _enum_lookup(_PAYER_TO_NUM, scope["payer"], "payer"))
    return bytes(out)


def decode_budget_scope(buf: bytes) -> Dict[str, str]:
    tenant = ""
    payer = "managed_api"
    for fn, wt, val in _iter_fields(buf):
        if fn == 1:
            tenant = _decode_str(wt, val)
        elif fn == 2:
            payer = _NUM_TO_PAYER.get(_expect_varint(wt, val), "managed_api")
    return {"tenant": tenant, "payer": payer}


def encode_scope_snapshot(entry: Mapping[str, Any]) -> bytes:
    out = bytearray()
    if entry.get("scope") is not None:
        _emit_bytes_field(out, 1, encode_budget_scope(entry["scope"]), force=True)
    if entry.get("budget_micro_usd") is not None:
        _emit_varint_field(out, 2, int(entry["budget_micro_usd"]), force=True)
    if entry.get("remaining_micro_usd") is not None:
        _emit_varint_field(out, 3, int(entry["remaining_micro_usd"]), force=True)
    _emit_varint_field(out, 4, int(entry.get("reserved_micro_usd", 0)))
    _emit_varint_field(out, 5, int(entry.get("spent_micro_usd", 0)))
    _emit_varint_field(out, 6, int(entry.get("input_tokens", 0)))
    _emit_varint_field(out, 7, int(entry.get("output_tokens", 0)))
    _emit_varint_field(out, 8, int(entry.get("cached_input_tokens", 0)))
    _emit_varint_field(out, 9, int(entry.get("tasks", 0)))
    return bytes(out)


def decode_scope_snapshot(buf: bytes) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "scope": {"tenant": "", "payer": "managed_api"},
        "budget_micro_usd": None,
        "remaining_micro_usd": None,
        "reserved_micro_usd": 0,
        "spent_micro_usd": 0,
        "input_tokens": 0,
        "output_tokens": 0,
        "cached_input_tokens": 0,
        "tasks": 0,
    }
    for fn, wt, val in _iter_fields(buf):
        if fn == 1:
            out["scope"] = decode_budget_scope(_expect_bytes(wt, val))
        elif fn == 2:
            out["budget_micro_usd"] = _expect_varint(wt, val)
        elif fn == 3:
            out["remaining_micro_usd"] = _expect_varint(wt, val)
        elif fn == 4:
            out["reserved_micro_usd"] = _expect_varint(wt, val)
        elif fn == 5:
            out["spent_micro_usd"] = _expect_varint(wt, val)
        elif fn == 6:
            out["input_tokens"] = _expect_varint(wt, val)
        elif fn == 7:
            out["output_tokens"] = _expect_varint(wt, val)
        elif fn == 8:
            out["cached_input_tokens"] = _expect_varint(wt, val)
        elif fn == 9:
            out["tasks"] = _expect_varint(wt, val)
    return out


def encode_quota_status(quota: Mapping[str, Any]) -> bytes:
    out = bytearray()
    for slot in quota.get("auth_slots", ()):
        _emit_bytes_field(out, 1, encode_auth_slot_status(slot), force=True)
    for entry in quota.get("ledger", ()):
        _emit_bytes_field(out, 2, encode_scope_snapshot(entry), force=True)
    return bytes(out)


def decode_quota_status(buf: bytes) -> Dict[str, Any]:
    auth_slots: List[Dict[str, Any]] = []
    ledger: List[Dict[str, Any]] = []
    for fn, wt, val in _iter_fields(buf):
        if fn == 1:
            auth_slots.append(decode_auth_slot_status(_expect_bytes(wt, val)))
        elif fn == 2:
            ledger.append(decode_scope_snapshot(_expect_bytes(wt, val)))
    return {"auth_slots": auth_slots, "ledger": ledger}
