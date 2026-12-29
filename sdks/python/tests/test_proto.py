"""Unit and wire-compatibility tests for the pure-Python proto3 codec."""

from __future__ import annotations

import json
import pathlib

import pytest

from agent_swarm import fresh_sandbox, fresh_session, reuse, task_request
from agent_swarm.proto import (
    ProtoDecodeError,
    decode_api_error,
    decode_cancel_response,
    decode_close_session_response,
    decode_length_delimited_frames,
    decode_mcp_server_spec,
    decode_pool_status,
    decode_quota_status,
    decode_session_capsule,
    decode_submit_response,
    decode_swarm_event,
    decode_task_request,
    decode_task_result,
    decode_task_status_response,
    encode_api_error,
    encode_cancel_response,
    encode_close_session_response,
    encode_length_delimited_frame,
    encode_mcp_server_spec,
    encode_pool_status,
    encode_quota_status,
    encode_session_capsule,
    encode_submit_response,
    encode_swarm_event,
    encode_task_request,
    encode_task_result,
    encode_task_status_response,
)


def test_task_request_roundtrip_all_fields() -> None:
    capsule = {
        "version": 1,
        "session_id": "ses_abc",
        "source_harness": "claude_code",
        "fence": 7,
        "exported_at_ms": 1_700_000_000_000,
        "turns": [
            {"role": "system", "content": "be concise"},
            {"role": "user", "content": "hi"},
            {"role": "assistant", "content": "hello"},
            {"role": "tool", "content": "ok"},
        ],
        "summary": "",
        "native_handle": "nh-1",
        "workspace_ref": None,
        "metadata": {"z": "last", "a": "first", "empty": ""},
    }
    req = task_request(
        "custom:echo",
        "do work",
        task_id="tsk_custom",
        tenant_id="tenant-1",
        fallback_harnesses=["codex", "open_code", "goose", "acp_v1"],
        policy=fresh_session(reuse_warm_sandbox=False, workspace_mode="ephemeral_worktree"),
        multi_tenant=True,
        min_tier="micro_vm",
        required_capabilities={
            "streaming": True,
            "native_resume": False,
            "persistent_process": True,
            "cooperative_cancel": True,
            "permission_requests": False,
            "mcp_servers": True,
            "native_capsule_import": False,
        },
        priority=-5,
        model="model-x",
        workspace="/work/repo",
        env={"B_KEY": "2", "A_KEY": "1"},
        timeout_ms=0,
        budget_micro_usd=42_000,
        payer="byok_api",
        capsule=capsule,
        metadata={"b": "2", "a": "1"},
    )
    wire = encode_task_request(req)
    assert decode_task_request(wire) == req
    assert wire.index(b"A_KEY") < wire.index(b"B_KEY")


def test_task_result_status_submit_and_errors_roundtrip() -> None:
    res = {
        "task_id": "tsk_1",
        "session_id": "ses_1",
        "slot_id": "slot_0",
        "harness": "codex",
        "tier": "k8s_sandbox",
        "status": "failed",
        "output": "",
        "error": "boom",
        "fence": 9,
        "usage": {"input_tokens": 100, "output_tokens": 50, "cached_input_tokens": 25, "cost_micro_usd": 1200},
        "auth_slot": "slot-a",
        "loss_report": {
            "source_harness": "codex",
            "target_harness": "open_code",
            "mode": "native_resume",
            "turns_carried": 3,
            "turns_dropped": 1,
            "native_state_dropped": True,
            "notes": ["truncated oldest"],
        },
        "last_event_seq": 14,
    }
    assert decode_task_result(encode_task_result(res)) == res

    status = {
        "task_id": "tsk_1",
        "state": "failed",
        "result": res,
        "error": {"code": "HARNESS_ERROR", "message": "boom"},
    }
    assert decode_task_status_response(encode_task_status_response(status)) == status

    sub = {"task_id": "tsk_1", "events_url": "/v1/tasks/tsk_1/events", "status_url": "/v1/tasks/tsk_1"}
    assert decode_submit_response(encode_submit_response(sub)) == sub
    assert decode_cancel_response(encode_cancel_response(True)) == {"cancelled": True}
    assert decode_close_session_response(encode_close_session_response(True)) == {"closed": True}
    assert decode_api_error(encode_api_error("STALE_FENCE", "stale")) == {"code": "STALE_FENCE", "message": "stale"}

    cap = {
        "version": 1,
        "session_id": "s",
        "source_harness": "goose",
        "fence": 1,
        "exported_at_ms": 10,
        "turns": [],
        "summary": None,
        "native_handle": None,
        "workspace_ref": None,
        "metadata": {},
    }
    assert decode_session_capsule(encode_session_capsule(cap)) == cap


def test_all_swarm_event_variants_and_length_delimited_framing() -> None:
    events = [
        {"seq": 1, "task_id": "t", "session_id": None, "ts_ms": 10, "type": "queued", "position": 0},
        {
            "seq": 2,
            "task_id": "t",
            "session_id": "s",
            "ts_ms": 11,
            "type": "routed",
            "slot_id": "sl",
            "harness": "codex",
            "tier": "container",
            "policy": "fresh_session",
        },
        {"seq": 3, "task_id": "t", "session_id": "s", "ts_ms": 12, "type": "session_started", "reused": True},
        {"seq": 4, "task_id": "t", "session_id": "s", "ts_ms": 13, "type": "agent_message_chunk", "text": "hello"},
        {"seq": 5, "task_id": "t", "session_id": "s", "ts_ms": 14, "type": "agent_thought_chunk", "text": "hmm"},
        {"seq": 6, "task_id": "t", "session_id": "s", "ts_ms": 15, "type": "tool_call", "id": "c1", "title": "bash", "status": "completed"},
        {"seq": 7, "task_id": "t", "session_id": "s", "ts_ms": 16, "type": "permission_decision", "tool": "fs", "decision": "allow_once"},
        {
            "seq": 8,
            "task_id": "t",
            "session_id": "s",
            "ts_ms": 17,
            "type": "usage_update",
            "usage": {"input_tokens": 1, "output_tokens": 2, "cached_input_tokens": 0, "cost_micro_usd": 3},
        },
        {"seq": 9, "task_id": "t", "session_id": "s", "ts_ms": 18, "type": "quota_rotated", "from_slot": "a", "to_slot": "b", "reason": "429"},
        {"seq": 10, "task_id": "t", "session_id": "s", "ts_ms": 19, "type": "harness_fallback", "from": "codex", "to": "custom:echo", "reason": "exhausted"},
        {
            "seq": 11,
            "task_id": "t",
            "session_id": "s",
            "ts_ms": 20,
            "type": "capsule_imported",
            "report": {
                "source_harness": "codex",
                "target_harness": "open_code",
                "mode": "prompt_envelope",
                "turns_carried": 2,
                "turns_dropped": 0,
                "native_state_dropped": False,
                "notes": [],
            },
        },
        {"seq": 12, "task_id": "t", "session_id": "s", "ts_ms": 21, "type": "log", "level": "info", "message": "ok"},
        {"seq": 13, "task_id": "t", "session_id": None, "ts_ms": 22, "type": "heartbeat"},
        {"seq": 14, "task_id": "t", "session_id": "s", "ts_ms": 23, "type": "finished", "status": "cancelled", "error": "user"},
    ]
    wire = b"".join(encode_length_delimited_frame(encode_swarm_event(e)) for e in events)
    buf = bytearray()
    decoded = []
    for i in range(0, len(wire), 3):
        for frame in decode_length_delimited_frames(wire[i : i + 3], buf):
            decoded.append(decode_swarm_event(frame))
    assert buf == bytearray()
    assert decoded == events


def test_pool_and_quota_status_optional_zero_and_double() -> None:
    pool = {
        "slots": [
            {
                "slot_id": "sl1",
                "harness": "acp_v1",
                "tier": "os_sandbox",
                "state": "draining",
                "session_id": None,
                "tasks_served": 5,
                "dedicated": True,
            }
        ],
        "queue_depth": 3,
        "live_sessions": 0,
    }
    assert decode_pool_status(encode_pool_status(pool)) == pool

    quota = {
        "auth_slots": [
            {
                "slot_id": "s1",
                "provider": "codex",
                "account": "acct",
                "payer": "native_subscription",
                "used_pct": 42.125,
                "cooldown_until_ms": 0,
                "reset_at_ms": None,
                "in_flight": 2,
                "total_leases": 99,
                "exhaustions": 1,
                "healthy": False,
            }
        ],
        "ledger": [
            {
                "scope": {"tenant": "t1", "payer": "managed_api"},
                "budget_micro_usd": 1000,
                "remaining_micro_usd": 0,
                "reserved_micro_usd": 1000,
                "spent_micro_usd": 0,
                "input_tokens": 1,
                "output_tokens": 2,
                "cached_input_tokens": 3,
                "tasks": 4,
            }
        ],
    }
    assert decode_quota_status(encode_quota_status(quota)) == quota


def test_policy_variants_encode_optional_bools_deterministically() -> None:
    for p in (
        reuse("ses_1", expected_fence=0, on_missing="start_fresh"),
        fresh_sandbox("container", teardown_on_complete=False),
        fresh_session(reuse_warm_sandbox=False, workspace_mode="shared_read_only"),
    ):
        req = task_request("codex", "p", policy=p)
        assert decode_task_request(encode_task_request(req))["policy"] == p


def test_isolation_mode_and_gvisor_tier_roundtrip() -> None:
    req = task_request(
        "codex",
        "isolate me",
        isolation_mode="per_session_microvm",
        sandbox_tier="gvisor",
    )
    decoded = decode_task_request(encode_task_request(req))
    assert decoded["isolation_mode"] == "per_session_microvm"
    assert decoded["sandbox_tier"] == "gvisor"

    shared = task_request(
        "acp_v1",
        "share warm vm",
        isolation_mode="shared_sandbox",
        sandbox_tier="micro_vm",
    )
    decoded_shared = decode_task_request(encode_task_request(shared))
    assert decoded_shared["isolation_mode"] == "shared_sandbox"
    assert decoded_shared["sandbox_tier"] == "micro_vm"


def test_cross_language_prost_wire_vectors() -> None:
    vectors_path = pathlib.Path(__file__).resolve().parents[3] / "proto/agent_swarm/v1/testdata/wire_vectors.json"
    vectors = json.loads(vectors_path.read_text(encoding="utf-8"))

    capsule = {
        "version": 1,
        "session_id": "ses_abc",
        "source_harness": "claude_code",
        "fence": 7,
        "exported_at_ms": 1_700_000_000_000,
        "turns": [
            {"role": "system", "content": "be concise"},
            {"role": "user", "content": "hi"},
            {"role": "assistant", "content": "hello"},
            {"role": "tool", "content": "ok"},
        ],
        "summary": "",
        "native_handle": "nh-1",
        "workspace_ref": None,
        "metadata": {"a": "first", "empty": "", "z": "last"},
    }
    req = task_request(
        "custom:echo",
        "do work",
        task_id="tsk_custom",
        tenant_id="tenant-1",
        fallback_harnesses=["codex", "open_code", "goose", "acp_v1"],
        policy=fresh_session(reuse_warm_sandbox=False, workspace_mode="ephemeral_worktree"),
        multi_tenant=True,
        min_tier="micro_vm",
        required_capabilities={
            "streaming": True,
            "native_resume": False,
            "persistent_process": True,
            "cooperative_cancel": True,
            "permission_requests": False,
            "mcp_servers": True,
            "native_capsule_import": False,
        },
        priority=-5,
        model="model-x",
        workspace="/work/repo",
        env={"A_KEY": "1", "B_KEY": "2"},
        timeout_ms=0,
        budget_micro_usd=42_000,
        payer="byok_api",
        capsule=capsule,
        metadata={"a": "1", "b": "2"},
    )
    res = {
        "task_id": "tsk_1",
        "session_id": "ses_1",
        "slot_id": "slot_0",
        "harness": "codex",
        "tier": "k8s_sandbox",
        "status": "failed",
        "output": "",
        "error": "boom",
        "fence": 9,
        "usage": {"input_tokens": 100, "output_tokens": 50, "cached_input_tokens": 25, "cost_micro_usd": 1200},
        "auth_slot": "slot-a",
        "loss_report": {
            "source_harness": "codex",
            "target_harness": "open_code",
            "mode": "prompt_envelope",
            "turns_carried": 3,
            "turns_dropped": 1,
            "native_state_dropped": True,
            "notes": ["truncated tool output"],
        },
        "last_event_seq": 42,
    }
    status = {
        "task_id": "tsk_1",
        "state": "failed",
        "result": res,
        "error": {"code": "TASK_NOT_FOUND", "message": "missing"},
    }
    sub = {
        "task_id": "tsk_1",
        "events_url": "/v1/tasks/tsk_1/events",
        "status_url": "/v1/tasks/tsk_1",
        "result": res,
    }
    events = [
        {"seq": 1, "task_id": "t", "session_id": None, "ts_ms": 10, "type": "queued", "position": 2},
        {"seq": 2, "task_id": "t", "session_id": None, "ts_ms": 11, "type": "routed", "slot_id": "sl1", "harness": "custom:echo", "tier": "container", "policy": "fresh_session"},
        {"seq": 3, "task_id": "t", "session_id": "s", "ts_ms": 12, "type": "session_started", "reused": True},
        {"seq": 4, "task_id": "t", "session_id": "s", "ts_ms": 13, "type": "agent_message_chunk", "text": "hello"},
        {"seq": 5, "task_id": "t", "session_id": "s", "ts_ms": 14, "type": "agent_thought_chunk", "text": "hmm"},
        {"seq": 6, "task_id": "t", "session_id": "s", "ts_ms": 15, "type": "tool_call", "id": "c1", "title": "bash", "status": "completed"},
        {"seq": 7, "task_id": "t", "session_id": "s", "ts_ms": 16, "type": "permission_decision", "tool": "fs", "decision": "allow_once"},
        {"seq": 8, "task_id": "t", "session_id": "s", "ts_ms": 17, "type": "usage_update", "usage": {"input_tokens": 1, "output_tokens": 2, "cached_input_tokens": 0, "cost_micro_usd": 3}},
        {"seq": 9, "task_id": "t", "session_id": "s", "ts_ms": 18, "type": "quota_rotated", "from_slot": "a", "to_slot": "b", "reason": "429"},
        {"seq": 10, "task_id": "t", "session_id": "s", "ts_ms": 19, "type": "harness_fallback", "from": "codex", "to": "custom:echo", "reason": "exhausted"},
        {"seq": 11, "task_id": "t", "session_id": "s", "ts_ms": 20, "type": "capsule_imported", "report": {"source_harness": "codex", "target_harness": "open_code", "mode": "prompt_envelope", "turns_carried": 2, "turns_dropped": 0, "native_state_dropped": False, "notes": []}},
        {"seq": 12, "task_id": "t", "session_id": "s", "ts_ms": 21, "type": "log", "level": "info", "message": "ok"},
        {"seq": 13, "task_id": "t", "session_id": None, "ts_ms": 22, "type": "heartbeat"},
        {"seq": 14, "task_id": "t", "session_id": "s", "ts_ms": 23, "type": "finished", "status": "cancelled", "error": "user"},
    ]
    pool = {
        "slots": [
            {
                "slot_id": "sl1",
                "harness": "acp_v1",
                "tier": "os_sandbox",
                "state": "draining",
                "session_id": None,
                "tasks_served": 5,
                "dedicated": True,
            }
        ],
        "queue_depth": 3,
        "live_sessions": 0,
    }
    quota = {
        "auth_slots": [
            {
                "slot_id": "s1",
                "provider": "codex",
                "account": "acct",
                "payer": "native_subscription",
                "used_pct": 42.125,
                "cooldown_until_ms": 0,
                "reset_at_ms": None,
                "in_flight": 2,
                "total_leases": 99,
                "exhaustions": 1,
                "healthy": False,
            }
        ],
        "ledger": [
            {
                "scope": {"tenant": "t1", "payer": "managed_api"},
                "budget_micro_usd": 1000,
                "remaining_micro_usd": 0,
                "reserved_micro_usd": 1000,
                "spent_micro_usd": 0,
                "input_tokens": 1,
                "output_tokens": 2,
                "cached_input_tokens": 3,
                "tasks": 4,
            }
        ],
    }

    checks = [
        ("task_request", encode_task_request(req), decode_task_request, req),
        ("session_capsule", encode_session_capsule(capsule), decode_session_capsule, capsule),
        ("task_result", encode_task_result(res), decode_task_result, res),
        ("task_status_response", encode_task_status_response(status), decode_task_status_response, status),
        ("submit_response", encode_submit_response(sub), decode_submit_response, sub),
        ("pool_status", encode_pool_status(pool), decode_pool_status, pool),
        ("quota_status", encode_quota_status(quota), decode_quota_status, quota),
        ("cancel_response", encode_cancel_response(True), decode_cancel_response, {"cancelled": True}),
        ("close_session_response", encode_close_session_response(True), decode_close_session_response, {"closed": True}),
        ("api_error", encode_api_error("TASK_NOT_FOUND", "missing"), decode_api_error, {"code": "TASK_NOT_FOUND", "message": "missing"}),
    ]
    for name, encoded, dec, expected in checks:
        assert encoded.hex() == vectors[name], f"{name} wire bytes drifted from Rust prost"
        assert dec(bytes.fromhex(vectors[name])) == expected

    framed = b"".join(encode_length_delimited_frame(encode_swarm_event(e)) for e in events)
    assert framed.hex() == vectors["swarm_events_framed"]
    buf = bytearray()
    decoded_events = [decode_swarm_event(f) for f in decode_length_delimited_frames(bytes.fromhex(vectors["swarm_events_framed"]), buf)]
    assert buf == bytearray()
    assert decoded_events == events


def test_unknown_isolation_mode_and_sandbox_tier_raise_decode_error() -> None:
    # Field 19 (tag 0x98 0x01) = varint 99, Field 20 (tag 0xa0 0x01) = varint 99.
    with pytest.raises(ProtoDecodeError, match="isolation_mode"):
        decode_task_request(bytes([0x98, 0x01, 99]))
    with pytest.raises(ProtoDecodeError, match="sandbox_tier"):
        decode_task_request(bytes([0xA0, 0x01, 99]))


def test_mcp_servers_and_tool_telemetry_roundtrip_and_empty_defaults() -> None:
    mcp_servers = [
        {
            "name": "platform",
            "transport": {
                "type": "http",
                "url": "http://platform-api.example.svc.cluster.local:8501/api/v1/platform/mcp",
                "headers": {
                    "Authorization": "Bearer mcp-py-canary-secret",
                    "X-Tenant": "t1",
                },
            },
        },
        {
            "name": "events",
            "transport": {
                "type": "sse",
                "url": "https://mcp.example.com/sse",
                "headers": {"X-Api-Key": "sse-py-canary"},
            },
        },
        {
            "name": "local-tool",
            "transport": {
                "type": "stdio",
                "command": "/usr/local/bin/mcp-helper",
                "args": ["--stdio", "--read-only"],
                "env": {"MCP_SECRET": "stdio-py-canary"},
            },
        },
    ]
    req = task_request("acp_v1", "inspect market", mcp_servers=mcp_servers)
    assert decode_task_request(encode_task_request(req)) == req

    req_empty = task_request("acp_v1", "inspect market", mcp_servers=[])
    req_omitted = task_request("acp_v1", "inspect market")
    assert encode_task_request(req_empty) == encode_task_request(req_omitted)
    assert "mcp_servers" not in decode_task_request(encode_task_request(req_empty))

    with pytest.raises(ProtoDecodeError, match="missing transport"):
        decode_mcp_server_spec(b"\x0a\x01a")
    with pytest.raises(ValueError, match="unsupported mcp_server transport.type") as exc_info:
        encode_mcp_server_spec(
            {"name": "bad", "transport": {"type": "grpc", "headers": {"Authorization": "Bearer never-leak-this"}}}
        )
    assert "never-leak-this" not in str(exc_info.value)

    base_res = {
        "task_id": "tsk_tools",
        "session_id": "ses_tools",
        "slot_id": "slot_0",
        "harness": "acp_v1",
        "tier": "gvisor",
        "status": "completed",
        "output": "ok",
        "error": None,
        "fence": 2,
        "usage": {"input_tokens": 10, "output_tokens": 20, "cached_input_tokens": 0, "cost_micro_usd": 5},
        "auth_slot": None,
        "loss_report": None,
        "last_event_seq": 9,
    }
    res_tools = {
        **base_res,
        "tool_calls_count": 4,
        "tool_names": ["read_file", "ping_quote"],
        "web_searches_count": 2,
    }
    assert decode_task_result(encode_task_result(res_tools)) == res_tools

    res_zero = {**base_res, "tool_calls_count": 0, "tool_names": [], "web_searches_count": 0}
    assert encode_task_result(res_zero) == encode_task_result(base_res)
    assert decode_task_result(encode_task_result(res_zero)) == base_res


def test_tool_call_and_permission_optional_fields_round_trip() -> None:
    tc = {
        "seq": 3,
        "task_id": "tsk_1",
        "session_id": "ses_1",
        "ts_ms": 1700000000000,
        "type": "tool_call",
        "id": "tc_42",
        "title": "web_search",
        "status": "completed",
        "kind": "search",
        "target": "NVDA",
    }
    assert decode_swarm_event(encode_swarm_event(tc)) == tc

    perm = {
        "seq": 4,
        "task_id": "tsk_1",
        "session_id": "ses_1",
        "ts_ms": 1700000000001,
        "type": "permission_decision",
        "tool": "web_search",
        "decision": "allow_once",
        "tool_call_id": "tc_42",
    }
    assert decode_swarm_event(encode_swarm_event(perm)) == perm


def test_task_result_provenance_round_trip() -> None:
    res = {
        "task_id": "tsk_prov",
        "session_id": "ses_prov",
        "slot_id": "slot_0",
        "harness": "direct_api",
        "tier": "local_process",
        "status": "completed",
        "output": "ok",
        "error": None,
        "fence": 1,
        "usage": {"input_tokens": 10, "output_tokens": 5, "cached_input_tokens": 0, "cost_micro_usd": 0},
        "auth_slot": None,
        "loss_report": None,
        "last_event_seq": 3,
        "provenance": {
            "provider_used": "cloudflare_workers_ai",
            "model_used": "@cf/meta/llama-3.3-70b-instruct-fp8-fast",
            "gateway_cache_hit": True,
            "gateway_cache_status": "HIT",
            "fallback_reason": "none",
            "free_quota_exhausted": False,
        },
    }
    assert decode_task_result(encode_task_result(res)) == res


def test_hitl_and_steering_events_round_trip() -> None:
    for ev in (
        {
            "seq": 10,
            "task_id": "tsk_hitl",
            "session_id": "ses_1",
            "ts_ms": 1700000000010,
            "type": "permission_requested",
            "request_id": "perm_1",
            "tool": "shell",
            "input_digest": "a" * 64,
            "ui_nonce": "nonce_1",
            "command": "cargo test",
        },
        {
            "seq": 11,
            "task_id": "tsk_hitl",
            "session_id": "ses_1",
            "ts_ms": 1700000000011,
            "type": "question_asked",
            "question_id": "gate_1",
            "prompt": "Proceed?",
            "options": ["yes", "no"],
        },
        {
            "seq": 12,
            "task_id": "tsk_hitl",
            "session_id": "ses_1",
            "ts_ms": 1700000000012,
            "type": "session_steered",
            "message_id": "msg_1",
            "delivery_mode": "deliver_on_next_step",
        },
    ):
        assert decode_swarm_event(encode_swarm_event(ev)) == ev
