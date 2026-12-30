"""Run both installed SDKs against a fresh loopback-only daemon."""

import asyncio
import json
import os
from pathlib import Path
import re
import sys
import tempfile

from agent_swarm import AsyncSwarmClient, SwarmApiError


async def exercise(base_url, tokens):
    async with (
        AsyncSwarmClient(base_url, tokens["AGENT_SWARM_ADMIN_TOKEN"]) as admin,
        AsyncSwarmClient(base_url, tokens["AGENT_SWARM_HUMAN_UI_TOKEN"]) as human,
    ):
        assert (await human.list_pending_permissions())["requests"] == []
        for request in [
            admin.resolve_permission({"request_id": "unknown", "approve": True, "actor_kind": "human_ui"}),
            human.scheduler_tick(),
        ]:
            try:
                await request
            except SwarmApiError as exc:
                assert exc.status == 403, exc
            else:
                raise AssertionError("role separation was not enforced")
        report = await admin.update_buckets([{
            "plan_id": "plan", "bucket_id": "bucket", "harness": "acp_v1", "models": ["model"],
            "remaining_pct": 25,
        }])
        assert report["average_used_pct"] == 75
        assert (await admin.scheduler_tick())["evaluated_at_ms"] > 0
        result = await admin.record_probe_result("plan", "bucket", {"outcome": "quota_available"})
        assert isinstance(result["actions"], list)
        assert (await admin.model_tiers())["utilization"]["average_used_pct"] == 0

    async with (
        AsyncSwarmClient(base_url, "canary-tenant-alpha-0123456789") as alpha,
        AsyncSwarmClient(base_url, "canary-tenant-beta-0123456789") as beta,
    ):
        await alpha.submit_dag({
            "plan_id": "build", "tasks": [{"task_id": "compile", "parent_plan_id": "build", "title": "compile"}],
        })
        claim = {"agent_id": "worker"}
        assert (await beta.claim_task(claim))["task"] is None
        assert (await alpha.claim_task(claim))["task"]["attempt"] == 1
        update = {**claim, "task_id": "compile", "attempt": 1, "action": "complete"}
        try:
            await beta.update_workflow_task(update)
        except SwarmApiError as exc:
            assert exc.status == 403
        else:
            raise AssertionError("another tenant changed the lease")
        assert (await alpha.update_workflow_task(update))["status"] == "completed"

    node = await asyncio.create_subprocess_exec(
        "node", "scripts/check_sdk_clients.mjs", base_url, env={**os.environ, **tokens}
    )
    assert await node.wait() == 0


async def main(binary, state):
    tokens = {
        "AGENT_SWARM_TENANT_TOKENS_JSON": json.dumps({
            "canary-tenant-alpha-0123456789": "alpha",
            "canary-tenant-beta-0123456789": "beta",
        }),
        "AGENT_SWARM_TOKEN": "canary-operator-token-0123456789",
        "AGENT_SWARM_ADMIN_TOKEN": "canary-admin-token-0123456789",
        "AGENT_SWARM_HUMAN_UI_TOKEN": "canary-human-token-0123456789",
    }
    config = state / "config.json"
    config.write_text('{"harnesses":[]}', encoding="utf-8")
    command = [binary, "--config", str(config), "--state-dir", str(state), "--bind", "127.0.0.1:0"]
    env = {"PATH": os.environ["PATH"], "RUST_LOG": "info", "NO_COLOR": "1", **tokens}
    duplicate = await asyncio.create_subprocess_exec(
        *command, env={**env, "AGENT_SWARM_HUMAN_UI_TOKEN": tokens["AGENT_SWARM_ADMIN_TOKEN"]},
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    try:
        _, errors = await asyncio.wait_for(duplicate.communicate(), timeout=10)
        assert duplicate.returncode != 0 and b"must be distinct" in errors
    finally:
        if duplicate.returncode is None:
            duplicate.kill()
            await duplicate.wait()

    server = await asyncio.create_subprocess_exec(*command, env=env, stdout=asyncio.subprocess.PIPE)
    try:
        while line := await asyncio.wait_for(server.stdout.readline(), timeout=10):
            if b"agent-swarmd listening" in line:
                addr = re.search(rb"127\.0\.0\.1:\d+", line)
                assert addr, line
                await exercise("http://" + addr.group().decode(), tokens)
                return
        raise AssertionError("daemon exited before accepting connections")
    finally:
        if server.returncode is None:
            server.terminate()
            await server.wait()


if __name__ == "__main__":
    daemon = Path(sys.argv[1]).resolve(strict=True)
    with tempfile.TemporaryDirectory(dir=daemon.parent) as directory:
        asyncio.run(main(daemon, Path(directory)))
