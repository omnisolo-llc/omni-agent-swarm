import assert from "node:assert/strict";
import { SwarmApiError, SwarmClient } from "../sdks/ts/dist/index.js";

const baseUrl = process.argv[2];
const admin = new SwarmClient({ baseUrl, token: process.env.AGENT_SWARM_ADMIN_TOKEN });
const operator = new SwarmClient({ baseUrl, token: process.env.AGENT_SWARM_TOKEN });
await assert.rejects(operator.updateBuckets([]), error => error instanceof SwarmApiError && error.status === 403);
assert.equal((await operator.modelTiers()).utilization.enabled_bucket_count, 1);
const report = await admin.updateBuckets([{
  plan_id: "plan", bucket_id: "bucket", harness: "acp_v1", models: ["model"], remaining_pct: 40,
}]);
assert.equal(report.average_used_pct, 60);
assert.ok((await admin.schedulerTick()).evaluated_at_ms > 0);
const result = await admin.recordProbeResult("plan", "bucket", { outcome: "quota_available" });
assert.ok(Array.isArray(result.actions));
assert.equal((await operator.modelTiers()).utilization.average_used_pct, 0);
