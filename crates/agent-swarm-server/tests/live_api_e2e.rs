//! Live-API end-to-end integration test against a real `agent-swarm-server`
//! (`agent-swarmd` HTTP/Protobuf + JSON/SSE control plane), real SQLite WAL
//! persistence, `TaskDag`, `McpProxyHub`, `UsageLedger`, `TrajectoryDocument`,
//! multi-turn session reuse, and operator steering/follow-up delivery.
//!
//! Hermetic by default: runs only when `AGENT_SWARM_LIVE_API_TESTS=1` is set
//! alongside a real OpenAI-compatible API key (`DIRECT_API_API_KEY` or
//! `OPENAI_API_KEY`). Optional standard overrides:
//! - `DIRECT_API_BASE_URL` / `OPENAI_BASE_URL`
//! - `DIRECT_API_RESPONSES_URL` / `OPENAI_RESPONSES_URL`
//! - `DIRECT_API_CHAT_URL` / `OPENAI_CHAT_URL`
//! - `DIRECT_API_MODEL` / `OPENAI_MODEL` (defaults to `gpt-4o-mini`)
//! - `DIRECT_API_WIRE_API` / `OPENAI_WIRE_API` (`auto` | `responses` | `chat_completions`)

use agent_swarm_client::{AgentSwarmClient, AiCallRequest, SwarmClientConfig};
use agent_swarm_core::{
    FenceToken, HarnessKind, OnMissing, PayerMode, SessionId, SessionPolicy, TaskId, TaskRequest, TrajectoryDocument,
};
use agent_swarm_harnesses::{DirectApiConfig, DirectApiWireApi};
use agent_swarm_orchestrator::{OrchestratorStateStore, SessionMcpScope, SwarmOrchestrator};
use agent_swarm_proto::pb;
use agent_swarm_server::config::{AuthSlotEntry, BudgetEntry, DaemonConfig, HarnessEntry};
use agent_swarm_server::{AppState, RouterOptions, router_with_options};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

const ADMIN_TOKEN: &str = "live-e2e-admin-token-0123456789";
const HUMAN_UI_TOKEN: &str = "live-e2e-human-token-0123456789";
const DATAPLANE_TOKEN: &str = "live-e2e-dataplane-token-012345";
const TENANT_TOKEN: &str = "live-e2e-tenant-token-012345678";
const AGENT_TOKEN: &str = "live-e2e-agent-token-0123456789";
const TENANT_ID: &str = "live-e2e";
const WORKER_AGENT_ID: &str = "live-worker-1";
const LIVE_AUTH_SLOT_ID: &str = "live-direct-api-slot";

fn enabled() -> bool {
    std::env::var("AGENT_SWARM_LIVE_API_TESTS").is_ok_and(|v| v == "1")
}

fn non_empty_env(keys: &[&str]) -> Option<(String, String)> {
    keys.iter().find_map(|&k| {
        std::env::var(k).ok().map(|v| v.trim().to_owned()).filter(|v| !v.is_empty()).map(|v| (k.to_owned(), v))
    })
}

struct LiveApiEnv {
    api_key_env_var: String,
    base_url: Option<String>,
    responses_url: Option<String>,
    chat_url: Option<String>,
    model: String,
    wire_api: DirectApiWireApi,
}

impl LiveApiEnv {
    fn from_env() -> Self {
        let (api_key_env_var, _val) = non_empty_env(&["DIRECT_API_API_KEY", "OPENAI_API_KEY"]).unwrap_or_else(|| {
            panic!(
                "AGENT_SWARM_LIVE_API_TESTS=1 requires DIRECT_API_API_KEY or OPENAI_API_KEY to be set in the environment"
            )
        });
        let base_url = non_empty_env(&["DIRECT_API_BASE_URL", "OPENAI_BASE_URL"]).map(|(_, v)| v);
        let responses_url = non_empty_env(&["DIRECT_API_RESPONSES_URL", "OPENAI_RESPONSES_URL"]).map(|(_, v)| v);
        let chat_url = non_empty_env(&["DIRECT_API_CHAT_URL", "OPENAI_CHAT_URL"]).map(|(_, v)| v);
        let model = non_empty_env(&["DIRECT_API_MODEL", "OPENAI_MODEL"])
            .map(|(_, v)| v)
            .unwrap_or_else(|| "gpt-4o-mini".to_owned());
        let wire_api = non_empty_env(&["DIRECT_API_WIRE_API", "OPENAI_WIRE_API"])
            .map(|(k, v)| match v.to_ascii_lowercase().as_str() {
                "auto" => DirectApiWireApi::Auto,
                "responses" | "response" => DirectApiWireApi::Responses,
                "chat" | "chat_completions" | "chat-completions" | "completions" => DirectApiWireApi::ChatCompletions,
                other => panic!("invalid {k}={other:?}: expected auto | responses | chat_completions"),
            })
            .unwrap_or(DirectApiWireApi::Auto);
        Self { api_key_env_var, base_url, responses_url, chat_url, model, wire_api }
    }

    fn daemon_config(&self, state_dir: &Path) -> DaemonConfig {
        DaemonConfig {
            state_dir: Some(state_dir.to_path_buf()),
            harnesses: vec![HarnessEntry::DirectApi(Box::new(DirectApiConfig {
                base_url: self.base_url.clone(),
                responses_url: self.responses_url.clone(),
                chat_url: self.chat_url.clone(),
                default_model: Some(self.model.clone()),
                wire_api: self.wire_api,
                request_timeout_secs: 90,
                ..DirectApiConfig::default()
            }))],
            auth_slots: vec![AuthSlotEntry {
                id: LIVE_AUTH_SLOT_ID.into(),
                provider: "direct_api".into(),
                account: "live-e2e-account".into(),
                payer: PayerMode::ManagedApi,
                env_from: BTreeMap::from([("OPENAI_API_KEY".into(), self.api_key_env_var.clone())]),
                env: BTreeMap::new(),
                weight: 1,
            }],
            budgets: vec![BudgetEntry {
                tenant: TENANT_ID.into(),
                payer: PayerMode::ManagedApi,
                micro_usd: 100_000_000,
            }],
            default_task_timeout_ms: Some(120_000),
            max_task_timeout_ms: Some(180_000),
            enable_builtin_swarm_mcp: Some(true),
            ..DaemonConfig::default()
        }
    }
}

async fn spawn_live_server(cfg: &DaemonConfig) -> (String, Arc<SwarmOrchestrator>, tokio::task::JoinHandle<()>) {
    let orch = cfg.build().await.expect("failed to build live SwarmOrchestrator");
    let app = router_with_options(
        AppState { orchestrator: Arc::clone(&orch), token: Some(Arc::from(DATAPLANE_TOKEN)) },
        RouterOptions {
            admin_token: Some(Arc::from(ADMIN_TOKEN)),
            human_ui_token: Some(Arc::from(HUMAN_UI_TOKEN)),
            tenant_tokens: HashMap::from([(TENANT_TOKEN.into(), TENANT_ID.into())]),
            agent_tokens: HashMap::from([(AGENT_TOKEN.into(), WORKER_AGENT_ID.into())]),
            require_explicit_admin_token: true,
            ..RouterOptions::default()
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind loopback listener");
    let addr = listener.local_addr().expect("local addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), orch, handle)
}

fn make_client(base_url: &str, bearer_token: &str) -> AgentSwarmClient {
    AgentSwarmClient::new(
        SwarmClientConfig::new(base_url)
            .with_bearer_token(bearer_token)
            .with_request_timeout(Duration::from_secs(120))
            .with_poll_interval(Duration::from_millis(100)),
    )
    .expect("build AgentSwarmClient")
}

async fn mcp_call(http: &reqwest::Client, url: &str, id: u64, method: &str, params: Value) -> Value {
    let resp = http
        .post(url)
        .json(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
        .send()
        .await
        .expect("send MCP JSON-RPC request");
    assert!(resp.status().is_success(), "MCP HTTP status {}", resp.status());
    resp.json::<Value>().await.expect("decode MCP JSON-RPC response")
}

async fn mcp_tool(http: &reqwest::Client, url: &str, id: u64, name: &str, arguments: Value) -> Value {
    let out = mcp_call(http, url, id, "tools/call", json!({ "name": name, "arguments": arguments })).await;
    assert!(out["error"].is_null(), "MCP `{name}` error: {out}");
    out["result"]["structuredContent"].clone()
}

#[derive(Default)]
struct UsageTally {
    tasks: u64,
    input_tokens: u64,
    output_tokens: u64,
}

impl UsageTally {
    fn record(&mut self, input: u64, output: u64) {
        self.tasks += 1;
        self.input_tokens += input;
        self.output_tokens += output;
    }
}

fn live_task_req(model: &str, run_id: &str, prompt: String, policy: SessionPolicy) -> TaskRequest {
    let mut task = TaskRequest::new(HarnessKind::DirectApi, prompt).with_tenant(TENANT_ID).with_policy(policy);
    task.model = Some(model.to_owned());
    task.payer = PayerMode::ManagedApi;
    task.timeout_ms = Some(90_000);
    task.metadata.insert("run_id".into(), run_id.into());
    task
}

fn live_ai_req(model: &str, run_id: &str, system: &str, prompt: &str) -> AiCallRequest {
    let mut req = AiCallRequest::new(prompt)
        .with_system_prompt(system)
        .with_model(model.to_owned())
        .with_harness_order(vec![HarnessKind::DirectApi])
        .with_timeout(Duration::from_secs(90))
        .with_metadata("run_id", run_id);
    req.tenant_id = Some(TENANT_ID.into());
    req.payer = PayerMode::ManagedApi;
    req
}

fn assert_orch_ledger(orch: &SwarmOrchestrator, tasks: u64, input_tokens: u64, output_tokens: u64) {
    let scope =
        orch.quota_status().ledger.into_iter().find(|s| s.scope.tenant == TENANT_ID).expect("tenant UsageLedger scope");
    assert_eq!((scope.tasks, scope.input_tokens, scope.output_tokens), (tasks, input_tokens, output_tokens));
}

async fn get_admin_json<T: serde::de::DeserializeOwned>(http: &reqwest::Client, url: String) -> T {
    let resp = http.get(&url).header("authorization", format!("Bearer {ADMIN_TOKEN}")).send().await.expect("admin GET");
    assert_eq!(resp.status(), 200, "GET {url} status");
    resp.json().await.expect("decode admin GET JSON")
}

async fn collect_sse_events(http: &reqwest::Client, base_url: &str, task_id: &TaskId) -> Vec<(u64, String)> {
    let resp = http
        .get(format!("{base_url}/v1/tasks/{}/events", task_id.as_str()))
        .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
        .send()
        .await
        .expect("GET /v1/tasks/{id}/events");
    assert_eq!(resp.status(), 200, "SSE events endpoint must return 200");
    let body = resp.text().await.expect("read SSE body");
    let (mut events, mut cur_id, mut cur_ev) = (Vec::new(), None, None);
    for line in body.lines().chain(std::iter::once("")) {
        if let Some(s) = line.strip_prefix("id:") {
            cur_id = s.trim().parse::<u64>().ok();
        } else if let Some(s) = line.strip_prefix("event:") {
            cur_ev = Some(s.trim().to_owned());
        } else if line.is_empty()
            && let (Some(id), Some(ev)) = (cur_id.take(), cur_ev.take())
        {
            events.push((id, ev));
        }
    }
    events
}

#[tokio::test]
async fn live_api_dag_mcp_multiturn_steering_trajectory_usage_and_sqlite_wal_persistence() {
    if !enabled() {
        eprintln!(
            "skipping live API E2E test: set AGENT_SWARM_LIVE_API_TESTS=1 with DIRECT_API_API_KEY/OPENAI_API_KEY"
        );
        return;
    }

    let live = LiveApiEnv::from_env();
    eprintln!("[live_api_e2e] model={} wire_api={:?}", live.model, live.wire_api);

    let tmp = tempfile::Builder::new()
        .prefix("agent-swarm-live-api-e2e")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("create tempdir");
    let state_dir = tmp.path().join("state");
    let daemon_cfg = live.daemon_config(&state_dir);

    let run_id = "run-live-api-e2e";
    let plan_id = "plan-live-api-e2e";
    let step1_task_id: TaskId;
    let steered_session_id: SessionId;
    let mut tally = UsageTally::default();

    {
        let (base_url, orch, srv_handle) = spawn_live_server(&daemon_cfg).await;
        let admin = make_client(&base_url, ADMIN_TOKEN);
        let dataplane = make_client(&base_url, DATAPLANE_TOKEN);
        let human_ui = make_client(&base_url, HUMAN_UI_TOKEN);
        let tenant = make_client(&base_url, TENANT_TOKEN);
        let worker = make_client(&base_url, AGENT_TOKEN);
        let http = reqwest::Client::builder().timeout(Duration::from_secs(30)).build().unwrap();

        let health = admin.healthz().await.expect("healthz");
        assert_eq!(health.status, "ok");

        // ------------------------------------------------------------------
        // 1. Real multi-step TaskDag + McpProxyHub + Live LLM Step 1 & Step 2
        // ------------------------------------------------------------------
        let created_run = tenant
            .create_run(&pb::CreateRunRequest {
                run_id: Some(run_id.into()),
                plan_id: None,
                coordinator_session_id: None,
                metadata: BTreeMap::from([("suite".into(), "live_api_e2e".into())]),
            })
            .await
            .expect("create_run");
        assert_eq!(created_run.run_id, run_id);

        let mut wake_rx = orch.dag_runner().subscribe_coordinator_wake(run_id);

        let dag_progress = tenant
            .submit_dag(&pb::SubmitDagRequest {
                run_id: Some(run_id.into()),
                plan_id: plan_id.into(),
                tasks: vec![
                    pb::DagTaskSpec {
                        task_id: "dag-step-1-code".into(),
                        title: "Write fibonacci helper".into(),
                        description:
                            "Write a concise pure Rust fibonacci(n: u32) -> u64 function and compute fibonacci(10)."
                                .into(),
                        priority: 20,
                        dependencies: vec![],
                        payload_json: json!({"stage": "implement"}).to_string(),
                        required_role: Some("engineer".into()),
                        spawn_depth: 1,
                    },
                    pb::DagTaskSpec {
                        task_id: "dag-step-2-review".into(),
                        title: "Verify fibonacci helper".into(),
                        description: "Review Step 1 output and confirm correctness.".into(),
                        priority: 10,
                        dependencies: vec!["dag-step-1-code".into()],
                        payload_json: json!({"stage": "review"}).to_string(),
                        required_role: Some("reviewer".into()),
                        spawn_depth: 1,
                    },
                ],
            })
            .await
            .expect("submit_dag");
        assert_eq!((dag_progress.total, dag_progress.completed), (2, 0));

        // Register real built-in loopback MCP proxy route for our worker session.
        assert!(orch.mcp_proxy_addr().ip().is_loopback(), "built-in MCP proxy hub must be bound on loopback");
        let (mcp_url, mcp_guard) = orch.register_builtin_mcp_for_session(SessionMcpScope {
            session_id: SessionId::new(WORKER_AGENT_ID),
            run_id: run_id.into(),
            fence: FenceToken(1),
            spawn_depth: 1,
            tenant_id: Some(TENANT_ID.into()),
        });

        let tools_list = mcp_call(&http, &mcp_url, 1, "tools/list", json!({})).await;
        let tool_names: Vec<&str> = tools_list["result"]["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        for required_tool in [
            "swarm_task_claim",
            "swarm_task_update",
            "swarm_board_post",
            "swarm_board_read",
            "swarm_memory_propose",
            "swarm_memory_query",
        ] {
            assert!(tool_names.contains(&required_tool), "missing built-in MCP tool `{required_tool}`");
        }

        // Claim Step 1 through McpProxyHub JSON-RPC 2.0.
        let claimed1 = mcp_tool(&http, &mcp_url, 2, "swarm_task_claim", json!({ "role": "engineer" })).await;
        assert_eq!(claimed1["claimed"]["task_id"], "dag-step-1-code");
        let step1_attempt = claimed1["claimed"]["attempt"].as_u64().expect("attempt") as u32;

        // Step 2 must remain blocked while Step 1 is in progress.
        let blocked_claim = worker
            .claim_task(&pb::ClaimTaskRequest {
                agent_id: WORKER_AGENT_ID.into(),
                role: Some("reviewer".into()),
                lease_ttl_ms: 30_000,
            })
            .await
            .expect("claim blocked step 2");
        assert!(blocked_claim.task.is_none(), "dependent step 2 must not be claimable before step 1 completes");

        // Execute Step 1 against the REAL live LLM API via AgentSwarmClient::call_ai.
        let step1_req = live_ai_req(
            &live.model,
            run_id,
            "You are a concise Rust engineer. Follow formatting instructions exactly.",
            "Write a short, pure Rust function `pub fn fibonacci(n: u32) -> u64` (iterative, no recursion) \
             and on the final line write `FIB10=55` after verifying fibonacci(10). Keep it concise.",
        )
        .with_metadata("dag_task_id", "dag-step-1-code");

        let step1_res = dataplane.call_ai(&step1_req).await.expect("live call_ai for DAG step 1");
        tally.record(step1_res.usage.input_tokens, step1_res.usage.output_tokens);
        eprintln!(
            "[live_api_e2e] step1 task_id={} tokens=({}/{}) output_len={}",
            step1_res.task_id,
            step1_res.usage.input_tokens,
            step1_res.usage.output_tokens,
            step1_res.output.len()
        );
        assert_eq!(step1_res.harness, HarnessKind::DirectApi);
        assert_eq!(step1_res.auth_slot.as_deref(), Some(LIVE_AUTH_SLOT_ID));
        assert!(!step1_res.output.trim().is_empty(), "step 1 LLM output must be non-empty");
        assert!(
            step1_res.output.contains("fibonacci") && step1_res.output.contains("55"),
            "step 1 LLM output should contain fibonacci implementation and 55, got: {}",
            step1_res.output
        );
        assert!(
            step1_res.usage.input_tokens > 0 && step1_res.usage.output_tokens > 0,
            "live API must record real non-zero usage tokens: {:?}",
            step1_res.usage
        );
        step1_task_id = step1_res.task_id.clone();

        // Complete Step 1 via McpProxyHub, post summary to board, and store clean memory.
        let step1_done = mcp_tool(
            &http,
            &mcp_url,
            3,
            "swarm_task_update",
            json!({
                "task_id": "dag-step-1-code",
                "attempt": step1_attempt,
                "action": "complete",
                "result": {
                    "swarm_task_id": step1_res.task_id.as_str(),
                    "tokens": step1_res.usage.input_tokens + step1_res.usage.output_tokens,
                    "snippet": step1_res.output
                }
            }),
        )
        .await;
        assert_eq!(step1_done["status"], "completed");

        let wake = tokio::time::timeout(Duration::from_secs(5), wake_rx.recv())
            .await
            .expect("coordinator wake timeout")
            .expect("coordinator wake event");
        assert_eq!(wake.kind, "worker_done");

        mcp_tool(
            &http,
            &mcp_url,
            4,
            "swarm_board_post",
            json!({"kind": "artifact", "payload": {"task_id": "dag-step-1-code", "verified_fib10": 55}}),
        )
        .await;

        let mem_propose = mcp_tool(
            &http,
            &mcp_url,
            5,
            "swarm_memory_propose",
            json!({
                "key": "fibonacci-impl",
                "title": "Iterative Fibonacci verified",
                "content": "Step 1 produced an iterative Rust fibonacci(n) implementation where fibonacci(10) equals 55.",
                "tags": ["rust", "fibonacci"],
                "auto_accept": true
            }),
        )
        .await;
        assert!(mem_propose["accepted_record"].is_object(), "expected accepted_record object: {mem_propose}");

        // Drop MCP route guard and verify immediate HTTP 404 route revocation.
        drop(mcp_guard);
        let revoked = http
            .post(&mcp_url)
            .json(&json!({"jsonrpc": "2.0", "id": 99, "method": "tools/list", "params": {}}))
            .send()
            .await
            .expect("probe revoked MCP route");
        assert_eq!(revoked.status(), 404, "MCP route guard must revoke loopback route on drop");

        // Now Step 2 is unblocked! Claim via Protobuf RPC and execute live LLM review via /v1/* RPC.
        let claimed2 = worker
            .claim_task(&pb::ClaimTaskRequest {
                agent_id: WORKER_AGENT_ID.into(),
                role: Some("reviewer".into()),
                lease_ttl_ms: 30_000,
            })
            .await
            .expect("claim step 2")
            .task
            .expect("step 2 must be ready after step 1 completion");
        assert_eq!(claimed2.task_id, "dag-step-2-review");

        let mut step2_task = live_task_req(
            &live.model,
            run_id,
            format!(
                "Review the Rust code below. Verify whether fibonacci(0)=0, fibonacci(1)=1, and fibonacci(10)=55.\n\
                 Reply concisely starting with `VERDICT: PASS` if correct (or `VERDICT: FAIL` otherwise).\n\n{}",
                step1_res.output
            ),
            SessionPolicy::fresh_session(),
        );
        step2_task.metadata.insert("dag_task_id".into(), "dag-step-2-review".into());

        // Submit Step 2 asynchronously (`wait = false`) and verify live SSE streaming on `/v1/tasks/{id}/events`.
        let step2_sub = dataplane.submit_task(&step2_task, false).await.expect("live async submit_task for DAG step 2");
        let step2_task_id = TaskId::new(step2_sub.task_id.clone());
        let sse_events = collect_sse_events(&http, &base_url, &step2_task_id).await;
        assert!(
            sse_events.windows(2).all(|w| w[0].0 < w[1].0),
            "SSE event sequence IDs must be strictly increasing: {sse_events:?}"
        );
        let sse_kinds: Vec<&str> = sse_events.iter().map(|(_, k)| k.as_str()).collect();
        for required_ev in ["queued", "routed", "session_started", "agent_message_chunk", "usage_update", "finished"] {
            assert!(sse_kinds.contains(&required_ev), "live SSE stream missing `{required_ev}` event: {sse_kinds:?}");
        }
        let step2_res =
            dataplane.await_task_completion(&step2_task_id, Duration::from_secs(90)).await.expect("await step 2");
        tally.record(step2_res.usage.input_tokens, step2_res.usage.output_tokens);
        eprintln!(
            "[live_api_e2e] step2 task_id={} tokens=({}/{}) output_len={} sse_events={}",
            step2_res.task_id,
            step2_res.usage.input_tokens,
            step2_res.usage.output_tokens,
            step2_res.output.len(),
            sse_events.len()
        );
        assert!(step2_res.output.contains("VERDICT: PASS"), "step 2 review should pass, got: {}", step2_res.output);
        assert!(step2_res.usage.input_tokens > 0 && step2_res.usage.output_tokens > 0);

        let completed2 = worker
            .update_workflow_task(&pb::UpdateWorkflowTaskRequest {
                run_id: Some(run_id.into()),
                task_id: "dag-step-2-review".into(),
                agent_id: WORKER_AGENT_ID.into(),
                attempt: claimed2.attempt,
                action: "complete".into(),
                result_json: Some(json!({"verdict": "PASS", "swarm_task_id": step2_res.task_id.as_str()}).to_string()),
                error_text: None,
                retryable: false,
            })
            .await
            .expect("complete step 2");
        assert_eq!(completed2.status, "completed");

        let board = worker.read_board(format!("run:{run_id}:board"), 10).await.expect("read board");
        assert!(!board.messages.is_empty(), "board must contain Step 1 artifact message");

        // ------------------------------------------------------------------
        // 2. Multi-turn Session Reuse + Real Operator Steering & Follow-Up
        // ------------------------------------------------------------------
        let turn1_req = live_ai_req(
            &live.model,
            run_id,
            "You are a precise assistant. Remember values from earlier turns and follow all operator steering instructions verbatim.",
            "Remember this project codename for our next turn: `QUARTZ-427`. \
             Reply with a single line: `STORED QUARTZ-427`.",
        );

        let turn1 = dataplane.call_ai(&turn1_req).await.expect("live turn 1");
        tally.record(turn1.usage.input_tokens, turn1.usage.output_tokens);
        eprintln!(
            "[live_api_e2e] turn1 session_id={} tokens=({}/{})",
            turn1.session_id, turn1.usage.input_tokens, turn1.usage.output_tokens
        );
        assert!(turn1.output.contains("QUARTZ-427"), "turn 1 output: {}", turn1.output);
        assert!(turn1.usage.input_tokens > 0 && turn1.usage.output_tokens > 0);
        steered_session_id = turn1.session_id.clone();

        // Queue BOTH operator steering and follow-up via real HumanUi Protobuf RPCs.
        let steered = human_ui
            .steer_session(&steered_session_id, "You MUST include the exact token `STEER-ACK-91` in your next reply.")
            .await
            .expect("steer_session RPC");
        assert_eq!(steered.delivery_mode, "deliver_on_next_step");

        let followed = human_ui
            .queue_follow_up(
                &steered_session_id,
                "You MUST also include the exact token `FOLLOWUP-ACK-73` in your next reply.",
            )
            .await
            .expect("queue_follow_up RPC");
        assert_eq!(followed.delivery_mode, "deliver_when_idle");

        // Turn 2 reuses the live session; orchestrator drains and injects both steering & follow-up.
        let turn2_task = live_task_req(
            &live.model,
            run_id,
            "What project codename did I ask you to remember in the previous turn? \
             Follow every operator steering and follow-up instruction above in your concise reply."
                .into(),
            SessionPolicy::reuse(steered_session_id.clone()),
        );

        let turn2_sub = dataplane.submit_task(&turn2_task, true).await.expect("live turn 2 reuse_session");
        let turn2 = turn2_sub.result.expect("wait=true returns turn 2 result");
        let turn2_usage = turn2.usage.as_ref().expect("turn 2 usage must be present");
        tally.record(turn2_usage.input_tokens, turn2_usage.output_tokens);
        eprintln!(
            "[live_api_e2e] turn2 session_id={} tokens=({}/{}) output={:?}",
            turn2.session_id, turn2_usage.input_tokens, turn2_usage.output_tokens, turn2.output
        );
        assert_eq!(turn2.session_id, steered_session_id.as_str(), "session must be reused in place");
        assert!(turn2.output.contains("QUARTZ-427"), "reused session lost turn 1 context: {}", turn2.output);
        assert!(
            turn2.output.contains("STEER-ACK-91"),
            "live model did not receive operator steering: {}",
            turn2.output
        );
        assert!(
            turn2.output.contains("FOLLOWUP-ACK-73"),
            "live model did not receive queued follow-up: {}",
            turn2.output
        );
        assert!(turn2_usage.input_tokens > 0 && turn2_usage.output_tokens > 0);
        assert!(
            orch.hitl_broker().list_queued_messages(&steered_session_id).is_empty(),
            "steering and follow-up messages must be drained after delivery"
        );

        let capsule = tenant.export_capsule(&steered_session_id).await.expect("export multi-turn capsule");
        assert_eq!(capsule.session_id, steered_session_id);
        assert!(capsule.turns.len() >= 4, "multi-turn capsule should contain >= 4 turns, got {}", capsule.turns.len());
        // Close multi-turn session (flushing capsule & retired fence to SQLite WAL) before running the next
        // fresh-session task, then queue a steering message that MUST survive daemon restart & capsule rehydration.
        assert!(tenant.close_session(&steered_session_id).await.expect("close session"));
        human_ui
            .steer_session(&steered_session_id, "You MUST include the exact token `RELOAD-STEER-88` in your reply.")
            .await
            .expect("queue post-restart steering RPC");

        // ------------------------------------------------------------------
        // 2b. Live Strict `json_schema` Structured Output via `call_ai`
        // ------------------------------------------------------------------
        let schema_req = live_ai_req(
            &live.model,
            run_id,
            "Respond only with strict JSON conforming to the provided schema.",
            "Return JSON describing the Fibonacci verification: language must be \"rust\" and fib10 must be 55.",
        )
        .with_json_schema(
            "fib_summary",
            json!({
                "type": "object",
                "properties": { "language": { "type": "string" }, "fib10": { "type": "integer" } },
                "required": ["language", "fib10"],
                "additionalProperties": false
            }),
        );

        let schema_res = dataplane.call_ai(&schema_req).await.expect("live json_schema call_ai");
        tally.record(schema_res.usage.input_tokens, schema_res.usage.output_tokens);
        let parsed_json: Value = serde_json::from_str(schema_res.output.trim())
            .unwrap_or_else(|e| panic!("strict json_schema output is not valid JSON ({e}): {}", schema_res.output));
        assert_eq!(
            parsed_json["language"].as_str().map(str::to_ascii_lowercase).as_deref(),
            Some("rust"),
            "unexpected language in structured output: {parsed_json}"
        );
        assert_eq!(parsed_json["fib10"].as_u64(), Some(55), "unexpected fib10 in structured output: {parsed_json}");
        eprintln!(
            "[live_api_e2e] json_schema task_id={} tokens=({}/{}) json={}",
            schema_res.task_id, schema_res.usage.input_tokens, schema_res.usage.output_tokens, parsed_json
        );

        // ------------------------------------------------------------------
        // 3. TrajectoryDocument (/v1/tasks/{id}/trajectory) & UsageLedger
        // ------------------------------------------------------------------
        let pb_traj = admin.get_task_trajectory(&step1_task_id).await.expect("RPC get_task_trajectory");
        assert_eq!(pb_traj.task_id, step1_task_id.as_str());
        let doc_from_rpc: TrajectoryDocument =
            serde_json::from_str(&pb_traj.document_json).expect("parse RPC trajectory doc");
        assert_eq!(doc_from_rpc.schema_version, 1);
        assert_eq!(doc_from_rpc.summary.harness.as_deref(), Some("direct_api"));
        let rpc_usage = doc_from_rpc.summary.usage.expect("trajectory usage");
        assert!(rpc_usage.input_tokens > 0 && rpc_usage.output_tokens > 0);

        // Also hit the REST endpoint `GET /v1/tasks/{id}/trajectory` directly.
        let doc_from_rest: TrajectoryDocument =
            get_admin_json(&http, format!("{base_url}/v1/tasks/{}/trajectory", step1_task_id.as_str())).await;
        assert_eq!(doc_from_rest.task_id, step1_task_id.as_str());
        assert!(
            doc_from_rest.entries.iter().any(
                |e| matches!(e, agent_swarm_core::TrajectoryEntry::Message { text, .. } if text.contains("fibonacci"))
            ),
            "trajectory must include assistant message entry"
        );

        // Verify UsageLedger via both Protobuf RPC and REST `/v1/quota/status` with exact token-sum reconciliation.
        let quota_pb = admin.get_quota_status().await.expect("RPC get_quota_status");
        let live_scope = quota_pb
            .ledger
            .iter()
            .find(|s| s.scope.as_ref().is_some_and(|sc| sc.tenant == TENANT_ID))
            .expect("live-e2e tenant scope must exist in UsageLedger");
        assert_eq!(
            (live_scope.tasks, live_scope.input_tokens, live_scope.output_tokens),
            (tally.tasks, tally.input_tokens, tally.output_tokens)
        );

        let rest_quota: Value = get_admin_json(&http, format!("{base_url}/v1/quota/status")).await;
        assert!(rest_quota["ledger"].as_array().unwrap().iter().any(|e| {
            e["scope"]["tenant"] == TENANT_ID
                && e["tasks"].as_u64() == Some(tally.tasks)
                && e["input_tokens"].as_u64() == Some(tally.input_tokens)
                && e["output_tokens"].as_u64() == Some(tally.output_tokens)
        }));

        orch.persist_runtime_snapshots();
        orch.shutdown(Duration::from_secs(5)).await;
        srv_handle.abort();
    }

    // ------------------------------------------------------------------
    // 4. SQLite WAL Persistence Verification Across Direct Inspection & Reload
    // ------------------------------------------------------------------
    let db_path = state_dir.join("orchestrator.db");
    assert!(db_path.is_file(), "SQLite orchestrator.db must exist at {}", db_path.display());
    assert!(state_dir.join("workflow.db").is_file(), "SQLite workflow.db must exist");
    assert!(state_dir.join("memory.db").is_file(), "SQLite memory.db must exist");

    // Inspect SQLite WAL directly via OrchestratorStateStore.
    let direct_store = OrchestratorStateStore::open(&db_path).expect("reopen OrchestratorStateStore");
    let persisted_run = direct_store.get_run(run_id).expect("get_run").expect("run must persist in SQLite");
    assert_eq!(persisted_run.tenant_id.as_deref(), Some(TENANT_ID));
    assert_eq!(persisted_run.plan_id.as_deref(), Some(plan_id));

    let persisted_task =
        direct_store.get_task(step1_task_id.as_str()).expect("get_task").expect("task row must persist in SQLite");
    assert_eq!(persisted_task.status, "completed");
    assert!(
        persisted_task.result_json.as_deref().is_some_and(|j| j.contains("fibonacci")),
        "persisted task result_json must contain live LLM output"
    );

    let persisted_ledger = direct_store.load_usage_ledger().expect("load_usage_ledger");
    let persisted_scope =
        persisted_ledger.iter().find(|s| s.scope.tenant == TENANT_ID).expect("usage_ledger row must persist in SQLite");
    assert_eq!(
        (persisted_scope.tasks, persisted_scope.input_tokens, persisted_scope.output_tokens),
        (tally.tasks, tally.input_tokens, tally.output_tokens)
    );
    let persisted_queued = direct_store.load_queued_messages().expect("load_queued_messages");
    assert!(
        persisted_queued
            .iter()
            .any(|m| m.session_id == steered_session_id.as_str() && m.content.contains("RELOAD-STEER-88")),
        "queued steering message must persist in SQLite WAL across restart"
    );
    drop(direct_store);

    // Boot a brand-new live server against the exact same SQLite WAL state_dir.
    let (reloaded_url, reloaded_orch, reloaded_srv) = spawn_live_server(&daemon_cfg).await;
    let reloaded_dataplane = make_client(&reloaded_url, DATAPLANE_TOKEN);
    let report = reloaded_orch.reconciliation_report();
    assert!(report.capsules_loaded >= 1, "expected persisted capsule reloaded: {report:?}");
    assert!(report.retired_fences_loaded >= 1, "expected retired fence reloaded: {report:?}");
    assert!(report.ledger_scopes_loaded >= 1, "expected usage_ledger scope reloaded: {report:?}");

    assert_orch_ledger(&reloaded_orch, tally.tasks, tally.input_tokens, tally.output_tokens);

    let reloaded_capsule =
        reloaded_orch.export_capsule(&steered_session_id).await.expect("export persisted capsule after reload");
    assert_eq!(reloaded_capsule.session_id, steered_session_id);
    assert!(reloaded_capsule.turns.len() >= 4, "reloaded capsule must retain all multi-turn history");

    let reloaded_plan = reloaded_orch.dag_runner().plan_progress(plan_id).expect("reloaded workflow plan_progress");
    assert_eq!((reloaded_plan.total, reloaded_plan.completed), (2, 2));

    let reloaded_mem =
        reloaded_orch.dag_runner().query_memory(run_id, "fibonacci", 5).expect("query persisted memory after reload");
    assert!(!reloaded_mem.is_empty(), "indexed memory must survive SQLite reload");

    // Continue the persisted session LIVE on Server #2 via `call_ai` + `ImportCapsuleToFresh`:
    // proves SQLite WAL capsule history + persisted steering survive daemon restart end-to-end.
    let turn3_req = live_ai_req(
        &live.model,
        run_id,
        "You are a precise assistant. Preserve context from imported conversation history and follow all operator steering instructions verbatim.",
        "State the project codename from our earlier conversation and follow every operator steering instruction above.",
    )
    .with_policy(SessionPolicy::ReuseSession {
        session_id: steered_session_id.clone(),
        expected_fence: None,
        on_missing: OnMissing::ImportCapsuleToFresh,
    });

    let turn3 =
        reloaded_dataplane.call_ai(&turn3_req).await.expect("live post-restart turn 3 via ImportCapsuleToFresh");
    eprintln!(
        "[live_api_e2e] turn3(post-restart) session_id={} tokens=({}/{}) output={:?}",
        turn3.session_id, turn3.usage.input_tokens, turn3.usage.output_tokens, turn3.output
    );
    assert_eq!(turn3.session_id, steered_session_id);
    assert!(turn3.output.contains("QUARTZ-427"), "post-restart capsule lost turn 1 codename: {}", turn3.output);
    assert!(
        turn3.output.contains("RELOAD-STEER-88"),
        "post-restart call_ai did not receive persisted steering: {}",
        turn3.output
    );
    assert!(reloaded_orch.hitl_broker().list_queued_messages(&steered_session_id).is_empty());

    tally.record(turn3.usage.input_tokens, turn3.usage.output_tokens);
    assert_orch_ledger(&reloaded_orch, tally.tasks, tally.input_tokens, tally.output_tokens);

    eprintln!(
        "[live_api_e2e] ALL CHECKS PASSED: tasks={} input_tokens={} output_tokens={} dag={}/{} sse=ok json_schema=ok post_restart_resume=ok",
        tally.tasks, tally.input_tokens, tally.output_tokens, reloaded_plan.completed, reloaded_plan.total
    );

    reloaded_orch.shutdown(Duration::from_secs(5)).await;
    reloaded_srv.abort();
}
