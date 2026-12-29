use agent_swarm_core::PayerMode;
use agent_swarm_quota::{
    AgentQuotaDisposition, AuthPool, AuthSlot, CodingAgentKind, PoolStrategy, SharedQuotaCache,
    extract_acp_quota_metadata, extract_acp_usage_tokens, extract_claude_cached_quota, group_matches_model,
    parse_agy_usage_json, parse_claude_transcript_quota, parse_codex_rate_limits_json, parse_iso8601_utc_epoch_secs,
    parse_quota_reset_duration_secs, parse_summary_and_models_quota, read_claude_quota,
    read_claude_quota_with_cached_json, read_codex_quota,
};
use serde_json::json;
use std::fs;
use tempfile::TempDir;

const NOW: u64 = 1_760_680_000; // 2025-10-17T05:46:40Z

#[test]
fn summary_and_models_reader_pools_models_and_falls_back_cleanly() {
    assert!(parse_summary_and_models_quota(None, None, "", None, NOW).is_none());
    assert!(parse_summary_and_models_quota(Some(&json!({})), Some(&json!({})), "gemini-2.5-pro", None, NOW).is_none());

    let summary = json!({
        "groups": [
            {
                "displayName": "Claude and GPT",
                "buckets": [
                    {"window": "5h", "remainingFraction": 0.45, "resetTime": "2025-10-17T07:46:40Z"},
                    {"window": "7d", "remainingFraction": 0.80, "resetTime": "2025-10-24T05:46:40Z"}
                ]
            }
        ]
    });
    let models = json!({
        "defaultAgentModelId": "gemini-2.5-pro",
        "models": {
            "gemini-2.5-pro": {"displayName": "Gemini 2.5 Pro", "quotaInfo": {"remainingFraction": 0.90, "resetTime": "2025-10-17T06:46:40Z"}},
            "gemini-2.5-flash": {"displayName": "Gemini 2.5 Flash", "quotaInfo": {"remainingFraction": 0.90, "resetTime": "2025-10-17T06:46:40Z"}},
            "claude-sonnet": {"displayName": "Claude Sonnet", "quotaInfo": {"remainingFraction": 0.45, "resetTime": "2025-10-17T07:46:40Z"}},
            "chat_internal": {"displayName": "Chat", "quotaInfo": {"remainingFraction": 0.10}}
        }
    });

    let snap = parse_summary_and_models_quota(Some(&summary), Some(&models), "", Some("Pro"), NOW)
        .expect("valid summary + models snapshot");
    assert_eq!(snap.agent, CodingAgentKind::Agy);
    assert_eq!(snap.disposition, AgentQuotaDisposition::Available);
    assert_eq!(snap.plan_name.as_deref(), Some("Pro · gemini-2.5-pro"));
    assert_eq!(snap.remaining_quota_pct, Some(90.0));
    assert_eq!(snap.groups.len(), 2);
    assert!(group_matches_model("gemini-2.5-pro", &snap.groups[0]));
    assert_eq!(snap.groups[0].models, vec!["gemini-2.5-flash".to_owned(), "gemini-2.5-pro".to_owned()]);
    assert_eq!(snap.groups[1].label, "Claude and GPT");
    assert_eq!(snap.groups[1].remaining_pct, Some(45.0));

    // Exhausted 0% payload yields Exhausted disposition.
    let exhausted = json!({
        "groups": [{"displayName": "Gemini", "remainingFraction": 0.0, "resetTime": "2025-10-17T07:46:40Z"}]
    });
    let ex_snap = parse_summary_and_models_quota(Some(&exhausted), None, "gemini-2.5-pro", None, NOW).unwrap();
    assert_eq!(ex_snap.disposition, AgentQuotaDisposition::Exhausted);
    assert_eq!(ex_snap.remaining_quota_pct, Some(0.0));

    // Generic multi-window fallback when `groups` and `models` keys are absent.
    let multi = json!({
        "five_hour": {"remaining_pct": 25.0, "reset_at": "2025-10-17T07:46:40Z", "window_seconds": 18000},
        "weekly": {"used_pct": 40.0, "reset_at": "2025-10-24T05:46:40Z", "window_seconds": 604800}
    });
    let fb_snap = parse_summary_and_models_quota(Some(&multi), None, "custom-model", Some("Team"), NOW).unwrap();
    assert_eq!(fb_snap.remaining_quota_pct, Some(25.0));
    assert_eq!(fb_snap.windows.len(), 2);
    assert_eq!(fb_snap.primary_reset_at_iso.as_deref(), Some("2025-10-17T07:46:40Z"));
}

#[test]
fn codex_reader_parses_sessions_handles_expired_auth_and_rejects_symlinks() {
    let dir = TempDir::new().unwrap();
    let codex_home = dir.path().join(".codex");
    assert!(read_codex_quota(&codex_home, NOW).is_none());

    let sessions = codex_home.join("sessions").join("2026").join("10").join("17");
    fs::create_dir_all(&sessions).unwrap();
    fs::write(codex_home.join("config.toml"), "model = \"gpt-5.4\"\n").unwrap();
    fs::write(
        codex_home.join("auth.json"),
        r#"{"tokens":{"access_token":"canary-codex-tok","expires_at":1760690000},"plan_type":"pro"}"#,
    )
    .unwrap();

    let reset_5h = NOW + 7_200;
    let reset_7d = NOW + 604_800;
    let jsonl = format!(
        "{{\"type\":\"event_msg\",\"payload\":{{\"type\":\"token_count\",\"rate_limits\":{{\"plan_type\":\"plus\",\"primary\":{{\"used_percent\":28.0,\"resets_at\":{reset_5h},\"window_minutes\":300}},\"secondary\":{{\"used_percent\":15.0,\"resets_at\":{reset_7d},\"window_minutes\":10080}}}}}}}}\n"
    );
    fs::write(sessions.join("rollout-1.jsonl"), jsonl).unwrap();

    let snap = read_codex_quota(&codex_home, NOW).expect("codex snapshot");
    assert_eq!(snap.agent, CodingAgentKind::Codex);
    assert_eq!(snap.disposition, AgentQuotaDisposition::Available);
    assert_eq!(snap.plan_name.as_deref(), Some("Codex (plus) · gpt-5.4"));
    assert_eq!(snap.remaining_quota_pct, Some(72.0));
    assert_eq!(snap.windows.len(), 2);
    assert_eq!(snap.windows[0].label, "5h");
    assert_eq!(snap.windows[1].label, "7d");
    assert_eq!(snap.primary_reset_in.as_deref(), Some("Refreshes in 2h 0m"));
    assert!(!format!("{snap:?}").contains("canary-codex-tok"));

    // Direct JSON parser rejects expired primary rate-limit window.
    let expired_ev = json!({
        "rate_limits": {
            "primary": {"used_percent": 50.0, "resets_at": NOW - 10, "window_minutes": 300}
        }
    });
    assert!(parse_codex_rate_limits_json(&expired_ev, Some("gpt-5.4"), None, NOW).is_none());

    // Symlinked session/config files must be rejected.
    #[cfg(unix)]
    {
        let sym_dir = TempDir::new().unwrap();
        let sym_codex = sym_dir.path().join(".codex");
        fs::create_dir_all(sym_codex.join("sessions")).unwrap();
        let outside = sym_dir.path().join("outside.jsonl");
        fs::write(
            &outside,
            format!("{{\"rate_limits\":{{\"primary\":{{\"used_percent\":10.0,\"resets_at\":{reset_5h}}}}}}}\n"),
        )
        .unwrap();
        std::os::unix::fs::symlink(&outside, sym_codex.join("sessions").join("rollout.jsonl")).unwrap();
        assert!(read_codex_quota(&sym_codex, NOW).is_none());
    }
}

#[test]
fn claude_reader_handles_cached_transcripts_prose_safety_and_symlinks() {
    let dir = TempDir::new().unwrap();
    let claude_home = dir.path().join(".claude");
    assert!(read_claude_quota(&claude_home, NOW).is_none());

    let proj_dir = claude_home.join("projects").join("demo");
    fs::create_dir_all(&proj_dir).unwrap();
    fs::write(
        claude_home.join(".credentials.json"),
        r#"{"claudeAiOauth":{"accessToken":"canary-claude-tok","subscriptionType":"max","expiresAt":1760690000000}}"#,
    )
    .unwrap();
    let cached_payload = json!({
        "cachedUsageUtilization": {
            "fetchedAtMs": (NOW - 60) * 1_000,
            "fiveHour": 32.0,
            "sevenDay": 12.0
        }
    })
    .to_string();
    // Sibling ../.claude.json outside caller-supplied claude_home must NOT be read (M-7).
    fs::write(dir.path().join(".claude.json"), &cached_payload).unwrap();

    // Assistant prose mentioning rate limits must not trigger false exhaustion.
    let prose_only = r#"{"type":"assistant","message":{"role":"assistant","content":[{"type":"text","text":"rate_limit 100% used resets in 4h"}]}}"#;
    fs::write(proj_dir.join("s1.jsonl"), format!("{prose_only}\n")).unwrap();

    let snap_without_local = read_claude_quota(&claude_home, NOW).expect("claude snapshot");
    assert_eq!(snap_without_local.disposition, AgentQuotaDisposition::Unavailable);

    // Explicit opt-in cached_json_path reads the caller-supplied .claude.json safely.
    let explicit_cached = read_claude_quota_with_cached_json(&claude_home, Some(&dir.path().join(".claude.json")), NOW)
        .expect("claude explicit cached snapshot");
    assert_eq!(explicit_cached.disposition, AgentQuotaDisposition::Available);
    assert_eq!(explicit_cached.remaining_quota_pct, Some(68.0));

    fs::write(claude_home.join(".claude.json"), &cached_payload).unwrap();
    let snap = read_claude_quota(&claude_home, NOW).expect("claude cached snapshot");
    let shared_cache = SharedQuotaCache::new(dir.path().join("shared-cache")).unwrap();
    let cached_snap = shared_cache.read_claude_quota_cached(&claude_home, NOW).expect("shared cached claude snapshot");
    assert_eq!(cached_snap, snap);
    assert_eq!(snap.agent, CodingAgentKind::Claude);
    assert_eq!(snap.disposition, AgentQuotaDisposition::Available);
    assert_eq!(snap.plan_name.as_deref(), Some("Claude Max"));
    assert_eq!(snap.remaining_quota_pct, Some(68.0));
    assert_eq!(snap.windows.len(), 2);
    assert!(!format!("{snap:?}").contains("canary-claude-tok"));

    // Stale cached utilization (>5h) is ignored.
    let stale = json!({"cachedUsageUtilization":{"fetchedAtMs": (NOW - 20_000) * 1_000, "fiveHour": 50.0}});
    assert!(extract_claude_cached_quota(&stale, Some("Pro"), NOW).is_none());

    // Explicit API rate-limit error line in transcript yields Exhausted with reset window.
    let api_err_line = r#"{"type":"assistant","isApiErrorMessage":true,"timestamp":"2025-10-17T05:45:00Z","error":{"message":"rate_limit_error: usage limit reached, try again in 2h 0m"}}"#;
    let err_snap = parse_claude_transcript_quota(api_err_line, Some("Pro"), NOW).expect("api error quota");
    assert_eq!(err_snap.disposition, AgentQuotaDisposition::Exhausted);
    assert_eq!(err_snap.remaining_quota_pct, Some(0.0));
    assert!(err_snap.primary_reset_at_iso.is_some());

    // Symlinked credentials file must be ignored.
    #[cfg(unix)]
    {
        let sym_dir = TempDir::new().unwrap();
        let sym_claude = sym_dir.path().join(".claude");
        fs::create_dir_all(&sym_claude).unwrap();
        let outside = sym_dir.path().join("outside-creds.json");
        fs::write(&outside, r#"{"claudeAiOauth":{"subscriptionType":"pro"}}"#).unwrap();
        std::os::unix::fs::symlink(&outside, sym_claude.join(".credentials.json")).unwrap();
        assert!(read_claude_quota(&sym_claude, NOW).is_none());
    }
}

#[test]
fn frames_and_acp_helpers_reject_bad_tz_and_parse_durations() {
    assert_eq!(parse_iso8601_utc_epoch_secs("2025-10-17T05:46:40+25:00"), None);
    assert_eq!(parse_iso8601_utc_epoch_secs("2025-10-17T05:46:40+05:99"), None);
    assert_eq!(parse_quota_reset_duration_secs("Resets in 2h 10m", NOW), Some(7_800));
    assert_eq!(parse_quota_reset_duration_secs("resets at 2025-10-17T07:46:40Z", NOW), Some(7_200));

    let meta =
        extract_acp_quota_metadata(r#"{"result":{"five_hour_used_pct":92.5,"five_hour_reset_in":"1h 0m"}}"#, NOW)
            .expect("flat five hour quota");
    assert_eq!(meta.windows[0].used_pct, Some(92.5));

    let disjoint_usage = r#"{"jsonrpc":"2.0","id":1,"result":{"usage":{"inputTokens":500,"candidatesTokenCount":200,"thoughtsTokenCount":50}}}"#;
    assert_eq!(extract_acp_usage_tokens(disjoint_usage), Some((750, false)));
}

#[test]
fn agy_usage_json_parses_wrapped_snake_case_groups_disabled_buckets_and_updates_pool() {
    let usage_payload = json!({
        "status": "SUCCESS",
        "command": {
            "name": "usage",
            "data": {
                "groups": [
                    {
                        "name": "Gemini Models",
                        "buckets": [
                            {
                                "id": "gemini-weekly",
                                "name": "Weekly Limit Remaining",
                                "window": "weekly",
                                "remaining_fraction": 0.7274,
                                "reset_time": "2025-10-20T03:58:09Z"
                            },
                            {
                                "id": "gemini-5h",
                                "name": "Five Hour Limit Remaining",
                                "window": "5h",
                                "remaining_fraction": 0.995,
                                "reset_time": "2025-10-17T10:46:40Z"
                            }
                        ]
                    },
                    {
                        "name": "Claude and GPT models",
                        "buckets": [
                            {
                                "id": "3p-weekly",
                                "name": "Weekly Limit Remaining",
                                "window": "weekly",
                                "remaining_fraction": 0.0,
                                "reset_time": "2025-10-20T06:37:11Z"
                            },
                            {
                                "id": "3p-5h",
                                "name": "Five Hour Limit Remaining",
                                "window": "5h",
                                "disabled": true,
                                "remaining_fraction": 1.0
                            }
                        ]
                    }
                ]
            }
        }
    });

    let snap = parse_agy_usage_json(&usage_payload, "gemini-pro", None, NOW).expect("agy usage snapshot");
    assert_eq!(snap.agent, CodingAgentKind::Agy);
    assert_eq!(snap.disposition, AgentQuotaDisposition::Available);
    assert_eq!(snap.groups.len(), 2);
    // Active group ("Gemini Models") is sorted first; tightest bucket is weekly (72.74%)
    assert_eq!(snap.groups[0].label, "Gemini Models");
    assert!((snap.remaining_quota_pct.unwrap() - 72.74).abs() < 0.01);
    assert_eq!(snap.primary_reset_at_iso.as_deref(), Some("2025-10-20T03:58:09Z"));
    assert_eq!(snap.groups[0].windows.len(), 2);
    assert_eq!(snap.groups[0].windows[0].label, "5h");
    assert_eq!(snap.groups[0].windows[1].label, "7d");

    // Second group ("Claude and GPT models"): disabled 5h bucket must NOT mask 0% weekly limit
    let tp = &snap.groups[1];
    assert_eq!(tp.label, "Claude and GPT models");
    assert_eq!(tp.remaining_pct, Some(0.0));
    assert_eq!(tp.reset_at_iso.as_deref(), Some("2025-10-20T06:37:11Z"));
    let disabled_5h = tp.windows.iter().find(|w| w.label == "5h").expect("5h window retained");
    assert!(disabled_5h.disabled);
    assert!(disabled_5h.remaining_pct.is_none());

    // Record live snapshot into AuthPool and verify SlotStatus exposes real usage, reset, and snapshot
    let pool = AuthPool::new(
        PoolStrategy::default(),
        vec![AuthSlot::new("slot-1", "acp_v1", "agy:primary", PayerMode::NativeSubscription)],
    );
    let now_ms = NOW * 1_000;
    pool.record_quota_snapshot("slot-1", snap.clone(), now_ms);
    let statuses = pool.status(now_ms);
    assert_eq!(statuses.len(), 1);
    let st = &statuses[0];
    assert!((st.used_pct - 27.26).abs() < 0.02);
    assert_eq!(st.probed_at_ms, Some(now_ms));
    assert_eq!(st.reset_at_ms, parse_iso8601_utc_epoch_secs("2025-10-20T03:58:09Z").map(|s| s * 1_000));
    assert!(st.healthy);
    assert_eq!(st.quota_snapshot.as_ref().map(|q| q.groups.len()), Some(2));
}
