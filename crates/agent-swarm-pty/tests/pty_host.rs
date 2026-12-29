// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC and agent-swarm contributors.

//! End-to-end zero-mock tests for `agent-swarm-pty`:
//! 1. Real PTY `CMD_FENCED_WRITE` kernel `tcgetpgrp` rejection after child exits to shell.
//! 2. Real zero-loss live daemon handover (`prepare_handover` -> `claim_controller` -> `resume_stream`).
//! 3. Real atomic Unix domain socket takeover (`.p<hex>` -> `link` -> probe -> `rename`) + inode-safe drop.

#![cfg(unix)]

use agent_swarm_pty::{
    FencedWriteFrame, PtyError, PtyHost, PtySize, PtySocketClient, PtySocketServer, PtySpawnConfig,
    SocketTakeoverOutcome, TakeoverMode, atomic_socket_takeover, probe_socket_alive,
};
use std::os::unix::net::UnixListener as StdUnixListener;
use std::sync::Arc;
use std::time::{Duration, Instant};

async fn wait_for_output_containing(host: &PtyHost, pty_id: u32, needle: &str, timeout: Duration) -> String {
    let deadline = Instant::now() + timeout;
    loop {
        let mut reader = host.resume_stream(host.controller_epoch(), pty_id, 0).unwrap();
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            panic!("timed out waiting for PTY output containing `{needle}`");
        }
        let mut collected = String::new();
        while let Ok(Some(chunk)) = tokio::time::timeout(Duration::from_millis(50), reader.next_chunk()).await {
            collected.push_str(&String::from_utf8_lossy(&chunk.data));
            if collected.contains(needle) {
                return collected;
            }
        }
        if collected.contains(needle) {
            return collected;
        }
        if Instant::now() >= deadline {
            panic!("timed out waiting for `{needle}`; last output was:\n{collected}");
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

#[tokio::test]
async fn cmd_fenced_write_rejects_after_foreground_agent_exits_to_shell() {
    let host = Arc::new(PtyHost::new("controller-1"));
    let epoch = host.controller_epoch();

    // Launch an interactive POSIX job-control bash shell inside a real PTY.
    // `bash -i` enables job control so foreground child commands run in their
    // own distinct foreground process group (`tcgetpgrp` != bash's pid).
    let cfg = PtySpawnConfig::new("/bin/bash", ["--norc", "--noprofile", "-i"])
        .with_env("PS1", "PROMPT_READY> ")
        .with_size(PtySize { rows: 24, cols: 100 });
    let desc = host.spawn_pty(epoch, &cfg).unwrap();
    let pty_id = desc.pty_id;
    let shell_pid = desc.child_pid as i32;

    // Wait for the interactive shell prompt.
    wait_for_output_containing(&host, pty_id, "PROMPT_READY>", Duration::from_secs(5)).await;

    // Wait until kernel reports shell's pgid as foreground.
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut shell_pgid = host.foreground_pgid(pty_id).unwrap();
    while shell_pgid != shell_pid && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(15)).await;
        shell_pgid = host.foreground_pgid(pty_id).unwrap();
    }
    assert_eq!(shell_pgid, shell_pid, "shell should initially own the PTY foreground process group");

    // Non-positive fences must fail closed immediately.
    assert!(matches!(
        host.fenced_write(epoch, &FencedWriteFrame::new(pty_id, 0, b"nope\n".to_vec())),
        Err(PtyError::InvalidFencePgid(0))
    ));
    assert!(matches!(
        host.fenced_write(epoch, &FencedWriteFrame::new(pty_id, -5, b"nope\n".to_vec())),
        Err(PtyError::InvalidFencePgid(-5))
    ));

    // Start a foreground interactive child (`cat`) in the shell using a fenced write matching the shell's pgid.
    let written = host
        .fenced_write(epoch, &FencedWriteFrame::new(pty_id, shell_pgid, b"cat\n".to_vec()))
        .expect("fenced write to shell matching shell_pgid must succeed");
    assert_eq!(written, 4);

    // Wait until `cat` takes over the PTY foreground process group (`fg_pgid != shell_pgid`).
    let deadline = Instant::now() + Duration::from_secs(5);
    let agent_pgid = loop {
        let cur = host.foreground_pgid(pty_id).unwrap();
        if cur != shell_pgid && cur > 0 {
            break cur;
        }
        assert!(Instant::now() < deadline, "timed out waiting for child `cat` to take foreground pgid");
        tokio::time::sleep(Duration::from_millis(15)).await;
    };
    assert_ne!(agent_pgid, shell_pgid);

    // While `cat` is in the foreground, a fenced write expecting `shell_pgid` MUST be rejected!
    let wrong_fence = host.fenced_write(epoch, &FencedWriteFrame::new(pty_id, shell_pgid, b"wrong\n".to_vec()));
    assert!(
        matches!(
            wrong_fence,
            Err(PtyError::ForegroundPgidMismatch { pty_id: id, expected, actual })
                if id == pty_id && expected == shell_pgid && actual == agent_pgid
        ),
        "expected ForegroundPgidMismatch, got {wrong_fence:?}"
    );

    // A fenced write matching `agent_pgid` MUST succeed and reach `cat`.
    host.fenced_write(epoch, &FencedWriteFrame::new(pty_id, agent_pgid, b"FENCED_OK_LINE\n".to_vec())).unwrap();
    wait_for_output_containing(&host, pty_id, "FENCED_OK_LINE", Duration::from_secs(5)).await;

    // Now send Ctrl-D (`\x04`) to exit `cat` back to the shell.
    host.fenced_write(epoch, &FencedWriteFrame::new(pty_id, agent_pgid, vec![0x04])).unwrap();

    // Wait until foreground pgid returns to `shell_pgid`.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if host.foreground_pgid(pty_id).unwrap() == shell_pgid {
            break;
        }
        assert!(Instant::now() < deadline, "timed out waiting for shell to reclaim foreground pgid");
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // CRITICAL REGRESSION CHECK: stale automated write still fenced to `agent_pgid`
    // MUST be rejected now that the child exited back to the shell!
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("pty.sock");
    let server = PtySocketServer::bind(&sock, Arc::clone(&host), Duration::from_millis(200), TakeoverMode::ClaimIfDead)
        .await
        .unwrap();
    let mut client = PtySocketClient::connect(&sock).await.unwrap();
    assert_eq!(client.query_fg_pgid(pty_id).await.unwrap(), shell_pgid);

    let rejected = client
        .fenced_write(epoch, FencedWriteFrame::new(pty_id, agent_pgid, b"echo SHELL_INJECTION_BLOCKED\n".to_vec()))
        .await;
    assert!(
        matches!(
            rejected,
            Err(PtyError::ForegroundPgidMismatch { pty_id: id, expected, actual })
                if id == pty_id && expected == agent_pgid && actual == shell_pgid
        ),
        "expected IPC CMD_FENCED_WRITE rejection, got {rejected:?}"
    );

    // Confirm the shell never received or executed the rejected command.
    host.fenced_write(epoch, &FencedWriteFrame::new(pty_id, shell_pgid, b"echo AFTER_FENCE_MARKER\n".to_vec()))
        .unwrap();
    let out = wait_for_output_containing(&host, pty_id, "AFTER_FENCE_MARKER", Duration::from_secs(5)).await;
    assert!(
        !out.contains("SHELL_INJECTION_BLOCKED"),
        "rejected fenced write must never reach shell stdin; output:\n{out}"
    );

    server.shutdown().await;
    host.terminate_all();
}

#[tokio::test]
async fn live_daemon_handover_streams_with_zero_byte_loss_and_fences_old_controller() {
    let host = Arc::new(PtyHost::new("daemon-v1"));
    let epoch1 = host.controller_epoch();

    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("handover.sock");
    let server = PtySocketServer::bind(&sock, Arc::clone(&host), Duration::from_millis(200), TakeoverMode::ClaimIfDead)
        .await
        .unwrap();

    // Emit 120 numbered markers continuously so bytes flow BEFORE, DURING, and AFTER handover.
    let script = "i=0; while [ $i -lt 120 ]; do printf 'SEQ-%04d\\n' $i; i=$((i+1)); sleep 0.005; done";
    let cfg = PtySpawnConfig::new("/bin/sh", ["-c", script]).with_ring_capacity(1024 * 1024);
    let desc = host.spawn_pty(epoch1, &cfg).unwrap();
    let pty_id = desc.pty_id;

    // Controller 1 reads live chunks via IPC until it has consumed at least 20 lines.
    let mut c1_stream = PtySocketClient::connect(&sock).await.unwrap();
    c1_stream.begin_resume_stream(epoch1, pty_id, 0).await.unwrap();

    let mut combined = Vec::new();
    let mut acked_offset = 0u64;
    while combined.iter().filter(|&&b| b == b'\n').count() < 20 {
        let chunk = tokio::time::timeout(Duration::from_secs(5), c1_stream.next_stream_chunk())
            .await
            .expect("timed out reading controller 1 stream")
            .unwrap()
            .expect("unexpected EOF before 20 lines");
        assert_eq!(chunk.dropped_bytes, 0);
        assert_eq!(chunk.start_offset, acked_offset);
        acked_offset = chunk.end_offset;
        combined.extend_from_slice(&chunk.data);
    }
    // Drop controller 1's stream (simulating daemon v1 pausing/detaching during live upgrade).
    drop(c1_stream);

    // Controller 2 executes prepare_handover -> claim_controller over IPC while the child keeps emitting.
    let mut c2_ctrl = PtySocketClient::connect(&sock).await.unwrap();
    let manifest = c2_ctrl.prepare_handover().await.unwrap();
    assert_eq!(manifest.previous_epoch, epoch1);
    assert_eq!(manifest.ptys.len(), 1);
    assert_eq!(manifest.ptys[0].pty_id, pty_id);

    // Wrong handover token must fail closed.
    assert!(c2_ctrl.claim_controller("ho_wrong_token", "daemon-v2").await.is_err());

    // Valid token atomically advances epoch and transfers ownership.
    let claimed = c2_ctrl.claim_controller(&manifest.handover_token, "daemon-v2").await.unwrap();
    assert_eq!(claimed.controller_id, "daemon-v2");
    assert_eq!(claimed.controller_epoch, epoch1 + 1);
    let epoch2 = claimed.controller_epoch;

    // Old controller epoch MUST be fenced out immediately.
    assert!(matches!(
        host.write_raw(epoch1, pty_id, b"stale"),
        Err(PtyError::StaleControllerEpoch { expected, got }) if expected == epoch2 && got == epoch1
    ));
    assert!(matches!(
        host.resume_stream(epoch1, pty_id, acked_offset),
        Err(PtyError::StaleControllerEpoch { expected, got }) if expected == epoch2 && got == epoch1
    ));

    // Controller 2 resumes from the exact `acked_offset` and drains to EOF.
    let mut c2_stream = PtySocketClient::connect(&sock).await.unwrap();
    c2_stream.begin_resume_stream(epoch2, pty_id, acked_offset).await.unwrap();
    let mut cursor = acked_offset;
    while let Some(chunk) = tokio::time::timeout(Duration::from_secs(10), c2_stream.next_stream_chunk())
        .await
        .expect("timed out draining controller 2 stream")
        .unwrap()
    {
        assert_eq!(chunk.dropped_bytes, 0, "handover must lose zero bytes");
        assert_eq!(chunk.start_offset, cursor, "stream offsets must be strictly contiguous without gaps or duplicates");
        cursor = chunk.end_offset;
        combined.extend_from_slice(&chunk.data);
    }

    // Normalize PTY CRLF (`\r\n`) and assert every single sequence line SEQ-0000..SEQ-0119 arrived once in order!
    let text = String::from_utf8_lossy(&combined).replace("\r\n", "\n");
    let lines: Vec<&str> = text.lines().filter(|l| l.starts_with("SEQ-")).collect();
    let expected: Vec<String> = (0..120).map(|i| format!("SEQ-{i:04}")).collect();
    assert_eq!(lines, expected, "zero-loss handover must preserve all 120 lines in exact order");

    server.shutdown().await;
    host.terminate_all();
}

#[tokio::test]
async fn atomic_socket_takeover_handles_fresh_stale_live_concurrent_and_inode_safe_drop() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("daemon.sock");

    // 1. Fresh socket -> exclusive link(2).
    let l1 = atomic_socket_takeover(&target, Duration::from_millis(150), TakeoverMode::ClaimIfDead).await.unwrap();
    assert_eq!(l1.outcome(), SocketTakeoverOutcome::FreshExclusive);
    assert!(probe_socket_alive(&target, Duration::from_millis(150), false).await);

    // 2. Live owner rejects ClaimIfDead without disrupting l1.
    let err = atomic_socket_takeover(&target, Duration::from_millis(150), TakeoverMode::ClaimIfDead).await.unwrap_err();
    assert!(matches!(err, PtyError::SocketAlreadyAlive(_)), "expected SocketAlreadyAlive, got {err:?}");
    assert!(probe_socket_alive(&target, Duration::from_millis(150), false).await);

    // 3. Coordinated ForceReplace atomically renames over live target; dropping old l1 MUST NOT unlink l2's socket!
    let l2 = atomic_socket_takeover(&target, Duration::from_millis(150), TakeoverMode::ForceReplace).await.unwrap();
    assert_eq!(l2.outcome(), SocketTakeoverOutcome::ReplacedLive);
    drop(l1);
    assert!(target.exists(), "dropping replaced old listener must not unlink new listener's socket");
    assert!(probe_socket_alive(&target, Duration::from_millis(150), false).await);
    drop(l2);
    assert!(!target.exists(), "dropping current owner listener should clean up its own socket inode");

    // 4. Stale socket left by a crashed process -> probe fails -> atomic rename(2) replaces it.
    {
        let _crashed = StdUnixListener::bind(&target).unwrap();
        // Dropping StdUnixListener leaves the socket file on disk with no active listener.
    }
    assert!(target.exists());
    assert!(!probe_socket_alive(&target, Duration::from_millis(100), false).await);
    let l3 = atomic_socket_takeover(&target, Duration::from_millis(150), TakeoverMode::ClaimIfDead).await.unwrap();
    assert_eq!(l3.outcome(), SocketTakeoverOutcome::ReplacedStale);
    assert!(probe_socket_alive(&target, Duration::from_millis(150), false).await);
    drop(l3);

    // 5. Concurrent racers on a fresh path: exactly 1 wins FreshExclusive, all others see SocketAlreadyAlive.
    let race_path = dir.path().join("race.sock");
    let barrier = Arc::new(tokio::sync::Barrier::new(8));
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let p = race_path.clone();
        let b = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            b.wait().await;
            atomic_socket_takeover(&p, Duration::from_millis(200), TakeoverMode::ClaimIfDead).await
        }));
    }
    let mut winners = Vec::new();
    let mut already_alive = 0usize;
    for t in tasks {
        match t.await.unwrap() {
            Ok(owned) => winners.push(owned),
            Err(PtyError::SocketAlreadyAlive(_)) => already_alive += 1,
            Err(other) => panic!("unexpected concurrent takeover error: {other:?}"),
        }
    }
    assert_eq!(winners.len(), 1, "exactly one racer must win atomic socket ownership");
    assert_eq!(winners[0].outcome(), SocketTakeoverOutcome::FreshExclusive);
    assert_eq!(already_alive, 7);

    // Verify no lingering `.p*` temporary socket files remain in the directory.
    let leftover_temps: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with(".p"))
        .collect();
    assert!(leftover_temps.is_empty(), "leftover temporary sockets found: {leftover_temps:?}");
}
