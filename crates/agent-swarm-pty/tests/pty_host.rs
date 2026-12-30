// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC and agent-swarm contributors.

//! End-to-end zero-mock tests for `agent-swarm-pty`:
//! 1. Real PTY `CMD_FENCED_WRITE` kernel `tcgetpgrp` rejection after child exits to shell.
//! 2. Real zero-loss live daemon handover (`prepare_handover` -> `claim_controller` -> `resume_stream`).
//! 3. Real atomic Unix domain socket takeover (`.p<hex>` -> `link` -> probe -> `rename`) + inode-safe drop.

#![cfg(unix)]

use agent_swarm_pty::{
    FencedWriteFrame, PtyError, PtyHost, PtySize, PtySocketClient, PtySocketServer, PtySpawnConfig,
    SocketTakeoverOutcome, TakeoverMode, WindowsConPtyFenceBackend, atomic_socket_takeover, fenced_write_via_backend,
    probe_socket_alive,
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
async fn first_socket_reader_after_an_unobserved_claim_can_replay_the_session() {
    let host = Arc::new(PtyHost::new("ctrl-v1"));
    let cfg = PtySpawnConfig::new("/bin/sh", ["-c", "printf READY"]);
    let pty = host.spawn_pty(host.controller_epoch(), &cfg).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("reattach.sock");
    let server = PtySocketServer::bind(&sock, Arc::clone(&host), Duration::from_millis(200), TakeoverMode::ClaimIfDead)
        .await
        .unwrap();

    let mut client = PtySocketClient::connect(&sock).await.unwrap();
    let manifest = client.prepare_handover().await.unwrap();
    let claimed = client.claim_controller(&manifest.handover_token, "ctrl-v2").await.unwrap();
    assert_eq!(*host.subscribe_epoch().borrow(), claimed.controller_epoch);
    client.begin_resume_stream(claimed.controller_epoch, pty.pty_id, 0).await.unwrap();
    let mut output = Vec::new();
    while let Some(chunk) =
        tokio::time::timeout(Duration::from_secs(3), client.next_stream_chunk()).await.unwrap().unwrap()
    {
        assert_eq!(chunk.start_offset, output.len() as u64);
        assert_eq!(chunk.dropped_bytes, 0);
        output.extend_from_slice(&chunk.data);
    }
    assert_eq!(output, b"READY");
    server.shutdown().await;
}

#[tokio::test]
async fn claim_stops_direct_readers_during_both_live_wait_and_buffered_replay() {
    let host = PtyHost::new("ctrl-v1");
    let epoch = host.controller_epoch();
    let cfg = PtySpawnConfig::new("/bin/sh", ["-c", "printf READY; read -r line"]);
    let pty_id = host.spawn_pty(epoch, &cfg).unwrap().pty_id;
    wait_for_output_containing(&host, pty_id, "READY", Duration::from_secs(3)).await;
    let mut replay = host.resume_stream(epoch, pty_id, 0).unwrap();
    let mut live = host.resume_stream(epoch, pty_id, 5).unwrap();
    let manifest = host.prepare_handover().unwrap();
    // Poll the live reader into its blocked state before changing ownership.
    let (blocked, claimed) = tokio::join!(
        biased;
        tokio::time::timeout(Duration::from_secs(2), live.next_chunk()),
        async { host.claim_controller(&manifest.handover_token, "ctrl-v2").unwrap() },
    );
    assert!(blocked.expect("handover must wake a blocked reader").is_none());
    assert!(replay.next_chunk().await.is_none());
    assert_eq!(replay.cursor(), 0);
    let mut current = host.resume_stream(claimed.controller_epoch, pty_id, 0).unwrap();
    assert_eq!(current.next_chunk().await.unwrap().data, b"READY");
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

#[tokio::test]
async fn atomic_socket_takeover_serializes_concurrent_claim_if_dead_over_stale_socket() {
    let dir = tempfile::tempdir().unwrap();
    let stale_path = dir.path().join("stale-race.sock");

    // Leave a real stale socket file on disk from a dropped listener.
    {
        let _dead = StdUnixListener::bind(&stale_path).unwrap();
    }
    assert!(stale_path.exists());
    assert!(!probe_socket_alive(&stale_path, Duration::from_millis(100), false).await);

    // 8 concurrent daemons race with ClaimIfDead against the stale socket:
    // strictly 1 must win ReplacedStale and the other 7 must see SocketAlreadyAlive.
    let barrier = Arc::new(tokio::sync::Barrier::new(8));
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let p = stale_path.clone();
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
            Err(other) => panic!("unexpected stale-race error: {other:?}"),
        }
    }
    assert_eq!(winners.len(), 1, "strictly one racer must replace a stale socket");
    assert_eq!(winners[0].outcome(), SocketTakeoverOutcome::ReplacedStale);
    assert_eq!(already_alive, 7);
    assert!(probe_socket_alive(&stale_path, Duration::from_millis(200), false).await);

    let leftover_temps: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with(".p"))
        .collect();
    assert!(leftover_temps.is_empty(), "leftover temporary sockets found: {leftover_temps:?}");
    drop(winners);
}

#[tokio::test]
async fn claim_controller_fences_active_old_stream_and_reports_ring_wraparound_dropped_bytes() {
    let host = Arc::new(PtyHost::new("ctrl-v1"));
    let epoch1 = host.controller_epoch();

    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("fence-stream.sock");
    let server = PtySocketServer::bind(&sock, Arc::clone(&host), Duration::from_millis(200), TakeoverMode::ClaimIfDead)
        .await
        .unwrap();

    // Small ring (256 bytes) with a long-lived child so we can test BOTH active-stream fencing
    // and bounded ring wraparound `dropped_bytes` reporting over IPC.
    let cfg = PtySpawnConfig::new("/bin/sh", ["-c", "printf 'START\\n'; sleep 5"]).with_ring_capacity(256);
    let desc = host.spawn_pty(epoch1, &cfg).unwrap();
    let pty_id = desc.pty_id;

    // Controller 1 attaches an active live stream and keeps it open.
    let mut c1_stream = PtySocketClient::connect(&sock).await.unwrap();
    c1_stream.begin_resume_stream(epoch1, pty_id, 0).await.unwrap();
    let first = tokio::time::timeout(Duration::from_secs(3), c1_stream.next_stream_chunk())
        .await
        .expect("timed out waiting for initial chunk")
        .unwrap()
        .expect("expected START chunk");
    assert!(String::from_utf8_lossy(&first.data).contains("START"));

    // Controller 2 prepares handover and claims ownership -> epoch advances to 2.
    let mut c2 = PtySocketClient::connect(&sock).await.unwrap();
    let manifest = c2.prepare_handover().await.unwrap();
    let claimed = c2.claim_controller(&manifest.handover_token, "ctrl-v2").await.unwrap();
    assert_eq!(claimed.controller_epoch, epoch1 + 1);

    // Controller 1's ALREADY-ACTIVE stream MUST be fenced out immediately (not hang waiting for EOF).
    let fenced = tokio::time::timeout(Duration::from_secs(2), c1_stream.next_stream_chunk())
        .await
        .expect("active stale stream must terminate promptly on claim_controller");
    assert!(
        matches!(fenced, Err(PtyError::Protocol(ref msg)) if msg.contains("stale controller epoch")),
        "expected stale controller epoch termination on old stream, got {fenced:?}"
    );

    // Spawn a second PTY with tiny 64-byte ring that overflows and verify `dropped_bytes > 0` over IPC.
    let overflow_cfg = PtySpawnConfig::new("/bin/sh", ["-c", "printf '%0200d' 0"]).with_ring_capacity(64);
    let overflow_desc = host.spawn_pty(claimed.controller_epoch, &overflow_cfg).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let ptys = host.list_ptys();
        let entry = ptys.iter().find(|p| p.pty_id == overflow_desc.pty_id).unwrap();
        if entry.end_offset >= 200 {
            break;
        }
        assert!(Instant::now() < deadline, "timed out waiting for 200 bytes to fill 64-byte ring");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let mut c2_overflow = PtySocketClient::connect(&sock).await.unwrap();
    c2_overflow.begin_resume_stream(claimed.controller_epoch, overflow_desc.pty_id, 0).await.unwrap();
    let chunk = tokio::time::timeout(Duration::from_secs(3), c2_overflow.next_stream_chunk())
        .await
        .unwrap()
        .unwrap()
        .expect("expected wrapped chunk");
    assert!(chunk.dropped_bytes >= 136, "expected >= 136 dropped bytes, got {}", chunk.dropped_bytes);
    assert_eq!(chunk.data.len(), 64);

    server.shutdown().await;
    host.terminate_all();
}

#[test]
fn windows_conpty_fence_backend_enforces_foreground_job_pid_contract() {
    use std::sync::atomic::{AtomicI32, Ordering};

    #[derive(Debug)]
    struct InProcessConPtyBackend {
        fg_pid: AtomicI32,
        written: parking_lot::Mutex<Vec<u8>>,
    }

    impl WindowsConPtyFenceBackend for InProcessConPtyBackend {
        fn query_foreground_job_pid(&self, _pty_id: u32) -> agent_swarm_pty::PtyResult<i32> {
            Ok(self.fg_pid.load(Ordering::Acquire))
        }

        fn write_bytes(&self, _pty_id: u32, bytes: &[u8]) -> agent_swarm_pty::PtyResult<usize> {
            self.written.lock().extend_from_slice(bytes);
            Ok(bytes.len())
        }
    }

    let backend = InProcessConPtyBackend { fg_pid: AtomicI32::new(4200), written: parking_lot::Mutex::new(Vec::new()) };

    // Non-positive fence rejected.
    assert!(matches!(fenced_write_via_backend(1, 0, b"x", &backend), Err(PtyError::InvalidFencePgid(0))));
    // Matching job PID writes cleanly.
    assert_eq!(fenced_write_via_backend(1, 4200, b"ok\n", &backend).unwrap(), 3);
    assert_eq!(*backend.written.lock(), b"ok\n");
    // Foreground job exits back to shell PID 1000 -> stale write to 4200 rejected without writing a byte.
    backend.fg_pid.store(1000, Ordering::Release);
    assert!(matches!(
        fenced_write_via_backend(1, 4200, b"shell_inject\n", &backend),
        Err(PtyError::ForegroundPgidMismatch { pty_id: 1, expected: 4200, actual: 1000 })
    ));
    assert_eq!(*backend.written.lock(), b"ok\n");
}

#[tokio::test]
async fn pty_socket_server_replaces_hung_unresponsive_listener_and_rejects_live_server() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("server-probe.sock");

    // 1. A hung listener that is bound in the kernel (connect succeeds) but never
    //    accepts or responds to CMD_PING MUST be detected and replaced under ClaimIfDead.
    let _hung_listener = StdUnixListener::bind(&sock).unwrap();
    let host1 = Arc::new(PtyHost::new("daemon-1"));
    let server1 =
        PtySocketServer::bind(&sock, Arc::clone(&host1), Duration::from_millis(80), TakeoverMode::ClaimIfDead)
            .await
            .expect("PtySocketServer must replace a hung listener that fails CMD_PING");
    assert_eq!(server1.takeover_outcome(), SocketTakeoverOutcome::ReplacedStale);

    // 2. Now that server1 IS live and answering CMD_PING, a second ClaimIfDead MUST fail with SocketAlreadyAlive.
    let host2 = Arc::new(PtyHost::new("daemon-2"));
    let err = PtySocketServer::bind(&sock, Arc::clone(&host2), Duration::from_millis(200), TakeoverMode::ClaimIfDead)
        .await
        .unwrap_err();
    assert!(matches!(err, PtyError::SocketAlreadyAlive(_)), "expected SocketAlreadyAlive, got {err:?}");

    // 3. Large fenced write (> 4 KiB N_TTY_BUF_SIZE) over non-blocking PTY master FD completes cleanly via IPC.
    let epoch = host1.controller_epoch();
    let cfg = PtySpawnConfig::new("/bin/sh", ["-c", "stty -echo raw; cat"]);
    let desc = host1.spawn_pty(epoch, &cfg).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    let fg_pgid = loop {
        if let Ok(pgid) = host1.foreground_pgid(desc.pty_id) {
            if pgid > 0 {
                break pgid;
            }
        }
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    tokio::time::sleep(Duration::from_millis(80)).await;

    let mut client = PtySocketClient::connect(&sock).await.unwrap();
    let payload = vec![b'X'; 12 * 1024];
    let n = client
        .fenced_write(epoch, FencedWriteFrame::new(desc.pty_id, fg_pgid, payload.clone()))
        .await
        .expect("12 KiB fenced write over non-blocking PTY master should succeed");
    assert_eq!(n, payload.len());

    server1.shutdown().await;
    host1.terminate_all();
}

#[tokio::test]
async fn atomic_socket_takeover_refuses_to_overwrite_non_socket_file_or_symlink() {
    let dir = tempfile::tempdir().unwrap();
    let regular_file = dir.path().join("important.txt");
    std::fs::write(&regular_file, b"do-not-overwrite").unwrap();

    // Both ClaimIfDead and ForceReplace MUST refuse to clobber a non-socket regular file.
    for mode in [TakeoverMode::ClaimIfDead, TakeoverMode::ForceReplace] {
        let err = atomic_socket_takeover(&regular_file, Duration::from_millis(100), mode).await.unwrap_err();
        assert!(matches!(err, PtyError::Protocol(_)), "expected Protocol error for non-socket file, got {err:?}");
        assert_eq!(std::fs::read(&regular_file).unwrap(), b"do-not-overwrite");
    }

    // Symlink at target path MUST also be rejected fail-closed without removing or modifying it.
    let link = dir.path().join("sym.sock");
    std::os::unix::fs::symlink(&regular_file, &link).unwrap();
    let err = atomic_socket_takeover(&link, Duration::from_millis(100), TakeoverMode::ForceReplace).await.unwrap_err();
    assert!(matches!(err, PtyError::Protocol(_)), "expected Protocol error for symlink target, got {err:?}");
    assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
    assert_eq!(std::fs::read(&regular_file).unwrap(), b"do-not-overwrite");
}
