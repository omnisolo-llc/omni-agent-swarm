// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC and agent-swarm contributors.

//! Async Unix domain socket IPC server & client for [`PtyHost`], wiring
//! atomic socket takeover, `CMD_FENCED_WRITE`, and zero-loss live handover.

use crate::error::{PtyError, PtyResult};
use crate::handover::{ClaimedController, HandoverManifest, PtyHost, PtyId};
use crate::protocol::{ClientFrame, FencedWriteFrame, ServerFrame, read_raw_frame, write_raw_frame};
use crate::pty::PtySize;
use crate::ring::StreamChunk;
use crate::socket_takeover::{
    OwnedUnixListener, SocketTakeoverOutcome, TakeoverMode, atomic_socket_takeover_with_probe,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Running IPC server backed by a [`PtyHost`] and [`OwnedUnixListener`].
#[derive(Debug)]
pub struct PtySocketServer {
    socket_path: PathBuf,
    outcome: SocketTakeoverOutcome,
    stop_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl PtySocketServer {
    /// Bind `socket_path` via [`atomic_socket_takeover`] and start serving `host`.
    #[cfg(unix)]
    pub async fn bind(
        socket_path: impl Into<PathBuf>,
        host: Arc<PtyHost>,
        probe_timeout: Duration,
        mode: TakeoverMode,
    ) -> PtyResult<Self> {
        let path = socket_path.into();
        let owned = atomic_socket_takeover_with_probe(&path, probe_timeout, mode, true).await?;
        let outcome = owned.outcome();
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let task = tokio::spawn(async move {
            Self::accept_loop(owned, host, &mut stop_rx).await;
        });

        Ok(Self { socket_path: path, outcome, stop_tx, task: Some(task) })
    }

    #[cfg(not(unix))]
    pub async fn bind(
        _socket_path: impl Into<PathBuf>,
        _host: Arc<PtyHost>,
        _probe_timeout: Duration,
        _mode: TakeoverMode,
    ) -> PtyResult<Self> {
        Err(PtyError::UnsupportedPlatform("PtySocketServer requires Unix domain sockets"))
    }

    /// Socket path served by this server.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// How socket ownership was acquired.
    #[must_use]
    pub fn takeover_outcome(&self) -> SocketTakeoverOutcome {
        self.outcome
    }

    /// Stop accepting new connections and wait for the accept loop to exit.
    pub async fn shutdown(mut self) {
        let _ = self.stop_tx.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }

    #[cfg(unix)]
    async fn accept_loop(owned: OwnedUnixListener, host: Arc<PtyHost>, stop_rx: &mut watch::Receiver<bool>) {
        let mut conns = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                accepted = owned.accept() => {
                    let Ok((stream, _)) = accepted else { continue };
                    let host = Arc::clone(&host);
                    conns.spawn(async move {
                        let _ = serve_connection(stream, host).await;
                    });
                }
                Some(_) = conns.join_next(), if !conns.is_empty() => {}
            }
        }
        conns.shutdown().await;
    }
}

impl Drop for PtySocketServer {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
    }
}

#[cfg(unix)]
async fn serve_connection(mut stream: tokio::net::UnixStream, host: Arc<PtyHost>) -> PtyResult<()> {
    while let Some((opcode, payload)) = read_raw_frame(&mut stream).await? {
        let frame = match ClientFrame::decode(opcode, &payload) {
            Ok(f) => f,
            Err(err) => {
                send_server_frame(&mut stream, &ServerFrame::Error { message: err.to_string() }).await?;
                continue;
            }
        };
        match frame {
            ClientFrame::Ping => {
                send_server_frame(&mut stream, &ServerFrame::Ok { value: host.controller_epoch() }).await?;
            }
            ClientFrame::Write { epoch, pty_id, bytes } => {
                let h = Arc::clone(&host);
                let res = tokio::task::spawn_blocking(move || h.write_raw(epoch, pty_id, &bytes))
                    .await
                    .unwrap_or_else(|e| Err(PtyError::Protocol(format!("write task failed: {e}"))));
                match res {
                    Ok(n) => send_server_frame(&mut stream, &ServerFrame::Ok { value: n as u64 }).await?,
                    Err(err) => {
                        send_server_frame(&mut stream, &ServerFrame::Error { message: err.to_string() }).await?;
                    }
                }
            }
            ClientFrame::FencedWrite { epoch, frame } => {
                let h = Arc::clone(&host);
                let res = tokio::task::spawn_blocking(move || h.fenced_write(epoch, &frame))
                    .await
                    .unwrap_or_else(|e| Err(PtyError::Protocol(format!("fenced_write task failed: {e}"))));
                match res {
                    Ok(n) => send_server_frame(&mut stream, &ServerFrame::Ok { value: n as u64 }).await?,
                    Err(PtyError::ForegroundPgidMismatch { pty_id, expected, actual }) => {
                        send_server_frame(&mut stream, &ServerFrame::FenceMismatch { pty_id, expected, actual })
                            .await?;
                    }
                    Err(err) => {
                        send_server_frame(&mut stream, &ServerFrame::Error { message: err.to_string() }).await?;
                    }
                }
            }
            ClientFrame::Resize { epoch, pty_id, size } => {
                let h = Arc::clone(&host);
                let res = tokio::task::spawn_blocking(move || h.resize(epoch, pty_id, size))
                    .await
                    .unwrap_or_else(|e| Err(PtyError::Protocol(format!("resize task failed: {e}"))));
                match res {
                    Ok(()) => send_server_frame(&mut stream, &ServerFrame::Ok { value: 0 }).await?,
                    Err(err) => {
                        send_server_frame(&mut stream, &ServerFrame::Error { message: err.to_string() }).await?;
                    }
                }
            }
            ClientFrame::QueryFgPgid { pty_id } => {
                let h = Arc::clone(&host);
                let res = tokio::task::spawn_blocking(move || h.foreground_pgid(pty_id))
                    .await
                    .unwrap_or_else(|e| Err(PtyError::Protocol(format!("query_fg_pgid task failed: {e}"))));
                match res {
                    Ok(pgid) => send_server_frame(&mut stream, &ServerFrame::FgPgid { pgid }).await?,
                    Err(err) => {
                        send_server_frame(&mut stream, &ServerFrame::Error { message: err.to_string() }).await?;
                    }
                }
            }
            ClientFrame::PrepareHandover => {
                let h = Arc::clone(&host);
                let res = tokio::task::spawn_blocking(move || h.prepare_handover())
                    .await
                    .unwrap_or_else(|e| Err(PtyError::Protocol(format!("prepare_handover task failed: {e}"))));
                match res {
                    Ok(manifest) => send_server_frame(&mut stream, &ServerFrame::HandoverManifest(manifest)).await?,
                    Err(err) => {
                        send_server_frame(&mut stream, &ServerFrame::Error { message: err.to_string() }).await?;
                    }
                }
            }
            ClientFrame::ClaimController { handover_token, controller_id } => {
                let h = Arc::clone(&host);
                let res = tokio::task::spawn_blocking(move || h.claim_controller(&handover_token, controller_id))
                    .await
                    .unwrap_or_else(|e| Err(PtyError::Protocol(format!("claim_controller task failed: {e}"))));
                match res {
                    Ok(claimed) => send_server_frame(&mut stream, &ServerFrame::ControllerClaimed(claimed)).await?,
                    Err(err) => {
                        send_server_frame(&mut stream, &ServerFrame::Error { message: err.to_string() }).await?;
                    }
                }
            }
            ClientFrame::ResumeStream { epoch, pty_id, from_offset } => {
                let mut epoch_rx = host.subscribe_epoch();
                match host.resume_stream(epoch, pty_id, from_offset) {
                    Ok(mut reader) => {
                        const MAX_IPC_STREAM_CHUNK_BYTES: usize = 256 * 1024;
                        loop {
                            let current = *epoch_rx.borrow();
                            if current != epoch {
                                let msg = PtyError::StaleControllerEpoch { expected: current, got: epoch }.to_string();
                                let _ = send_server_frame(&mut stream, &ServerFrame::Error { message: msg }).await;
                                return Ok(());
                            }
                            let maybe_chunk = tokio::select! {
                                biased;
                                changed = epoch_rx.changed() => {
                                    if changed.is_err() || *epoch_rx.borrow() != epoch {
                                        let current = *epoch_rx.borrow();
                                        let msg = PtyError::StaleControllerEpoch { expected: current, got: epoch }
                                            .to_string();
                                        let _ = send_server_frame(&mut stream, &ServerFrame::Error { message: msg })
                                            .await;
                                        return Ok(());
                                    }
                                    continue;
                                }
                                chunk = reader.next_chunk() => chunk,
                            };
                            let Some(chunk) = maybe_chunk else {
                                send_server_frame(&mut stream, &ServerFrame::StreamEof).await?;
                                return Ok(());
                            };
                            if chunk.data.len() <= MAX_IPC_STREAM_CHUNK_BYTES {
                                send_server_frame(&mut stream, &ServerFrame::StreamChunk(chunk)).await?;
                            } else {
                                let mut offset = chunk.start_offset;
                                let mut first = true;
                                for part in chunk.data.chunks(MAX_IPC_STREAM_CHUNK_BYTES) {
                                    let end = offset.saturating_add(part.len() as u64);
                                    let sub = StreamChunk {
                                        start_offset: offset,
                                        end_offset: end,
                                        dropped_bytes: if first { chunk.dropped_bytes } else { 0 },
                                        data: part.to_vec(),
                                    };
                                    first = false;
                                    offset = end;
                                    send_server_frame(&mut stream, &ServerFrame::StreamChunk(sub)).await?;
                                }
                            }
                        }
                    }
                    Err(err) => {
                        send_server_frame(&mut stream, &ServerFrame::Error { message: err.to_string() }).await?;
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
async fn send_server_frame(stream: &mut tokio::net::UnixStream, frame: &ServerFrame) -> PtyResult<()> {
    let (op, payload) = frame.encode()?;
    write_raw_frame(stream, op, &payload).await
}

/// Async client speaking the `agent-swarm-pty` binary wire protocol.
#[derive(Debug)]
pub struct PtySocketClient {
    #[cfg(unix)]
    stream: tokio::net::UnixStream,
}

impl PtySocketClient {
    /// Connect to a running [`PtySocketServer`].
    #[cfg(unix)]
    pub async fn connect(socket_path: &Path) -> PtyResult<Self> {
        let stream = tokio::net::UnixStream::connect(socket_path).await?;
        Ok(Self { stream })
    }

    #[cfg(not(unix))]
    pub async fn connect(_socket_path: &Path) -> PtyResult<Self> {
        Err(PtyError::UnsupportedPlatform("PtySocketClient requires Unix domain sockets"))
    }

    #[cfg(unix)]
    async fn roundtrip(&mut self, frame: &ClientFrame) -> PtyResult<ServerFrame> {
        let (op, payload) = frame.encode()?;
        write_raw_frame(&mut self.stream, op, &payload).await?;
        let Some((rop, rpayload)) = read_raw_frame(&mut self.stream).await? else {
            return Err(PtyError::Protocol("server closed connection unexpectedly".into()));
        };
        ServerFrame::decode(rop, &rpayload)
    }

    /// Ping the daemon and return its active controller epoch.
    #[cfg(unix)]
    pub async fn ping(&mut self) -> PtyResult<u64> {
        match self.roundtrip(&ClientFrame::Ping).await? {
            ServerFrame::Ok { value } => Ok(value),
            ServerFrame::Error { message } => Err(PtyError::Protocol(message)),
            other => Err(PtyError::Protocol(format!("unexpected ping response: {other:?}"))),
        }
    }

    /// Query the kernel foreground process group id (`tcgetpgrp`) for `pty_id`.
    #[cfg(unix)]
    pub async fn query_fg_pgid(&mut self, pty_id: PtyId) -> PtyResult<i32> {
        match self.roundtrip(&ClientFrame::QueryFgPgid { pty_id }).await? {
            ServerFrame::FgPgid { pgid } => Ok(pgid),
            ServerFrame::Error { message } => Err(PtyError::Protocol(message)),
            other => Err(PtyError::Protocol(format!("unexpected fg_pgid response: {other:?}"))),
        }
    }

    /// Send `CMD_WRITE` (unfenced raw input) over the wire.
    #[cfg(unix)]
    pub async fn write_raw(&mut self, epoch: u64, pty_id: PtyId, bytes: impl Into<Vec<u8>>) -> PtyResult<usize> {
        match self.roundtrip(&ClientFrame::Write { epoch, pty_id, bytes: bytes.into() }).await? {
            ServerFrame::Ok { value } => Ok(value as usize),
            ServerFrame::Error { message } => Err(PtyError::Protocol(message)),
            other => Err(PtyError::Protocol(format!("unexpected write_raw response: {other:?}"))),
        }
    }

    /// Send `CMD_FENCED_WRITE` over the wire.
    #[cfg(unix)]
    pub async fn fenced_write(&mut self, epoch: u64, frame: FencedWriteFrame) -> PtyResult<usize> {
        match self.roundtrip(&ClientFrame::FencedWrite { epoch, frame }).await? {
            ServerFrame::Ok { value } => Ok(value as usize),
            ServerFrame::FenceMismatch { pty_id, expected, actual } => {
                Err(PtyError::ForegroundPgidMismatch { pty_id, expected, actual })
            }
            ServerFrame::Error { message } => Err(PtyError::Protocol(message)),
            other => Err(PtyError::Protocol(format!("unexpected fenced_write response: {other:?}"))),
        }
    }

    /// Resize a PTY over the wire.
    #[cfg(unix)]
    pub async fn resize(&mut self, epoch: u64, pty_id: PtyId, size: PtySize) -> PtyResult<()> {
        match self.roundtrip(&ClientFrame::Resize { epoch, pty_id, size }).await? {
            ServerFrame::Ok { .. } => Ok(()),
            ServerFrame::Error { message } => Err(PtyError::Protocol(message)),
            other => Err(PtyError::Protocol(format!("unexpected resize response: {other:?}"))),
        }
    }

    /// Invoke `prepare_handover` over the wire.
    #[cfg(unix)]
    pub async fn prepare_handover(&mut self) -> PtyResult<HandoverManifest> {
        match self.roundtrip(&ClientFrame::PrepareHandover).await? {
            ServerFrame::HandoverManifest(m) => Ok(m),
            ServerFrame::Error { message } => Err(PtyError::Protocol(message)),
            other => Err(PtyError::Protocol(format!("unexpected prepare_handover response: {other:?}"))),
        }
    }

    /// Invoke `claim_controller` over the wire.
    #[cfg(unix)]
    pub async fn claim_controller(
        &mut self,
        handover_token: impl Into<String>,
        controller_id: impl Into<String>,
    ) -> PtyResult<ClaimedController> {
        match self
            .roundtrip(&ClientFrame::ClaimController {
                handover_token: handover_token.into(),
                controller_id: controller_id.into(),
            })
            .await?
        {
            ServerFrame::ControllerClaimed(c) => Ok(c),
            ServerFrame::Error { message } => Err(PtyError::Protocol(message)),
            other => Err(PtyError::Protocol(format!("unexpected claim_controller response: {other:?}"))),
        }
    }

    /// Switch this client connection into streaming mode via `CMD_RESUME_STREAM`.
    #[cfg(unix)]
    pub async fn begin_resume_stream(&mut self, epoch: u64, pty_id: PtyId, from_offset: u64) -> PtyResult<()> {
        let (op, payload) = ClientFrame::ResumeStream { epoch, pty_id, from_offset }.encode()?;
        write_raw_frame(&mut self.stream, op, &payload).await
    }

    /// Read the next streamed output chunk after [`Self::begin_resume_stream`].
    #[cfg(unix)]
    pub async fn next_stream_chunk(&mut self) -> PtyResult<Option<StreamChunk>> {
        let Some((op, payload)) = read_raw_frame(&mut self.stream).await? else {
            return Ok(None);
        };
        match ServerFrame::decode(op, &payload)? {
            ServerFrame::StreamChunk(chunk) => Ok(Some(chunk)),
            ServerFrame::StreamEof => Ok(None),
            ServerFrame::Error { message } => Err(PtyError::Protocol(message)),
            other => Err(PtyError::Protocol(format!("unexpected stream frame: {other:?}"))),
        }
    }
}
