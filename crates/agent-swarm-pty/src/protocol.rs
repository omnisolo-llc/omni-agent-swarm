// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC and agent-swarm contributors.

//! Binary wire protocol for `agent-swarm-pty` IPC.
//!
//! Each frame on the wire is encoded as:
//! `[opcode: u8][payload_len: u32 BE][payload: payload_len bytes]`
//!
//! In particular, [`CMD_FENCED_WRITE`] carries the compact binary payload
//! `[pty_id: u32 BE][expected_fg_pgid: i32 BE][bytes...]`.

use crate::error::{PtyError, PtyResult};
use crate::handover::{ClaimedController, HandoverManifest, PtyId};
use crate::pty::PtySize;
use crate::ring::StreamChunk;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Four-byte magic prefix for optional stream handshakes.
pub const PROTOCOL_MAGIC: [u8; 4] = *b"ASPT";

/// Wire protocol version.
pub const PROTOCOL_VERSION: u8 = 1;

/// Maximum payload bytes accepted in a single wire frame (4 MiB).
pub const MAX_FRAME_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

/// Liveness probe command.
pub const CMD_PING: u8 = 0x01;
/// Unfenced write (`[epoch: u64][pty_id: u32][bytes...]`).
pub const CMD_WRITE: u8 = 0x02;
/// Foreground-pgid fenced write (`[epoch: u64][pty_id: u32][expected_fg_pgid: i32][bytes...]`,
/// or raw `[pty_id: u32][expected_fg_pgid: i32][bytes...]` via [`FencedWriteFrame`]).
pub const CMD_FENCED_WRITE: u8 = 0x03;
/// Resize PTY (`[epoch: u64][pty_id: u32][rows: u16][cols: u16]`).
pub const CMD_RESIZE: u8 = 0x04;
/// Establish handover causal barrier.
pub const CMD_PREPARE_HANDOVER: u8 = 0x05;
/// Claim controller ownership using the prepared handover token.
pub const CMD_CLAIM_CONTROLLER: u8 = 0x06;
/// Resume output stream from an exact byte offset (`[epoch: u64][pty_id: u32][from_offset: u64]`).
pub const CMD_RESUME_STREAM: u8 = 0x07;
/// Query current kernel foreground process group id (`[pty_id: u32]`).
pub const CMD_QUERY_FG_PGID: u8 = 0x08;

/// Generic success response (optional JSON/u64 body).
pub const RESP_OK: u8 = 0x80;
/// Fenced write rejected due to foreground pgid mismatch (`[pty_id: u32][expected: i32][actual: i32]`).
pub const RESP_FENCE_MISMATCH: u8 = 0x81;
/// Generic error response (UTF-8 message).
pub const RESP_ERROR: u8 = 0x82;
/// JSON-encoded [`HandoverManifest`].
pub const RESP_HANDOVER_MANIFEST: u8 = 0x83;
/// JSON-encoded [`ClaimedController`].
pub const RESP_CONTROLLER_CLAIMED: u8 = 0x84;
/// Streamed chunk (`[start_offset: u64][end_offset: u64][dropped_bytes: u64][bytes...]`).
pub const RESP_STREAM_CHUNK: u8 = 0x85;
/// Stream reached EOF cleanly.
pub const RESP_STREAM_EOF: u8 = 0x86;
/// Foreground process group id response (`[fg_pgid: i32]`).
pub const RESP_FG_PGID: u8 = 0x87;

/// Compact `CMD_FENCED_WRITE` payload: `[pty_id][expected_fg_pgid][bytes]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FencedWriteFrame {
    /// Target PTY identifier.
    pub pty_id: PtyId,
    /// Expected kernel foreground process group id (`tcgetpgrp`).
    pub expected_fg_pgid: i32,
    /// Payload bytes to write if and only if the fence matches.
    pub bytes: Vec<u8>,
}

impl FencedWriteFrame {
    /// Construct a fenced write frame.
    pub fn new(pty_id: PtyId, expected_fg_pgid: i32, bytes: impl Into<Vec<u8>>) -> Self {
        Self { pty_id, expected_fg_pgid, bytes: bytes.into() }
    }

    /// Encode as `[pty_id: u32 BE][expected_fg_pgid: i32 BE][bytes...]`.
    pub fn encode_payload(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.bytes.len());
        out.extend_from_slice(&self.pty_id.to_be_bytes());
        out.extend_from_slice(&self.expected_fg_pgid.to_be_bytes());
        out.extend_from_slice(&self.bytes);
        out
    }

    /// Decode from `[pty_id: u32 BE][expected_fg_pgid: i32 BE][bytes...]`.
    pub fn decode_payload(payload: &[u8]) -> PtyResult<Self> {
        if payload.len() < 8 {
            return Err(PtyError::Protocol(format!(
                "CMD_FENCED_WRITE payload too short: need >= 8 bytes, got {}",
                payload.len()
            )));
        }
        let pty_id = u32::from_be_bytes(payload[0..4].try_into().unwrap());
        let expected_fg_pgid = i32::from_be_bytes(payload[4..8].try_into().unwrap());
        Ok(Self { pty_id, expected_fg_pgid, bytes: payload[8..].to_vec() })
    }
}

/// Client-to-server IPC command frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientFrame {
    /// Liveness check.
    Ping,
    /// Unfenced write bound to `epoch`.
    Write { epoch: u64, pty_id: PtyId, bytes: Vec<u8> },
    /// Foreground-pgid fenced write bound to `epoch`.
    FencedWrite { epoch: u64, frame: FencedWriteFrame },
    /// Resize PTY window.
    Resize { epoch: u64, pty_id: PtyId, size: PtySize },
    /// Establish handover causal barrier.
    PrepareHandover,
    /// Claim controller ownership with the prepared handover token.
    ClaimController { handover_token: String, controller_id: String },
    /// Resume streaming PTY output from `from_offset`.
    ResumeStream { epoch: u64, pty_id: PtyId, from_offset: u64 },
    /// Query current kernel foreground process group id.
    QueryFgPgid { pty_id: PtyId },
}

/// Server-to-client IPC response frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerFrame {
    /// Generic success with optional numeric count (e.g. bytes written).
    Ok { value: u64 },
    /// Foreground pgid mismatch on `CMD_FENCED_WRITE`.
    FenceMismatch { pty_id: PtyId, expected: i32, actual: i32 },
    /// Error message.
    Error { message: String },
    /// Handover barrier snapshot.
    HandoverManifest(HandoverManifest),
    /// Controller claim confirmation.
    ControllerClaimed(ClaimedController),
    /// Output stream chunk with byte offsets.
    StreamChunk(StreamChunk),
    /// Output stream reached EOF.
    StreamEof,
    /// Current foreground process group id.
    FgPgid { pgid: i32 },
}

impl ClientFrame {
    /// Encode to `(opcode, payload)`.
    pub fn encode(&self) -> PtyResult<(u8, Vec<u8>)> {
        match self {
            Self::Ping => Ok((CMD_PING, Vec::new())),
            Self::Write { epoch, pty_id, bytes } => {
                let mut buf = Vec::with_capacity(12 + bytes.len());
                buf.extend_from_slice(&epoch.to_be_bytes());
                buf.extend_from_slice(&pty_id.to_be_bytes());
                buf.extend_from_slice(bytes);
                Ok((CMD_WRITE, buf))
            }
            Self::FencedWrite { epoch, frame } => {
                let inner = frame.encode_payload();
                let mut buf = Vec::with_capacity(8 + inner.len());
                buf.extend_from_slice(&epoch.to_be_bytes());
                buf.extend_from_slice(&inner);
                Ok((CMD_FENCED_WRITE, buf))
            }
            Self::Resize { epoch, pty_id, size } => {
                let mut buf = Vec::with_capacity(16);
                buf.extend_from_slice(&epoch.to_be_bytes());
                buf.extend_from_slice(&pty_id.to_be_bytes());
                buf.extend_from_slice(&size.rows.to_be_bytes());
                buf.extend_from_slice(&size.cols.to_be_bytes());
                Ok((CMD_RESIZE, buf))
            }
            Self::PrepareHandover => Ok((CMD_PREPARE_HANDOVER, Vec::new())),
            Self::ClaimController { handover_token, controller_id } => {
                let body = serde_json::to_vec(&serde_json::json!({
                    "handover_token": handover_token,
                    "controller_id": controller_id,
                }))
                .map_err(|e| PtyError::Protocol(e.to_string()))?;
                Ok((CMD_CLAIM_CONTROLLER, body))
            }
            Self::ResumeStream { epoch, pty_id, from_offset } => {
                let mut buf = Vec::with_capacity(20);
                buf.extend_from_slice(&epoch.to_be_bytes());
                buf.extend_from_slice(&pty_id.to_be_bytes());
                buf.extend_from_slice(&from_offset.to_be_bytes());
                Ok((CMD_RESUME_STREAM, buf))
            }
            Self::QueryFgPgid { pty_id } => Ok((CMD_QUERY_FG_PGID, pty_id.to_be_bytes().to_vec())),
        }
    }

    /// Decode from `(opcode, payload)`.
    pub fn decode(opcode: u8, payload: &[u8]) -> PtyResult<Self> {
        match opcode {
            CMD_PING => Ok(Self::Ping),
            CMD_WRITE => {
                if payload.len() < 12 {
                    return Err(PtyError::Protocol("CMD_WRITE payload too short".into()));
                }
                let epoch = u64::from_be_bytes(payload[0..8].try_into().unwrap());
                let pty_id = u32::from_be_bytes(payload[8..12].try_into().unwrap());
                Ok(Self::Write { epoch, pty_id, bytes: payload[12..].to_vec() })
            }
            CMD_FENCED_WRITE => {
                if payload.len() < 16 {
                    return Err(PtyError::Protocol("CMD_FENCED_WRITE frame too short".into()));
                }
                let epoch = u64::from_be_bytes(payload[0..8].try_into().unwrap());
                let frame = FencedWriteFrame::decode_payload(&payload[8..])?;
                Ok(Self::FencedWrite { epoch, frame })
            }
            CMD_RESIZE => {
                if payload.len() != 16 {
                    return Err(PtyError::Protocol("CMD_RESIZE payload must be 16 bytes".into()));
                }
                let epoch = u64::from_be_bytes(payload[0..8].try_into().unwrap());
                let pty_id = u32::from_be_bytes(payload[8..12].try_into().unwrap());
                let rows = u16::from_be_bytes(payload[12..14].try_into().unwrap());
                let cols = u16::from_be_bytes(payload[14..16].try_into().unwrap());
                Ok(Self::Resize { epoch, pty_id, size: PtySize { rows, cols } })
            }
            CMD_PREPARE_HANDOVER => Ok(Self::PrepareHandover),
            CMD_CLAIM_CONTROLLER => {
                let v: serde_json::Value =
                    serde_json::from_slice(payload).map_err(|e| PtyError::Protocol(e.to_string()))?;
                let handover_token = v
                    .get("handover_token")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| PtyError::Protocol("missing handover_token".into()))?
                    .to_owned();
                let controller_id = v
                    .get("controller_id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| PtyError::Protocol("missing controller_id".into()))?
                    .to_owned();
                Ok(Self::ClaimController { handover_token, controller_id })
            }
            CMD_RESUME_STREAM => {
                if payload.len() != 20 {
                    return Err(PtyError::Protocol("CMD_RESUME_STREAM payload must be 20 bytes".into()));
                }
                let epoch = u64::from_be_bytes(payload[0..8].try_into().unwrap());
                let pty_id = u32::from_be_bytes(payload[8..12].try_into().unwrap());
                let from_offset = u64::from_be_bytes(payload[12..20].try_into().unwrap());
                Ok(Self::ResumeStream { epoch, pty_id, from_offset })
            }
            CMD_QUERY_FG_PGID => {
                if payload.len() != 4 {
                    return Err(PtyError::Protocol("CMD_QUERY_FG_PGID payload must be 4 bytes".into()));
                }
                let pty_id = u32::from_be_bytes(payload[0..4].try_into().unwrap());
                Ok(Self::QueryFgPgid { pty_id })
            }
            other => Err(PtyError::Protocol(format!("unknown client opcode 0x{other:02x}"))),
        }
    }
}

impl ServerFrame {
    /// Encode to `(opcode, payload)`.
    pub fn encode(&self) -> PtyResult<(u8, Vec<u8>)> {
        match self {
            Self::Ok { value } => Ok((RESP_OK, value.to_be_bytes().to_vec())),
            Self::FenceMismatch { pty_id, expected, actual } => {
                let mut buf = Vec::with_capacity(12);
                buf.extend_from_slice(&pty_id.to_be_bytes());
                buf.extend_from_slice(&expected.to_be_bytes());
                buf.extend_from_slice(&actual.to_be_bytes());
                Ok((RESP_FENCE_MISMATCH, buf))
            }
            Self::Error { message } => Ok((RESP_ERROR, message.as_bytes().to_vec())),
            Self::HandoverManifest(manifest) => {
                let body = serde_json::to_vec(manifest).map_err(|e| PtyError::Protocol(e.to_string()))?;
                Ok((RESP_HANDOVER_MANIFEST, body))
            }
            Self::ControllerClaimed(claimed) => {
                let body = serde_json::to_vec(claimed).map_err(|e| PtyError::Protocol(e.to_string()))?;
                Ok((RESP_CONTROLLER_CLAIMED, body))
            }
            Self::StreamChunk(chunk) => {
                let mut buf = Vec::with_capacity(24 + chunk.data.len());
                buf.extend_from_slice(&chunk.start_offset.to_be_bytes());
                buf.extend_from_slice(&chunk.end_offset.to_be_bytes());
                buf.extend_from_slice(&chunk.dropped_bytes.to_be_bytes());
                buf.extend_from_slice(&chunk.data);
                Ok((RESP_STREAM_CHUNK, buf))
            }
            Self::StreamEof => Ok((RESP_STREAM_EOF, Vec::new())),
            Self::FgPgid { pgid } => Ok((RESP_FG_PGID, pgid.to_be_bytes().to_vec())),
        }
    }

    /// Decode from `(opcode, payload)`.
    pub fn decode(opcode: u8, payload: &[u8]) -> PtyResult<Self> {
        match opcode {
            RESP_OK => {
                if payload.len() != 8 {
                    return Err(PtyError::Protocol("RESP_OK payload must be 8 bytes".into()));
                }
                Ok(Self::Ok { value: u64::from_be_bytes(payload[0..8].try_into().unwrap()) })
            }
            RESP_FENCE_MISMATCH => {
                if payload.len() != 12 {
                    return Err(PtyError::Protocol("RESP_FENCE_MISMATCH payload must be 12 bytes".into()));
                }
                Ok(Self::FenceMismatch {
                    pty_id: u32::from_be_bytes(payload[0..4].try_into().unwrap()),
                    expected: i32::from_be_bytes(payload[4..8].try_into().unwrap()),
                    actual: i32::from_be_bytes(payload[8..12].try_into().unwrap()),
                })
            }
            RESP_ERROR => Ok(Self::Error { message: String::from_utf8_lossy(payload).into_owned() }),
            RESP_HANDOVER_MANIFEST => {
                let manifest = serde_json::from_slice(payload).map_err(|e| PtyError::Protocol(e.to_string()))?;
                Ok(Self::HandoverManifest(manifest))
            }
            RESP_CONTROLLER_CLAIMED => {
                let claimed = serde_json::from_slice(payload).map_err(|e| PtyError::Protocol(e.to_string()))?;
                Ok(Self::ControllerClaimed(claimed))
            }
            RESP_STREAM_CHUNK => {
                if payload.len() < 24 {
                    return Err(PtyError::Protocol("RESP_STREAM_CHUNK payload too short".into()));
                }
                Ok(Self::StreamChunk(StreamChunk {
                    start_offset: u64::from_be_bytes(payload[0..8].try_into().unwrap()),
                    end_offset: u64::from_be_bytes(payload[8..16].try_into().unwrap()),
                    dropped_bytes: u64::from_be_bytes(payload[16..24].try_into().unwrap()),
                    data: payload[24..].to_vec(),
                }))
            }
            RESP_STREAM_EOF => Ok(Self::StreamEof),
            RESP_FG_PGID => {
                if payload.len() != 4 {
                    return Err(PtyError::Protocol("RESP_FG_PGID payload must be 4 bytes".into()));
                }
                Ok(Self::FgPgid { pgid: i32::from_be_bytes(payload[0..4].try_into().unwrap()) })
            }
            other => Err(PtyError::Protocol(format!("unknown server opcode 0x{other:02x}"))),
        }
    }
}

/// Write a single framed message `[opcode: u8][len: u32 BE][payload]`.
pub async fn write_raw_frame<W: AsyncWrite + Unpin>(w: &mut W, opcode: u8, payload: &[u8]) -> PtyResult<()> {
    if payload.len() > MAX_FRAME_PAYLOAD_BYTES {
        return Err(PtyError::Protocol(format!(
            "frame payload {} exceeds max {}",
            payload.len(),
            MAX_FRAME_PAYLOAD_BYTES
        )));
    }
    let len = u32::try_from(payload.len()).map_err(|_| PtyError::Protocol("frame payload length overflow".into()))?;
    let mut header = [0u8; 5];
    header[0] = opcode;
    header[1..5].copy_from_slice(&len.to_be_bytes());
    w.write_all(&header).await?;
    if !payload.is_empty() {
        w.write_all(payload).await?;
    }
    w.flush().await?;
    Ok(())
}

/// Read a single framed message `[opcode: u8][len: u32 BE][payload]`.
/// Returns `Ok(None)` on clean EOF at frame boundary.
pub async fn read_raw_frame<R: AsyncRead + Unpin>(r: &mut R) -> PtyResult<Option<(u8, Vec<u8>)>> {
    let mut header = [0u8; 5];
    match r.read_exact(&mut header[0..1]).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(PtyError::Io(e)),
    }
    r.read_exact(&mut header[1..5]).await?;
    let opcode = header[0];
    let len = u32::from_be_bytes(header[1..5].try_into().unwrap()) as usize;
    if len > MAX_FRAME_PAYLOAD_BYTES {
        return Err(PtyError::Protocol(format!("incoming frame length {len} exceeds max {MAX_FRAME_PAYLOAD_BYTES}")));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut payload).await?;
    }
    Ok(Some((opcode, payload)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fenced_write_frame_round_trips() {
        let f = FencedWriteFrame::new(42, 12345, b"ls -la\n".to_vec());
        let encoded = f.encode_payload();
        assert_eq!(encoded.len(), 8 + 7);
        let decoded = FencedWriteFrame::decode_payload(&encoded).unwrap();
        assert_eq!(decoded, f);
    }

    #[test]
    fn fenced_write_rejects_short_payload() {
        assert!(FencedWriteFrame::decode_payload(&[0, 1, 2]).is_err());
    }
}
