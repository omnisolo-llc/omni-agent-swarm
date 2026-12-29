// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC and agent-swarm contributors.

//! # agent-swarm-pty
//!
//! Hardened native PTY host providing three core primitives for supervising
//! interactive CLI agents without losing bytes or corrupting shell prompts:
//!
//! 1. **`CMD_FENCED_WRITE`** (`[pty_id][expected_fg_pgid][bytes]`): kernel-checked
//!    foreground process-group fencing (`tcgetpgrp` on Unix; ConPTY/Job-object
//!    abstraction on Windows) that rejects automated writes if the agent exited
//!    back to a shell or handed the terminal to a different process group.
//! 2. **Zero-loss live daemon handover**: `prepare_handover` causal barrier +
//!    bounded offset-indexed per-PTY ring buffer -> `claim_controller` epoch
//!    transfer -> `resume_stream` seamless replay-to-live handoff.
//! 3. **Atomic socket takeover**: bind `.p<hex>` -> exclusive `link(2)` ->
//!    liveness probe -> single atomic `rename(2)`, plus inode-checked cleanup on
//!    shutdown, eliminating unlink races.

pub mod error;
pub mod handover;
pub mod ipc;
pub mod protocol;
pub mod pty;
pub mod ring;
pub mod socket_takeover;

pub use error::{PtyError, PtyResult};
pub use handover::{ClaimedController, HandoverManifest, PtyDescriptor, PtyHost, PtyId};
pub use ipc::{PtySocketClient, PtySocketServer};
pub use protocol::{
    CMD_CLAIM_CONTROLLER, CMD_FENCED_WRITE, CMD_PING, CMD_PREPARE_HANDOVER, CMD_QUERY_FG_PGID, CMD_RESIZE,
    CMD_RESUME_STREAM, CMD_WRITE, ClientFrame, FencedWriteFrame, MAX_FRAME_PAYLOAD_BYTES, PROTOCOL_MAGIC,
    PROTOCOL_VERSION, RESP_CONTROLLER_CLAIMED, RESP_ERROR, RESP_FENCE_MISMATCH, RESP_FG_PGID, RESP_HANDOVER_MANIFEST,
    RESP_OK, RESP_STREAM_CHUNK, RESP_STREAM_EOF, ServerFrame,
};
pub use pty::{NativePty, PtySize, PtySpawnConfig, WindowsConPtyFenceBackend, fenced_write_via_backend};
pub use ring::{DEFAULT_RING_CAPACITY_BYTES, PtyRingBuffer, PtyStreamReader, StreamChunk};
pub use socket_takeover::{
    OwnedUnixListener, SocketTakeoverOutcome, TakeoverMode, atomic_socket_takeover, atomic_socket_takeover_with_probe,
    probe_socket_alive,
};
