// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC and agent-swarm contributors.

//! Error types for `agent-swarm-pty`.

use thiserror::Error;

/// Result alias for PTY host operations.
pub type PtyResult<T> = std::result::Result<T, PtyError>;

/// Errors returned by PTY host, handover, protocol, and socket takeover operations.
#[derive(Debug, Error)]
pub enum PtyError {
    /// No PTY exists with the given identifier.
    #[error("unknown PTY id {0}")]
    NotFound(u32),

    /// The PTY master or child process has already closed.
    #[error("PTY {0} is already closed")]
    AlreadyClosed(u32),

    /// Caller supplied a non-positive foreground process group id for fencing.
    #[error("invalid foreground process-group fence {0} (must be > 0)")]
    InvalidFencePgid(i32),

    /// Kernel foreground process group did not match the expected fence.
    #[error("fenced write rejected for PTY {pty_id}: expected foreground pgid {expected}, actual {actual}")]
    ForegroundPgidMismatch {
        /// Target PTY id.
        pty_id: u32,
        /// Expected foreground process group id.
        expected: i32,
        /// Kernel-reported foreground process group id.
        actual: i32,
    },

    /// Controller epoch has been superseded by a newer controller.
    #[error("stale controller epoch: expected {expected}, got {got}")]
    StaleControllerEpoch {
        /// Active controller epoch.
        expected: u64,
        /// Caller's stale epoch.
        got: u64,
    },

    /// `claim_controller` was called without an active `prepare_handover`.
    #[error("handover has not been prepared")]
    HandoverNotPrepared,

    /// Handover claim token did not match the prepared barrier token.
    #[error("handover token mismatch")]
    HandoverTokenMismatch,

    /// Existing target socket is actively owned by a live daemon.
    #[error("socket `{0}` is already owned by a live peer")]
    SocketAlreadyAlive(String),

    /// Malformed or oversized wire protocol frame.
    #[error("PTY protocol error: {0}")]
    Protocol(String),

    /// Operation is unsupported on the current platform without a backend adapter.
    #[error("unsupported platform operation: {0}")]
    UnsupportedPlatform(&'static str),

    /// Underlying OS I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
