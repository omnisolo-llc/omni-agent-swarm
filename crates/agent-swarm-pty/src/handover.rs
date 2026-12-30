// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC and agent-swarm contributors.

//! Zero-loss live daemon handover state machine (`prepare_handover` causal
//! barrier -> `claim_controller` epoch fence -> `resume_stream` exact replay).

use crate::error::{PtyError, PtyResult};
use crate::protocol::FencedWriteFrame;
use crate::pty::{NativePty, PtySize, PtySpawnConfig};
use crate::ring::PtyStreamReader;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use subtle::ConstantTimeEq;

/// Logical identifier for a managed PTY inside [`PtyHost`].
pub type PtyId = u32;

/// Snapshot describing a live PTY's kernel and ring-buffer state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtyDescriptor {
    /// Logical PTY id.
    pub pty_id: PtyId,
    /// OS PID of the spawned child session leader.
    pub child_pid: u32,
    /// Current kernel foreground process group id (`tcgetpgrp`), if available.
    pub foreground_pgid: Option<i32>,
    /// Whether the child process is still alive.
    pub alive: bool,
    /// Earliest byte offset still retained in the bounded ring buffer.
    pub base_offset: u64,
    /// Latest monotonic byte offset captured into the ring buffer.
    pub end_offset: u64,
    /// Current terminal dimensions.
    pub size: PtySize,
}

/// Causal barrier snapshot returned by [`PtyHost::prepare_handover`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoverManifest {
    /// One-time token required by [`PtyHost::claim_controller`].
    pub handover_token: String,
    /// Epoch of the controller being handed over from.
    pub previous_epoch: u64,
    /// Snapshot of every PTY at the handover barrier.
    pub ptys: Vec<PtyDescriptor>,
}

/// Confirmation returned by [`PtyHost::claim_controller`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimedController {
    /// New controller identifier.
    pub controller_id: String,
    /// Newly minted monotonic controller epoch (invalidates all older epochs).
    pub controller_epoch: u64,
    /// Live PTYs and their current ring-buffer bounds.
    pub ptys: Vec<PtyDescriptor>,
}

#[derive(Debug)]
struct PendingHandover {
    token: String,
}

#[derive(Debug)]
struct ControllerState {
    controller_id: String,
    epoch: u64,
    pending_handover: Option<PendingHandover>,
}

/// Multi-PTY supervisor enforcing epoch-fenced controller ownership, kernel
/// foreground-pgid fenced writes, and zero-loss live daemon handover.
#[derive(Debug)]
pub struct PtyHost {
    /// Causal barrier serializing controller operations (`read`) against
    /// `prepare_handover` / `claim_controller` (`write`). Always acquired before
    /// `controller` and `ptys`.
    op_gate: RwLock<()>,
    ptys: RwLock<BTreeMap<PtyId, Arc<NativePty>>>,
    next_id: AtomicU32,
    controller: Mutex<ControllerState>,
    epoch_tx: tokio::sync::watch::Sender<u64>,
}

impl PtyHost {
    /// Create a host initially owned by `initial_controller_id` at epoch `1`.
    #[must_use]
    pub fn new(initial_controller_id: impl Into<String>) -> Self {
        let (epoch_tx, _) = tokio::sync::watch::channel(1u64);
        Self {
            op_gate: RwLock::new(()),
            ptys: RwLock::new(BTreeMap::new()),
            next_id: AtomicU32::new(1),
            controller: Mutex::new(ControllerState {
                controller_id: initial_controller_id.into(),
                epoch: 1,
                pending_handover: None,
            }),
            epoch_tx,
        }
    }

    /// Current active controller epoch.
    #[must_use]
    pub fn controller_epoch(&self) -> u64 {
        self.controller.lock().epoch
    }

    /// Subscribe to monotonic controller epoch transitions so active stream
    /// subscriptions terminate immediately when superseded by `claim_controller`.
    #[must_use]
    pub fn subscribe_epoch(&self) -> tokio::sync::watch::Receiver<u64> {
        self.epoch_tx.subscribe()
    }

    /// Current active controller identifier.
    #[must_use]
    pub fn controller_id(&self) -> String {
        self.controller.lock().controller_id.clone()
    }

    fn verify_epoch(&self, epoch: u64) -> PtyResult<()> {
        let current = self.controller.lock().epoch;
        if epoch != current {
            return Err(PtyError::StaleControllerEpoch { expected: current, got: epoch });
        }
        Ok(())
    }

    fn describe(pty: &NativePty) -> PtyDescriptor {
        let (base_offset, end_offset, _) = pty.ring().offsets();
        PtyDescriptor {
            pty_id: pty.pty_id(),
            child_pid: pty.child_pid(),
            foreground_pgid: pty.foreground_pgid().ok(),
            alive: pty.is_alive(),
            base_offset,
            end_offset,
            size: pty.size(),
        }
    }

    /// Spawn a new PTY under the active controller `epoch`.
    pub fn spawn_pty(&self, epoch: u64, cfg: &PtySpawnConfig) -> PtyResult<PtyDescriptor> {
        let _op = self.op_gate.read();
        self.verify_epoch(epoch)?;
        let pty_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let pty = Arc::new(NativePty::spawn(pty_id, cfg)?);
        let desc = Self::describe(&pty);
        self.ptys.write().insert(pty_id, pty);
        Ok(desc)
    }

    /// Look up the current kernel foreground process group id for `pty_id`.
    pub fn foreground_pgid(&self, pty_id: PtyId) -> PtyResult<i32> {
        let pty = self.get_pty(pty_id)?;
        pty.foreground_pgid()
    }

    /// Execute `CMD_FENCED_WRITE`: checks both controller `epoch` AND kernel
    /// foreground process-group id (`tcgetpgrp`) before writing a single byte.
    pub fn fenced_write(&self, epoch: u64, frame: &FencedWriteFrame) -> PtyResult<usize> {
        let _op = self.op_gate.read();
        self.verify_epoch(epoch)?;
        let pty = self.get_pty(frame.pty_id)?;
        pty.fenced_write(frame.expected_fg_pgid, &frame.bytes)
    }

    /// Unfenced write bound to controller `epoch`.
    pub fn write_raw(&self, epoch: u64, pty_id: PtyId, bytes: &[u8]) -> PtyResult<usize> {
        let _op = self.op_gate.read();
        self.verify_epoch(epoch)?;
        let pty = self.get_pty(pty_id)?;
        pty.write_raw(bytes)
    }

    /// Resize a PTY bound to controller `epoch`.
    pub fn resize(&self, epoch: u64, pty_id: PtyId, size: PtySize) -> PtyResult<()> {
        let _op = self.op_gate.read();
        self.verify_epoch(epoch)?;
        let pty = self.get_pty(pty_id)?;
        pty.resize(size)
    }

    /// Snapshot all managed PTYs.
    #[must_use]
    pub fn list_ptys(&self) -> Vec<PtyDescriptor> {
        self.ptys.read().values().map(|p| Self::describe(p)).collect()
    }

    /// Step 1 of zero-loss live daemon handover: establish a causal barrier
    /// snapshotting every live PTY's offsets and minting a one-time claim token.
    ///
    /// Acquires the exclusive causal barrier (`op_gate`) so all in-flight
    /// controller writes/resizes complete before snapshotting offsets. Background
    /// PTY reader threads continue draining kernel master FDs into each PTY's
    /// bounded ring buffer throughout handover so zero bytes are lost and child
    /// processes never stall on full PTY buffers.
    pub fn prepare_handover(&self) -> PtyResult<HandoverManifest> {
        let _barrier = self.op_gate.write();
        let mut ctrl = self.controller.lock();
        let token = format!("ho_{}", uuid::Uuid::new_v4().simple());
        let ptys = self.list_ptys();
        ctrl.pending_handover = Some(PendingHandover { token: token.clone() });
        Ok(HandoverManifest { handover_token: token, previous_epoch: ctrl.epoch, ptys })
    }

    /// Step 2 of zero-loss live daemon handover: atomically transfer controller
    /// ownership to `new_controller_id`, advance `controller_epoch`, and fence
    /// out the previous controller (including terminating any active stream
    /// subscriptions bound to the old epoch).
    pub fn claim_controller(
        &self,
        handover_token: &str,
        new_controller_id: impl Into<String>,
    ) -> PtyResult<ClaimedController> {
        let _barrier = self.op_gate.write();
        let mut ctrl = self.controller.lock();
        let pending = ctrl.pending_handover.as_ref().ok_or(PtyError::HandoverNotPrepared)?;
        let token_ok = handover_token.len() == pending.token.len()
            && bool::from(handover_token.as_bytes().ct_eq(pending.token.as_bytes()));
        if !token_ok {
            return Err(PtyError::HandoverTokenMismatch);
        }
        ctrl.pending_handover = None;
        ctrl.epoch = ctrl.epoch.saturating_add(1);
        ctrl.controller_id = new_controller_id.into();
        let new_epoch = ctrl.epoch;
        // A controller may claim before any streams attach. Publish the new
        // value even when no receiver is currently listening.
        self.epoch_tx.send_replace(new_epoch);
        let ptys = self.list_ptys();
        Ok(ClaimedController { controller_id: ctrl.controller_id.clone(), controller_epoch: new_epoch, ptys })
    }

    /// Step 3 of zero-loss live daemon handover: attach a stream reader at
    /// `from_offset` that replays every buffered byte `[from_offset..end_offset)`
    /// and seamlessly transitions into live output with zero loss and zero
    /// duplicates.
    pub fn resume_stream(&self, epoch: u64, pty_id: PtyId, from_offset: u64) -> PtyResult<PtyStreamReader> {
        let _op = self.op_gate.read();
        self.verify_epoch(epoch)?;
        let pty = self.get_pty(pty_id)?;
        Ok(pty.ring().subscribe_from(from_offset).bind_controller(epoch, self.subscribe_epoch()))
    }

    /// Terminate and remove a single PTY.
    pub fn close_pty(&self, epoch: u64, pty_id: PtyId) -> PtyResult<()> {
        let pty = {
            let _op = self.op_gate.read();
            self.verify_epoch(epoch)?;
            self.ptys.write().remove(&pty_id).ok_or(PtyError::NotFound(pty_id))?
        };
        // Release `op_gate` before waiting for child process teardown.
        pty.terminate();
        Ok(())
    }

    /// Terminate all managed PTYs.
    pub fn terminate_all(&self) {
        let drained: Vec<Arc<NativePty>> = {
            let mut guard = self.ptys.write();
            std::mem::take(&mut *guard).into_values().collect()
        };
        for pty in drained {
            pty.terminate();
        }
    }

    fn get_pty(&self, pty_id: PtyId) -> PtyResult<Arc<NativePty>> {
        self.ptys.read().get(&pty_id).cloned().ok_or(PtyError::NotFound(pty_id))
    }
}

impl Drop for PtyHost {
    fn drop(&mut self) {
        self.terminate_all();
    }
}
