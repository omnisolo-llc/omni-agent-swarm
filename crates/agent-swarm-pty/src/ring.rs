// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC and agent-swarm contributors.

//! Bounded offset-indexed per-PTY ring buffer supporting zero-loss live stream
//! replay and handover.

use crate::PtyError;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::sync::Arc;
use tokio::sync::{Notify, watch};

/// Default bounded per-PTY ring buffer capacity (2 MiB).
pub const DEFAULT_RING_CAPACITY_BYTES: usize = 2 * 1024 * 1024;

/// A contiguous byte slice produced by [`PtyRingBuffer`] or [`PtyStreamReader`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamChunk {
    /// Inclusive starting byte offset in the PTY's monotonic output stream.
    pub start_offset: u64,
    /// Exclusive ending byte offset (`start_offset + data.len()`).
    pub end_offset: u64,
    /// Number of bytes skipped if the caller's requested offset had already
    /// been evicted from the bounded ring (`0` during lossless handover).
    pub dropped_bytes: u64,
    /// Raw output bytes.
    pub data: Vec<u8>,
}

#[derive(Debug)]
struct RingState {
    capacity: usize,
    base_offset: u64,
    end_offset: u64,
    buf: VecDeque<u8>,
    closed: bool,
}

/// Thread-safe bounded byte ring buffer with monotonic stream offsets and
/// race-free async wakeups.
#[derive(Debug, Clone)]
pub struct PtyRingBuffer {
    inner: Arc<Mutex<RingState>>,
    notify: Arc<Notify>,
}

impl Default for PtyRingBuffer {
    fn default() -> Self {
        Self::new(DEFAULT_RING_CAPACITY_BYTES)
    }
}

impl PtyRingBuffer {
    /// Create a ring buffer holding at most `capacity_bytes` (clamped to >= 1).
    #[must_use]
    pub fn new(capacity_bytes: usize) -> Self {
        let capacity = capacity_bytes.max(1);
        Self {
            inner: Arc::new(Mutex::new(RingState {
                capacity,
                base_offset: 0,
                end_offset: 0,
                buf: VecDeque::with_capacity(capacity.min(64 * 1024)),
                closed: false,
            })),
            notify: Arc::new(Notify::new()),
        }
    }

    /// Configured ring capacity in bytes.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.inner.lock().capacity
    }

    /// Append bytes to the ring, evicting oldest bytes if needed to respect the
    /// configured capacity. Returns the new monotonic `end_offset`.
    pub fn push(&self, bytes: &[u8]) -> u64 {
        if bytes.is_empty() {
            return self.inner.lock().end_offset;
        }
        let end = {
            let mut st = self.inner.lock();
            if bytes.len() >= st.capacity {
                let keep_start = bytes.len() - st.capacity;
                st.buf.clear();
                st.buf.extend(&bytes[keep_start..]);
                st.end_offset = st.end_offset.saturating_add(bytes.len() as u64);
                st.base_offset = st.end_offset.saturating_sub(st.buf.len() as u64);
            } else {
                let overflow = st.buf.len().saturating_add(bytes.len()).saturating_sub(st.capacity);
                if overflow > 0 {
                    st.buf.drain(..overflow);
                    st.base_offset = st.base_offset.saturating_add(overflow as u64);
                }
                st.buf.extend(bytes);
                st.end_offset = st.end_offset.saturating_add(bytes.len() as u64);
            }
            st.end_offset
        };
        self.notify.notify_waiters();
        end
    }

    /// Mark the stream as closed (EOF) and wake all waiting readers.
    pub fn close(&self) {
        self.inner.lock().closed = true;
        self.notify.notify_waiters();
    }

    /// Snapshot `(base_offset, end_offset, closed)`.
    #[must_use]
    pub fn offsets(&self) -> (u64, u64, bool) {
        let st = self.inner.lock();
        (st.base_offset, st.end_offset, st.closed)
    }

    /// Non-blocking snapshot of all currently buffered bytes starting at `from_offset`.
    #[must_use]
    pub fn snapshot_from(&self, from_offset: u64) -> StreamChunk {
        let st = self.inner.lock();
        Self::read_locked(&st, from_offset)
    }

    /// Create an async stream reader starting at exact byte offset `from_offset`.
    #[must_use]
    pub fn subscribe_from(&self, from_offset: u64) -> PtyStreamReader {
        PtyStreamReader { ring: self.clone(), cursor: from_offset, controller: None }
    }

    fn read_locked(st: &RingState, requested: u64) -> StreamChunk {
        if requested >= st.end_offset {
            return StreamChunk { start_offset: requested, end_offset: requested, dropped_bytes: 0, data: Vec::new() };
        }
        let (start, dropped) =
            if requested < st.base_offset { (st.base_offset, st.base_offset - requested) } else { (requested, 0) };
        let rel = (start - st.base_offset) as usize;
        let len = (st.end_offset - start) as usize;
        let mut data = Vec::with_capacity(len);
        let (head, tail) = st.buf.as_slices();
        if rel < head.len() {
            let take_head = (head.len() - rel).min(len);
            data.extend_from_slice(&head[rel..rel + take_head]);
            let rem = len - take_head;
            if rem > 0 {
                data.extend_from_slice(&tail[..rem]);
            }
        } else {
            let tail_rel = rel - head.len();
            data.extend_from_slice(&tail[tail_rel..tail_rel + len]);
        }
        StreamChunk { start_offset: start, end_offset: st.end_offset, dropped_bytes: dropped, data }
    }
}

/// Offset-tracking async stream reader over a [`PtyRingBuffer`].
///
/// Guarantees exact-once delivery across replay-to-live transitions with zero
/// lost bytes and zero duplicates so long as unread bytes fit within the ring's
/// bounded capacity.
#[derive(Debug)]
pub struct PtyStreamReader {
    ring: PtyRingBuffer,
    cursor: u64,
    controller: Option<(u64, watch::Receiver<u64>)>,
}

impl PtyStreamReader {
    pub(crate) fn bind_controller(mut self, epoch: u64, receiver: watch::Receiver<u64>) -> Self {
        self.controller = Some((epoch, receiver));
        self
    }

    pub(crate) fn stale_controller(&self) -> Option<PtyError> {
        let (epoch, receiver) = self.controller.as_ref()?;
        let current = *receiver.borrow();
        (current != *epoch).then_some(PtyError::StaleControllerEpoch { expected: current, got: *epoch })
    }

    /// Current stream cursor (next byte offset to read).
    #[must_use]
    pub fn cursor(&self) -> u64 {
        self.cursor
    }

    /// Read the next non-empty chunk. Returns `None` at EOF or immediately
    /// when the reader's controller loses ownership, even during replay.
    pub async fn next_chunk(&mut self) -> Option<StreamChunk> {
        loop {
            // Register notification BEFORE inspecting the ring under lock so a
            // concurrent push/close can never be missed.
            let notified = self.ring.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let (chunk, closed) = {
                let st = self.ring.inner.lock();
                let chunk = PtyRingBuffer::read_locked(&st, self.cursor);
                (chunk, st.closed)
            };

            if self.stale_controller().is_some() {
                return None;
            }
            if !chunk.data.is_empty() || chunk.dropped_bytes > 0 {
                self.cursor = chunk.end_offset;
                return Some(chunk);
            }
            if closed {
                return None;
            }
            if let Some((_, receiver)) = &mut self.controller {
                tokio::select! {
                    _ = receiver.changed() => return None,
                    () = notified => {}
                }
            } else {
                notified.await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_ring_tracks_offsets_and_evictions() {
        let ring = PtyRingBuffer::new(8);
        assert_eq!(ring.push(b"abcd"), 4);
        assert_eq!(ring.push(b"efgh"), 8);
        assert_eq!(ring.offsets(), (0, 8, false));

        let snap = ring.snapshot_from(2);
        assert_eq!(snap.start_offset, 2);
        assert_eq!(snap.end_offset, 8);
        assert_eq!(snap.dropped_bytes, 0);
        assert_eq!(snap.data, b"cdefgh");

        // Overflow evicts oldest 4 bytes.
        assert_eq!(ring.push(b"ijkl"), 12);
        assert_eq!(ring.offsets(), (4, 12, false));
        let snap2 = ring.snapshot_from(1);
        assert_eq!(snap2.start_offset, 4);
        assert_eq!(snap2.dropped_bytes, 3);
        assert_eq!(snap2.data, b"efghijkl");
    }

    #[tokio::test]
    async fn stream_reader_replays_then_follows_live_without_loss() {
        let ring = PtyRingBuffer::new(1024);
        ring.push(b"hello ");
        let mut reader = ring.subscribe_from(0);

        let writer_ring = ring.clone();
        let writer = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            writer_ring.push(b"world");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            writer_ring.push(b"!");
            writer_ring.close();
        });

        let mut collected = Vec::new();
        while let Some(chunk) = reader.next_chunk().await {
            assert_eq!(chunk.dropped_bytes, 0);
            collected.extend_from_slice(&chunk.data);
        }
        writer.await.unwrap();
        assert_eq!(collected, b"hello world!");
        assert_eq!(reader.cursor(), 12);
    }
}
