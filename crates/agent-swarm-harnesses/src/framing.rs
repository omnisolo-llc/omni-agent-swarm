//! Bounded, cancellation-safe line framing for subprocess stdio streams.
//!
//! Subprocess agents speak newline-delimited JSON-RPC 2.0, JSONL, or plain
//! line protocols over stdout/stderr. Unbounded `read_line` / `lines()` calls
//! allow a buggy or hostile child process to exhaust host memory by emitting a
//! gigabyte line without a newline.
//!
//! Every helper here enforces an explicit byte ceiling:
//!
//! * [`read_bounded_line_into`] / [`read_bounded_line`] — preserves `\n`
//!   (drop-in bounded replacement for `AsyncBufReadExt::read_line`).
//! * [`read_bounded_json_line_into`] — enforces `max_bytes`, rejects embedded
//!   NUL (`\0`) bytes, and strips trailing `\r\n`.
//! * [`read_bounded_lossy_line`] — bounded diagnostic reader (e.g. stderr):
//!   keeps up to `max_bytes`, drains any overflow until `\n` or EOF in O(1)
//!   memory, and marks truncation.
//! * [`write_bounded_line`] — validates no embedded CR/LF/NUL and enforces
//!   `max_bytes` before writing `payload + "\n"`.

use agent_swarm_core::SwarmError;
use thiserror::Error;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

/// Default maximum line length for structured stdout frames (1 MiB).
pub const DEFAULT_MAX_LINE_BYTES: usize = 1024 * 1024;

/// Default maximum retained length for a single stderr diagnostic line (64 KiB).
pub const DEFAULT_MAX_STDERR_LINE_BYTES: usize = 64 * 1024;

/// Framing failure on a bounded line stream.
#[derive(Debug, Error)]
pub enum FramingError {
    /// Underlying I/O error.
    #[error("stdio framing I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// A line exceeded the configured byte ceiling.
    #[error("stdio frame exceeded maximum size of {limit} bytes")]
    LineTooLong {
        /// Maximum allowed bytes.
        limit: usize,
    },
    /// The frame contained an embedded NUL byte.
    #[error("stdio frame contained embedded NUL byte")]
    EmbeddedNull,
    /// Outbound payload contained CR or LF characters.
    #[error("outbound stdio frame contained embedded newline")]
    EmbeddedNewline,
    /// Frame was not valid UTF-8.
    #[error("stdio frame was not valid UTF-8: {0}")]
    InvalidUtf8(#[from] std::string::FromUtf8Error),
}

impl From<FramingError> for SwarmError {
    fn from(err: FramingError) -> Self {
        match err {
            FramingError::Io(e) => SwarmError::Io(e),
            other => SwarmError::Protocol(other.to_string()),
        }
    }
}

/// Disjoint sentinel stored in caller-owned `scratch` while draining the
/// remainder of a multi-chunk oversized line through `\n` (or EOF).
///
/// A valid partial line buffered in `scratch` can never contain `b'\n'`, so
/// storing `[OVERSIZED_DISCARD_SENTINEL]` preserves discard state cleanly
/// across `tokio::select!` cancellations without allocating.
const OVERSIZED_DISCARD_SENTINEL: u8 = b'\n';

/// Read one newline-terminated line into caller-owned `scratch`, enforcing
/// `max_bytes` (including the trailing `\n`).
///
/// Cancellation-safe: because partial bytes (and oversized-line drain state)
/// live in the caller-provided `scratch` buffer, cancelling the future inside
/// `tokio::select!` neither drops buffered bytes nor permits oversized-line
/// tail injection on re-entry. When a line exceeds `max_bytes`, its remainder
/// through `\n` (or EOF) is drained in O(1) memory before returning
/// `Err(LineTooLong)`. On `Ok(Some(_))`, `Ok(None)`, or `Err(LineTooLong)` /
/// `Err(InvalidUtf8)`, `scratch` is cleared.
pub async fn read_bounded_line_into<R>(
    reader: &mut R,
    scratch: &mut Vec<u8>,
    max_bytes: usize,
) -> std::result::Result<Option<String>, FramingError>
where
    R: AsyncBufRead + Unpin,
{
    let mut discarding_oversized = scratch.as_slice() == [OVERSIZED_DISCARD_SENTINEL];
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if discarding_oversized {
                scratch.clear();
                return Err(FramingError::LineTooLong { limit: max_bytes });
            }
            if scratch.is_empty() {
                return Ok(None);
            }
            let bytes = std::mem::take(scratch);
            return Ok(Some(String::from_utf8(bytes)?));
        }

        if discarding_oversized {
            if let Some(nl) = available.iter().position(|&b| b == b'\n') {
                reader.consume(nl + 1);
                scratch.clear();
                return Err(FramingError::LineTooLong { limit: max_bytes });
            }
            let avail_len = available.len();
            reader.consume(avail_len);
            continue;
        }

        if let Some(nl) = available.iter().position(|&b| b == b'\n') {
            let take = nl + 1;
            if scratch.len().saturating_add(take) > max_bytes {
                reader.consume(take);
                scratch.clear();
                return Err(FramingError::LineTooLong { limit: max_bytes });
            }
            if scratch.is_empty() {
                let bytes = available[..take].to_vec();
                reader.consume(take);
                return Ok(Some(String::from_utf8(bytes)?));
            }
            scratch.extend_from_slice(&available[..take]);
            reader.consume(take);
            let bytes = std::mem::take(scratch);
            return Ok(Some(String::from_utf8(bytes)?));
        }

        let avail_len = available.len();
        if scratch.len().saturating_add(avail_len) > max_bytes {
            reader.consume(avail_len);
            scratch.clear();
            scratch.push(OVERSIZED_DISCARD_SENTINEL);
            discarding_oversized = true;
            continue;
        }
        scratch.extend_from_slice(available);
        reader.consume(avail_len);
    }
}

/// Convenience wrapper around [`read_bounded_line_into`] for call sites that do
/// not need cross-cancellation buffering.
pub async fn read_bounded_line<R>(reader: &mut R, max_bytes: usize) -> std::result::Result<Option<String>, FramingError>
where
    R: AsyncBufRead + Unpin,
{
    let mut scratch = Vec::new();
    read_bounded_line_into(reader, &mut scratch, max_bytes).await
}

/// Read one newline-delimited JSON/JSON-RPC line, enforcing `max_bytes`,
/// rejecting embedded NUL bytes, and stripping trailing `\r\n`.
pub async fn read_bounded_json_line_into<R>(
    reader: &mut R,
    scratch: &mut Vec<u8>,
    max_bytes: usize,
) -> std::result::Result<Option<String>, FramingError>
where
    R: AsyncBufRead + Unpin,
{
    let Some(mut line) = read_bounded_line_into(reader, scratch, max_bytes).await? else {
        return Ok(None);
    };
    if line.as_bytes().contains(&0) {
        return Err(FramingError::EmbeddedNull);
    }
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    Ok(Some(line))
}

/// Read one lossy UTF-8 diagnostic line (for stderr capture) capped at
/// `max_bytes`.
///
/// If the line exceeds `max_bytes`, the excess bytes up to the next `\n` or EOF
/// are drained in O(1) memory and the returned line ends with `"…[truncated]"`.
pub async fn read_bounded_lossy_line<R>(reader: &mut R, max_bytes: usize) -> std::io::Result<Option<String>>
where
    R: AsyncBufRead + Unpin,
{
    read_diagnostic_line(reader, max_bytes, |_| {}).await
}

pub(crate) async fn read_diagnostic_line<R>(
    reader: &mut R,
    max_bytes: usize,
    mut observe: impl FnMut(&[u8]),
) -> std::io::Result<Option<String>>
where
    R: AsyncBufRead + Unpin,
{
    let mut buf = Vec::new();
    let mut truncated = false;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() && !truncated {
                return Ok(None);
            }
            break;
        }
        let newline_pos = available.iter().position(|&b| b == b'\n');
        let slice_end = newline_pos.unwrap_or(available.len());
        if !truncated {
            let remaining = max_bytes.saturating_sub(buf.len());
            if slice_end <= remaining {
                buf.extend_from_slice(&available[..slice_end]);
            } else {
                buf.extend_from_slice(&available[..remaining]);
                truncated = true;
            }
        }
        let consumed = newline_pos.map_or(available.len(), |p| p + 1);
        observe(&available[..consumed]);
        reader.consume(consumed);
        if newline_pos.is_some() {
            break;
        }
    }
    if buf.ends_with(b"\r") {
        buf.pop();
    }
    let mut out = String::from_utf8_lossy(&buf).into_owned();
    if truncated {
        out.push_str("…[truncated]");
    }
    Ok(Some(out))
}

/// Write a single newline-delimited frame after validating it contains no
/// embedded `\r`, `\n`, or `\0` bytes and fits within `max_bytes`.
pub async fn write_bounded_line<W>(
    writer: &mut W,
    payload: &str,
    max_bytes: usize,
) -> std::result::Result<(), FramingError>
where
    W: AsyncWrite + Unpin,
{
    let bytes = payload.as_bytes();
    let mut has_newline = false;
    for &b in bytes {
        if b == 0 {
            return Err(FramingError::EmbeddedNull);
        }
        if b == b'\n' || b == b'\r' {
            has_newline = true;
        }
    }
    if has_newline {
        return Err(FramingError::EmbeddedNewline);
    }
    if bytes.len().saturating_add(1) > max_bytes {
        return Err(FramingError::LineTooLong { limit: max_bytes });
    }
    let mut frame = Vec::with_capacity(bytes.len() + 1);
    frame.extend_from_slice(bytes);
    frame.push(b'\n');
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, BufReader, ReadBuf};

    struct ChunkedReader {
        chunks: Vec<Vec<u8>>,
        index: usize,
    }

    impl AsyncRead for ChunkedReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.index >= self.chunks.len() {
                return Poll::Ready(Ok(()));
            }
            let idx = self.index;
            let chunk = &self.chunks[idx];
            let n = chunk.len().min(buf.remaining());
            buf.put_slice(&chunk[..n]);
            if n == chunk.len() {
                self.index += 1;
            } else {
                self.chunks[idx].drain(..n);
            }
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn bounded_line_reads_multi_chunk_and_rejects_oversized() {
        let r = ChunkedReader {
            chunks: vec![b"hel".to_vec(), b"lo\n".to_vec(), b"01234567890123456789\n".to_vec()],
            index: 0,
        };
        let mut br = BufReader::new(r);
        let mut scratch = Vec::new();
        assert_eq!(read_bounded_line_into(&mut br, &mut scratch, 16).await.unwrap().as_deref(), Some("hello\n"));
        let err = read_bounded_line_into(&mut br, &mut scratch, 16).await.unwrap_err();
        assert!(matches!(err, FramingError::LineTooLong { limit: 16 }));
    }

    #[tokio::test]
    async fn bounded_json_line_rejects_embedded_nul_and_strips_crlf() {
        let mut br = BufReader::new(&b"{\"ok\":true}\r\n{\"bad\":\"\0\"}\n"[..]);
        let mut scratch = Vec::new();
        assert_eq!(
            read_bounded_json_line_into(&mut br, &mut scratch, 128).await.unwrap().as_deref(),
            Some("{\"ok\":true}")
        );
        let err = read_bounded_json_line_into(&mut br, &mut scratch, 128).await.unwrap_err();
        assert!(matches!(err, FramingError::EmbeddedNull));
    }

    #[tokio::test]
    async fn bounded_lossy_line_truncates_and_continues() {
        let mut data = vec![b'a'; 100];
        data.push(b'\n');
        data.extend_from_slice(b"next-line\r\n");
        let mut br = BufReader::new(&data[..]);
        let first = read_bounded_lossy_line(&mut br, 10).await.unwrap().unwrap();
        assert_eq!(first, "aaaaaaaaaa…[truncated]");
        let second = read_bounded_lossy_line(&mut br, 10).await.unwrap().unwrap();
        assert_eq!(second, "next-line");
        assert_eq!(read_bounded_lossy_line(&mut br, 10).await.unwrap(), None);
    }

    #[tokio::test]
    async fn write_bounded_line_validates_control_chars_and_size() {
        let mut out = Vec::new();
        write_bounded_line(&mut out, "{\"a\":1}", 32).await.unwrap();
        assert_eq!(out, b"{\"a\":1}\n");
        assert!(matches!(write_bounded_line(&mut out, "a\nb", 32).await, Err(FramingError::EmbeddedNewline)));
        assert!(matches!(write_bounded_line(&mut out, "a\0b", 32).await, Err(FramingError::EmbeddedNull)));
        assert!(matches!(
            write_bounded_line(&mut out, "0123456789", 5).await,
            Err(FramingError::LineTooLong { limit: 5 })
        ));
    }

    struct RecordingWriter {
        writes: Vec<Vec<u8>>,
        flushes: usize,
    }

    impl AsyncWrite for RecordingWriter {
        fn poll_write(mut self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
            self.writes.push(buf.to_vec());
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            self.flushes += 1;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn single_chunk_direct_allocation_and_coalesced_write() {
        // Direct fast-path when scratch is empty and '\n' is already buffered:
        // exact-sized allocation, preserves scratch capacity, consumes invalid UTF-8 cleanly.
        let mut data = b"fast-line\n".to_vec();
        data.extend_from_slice(&[0xff, 0xfe, b'\n']);
        data.extend_from_slice(b"after-bad-utf8\n");
        let mut br = BufReader::new(&data[..]);
        let mut scratch = Vec::with_capacity(64);
        let first = read_bounded_line_into(&mut br, &mut scratch, 64).await.unwrap().unwrap();
        assert_eq!(first, "fast-line\n");
        assert_eq!(first.capacity(), first.len(), "direct fast-path uses exact-sized allocation");
        assert_eq!(scratch.capacity(), 64, "scratch buffer was not stolen on single-chunk fast path");
        assert!(matches!(read_bounded_line_into(&mut br, &mut scratch, 64).await, Err(FramingError::InvalidUtf8(_))));
        assert_eq!(
            read_bounded_line_into(&mut br, &mut scratch, 64).await.unwrap().as_deref(),
            Some("after-bad-utf8\n")
        );

        // Coalesced write emits payload + '\n' in a single write call.
        let mut writer = RecordingWriter { writes: Vec::new(), flushes: 0 };
        write_bounded_line(&mut writer, "{\"jsonrpc\":\"2.0\"}", 128).await.unwrap();
        assert_eq!(writer.writes.len(), 1, "write_bounded_line must coalesce payload and newline into one write");
        assert_eq!(writer.writes[0], b"{\"jsonrpc\":\"2.0\"}\n");
        assert_eq!(writer.flushes, 1);

        // Precedence check: embedded NUL takes precedence over embedded newline.
        assert!(matches!(
            write_bounded_line(&mut writer, "line\nwith\0nul", 128).await,
            Err(FramingError::EmbeddedNull)
        ));
    }

    #[tokio::test]
    async fn multi_chunk_oversized_line_drains_tail_and_prevents_injection() {
        let r = ChunkedReader {
            chunks: vec![
                b"0123456789".to_vec(),
                b"abcdefghij".to_vec(), // crosses limit 16 without '\n'
                b"{\"injected\":true}\n".to_vec(),
                b"{\"real\":42}\n".to_vec(),
            ],
            index: 0,
        };
        let mut br = BufReader::new(r);
        let mut scratch = Vec::new();
        let err = read_bounded_json_line_into(&mut br, &mut scratch, 16).await.unwrap_err();
        assert!(matches!(err, FramingError::LineTooLong { limit: 16 }));
        assert!(scratch.is_empty());
        // The injected tail must have been discarded; next read returns the real next frame.
        assert_eq!(
            read_bounded_json_line_into(&mut br, &mut scratch, 64).await.unwrap().as_deref(),
            Some("{\"real\":42}")
        );
        assert_eq!(read_bounded_json_line_into(&mut br, &mut scratch, 64).await.unwrap(), None);
    }

    #[tokio::test]
    async fn cancelled_mid_oversized_drain_still_blocks_tail_injection() {
        use tokio::io::AsyncWriteExt as _;

        let (mut writer, reader) = tokio::io::duplex(256);
        let mut br = BufReader::new(reader);
        let mut scratch = Vec::new();

        // Send two chunks that exceed max_bytes=16 without any newline.
        writer.write_all(b"0123456789").await.unwrap();
        writer.write_all(b"abcdefghij").await.unwrap();
        writer.flush().await.unwrap();

        // First call consumes the oversized prefix, enters discarding state, then gets cancelled before '\n'.
        let cancelled = tokio::select! {
            biased;
            res = read_bounded_json_line_into(&mut br, &mut scratch, 16) => {
                panic!("expected cancellation while draining oversized line, got {res:?}");
            }
            () = tokio::time::sleep(std::time::Duration::from_millis(30)) => true,
        };
        assert!(cancelled);
        assert_eq!(scratch.as_slice(), &[OVERSIZED_DISCARD_SENTINEL]);

        // Even a second cancellation preserves the discard sentinel.
        writer.write_all(b"more-junk-no-nl").await.unwrap();
        writer.flush().await.unwrap();
        let cancelled_again = tokio::select! {
            biased;
            res = read_bounded_json_line_into(&mut br, &mut scratch, 16) => {
                panic!("expected second cancellation while draining, got {res:?}");
            }
            () = tokio::time::sleep(std::time::Duration::from_millis(30)) => true,
        };
        assert!(cancelled_again);
        assert_eq!(scratch.as_slice(), &[OVERSIZED_DISCARD_SENTINEL]);

        // Now deliver the attacker's fake tail + newline followed by the legitimate next frame.
        writer.write_all(b"{\"injected\":true}\n{\"legit\":true}\n").await.unwrap();
        writer.shutdown().await.unwrap();

        let err = read_bounded_json_line_into(&mut br, &mut scratch, 16).await.unwrap_err();
        assert!(matches!(err, FramingError::LineTooLong { limit: 16 }));
        assert!(scratch.is_empty());
        assert_eq!(
            read_bounded_json_line_into(&mut br, &mut scratch, 64).await.unwrap().as_deref(),
            Some("{\"legit\":true}")
        );
    }
}
