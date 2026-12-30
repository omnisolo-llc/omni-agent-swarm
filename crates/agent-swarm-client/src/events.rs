//! Incremental, length-delimited Protobuf stream transport.

use super::{AgentSwarmClient, MAX_RESPONSE_BYTES, SwarmClientError, map_hyper_client_error};
use agent_swarm_core::TaskId;
use agent_swarm_proto::{pb, rpc_paths};
use bytes::{Bytes, BytesMut};
use http_body_util::{BodyExt as _, Limited};
use hyper::body::Incoming;
use prost::Message as _;
use std::time::Duration;

/// Live task event subscription. Drop to cancel, or resume with the last delivered sequence.
pub struct SwarmEventStream {
    body: Incoming,
    buffer: BytesMut,
    timeout: Duration,
    finished: bool,
    resumed: bool,
}

impl AgentSwarmClient {
    /// Replay events after the given sequence and follow the task through its terminal event.
    pub async fn stream_events(&self, task_id: &TaskId, after_seq: u64) -> Result<SwarmEventStream, SwarmClientError> {
        let uri = self.build_full_uri(rpc_paths::STREAM_EVENTS)?;
        let request = pb::StreamEventsRequest { task_id: task_id.0.clone(), after_seq };
        let http_request = self.rpc_request(uri, Bytes::from(request.encode_to_vec()))?;
        tokio::time::timeout(self.request_timeout, async {
            let response = self.http_client.request(http_request).await.map_err(map_hyper_client_error)?;
            let (parts, body) = response.into_parts();
            if !parts.status.is_success() {
                let raw = Limited::new(body, MAX_RESPONSE_BYTES)
                    .collect()
                    .await
                    .map_err(|e| SwarmClientError::Transport(e.to_string()))?
                    .to_bytes();
                return Err(Self::rpc_error(parts.status, &parts.headers, &raw));
            }
            Ok(SwarmEventStream {
                body,
                buffer: BytesMut::new(),
                timeout: self.request_timeout,
                finished: false,
                resumed: after_seq > 0,
            })
        })
        .await
        .map_err(|_| SwarmClientError::Timeout(self.request_timeout))?
    }
}

impl SwarmEventStream {
    /// Read one event. The request timeout bounds each read, not the total task lifetime.
    pub async fn next_event(&mut self) -> Result<Option<pb::SwarmEvent>, SwarmClientError> {
        if self.finished {
            return Ok(None);
        }
        let timeout = self.timeout;
        tokio::time::timeout(timeout, self.read_event()).await.map_err(|_| SwarmClientError::Timeout(timeout))?
    }

    async fn read_event(&mut self) -> Result<Option<pb::SwarmEvent>, SwarmClientError> {
        loop {
            if let Some(event) = take_event(&mut self.buffer)? {
                self.resumed = false;
                self.finished = matches!(event.payload, Some(pb::swarm_event::Payload::Finished(_)));
                return Ok(Some(event));
            }
            let Some(frame) = self.body.frame().await else {
                if self.resumed && self.buffer.is_empty() {
                    self.finished = true;
                    return Ok(None);
                }
                return Err(SwarmClientError::Transport("task event stream ended before Finished".into()));
            };
            if let Ok(bytes) = frame.map_err(|e| SwarmClientError::Transport(e.to_string()))?.into_data() {
                self.buffer.extend_from_slice(&bytes);
            }
        }
    }
}

fn take_event(buffer: &mut BytesMut) -> Result<Option<pb::SwarmEvent>, SwarmClientError> {
    // A u64 varint can span at most ten bytes. Never allocate from a peer-supplied length.
    if buffer.len() < 10 && buffer.iter().all(|b| b & 0x80 != 0) {
        return Ok(None);
    }
    let mut input = &buffer[..];
    let length = prost::decode_length_delimiter(&mut input).map_err(|e| SwarmClientError::Decode(e.to_string()))?;
    if length > MAX_RESPONSE_BYTES {
        return Err(SwarmClientError::Decode("task event exceeds the response limit".into()));
    }
    if input.len() < length {
        return Ok(None);
    }
    let frame = buffer.split_to(buffer.len() - input.len() + length);
    pb::SwarmEvent::decode_length_delimited(frame.freeze())
        .map(Some)
        .map_err(|e| SwarmClientError::Decode(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragmented_and_coalesced_events_are_decoded_without_trusting_lengths() {
        let event = pb::SwarmEvent { task_id: "a".repeat(200), seq: 3, ..Default::default() };
        let bytes = event.encode_length_delimited_to_vec();
        let mut buffer = BytesMut::new();
        for byte in &bytes[..bytes.len() - 1] {
            buffer.extend_from_slice(&[*byte]);
            assert!(take_event(&mut buffer).unwrap().is_none());
        }
        buffer.extend_from_slice(&bytes[bytes.len() - 1..]);
        buffer.extend_from_slice(&bytes);
        assert_eq!(take_event(&mut buffer).unwrap(), Some(event.clone()));
        assert_eq!(take_event(&mut buffer).unwrap(), Some(event));
        assert!(buffer.is_empty());
        prost::encode_length_delimiter(MAX_RESPONSE_BYTES + 1, &mut buffer).unwrap();
        assert!(take_event(&mut buffer).is_err());
        assert!(take_event(&mut BytesMut::from(&[0x80; 10][..])).is_err());
    }
}
