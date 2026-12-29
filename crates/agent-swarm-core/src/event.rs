//! Monotonically sequenced streaming events.

use crate::capsule::LossReport;
use crate::harness::HarnessKind;
use crate::ids::{SessionId, SlotId, TaskId};
use crate::sandbox::SandboxTier;
use crate::task::{TaskStatus, Usage};
use crate::time::now_ms;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};

/// Event payloads. Harness drivers emit the agent-level variants; the
/// orchestrator adds routing / quota / lifecycle variants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SwarmEventKind {
    /// Task accepted and waiting in the priority queue.
    Queued {
        /// Zero-based position at enqueue time.
        position: usize,
    },
    /// Task routed to a slot.
    Routed {
        /// Chosen slot.
        slot_id: SlotId,
        /// Harness used.
        harness: HarnessKind,
        /// Tier used.
        tier: SandboxTier,
        /// Policy label.
        policy: String,
    },
    /// Agent session started or resumed.
    SessionStarted {
        /// Session identifier.
        session_id: SessionId,
        /// `true` when an existing live session was reused.
        reused: bool,
    },
    /// Incremental assistant text.
    AgentMessageChunk {
        /// Text fragment.
        text: String,
    },
    /// Incremental reasoning / thought text.
    AgentThoughtChunk {
        /// Text fragment.
        text: String,
    },
    /// Tool call progress.
    ToolCall {
        /// Tool call id.
        id: String,
        /// Tool title or name.
        title: String,
        /// Status (`pending`, `in_progress`, `completed`, `failed`).
        status: String,
        /// Optional semantic kind (`read`, `search`, `mcp`, `execute`, `edit`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kind: Option<String>,
        /// Optional bounded, redacted target summary (`<= 256` bytes).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<String>,
    },
    /// A permission request and the governance decision taken.
    PermissionDecision {
        /// Tool / action requested.
        tool: String,
        /// Decision option id (e.g. `allow_once`, `reject_once`).
        decision: String,
        /// Optional correlated tool call id.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tool_call_id: Option<String>,
    },
    /// An async human-in-the-loop permission request awaiting UI approval or coordinator denial.
    PermissionRequested {
        /// Unique permission request identifier.
        request_id: String,
        /// Tool / action requested.
        tool: String,
        /// Canonical SHA-256 hex digest of the exact tool input.
        input_digest: String,
        /// Single-use UI nonce that must be echoed by [`crate::ApprovalActor::HumanUi`].
        ui_nonce: String,
        /// Optional shell command preview.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        command: Option<String>,
    },
    /// A human-in-the-loop question or decision gate raised by an agent.
    QuestionAsked {
        /// Unique question / decision gate identifier.
        question_id: String,
        /// Prompt displayed to the human operator.
        prompt: String,
        /// Suggested answer options, if any.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        options: Vec<String>,
    },
    /// A mid-turn steering or queued follow-up message was accepted for the session.
    SessionSteered {
        /// Queued message identifier.
        message_id: String,
        /// Delivery mode (`deliver_on_next_step` | `deliver_when_idle`).
        delivery_mode: String,
    },
    /// Usage update.
    UsageUpdate {
        /// Usage delta.
        usage: Usage,
    },
    /// Credential slot rotated after quota exhaustion.
    QuotaRotated {
        /// Exhausted slot.
        from_slot: String,
        /// Replacement slot.
        to_slot: String,
        /// Reason.
        reason: String,
    },
    /// Fell back to another harness.
    HarnessFallback {
        /// Exhausted harness.
        from: HarnessKind,
        /// Replacement harness.
        to: HarnessKind,
        /// Reason.
        reason: String,
    },
    /// A capsule was imported into a fresh session.
    CapsuleImported {
        /// What was preserved / lost.
        report: LossReport,
    },
    /// Diagnostic log line from the harness (already redacted).
    Log {
        /// Level (`debug`, `info`, `warn`, `error`).
        level: String,
        /// Message.
        message: String,
    },
    /// Keep-alive.
    Heartbeat,
    /// Terminal event.
    Finished {
        /// Terminal status.
        status: TaskStatus,
        /// Error message when failed.
        error: Option<String>,
    },
}

impl SwarmEventKind {
    /// `true` for the terminal `Finished` frame.
    pub fn is_terminal(&self) -> bool {
        matches!(self, SwarmEventKind::Finished { .. })
    }
}

/// A sequenced, timestamped event frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwarmEvent {
    /// Strictly increasing per-sequencer sequence number (starts at 1).
    pub seq: u64,
    /// Task the event belongs to.
    pub task_id: TaskId,
    /// Session, when known.
    pub session_id: Option<SessionId>,
    /// Timestamp (ms since epoch).
    pub ts_ms: u64,
    /// Payload.
    #[serde(flatten)]
    pub kind: SwarmEventKind,
}

/// Issues strictly increasing sequence numbers for event frames.
#[derive(Debug, Default)]
pub struct EventSequencer {
    next: AtomicU64,
}

impl EventSequencer {
    /// Create a sequencer whose first frame has `seq == 1`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Stamp a payload into a sequenced frame.
    pub fn stamp(&self, task_id: &TaskId, session_id: Option<&SessionId>, kind: SwarmEventKind) -> SwarmEvent {
        let seq = self.next.fetch_add(1, Ordering::AcqRel).saturating_add(1);
        SwarmEvent { seq, task_id: task_id.clone(), session_id: session_id.cloned(), ts_ms: now_ms(), kind }
    }

    /// Last issued sequence number.
    pub fn last(&self) -> u64 {
        self.next.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequencer_is_monotonic_and_serializes_flat() {
        let s = EventSequencer::new();
        let t = TaskId::new("t");
        let a = s.stamp(&t, None, SwarmEventKind::Heartbeat);
        let b = s.stamp(&t, None, SwarmEventKind::AgentMessageChunk { text: "hi".into() });
        assert_eq!(a.seq, 1);
        assert_eq!(b.seq, 2);
        let json = serde_json::to_value(&b).unwrap();
        assert_eq!(json["type"], "agent_message_chunk");
        assert_eq!(json["text"], "hi");
        let back: SwarmEvent = serde_json::from_value(json).unwrap();
        assert_eq!(back, b);
    }

    #[test]
    fn tool_call_and_permission_decision_deserialize_legacy_and_extended_fields() {
        let legacy_tc: SwarmEventKind =
            serde_json::from_str(r#"{"type":"tool_call","id":"c1","title":"read","status":"completed"}"#).unwrap();
        assert_eq!(
            legacy_tc,
            SwarmEventKind::ToolCall {
                id: "c1".into(),
                title: "read".into(),
                status: "completed".into(),
                kind: None,
                target: None,
            }
        );

        let ext_pd = SwarmEventKind::PermissionDecision {
            tool: "read_file".into(),
            decision: "allow_once".into(),
            tool_call_id: Some("call-9".into()),
        };
        let encoded = serde_json::to_value(&ext_pd).unwrap();
        assert_eq!(encoded["tool_call_id"], "call-9");
        assert_eq!(serde_json::from_value::<SwarmEventKind>(encoded).unwrap(), ext_pd);
    }
}
