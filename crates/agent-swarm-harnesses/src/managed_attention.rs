// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC and agent-swarm contributors.

//! Session-scoped attention observations from managed child diagnostics.
//! Only normalized state and worker counts cross into the supervisor.

use crate::observability::{AttentionUpdate, DualChannelObserver, ObservabilityChannel, parse_cli_hook_event};
use parking_lot::Mutex;
use std::sync::Arc;
use tokio::sync::watch;

#[derive(Clone)]
pub(crate) struct ManagedAttention {
    observer: Arc<Mutex<DualChannelObserver>>,
    latest: watch::Sender<Option<AttentionUpdate>>,
    pub(crate) exit: watch::Sender<Option<agent_swarm_core::LivenessProof>>,
}

impl Default for ManagedAttention {
    fn default() -> Self {
        Self { observer: Arc::default(), latest: watch::Sender::new(None), exit: watch::Sender::new(None) }
    }
}

impl ManagedAttention {
    pub(crate) fn subscribe(&self) -> watch::Receiver<Option<AttentionUpdate>> {
        self.latest.subscribe()
    }

    // Feed the exact input, including fragments before a newline. A child
    // waiting for approval may never write another byte until a human acts.
    pub(crate) fn terminal_bytes(&self, bytes: &[u8]) {
        let mut observer = self.observer.lock();
        if !observer.ingest_terminal_bytes(bytes).is_empty() {
            self.publish(&observer, ObservabilityChannel::Osc7501);
        }
    }

    pub(crate) fn diagnostic(&self, line: &str) {
        if line.trim_start().starts_with('{')
            && let Ok(value) = serde_json::from_str(line)
        {
            self.hook(&value);
        }
    }

    pub(crate) fn hook(&self, value: &serde_json::Value) {
        // Avoid interpreting ordinary tool JSON or arbitrary log records as
        // lifecycle transitions. Only accept explicitly marked hook frames.
        if value.get("hook_event_name").is_none() && value.get("hookEventName").is_none() {
            return;
        }
        let Some(event) = parse_cli_hook_event(value) else { return };
        let mut observer = self.observer.lock();
        let before = observer.active_subagents();
        if observer.ingest_cli_hook(&event).is_some() || before != observer.active_subagents() {
            // SubagentStop changes the worker count without changing the
            // parent session's state.
            self.publish(&observer, ObservabilityChannel::CliHook);
        }
    }

    fn publish(&self, observer: &DualChannelObserver, channel: ObservabilityChannel) {
        self.latest.send_replace(Some(AttentionUpdate {
            state: observer.state(),
            channel,
            detail: None,
            active_subagents: observer.active_subagents(),
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SessionAttentionState;
    use serde_json::json;

    #[test]
    fn untrackable_worker_identifier_keeps_hibernation_blocked() {
        let status = ManagedAttention::default();
        let id = "w".repeat(257);
        status.hook(&json!({"hook_event_name":"SubagentStart","subagent_id":id}));
        status.hook(&json!({"hook_event_name":"SubagentStop","subagent_id":id}));
        status.hook(&json!({"hook_event_name":"Stop"}));
        let observed = status.subscribe().borrow().clone().unwrap();
        assert_eq!(observed.state, SessionAttentionState::IdleDone);
        assert_eq!(observed.active_subagents, 1);
    }
}
