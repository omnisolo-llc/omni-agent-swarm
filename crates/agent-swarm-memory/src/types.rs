//! Shared data types for [`crate::store::MemoryStore`] and [`crate::consolidator::MemoryConsolidator`].

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Default inbox proposal TTL (14 days in milliseconds).
pub const DEFAULT_PROPOSAL_TTL_MS: u64 = 14 * 24 * 60 * 60 * 1000;

/// Visibility scope of a memory entry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryScope {
    Session,
    #[default]
    Workspace,
    Project,
    Global,
}

impl MemoryScope {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::Workspace => "workspace",
            Self::Project => "project",
            Self::Global => "global",
        }
    }

    pub(crate) fn from_str(raw: &str) -> Self {
        match raw {
            "session" => Self::Session,
            "project" => Self::Project,
            "global" => Self::Global,
            _ => Self::Workspace,
        }
    }
}

/// Lifecycle status of a memory inbox proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalStatus {
    Pending,
    Accepted,
    Discarded,
    Expired,
}

impl ProposalStatus {
    /// Canonical lowercase wire representation.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Accepted => "accepted",
            Self::Discarded => "discarded",
            Self::Expired => "expired",
        }
    }

    pub(crate) fn from_str(raw: &str) -> Self {
        match raw {
            "accepted" => Self::Accepted,
            "discarded" => Self::Discarded,
            "expired" => Self::Expired,
            _ => Self::Pending,
        }
    }
}

/// Input for submitting a new memory proposal into the inbox.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryProposalRequest {
    pub namespace: String,
    #[serde(default)]
    pub scope: MemoryScope,
    pub key: String,
    pub title: String,
    pub content: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub source_task_id: Option<String>,
    #[serde(default)]
    pub ttl_ms: Option<u64>,
    #[serde(default)]
    pub valid_from_ms: Option<u64>,
    #[serde(default)]
    pub valid_until_ms: Option<u64>,
    #[serde(default)]
    pub embedding: Option<Vec<f32>>,
}

/// Persisted inbox proposal awaiting review, acceptance, discard, or expiry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryProposal {
    pub proposal_id: String,
    pub namespace: String,
    pub scope: MemoryScope,
    pub key: String,
    pub title: String,
    pub content: String,
    pub tags: Vec<String>,
    pub source_task_id: Option<String>,
    pub status: ProposalStatus,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub valid_from_ms: u64,
    pub valid_until_ms: Option<u64>,
    pub embedding: Option<Vec<f32>>,
}

/// Durable versioned memory record with bi-temporal validity timestamps.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryRecord {
    pub memory_id: String,
    pub namespace: String,
    pub scope: MemoryScope,
    pub key: String,
    pub version: u32,
    pub title: String,
    pub content: String,
    pub content_hash: String,
    pub tags: Vec<String>,
    pub source_task_id: Option<String>,
    pub created_at_ms: u64,
    pub valid_from_ms: u64,
    pub valid_until_ms: Option<u64>,
    pub superseded_by: Option<String>,
    pub embedding: Option<Vec<f32>>,
}

/// Hybrid FTS5 BM25 + cosine vector query parameters.
#[derive(Debug, Clone, Default)]
pub struct MemorySearchQuery {
    pub namespace: Option<String>,
    pub text: String,
    pub query_embedding: Option<Vec<f32>>,
    pub as_of_ms: Option<u64>,
    pub limit: usize,
    pub vector_weight: f32,
}

impl MemorySearchQuery {
    /// Construct a lexical query with sensible defaults (`limit = 10`, `vector_weight = 0.4`).
    #[must_use]
    pub fn new(text: impl Into<String>) -> Self {
        Self {
            namespace: None,
            text: text.into(),
            query_embedding: None,
            as_of_ms: None,
            limit: 10,
            vector_weight: 0.4,
        }
    }
}

/// Ranked memory search result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemorySearchHit {
    pub record: MemoryRecord,
    pub bm25_score: f64,
    pub cosine_score: Option<f64>,
    pub hybrid_score: f64,
}

/// Episodic session output candidate passed to consolidation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionEntryInput {
    pub session_id: String,
    pub task_id: Option<String>,
    pub key: String,
    pub title: String,
    pub content: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub embedding: Option<Vec<f32>>,
}

/// Summary of a consolidation pass.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsolidationReport {
    pub processed: usize,
    pub created: usize,
    pub updated: usize,
    pub deduplicated: usize,
    pub rejected_secrets: usize,
    pub memory_ids: Vec<String>,
}

/// Input document for [`crate::knowledge::KnowledgeBase::ingest`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnowledgeDocumentInput {
    pub doc_id: String,
    pub namespace: String,
    pub title: String,
    pub content: String,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

/// Storage/serving mode selected by the 32 KiB boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KnowledgeMode {
    Inline,
    Chunked { chunk_count: usize },
}

/// Result of ingesting a document into [`crate::knowledge::KnowledgeBase`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestReport {
    pub doc_id: String,
    pub byte_len: usize,
    pub mode: KnowledgeMode,
}

/// Ranked passage returned for chunked documents or namespace search.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KnowledgeChunk {
    pub doc_id: String,
    pub chunk_index: usize,
    pub title: String,
    pub text: String,
    pub bm25_score: f64,
    pub cosine_score: Option<f64>,
    pub hybrid_score: f64,
}

/// Resolved context returned by [`crate::knowledge::KnowledgeBase::retrieve_context`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum KnowledgeContext {
    Inline { doc_id: String, title: String, content: String, byte_len: usize },
    Retrieved { doc_id: String, title: String, total_bytes: usize, passages: Vec<KnowledgeChunk> },
}

fn deserialize_opt_vec(raw: Option<String>) -> Option<Vec<f32>> {
    raw.and_then(|s| serde_json::from_str::<Vec<f32>>(&s).ok())
}

pub(crate) fn row_to_proposal(row: &rusqlite::Row<'_>) -> rusqlite::Result<MemoryProposal> {
    Ok(MemoryProposal {
        proposal_id: row.get(0)?,
        namespace: row.get(1)?,
        scope: MemoryScope::from_str(&row.get::<_, String>(2)?),
        key: row.get(3)?,
        title: row.get(4)?,
        content: row.get(5)?,
        tags: serde_json::from_str(&row.get::<_, String>(6)?).unwrap_or_default(),
        source_task_id: row.get(7)?,
        status: ProposalStatus::from_str(&row.get::<_, String>(8)?),
        created_at_ms: row.get::<_, i64>(9)? as u64,
        expires_at_ms: row.get::<_, i64>(10)? as u64,
        valid_from_ms: row.get::<_, i64>(11)? as u64,
        valid_until_ms: row.get::<_, Option<i64>>(12)?.map(|v| v as u64),
        embedding: deserialize_opt_vec(row.get(13)?),
    })
}

pub(crate) fn row_to_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<MemoryRecord> {
    Ok(MemoryRecord {
        memory_id: row.get(0)?,
        namespace: row.get(1)?,
        scope: MemoryScope::from_str(&row.get::<_, String>(2)?),
        key: row.get(3)?,
        version: row.get::<_, i64>(4)? as u32,
        title: row.get(5)?,
        content: row.get(6)?,
        content_hash: row.get(7)?,
        tags: serde_json::from_str(&row.get::<_, String>(8)?).unwrap_or_default(),
        source_task_id: row.get(9)?,
        created_at_ms: row.get::<_, i64>(10)? as u64,
        valid_from_ms: row.get::<_, i64>(11)? as u64,
        valid_until_ms: row.get::<_, Option<i64>>(12)?.map(|v| v as u64),
        superseded_by: row.get(13)?,
        embedding: deserialize_opt_vec(row.get(14)?),
    })
}
