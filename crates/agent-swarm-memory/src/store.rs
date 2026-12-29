//! Bi-temporal versioned memory store and inbox backed by bundled SQLite
//! (`rusqlite`) with FTS5 BM25 lexical search and cosine vector similarity.

use crate::search::{RECORD_COLS, search_records_locked};
use crate::secret_guard::SecretGuard;
use crate::types::{
    ConsolidationReport, DEFAULT_PROPOSAL_TTL_MS, MemoryProposal, MemoryProposalRequest, MemoryRecord, MemoryScope,
    MemorySearchHit, MemorySearchQuery, ProposalStatus, SessionEntryInput, row_to_proposal, row_to_record,
};
use agent_swarm_core::{Result, SwarmError};
use parking_lot::Mutex;
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use uuid::Uuid;

pub use crate::search::cosine_similarity;

const SCHEMA_SQL: &str = r#"
PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;
CREATE TABLE IF NOT EXISTS memory_proposals (
    proposal_id TEXT PRIMARY KEY, namespace TEXT NOT NULL, scope TEXT NOT NULL,
    key TEXT NOT NULL, title TEXT NOT NULL, content TEXT NOT NULL, tags_json TEXT NOT NULL,
    source_task_id TEXT, status TEXT NOT NULL, created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL, valid_from_ms INTEGER NOT NULL,
    valid_until_ms INTEGER, embedding_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_proposals_status_exp ON memory_proposals(status, expires_at_ms);
CREATE TABLE IF NOT EXISTS memory_records (
    memory_id TEXT PRIMARY KEY, namespace TEXT NOT NULL, scope TEXT NOT NULL,
    key TEXT NOT NULL, version INTEGER NOT NULL, title TEXT NOT NULL, content TEXT NOT NULL,
    content_hash TEXT NOT NULL, tags_json TEXT NOT NULL, source_task_id TEXT,
    created_at_ms INTEGER NOT NULL, valid_from_ms INTEGER NOT NULL,
    valid_until_ms INTEGER, superseded_by TEXT, embedding_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_records_ns_key_valid ON memory_records(namespace, key, valid_from_ms, valid_until_ms);
CREATE VIRTUAL TABLE IF NOT EXISTS memory_records_fts USING fts5(
    memory_id UNINDEXED, namespace UNINDEXED, key, title, content, tags, tokenize = 'porter unicode61'
);
"#;

const PROPOSAL_COLS: &str = "proposal_id, namespace, scope, key, title, content, tags_json, source_task_id, \
    status, created_at_ms, expires_at_ms, valid_from_ms, valid_until_ms, embedding_json";

fn sha256_hex(content: &str) -> String {
    hex::encode(Sha256::digest(content.as_bytes()))
}

fn map_sql_err(err: rusqlite::Error) -> SwarmError {
    SwarmError::Io(std::io::Error::other(format!("memory sqlite error: {err}")))
}

/// Thread-safe SQLite-backed bi-temporal memory store and inbox.
pub struct MemoryStore {
    conn: Mutex<Connection>,
    guard: SecretGuard,
}

impl std::fmt::Debug for MemoryStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryStore").finish_non_exhaustive()
    }
}

#[cfg(unix)]
fn enforce_file_mode_0600(path: &Path, allow_missing: bool) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).custom_flags(libc::O_NOFOLLOW);
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if allow_missing && err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(SwarmError::Io(err)),
    };
    if !file.metadata()?.is_file() {
        return Err(SwarmError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("SQLite path `{}` must be a regular non-symlink file", path.display()),
        )));
    }
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

/// Create/open a SQLite database file atomically with `0600` permissions on Unix
/// (refusing symlinks via `O_NOFOLLOW`) and propagate any permission errors on
/// the database file and its `-wal`/`-shm` sidecars.
pub(crate) fn open_sqlite_file_0600<T>(
    path: &Path,
    init: impl FnOnce(Connection) -> Result<T>,
    map_err: impl Fn(rusqlite::Error) -> SwarmError,
) -> Result<T> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        agent_swarm_sandbox::create_dir_mode_0700(parent)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        if !file.metadata()?.is_file() {
            return Err(SwarmError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("SQLite path `{}` must be a regular non-symlink file", path.display()),
            )));
        }
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        // Refuse pre-existing symlinked or non-regular sidecars BEFORE SQLite opens them.
        for suffix in ["-wal", "-shm"] {
            let mut sidecar = path.as_os_str().to_os_string();
            sidecar.push(suffix);
            enforce_file_mode_0600(Path::new(&sidecar), true)?;
        }
    }
    let out = init(Connection::open(path).map_err(map_err)?)?;
    #[cfg(unix)]
    {
        enforce_file_mode_0600(path, false)?;
        for suffix in ["-wal", "-shm"] {
            let mut sidecar = path.as_os_str().to_os_string();
            sidecar.push(suffix);
            enforce_file_mode_0600(Path::new(&sidecar), true)?;
        }
    }
    Ok(out)
}

impl MemoryStore {
    /// Open or create a persistent SQLite memory store at `path` (`0700`/`0600` on Unix).
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        open_sqlite_file_0600(path.as_ref(), |conn| Self::init(conn, SecretGuard::new()), map_sql_err)
    }

    /// Open an isolated in-memory SQLite memory store.
    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory().map_err(map_sql_err)?, SecretGuard::new())
    }

    /// Override the [`SecretGuard`] (e.g. to include exact runtime secrets).
    #[must_use]
    pub fn with_secret_guard(mut self, guard: SecretGuard) -> Self {
        self.guard = guard;
        self
    }

    /// Access the active [`SecretGuard`].
    #[must_use]
    pub fn secret_guard(&self) -> &SecretGuard {
        &self.guard
    }

    fn init(conn: Connection, guard: SecretGuard) -> Result<Self> {
        conn.execute_batch(SCHEMA_SQL).map_err(map_sql_err)?;
        Ok(Self { conn: Mutex::new(conn), guard })
    }

    fn validate_fields(&self, ns: &str, key: &str, title: &str, content: &str, tags: &[String]) -> Result<()> {
        if ns.trim().is_empty() || key.trim().is_empty() || content.trim().is_empty() {
            return Err(SwarmError::InvalidRequest("namespace, key, and content must not be empty".into()));
        }
        let mut fields: Vec<&str> = vec![ns, key, title, content];
        fields.extend(tags.iter().map(String::as_str));
        self.guard.reject_fields(&fields)
    }

    /// Submit a secret-scanned memory proposal into the inbox.
    pub fn propose_memory(&self, req: MemoryProposalRequest, now_ms: u64) -> Result<MemoryProposal> {
        self.validate_fields(&req.namespace, &req.key, &req.title, &req.content, &req.tags)?;
        let now_i64 = crate::search::ts_to_i64("now_ms", now_ms)?;
        let expires_at_ms = now_ms.saturating_add(req.ttl_ms.unwrap_or(DEFAULT_PROPOSAL_TTL_MS)).min(i64::MAX as u64);
        let valid_from_ms = req.valid_from_ms.unwrap_or(now_ms);
        let valid_from_i64 = crate::search::ts_to_i64("valid_from_ms", valid_from_ms)?;
        let valid_until_i64 = req
            .valid_until_ms
            .map(|v| {
                if v < valid_from_ms {
                    return Err(SwarmError::InvalidRequest("valid_until_ms must be >= valid_from_ms".into()));
                }
                crate::search::ts_to_i64("valid_until_ms", v)
            })
            .transpose()?;
        if let Some(ref emb) = req.embedding {
            crate::search::validate_embedding(emb)?;
        }
        let proposal_id = format!("prop_{}", Uuid::new_v4().simple());
        let tags_json = serde_json::to_string(&req.tags)?;
        let emb_json = req.embedding.as_ref().map(serde_json::to_string).transpose()?;

        self.conn
            .lock()
            .execute(
                "INSERT INTO memory_proposals VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
                params![
                    proposal_id,
                    req.namespace,
                    req.scope.as_str(),
                    req.key,
                    req.title,
                    req.content,
                    tags_json,
                    req.source_task_id,
                    ProposalStatus::Pending.as_str(),
                    now_i64,
                    expires_at_ms as i64,
                    valid_from_i64,
                    valid_until_i64,
                    emb_json,
                ],
            )
            .map_err(map_sql_err)?;

        Ok(MemoryProposal {
            proposal_id,
            namespace: req.namespace,
            scope: req.scope,
            key: req.key,
            title: req.title,
            content: req.content,
            tags: req.tags,
            source_task_id: req.source_task_id,
            status: ProposalStatus::Pending,
            created_at_ms: now_ms,
            expires_at_ms,
            valid_from_ms,
            valid_until_ms: req.valid_until_ms,
            embedding: req.embedding,
        })
    }

    /// List inbox proposals optionally filtered by namespace and status.
    pub fn list_proposals(
        &self,
        namespace: Option<&str>,
        status: Option<ProposalStatus>,
    ) -> Result<Vec<MemoryProposal>> {
        let conn = self.conn.lock();
        let sql = format!(
            "SELECT {PROPOSAL_COLS} FROM memory_proposals \
             WHERE (?1 IS NULL OR namespace = ?1) AND (?2 IS NULL OR status = ?2) ORDER BY created_at_ms DESC"
        );
        let mut stmt = conn.prepare(&sql).map_err(map_sql_err)?;
        let rows = stmt
            .query_map(params![namespace, status.map(ProposalStatus::as_str)], row_to_proposal)
            .map_err(map_sql_err)?;
        rows.collect::<std::result::Result<Vec<_>, _>>().map_err(map_sql_err)
    }

    /// Accept a pending, non-expired proposal and promote it to durable memory.
    pub fn accept_proposal(&self, proposal_id: &str, now_ms: u64) -> Result<MemoryRecord> {
        let _ = crate::search::ts_to_i64("now_ms", now_ms)?;
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(map_sql_err)?;
        let prop = tx
            .query_row(
                &format!("SELECT {PROPOSAL_COLS} FROM memory_proposals WHERE proposal_id = ?1"),
                params![proposal_id],
                row_to_proposal,
            )
            .optional()
            .map_err(map_sql_err)?
            .ok_or_else(|| SwarmError::InvalidRequest(format!("proposal not found: {proposal_id}")))?;

        if prop.status != ProposalStatus::Pending {
            return Err(SwarmError::InvalidRequest(format!("proposal `{proposal_id}` is not pending")));
        }
        if prop.expires_at_ms <= now_ms {
            tx.execute(
                "UPDATE memory_proposals SET status=?1 WHERE proposal_id=?2",
                params![ProposalStatus::Expired.as_str(), proposal_id],
            )
            .map_err(map_sql_err)?;
            tx.commit().map_err(map_sql_err)?;
            return Err(SwarmError::InvalidRequest(format!("proposal `{proposal_id}` has expired")));
        }
        self.validate_fields(&prop.namespace, &prop.key, &prop.title, &prop.content, &prop.tags)?;

        let (record, _) = upsert_record_tx(
            &tx,
            UpsertInput {
                namespace: &prop.namespace,
                scope: prop.scope,
                key: &prop.key,
                title: &prop.title,
                content: &prop.content,
                tags: &prop.tags,
                source_task_id: prop.source_task_id.as_deref(),
                now_ms,
                valid_from_ms: prop.valid_from_ms,
                valid_until_ms: prop.valid_until_ms,
                embedding: prop.embedding.as_ref(),
            },
        )?;
        tx.execute(
            "UPDATE memory_proposals SET status=?1 WHERE proposal_id=?2",
            params![ProposalStatus::Accepted.as_str(), proposal_id],
        )
        .map_err(map_sql_err)?;
        tx.commit().map_err(map_sql_err)?;
        Ok(record)
    }

    /// Discard a pending inbox proposal.
    pub fn discard_proposal(&self, proposal_id: &str) -> Result<bool> {
        let changed = self
            .conn
            .lock()
            .execute(
                "UPDATE memory_proposals SET status=?1 WHERE proposal_id=?2 AND status=?3",
                params![ProposalStatus::Discarded.as_str(), proposal_id, ProposalStatus::Pending.as_str()],
            )
            .map_err(map_sql_err)?;
        Ok(changed > 0)
    }

    /// Mark all pending proposals with `expires_at_ms <= now_ms` as expired.
    pub fn sweep_expired(&self, now_ms: u64) -> Result<usize> {
        let now_i64 = crate::search::ts_to_i64("now_ms", now_ms)?;
        self.conn
            .lock()
            .execute(
                "UPDATE memory_proposals SET status=?1 WHERE status=?2 AND expires_at_ms<=?3",
                params![ProposalStatus::Expired.as_str(), ProposalStatus::Pending.as_str(), now_i64],
            )
            .map_err(map_sql_err)
    }

    /// Deduplicate and merge episodic session entries into durable bi-temporal memory.
    pub fn consolidate_session_entries(
        &self,
        namespace: &str,
        scope: MemoryScope,
        entries: &[SessionEntryInput],
        now_ms: u64,
    ) -> Result<ConsolidationReport> {
        if namespace.trim().is_empty() {
            return Err(SwarmError::InvalidRequest("namespace must not be empty".into()));
        }
        let _ = crate::search::ts_to_i64("now_ms", now_ms)?;
        let mut report = ConsolidationReport { processed: entries.len(), ..ConsolidationReport::default() };
        let mut grouped: BTreeMap<String, Vec<&SessionEntryInput>> = BTreeMap::new();
        for entry in entries {
            if self.validate_fields(namespace, &entry.key, &entry.title, &entry.content, &entry.tags).is_err() {
                report.rejected_secrets += 1;
                continue;
            }
            if let Some(ref emb) = entry.embedding {
                crate::search::validate_embedding(emb)?;
            }
            grouped.entry(entry.key.clone()).or_default().push(entry);
        }

        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(map_sql_err)?;
        for (key, group) in grouped {
            let (mut hashes, mut lines, mut tags) = (Vec::new(), Vec::new(), Vec::new());
            let (mut title, mut source_task_id, mut embedding) = (String::new(), None, None);
            for item in group {
                let h = sha256_hex(item.content.trim());
                if hashes.contains(&h) {
                    report.deduplicated += 1;
                    continue;
                }
                hashes.push(h);
                if title.is_empty() {
                    title = item.title.clone();
                }
                source_task_id = source_task_id.or_else(|| item.task_id.clone());
                embedding = embedding.or_else(|| item.embedding.clone());
                for tag in &item.tags {
                    if !tags.contains(tag) {
                        tags.push(tag.clone());
                    }
                }
                lines.push(item.content.trim().to_owned());
            }
            if lines.is_empty() {
                continue;
            }
            let merged = lines.join("\n\n");
            if self.guard.reject_if_secret(&merged).is_err() {
                report.rejected_secrets += lines.len();
                continue;
            }
            let (rec, outcome) = upsert_record_tx(
                &tx,
                UpsertInput {
                    namespace,
                    scope,
                    key: &key,
                    title: &title,
                    content: &merged,
                    tags: &tags,
                    source_task_id: source_task_id.as_deref(),
                    now_ms,
                    valid_from_ms: now_ms,
                    valid_until_ms: None,
                    embedding: embedding.as_ref(),
                },
            )?;
            match outcome {
                UpsertOutcome::Created => report.created += 1,
                UpsertOutcome::Updated => report.updated += 1,
                UpsertOutcome::Deduplicated => report.deduplicated += 1,
            }
            report.memory_ids.push(rec.memory_id);
        }
        tx.commit().map_err(map_sql_err)?;
        Ok(report)
    }

    /// Fetch the active version of `(namespace, key)` at `as_of_ms` (or current head).
    pub fn get_active(&self, namespace: &str, key: &str, as_of_ms: Option<u64>) -> Result<Option<MemoryRecord>> {
        let ts = as_of_ms.map(|v| crate::search::ts_to_i64("as_of_ms", v)).transpose()?;
        let conn = self.conn.lock();
        let sql = match ts {
            Some(_) => format!(
                "SELECT {RECORD_COLS} FROM memory_records WHERE namespace=?1 AND key=?2 \
                 AND valid_from_ms<=?3 AND (valid_until_ms IS NULL OR valid_until_ms>?3) ORDER BY version DESC LIMIT 1"
            ),
            None => format!(
                "SELECT {RECORD_COLS} FROM memory_records WHERE namespace=?1 AND key=?2 \
                 AND valid_until_ms IS NULL ORDER BY version DESC LIMIT 1"
            ),
        };
        match ts {
            Some(v) => conn.query_row(&sql, params![namespace, key, v], row_to_record).optional().map_err(map_sql_err),
            None => conn.query_row(&sql, params![namespace, key], row_to_record).optional().map_err(map_sql_err),
        }
    }

    /// Return all bi-temporal versions of `(namespace, key)` in ascending order.
    pub fn history(&self, namespace: &str, key: &str) -> Result<Vec<MemoryRecord>> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(&format!(
                "SELECT {RECORD_COLS} FROM memory_records WHERE namespace=?1 AND key=?2 ORDER BY version ASC"
            ))
            .map_err(map_sql_err)?;
        let rows = stmt.query_map(params![namespace, key], row_to_record).map_err(map_sql_err)?;
        rows.collect::<std::result::Result<Vec<_>, _>>().map_err(map_sql_err)
    }

    /// Hybrid FTS5 BM25 + cosine vector similarity search with bi-temporal filtering.
    pub fn search(&self, query: &MemorySearchQuery) -> Result<Vec<MemorySearchHit>> {
        search_records_locked(&self.conn.lock(), query)
    }
}

struct UpsertInput<'a> {
    namespace: &'a str,
    scope: MemoryScope,
    key: &'a str,
    title: &'a str,
    content: &'a str,
    tags: &'a [String],
    source_task_id: Option<&'a str>,
    now_ms: u64,
    valid_from_ms: u64,
    valid_until_ms: Option<u64>,
    embedding: Option<&'a Vec<f32>>,
}

enum UpsertOutcome {
    Created,
    Updated,
    Deduplicated,
}

fn upsert_record_tx(tx: &rusqlite::Transaction<'_>, input: UpsertInput<'_>) -> Result<(MemoryRecord, UpsertOutcome)> {
    let valid_from_i64 = crate::search::ts_to_i64("valid_from_ms", input.valid_from_ms)?;
    if let Some(until) = input.valid_until_ms {
        let _ = crate::search::ts_to_i64("valid_until_ms", until)?;
        if until < input.valid_from_ms {
            return Err(SwarmError::InvalidRequest("valid_until_ms must be >= valid_from_ms".into()));
        }
    }
    if let Some(emb) = input.embedding {
        crate::search::validate_embedding(emb)?;
    }
    let content_hash = sha256_hex(input.content.trim());
    let existing = tx
        .query_row(
            &format!("SELECT {RECORD_COLS} FROM memory_records WHERE namespace=?1 AND key=?2 AND valid_until_ms IS NULL ORDER BY version DESC LIMIT 1"),
            params![input.namespace, input.key],
            row_to_record,
        )
        .optional()
        .map_err(map_sql_err)?;

    if let Some(prev) = existing {
        if prev.content_hash == content_hash && prev.title == input.title {
            return Ok((prev, UpsertOutcome::Deduplicated));
        }
        if input.valid_from_ms < prev.valid_from_ms {
            return Err(SwarmError::InvalidRequest(format!(
                "valid_from_ms ({}) must be >= previous version valid_from_ms ({})",
                input.valid_from_ms, prev.valid_from_ms
            )));
        }
        let memory_id = format!("mem_{}", Uuid::new_v4().simple());
        tx.execute(
            "UPDATE memory_records SET valid_until_ms=?1, superseded_by=?2 WHERE memory_id=?3",
            params![valid_from_i64, memory_id, prev.memory_id],
        )
        .map_err(map_sql_err)?;
        return Ok((
            insert_record_tx(tx, &memory_id, prev.version.saturating_add(1), &content_hash, input)?,
            UpsertOutcome::Updated,
        ));
    }
    let memory_id = format!("mem_{}", Uuid::new_v4().simple());
    Ok((insert_record_tx(tx, &memory_id, 1, &content_hash, input)?, UpsertOutcome::Created))
}

fn insert_record_tx(
    tx: &rusqlite::Transaction<'_>,
    memory_id: &str,
    version: u32,
    content_hash: &str,
    input: UpsertInput<'_>,
) -> Result<MemoryRecord> {
    let now_i64 = crate::search::ts_to_i64("now_ms", input.now_ms)?;
    let valid_from_i64 = crate::search::ts_to_i64("valid_from_ms", input.valid_from_ms)?;
    let valid_until_i64 = input.valid_until_ms.map(|v| crate::search::ts_to_i64("valid_until_ms", v)).transpose()?;
    let tags_json = serde_json::to_string(input.tags)?;
    let emb_json = input.embedding.map(serde_json::to_string).transpose()?;
    tx.execute(
        "INSERT INTO memory_records VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,NULL,?14)",
        params![
            memory_id,
            input.namespace,
            input.scope.as_str(),
            input.key,
            i64::from(version),
            input.title,
            input.content,
            content_hash,
            tags_json,
            input.source_task_id,
            now_i64,
            valid_from_i64,
            valid_until_i64,
            emb_json,
        ],
    )
    .map_err(map_sql_err)?;
    tx.execute(
        "INSERT INTO memory_records_fts (memory_id,namespace,key,title,content,tags) VALUES (?1,?2,?3,?4,?5,?6)",
        params![memory_id, input.namespace, input.key, input.title, input.content, input.tags.join(" ")],
    )
    .map_err(map_sql_err)?;
    Ok(MemoryRecord {
        memory_id: memory_id.to_owned(),
        namespace: input.namespace.to_owned(),
        scope: input.scope,
        key: input.key.to_owned(),
        version,
        title: input.title.to_owned(),
        content: input.content.to_owned(),
        content_hash: content_hash.to_owned(),
        tags: input.tags.to_vec(),
        source_task_id: input.source_task_id.map(ToOwned::to_owned),
        created_at_ms: input.now_ms,
        valid_from_ms: input.valid_from_ms,
        valid_until_ms: input.valid_until_ms,
        superseded_by: None,
        embedding: input.embedding.cloned(),
    })
}
