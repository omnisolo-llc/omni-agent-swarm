//! Durable, atomic `0600` JSON session checkpoint store with optimistic
//! compare-and-swap (`storage_generation`), per-session file locking, and
//! pure fork-lineage planning helpers.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use uuid::Uuid;

/// Maximum permitted length of a checkpoint session identifier.
pub const MAX_SESSION_ID_LEN: usize = 128;

/// Maximum fork depth permitted when planning session forks.
pub const DEFAULT_MAX_LINEAGE_DEPTH: u32 = 32;

/// Lifecycle state persisted inside a [`SessionCheckpoint`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckpointState {
    Running,
    Completed,
    Failed,
    Interrupted,
    Paused,
}

/// Durable checkpoint describing an agent session's restart and fork metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionCheckpoint {
    /// Stable session identifier (validated by [`validate_session_id`]).
    pub session_id: String,
    /// Harness / backend identifier (e.g. `"codex"`, `"claude_code"`, `"acp_v1"`).
    pub harness_id: String,
    /// Executable path or command name used to spawn the session.
    pub command: String,
    /// Command-line arguments.
    #[serde(default)]
    pub args: Vec<String>,
    /// Working directory where the session ran.
    pub working_dir: String,
    /// Initial prompt that started the session (caller should redact secrets first).
    #[serde(default)]
    pub initial_prompt: Option<String>,
    /// Number of automatic retries performed so far.
    #[serde(default)]
    pub current_retry_count: u32,
    /// Current lifecycle status.
    pub status: CheckpointState,
    /// Process exit code if terminated.
    #[serde(default)]
    pub exit_code: Option<i32>,
    /// Redacted summary of the last error, if any.
    #[serde(default)]
    pub last_error_summary: Option<String>,
    /// Creation timestamp (seconds since Unix epoch).
    pub created_at_epoch: u64,
    /// Last update timestamp (seconds since Unix epoch).
    pub updated_at_epoch: u64,
    /// Optimistic compare-and-swap generation token updated on every save.
    #[serde(default)]
    pub storage_generation: Option<String>,
    /// Immediate parent session id when created via fork.
    #[serde(default)]
    pub parent_session_id: Option<String>,
    /// Fork depth (`0` for root sessions).
    #[serde(default)]
    pub lineage_depth: u32,
    /// Fork timestamp (seconds since Unix epoch), if forked.
    #[serde(default)]
    pub forked_at_epoch: Option<u64>,
    /// Associated git worktree path, if isolated.
    #[serde(default)]
    pub worktree_path: Option<String>,
    /// Arbitrary caller metadata (e.g. tenant, tags, model id).
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

/// Errors produced by [`SessionCheckpointStore`] and fork planners.
#[derive(Debug, Error)]
pub enum CheckpointError {
    /// Session id failed validation (empty, too long, path traversal, or illegal chars).
    #[error("invalid session id `{0}`")]
    InvalidSessionId(String),
    /// Optimistic compare-and-swap mismatch.
    #[error("storage generation mismatch for session `{session_id}`: expected {expected:?}, actual {actual:?}")]
    GenerationMismatch { session_id: String, expected: Option<String>, actual: Option<String> },
    /// Per-session lock could not be acquired within timeout.
    #[error("timed out acquiring checkpoint lock for session `{0}`")]
    LockTimeout(String),
    /// Fork lineage validation error.
    #[error("invalid fork lineage: {0}")]
    InvalidLineage(String),
    /// Filesystem I/O error.
    #[error("checkpoint I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON serialization/deserialization error.
    #[error("checkpoint JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Validate a session identifier to prevent path traversal or filesystem injection.
///
/// Permits ASCII alphanumerics, `-`, `_`, and `.` (never leading `.` or `..`).
pub fn validate_session_id(session_id: &str) -> Result<(), CheckpointError> {
    if session_id.is_empty()
        || session_id.len() > MAX_SESSION_ID_LEN
        || session_id.starts_with('.')
        || session_id.contains("..")
    {
        return Err(CheckpointError::InvalidSessionId(session_id.to_owned()));
    }
    if !session_id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) {
        return Err(CheckpointError::InvalidSessionId(session_id.to_owned()));
    }
    Ok(())
}

struct SessionLockGuard {
    _file: fs::File,
}

/// Durable file-backed store for [`SessionCheckpoint`]s.
///
/// Every file is written atomically via a temporary sibling file with `0600`
/// permissions (on Unix) before `rename`, and concurrent updates to the same
/// session id are serialized with an OS advisory lock on a persistent `.lock`
/// file descriptor (never unlinked while active, so stale-lock unlink races
/// cannot occur and locks release automatically on process exit).
#[derive(Clone, Debug)]
pub struct SessionCheckpointStore {
    root: PathBuf,
    lock_timeout: Duration,
    sync_on_write: bool,
}

impl SessionCheckpointStore {
    /// Open or create a checkpoint store under `root` (`0700` on Unix).
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, CheckpointError> {
        let root = root.into();
        fs::create_dir_all(&root)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&root, fs::Permissions::from_mode(0o700));
        }
        Ok(Self { root, lock_timeout: Duration::from_secs(5), sync_on_write: true })
    }

    /// Control whether atomic writes call `fsync` (`sync_all`) before renaming.
    ///
    /// Defaults to `true` for durable stores; ephemeral temp stores deleted on
    /// drop may disable `fsync` to avoid host-wide journal stalls.
    #[must_use]
    pub const fn with_sync_on_write(mut self, sync_on_write: bool) -> Self {
        self.sync_on_write = sync_on_write;
        self
    }

    /// Root directory of the store.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn checkpoint_path(&self, session_id: &str) -> Result<PathBuf, CheckpointError> {
        validate_session_id(session_id)?;
        Ok(self.root.join(format!("{session_id}.json")))
    }

    fn acquire_lock(&self, session_id: &str) -> Result<SessionLockGuard, CheckpointError> {
        validate_session_id(session_id)?;
        let lock_path = self.root.join(format!("{session_id}.lock"));
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&lock_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        }
        let deadline = std::time::Instant::now().checked_add(self.lock_timeout);
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(SessionLockGuard { _file: file }),
                Err(fs::TryLockError::WouldBlock) => {
                    if deadline.is_some_and(|d| std::time::Instant::now() >= d) {
                        return Err(CheckpointError::LockTimeout(session_id.to_owned()));
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(fs::TryLockError::Error(e)) => return Err(CheckpointError::Io(e)),
            }
        }
    }

    fn read_unlocked(&self, path: &Path) -> Result<Option<SessionCheckpoint>, CheckpointError> {
        match fs::read(path) {
            Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(CheckpointError::Io(e)),
        }
    }

    fn write_atomic_unlocked(&self, path: &Path, cp: &SessionCheckpoint) -> Result<(), CheckpointError> {
        let tmp_name = format!(".{}.{}.tmp", cp.session_id, Uuid::new_v4());
        let tmp_path = self.root.join(tmp_name);
        let bytes = serde_json::to_vec_pretty(cp)?;
        let write_result = (|| -> std::io::Result<()> {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp_path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
            file.write_all(&bytes)?;
            if self.sync_on_write {
                file.sync_all()?;
            }
            drop(file);
            fs::rename(&tmp_path, path)?;
            Ok(())
        })();
        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(CheckpointError::Io(err));
        }
        Ok(())
    }

    /// Load a checkpoint by session id.
    pub fn load(&self, session_id: &str) -> Result<Option<SessionCheckpoint>, CheckpointError> {
        let path = self.checkpoint_path(session_id)?;
        self.read_unlocked(&path)
    }

    /// Unconditionally save a checkpoint, minting a fresh `storage_generation`.
    pub fn save(&self, checkpoint: &mut SessionCheckpoint) -> Result<String, CheckpointError> {
        let path = self.checkpoint_path(&checkpoint.session_id)?;
        let _lock = self.acquire_lock(&checkpoint.session_id)?;
        let next_gen = Uuid::new_v4().to_string();
        checkpoint.storage_generation = Some(next_gen.clone());
        self.write_atomic_unlocked(&path, checkpoint)?;
        Ok(next_gen)
    }

    /// Optimistic compare-and-swap save: succeeds only if the on-disk
    /// `storage_generation` matches `expected_generation`. Passing `None`
    /// requires that **no** checkpoint file exists yet (even an existing file
    /// whose `storage_generation` is `None` is rejected).
    pub fn compare_and_save(
        &self,
        checkpoint: &mut SessionCheckpoint,
        expected_generation: Option<&str>,
    ) -> Result<String, CheckpointError> {
        let path = self.checkpoint_path(&checkpoint.session_id)?;
        let _lock = self.acquire_lock(&checkpoint.session_id)?;
        let existing = self.read_unlocked(&path)?;
        let matches = match (&existing, expected_generation) {
            (None, None) => true,
            (Some(cp), Some(exp)) => cp.storage_generation.as_deref() == Some(exp),
            (Some(_), None) | (None, Some(_)) => false,
        };
        if !matches {
            return Err(CheckpointError::GenerationMismatch {
                session_id: checkpoint.session_id.clone(),
                expected: expected_generation.map(ToOwned::to_owned),
                actual: existing.and_then(|c| c.storage_generation),
            });
        }
        let next_gen = Uuid::new_v4().to_string();
        checkpoint.storage_generation = Some(next_gen.clone());
        self.write_atomic_unlocked(&path, checkpoint)?;
        Ok(next_gen)
    }

    /// Locked read-modify-write helper.
    pub fn mutate<F>(&self, session_id: &str, f: F) -> Result<Option<SessionCheckpoint>, CheckpointError>
    where
        F: FnOnce(&mut SessionCheckpoint),
    {
        let path = self.checkpoint_path(session_id)?;
        let _lock = self.acquire_lock(session_id)?;
        let Some(mut cp) = self.read_unlocked(&path)? else {
            return Ok(None);
        };
        f(&mut cp);
        cp.storage_generation = Some(Uuid::new_v4().to_string());
        self.write_atomic_unlocked(&path, &cp)?;
        Ok(Some(cp))
    }

    /// Delete a checkpoint if present. Returns `true` when a file was removed.
    pub fn delete(&self, session_id: &str) -> Result<bool, CheckpointError> {
        let path = self.checkpoint_path(session_id)?;
        let _lock = self.acquire_lock(session_id)?;
        match fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(CheckpointError::Io(e)),
        }
    }

    /// List all valid checkpoints in the store, sorted by `session_id`.
    pub fn list_all(&self) -> Result<Vec<SessionCheckpoint>, CheckpointError> {
        let mut items = Vec::new();
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.starts_with('.') || !name.ends_with(".json") {
                continue;
            }
            if let Ok(bytes) = fs::read(&path) {
                if let Ok(cp) = serde_json::from_slice::<SessionCheckpoint>(&bytes) {
                    items.push(cp);
                }
            }
        }
        items.sort_by(|a, b| a.session_id.cmp(&b.session_id));
        Ok(items)
    }
}

/// Options governing [`plan_fork_checkpoint`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForkOptions {
    /// Explicit child session id (`None` generates a UUIDv4).
    pub child_session_id: Option<String>,
    /// Optional replacement working directory (e.g. a newly provisioned worktree).
    pub child_working_dir: Option<String>,
    /// Optional worktree path recorded on the child checkpoint.
    pub child_worktree_path: Option<String>,
    /// Maximum allowed fork depth (0 uses [`DEFAULT_MAX_LINEAGE_DEPTH`]).
    pub max_lineage_depth: u32,
}

impl Default for ForkOptions {
    fn default() -> Self {
        Self {
            child_session_id: None,
            child_working_dir: None,
            child_worktree_path: None,
            max_lineage_depth: DEFAULT_MAX_LINEAGE_DEPTH,
        }
    }
}

/// Output of [`plan_fork_checkpoint`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForkPlan {
    /// Parent session identifier.
    pub parent_session_id: String,
    /// Prepared child checkpoint ready to be persisted via [`SessionCheckpointStore::compare_and_save`].
    pub child: SessionCheckpoint,
}

fn now_epoch_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

/// Plan a child [`SessionCheckpoint`] forked from `parent` at `now_epoch`
/// (defaults to wall-clock epoch seconds when `None`).
pub fn plan_fork_checkpoint(
    parent: &SessionCheckpoint,
    options: &ForkOptions,
    now_epoch: Option<u64>,
) -> Result<ForkPlan, CheckpointError> {
    validate_session_id(&parent.session_id)?;
    let max_depth = if options.max_lineage_depth == 0 { DEFAULT_MAX_LINEAGE_DEPTH } else { options.max_lineage_depth };
    let next_depth = parent
        .lineage_depth
        .checked_add(1)
        .ok_or_else(|| CheckpointError::InvalidLineage("lineage depth overflow".into()))?;
    if next_depth > max_depth {
        return Err(CheckpointError::InvalidLineage(format!("fork depth {next_depth} exceeds maximum {max_depth}")));
    }
    let child_id = match options.child_session_id {
        Some(ref id) => {
            validate_session_id(id)?;
            if id == &parent.session_id {
                return Err(CheckpointError::InvalidLineage(
                    "child session id must differ from parent session id".into(),
                ));
            }
            id.clone()
        }
        None => format!("fork-{}", Uuid::new_v4()),
    };
    let ts = now_epoch.unwrap_or_else(now_epoch_secs);
    let mut child = parent.clone();
    child.session_id = child_id;
    child.status = CheckpointState::Running;
    child.current_retry_count = 0;
    child.exit_code = None;
    child.last_error_summary = None;
    child.created_at_epoch = ts;
    child.updated_at_epoch = ts;
    child.storage_generation = None;
    child.parent_session_id = Some(parent.session_id.clone());
    child.lineage_depth = next_depth;
    child.forked_at_epoch = Some(ts);
    if let Some(ref wd) = options.child_working_dir {
        child.working_dir = wd.clone();
    }
    if let Some(ref wt) = options.child_worktree_path {
        child.worktree_path = Some(wt.clone());
    }
    Ok(ForkPlan { parent_session_id: parent.session_id.clone(), child })
}

/// Trace session ancestry from `session_id` back to its root, guarding against cycles.
#[must_use]
pub fn trace_ancestry(session_id: &str, checkpoints: &[SessionCheckpoint]) -> Vec<String> {
    let by_id: BTreeMap<&str, &SessionCheckpoint> = checkpoints.iter().map(|c| (c.session_id.as_str(), c)).collect();
    let mut visited = HashSet::new();
    let mut chain = Vec::new();
    let mut cursor = Some(session_id);
    while let Some(id) = cursor {
        if !visited.insert(id) {
            break;
        }
        chain.push(id.to_owned());
        cursor = by_id.get(id).and_then(|c| c.parent_session_id.as_deref());
    }
    chain
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_checkpoint(id: &str) -> SessionCheckpoint {
        SessionCheckpoint {
            session_id: id.into(),
            harness_id: "codex".into(),
            command: "codex".into(),
            args: vec!["--json".into()],
            working_dir: "/tmp/work".into(),
            initial_prompt: Some("fix tests".into()),
            current_retry_count: 0,
            status: CheckpointState::Running,
            exit_code: None,
            last_error_summary: None,
            created_at_epoch: 1_760_000_000,
            updated_at_epoch: 1_760_000_000,
            storage_generation: None,
            parent_session_id: None,
            lineage_depth: 0,
            forked_at_epoch: None,
            worktree_path: None,
            metadata: BTreeMap::new(),
        }
    }

    #[test]
    fn rejects_invalid_session_ids() {
        for bad in ["", "../escape", "a/b", ".hidden", "has space", "a\\b"] {
            assert!(validate_session_id(bad).is_err(), "{bad}");
        }
        assert!(validate_session_id("sess_01-abc.2").is_ok());
    }

    #[test]
    fn atomic_cas_save_mutate_and_fork_lineage() {
        let dir = tempfile::tempdir().unwrap();
        let store = SessionCheckpointStore::new(dir.path().join("checkpoints")).unwrap();
        let mut parent = sample_checkpoint("sess-root");
        let g1 = store.compare_and_save(&mut parent, None).unwrap();

        // Stale CAS fails.
        assert!(matches!(
            store.compare_and_save(&mut parent, Some("wrong-gen")),
            Err(CheckpointError::GenerationMismatch { .. })
        ));

        parent.status = CheckpointState::Completed;
        let g2 = store.compare_and_save(&mut parent, Some(&g1)).unwrap();
        assert_ne!(g1, g2);

        let updated = store
            .mutate("sess-root", |cp| {
                cp.current_retry_count = 2;
            })
            .unwrap()
            .unwrap();
        assert_eq!(updated.current_retry_count, 2);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(store.root().join("sess-root.json")).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let plan = plan_fork_checkpoint(
            &updated,
            &ForkOptions {
                child_session_id: Some("sess-child".into()),
                child_working_dir: Some("/tmp/wt-child".into()),
                child_worktree_path: Some("/tmp/wt-child".into()),
                max_lineage_depth: 4,
            },
            Some(1_760_000_123),
        )
        .unwrap();
        let mut child = plan.child;
        store.compare_and_save(&mut child, None).unwrap();

        let all = store.list_all().unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(trace_ancestry("sess-child", &all), vec!["sess-child", "sess-root"]);

        assert!(store.delete("sess-child").unwrap());
        assert!(!store.delete("sess-child").unwrap());
    }
}
