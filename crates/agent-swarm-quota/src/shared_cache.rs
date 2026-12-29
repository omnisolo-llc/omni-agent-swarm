//! Secret-free cross-app local XDG cache for [`AgentQuotaSnapshot`] and
//! [`RefreshBackoffCache`].
//!
//! Stores verified non-secret quota snapshots and OAuth refresh-failure backoff
//! records under `$XDG_CACHE_HOME/omnisolo/shared-cache/v1/agent-swarm/`
//! (falling back to `$HOME/.cache/omnisolo/shared-cache/v1/agent-swarm/`,
//! failing closed when neither is set — never falling back to `/tmp`).
//!
//! Every directory is enforced to mode `0700`, every cache file is written
//! atomically (`0600` temp file + `O_NOFOLLOW` + `rename`), every read refuses
//! symlinks and group/world-writable files, and snapshot entries are invalidated
//! deterministically by `(path, mtime, len)` source file fingerprints plus
//! bounded TTL and active window reset deadlines.

use crate::acp_frames::format_reset_in;
use crate::oauth_profiles::{CachedRefreshFailure, RefreshBackoffCache, TokenFileFingerprint};
use crate::readers::{
    AgentQuotaSnapshot, MAX_DIR_DEPTH, MAX_LOG_FILES_PER_AGENT, collect_recent_files_recursive,
    read_claude_quota_with_cached_json, read_codex_quota,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::UNIX_EPOCH;

const CACHE_SCHEMA_VERSION: u32 = 1;
const MAX_CACHE_FILE_BYTES: u64 = 256 * 1024;
const MAX_BACKOFF_ENTRIES_PERSISTED: usize = 512;
const MAX_REASON_CHARS: usize = 256;

/// Default maximum TTL (seconds) for cached local quota snapshots when no
/// earlier window reset deadline bounds validity.
pub const DEFAULT_SNAPSHOT_CACHE_TTL_SECS: u64 = 300;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Resolve the default XDG shared cache directory:
/// `$XDG_CACHE_HOME/omnisolo/shared-cache/v1/agent-swarm`, or
/// `$HOME/.cache/omnisolo/shared-cache/v1/agent-swarm` when `XDG_CACHE_HOME`
/// is unset.
///
/// Fails closed (`None`) when neither environment variable is set; never falls
/// back to world-writable `/tmp`.
#[must_use]
pub fn default_shared_cache_dir() -> Option<PathBuf> {
    resolve_shared_cache_dir(
        std::env::var_os("XDG_CACHE_HOME").as_deref(),
        std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).as_deref(),
    )
}

fn resolve_shared_cache_dir(xdg: Option<&std::ffi::OsStr>, home: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    if let Some(raw) = xdg
        && !raw.is_empty()
    {
        let base = PathBuf::from(raw);
        if !base.as_os_str().is_empty() {
            return Some(base.join("omnisolo").join("shared-cache").join("v1").join("agent-swarm"));
        }
    }
    if let Some(raw) = home
        && !raw.is_empty()
    {
        let base = PathBuf::from(raw);
        if !base.as_os_str().is_empty() {
            return Some(base.join(".cache").join("omnisolo").join("shared-cache").join("v1").join("agent-swarm"));
        }
    }
    None
}

/// Deterministic `(path, mtime, len)` fingerprint for a source file contributing
/// to a cached [`AgentQuotaSnapshot`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SourceFileFingerprint {
    /// Path string of the fingerprinted file.
    pub path: String,
    /// File length in bytes.
    pub len: u64,
    /// Modification time in milliseconds since Unix epoch.
    pub modified_ms: u64,
    /// Sub-second nanosecond component of the modification time so
    /// sub-millisecond same-length in-place overwrites invalidate immediately.
    #[serde(default)]
    pub modified_subsec_nanos: u32,
}

/// Compute a [`SourceFileFingerprint`] for `path` using `symlink_metadata`,
/// returning `None` for missing files, symlinks, non-regular files, or
/// world-writable files.
#[must_use]
pub fn source_file_fingerprint(path: &Path) -> Option<SourceFileFingerprint> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o002 != 0 {
            return None;
        }
    }
    let (modified_ms, modified_subsec_nanos) = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| (d.as_millis().min(u128::from(u64::MAX)) as u64, d.subsec_nanos()))
        .unwrap_or((0, 0));
    Some(SourceFileFingerprint {
        path: path.to_string_lossy().into_owned(),
        len: meta.len(),
        modified_ms,
        modified_subsec_nanos,
    })
}

/// Compute a deterministically sorted list of [`SourceFileFingerprint`] entries
/// for `paths` (ignoring missing/unsafe paths).
#[must_use]
pub fn compute_source_fingerprints<I, P>(paths: I) -> Vec<SourceFileFingerprint>
where
    I: IntoIterator<Item = P>,
    P: AsRef<Path>,
{
    let mut fps: Vec<SourceFileFingerprint> =
        paths.into_iter().filter_map(|p| source_file_fingerprint(p.as_ref())).collect();
    fps.sort();
    fps.dedup();
    fps
}

/// Collect `(path, mtime, len)` fingerprints for the candidate files read by
/// [`crate::read_claude_quota`] / [`crate::read_claude_quota_with_cached_json`]
/// without opening or reading any transcript JSONL content.
#[must_use]
pub fn claude_source_fingerprints(claude_home: &Path, cached_json_path: Option<&Path>) -> Vec<SourceFileFingerprint> {
    let mut candidates = vec![
        claude_home.join(".credentials.json"),
        claude_home.join("settings.json"),
        claude_home.join(".claude.json"),
    ];
    if let Some(extra) = cached_json_path {
        candidates.push(extra.to_path_buf());
    }
    let recent =
        collect_recent_files_recursive(&claude_home.join("projects"), "jsonl", MAX_DIR_DEPTH, MAX_LOG_FILES_PER_AGENT);
    for (_, path) in recent.into_iter().take(5) {
        candidates.push(path);
    }
    compute_source_fingerprints(candidates)
}

/// Collect `(path, mtime, len)` fingerprints for the candidate files read by
/// [`crate::read_codex_quota`] without opening or reading any session JSONL content.
#[must_use]
pub fn codex_source_fingerprints(codex_home: &Path) -> Vec<SourceFileFingerprint> {
    let mut candidates = vec![codex_home.join("config.toml"), codex_home.join("auth.json")];
    let recent =
        collect_recent_files_recursive(&codex_home.join("sessions"), "jsonl", MAX_DIR_DEPTH, MAX_LOG_FILES_PER_AGENT);
    for (_, path) in recent.into_iter().take(5) {
        candidates.push(path);
    }
    compute_source_fingerprints(candidates)
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct CachedQuotaEnvelope {
    schema_version: u32,
    cache_key: String,
    cached_at_epoch_secs: u64,
    valid_until_epoch_secs: u64,
    fingerprints: Vec<SourceFileFingerprint>,
    snapshot: Option<AgentQuotaSnapshot>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedBackoffStore {
    schema_version: u32,
    entries: BTreeMap<String, CachedRefreshFailure>,
}

fn sha256_hex(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Defense-in-depth secret-hygiene guard ensuring raw credentials can never be
/// persisted into the cross-app shared cache.
fn contains_secret_marker(text: &str) -> bool {
    const LITERAL_MARKERS: &[&str] = &[
        "sk-ant-",
        "sk-proj-",
        "sk-live-",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "-----BEGIN ",
        "\"access_token\"",
        "\"refresh_token\"",
        "\"accessToken\"",
        "\"refreshToken\"",
    ];
    if LITERAL_MARKERS.iter().any(|m| text.contains(m)) {
        return true;
    }
    let lower = text.to_ascii_lowercase();
    if lower.contains("bearer ") || lower.contains("oauth ") {
        return true;
    }
    // Check for AWS access key IDs (`AKIA`/`ASIA` + 16 uppercase alphanumerics) or JWTs (`eyJ...eyJ...`).
    for token in text.split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '-' | '.')) {
        if token.len() == 20
            && (token.starts_with("AKIA") || token.starts_with("ASIA"))
            && token.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            return true;
        }
        if token.starts_with("eyJ") {
            let mut parts = token.split('.');
            if let (Some(h), Some(p), Some(_)) = (parts.next(), parts.next(), parts.next())
                && h.len() >= 10
                && p.starts_with("eyJ")
                && p.len() >= 10
            {
                return true;
            }
        }
    }
    false
}

fn sanitize_reason(raw: &str) -> String {
    if contains_secret_marker(raw) {
        return "[redacted refresh error]".to_owned();
    }
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    cleaned.chars().take(MAX_REASON_CHARS).collect()
}

fn create_dir_0700_safe(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("cache directory `{}` is a symlink or non-directory", path.display()),
                ));
            }
        } else {
            fs::DirBuilder::new().recursive(true).mode(0o700).create(path)?;
        }
        let dir = OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW).open(path)?;
        dir.set_permissions(fs::Permissions::from_mode(0o700))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(path)
    }
}

fn read_safe_cache_bytes(path: &Path) -> Option<Vec<u8>> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = opts.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_CACHE_FILE_BYTES {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return None;
        }
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    Read::by_ref(&mut file).take(MAX_CACHE_FILE_BYTES + 1).read_to_end(&mut buf).ok()?;
    if (buf.len() as u64) > MAX_CACHE_FILE_BYTES {
        return None;
    }
    Some(buf)
}

fn atomic_write_0600(dir: &Path, target: &Path, payload: &[u8]) -> io::Result<()> {
    if (payload.len() as u64) > MAX_CACHE_FILE_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "cache payload exceeds maximum allowed size"));
    }
    create_dir_0700_safe(dir)?;
    if let Ok(meta) = fs::symlink_metadata(target)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to overwrite symlink or non-file cache target `{}`", target.display()),
        ));
    }
    let pid = std::process::id();
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut created = None;
    for _ in 0..32 {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = dir.join(format!(".tmp-{pid}-{seq}.json"));
        match opts.open(&candidate) {
            Ok(file) => {
                created = Some((candidate, file));
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    let (tmp, mut file) = created
        .ok_or_else(|| io::Error::new(io::ErrorKind::AlreadyExists, "exhausted unique cache temp file names"))?;

    let write_res = (|| -> io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(payload)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, target)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res
}

#[cfg(unix)]
struct AdvisoryFileLock {
    file: File,
}

#[cfg(unix)]
impl AdvisoryFileLock {
    fn acquire(lock_path: &Path) -> io::Result<Self> {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(lock_path)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "lock path is not a regular file"));
        }
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        use std::os::unix::io::AsRawFd;
        // SAFETY: `file.as_raw_fd()` is a valid open descriptor owned by `file`.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { file })
    }
}

#[cfg(unix)]
impl Drop for AdvisoryFileLock {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        // SAFETY: unlocks our valid owned file descriptor before close.
        let _ = unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

fn earliest_active_reset(snapshot: &AgentQuotaSnapshot) -> Option<u64> {
    snapshot
        .windows
        .iter()
        .chain(snapshot.groups.iter().flat_map(|g| g.windows.iter()))
        .filter(|w| !w.disabled)
        .filter_map(|w| w.reset_at_epoch_secs)
        .filter(|&ts| ts > 0)
        .min()
}

fn snapshot_has_expired_window(snapshot: &AgentQuotaSnapshot, now_epoch_secs: u64) -> bool {
    snapshot
        .windows
        .iter()
        .chain(snapshot.groups.iter().flat_map(|g| g.windows.iter()))
        .filter(|w| !w.disabled)
        .filter_map(|w| w.reset_at_epoch_secs)
        .any(|ts| ts > 0 && ts <= now_epoch_secs)
}

fn refresh_snapshot_countdowns(snapshot: &mut AgentQuotaSnapshot, now_epoch_secs: u64) {
    let primary_reset_epoch = snapshot
        .windows
        .iter()
        .filter(|w| !w.disabled)
        .filter_map(|w| w.reset_at_epoch_secs)
        .min()
        .or_else(|| snapshot.primary_reset_at_iso.as_deref().and_then(crate::frames::parse_iso8601_utc_epoch_secs));
    if let Some(reset_secs) = primary_reset_epoch {
        snapshot.primary_reset_in = format_reset_in(reset_secs, now_epoch_secs);
    }
    for group in &mut snapshot.groups {
        let group_reset = group
            .windows
            .iter()
            .filter(|w| !w.disabled)
            .filter_map(|w| w.reset_at_epoch_secs)
            .min()
            .or_else(|| group.reset_at_iso.as_deref().and_then(crate::frames::parse_iso8601_utc_epoch_secs));
        if let Some(reset_secs) = group_reset {
            group.reset_in = format_reset_in(reset_secs, now_epoch_secs);
        }
    }
}

/// Cross-app XDG local cache for parsed [`AgentQuotaSnapshot`]s and shared
/// [`RefreshBackoffCache`] state.
#[derive(Clone, Debug)]
pub struct SharedQuotaCache {
    root: PathBuf,
}

impl SharedQuotaCache {
    /// Open or initialize the shared cache at the default XDG directory
    /// (`$XDG_CACHE_HOME/omnisolo/shared-cache/v1/agent-swarm/`).
    pub fn open_default() -> io::Result<Self> {
        let root = default_shared_cache_dir().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "cannot resolve shared cache directory: neither XDG_CACHE_HOME nor HOME is set",
            )
        })?;
        Self::new(root)
    }

    /// Open or initialize the shared cache rooted at `root` (`0700` on Unix).
    pub fn new(root: impl Into<PathBuf>) -> io::Result<Self> {
        let root = root.into();
        create_dir_0700_safe(&root)?;
        create_dir_0700_safe(&root.join("snapshots"))?;
        create_dir_0700_safe(&root.join("backoff"))?;
        Ok(Self { root })
    }

    /// Root directory of this shared cache instance.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn snapshot_path(&self, cache_key: &str) -> PathBuf {
        self.root.join("snapshots").join(format!("{}.json", sha256_hex(cache_key)))
    }

    fn backoff_path(&self, namespace: &str) -> PathBuf {
        self.root.join("backoff").join(format!("{}.json", sha256_hex(namespace)))
    }

    #[cfg(unix)]
    fn backoff_lock_path(&self, namespace: &str) -> PathBuf {
        self.root.join("backoff").join(format!("{}.lock", sha256_hex(namespace)))
    }

    /// Look up a cached quota snapshot for `cache_key` matching
    /// `expected_fingerprints` at `now_epoch_secs`.
    ///
    /// Returns:
    /// - `Some(cached_option)` on a valid, fresh cache hit (with reset countdowns
    ///   recomputed for `now_epoch_secs`),
    /// - `None` on cache miss, fingerprint mismatch, expiry, corrupt JSON, or
    ///   unsafe file permissions/symlinks.
    #[must_use]
    pub fn load_snapshot(
        &self,
        cache_key: &str,
        expected_fingerprints: &[SourceFileFingerprint],
        now_epoch_secs: u64,
    ) -> Option<Option<AgentQuotaSnapshot>> {
        let raw = read_safe_cache_bytes(&self.snapshot_path(cache_key))?;
        let mut env: CachedQuotaEnvelope = serde_json::from_slice(&raw).ok()?;
        if env.schema_version != CACHE_SCHEMA_VERSION || env.cache_key != cache_key {
            return None;
        }
        if env.fingerprints != expected_fingerprints {
            return None;
        }
        if env.cached_at_epoch_secs > now_epoch_secs.saturating_add(60) || now_epoch_secs > env.valid_until_epoch_secs {
            return None;
        }
        if let Some(ref mut snap) = env.snapshot {
            if snapshot_has_expired_window(snap, now_epoch_secs) {
                return None;
            }
            refresh_snapshot_countdowns(snap, now_epoch_secs);
        }
        Some(env.snapshot)
    }

    /// Persist a secret-free [`AgentQuotaSnapshot`] envelope atomically (`0600`).
    pub fn store_snapshot(
        &self,
        cache_key: &str,
        mut fingerprints: Vec<SourceFileFingerprint>,
        snapshot: Option<AgentQuotaSnapshot>,
        now_epoch_secs: u64,
        ttl_secs: u64,
    ) -> io::Result<()> {
        fingerprints.sort();
        fingerprints.dedup();
        let ttl = ttl_secs.max(1);
        let mut valid_until = now_epoch_secs.saturating_add(ttl);
        if let Some(ref snap) = snapshot
            && let Some(earliest_reset) = earliest_active_reset(snap)
        {
            valid_until = valid_until.min(earliest_reset.saturating_sub(1));
        }
        let env = CachedQuotaEnvelope {
            schema_version: CACHE_SCHEMA_VERSION,
            cache_key: cache_key.to_owned(),
            cached_at_epoch_secs: now_epoch_secs,
            valid_until_epoch_secs: valid_until,
            fingerprints,
            snapshot,
        };
        let encoded = serde_json::to_string(&env)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("serialize quota cache: {e}")))?;
        if contains_secret_marker(&encoded) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "refusing to persist quota cache entry containing secret-like marker",
            ));
        }
        let dir = self.root.join("snapshots");
        let target = self.snapshot_path(cache_key);
        atomic_write_0600(&dir, &target, encoded.as_bytes())
    }

    /// Return a cached [`AgentQuotaSnapshot`] when fresh and matching
    /// `fingerprints`, or compute via `compute`, store atomically, and return it.
    pub fn get_or_compute_snapshot<F>(
        &self,
        cache_key: &str,
        mut fingerprints: Vec<SourceFileFingerprint>,
        now_epoch_secs: u64,
        ttl_secs: u64,
        compute: F,
    ) -> Option<AgentQuotaSnapshot>
    where
        F: FnOnce() -> Option<AgentQuotaSnapshot>,
    {
        fingerprints.sort();
        fingerprints.dedup();
        if let Some(hit) = self.load_snapshot(cache_key, &fingerprints, now_epoch_secs) {
            return hit;
        }
        let computed = compute();
        let _ = self.store_snapshot(cache_key, fingerprints, computed.clone(), now_epoch_secs, ttl_secs);
        computed
    }

    /// Cached wrapper around [`crate::read_claude_quota`] invalidated by
    /// `(path, mtime, len)` fingerprints of Claude config/credential/transcript files.
    #[must_use]
    pub fn read_claude_quota_cached(&self, claude_home: &Path, now_epoch_secs: u64) -> Option<AgentQuotaSnapshot> {
        self.read_claude_quota_cached_with_json(claude_home, None, now_epoch_secs)
    }

    /// Cached wrapper around [`crate::read_claude_quota_with_cached_json`].
    #[must_use]
    pub fn read_claude_quota_cached_with_json(
        &self,
        claude_home: &Path,
        cached_json_path: Option<&Path>,
        now_epoch_secs: u64,
    ) -> Option<AgentQuotaSnapshot> {
        let key = match cached_json_path {
            Some(extra) => format!("claude:{}|{}", claude_home.to_string_lossy(), extra.to_string_lossy()),
            None => format!("claude:{}", claude_home.to_string_lossy()),
        };
        let fps = claude_source_fingerprints(claude_home, cached_json_path);
        self.get_or_compute_snapshot(&key, fps, now_epoch_secs, DEFAULT_SNAPSHOT_CACHE_TTL_SECS, || {
            read_claude_quota_with_cached_json(claude_home, cached_json_path, now_epoch_secs)
        })
    }

    /// Cached wrapper around [`crate::read_codex_quota`] invalidated by
    /// `(path, mtime, len)` fingerprints of Codex config/auth/session files.
    #[must_use]
    pub fn read_codex_quota_cached(&self, codex_home: &Path, now_epoch_secs: u64) -> Option<AgentQuotaSnapshot> {
        let key = format!("codex:{}", codex_home.to_string_lossy());
        let fps = codex_source_fingerprints(codex_home);
        self.get_or_compute_snapshot(&key, fps, now_epoch_secs, DEFAULT_SNAPSHOT_CACHE_TTL_SECS, || {
            read_codex_quota(codex_home, now_epoch_secs)
        })
    }

    fn read_backoff_store_unlocked(&self, namespace: &str) -> PersistedBackoffStore {
        let path = self.backoff_path(namespace);
        let Some(raw) = read_safe_cache_bytes(&path) else {
            return PersistedBackoffStore { schema_version: CACHE_SCHEMA_VERSION, entries: BTreeMap::new() };
        };
        match serde_json::from_slice::<PersistedBackoffStore>(&raw) {
            Ok(store) if store.schema_version == CACHE_SCHEMA_VERSION => store,
            _ => PersistedBackoffStore { schema_version: CACHE_SCHEMA_VERSION, entries: BTreeMap::new() },
        }
    }

    fn write_backoff_store_unlocked(&self, namespace: &str, store: &PersistedBackoffStore) -> io::Result<()> {
        let encoded = serde_json::to_string(store)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("serialize backoff cache: {e}")))?;
        if contains_secret_marker(&encoded) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "refusing to persist backoff cache entry containing secret-like marker",
            ));
        }
        let dir = self.root.join("backoff");
        let target = self.backoff_path(namespace);
        atomic_write_0600(&dir, &target, encoded.as_bytes())
    }

    /// Load a shared [`RefreshBackoffCache`] for `namespace`, pruning expired
    /// entries at `now_ms`.
    #[must_use]
    pub fn load_refresh_backoff(
        &self,
        namespace: &str,
        max_entries: usize,
        default_ttl_ms: u64,
        now_ms: u64,
    ) -> RefreshBackoffCache {
        let mut cache = RefreshBackoffCache::new(max_entries, default_ttl_ms);
        let store = self.read_backoff_store_unlocked(namespace);
        cache.merge_entries(store.entries, now_ms);
        cache
    }

    /// Merge and atomically persist `cache` into the shared cross-app backoff
    /// store for `namespace`.
    pub fn save_refresh_backoff(&self, namespace: &str, cache: &RefreshBackoffCache, now_ms: u64) -> io::Result<()> {
        create_dir_0700_safe(&self.root.join("backoff"))?;
        #[cfg(unix)]
        let _lock = AdvisoryFileLock::acquire(&self.backoff_lock_path(namespace))?;

        let mut merged = self.load_refresh_backoff(namespace, MAX_BACKOFF_ENTRIES_PERSISTED, 300_000, now_ms);
        let sanitized = cache.entries().iter().map(|(k, v)| {
            let mut copy = v.clone();
            copy.reason = sanitize_reason(&copy.reason);
            (k.clone(), copy)
        });
        merged.merge_entries(sanitized, now_ms);
        let entries: BTreeMap<String, CachedRefreshFailure> = merged.entries().clone().into_iter().collect();
        self.write_backoff_store_unlocked(
            namespace,
            &PersistedBackoffStore { schema_version: CACHE_SCHEMA_VERSION, entries },
        )
    }

    /// Check whether `profile_key` has an active refresh backoff across processes
    /// matching `fingerprint` at `now_ms`.
    #[must_use]
    pub fn active_refresh_failure(
        &self,
        namespace: &str,
        profile_key: &str,
        fingerprint: TokenFileFingerprint,
        now_ms: u64,
    ) -> Option<CachedRefreshFailure> {
        let mut cache = self.load_refresh_backoff(namespace, MAX_BACKOFF_ENTRIES_PERSISTED, 300_000, now_ms);
        cache.active_failure(profile_key, fingerprint, now_ms)
    }

    /// Record a refresh failure for `profile_key` under cross-process locking so
    /// other local apps skip redundant OAuth refresh stampedes until either
    /// `fingerprint` changes on disk or backoff TTL expires.
    pub fn record_refresh_failure(
        &self,
        namespace: &str,
        profile_key: &str,
        fingerprint: TokenFileFingerprint,
        reason: &str,
        now_ms: u64,
        ttl_override_ms: Option<u64>,
    ) -> io::Result<()> {
        create_dir_0700_safe(&self.root.join("backoff"))?;
        #[cfg(unix)]
        let _lock = AdvisoryFileLock::acquire(&self.backoff_lock_path(namespace))?;

        let mut cache = self.load_refresh_backoff(namespace, MAX_BACKOFF_ENTRIES_PERSISTED, 300_000, now_ms);
        cache.record_failure(profile_key, fingerprint, sanitize_reason(reason), now_ms, ttl_override_ms);
        let entries: BTreeMap<String, CachedRefreshFailure> = cache.entries().clone().into_iter().collect();
        self.write_backoff_store_unlocked(
            namespace,
            &PersistedBackoffStore { schema_version: CACHE_SCHEMA_VERSION, entries },
        )
    }

    /// Clear any persisted refresh failure for `profile_key` (e.g. after a
    /// successful OAuth refresh).
    pub fn clear_refresh_failure(&self, namespace: &str, profile_key: &str, now_ms: u64) -> io::Result<()> {
        create_dir_0700_safe(&self.root.join("backoff"))?;
        #[cfg(unix)]
        let _lock = AdvisoryFileLock::acquire(&self.backoff_lock_path(namespace))?;

        let mut cache = self.load_refresh_backoff(namespace, MAX_BACKOFF_ENTRIES_PERSISTED, 300_000, now_ms);
        cache.clear(profile_key);
        let entries: BTreeMap<String, CachedRefreshFailure> = cache.entries().clone().into_iter().collect();
        self.write_backoff_store_unlocked(
            namespace,
            &PersistedBackoffStore { schema_version: CACHE_SCHEMA_VERSION, entries },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::readers::{AgentQuotaDisposition, CodingAgentKind};
    use std::ffi::OsStr;
    use std::sync::atomic::AtomicUsize;

    const NOW: u64 = 1_760_680_000;

    #[test]
    fn xdg_dir_resolution_prefers_xdg_then_home_and_fails_closed() {
        assert_eq!(
            resolve_shared_cache_dir(Some(OsStr::new("/var/cache/custom")), Some(OsStr::new("/home/agent"))),
            Some(PathBuf::from("/var/cache/custom/omnisolo/shared-cache/v1/agent-swarm"))
        );
        assert_eq!(
            resolve_shared_cache_dir(None, Some(OsStr::new("/home/agent"))),
            Some(PathBuf::from("/home/agent/.cache/omnisolo/shared-cache/v1/agent-swarm"))
        );
        assert_eq!(resolve_shared_cache_dir(Some(OsStr::new("")), None), None);
        assert_eq!(resolve_shared_cache_dir(None, None), None);
    }

    #[test]
    fn snapshot_cache_shares_across_instances_updates_countdown_and_invalidates_on_change() {
        let dir = tempfile::tempdir().unwrap();
        let cache_root = dir.path().join("xdg-cache");
        let codex_home = dir.path().join(".codex");
        let sessions = codex_home.join("sessions");
        fs::create_dir_all(&sessions).unwrap();
        fs::write(codex_home.join("config.toml"), "model = \"gpt-5.4\"\n").unwrap();

        let reset_5h = NOW + 7_200; // 2h 0m from NOW
        let rollout = sessions.join("rollout-1.jsonl");
        fs::write(
            &rollout,
            format!(
                "{{\"type\":\"event_msg\",\"payload\":{{\"rate_limits\":{{\"primary\":{{\"used_percent\":25.0,\"resets_at\":{reset_5h},\"window_minutes\":300}}}}}}}}\n"
            ),
        )
        .unwrap();

        // Process A populates the shared cache.
        let cache_a = SharedQuotaCache::new(&cache_root).unwrap();
        let snap_a = cache_a.read_codex_quota_cached(&codex_home, NOW).expect("codex snapshot");
        assert_eq!(snap_a.remaining_quota_pct, Some(75.0));
        assert_eq!(snap_a.primary_reset_in.as_deref(), Some("Refreshes in 2h 0m"));

        // Process B reads from the shared cache 60s later without recomputing; countdown refreshes!
        let cache_b = SharedQuotaCache::new(&cache_root).unwrap();
        let compute_calls = AtomicUsize::new(0);
        let key = format!("codex:{}", codex_home.to_string_lossy());
        let fps = codex_source_fingerprints(&codex_home);
        let snap_b = cache_b
            .get_or_compute_snapshot(&key, fps.clone(), NOW + 60, DEFAULT_SNAPSHOT_CACHE_TTL_SECS, || {
                compute_calls.fetch_add(1, Ordering::SeqCst);
                None
            })
            .expect("cached hit");
        assert_eq!(compute_calls.load(Ordering::SeqCst), 0, "second app must hit shared cache without recomputing");
        assert_eq!(snap_b.remaining_quota_pct, Some(75.0));
        assert_eq!(snap_b.primary_reset_in.as_deref(), Some("Refreshes in 1h 59m"));

        // Crossing reset_at_epoch_secs invalidates the cached snapshot automatically.
        assert!(cache_b.load_snapshot(&key, &fps, reset_5h).is_none());

        // Appending a new event changes file length -> fingerprint changes -> cache invalidates immediately.
        fs::write(
            &rollout,
            format!(
                "{{\"type\":\"event_msg\",\"payload\":{{\"rate_limits\":{{\"primary\":{{\"used_percent\":80.0,\"resets_at\":{reset_5h},\"window_minutes\":300}}}}}}}}\n\
                 {{\"type\":\"event_msg\",\"payload\":{{\"rate_limits\":{{\"primary\":{{\"used_percent\":85.0,\"resets_at\":{reset_5h},\"window_minutes\":300}}}}}}}}\n"
            ),
        )
        .unwrap();
        let snap_after = cache_b.read_codex_quota_cached(&codex_home, NOW + 65).expect("recomputed");
        assert_eq!(snap_after.remaining_quota_pct, Some(15.0));
    }

    #[test]
    fn backoff_cache_merges_across_processes_and_invalidates_on_fingerprint_or_ttl() {
        let dir = tempfile::tempdir().unwrap();
        let cache_root = dir.path().join("shared");
        let app_a = SharedQuotaCache::new(&cache_root).unwrap();
        let app_b = SharedQuotaCache::new(&cache_root).unwrap();

        let fp1 = TokenFileFingerprint { len: 120, modified_ms: 10_000 };
        let fp2 = TokenFileFingerprint { len: 128, modified_ms: 20_000 };

        app_a.record_refresh_failure("oauth", "claude:acct1", fp1, "invalid_grant", 100_000, Some(60_000)).unwrap();
        app_b.record_refresh_failure("oauth", "codex:acct2", fp1, "revoked", 101_000, Some(60_000)).unwrap();

        // Both entries are preserved without clobbering across independent cache instances.
        let hit1 = app_b.active_refresh_failure("oauth", "claude:acct1", fp1, 120_000).expect("acct1 backed off");
        assert_eq!(hit1.reason, "invalid_grant");
        let hit2 = app_a.active_refresh_failure("oauth", "codex:acct2", fp1, 120_000).expect("acct2 backed off");
        assert_eq!(hit2.reason, "revoked");

        // Fingerprint change invalidates immediately.
        assert!(app_a.active_refresh_failure("oauth", "claude:acct1", fp2, 120_000).is_none());
        // TTL expiry invalidates.
        assert!(app_a.active_refresh_failure("oauth", "claude:acct1", fp1, 170_000).is_none());
        // Explicit clear removes the entry for all processes.
        app_a.clear_refresh_failure("oauth", "codex:acct2", 125_000).unwrap();
        assert!(app_b.active_refresh_failure("oauth", "codex:acct2", fp1, 125_000).is_none());
    }

    #[test]
    fn shared_cache_enforces_0700_0600_no_symlinks_and_secret_free_writes() {
        let dir = tempfile::tempdir().unwrap();
        let cache_root = dir.path().join("secure-cache");
        let cache = SharedQuotaCache::new(&cache_root).unwrap();

        // Secret-bearing snapshot detail must be refused on write.
        let leaky = AgentQuotaSnapshot {
            agent: CodingAgentKind::Claude,
            plan_name: Some("Claude".into()),
            disposition: AgentQuotaDisposition::Unavailable,
            remaining_quota_pct: None,
            primary_reset_at_iso: None,
            primary_reset_in: None,
            groups: Vec::new(),
            windows: Vec::new(),
            detail: Some("sk-ant-canary0123456789abcdefghij".into()),
        };
        assert!(cache.store_snapshot("leaky", Vec::new(), Some(leaky), NOW, 60).is_err());

        // Secret-bearing backoff reason is sanitized before persisting.
        let fp = TokenFileFingerprint { len: 42, modified_ms: 1 };
        cache
            .record_refresh_failure("oauth", "p1", fp, "failed with Bearer canary-secret-token-012345", 10_000, None)
            .unwrap();
        let stored_fail = cache.active_refresh_failure("oauth", "p1", fp, 11_000).unwrap();
        assert!(!stored_fail.reason.contains("canary-secret"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&cache_root).unwrap().permissions().mode() & 0o777, 0o700);
            let backoff_file = cache.backoff_path("oauth");
            assert_eq!(fs::metadata(&backoff_file).unwrap().permissions().mode() & 0o777, 0o600);

            // Non-0600 (group/other accessible or writable) cache file must be rejected on read.
            fs::set_permissions(&backoff_file, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(cache.active_refresh_failure("oauth", "p1", fp, 11_000).is_none());
            fs::set_permissions(&backoff_file, fs::Permissions::from_mode(0o660)).unwrap();
            assert!(cache.active_refresh_failure("oauth", "p1", fp, 11_000).is_none());

            // Symlinked snapshot target must be rejected on both read and write.
            let decoy = dir.path().join("decoy.json");
            fs::write(&decoy, b"{}").unwrap();
            let target = cache.snapshot_path("sym-key");
            std::os::unix::fs::symlink(&decoy, &target).unwrap();
            assert!(cache.load_snapshot("sym-key", &[], NOW).is_none());
            assert!(cache.store_snapshot("sym-key", Vec::new(), None, NOW, 60).is_err());
        }
    }

    #[test]
    fn sub_millisecond_mtime_change_invalidates_snapshot_and_concurrent_flock_preserves_all_entries() {
        let dir = tempfile::tempdir().unwrap();
        let cache = SharedQuotaCache::new(dir.path().join("concurrent-cache")).unwrap();

        // Sub-millisecond nanosecond fingerprint change with identical len & modified_ms must miss cache.
        let fp_a = SourceFileFingerprint {
            path: "rollout.jsonl".into(),
            len: 512,
            modified_ms: 1_760_680_000_123,
            modified_subsec_nanos: 123_000_100,
        };
        let fp_b = SourceFileFingerprint {
            path: "rollout.jsonl".into(),
            len: 512,
            modified_ms: 1_760_680_000_123,
            modified_subsec_nanos: 123_000_900,
        };
        cache.store_snapshot("subms-key", vec![fp_a.clone()], None, NOW, 120).unwrap();
        assert!(cache.load_snapshot("subms-key", &[fp_a], NOW).is_some());
        assert!(
            cache.load_snapshot("subms-key", &[fp_b], NOW).is_none(),
            "sub-millisecond mtime change with identical length must invalidate cached snapshot"
        );

        // Concurrent flock writers across 4 independent threads must preserve all 32 entries without lost updates.
        let root = cache.root().to_path_buf();
        let fp = TokenFileFingerprint { len: 99, modified_ms: 5_000 };
        std::thread::scope(|s| {
            for t in 0..4usize {
                let root_cloned = root.clone();
                s.spawn(move || {
                    let local_cache = SharedQuotaCache::new(&root_cloned).unwrap();
                    for i in 0..8usize {
                        let key = format!("worker-{t}:acct-{i}");
                        local_cache
                            .record_refresh_failure("race-ns", &key, fp, "rate_limited", 200_000, Some(60_000))
                            .unwrap();
                    }
                });
            }
        });

        for t in 0..4usize {
            for i in 0..8usize {
                let key = format!("worker-{t}:acct-{i}");
                assert!(
                    cache.active_refresh_failure("race-ns", &key, fp, 210_000).is_some(),
                    "concurrent flock write lost entry `{key}`"
                );
            }
        }
    }

    #[test]
    fn disabled_past_window_does_not_invalidate_cached_snapshot() {
        use crate::readers::AgentQuotaWindow;

        let dir = tempfile::tempdir().unwrap();
        let cache = SharedQuotaCache::new(dir.path().join("disabled-window-cache")).unwrap();
        let snap = AgentQuotaSnapshot {
            agent: CodingAgentKind::Claude,
            plan_name: Some("Claude Max".into()),
            disposition: AgentQuotaDisposition::Available,
            remaining_quota_pct: Some(80.0),
            primary_reset_at_iso: None,
            primary_reset_in: None,
            groups: Vec::new(),
            windows: vec![
                AgentQuotaWindow {
                    label: "disabled-past".into(),
                    remaining_pct: Some(0.0),
                    used_pct: Some(100.0),
                    reset_at_epoch_secs: Some(NOW - 3_600),
                    reset_at_iso: None,
                    window_minutes: Some(300),
                    disabled: true,
                },
                AgentQuotaWindow {
                    label: "5h".into(),
                    remaining_pct: Some(80.0),
                    used_pct: Some(20.0),
                    reset_at_epoch_secs: Some(NOW + 3_600),
                    reset_at_iso: None,
                    window_minutes: Some(300),
                    disabled: false,
                },
            ],
            detail: None,
        };
        cache.store_snapshot("disabled-win", Vec::new(), Some(snap), NOW, 300).unwrap();
        let hit = cache
            .load_snapshot("disabled-win", &[], NOW + 60)
            .expect("snapshot with disabled past window must still hit cache")
            .expect("some snapshot");
        assert_eq!(hit.remaining_quota_pct, Some(80.0));
        assert_eq!(hit.primary_reset_in.as_deref(), Some("Refreshes in 59m"));
    }
}
