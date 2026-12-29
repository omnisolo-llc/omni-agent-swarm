//! Vendor-neutral OAuth token file fingerprinting, symlink-safe inspection, and
//! bounded refresh-failure backoff caching.
//!
//! Raw token strings (`access_token`, `refresh_token`, `id_token`) are never
//! retained in structs or exposed through [`std::fmt::Debug`].

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::Path;
use std::time::UNIX_EPOCH;
use zeroize::{Zeroize, Zeroizing};

/// Recursively overwrite all string values inside a parsed JSON tree before drop
/// so raw OAuth tokens do not linger in freed heap buffers.
pub(crate) fn zeroize_json_value(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(s) => s.zeroize(),
        serde_json::Value::Array(items) => {
            for item in items {
                zeroize_json_value(item);
            }
        }
        serde_json::Value::Object(map) => {
            for v in map.values_mut() {
                zeroize_json_value(v);
            }
        }
        _ => {}
    }
}

/// Metadata fingerprint of an on-disk OAuth credential file used to detect
/// changes without re-reading or logging secret contents.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TokenFileFingerprint {
    /// File length in bytes.
    pub len: u64,
    /// Last modification time in milliseconds since Unix epoch.
    pub modified_ms: u64,
}

/// Compute a [`TokenFileFingerprint`] for `path`, refusing symlinks and
/// non-regular files to prevent symlink-following credential confusion.
pub fn token_file_fingerprint(path: &Path) -> io::Result<TokenFileFingerprint> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to read symlinked token file `{}`", path.display()),
        ));
    }
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("token path `{}` is not a regular file", path.display()),
        ));
    }
    let modified_ms = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0);
    Ok(TokenFileFingerprint { len: meta.len(), modified_ms })
}

/// Non-secret metadata extracted from an OAuth JSON credential file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthTokenMetadata {
    /// Account email or subject label, if present.
    pub account_hint: Option<String>,
    /// Access token expiry timestamp (ms since Unix epoch), if present.
    pub expires_at_ms: Option<u64>,
    /// Whether a non-empty access token field was present.
    pub has_access_token: bool,
    /// Whether a non-empty refresh token field was present.
    pub has_refresh_token: bool,
    /// Token scope string, if present.
    pub scope: Option<String>,
}

impl OAuthTokenMetadata {
    /// Return `true` if `expires_at_ms` is present and at or before `now_ms + skew_ms`.
    #[must_use]
    pub fn is_expired_at(&self, now_ms: u64, skew_ms: u64) -> bool {
        self.expires_at_ms.is_some_and(|exp| exp <= now_ms.saturating_add(skew_ms))
    }
}

/// Inspect a pre-parsed OAuth JSON [`serde_json::Value`] and return strictly
/// non-secret [`OAuthTokenMetadata`].
///
/// Supports top-level fields as well as nested `"token"`, `"tokens"`, or
/// `"claudeAiOauth"` credential containers, and normalizes `expiry`,
/// `expires_at`, `expiry_date`, `expires_at_ms`, `expiresAtMs`, `expiresAt`,
/// and `exp` across epoch s/ms/us/ns (numeric or string) and ISO-8601 UTC.
#[must_use]
pub fn inspect_oauth_token_value(value: &serde_json::Value) -> OAuthTokenMetadata {
    let root = value.as_object();
    let tok_obj = root
        .and_then(|map| {
            map.get("token")
                .or_else(|| map.get("tokens"))
                .or_else(|| map.get("claudeAiOauth"))
                .and_then(serde_json::Value::as_object)
        })
        .or(root);

    let get_non_empty = |keys: &[&str]| -> Option<String> {
        for k in keys {
            for container in [tok_obj, root].into_iter().flatten() {
                if let Some(s) = container.get(*k).and_then(|val| val.as_str()).map(str::trim) {
                    if !s.is_empty() {
                        return Some(s.to_owned());
                    }
                }
            }
        }
        None
    };

    let has_access_token = get_non_empty(&["access_token", "accessToken", "token"]).is_some();
    let has_refresh_token = get_non_empty(&["refresh_token", "refreshToken"]).is_some();
    let account_hint = get_non_empty(&["email", "account", "user", "sub"]);
    let scope = get_non_empty(&["scope"]);

    let expires_at_ms = ["expiry", "expires_at", "expiry_date", "expires_at_ms", "expiresAtMs", "expiresAt", "exp"]
        .into_iter()
        .find_map(|k| {
            for container in [tok_obj, root].into_iter().flatten() {
                if let Some(raw) = container.get(k) {
                    if let Some(ms) = crate::acp_frames::parse_json_timestamp_epoch_ms(Some(raw)) {
                        return Some(ms);
                    }
                }
            }
            None
        });

    OAuthTokenMetadata { account_hint, expires_at_ms, has_access_token, has_refresh_token, scope }
}

/// Inspect an OAuth JSON blob and return strictly non-secret [`OAuthTokenMetadata`].
///
/// Zeroizes all parsed string fields from the temporary JSON DOM before returning.
pub fn inspect_oauth_token_json(raw_json: &str) -> Result<OAuthTokenMetadata, serde_json::Error> {
    let mut v: serde_json::Value = serde_json::from_str(raw_json)?;
    let meta = inspect_oauth_token_value(&v);
    zeroize_json_value(&mut v);
    Ok(meta)
}

/// Symlink-safe bounded inspection of an on-disk OAuth JSON credential file.
///
/// Refuses symlinks and non-regular files, reads at most 1 MiB into a
/// [`Zeroizing`] buffer, zeroizes parsed JSON strings before drop, and discards
/// all raw token strings.
pub fn inspect_oauth_token_file(path: &Path) -> io::Result<OAuthTokenMetadata> {
    use std::io::Read;
    const MAX_OAUTH_FILE_BYTES: u64 = 1024 * 1024;
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("token path `{}` is not a regular file", path.display()),
        ));
    }
    if meta.len() > MAX_OAUTH_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("token file `{}` exceeds maximum bounded size", path.display()),
        ));
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0)));
    file.by_ref().take(MAX_OAUTH_FILE_BYTES + 1).read_to_end(&mut bytes)?;
    if (bytes.len() as u64) > MAX_OAUTH_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("token file `{}` exceeds maximum bounded size", path.display()),
        ));
    }
    let raw_vec = std::mem::take(&mut *bytes);
    let text = Zeroizing::new(String::from_utf8(raw_vec).map_err(|err| {
        let mut buf = err.into_bytes();
        buf.zeroize();
        io::Error::new(io::ErrorKind::InvalidData, "OAuth credential file is not valid UTF-8")
    })?);
    inspect_oauth_token_json(&text).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Cached OAuth token-refresh failure entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedRefreshFailure {
    /// Fingerprint of the file at the time refresh failed.
    pub fingerprint: TokenFileFingerprint,
    /// Redacted failure summary.
    pub reason: String,
    /// Timestamp when the failure was recorded (ms since Unix epoch).
    pub failed_at_ms: u64,
    /// Timestamp until which retries should be skipped (ms since Unix epoch).
    pub retry_after_ms: u64,
    /// Last-touched sequence for bounded LRU eviction.
    pub last_touch_seq: u64,
}

/// Bounded TTL + LRU cache that prevents hot-looping OAuth refresh calls against
/// permanently broken or revoked profile files while automatically invalidating
/// whenever the file's [`TokenFileFingerprint`] changes on disk.
#[derive(Clone, Debug)]
pub struct RefreshBackoffCache {
    max_entries: usize,
    default_ttl_ms: u64,
    seq: u64,
    entries: HashMap<String, CachedRefreshFailure>,
}

impl Default for RefreshBackoffCache {
    fn default() -> Self {
        Self::new(256, 300_000)
    }
}

impl RefreshBackoffCache {
    /// Create a bounded cache (`max_entries >= 1`) with `default_ttl_ms` backoff.
    #[must_use]
    pub fn new(max_entries: usize, default_ttl_ms: u64) -> Self {
        Self {
            max_entries: max_entries.max(1),
            default_ttl_ms: default_ttl_ms.max(1_000),
            seq: 0,
            entries: HashMap::new(),
        }
    }

    /// Check whether `profile_key` is currently backed off for `fingerprint` at `now_ms`.
    /// Automatically invalidates stale entries whose fingerprint or TTL expired.
    pub fn active_failure(
        &mut self,
        profile_key: &str,
        fingerprint: TokenFileFingerprint,
        now_ms: u64,
    ) -> Option<CachedRefreshFailure> {
        let valid =
            self.entries.get(profile_key).is_some_and(|e| e.fingerprint == fingerprint && now_ms < e.retry_after_ms);
        if !valid {
            self.entries.remove(profile_key);
            return None;
        }
        self.seq = self.seq.saturating_add(1);
        let seq = self.seq;
        let entry = self.entries.get_mut(profile_key)?;
        entry.last_touch_seq = seq;
        Some(entry.clone())
    }

    /// Record a refresh failure for `profile_key` with optional custom backoff.
    pub fn record_failure(
        &mut self,
        profile_key: impl Into<String>,
        fingerprint: TokenFileFingerprint,
        reason: impl Into<String>,
        now_ms: u64,
        ttl_override_ms: Option<u64>,
    ) {
        let key = profile_key.into();
        if !self.entries.contains_key(&key) && self.entries.len() >= self.max_entries {
            if let Some(oldest_key) = self.entries.iter().min_by_key(|(_, e)| e.last_touch_seq).map(|(k, _)| k.clone())
            {
                self.entries.remove(&oldest_key);
            }
        }
        self.seq = self.seq.saturating_add(1);
        let ttl = ttl_override_ms.unwrap_or(self.default_ttl_ms).max(1_000);
        self.entries.insert(
            key,
            CachedRefreshFailure {
                fingerprint,
                reason: reason.into(),
                failed_at_ms: now_ms,
                retry_after_ms: now_ms.saturating_add(ttl),
                last_touch_seq: self.seq,
            },
        );
    }

    /// Remove any cached failure for `profile_key` (e.g. after a successful refresh).
    pub fn clear(&mut self, profile_key: &str) {
        self.entries.remove(profile_key);
    }

    /// Remove all entries whose `retry_after_ms <= now_ms`.
    pub fn prune_expired(&mut self, now_ms: u64) {
        self.entries.retain(|_, entry| now_ms < entry.retry_after_ms);
    }

    /// Snapshot of currently cached entries (used by cross-app persistence).
    #[must_use]
    pub fn entries(&self) -> &HashMap<String, CachedRefreshFailure> {
        &self.entries
    }

    /// Merge persisted failure entries (keeping the newer `failed_at_ms` per key
    /// and enforcing `max_entries` LRU capacity).
    pub fn merge_entries<I>(&mut self, entries: I, now_ms: u64)
    where
        I: IntoIterator<Item = (String, CachedRefreshFailure)>,
    {
        self.prune_expired(now_ms);
        for (key, entry) in entries {
            if now_ms >= entry.retry_after_ms {
                continue;
            }
            let replace = match self.entries.get(&key) {
                None => true,
                Some(existing) => entry.failed_at_ms >= existing.failed_at_ms,
            };
            if replace {
                if !self.entries.contains_key(&key) && self.entries.len() >= self.max_entries {
                    if let Some(oldest_key) =
                        self.entries.iter().min_by_key(|(_, e)| e.last_touch_seq).map(|(k, _)| k.clone())
                    {
                        self.entries.remove(&oldest_key);
                    }
                }
                self.seq = self.seq.max(entry.last_touch_seq);
                self.entries.insert(key, entry);
            }
        }
    }

    /// Number of currently cached failure entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_rejects_symlinks_and_accepts_regular_files() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("oauth.json");
        fs::write(&file, r#"{"access_token":"canary-tok","expires_at":1764000000}"#).unwrap();
        let fp = token_file_fingerprint(&file).unwrap();
        assert!(fp.len > 0);

        #[cfg(unix)]
        {
            let link = dir.path().join("link.json");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            assert!(token_file_fingerprint(&link).is_err());
        }
    }

    #[test]
    fn inspect_never_exposes_raw_tokens_and_checks_expiry() {
        let meta = inspect_oauth_token_json(
            r#"{"email":"dev@example.test","access_token":"canary-secret-access","refresh_token":"canary-secret-refresh","expires_at":1764000100}"#,
        )
        .unwrap();
        assert_eq!(meta.account_hint.as_deref(), Some("dev@example.test"));
        assert!(meta.has_access_token);
        assert!(meta.has_refresh_token);
        assert!(!format!("{meta:?}").contains("canary-secret"));
        assert!(!serde_json::to_string(&meta).unwrap().contains("canary-secret"));
        assert!(meta.is_expired_at(1_764_000_050_000, 60_000));
        assert!(!meta.is_expired_at(1_764_000_000_000, 60_000));
    }

    #[test]
    fn inspect_supports_all_expiry_keys_units_iso_and_nested_containers() {
        let cases = [
            (r#"{"token":{"access_token":"canary-a","expiry":1764000100}}"#, 1_764_000_100_000),
            (r#"{"expires_at":"2025-11-24T16:01:40Z"}"#, 1_764_000_100_000),
            (r#"{"expiry_date":1764000100000}"#, 1_764_000_100_000),
            (r#"{"expires_at_ms":1764000100500}"#, 1_764_000_100_500),
            (r#"{"expiresAtMs":"1764000100000"}"#, 1_764_000_100_000),
            (r#"{"claudeAiOauth":{"accessToken":"canary-b","expiresAt":1764000100000000}}"#, 1_764_000_100_000),
            (r#"{"tokens":{"access_token":"canary-c","exp":1764000100000000000}}"#, 1_764_000_100_000),
        ];
        for (raw, expected_ms) in cases {
            let meta = inspect_oauth_token_json(raw).expect("valid oauth json");
            assert_eq!(meta.expires_at_ms, Some(expected_ms), "payload: {raw}");
            assert!(!format!("{meta:?}").contains("canary-"));
            assert!(!serde_json::to_string(&meta).unwrap().contains("canary-"));
        }
    }

    #[test]
    fn inspect_oauth_token_file_rejects_symlinks_and_reads_regular_files() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("oauth.json");
        fs::write(&file, r#"{"access_token":"canary-file-tok","expiry":"2025-11-24T16:01:40Z"}"#).unwrap();
        let meta = inspect_oauth_token_file(&file).unwrap();
        assert!(meta.has_access_token);
        assert_eq!(meta.expires_at_ms, Some(1_764_000_100_000));
        assert!(!format!("{meta:?}").contains("canary-file-tok"));

        #[cfg(unix)]
        {
            let link = dir.path().join("link.json");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            assert!(inspect_oauth_token_file(&link).is_err());
        }
    }

    #[test]
    fn backoff_cache_invalidates_on_fingerprint_change_and_evicts_lru() {
        let mut cache = RefreshBackoffCache::new(2, 60_000);
        let fp1 = TokenFileFingerprint { len: 100, modified_ms: 1_000 };
        let fp2 = TokenFileFingerprint { len: 101, modified_ms: 2_000 };
        cache.record_failure("p1", fp1, "invalid_grant", 10_000, None);
        cache.record_failure("p2", fp1, "invalid_grant", 10_500, None);
        // Touch p1 so p2 becomes LRU.
        assert!(cache.active_failure("p1", fp1, 20_000).is_some());
        cache.record_failure("p3", fp1, "revoked", 21_000, None);
        assert_eq!(cache.len(), 2);
        assert!(cache.active_failure("p2", fp1, 22_000).is_none());
        // Fingerprint change immediately invalidates p1.
        assert!(cache.active_failure("p1", fp2, 22_000).is_none());
        // Expiry invalidates p3.
        assert!(cache.active_failure("p3", fp1, 90_000).is_none());
    }
}
