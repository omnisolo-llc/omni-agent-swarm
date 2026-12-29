//! POSIX process-group cleanup, symlink-safe path containment, `0700`/`0600`
//! filesystem helpers, UTF-8 safe truncation, and host allowlist helpers.

use parking_lot::Mutex;
use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io;
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::LazyLock;

/// Maximum symlink expansions permitted when resolving a path (matches Linux `SYMLOOP_MAX`).
const MAX_SYMLINK_HOPS: usize = 40;

/// Send `signal` to an entire POSIX process group (`killpg`).
///
/// Refuses invalid `pgid <= 1` so callers can never accidentally signal their
/// own process group (`0`), all processes (`-1`), or PID 1 (`1`).
#[cfg(unix)]
pub fn signal_process_group(pgid: i32, signal: i32) -> io::Result<()> {
    if pgid <= 1 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "pgid must be > 1"));
    }
    // SAFETY: `pgid > 1` targets a specific non-init process group via POSIX `killpg`.
    let rc = unsafe { libc::killpg(pgid, signal) };
    if rc == 0 {
        Ok(())
    } else {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) { Ok(()) } else { Err(err) }
    }
}

/// Non-Unix fallback (no-op).
#[cfg(not(unix))]
pub fn signal_process_group(_pgid: i32, _signal: i32) -> io::Result<()> {
    Ok(())
}

/// Non-blocking reap of exited child processes in process group `pgid` via
/// `waitpid(-pgid, _, WNOHANG)`. Returns the count of reaped children.
///
/// Refuses `pgid <= 1` so callers can never wait on arbitrary children (`-1`)
/// or PID 1's process group.
#[cfg(unix)]
pub fn reap_process_group_zombies(pgid: i32) -> usize {
    if pgid <= 1 {
        return 0;
    }
    let mut reaped = 0usize;
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: `pgid > 1`, non-blocking `WNOHANG` wait on our process group children.
        let pid = unsafe { libc::waitpid(-pgid, &mut status, libc::WNOHANG) };
        if pid > 0 {
            reaped += 1;
        } else {
            break;
        }
    }
    reaped
}

/// Non-Unix fallback (returns `0`).
#[cfg(not(unix))]
pub fn reap_process_group_zombies(_pgid: i32) -> usize {
    0
}

/// Return `true` when the current process is PID 1 or a Linux child subreaper
/// (`PR_GET_CHILD_SUBREAPER`).
#[must_use]
pub fn is_pid1_or_subreaper() -> bool {
    if std::process::id() == 1 {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        let mut subreaper: libc::c_int = 0;
        // SAFETY: `PR_GET_CHILD_SUBREAPER` writes a single `c_int` to `&mut subreaper`.
        let rc = unsafe { libc::prctl(libc::PR_GET_CHILD_SUBREAPER, &mut subreaper, 0, 0, 0) };
        rc == 0 && subreaper != 0
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

static TRACKED_CHILD_PIDS: LazyLock<Mutex<HashSet<u32>>> = LazyLock::new(|| Mutex::new(HashSet::new()));

/// RAII registration of a spawned child PID owned by a `tokio::process::Child`.
///
/// Unregistered only after `wait` completes (via [`TrackedChildGuard::disarm`])
/// or on drop so [`reap_orphan_zombies`] never steals exit statuses of live
/// tracked child handles.
#[derive(Debug)]
pub struct TrackedChildGuard(Option<u32>);

impl TrackedChildGuard {
    /// Register a spawned child PID while its `Child` handle is still live.
    #[must_use]
    pub fn new(pid: Option<u32>) -> Self {
        let valid = pid.filter(|&p| p > 1);
        if let Some(p) = valid {
            TRACKED_CHILD_PIDS.lock().insert(p);
        }
        Self(valid)
    }

    /// Unregister the child PID after the caller has awaited or abandoned `Child`.
    pub fn disarm(&mut self) {
        if let Some(p) = self.0.take() {
            TRACKED_CHILD_PIDS.lock().remove(&p);
        }
    }
}

impl Drop for TrackedChildGuard {
    fn drop(&mut self) {
        self.disarm();
    }
}

/// Snapshot of currently tracked live child PIDs.
#[must_use]
pub fn tracked_child_pids() -> Vec<u32> {
    TRACKED_CHILD_PIDS.lock().iter().copied().collect()
}

#[cfg(target_os = "linux")]
fn read_proc_zombie_stat(pid: u32) -> Option<(char, u32, u64)> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = stat.rfind(')')?;
    let rest = stat.get(rparen + 2..)?;
    let mut fields = rest.split_ascii_whitespace();
    let state = fields.next()?.chars().next()?;
    let ppid = fields.next()?.parse::<u32>().ok()?;
    // Field 22 in `/proc/<pid>/stat` is `starttime` (index 19 after `(comm)`).
    let start_time = fields.nth(17)?.parse::<u64>().ok()?;
    Some((state, ppid, start_time))
}

/// Read the Linux `/proc/<pid>/stat` start-time ticks for PID-reuse verification.
#[cfg(target_os = "linux")]
pub(crate) fn read_proc_start_time(pid: u32) -> Option<u64> {
    read_proc_zombie_stat(pid).map(|(_, _, st)| st)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn read_proc_start_time(_pid: u32) -> Option<u64> {
    None
}

/// Reap zombie child processes reparented to PID 1 / a subreaper without
/// racing tracked `tokio::process::Child` handles.
///
/// On Linux, collects exited (`Z`) direct children `(pid, start_time)` from
/// `/proc/<pid>/stat`, snapshots [`TRACKED_CHILD_PIDS`] after scanning so
/// concurrently spawned children cannot race, re-verifies `(pid, start_time)`
/// before reaping, and skips any PID in `exclude_pids` or `TRACKED_CHILD_PIDS`.
#[cfg(target_os = "linux")]
pub fn reap_orphan_zombies(exclude_pids: &[u32]) -> usize {
    let my_pid = std::process::id();
    let Ok(entries) = fs::read_dir("/proc") else {
        return 0;
    };
    let mut candidates: Vec<(u32, u64)> = Vec::new();
    for entry in entries.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if pid <= 1 || exclude_pids.contains(&pid) {
            continue;
        }
        if let Some((state, ppid, start_time)) = read_proc_zombie_stat(pid) {
            if state == 'Z' && ppid == my_pid {
                candidates.push((pid, start_time));
            }
        }
    }
    if candidates.is_empty() {
        return 0;
    }
    // Snapshot live tracked child PIDs AFTER scanning `/proc` so any child spawned
    // during the scan is already present and cannot have its status stolen.
    let tracked_after = TRACKED_CHILD_PIDS.lock().clone();
    let mut reaped = 0usize;
    for (pid, expected_start_time) in candidates {
        if exclude_pids.contains(&pid) || tracked_after.contains(&pid) {
            continue;
        }
        let Some((state, ppid, start_time)) = read_proc_zombie_stat(pid) else {
            continue;
        };
        if state != 'Z'
            || ppid != my_pid
            || start_time != expected_start_time
            || TRACKED_CHILD_PIDS.lock().contains(&pid)
        {
            continue;
        }
        let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
            continue;
        };
        let mut status: libc::c_int = 0;
        // SAFETY: `raw_pid > 1` is an untracked zombie child verified by `(pid, start_time)`; non-blocking `WNOHANG`.
        let waited = unsafe { libc::waitpid(raw_pid, &mut status, libc::WNOHANG) };
        if waited > 0 {
            reaped += 1;
        }
    }
    reaped
}

/// Non-Linux Unix fallback: returns `0` rather than blindly reaping the whole
/// process group so tracked `Child` handles never lose exit status.
#[cfg(all(unix, not(target_os = "linux")))]
pub fn reap_orphan_zombies(_exclude_pids: &[u32]) -> usize {
    0
}

/// Non-Unix fallback (returns `0`).
#[cfg(not(unix))]
pub fn reap_orphan_zombies(_exclude_pids: &[u32]) -> usize {
    0
}

enum PathPart {
    Root,
    Prefix(OsString),
    Parent,
    Normal(OsString),
}

fn push_components_rev(path: &Path, stack: &mut Vec<PathPart>) {
    for comp in path.components().rev() {
        match comp {
            Component::RootDir => stack.push(PathPart::Root),
            Component::Prefix(p) => stack.push(PathPart::Prefix(p.as_os_str().to_os_string())),
            Component::CurDir => {}
            Component::ParentDir => stack.push(PathPart::Parent),
            Component::Normal(seg) => stack.push(PathPart::Normal(seg.to_os_string())),
        }
    }
}

/// Iteratively resolve `path` component-by-component, expanding every symlink
/// encountered via `symlink_metadata` + `read_link` (including dangling
/// symlinks and symlinks followed by nonexistent components and `..`), and
/// failing closed on symlink loops (> [`MAX_SYMLINK_HOPS`]).
pub fn resolve_path_strict(path: &Path) -> io::Result<PathBuf> {
    let mut stack = Vec::new();
    push_components_rev(path, &mut stack);
    let mut resolved = PathBuf::new();
    let mut hops = 0usize;

    while let Some(part) = stack.pop() {
        match part {
            PathPart::Root => {
                resolved.push(std::path::MAIN_SEPARATOR_STR);
            }
            PathPart::Prefix(p) => {
                resolved.push(p);
            }
            PathPart::Parent => {
                if resolved.as_os_str().is_empty()
                    || matches!(resolved.components().next_back(), Some(Component::ParentDir))
                {
                    resolved.push("..");
                } else {
                    resolved.pop();
                }
            }
            PathPart::Normal(seg) => {
                let next = resolved.join(&seg);
                match fs::symlink_metadata(&next) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        hops += 1;
                        if hops > MAX_SYMLINK_HOPS {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                format!("too many symlink hops while resolving `{}`", path.display()),
                            ));
                        }
                        let target = fs::read_link(&next)?;
                        if target.is_absolute() {
                            resolved.clear();
                        }
                        push_components_rev(&target, &mut stack);
                    }
                    Ok(_) => {
                        resolved = next;
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound || e.kind() == io::ErrorKind::NotADirectory => {
                        resolved = next;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
    }
    Ok(resolved)
}

/// Resolve `path` as completely as possible even if its trailing components do
/// not yet exist: expands every symlink (including dangling symlinks) component
/// by component. On resolution error, returns `path` unchanged rather than
/// lexically collapsing `..` across an unresolved symlink.
#[must_use]
pub fn resolve_path_best_effort(path: &Path) -> PathBuf {
    resolve_path_strict(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Resolve `candidate` under `base` and fail closed if the resolved path
/// escapes `base` (including via existing or dangling symlinks, `nonexistent/..`
/// traversal, or symlink loops).
pub fn safe_resolve_under(base: &Path, candidate: &Path) -> io::Result<PathBuf> {
    let base_canon = fs::canonicalize(base)?;
    let joined = if candidate.is_absolute() { candidate.to_path_buf() } else { base_canon.join(candidate) };
    let resolved = resolve_path_strict(&joined)?;
    if !resolved.starts_with(&base_canon) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("path `{}` escapes base `{}`", candidate.display(), base_canon.display()),
        ));
    }
    Ok(resolved)
}

/// Create `path` (and missing parents) with mode `0700` on Unix and refuse
/// symlinked directories without following symlinks on chmod.
pub fn create_dir_mode_0700(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("path `{}` is not a non-symlink directory", path.display()),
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

/// Upper bound (256 MiB) for [`copy_file_mode_0600`].
const MAX_COPY_FILE_BYTES: u64 = 256 << 20;

/// Copy bounded bytes from regular file `src` to `dst` enforcing `0600`
/// permissions on Unix and refusing symlinks and FIFOs (`O_NOFOLLOW | O_NONBLOCK`).
pub fn copy_file_mode_0600(src: &Path, dst: &Path) -> io::Result<u64> {
    copy_file_mode_0600_bounded(src, dst, MAX_COPY_FILE_BYTES)
}

/// Copy up to `max_bytes` from regular file `src` to `dst` (`0600`), failing
/// closed on symlinks, non-regular files (e.g. FIFOs), or oversized inputs.
pub(crate) fn copy_file_mode_0600_bounded(src: &Path, dst: &Path, max_bytes: u64) -> io::Result<u64> {
    use std::io::Read;
    let mut src_opts = OpenOptions::new();
    src_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        src_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let reader = src_opts.open(src)?;
    if !reader.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("source `{}` must be a regular non-symlink file", src.display()),
        ));
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut writer = opts.open(dst)?;
    if !writer.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("destination `{}` must be a regular non-symlink file", dst.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        writer.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    let mut limited = reader.take(max_bytes.saturating_add(1));
    let copied = io::copy(&mut limited, &mut writer)?;
    if copied > max_bytes {
        let _ = fs::remove_file(dst);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("source `{}` exceeds maximum copy size ({max_bytes} bytes)", src.display()),
        ));
    }
    Ok(copied)
}

/// Truncate `s` to at most `max_chars` Unicode scalar values without splitting
/// multi-byte UTF-8 characters. Appends `"…"` when truncated and `max_chars > 0`.
#[must_use]
pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut chars = s.chars();
    let prefix: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        let mut out: String = prefix.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    } else {
        prefix
    }
}

/// Normalize a hostname (strip brackets, trailing dot, whitespace, lowercase).
#[must_use]
pub fn normalize_host(raw: &str) -> String {
    raw.trim().trim_start_matches('[').trim_end_matches(']').trim_end_matches('.').to_ascii_lowercase()
}

/// Return `true` when `host` is an explicit loopback hostname or IP (`localhost`, `127.0.0.0/8`, `::1`).
#[must_use]
pub fn is_explicit_loopback_host(host: &str) -> bool {
    let norm = normalize_host(host);
    if norm == "localhost" || norm.ends_with(".localhost") {
        return true;
    }
    norm.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Match `host` against an allowlist of exact domains or wildcard entries (`"*.example.com"`).
#[must_use]
pub fn host_matches_allowlist(host: &str, allowlist: &[String]) -> bool {
    let norm = normalize_host(host);
    if norm.is_empty() {
        return false;
    }
    allowlist.iter().any(|entry| {
        let pat = normalize_host(entry);
        if let Some(suffix) = pat.strip_prefix("*.") {
            !suffix.is_empty() && norm.ends_with(&format!(".{suffix}"))
        } else {
            norm == pat
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_resolve_under_blocks_traversal_and_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let outside = dir.path().join("outside");
        create_dir_mode_0700(&root).unwrap();
        create_dir_mode_0700(&outside).unwrap();
        fs::write(outside.join("secret.txt"), "topsecret").unwrap();

        let inside = safe_resolve_under(&root, Path::new("nested/file.txt")).unwrap();
        assert!(inside.starts_with(fs::canonicalize(&root).unwrap()));
        assert!(safe_resolve_under(&root, Path::new("../outside/secret.txt")).is_err());

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(outside.join("secret.txt"), root.join("link.txt")).unwrap();
            assert!(safe_resolve_under(&root, Path::new("link.txt")).is_err());

            // Bypass A: dangling symlink pointing to a non-existent file outside root.
            std::os::unix::fs::symlink(outside.join("new.txt"), root.join("dangling.txt")).unwrap();
            assert!(
                safe_resolve_under(&root, Path::new("dangling.txt")).is_err(),
                "dangling symlink escaping root must fail closed"
            );

            // Relative dangling symlink escaping root.
            std::os::unix::fs::symlink("../outside/created.txt", root.join("rel_dangling.txt")).unwrap();
            assert!(
                safe_resolve_under(&root, Path::new("rel_dangling.txt")).is_err(),
                "relative dangling symlink escaping root must fail closed"
            );

            // Bypass B: existing symlink + nonexistent/.. must not collapse back under root.
            std::os::unix::fs::symlink(&outside, root.join("sub")).unwrap();
            assert!(
                safe_resolve_under(&root, Path::new("sub/nonexistent/..")).is_err(),
                "existing symlink followed by nonexistent/.. must fail closed"
            );

            // Symlink loop must fail closed cleanly (bounded hops).
            std::os::unix::fs::symlink(root.join("loop_b"), root.join("loop_a")).unwrap();
            std::os::unix::fs::symlink(root.join("loop_a"), root.join("loop_b")).unwrap();
            assert!(safe_resolve_under(&root, Path::new("loop_a")).is_err(), "symlink loop must fail closed");

            // Internal symlink (including dangling inside root) remains allowed.
            std::os::unix::fs::symlink("nested/internal_target.txt", root.join("internal_link.txt")).unwrap();
            let ok = safe_resolve_under(&root, Path::new("internal_link.txt")).unwrap();
            assert_eq!(ok, fs::canonicalize(&root).unwrap().join("nested/internal_target.txt"));
        }
    }

    #[test]
    fn copy_file_0600_and_host_and_truncation_helpers() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src.txt");
        let dst = dir.path().join("dst.txt");
        fs::write(&src, "hello").unwrap();
        assert_eq!(copy_file_mode_0600(&src, &dst).unwrap(), 5);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&dst).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            let link_src = dir.path().join("link_src.txt");
            let link_dst = dir.path().join("link_dst.txt");
            std::os::unix::fs::symlink(&src, &link_src).unwrap();
            std::os::unix::fs::symlink(&dst, &link_dst).unwrap();
            assert!(copy_file_mode_0600(&link_src, &dir.path().join("out.txt")).is_err());
            assert!(copy_file_mode_0600(&src, &link_dst).is_err());
        }

        assert_eq!(truncate_chars("hello", 10), "hello");
        assert_eq!(truncate_chars("héllo world", 5), "héll…");
        assert!(is_explicit_loopback_host("[::1]"));
        assert!(is_explicit_loopback_host("LOCALHOST."));
        assert!(!is_explicit_loopback_host("169.254.169.254"));

        let allow = vec!["api.example.test".into(), "*.svc.internal".into()];
        assert!(host_matches_allowlist("API.EXAMPLE.TEST.", &allow));
        assert!(host_matches_allowlist("auth.svc.internal", &allow));
        assert!(!host_matches_allowlist("svc.internal", &allow));
        assert!(!host_matches_allowlist("evil.example.test", &allow));
    }

    #[cfg(unix)]
    #[test]
    fn process_group_helpers_reject_pgid_le_one() {
        for bad_pgid in [i32::MIN, -1, 0, 1] {
            let err = signal_process_group(bad_pgid, libc::SIGTERM).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "pgid={bad_pgid}");
            assert_eq!(reap_process_group_zombies(bad_pgid), 0, "pgid={bad_pgid}");
        }
    }
}
