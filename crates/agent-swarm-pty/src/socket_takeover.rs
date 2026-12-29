// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC and agent-swarm contributors.

//! Atomic Unix domain socket takeover eliminating `unlink` + `bind` races.
//!
//! Ownership protocol:
//! 1. Bind a fresh temporary socket at `<dir>/.p<hex>` (mode `0600`).
//! 2. Attempt atomic exclusive `link(2)` from `<dir>/.p<hex>` to `<target>`.
//!    - If `link` succeeds, unlink `<dir>/.p<hex>`: we won exclusive ownership
//!      with zero window where `<target>` is missing.
//!    - If `link` fails with `EEXIST`, run a bounded liveness probe on `<target>`.
//!      - If alive and `TakeoverMode::ClaimIfDead`, clean up `<dir>/.p<hex>`
//!        and return [`PtyError::SocketAlreadyAlive`].
//!      - If dead (stale socket from crashed daemon) or `TakeoverMode::ForceReplace`,
//!        atomically replace `<target>` via a single `rename(2)` (zero unlink window).
//! 3. On [`Drop`], unlink `<target>` **only** if `<target>`'s current inode still
//!    matches the listener's own bound inode, so a retiring daemon never removes
//!    a newly taken-over socket.

use crate::error::{PtyError, PtyResult};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Takeover policy when `<target>` already exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TakeoverMode {
    /// Fail with [`PtyError::SocketAlreadyAlive`] if a live daemon responds to
    /// the liveness probe; replace atomically only if the existing socket is stale.
    ClaimIfDead,
    /// Atomically replace `<target>` via `rename(2)` even if a live daemon is
    /// currently bound (used during coordinated live daemon handover).
    ForceReplace,
}

/// How [`atomic_socket_takeover`] acquired ownership of the target path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketTakeoverOutcome {
    /// Target path did not exist; acquired via atomic `link(2)`.
    FreshExclusive,
    /// Existing target socket was stale (liveness probe failed); replaced via single `rename(2)`.
    ReplacedStale,
    /// Existing target socket was live; atomically replaced via single `rename(2)` under `ForceReplace`.
    ReplacedLive,
}

#[cfg(unix)]
mod unix_takeover {
    use super::*;
    use crate::protocol::{CMD_PING, RESP_OK, read_raw_frame, write_raw_frame};
    use std::fs::OpenOptions;
    use std::io::ErrorKind;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::os::unix::net::UnixListener as StdUnixListener;
    use tokio::net::{UnixListener, UnixStream};

    struct TempSocketGuard {
        path: Option<PathBuf>,
    }

    impl TempSocketGuard {
        fn new(path: PathBuf) -> Self {
            Self { path: Some(path) }
        }

        fn disarm(&mut self) {
            self.path = None;
        }
    }

    impl Drop for TempSocketGuard {
        fn drop(&mut self) {
            if let Some(p) = self.path.take() {
                let _ = std::fs::remove_file(p);
            }
        }
    }

    struct TakeoverFileLock {
        _file: std::fs::File,
    }

    impl TakeoverFileLock {
        async fn acquire(parent: &Path, target: &Path) -> PtyResult<Self> {
            let name =
                target.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "socket".to_owned());
            // Leading `.t` (not `.p`) avoids colliding with temporary `.p<hex>` sockets.
            let lock_path = parent.join(format!(".takeover-{name}.lock"));
            let file = tokio::task::spawn_blocking(move || -> std::io::Result<std::fs::File> {
                let f = OpenOptions::new().create(true).read(true).write(true).truncate(false).open(&lock_path)?;
                let _ = std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o600));
                loop {
                    let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) };
                    if rc == 0 {
                        return Ok(f);
                    }
                    let err = std::io::Error::last_os_error();
                    if err.kind() == ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
            })
            .await
            .map_err(|e| PtyError::Protocol(format!("takeover lock task failed: {e}")))??;
            Ok(Self { _file: file })
        }
    }

    /// Owned Tokio Unix listener with inode-guarded cleanup on [`Drop`].
    #[derive(Debug)]
    pub struct OwnedUnixListener {
        listener: UnixListener,
        target_path: PathBuf,
        bound_dev: u64,
        bound_ino: u64,
        outcome: SocketTakeoverOutcome,
    }

    impl OwnedUnixListener {
        /// Underlying Tokio [`UnixListener`].
        #[must_use]
        pub fn listener(&self) -> &UnixListener {
            &self.listener
        }

        /// Target socket path owned by this listener.
        #[must_use]
        pub fn path(&self) -> &Path {
            &self.target_path
        }

        /// How ownership was acquired.
        #[must_use]
        pub fn outcome(&self) -> SocketTakeoverOutcome {
            self.outcome
        }

        /// Accept one incoming client connection.
        pub async fn accept(&self) -> std::io::Result<(UnixStream, tokio::net::unix::SocketAddr)> {
            self.listener.accept().await
        }
    }

    impl Drop for OwnedUnixListener {
        fn drop(&mut self) {
            // Only remove `target_path` if it still points to OUR inode so a
            // retiring daemon can never unlink a successor daemon's socket.
            if let Ok(meta) = std::fs::symlink_metadata(&self.target_path) {
                if meta.dev() == self.bound_dev && meta.ino() == self.bound_ino {
                    let _ = std::fs::remove_file(&self.target_path);
                }
            }
        }
    }

    /// Probe whether a live `agent-swarm-pty` (or any accepting Unix listener)
    /// owns `target` within `timeout`.
    ///
    /// When `verify_ping` is `true`, sends `CMD_PING` and requires `RESP_OK`;
    /// when `false`, a successful `connect(2)` suffices to classify the socket
    /// as live.
    pub async fn probe_socket_alive(target: &Path, timeout: Duration, verify_ping: bool) -> bool {
        let probe = async {
            let mut stream = UnixStream::connect(target).await.ok()?;
            if !verify_ping {
                return Some(true);
            }
            write_raw_frame(&mut stream, CMD_PING, &[]).await.ok()?;
            match read_raw_frame(&mut stream).await {
                Ok(Some((RESP_OK, _))) => Some(true),
                _ => Some(false),
            }
        };
        matches!(tokio::time::timeout(timeout, probe).await, Ok(Some(true)))
    }

    /// Execute the atomic `.p<hex>` -> `link(2)` -> liveness probe -> `rename(2)`
    /// socket ownership protocol using a connect-only liveness probe.
    pub async fn atomic_socket_takeover(
        target: &Path,
        probe_timeout: Duration,
        mode: TakeoverMode,
    ) -> PtyResult<OwnedUnixListener> {
        atomic_socket_takeover_with_probe(target, probe_timeout, mode, false).await
    }

    /// Execute the atomic `.p<hex>` -> `link(2)` -> liveness probe -> `rename(2)`
    /// socket ownership protocol with configurable protocol-level `CMD_PING`
    /// verification (`verify_ping = true` detects hung/deadlocked peers that no
    /// longer accept or answer frames).
    pub async fn atomic_socket_takeover_with_probe(
        target: &Path,
        probe_timeout: Duration,
        mode: TakeoverMode,
        verify_ping: bool,
    ) -> PtyResult<OwnedUnixListener> {
        let parent = target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| PtyError::Protocol(format!("socket path `{}` has no parent directory", target.display())))?;
        std::fs::create_dir_all(parent)?;

        let suffix = &uuid::Uuid::new_v4().simple().to_string()[..16];
        let temp_path = parent.join(format!(".p{suffix}"));

        // Step 1: bind a fresh temporary socket at `.p<hex>` (mode 0600).
        let std_listener = StdUnixListener::bind(&temp_path)?;
        let mut temp_guard = TempSocketGuard::new(temp_path.clone());
        std::fs::set_permissions(&temp_path, std::fs::Permissions::from_mode(0o600))?;
        std_listener.set_nonblocking(true)?;
        let meta = std::fs::symlink_metadata(&temp_path)?;
        let bound_dev = meta.dev();
        let bound_ino = meta.ino();

        // Step 2: attempt atomic exclusive `link(2)` from `.p<hex>` -> target.
        let outcome = match std::fs::hard_link(&temp_path, target) {
            Ok(()) => {
                // Target now references our bound socket inode; TempSocketGuard unlinks `.p<hex>`.
                SocketTakeoverOutcome::FreshExclusive
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                // Serialize concurrent stale-socket takeovers so at most one racer
                // replaces a dead socket under `ClaimIfDead` with zero unlink window.
                let _lock = TakeoverFileLock::acquire(parent, target).await?;
                match std::fs::hard_link(&temp_path, target) {
                    Ok(()) => SocketTakeoverOutcome::FreshExclusive,
                    Err(retry_err) if retry_err.kind() == ErrorKind::AlreadyExists => {
                        // Refuse to clobber non-socket files or symlinks via rename(2).
                        let existing_meta = std::fs::symlink_metadata(target)?;
                        if !existing_meta.file_type().is_socket() {
                            return Err(PtyError::Protocol(format!(
                                "refusing socket takeover: `{}` exists and is not a Unix domain socket",
                                target.display()
                            )));
                        }
                        // Step 3: liveness probe on existing target under exclusive lock.
                        let alive = probe_socket_alive(target, probe_timeout, verify_ping).await;
                        if alive && mode == TakeoverMode::ClaimIfDead {
                            return Err(PtyError::SocketAlreadyAlive(target.display().to_string()));
                        }
                        // Step 4: single atomic `rename(2)` (zero window where `target` is absent).
                        std::fs::rename(&temp_path, target)?;
                        temp_guard.disarm();
                        if alive { SocketTakeoverOutcome::ReplacedLive } else { SocketTakeoverOutcome::ReplacedStale }
                    }
                    Err(retry_err) => return Err(PtyError::Io(retry_err)),
                }
            }
            Err(err) => return Err(PtyError::Io(err)),
        };

        let listener = UnixListener::from_std(std_listener)?;
        Ok(OwnedUnixListener { listener, target_path: target.to_path_buf(), bound_dev, bound_ino, outcome })
    }
}

#[cfg(not(unix))]
mod non_unix_takeover {
    use super::*;

    /// Placeholder listener on non-Unix platforms (named-pipe transport is
    /// platform-specific).
    #[derive(Debug)]
    pub struct OwnedUnixListener {
        target_path: PathBuf,
        outcome: SocketTakeoverOutcome,
    }

    impl OwnedUnixListener {
        #[must_use]
        pub fn path(&self) -> &Path {
            &self.target_path
        }

        #[must_use]
        pub fn outcome(&self) -> SocketTakeoverOutcome {
            self.outcome
        }
    }

    pub async fn probe_socket_alive(_target: &Path, _timeout: Duration, _verify_ping: bool) -> bool {
        false
    }

    pub async fn atomic_socket_takeover(
        _target: &Path,
        _probe_timeout: Duration,
        _mode: TakeoverMode,
    ) -> PtyResult<OwnedUnixListener> {
        Err(PtyError::UnsupportedPlatform("atomic Unix domain socket takeover requires a Unix target"))
    }

    pub async fn atomic_socket_takeover_with_probe(
        _target: &Path,
        _probe_timeout: Duration,
        _mode: TakeoverMode,
        _verify_ping: bool,
    ) -> PtyResult<OwnedUnixListener> {
        Err(PtyError::UnsupportedPlatform("atomic Unix domain socket takeover requires a Unix target"))
    }
}

#[cfg(not(unix))]
pub use non_unix_takeover::{
    OwnedUnixListener, atomic_socket_takeover, atomic_socket_takeover_with_probe, probe_socket_alive,
};
#[cfg(unix)]
pub use unix_takeover::{
    OwnedUnixListener, atomic_socket_takeover, atomic_socket_takeover_with_probe, probe_socket_alive,
};
