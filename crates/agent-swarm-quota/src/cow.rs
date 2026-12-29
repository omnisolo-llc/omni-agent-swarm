// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC and agent-swarm contributors.

//! Copy-on-write (COW) file and directory cloning using macOS APFS `clonefile`
//! and Linux `FICLONE` reflinks, with optional regular-copy fallback and strict
//! symlink-escape protection.

use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::Path;

/// Result of cloning a single file via [`clone_file_cow`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CowCloneOutcome {
    /// Cloned with zero-copy filesystem reflink (`clonefile` / `FICLONE`).
    ReflinkCloned,
    /// Filesystem did not support reflinks; fell back to regular byte copy.
    RegularCopyFallback,
}

/// Options controlling [`clone_file_cow`] and [`clone_tree_cow`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CowCloneOptions {
    /// Fall back to `std::fs::copy` when the filesystem does not support COW
    /// reflinks (e.g. ext4, tmpfs, cross-device). Defaults to `true`.
    pub fallback_to_copy: bool,
    /// Copy file permissions from source to destination. Defaults to `true`.
    pub preserve_permissions: bool,
}

impl Default for CowCloneOptions {
    fn default() -> Self {
        Self { fallback_to_copy: true, preserve_permissions: true }
    }
}

/// Aggregate counters returned by [`clone_tree_cow`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CowCloneStats {
    /// Number of files cloned via zero-copy reflink.
    pub files_reflinked: u64,
    /// Number of files cloned via regular copy fallback.
    pub files_copied: u64,
    /// Number of directories created.
    pub dirs_created: u64,
    /// Total logical bytes represented by cloned files.
    pub logical_bytes: u64,
}

/// Clone a single regular file from `src` to `dst` (which must not already
/// exist) using APFS `clonefile` on macOS or `ioctl(FICLONE)` on Linux.
///
/// Refuses symlinks at `src` to prevent cloning host files outside a workspace.
pub fn clone_file_cow(src: &Path, dst: &Path, opts: CowCloneOptions) -> io::Result<CowCloneOutcome> {
    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to COW-clone symlink `{}`", src.display()),
        ));
    }
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("source `{}` is not a regular file", src.display()),
        ));
    }
    if dst.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("destination `{}` already exists", dst.display()),
        ));
    }

    match try_platform_reflink(src, dst) {
        Ok(()) => {
            if opts.preserve_permissions {
                let _ = fs::set_permissions(dst, meta.permissions());
            }
            Ok(CowCloneOutcome::ReflinkCloned)
        }
        Err(err) if opts.fallback_to_copy && is_reflink_unsupported(&err) => {
            // Ensure no partial empty file remains from a failed ioctl attempt.
            let _ = fs::remove_file(dst);
            fs::copy(src, dst)?;
            if opts.preserve_permissions {
                let _ = fs::set_permissions(dst, meta.permissions());
            }
            Ok(CowCloneOutcome::RegularCopyFallback)
        }
        Err(err) => {
            let _ = fs::remove_file(dst);
            Err(err)
        }
    }
}

/// Recursively clone a directory tree from `src_dir` into `dst_dir` using
/// [`clone_file_cow`]. Symlinks inside `src_dir` are rejected fail-closed so
/// worktree setup can never exfiltrate host files.
pub fn clone_tree_cow(src_dir: &Path, dst_dir: &Path, opts: CowCloneOptions) -> io::Result<CowCloneStats> {
    let root_meta = fs::symlink_metadata(src_dir)?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("source `{}` must be a real directory", src_dir.display()),
        ));
    }

    let mut stats = CowCloneStats::default();
    clone_tree_recursive(src_dir, dst_dir, opts, &mut stats)?;
    Ok(stats)
}

fn clone_tree_recursive(src: &Path, dst: &Path, opts: CowCloneOptions, stats: &mut CowCloneStats) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    stats.dirs_created = stats.dirs_created.saturating_add(1);

    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());

        if file_type.is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("symlink `{}` is forbidden during COW directory clone", src_path.display()),
            ));
        }
        if file_type.is_dir() {
            clone_tree_recursive(&src_path, &dst_path, opts, stats)?;
        } else if file_type.is_file() {
            let len = entry.metadata()?.len();
            match clone_file_cow(&src_path, &dst_path, opts)? {
                CowCloneOutcome::ReflinkCloned => {
                    stats.files_reflinked = stats.files_reflinked.saturating_add(1);
                }
                CowCloneOutcome::RegularCopyFallback => {
                    stats.files_copied = stats.files_copied.saturating_add(1);
                }
            }
            stats.logical_bytes = stats.logical_bytes.saturating_add(len);
        }
    }
    Ok(())
}

fn is_reflink_unsupported(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::Unsupported {
        return true;
    }
    #[cfg(unix)]
    {
        matches!(
            err.raw_os_error(),
            Some(libc::EOPNOTSUPP | libc::EXDEV | libc::EINVAL | libc::ENOSYS | libc::ENOTTY | libc::EPERM)
        )
    }
    #[cfg(not(unix))]
    {
        false
    }
}

#[cfg(target_os = "linux")]
fn try_platform_reflink(src: &Path, dst: &Path) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    // Linux `_IOW(0x94, 9, int)` = `0x40049409` (`FICLONE`).
    const FICLONE: libc::c_ulong = 0x4004_9409;

    let src_file = File::open(src)?;
    let dst_file = OpenOptions::new().write(true).create_new(true).open(dst)?;
    let rc = unsafe { libc::ioctl(dst_file.as_raw_fd(), FICLONE as _, src_file.as_raw_fd()) };
    if rc == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

#[cfg(target_os = "macos")]
fn try_platform_reflink(src: &Path, dst: &Path) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    unsafe extern "C" {
        fn clonefile(src: *const libc::c_char, dst: *const libc::c_char, flags: u32) -> libc::c_int;
    }

    let c_src = CString::new(src.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in source path"))?;
    let c_dst = CString::new(dst.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in destination path"))?;
    let rc = unsafe { clonefile(c_src.as_ptr(), c_dst.as_ptr(), 0) };
    if rc == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn try_platform_reflink(_src: &Path, _dst: &Path) -> io::Result<()> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "COW reflink is only supported on Linux and macOS"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clone_file_and_tree_preserve_contents_independently_and_reject_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let src_dir = dir.path().join("src");
        let nested = src_dir.join("cache/sub");
        fs::create_dir_all(&nested).unwrap();
        let f1 = src_dir.join("a.txt");
        let f2 = nested.join("b.bin");
        fs::write(&f1, b"alpha-contents-123").unwrap();
        fs::write(&f2, vec![0x5a_u8; 4096]).unwrap();

        let dst_dir = dir.path().join("dst");
        let stats = clone_tree_cow(&src_dir, &dst_dir, CowCloneOptions::default()).unwrap();
        assert_eq!(stats.files_reflinked + stats.files_copied, 2);
        assert_eq!(stats.dirs_created, 3);
        assert_eq!(stats.logical_bytes, 18 + 4096);

        // Mutating the clone MUST NOT affect the original file (COW independence).
        fs::write(dst_dir.join("a.txt"), b"mutated").unwrap();
        assert_eq!(fs::read(&f1).unwrap(), b"alpha-contents-123");
        assert_eq!(fs::read(dst_dir.join("cache/sub/b.bin")).unwrap(), vec![0x5a_u8; 4096]);

        // Existing destination is rejected.
        assert!(clone_file_cow(&f1, &dst_dir.join("a.txt"), CowCloneOptions::default()).is_err());

        // Symlink inside source tree is rejected fail-closed.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc/hosts", src_dir.join("escape")).unwrap();
            let dst2 = dir.path().join("dst2");
            assert!(clone_tree_cow(&src_dir, &dst2, CowCloneOptions::default()).is_err());
        }
    }
}
