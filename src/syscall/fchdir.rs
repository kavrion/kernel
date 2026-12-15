//! `fchdir(81)`: change the working directory through a directory descriptor.

use alloc::string::String;

use kernel_abi::Errno;

/// Slot whose descriptor table is used by the calling process.
fn active_slot() -> usize {
    crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0)
}

/// True when `path` is the logical root or one of its descendants.
fn inside_root(root: &str, path: &str) -> bool {
    if root == "/" {
        return true;
    }
    path == root || (path.starts_with(root) && path.as_bytes().get(root.len()) == Some(&b'/'))
}

/// Validate a canonical directory path against the process root.
///
/// The working directory is stored as a canonical global path (with the
/// `chroot` prefix), matching `chdir` and `resolve_root_path`. A directory
/// outside the current logical root is rejected with `ENOENT` so the cwd
/// invariant is preserved even for descriptors opened before `chroot`.
pub(super) fn fchdir_target(path: &str, root: &str) -> Result<String, Errno> {
    if !path.starts_with('/') {
        return Err(Errno::EINVAL);
    }
    if !inside_root(root, path) {
        return Err(Errno::ENOENT);
    }
    Ok(alloc::string::String::from(path))
}

/// Resolve the descriptor behind `fd` to a validated directory path.
fn descriptor_directory(slot: usize, fd: u64) -> Result<String, Errno> {
    let path = crate::fd::fd_dir_path(slot, fd).map_err(|error| error.as_errno())?;
    let Some(path) = path else {
        return Err(Errno::EINVAL);
    };
    let root = crate::process::current_fs_root();
    fchdir_target(&path, root.as_str())
}

/// `fchdir(fd)`: require an open directory and store its path as the cwd.
///
/// Closed or out-of-range descriptors return `EBADF`, non-directories
/// `ENOTDIR`, internal path-less file objects `EINVAL`. The stored path is the
/// canonical global path (including the `chroot` prefix) so relative lookups
/// keep working through `resolve_root_path`.
pub(super) fn sys_fchdir(fd: u64) -> i64 {
    let slot = active_slot();
    let path = match descriptor_directory(slot, fd) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::process::set_current_cwd(&path) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fchdir_target_respects_chroot_prefix() {
        assert_eq!(fchdir_target("/tmp", "/").as_deref(), Ok("/tmp"));
        assert_eq!(fchdir_target("/mnt/tmp", "/mnt").as_deref(), Ok("/mnt/tmp"));
        assert_eq!(fchdir_target("/mnt", "/mnt").as_deref(), Ok("/mnt"));
        assert_eq!(fchdir_target("/tmp", "/mnt"), Err(Errno::ENOENT));
        assert_eq!(fchdir_target("/mntx/a", "/mnt"), Err(Errno::ENOENT));
        assert_eq!(fchdir_target("relative", "/"), Err(Errno::EINVAL));
    }
}
