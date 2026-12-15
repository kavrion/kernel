//! Process credential mapping and POSIX DAC enforcement helpers.
//!
//! The kernel process model stores IDs, supplementary groups and capability
//! sets in [`crate::process::Credentials`]; `kernel-fs` checks DAC with
//! [`kernel_fs::vfs::Credentials`]. This module converts between the two and
//! wraps the `kernel-fs` permission helpers so every path and descriptor
//! operation applies the same rules.

use kernel_abi::Errno;
use kernel_abi::caps::{CAP_CHOWN, CAP_FOWNER, CAP_LAST_CAP, CAP_MKNOD, CAP_SYS_ADMIN};
use kernel_core::{KernelError, KernelResult};
use kernel_fs::vfs::{
    AccessMode, Credentials as FsCredentials, Inode, InodeMeta, check_rename, check_sticky_delete,
};

/// Convert the running process credentials into the `kernel-fs` DAC view.
///
/// The filesystem IDs come from `fsuid`/`fsgid`, matching Linux VFS checks,
/// and the effective capability mask folds in the `euid == 0` root shortcut
/// (unless `SECBIT_NOROOT` is set) so `kernel-fs` sees the same capabilities
/// as `Credentials::has_cap_effective`.
pub(crate) fn current_fs_credentials() -> FsCredentials {
    let creds = crate::process::current_credentials_or_root();
    let mut capabilities = 0u64;
    for cap in 0..=CAP_LAST_CAP {
        if creds.has_cap_effective(cap) {
            capabilities |= 1u64 << cap;
        }
    }
    let base = FsCredentials::new(creds.fsuid, creds.fsgid, capabilities);
    base.with_groups(creds.groups()).unwrap_or(base)
}

/// Whether the running process has the effective capability `cap`.
pub(crate) fn has_effective_cap(cap: u32) -> bool {
    crate::process::current_credentials_or_root().has_cap_effective(cap)
}

/// Require an effective capability, returning `EPERM` otherwise.
pub(crate) fn require_cap(cap: u32) -> KernelResult<()> {
    if has_effective_cap(cap) {
        Ok(())
    } else {
        Err(KernelError::Abi(Errno::EPERM))
    }
}

/// Require `CAP_SYS_ADMIN` for mount namespace administration.
pub(crate) fn require_sys_admin() -> KernelResult<()> {
    require_cap(CAP_SYS_ADMIN)
}

/// Filesystem ids assigned to newly created inodes (`fsuid`/`fsgid`).
pub(crate) fn new_owner_ids() -> (u32, u32) {
    let creds = crate::process::current_credentials_or_root();
    (creds.fsuid, creds.fsgid)
}

/// Assign the caller's filesystem IDs to a freshly created inode.
pub(crate) fn assign_new_owner(inode: &dyn Inode) -> KernelResult<()> {
    let (uid, gid) = new_owner_ids();
    if inode.uid() == uid && inode.gid() == gid {
        return Ok(());
    }
    inode.set_owner(uid, gid)
}

/// Check creating an entry inside `parent` (`W | X`).
pub(crate) fn check_create(parent: &dyn Inode) -> KernelResult<()> {
    let creds = current_fs_credentials();
    InodeMeta::from_inode(parent).check_create(&creds)
}

/// Check writing to an inode with explicit credentials.
pub(crate) fn check_write_with(inode: &dyn Inode, creds: &FsCredentials) -> KernelResult<()> {
    InodeMeta::from_inode(inode).check_write(creds)
}

/// Check writing to an inode using the running process credentials.
pub(crate) fn check_write(inode: &dyn Inode) -> KernelResult<()> {
    let creds = current_fs_credentials();
    check_write_with(inode, &creds)
}

/// Check truncating an inode using the running process credentials.
pub(crate) fn check_truncate(inode: &dyn Inode) -> KernelResult<()> {
    let creds = current_fs_credentials();
    InodeMeta::from_inode(inode).check_truncate(&creds)
}

/// Check `access(2)` mode bits on an inode with explicit credentials.
pub(crate) fn check_access_with(
    inode: &dyn Inode,
    mode: u32,
    creds: &FsCredentials,
) -> KernelResult<()> {
    let wanted = mode & 0o7;
    InodeMeta::from_inode(inode).check_access(creds, AccessMode(wanted))
}

/// Check `access(2)` mode bits on an inode with the running credentials.
pub(crate) fn check_access(inode: &dyn Inode, mode: u32) -> KernelResult<()> {
    let creds = current_fs_credentials();
    check_access_with(inode, mode, &creds)
}

/// Check deleting `victim` from `parent`, including sticky-directory rules.
pub(crate) fn check_delete(parent: &dyn Inode, victim: &dyn Inode) -> KernelResult<()> {
    let creds = current_fs_credentials();
    let parent_meta = InodeMeta::from_inode(parent);
    parent_meta.check_create(&creds)?;
    parent_meta.check_sticky_delete(victim.uid(), &creds)
}

/// Check renaming `victim` between two parents.
///
/// Requires `W | X` and the sticky rule on the source parent, `W | X` on the
/// destination parent and the sticky rule on any replaced destination entry.
pub(crate) fn check_rename_entry(
    old_parent: &dyn Inode,
    victim: &dyn Inode,
    new_parent: &dyn Inode,
    replaced: Option<&dyn Inode>,
) -> KernelResult<()> {
    let creds = current_fs_credentials();
    check_rename(
        InodeMeta::from_inode(old_parent),
        victim.uid(),
        InodeMeta::from_inode(new_parent),
        &creds,
    )?;
    if let Some(replaced) = replaced {
        check_sticky_delete(InodeMeta::from_inode(new_parent), replaced.uid(), &creds)?;
    }
    Ok(())
}

/// `chmod`/`fchmod`: the inode owner or a process with `CAP_FOWNER` may change
/// permission bits.
pub(crate) fn check_chmod(inode: &dyn Inode) -> KernelResult<()> {
    let creds = crate::process::current_credentials_or_root();
    if creds.fsuid == inode.uid() || creds.has_cap_effective(CAP_FOWNER) {
        Ok(())
    } else {
        Err(KernelError::Abi(Errno::EPERM))
    }
}

/// `chown` family permission check.
///
/// A caller must be the inode owner or hold `CAP_FOWNER`/`CAP_CHOWN` to change
/// ownership at all. Changing the user ID requires `CAP_CHOWN`. Changing the
/// group ID requires `CAP_CHOWN`, or an owner/`CAP_FOWNER` caller whose
/// effective or supplementary groups contain the target group.
pub(crate) fn check_chown(
    inode: &dyn Inode,
    new_uid: Option<u32>,
    new_gid: Option<u32>,
) -> KernelResult<()> {
    let creds = crate::process::current_credentials_or_root();
    let owner = creds.fsuid == inode.uid();
    let cap_chown = creds.has_cap_effective(CAP_CHOWN);
    let cap_fowner = creds.has_cap_effective(CAP_FOWNER);
    if !owner && !cap_chown && !cap_fowner {
        return Err(KernelError::Abi(Errno::EPERM));
    }
    if let Some(uid) = new_uid
        && uid != inode.uid()
        && !cap_chown
    {
        return Err(KernelError::Abi(Errno::EPERM));
    }
    if let Some(gid) = new_gid
        && gid != inode.gid()
        && !cap_chown
    {
        let in_group = creds.fsgid == gid
            || creds.egid == gid
            || creds.gid == gid
            || creds.groups().contains(&gid);
        if !(owner || cap_fowner) || !in_group {
            return Err(KernelError::Abi(Errno::EPERM));
        }
    }
    Ok(())
}

/// Require `CAP_MKNOD` for device node creation.
pub(crate) fn check_mknod_mode(mode: u32) -> KernelResult<()> {
    use kernel_fs::vfs::{S_IFBLK, S_IFCHR, S_IFMT};
    let kind = mode & S_IFMT;
    if kind == S_IFCHR || kind == S_IFBLK {
        require_cap(CAP_MKNOD)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
