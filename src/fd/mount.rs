//! Filesystem context and mount descriptors for the new mount API.
//!
//! `fsopen(2)` creates an [`FsContext`] descriptor. `fsconfig(2)` fills its
//! options and realizes a tmpfs root on `CMD_CREATE`. `fsmount(2)` turns that
//! root into a detached mount (`FdObject::Mount`) which is attached to the
//! visible VFS by `move_mount(2)`.
//!
//! Only tmpfs is accepted. Options are validated by name and their user
//! pointers are copied by the syscall layer, but only the mount-flag options
//! (`ro`, `rw`, `nosuid`, `nodev`, `noexec`, atime variants) are applied; size
//! and inode limits remain ignored like the classic `mount(2)` path.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::mount::MountFlags;
use kernel_fs::tmpfs::Tmpfs;
use kernel_fs::vfs::InodeRef;

use crate::vfs;

use super::table::{FdObject, fd_insert, fd_object};

/// A pending or realized mount context behind an `fsopen(2)` descriptor.
pub struct FsContext {
    ready: bool,
    root: Option<InodeRef>,
    flags: MountFlags,
    /// Detached mount targets created by `fsmount(2)` on this context, with
    /// the per-mount attributes they were created with.
    mounts: Vec<(String, MountFlags)>,
}

impl FsContext {
    fn new() -> Self {
        Self {
            ready: false,
            root: None,
            flags: MountFlags::empty(),
            mounts: Vec::new(),
        }
    }
}

/// A detached mount created by `fsmount(2)`.
///
/// Until `move_mount(2)` attaches it to a user path it lives under an internal
/// hidden target in the VFS; dropping the last descriptor removes it. Once
/// moved, `moved` is set and the descriptor cannot be moved a second time, but
/// it keeps working as a directory reference for `openat(mfd, ".", ...)`.
pub struct MountFd {
    path: String,
    root: InodeRef,
    moved: bool,
}

impl MountFd {
    pub(super) fn root(&self) -> &InodeRef {
        &self.root
    }

    pub(super) fn path(&self) -> &str {
        &self.path
    }

    pub(super) fn is_moved(&self) -> bool {
        self.moved
    }
}

impl Drop for MountFd {
    fn drop(&mut self) {
        if !self.moved {
            vfs::remove_detached_mount(&self.path);
        }
    }
}

/// Decoded operation for [`fd_fsconfig`].
pub enum FsConfigCommand<'a> {
    SetFlag { key: &'a str },
    SetString { key: &'a str, value: &'a str },
    SetBinary { key: &'a str },
    SetPath { key: &'a str, value: &'a str },
    SetFd { key: &'a str },
    Create,
    CreateExclusive,
    Reconfigure,
}

/// Create an `fsopen(2)` descriptor for `fs_name`.
///
/// Only `"tmpfs"` is supported; any other filesystem type returns `ENODEV`.
pub fn fd_fsopen(slot: usize, fs_name: &str, cloexec: bool) -> KernelResult<u64> {
    if fs_name != "tmpfs" {
        return Err(KernelError::Abi(Errno::ENODEV));
    }
    fd_insert(slot, FdObject::FsContext(FsContext::new()), cloexec)
}

/// Validate that `fd` is an open filesystem-context descriptor.
pub fn fd_fs_check_context(slot: usize, fd: u64) -> KernelResult<()> {
    let object = fd_object(slot, fd)?;
    let entry = object.lock();
    match &*entry {
        FdObject::FsContext(_) => Ok(()),
        _ => Err(KernelError::Abi(Errno::EINVAL)),
    }
}

/// True for option names accepted by tmpfs on the new mount API.
fn is_tmpfs_option(key: &str) -> bool {
    matches!(
        key,
        "source"
            | "size"
            | "nr_blocks"
            | "nr_inodes"
            | "mode"
            | "uid"
            | "gid"
            | "mpol"
            | "huge"
            | "inode64"
            | "inode32"
            | "noswap"
            | "ro"
            | "rw"
            | "relatime"
            | "noatime"
            | "nodiratime"
            | "strictatime"
            | "lazytime"
            | "nosuid"
            | "suid"
            | "nodev"
            | "dev"
            | "noexec"
            | "exec"
            | "nosymfollow"
            | "sync"
            | "dirsync"
            | "mand"
            | "silent"
            | "loud"
            | "quota"
            | "usrquota"
            | "grpquota"
            | "usrquota_works"
            | "casefold"
            | "xattr"
            | "user_xattr"
    )
}

/// Apply a recognized boolean tmpfs option to the context flags.
fn apply_flag_option(flags: &mut MountFlags, key: &str) {
    match key {
        "ro" => *flags |= MountFlags::RDONLY,
        "rw" => *flags = flags.without(MountFlags::RDONLY),
        "nosuid" => *flags |= MountFlags::NOSUID,
        "suid" => *flags = flags.without(MountFlags::NOSUID),
        "nodev" => *flags |= MountFlags::NODEV,
        "dev" => *flags = flags.without(MountFlags::NODEV),
        "noexec" => *flags |= MountFlags::NOEXEC,
        "exec" => *flags = flags.without(MountFlags::NOEXEC),
        "noatime" => {
            *flags = flags
                .without(MountFlags::RELATIME)
                .without(MountFlags::NOATIME);
            *flags |= MountFlags::NOATIME;
        }
        "nodiratime" => *flags |= MountFlags::NODIRATIME,
        "relatime" => {
            *flags = flags
                .without(MountFlags::NOATIME)
                .without(MountFlags::NODIRATIME);
            *flags |= MountFlags::RELATIME;
        }
        "strictatime" => {
            *flags = flags
                .without(MountFlags::RELATIME)
                .without(MountFlags::NOATIME)
                .without(MountFlags::NODIRATIME);
        }
        "sync" => *flags |= MountFlags::SYNCHRONOUS,
        "mand" => *flags |= MountFlags::MANDLOCK,
        _ => {}
    }
}

fn validate_option_key(key: &str) -> KernelResult<()> {
    if key.is_empty() || !is_tmpfs_option(key) {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    Ok(())
}

/// Apply a `fsconfig(2)` operation to `fd`.
pub fn fd_fsconfig(slot: usize, fd: u64, command: FsConfigCommand<'_>) -> KernelResult<()> {
    let object = fd_object(slot, fd)?;
    let mut reconfigure: Option<(MountFlags, Vec<(String, MountFlags)>)> = None;
    {
        let mut entry = object.lock();
        let FdObject::FsContext(context) = &mut *entry else {
            return Err(KernelError::Abi(Errno::EINVAL));
        };
        match command {
            FsConfigCommand::SetFlag { key } => {
                validate_option_key(key)?;
                apply_flag_option(&mut context.flags, key);
            }
            FsConfigCommand::SetString { key, value } => {
                validate_option_key(key)?;
                if value.len() > 4096 {
                    return Err(KernelError::Abi(Errno::EINVAL));
                }
            }
            FsConfigCommand::SetBinary { key } => {
                validate_option_key(key)?;
            }
            FsConfigCommand::SetPath { key, value } => {
                validate_option_key(key)?;
                if value.len() > 4096 {
                    return Err(KernelError::Abi(Errno::EINVAL));
                }
            }
            FsConfigCommand::SetFd { key } => {
                validate_option_key(key)?;
            }
            FsConfigCommand::Create => {
                if !context.ready {
                    let filesystem = Tmpfs::new();
                    context.root = Some(filesystem.root());
                    context.ready = true;
                } else {
                    // A repeated `CMD_CREATE` also re-applies the pending
                    // flags, which doubles as the compatibility path for
                    // callers using the compressed legacy command number.
                    reconfigure = Some((context.flags, context.mounts.clone()));
                }
            }
            FsConfigCommand::CreateExclusive => {
                if context.ready {
                    return Err(KernelError::Abi(Errno::EINVAL));
                }
                let filesystem = Tmpfs::new();
                context.root = Some(filesystem.root());
                context.ready = true;
            }
            FsConfigCommand::Reconfigure => {
                if !context.ready {
                    return Err(KernelError::Abi(Errno::EINVAL));
                }
                reconfigure = Some((context.flags, context.mounts.clone()));
            }
        }
    }
    if let Some((flags, mounts)) = reconfigure {
        for (path, attrs) in mounts {
            match vfs::set_mount_flags(&path, flags | attrs) {
                Ok(()) | Err(KernelError::NotFound) => {}
                Err(error) => return Err(error),
            }
        }
    }
    Ok(())
}

/// Build a detached mount descriptor from a realized filesystem context.
///
/// `ms_flags` carries the Linux `MOUNT_ATTR_*` bits; invalid combinations are
/// rejected with `EINVAL`. The detached mount is attached to the internal
/// hidden target and owned by the returned descriptor until `move_mount(2)`
/// consumes it.
pub fn fd_fsmount(slot: usize, fs_fd: u64, cloexec: bool, ms_flags: u32) -> KernelResult<u64> {
    let object = fd_object(slot, fs_fd)?;
    let (root, base_flags) = {
        let entry = object.lock();
        let FdObject::FsContext(context) = &*entry else {
            return Err(KernelError::Abi(Errno::EINVAL));
        };
        if !context.ready {
            return Err(KernelError::Abi(Errno::EINVAL));
        }
        let Some(root) = context.root.as_ref() else {
            return Err(KernelError::Abi(Errno::EINVAL));
        };
        (Arc::clone(root), context.flags)
    };
    let attrs = vfs::mount_flags_from_attr(ms_flags)?;
    let flags = base_flags | attrs;
    let hidden = vfs::attach_detached_mount(Arc::clone(&root), flags)?;
    let mount = MountFd {
        path: hidden.clone(),
        root,
        moved: false,
    };
    let fd = match fd_insert(slot, FdObject::Mount(mount), cloexec) {
        Ok(fd) => fd,
        Err(error) => {
            vfs::remove_detached_mount(&hidden);
            return Err(error);
        }
    };
    // Record the hidden mount in the context so a later reconfigure updates
    // its flags. The context object is still alive through `object`.
    {
        let mut entry = object.lock();
        if let FdObject::FsContext(context) = &mut *entry {
            context.mounts.push((hidden, attrs));
        }
    }
    Ok(fd)
}

/// Path of an unmoved/attached mount descriptor, used as the source of
/// `move_mount(2)` and by the syscall layer to validate the descriptor early.
///
/// A descriptor that was already moved returns `EINVAL`; a closed descriptor
/// returns `EBADF` and a non-mount descriptor returns `EINVAL`.
pub fn fd_mount_fd_path(slot: usize, fd: u64) -> KernelResult<String> {
    let object = fd_object(slot, fd)?;
    let entry = object.lock();
    match &*entry {
        FdObject::Mount(mount) if !mount.is_moved() => Ok(String::from(mount.path())),
        _ => Err(KernelError::Abi(Errno::EINVAL)),
    }
}

/// Attach the mount behind `mount_fd` to `target` and consume the descriptor.
///
/// The VFS validates that `target` exists and is a directory before anything
/// moves. On success the mount is marked moved so a second call fails with
/// `EINVAL`; on error the mount remains detached for a retry.
pub fn fd_move_mount_to(slot: usize, mount_fd: u64, target: &str) -> KernelResult<()> {
    let object = fd_object(slot, mount_fd)?;
    let hidden = {
        let entry = object.lock();
        match &*entry {
            FdObject::Mount(mount) if !mount.is_moved() => String::from(mount.path()),
            _ => return Err(KernelError::Abi(Errno::EINVAL)),
        }
    };
    vfs::move_detached_mount(&hidden, target)?;
    let mut entry = object.lock();
    if let FdObject::Mount(mount) = &mut *entry {
        mount.moved = true;
        mount.path = String::from(target);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fd::ops::{fd_close, fd_close_all, fd_init};
    use crate::fd::{fd_dir_path, fd_dup, fd_get_cloexec, fd_stat};

    const SLOT: usize = 0;

    fn setup() {
        crate::vfs::init().unwrap();
        fd_init(SLOT).unwrap();
    }

    fn cleanup() {
        fd_close_all(SLOT);
        fd_init(SLOT).unwrap();
    }

    #[test]
    fn mount_api_roundtrip_attaches_tmpfs_at_target() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();

        let fs_fd = fd_fsopen(SLOT, "tmpfs", true).unwrap();
        assert!(fd_get_cloexec(SLOT, fs_fd).unwrap());
        fd_fsconfig(
            SLOT,
            fs_fd,
            FsConfigCommand::SetString {
                key: "mode",
                value: "0700",
            },
        )
        .unwrap();
        fd_fsconfig(SLOT, fs_fd, FsConfigCommand::SetFlag { key: "noswap" }).unwrap();
        fd_fsconfig(SLOT, fs_fd, FsConfigCommand::Create).unwrap();

        let mfd = fd_fsmount(
            SLOT,
            fs_fd,
            true,
            kernel_abi::mount::MOUNT_ATTR_NOSUID
                | kernel_abi::mount::MOUNT_ATTR_NODEV
                | kernel_abi::mount::MOUNT_ATTR_NOEXEC,
        )
        .unwrap();
        assert!(fd_get_cloexec(SLOT, mfd).unwrap());
        assert_eq!(
            fd_stat(SLOT, mfd).unwrap().mode & kernel_fs::vfs::S_IFMT,
            kernel_fs::vfs::S_IFDIR
        );
        // The mount descriptor works as a directory before being attached.
        let hidden = fd_dir_path(SLOT, mfd).unwrap().unwrap();
        assert!(vfs::is_detached_mount_path(&hidden));
        assert!(!vfs::mount_table().iter().any(|m| m.target() == hidden));

        // Reconfigure to read-only before moving it into the visible tree.
        fd_fsconfig(SLOT, fs_fd, FsConfigCommand::SetFlag { key: "ro" }).unwrap();
        fd_fsconfig(SLOT, fs_fd, FsConfigCommand::Reconfigure).unwrap();

        fd_move_mount_to(SLOT, mfd, "/mnt").unwrap();
        assert_eq!(
            fd_dir_path(SLOT, mfd).unwrap().unwrap(),
            String::from("/mnt")
        );

        let mounts = vfs::mount_table();
        let mount = mounts
            .iter()
            .find(|mount| mount.target() == "/mnt")
            .expect("tmpfs mounted at /mnt");
        assert!(mount.flags().contains(MountFlags::RDONLY));
        assert!(mount.flags().contains(MountFlags::NOSUID));
        assert!(mount.flags().contains(MountFlags::NODEV));
        assert!(mount.flags().contains(MountFlags::NOEXEC));

        // The attached tree is writable only if not read-only; this one is RO.
        assert_eq!(
            crate::vfs::open(
                "/mnt/file",
                kernel_abi::flags::OpenFlags::CREAT | kernel_abi::flags::OpenFlags::WRONLY,
                kernel_abi::types::Mode::new(0o600),
            )
            .unwrap_err(),
            KernelError::Abi(Errno::EROFS)
        );

        // A second move on the same descriptor must fail.
        assert_eq!(
            fd_move_mount_to(SLOT, mfd, "/tmp").unwrap_err(),
            KernelError::Abi(Errno::EINVAL)
        );

        let _ = crate::vfs::umount("/mnt");
        fd_close(SLOT, mfd).unwrap();
        fd_close(SLOT, fs_fd).unwrap();
        cleanup();
    }

    #[test]
    fn move_mount_validates_target_exists_and_is_a_directory() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();
        let fs_fd = fd_fsopen(SLOT, "tmpfs", false).unwrap();
        fd_fsconfig(SLOT, fs_fd, FsConfigCommand::Create).unwrap();
        let mfd = fd_fsmount(SLOT, fs_fd, false, 0).unwrap();

        assert_eq!(
            fd_move_mount_to(SLOT, mfd, "/does-not-exist").unwrap_err(),
            KernelError::NotFound
        );
        assert_eq!(
            fd_move_mount_to(SLOT, mfd, "/hello.txt").unwrap_err(),
            KernelError::Abi(Errno::ENOTDIR)
        );
        // A failed move leaves the mount detached and retryable.
        fd_move_mount_to(SLOT, mfd, "/mnt").unwrap();
        assert!(vfs::mount_table().iter().any(|m| m.target() == "/mnt"));
        let _ = vfs::umount("/mnt");

        fd_close(SLOT, mfd).unwrap();
        fd_close(SLOT, fs_fd).unwrap();
        cleanup();
    }

    #[test]
    fn closed_context_and_mount_cleanup_the_hidden_mount() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();

        let fs_fd = fd_fsopen(SLOT, "tmpfs", false).unwrap();
        assert_eq!(
            fd_fsmount(SLOT, fs_fd, false, 0).unwrap_err(),
            KernelError::Abi(Errno::EINVAL)
        );
        fd_fsconfig(SLOT, fs_fd, FsConfigCommand::Create).unwrap();
        let mfd = fd_fsmount(SLOT, fs_fd, false, 0).unwrap();
        let hidden = fd_dir_path(SLOT, mfd).unwrap().unwrap();
        fd_close(SLOT, mfd).unwrap();
        assert!(!vfs::mount_table().iter().any(|m| m.target() == hidden));
        // The internal entry is gone from the registry too.
        assert_eq!(vfs::stat_path(&hidden).unwrap_err(), KernelError::NotFound);
        fd_close(SLOT, fs_fd).unwrap();
        cleanup();
    }

    #[test]
    fn fsopen_rejects_unknown_filesystems_and_flags() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();
        assert_eq!(
            fd_fsopen(SLOT, "proc", false).unwrap_err(),
            KernelError::Abi(Errno::ENODEV)
        );
        assert_eq!(
            fd_fsopen(SLOT, "ramfs", false).unwrap_err(),
            KernelError::Abi(Errno::ENODEV)
        );
        cleanup();
    }

    #[test]
    fn invalid_fsconfig_options_and_mount_attrs_are_rejected() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();
        let fs_fd = fd_fsopen(SLOT, "tmpfs", false).unwrap();
        assert_eq!(
            fd_fsconfig(
                SLOT,
                fs_fd,
                FsConfigCommand::SetFd {
                    key: "adefinitelynotexistingmountoption",
                },
            )
            .unwrap_err(),
            KernelError::Abi(Errno::EINVAL)
        );
        assert_eq!(
            fd_fsconfig(SLOT, fs_fd, FsConfigCommand::Reconfigure).unwrap_err(),
            KernelError::Abi(Errno::EINVAL)
        );
        fd_fsconfig(SLOT, fs_fd, FsConfigCommand::Create).unwrap();
        assert_eq!(
            fd_fsmount(SLOT, fs_fd, false, 0x100).unwrap_err(),
            KernelError::Abi(Errno::EINVAL)
        );
        assert_eq!(
            fd_fsmount(
                SLOT,
                fs_fd,
                false,
                kernel_abi::mount::MOUNT_ATTR_NOATIME | kernel_abi::mount::MOUNT_ATTR_STRICTATIME,
            )
            .unwrap_err(),
            KernelError::Abi(Errno::EINVAL)
        );
        fd_close(SLOT, fs_fd).unwrap();
        // Closed context: EBADF.
        assert_eq!(
            fd_fsconfig(SLOT, fs_fd, FsConfigCommand::Create).unwrap_err(),
            KernelError::Abi(Errno::EBADF)
        );
        cleanup();
    }

    #[test]
    fn dup_shares_context_and_mount_state() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();
        let fs_fd = fd_fsopen(SLOT, "tmpfs", false).unwrap();
        let dup_fs = fd_dup(SLOT, fs_fd, 0).unwrap();
        fd_fsconfig(SLOT, dup_fs, FsConfigCommand::Create).unwrap();
        let mfd = fd_fsmount(SLOT, fs_fd, false, 0).unwrap();
        let dup_mfd = fd_dup(SLOT, mfd, 0).unwrap();

        // Closing the original mount descriptor keeps the hidden mount alive
        // through the duplicate.
        fd_close(SLOT, mfd).unwrap();
        assert!(fd_mount_fd_path(SLOT, dup_mfd).is_ok());
        fd_move_mount_to(SLOT, dup_mfd, "/mnt").unwrap();
        assert_eq!(
            fd_move_mount_to(SLOT, dup_mfd, "/tmp").unwrap_err(),
            KernelError::Abi(Errno::EINVAL)
        );
        let _ = vfs::umount("/mnt");
        fd_close(SLOT, dup_mfd).unwrap();
        fd_close(SLOT, dup_fs).unwrap();
        fd_close(SLOT, fs_fd).unwrap();
        cleanup();
    }
}
