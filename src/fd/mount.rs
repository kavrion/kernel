//! Filesystem context and mount descriptors for the new mount API.
//!
//! `fsopen(2)` creates an [`FsContext`] descriptor. `fsconfig(2)` fills its
//! options and realizes a tmpfs root on `CMD_CREATE`. `fsmount(2)` turns that
//! root into a detached mount (`FdObject::Mount`) which is attached to the
//! visible VFS by `move_mount(2)`.
//!
//! Tmpfs, procfs and sysfs are accepted. Options are validated by name and their user
//! pointers are copied by the syscall layer. Mount-flag options (`ro`, `rw`,
//! `nosuid`, `nodev`, `noexec`, atime variants) and the tmpfs data options
//! (`mode=`, `size=`, `uid=`, `gid=`, `nr_inodes=`) are forwarded and applied
//! on `CMD_CREATE` and `CMD_RECONFIGURE`; unknown recognized names stay
//! validated no-ops as before.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::mount::{DetachedMountTree, MountFlags, MountPoint};
use kernel_fs::tmpfs::Tmpfs;
use kernel_fs::vfs::FileSystem;
use kernel_fs::vfs::InodeRef;
use kernel_fs::{ProcFs, SysFs};

use crate::vfs;
use crate::vfs::permissions;

use super::table::{FdObject, fd_insert, fd_object};

/// Filesystem type realized by an [`FsContext`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FsKind {
    Tmpfs,
    Proc,
    SysFs,
}

/// A pending or realized mount context behind an `fsopen(2)` descriptor.
pub struct FsContext {
    kind: FsKind,
    ready: bool,
    root: Option<InodeRef>,
    flags: MountFlags,
    /// Detached mount targets created by `fsmount(2)` on this context, with
    /// the per-mount attributes they were created with.
    mounts: Vec<(String, MountFlags)>,
    /// Pending `mode=` option collected from `fsconfig(SET_STRING)`.
    mode: Option<String>,
    /// Pending `size=` option collected from `fsconfig(SET_STRING)`.
    size: Option<String>,
    /// Pending `uid=`/`gid=`/`nr_inodes=` options collected as strings and
    /// validated when the tmpfs instance is realized or reconfigured.
    uid: Option<String>,
    gid: Option<String>,
    nr_inodes: Option<String>,
    /// Realized tmpfs instance so reconfiguration can update its root options.
    tmpfs: Option<Tmpfs>,
}

impl FsContext {
    fn new(kind: FsKind) -> Self {
        Self {
            kind,
            ready: false,
            root: None,
            flags: MountFlags::empty(),
            mounts: Vec::new(),
            mode: None,
            size: None,
            uid: None,
            gid: None,
            nr_inodes: None,
            tmpfs: None,
        }
    }

    fn mount_data(&self) -> String {
        let mut data = String::new();
        for (key, value) in [
            ("mode", &self.mode),
            ("size", &self.size),
            ("uid", &self.uid),
            ("gid", &self.gid),
            ("nr_inodes", &self.nr_inodes),
        ] {
            let Some(value) = value else {
                continue;
            };
            if !data.is_empty() {
                data.push(',');
            }
            data.push_str(key);
            data.push('=');
            data.push_str(value);
        }
        data
    }

    fn realize(&mut self) -> KernelResult<InodeRef> {
        match self.kind {
            FsKind::Tmpfs => {
                let filesystem = Tmpfs::with_mount_data(&self.mount_data())?;
                let root = filesystem.root();
                self.tmpfs = Some(filesystem);
                Ok(root)
            }
            FsKind::Proc => {
                crate::proc_backend::install();
                let root = ProcFs::new().mount("", MountFlags::empty())?;
                Ok(root)
            }
            FsKind::SysFs => {
                let root = SysFs::new().mount("", MountFlags::empty())?;
                Ok(root)
            }
        }
    }

    fn reapply_options(&self) -> KernelResult<()> {
        if self.kind == FsKind::Tmpfs
            && let Some(tmpfs) = &self.tmpfs
        {
            tmpfs.apply_mount_data(&self.mount_data())?;
        }
        Ok(())
    }
}

/// A detached mount created by `fsmount(2)`.
///
/// Until `move_mount(2)` attaches it to a user path it lives under an internal
/// hidden target in the VFS; dropping the last descriptor removes it. Once
/// moved, `moved` is set and the descriptor cannot be moved a second time, but
/// it keeps working as a directory reference for `openat(mfd, ".", ...)`.
enum MountSource {
    /// Single mount attached at a hidden target until `move_mount`.
    Hidden(String),
    /// Detached tree cloned by `open_tree(OPEN_TREE_CLONE)`.
    Tree(DetachedMountTree),
    /// Reference to the existing mount at a path (`open_tree` without clone).
    Reference(String),
}

pub struct MountFd {
    path: String,
    root: InodeRef,
    source: MountSource,
    moved: bool,
    /// `mount_setattr` updates queued before a detached tree is attached.
    pending_attrs: Vec<(u32, u32, bool)>,
}

impl MountFd {
    fn new_hidden(path: String, root: InodeRef) -> Self {
        Self {
            path: path.clone(),
            root,
            source: MountSource::Hidden(path),
            moved: false,
            pending_attrs: Vec::new(),
        }
    }

    fn new_tree(tree: DetachedMountTree, root: InodeRef) -> Self {
        Self {
            path: String::new(),
            root,
            source: MountSource::Tree(tree),
            moved: false,
            pending_attrs: Vec::new(),
        }
    }

    fn new_reference(target: String, root: InodeRef) -> Self {
        Self {
            path: target.clone(),
            root,
            source: MountSource::Reference(target),
            moved: false,
            pending_attrs: Vec::new(),
        }
    }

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
        if !self.moved
            && let MountSource::Hidden(path) = &self.source
        {
            vfs::remove_detached_mount(path);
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
/// `"tmpfs"` and `"proc"` are supported; any other filesystem type returns
/// `ENODEV`. Procfs accepts the mount options used by systemd namespace setup
/// (`hidepid=`, `gid=`, `subset=`) and the generic VFS flag options.
pub fn fd_fsopen(slot: usize, fs_name: &str, cloexec: bool) -> KernelResult<u64> {
    permissions::require_sys_admin()?;
    let kind = match fs_name {
        "tmpfs" => FsKind::Tmpfs,
        "proc" => FsKind::Proc,
        "sysfs" => FsKind::SysFs,
        // Supported by the classic mount path. Returning ENOSYS lets
        // libmount fall back to mount(2) instead of treating the filesystem
        // as unknown.
        "ext4" | "ext3" | "ext2" | "vfat" | "fat" | "msdos" | "iso9660" | "iso" | "squashfs"
        | "overlay" | "devtmpfs" | "devpts" | "cgroup2" => {
            return Err(KernelError::NotSupported);
        }
        _ => return Err(KernelError::Abi(Errno::ENODEV)),
    };
    fd_insert(slot, FdObject::FsContext(FsContext::new(kind)), cloexec)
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

/// True for option names accepted by procfs on the new mount API.
fn is_proc_option(key: &str) -> bool {
    matches!(
        key,
        "hidepid"
            | "gid"
            | "subset"
            | "source"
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
            | "silent"
            | "loud"
    )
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

fn validate_option_key(kind: FsKind, key: &str) -> KernelResult<()> {
    let accepted = match kind {
        FsKind::Tmpfs => is_tmpfs_option(key),
        FsKind::Proc | FsKind::SysFs => is_proc_option(key),
    };
    if key.is_empty() || !accepted {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    Ok(())
}

/// Validate a procfs string option value.
fn validate_proc_value(key: &str, value: &str) -> KernelResult<()> {
    match key {
        "hidepid" => {
            if matches!(value, "0" | "1" | "2" | "invisible" | "off") {
                Ok(())
            } else {
                Err(KernelError::Abi(Errno::EINVAL))
            }
        }
        "gid" => value
            .parse::<u32>()
            .map(|_| ())
            .map_err(|_| KernelError::Abi(Errno::EINVAL)),
        "subset" => {
            if value == "pid" {
                Ok(())
            } else {
                Err(KernelError::Abi(Errno::EINVAL))
            }
        }
        _ => Ok(()),
    }
}

/// Apply a `fsconfig(2)` operation to `fd`.
pub fn fd_fsconfig(slot: usize, fd: u64, command: FsConfigCommand<'_>) -> KernelResult<()> {
    permissions::require_sys_admin()?;
    let object = fd_object(slot, fd)?;
    let mut reconfigure: Option<(MountFlags, Vec<(String, MountFlags)>)> = None;
    {
        let mut entry = object.lock();
        let FdObject::FsContext(context) = &mut *entry else {
            return Err(KernelError::Abi(Errno::EINVAL));
        };
        match command {
            FsConfigCommand::SetFlag { key } => {
                validate_option_key(context.kind, key)?;
                apply_flag_option(&mut context.flags, key);
            }
            FsConfigCommand::SetString { key, value } => {
                validate_option_key(context.kind, key)?;
                if value.len() > 4096 {
                    return Err(KernelError::Abi(Errno::EINVAL));
                }
                if matches!(context.kind, FsKind::Proc | FsKind::SysFs) {
                    validate_proc_value(key, value)?;
                } else {
                    match key {
                        "mode" => context.mode = Some(String::from(value)),
                        "size" => context.size = Some(String::from(value)),
                        "uid" => context.uid = Some(String::from(value)),
                        "gid" => context.gid = Some(String::from(value)),
                        "nr_inodes" => context.nr_inodes = Some(String::from(value)),
                        _ => {}
                    }
                }
            }
            FsConfigCommand::SetBinary { key } => {
                validate_option_key(context.kind, key)?;
            }
            FsConfigCommand::SetPath { key, value } => {
                validate_option_key(context.kind, key)?;
                if value.len() > 4096 {
                    return Err(KernelError::Abi(Errno::EINVAL));
                }
            }
            FsConfigCommand::SetFd { key } => {
                validate_option_key(context.kind, key)?;
            }
            FsConfigCommand::Create => {
                if !context.ready {
                    let root = context.realize()?;
                    context.root = Some(root);
                    context.ready = true;
                } else {
                    // A repeated `CMD_CREATE` also re-applies the pending
                    // flags, which doubles as the compatibility path for
                    // callers using the compressed legacy command number.
                    context.reapply_options()?;
                    reconfigure = Some((context.flags, context.mounts.clone()));
                }
            }
            FsConfigCommand::CreateExclusive => {
                if context.ready {
                    return Err(KernelError::Abi(Errno::EINVAL));
                }
                let root = context.realize()?;
                context.root = Some(root);
                context.ready = true;
            }
            FsConfigCommand::Reconfigure => {
                if !context.ready {
                    return Err(KernelError::Abi(Errno::EINVAL));
                }
                context.reapply_options()?;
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
    permissions::require_sys_admin()?;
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
    let mount = MountFd::new_hidden(hidden.clone(), root);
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

/// Install a detached tree from `open_tree(OPEN_TREE_CLONE)` as a mount fd.
pub fn fd_open_tree_detached(
    slot: usize,
    tree: DetachedMountTree,
    cloexec: bool,
) -> KernelResult<u64> {
    let root = tree.root_inode().ok_or(KernelError::NotFound)?;
    fd_insert(
        slot,
        FdObject::Mount(MountFd::new_tree(tree, root)),
        cloexec,
    )
}

/// Install a reference mount fd from `open_tree` without `OPEN_TREE_CLONE`.
pub fn fd_open_tree_reference(
    slot: usize,
    mount: MountPoint,
    target: String,
    cloexec: bool,
) -> KernelResult<u64> {
    let root = Arc::clone(mount.root());
    fd_insert(
        slot,
        FdObject::Mount(MountFd::new_reference(target, root)),
        cloexec,
    )
}

/// Whether `fd` is a mount descriptor (`fsmount`/`open_tree`), open or moved.
pub fn fd_is_mount_object(slot: usize, fd: u64) -> KernelResult<bool> {
    let object = fd_object(slot, fd)?;
    let entry = object.lock();
    Ok(matches!(&*entry, FdObject::Mount(_)))
}

/// Apply `mount_setattr(2)` attributes through a mount descriptor.
///
/// Hidden single mounts and moved mounts update their namespace entry
/// immediately; detached trees from `open_tree(OPEN_TREE_CLONE)` queue the
/// validated update and apply it once `move_mount` attaches the tree.
pub fn fd_mount_setattr(
    slot: usize,
    fd: u64,
    attr_set: u32,
    attr_clr: u32,
    recursive: bool,
) -> KernelResult<()> {
    permissions::require_sys_admin()?;
    kernel_fs::mount::MountAttrUpdate::new(attr_set, attr_clr).validate()?;
    let object = fd_object(slot, fd)?;
    let target = {
        let mut entry = object.lock();
        match &mut *entry {
            FdObject::Mount(mount) if mount.is_moved() => Some(String::from(mount.path())),
            FdObject::Mount(mount) => match &mount.source {
                MountSource::Hidden(path) => Some(path.clone()),
                MountSource::Reference(path) => Some(path.clone()),
                MountSource::Tree(_) => {
                    mount.pending_attrs.push((attr_set, attr_clr, recursive));
                    None
                }
            },
            _ => return Err(KernelError::Abi(Errno::EINVAL)),
        }
    };
    match target {
        Some(path) => vfs::set_mount_attrs(&path, attr_set, attr_clr, recursive),
        None => Ok(()),
    }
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
    permissions::require_sys_admin()?;
    let object = fd_object(slot, mount_fd)?;
    enum Source {
        Hidden(String),
        Tree(DetachedMountTree),
        Reference(String),
    }
    let source = {
        let entry = object.lock();
        match &*entry {
            FdObject::Mount(mount) if !mount.is_moved() => match &mount.source {
                MountSource::Hidden(path) => Source::Hidden(path.clone()),
                MountSource::Tree(tree) => Source::Tree(tree.clone()),
                MountSource::Reference(path) => Source::Reference(path.clone()),
            },
            _ => return Err(KernelError::Abi(Errno::EINVAL)),
        }
    };
    match source {
        Source::Hidden(path) => vfs::move_detached_mount(&path, target)?,
        Source::Tree(tree) => vfs::attach_detached_tree(&tree, target)?,
        Source::Reference(path) => {
            if path == target {
                return Err(KernelError::InvalidArgument);
            }
            vfs::move_mount_path(&path, target)?;
        }
    }
    let pending = {
        let mut entry = object.lock();
        if let FdObject::Mount(mount) = &mut *entry {
            mount.moved = true;
            mount.path = String::from(target);
            core::mem::take(&mut mount.pending_attrs)
        } else {
            Vec::new()
        }
    };
    for (attr_set, attr_clr, recursive) in pending {
        crate::vfs::set_mount_attrs(target, attr_set, attr_clr, recursive)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
