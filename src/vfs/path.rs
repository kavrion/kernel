//! Path resolution, metadata, devtmpfs virtual links and inode identities.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::mount::MountFlags;
use kernel_fs::path;
use kernel_fs::vfs::{
    Credentials as FsCredentials, FileType, Inode, InodeRef, S_IFDIR, S_IFLNK, walk_mount_as,
    walk_mount_nofollow_as,
};

use crate::vfs::mount::mount_id_of_path;
use crate::vfs::namespace::{mount_snapshot_current, with_vfs_read};
use crate::vfs::permissions::current_fs_credentials;
use crate::vfs::state::Metadata;

/// Encode `(major, minor)` in the Linux `dev_t` layout used by `st_rdev`.
fn encode_rdev(major: u32, minor: u32) -> u64 {
    let low_minor = u64::from(minor & 0xff);
    let major_bits = u64::from(major & 0xfff) << 8;
    let high_minor = u64::from(minor & !0xff) << 12;
    major_bits | low_minor | high_minor
}

/// `dev_t` for a device node path inside devtmpfs, when it names one.
fn devfs_rdev(path: &str) -> u64 {
    let Some(position) = path.rfind("/dev/") else {
        return 0;
    };
    let relative = &path[position + 5..];
    if relative.is_empty() {
        return 0;
    }
    let numbers = if let Some(pair) = kernel_fs::devfs::fixed_device_numbers(relative) {
        Some(pair)
    } else if let Some((_, major, minor)) = kernel_fs::devfs::char_device_numbers()
        .into_iter()
        .find(|(name, _, _)| name == relative)
    {
        Some((major, minor))
    } else {
        kernel_fs::devfs::block_device_numbers(relative)
    };
    numbers.map_or(0, |(major, minor)| encode_rdev(major, minor))
}

/// Fill `rdev` for a descriptor opened through a devtmpfs device node.
pub(crate) fn apply_devfs_rdev(meta: &mut Metadata, path: &str) {
    if meta.rdev == 0 {
        meta.rdev = devfs_rdev(path);
    }
}

/// Synthetic symlinks created for the devtmpfs `char`/`block` directories.
pub(crate) static DEV_LINKS: SpinLock<alloc::collections::BTreeMap<String, String>> =
    SpinLock::new(alloc::collections::BTreeMap::new());

/// Split `.../dev/char[/name]` or `.../dev/block[/name]` into its kind and leaf.
pub(crate) fn dev_virtual_path(path: &str) -> Option<(&'static str, Option<&str>)> {
    let position = path.rfind("/dev/")?;
    let rest = &path[position + 5..];
    let (kind, tail) = if let Some(tail) = rest.strip_prefix("char") {
        ("char", tail)
    } else {
        let tail = rest.strip_prefix("block")?;
        ("block", tail)
    };
    if tail.is_empty() {
        return Some((kind, None));
    }
    let name = tail.strip_prefix('/')?;
    if name.is_empty() || name.contains('/') {
        return None;
    }
    Some((kind, Some(name)))
}

pub(crate) fn dev_virtual_dir_meta() -> Metadata {
    Metadata {
        dev: u64::MAX,
        ino: 1,
        mode: S_IFDIR | 0o755,
        nlink: 2,
        ..Metadata::default()
    }
}

pub(crate) fn dev_virtual_link_target(path: &str) -> Option<String> {
    DEV_LINKS.lock().get(path).cloned()
}

pub(crate) fn dev_virtual_meta(path: &str) -> Option<Metadata> {
    match dev_virtual_path(path)? {
        (_, None) => Some(dev_virtual_dir_meta()),
        (_, Some(_)) => {
            let target = dev_virtual_link_target(path)?;
            Some(Metadata {
                dev: u64::MAX,
                ino: 2,
                mode: S_IFLNK | 0o777,
                size: target.len() as u64,
                nlink: 1,
                ..Metadata::default()
            })
        }
    }
}

pub(crate) fn metadata_for(inode: &dyn Inode) -> Metadata {
    let dev = inode
        .filesystem_id()
        .filter(|id| *id != 0)
        .unwrap_or(u64::MAX);
    Metadata {
        dev,
        rdev: inode.rdev(),
        ino: inode.ino().get(),
        mode: inode.mode().get(),
        size: inode.size(),
        blocks: inode.blocks(),
        uid: inode.uid(),
        gid: inode.gid(),
        nlink: inode.nlink(),
        atime: inode.atime(),
        mtime: inode.mtime(),
        ctime: inode.ctime(),
    }
}

/// Stable identity of one filesystem object: `(filesystem_key, ino)`.
pub(crate) type InodeKey = (u64, u64);

/// Resolved object identity used by inotify and other change hooks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct InodeIdentity {
    pub key: InodeKey,
    pub mount_id: u64,
    pub mode: u32,
    pub nlink: u32,
}

/// High bit marking a key synthesized from a covering mount id.
const MOUNT_KEY_FLAG: u64 = 1 << 63;
/// Domain for inodes that have neither a filesystem id nor a path.
const DETACHED_KEY_FLAG: u64 = 1 << 62;
/// Domain for the devtmpfs virtual `char`/`block` links.
const VIRTUAL_KEY_FLAG: u64 = 1 << 61;

fn inode_identity_with_mount(inode: &dyn Inode, mount_id: u64) -> InodeIdentity {
    let ino = inode.ino().get();
    let key = if let Some(id) = inode.cache_id() {
        id
    } else if let Some(fs_id) = inode.filesystem_id().filter(|id| *id != 0) {
        (fs_id, ino)
    } else if mount_id != 0 {
        (MOUNT_KEY_FLAG | (mount_id & !MOUNT_KEY_FLAG), ino)
    } else {
        (DETACHED_KEY_FLAG, ino)
    };
    InodeIdentity {
        key,
        mount_id,
        mode: inode.mode().get(),
        nlink: inode.nlink(),
    }
}

/// Build the stable identity of `inode`, deriving a synthetic mount key from
/// `path` when the filesystem does not expose its own identifier.
pub(crate) fn identity_for_inode(inode: &dyn Inode, path: Option<&str>) -> InodeIdentity {
    let mount_id = path.and_then(mount_id_of_path).unwrap_or(0);
    inode_identity_with_mount(inode, mount_id)
}

fn path_fingerprint(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn virtual_identity(path: &str, meta: &Metadata) -> InodeIdentity {
    let mount_id = mount_id_of_path(path).unwrap_or(0);
    let key = (
        VIRTUAL_KEY_FLAG | (path_fingerprint(path.as_bytes()) & !VIRTUAL_KEY_FLAG),
        meta.ino,
    );
    InodeIdentity {
        key,
        mount_id,
        mode: meta.mode,
        nlink: meta.nlink,
    }
}

/// Resolve `path` to its stable identity, optionally following a final symlink.
pub(crate) fn identity_at(path: &str, follow_final: bool) -> KernelResult<InodeIdentity> {
    if path.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    let absolute = path::resolve_at("/", path)?;
    if follow_final {
        if let Some(target) = dev_virtual_link_target(&absolute) {
            let parent = absolute.rsplit_once('/').map_or("/", |(parent, _)| parent);
            let resolved = path::resolve_at(parent, &target)?;
            if resolved == absolute {
                return Err(KernelError::Abi(Errno::ELOOP));
            }
            return identity_at(&resolved, true);
        }
        if matches!(dev_virtual_path(&absolute), Some((_, None))) {
            return Ok(virtual_identity(&absolute, &dev_virtual_dir_meta()));
        }
    } else if let Some(meta) = dev_virtual_meta(&absolute) {
        return Ok(virtual_identity(&absolute, &meta));
    }
    let (mount, normalized) = mount_snapshot_current(&absolute)?;
    let inode = if follow_final {
        kernel_fs::vfs::walk_mount(&mount, &normalized)?
    } else {
        kernel_fs::vfs::walk_mount_nofollow(&mount, &normalized)?
    };
    Ok(inode_identity_with_mount(&*inode, mount.id()))
}

/// Resolve the parent directory identity of `path` and the child basename.
pub(crate) fn parent_identity(path: &str) -> KernelResult<(InodeIdentity, String)> {
    let absolute = path::resolve_at("/", path)?;
    let (parent, name) = path::split_parent(&absolute)?;
    let identity = identity_at(parent, true)?;
    Ok((identity, String::from(name)))
}

/// Translate a global cwd into the path the logical-root walker expects.
fn logical_cwd(root: &str, cwd: &str) -> String {
    if root == "/" {
        return String::from(cwd);
    }
    if cwd == root {
        return String::from("/");
    }
    match cwd.strip_prefix(root) {
        Some(rest) if rest.starts_with('/') => String::from(rest),
        _ => String::from("/"),
    }
}

/// Build the absolute logical path for `cwd` + `path`.
fn logical_absolute(cwd: &str, path: &str) -> KernelResult<String> {
    if path.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    if path.starts_with('/') {
        return path::normalize(path);
    }
    let base = path::normalize(cwd)?;
    let joined = if base == "/" {
        format!("/{path}")
    } else {
        format!("{base}/{path}")
    };
    path::normalize(&joined)
}

/// Resolve `path` as seen from inside the logical root `root`.
pub(crate) fn resolve_root_path(
    root: &str,
    cwd: &str,
    path: &str,
    follow_final: bool,
) -> KernelResult<String> {
    if path.starts_with('/') {
        let normalized = path::normalize(path)?;
        let global = if root == "/" {
            normalized
        } else {
            let mut combined = String::with_capacity(root.len() + normalized.len());
            combined.push_str(root);
            combined.push_str(&normalized);
            combined
        };
        if crate::vfs::namespace_magic_ref(&global).is_some() {
            return Ok(global);
        }
    }
    let cwd = logical_cwd(root, cwd);
    let creds = current_fs_credentials();
    with_vfs_read(|vfs| {
        match vfs.resolve_from_root_with_as(root, &cwd, path, follow_final, &creds) {
            Ok((_, canonical)) => Ok(canonical),
            Err(KernelError::NotFound) => {
                if follow_final
                    && vfs
                        .resolve_from_root_with_as(root, &cwd, path, false, &creds)
                        .is_ok()
                {
                    return Err(KernelError::NotFound);
                }
                let logical = logical_absolute(&cwd, path)?;
                if dev_virtual_path(&logical).is_some() {
                    return if root == "/" {
                        Ok(logical)
                    } else {
                        Ok(format!("{root}{logical}"))
                    };
                }
                let (parent, name) = match path::split_parent(&logical) {
                    Ok(split) => split,
                    Err(_) => return Err(KernelError::NotFound),
                };
                let (_, canonical_parent) =
                    vfs.resolve_from_root_with_as(root, "/", parent, true, &creds)?;
                if canonical_parent == "/" {
                    Ok(format!("/{name}"))
                } else {
                    Ok(format!("{canonical_parent}/{name}"))
                }
            }
            Err(error) => Err(error),
        }
    })
}

/// Express a canonical global path as a path inside the logical root.
pub(crate) fn root_relative_global(root: &str, path: &str) -> KernelResult<String> {
    let normalized = path::normalize(path)?;
    if root == "/" {
        return Ok(normalized);
    }
    if normalized == root {
        return Ok(String::from("/"));
    }
    match normalized.strip_prefix(root) {
        Some(rest) if rest.starts_with('/') => Ok(String::from(rest)),
        _ => Ok(normalized),
    }
}

/// Report metadata for `path`.
pub fn stat_path(path: &str) -> KernelResult<Metadata> {
    if path.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    let absolute = path::resolve_at("/", path)?;
    if let Some(result) = crate::vfs::namespace_magic_meta(&absolute) {
        return result;
    }
    if let Some((_, None)) = dev_virtual_path(&absolute) {
        return Ok(dev_virtual_dir_meta());
    }
    if let Some(target) = dev_virtual_link_target(&absolute) {
        let parent = absolute.rsplit_once('/').map_or("/", |(parent, _)| parent);
        let resolved = path::resolve_at(parent, &target)?;
        if resolved == absolute {
            return Err(KernelError::Abi(Errno::ELOOP));
        }
        return stat_path(&resolved);
    }
    let (mount, normalized) = mount_snapshot_current(&absolute)?;
    let creds = current_fs_credentials();
    let inode = walk_mount_as(&mount, &normalized, &creds)?;
    let mut meta = metadata_for(inode.as_ref());
    if mount.fs_name() == "devtmpfs" {
        apply_devfs_rdev(&mut meta, &normalized);
    }
    Ok(meta)
}

/// Report metadata for `path` without following a final symbolic link.
pub fn lstat_path(path: &str) -> KernelResult<Metadata> {
    if path.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    let absolute = path::resolve_at("/", path)?;
    if let Some(result) = crate::vfs::namespace_magic_meta(&absolute) {
        return result;
    }
    if let Some(meta) = dev_virtual_meta(&absolute) {
        return Ok(meta);
    }
    let (mount, normalized) = mount_snapshot_current(&absolute)?;
    let creds = current_fs_credentials();
    let inode = walk_mount_nofollow_as(&mount, &normalized, &creds)?;
    let mut meta = metadata_for(inode.as_ref());
    if mount.fs_name() == "devtmpfs" {
        apply_devfs_rdev(&mut meta, &normalized);
    }
    Ok(meta)
}

/// Read the payload of the symbolic link at `path`.
pub fn readlink(path: &str) -> KernelResult<Vec<u8>> {
    if path.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    let absolute = path::resolve_at("/", path)?;
    if let Some(result) = crate::vfs::namespace_magic_link(&absolute) {
        return result;
    }
    if let Some(target) = dev_virtual_link_target(&absolute) {
        return Ok(target.into_bytes());
    }
    let (mount, normalized) = mount_snapshot_current(&absolute)?;
    let creds = current_fs_credentials();
    let inode = walk_mount_nofollow_as(&mount, &normalized, &creds)?;
    readlink_inode(inode.as_ref())
}

/// Read the target of an inode that must be a symbolic link.
///
/// Shared by path-based `readlink(2)` and `readlinkat(fd, "", ...)` on an
/// `O_PATH|O_NOFOLLOW` descriptor.
pub(crate) fn readlink_inode(inode: &dyn Inode) -> KernelResult<Vec<u8>> {
    if inode.file_type() != FileType::Symlink {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let size = usize::try_from(inode.size().min(path::MAX_PATH_LEN as u64))
        .map_err(|_| KernelError::NoMemory)?;
    let mut target = Vec::new();
    target
        .try_reserve_exact(size)
        .map_err(|_| KernelError::NoMemory)?;
    target.resize(size, 0);
    let read = inode.read(0, &mut target)?;
    target.truncate(read);
    Ok(target)
}

/// Resolve `path` to its inode without enforcing the mount's read-only flag.
pub fn inode_at(path: &str) -> KernelResult<InodeRef> {
    let absolute = path::resolve_at("/", path)?;
    let (mount, normalized) = mount_snapshot_current(&absolute)?;
    let creds = current_fs_credentials();
    walk_mount_as(&mount, &normalized, &creds)
}

/// Resolve `path` and require its mount to be writable.
pub(crate) fn target_for_mutation(path: &str) -> KernelResult<InodeRef> {
    let absolute = path::resolve_at("/", path)?;
    let (mount, normalized) = mount_snapshot_current(&absolute)?;
    if mount.flags().contains(MountFlags::RDONLY) {
        return Err(KernelError::Abi(Errno::EROFS));
    }
    let creds = current_fs_credentials();
    walk_mount_as(&mount, &normalized, &creds)
}

/// Resolve the final component of `path` without following a symlink and
/// require it to be on a writable mount.
pub(crate) fn target_for_mutation_nofollow(path: &str) -> KernelResult<InodeRef> {
    let absolute = path::resolve_at("/", path)?;
    let (mount, normalized) = mount_snapshot_current(&absolute)?;
    if mount.flags().contains(MountFlags::RDONLY) {
        return Err(KernelError::Abi(Errno::EROFS));
    }
    let creds = current_fs_credentials();
    walk_mount_nofollow_as(&mount, &normalized, &creds)
}

/// Resolve the parent directory of `path` and require it to be writable.
pub(crate) fn mutable_parent_with(
    path: &str,
    creds: &FsCredentials,
) -> KernelResult<(InodeRef, String)> {
    let absolute = path::resolve_at("/", path)?;
    let (mount, _) = mount_snapshot_current(&absolute)?;
    if mount.flags().contains(MountFlags::RDONLY) {
        return Err(KernelError::Abi(Errno::EROFS));
    }
    with_vfs_read(|vfs| vfs.parent_as(&absolute, creds))
}
