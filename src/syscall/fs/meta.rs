//! Metadata, statx, access and statfs syscalls.

use alloc::string::String;
use core::mem::size_of;

use kernel_abi::Errno;
use kernel_abi::flags::StatxMask;
use kernel_abi::statfs as magic;
use kernel_abi::structs::{Fsid, Stat, Statfs, Statx, StatxTimestamp, Timespec};
use kernel_abi::types::{Mode, at};
use kernel_core::{KernelError, KernelResult};
use kernel_fs::mount::{MountFlags, MountPoint};
use kernel_fs::path::MAX_PATH_LEN;
use kernel_fs::vfs::InodeRef;

use crate::vfs::Metadata;

use super::super::user::{user_cstr, user_slice_mut, write_user};
use super::path::{
    decode_dirfd, resolve_dirfd, resolve_dirfd_nofollow, resolve_user_path,
    resolve_user_path_nofollow,
};

/// Linux `CGROUP2_SUPER_MAGIC`, reported for a mounted `cgroup2` hierarchy.
const CGROUP2_SUPER_MAGIC: i64 = 0x6367_7270;
/// Linux `MSDOS_SUPER_MAGIC`, reported for mounted `vfat`/FAT filesystems.
const MSDOS_SUPER_MAGIC: i64 = 0x0000_4d44;

/// `stat(path, buf)` and `lstat(path, buf)`: the final component is not
/// followed by the walk, so a symlink reports its own mode and size.
/// both perform the same lookup. Relative paths resolve against the cwd.
pub(crate) fn sys_stat(ptr: u64, buf: u64) -> i64 {
    let path = match user_cstr(ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_user_path(&path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let metadata = match crate::vfs::stat_path(&absolute) {
        Ok(metadata) => metadata,
        Err(error) => return error.as_errno().as_i64(),
    };
    write_user(buf, stat_to_abi(metadata))
}

/// `fstat(fd, buf)`.
pub(crate) fn sys_fstat(fd: u64, buf: u64) -> i64 {
    let metadata = match crate::vfs::stat_fd(fd) {
        Ok(metadata) => metadata,
        Err(error) => return error.as_errno().as_i64(),
    };
    write_user(buf, stat_to_abi(metadata))
}

/// Resolve the path argument of a `*at` syscall and report its metadata.
///
/// Resolution is shared through [`resolve_dirfd`]. An empty path with
/// `AT_EMPTY_PATH` stats the descriptor itself; without the flag it is
/// `ENOENT`.
pub(crate) fn metadata_at(dirfd: i64, path: &str, flags: u32) -> KernelResult<Metadata> {
    let dirfd = i64::from(dirfd as u32 as i32);
    if path.is_empty() {
        if flags & at::EMPTY_PATH as u32 == 0 {
            return Err(KernelError::Abi(Errno::ENOENT));
        }
        return crate::vfs::stat_fd(dirfd as u64);
    }
    let nofollow = flags & at::SYMLINK_NOFOLLOW as u32 != 0;
    let absolute = if nofollow {
        resolve_dirfd_nofollow(dirfd, path)
    } else {
        resolve_dirfd(dirfd, path)
    }
    .map_err(KernelError::Abi)?;
    if nofollow {
        crate::vfs::lstat_path(&absolute)
    } else {
        crate::vfs::stat_path(&absolute)
    }
}

/// `lstat(path, buf)`: like [`sys_stat`] but keeps the final symbolic link.
pub(crate) fn sys_lstat(ptr: u64, buf: u64) -> i64 {
    let path = match user_cstr(ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_user_path_nofollow(&path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match crate::vfs::lstat_path(&absolute) {
        Ok(metadata) => write_user(buf, stat_to_abi(metadata)),
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `newfstatat(dirfd, path, buf, flags)`.
pub(crate) fn sys_newfstatat(dirfd: u64, ptr: u64, buf: u64, flags: u64) -> i64 {
    let dirfd = decode_dirfd(dirfd);
    let path = match user_cstr(ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let metadata = match metadata_at(dirfd, &path, flags as u32) {
        Ok(metadata) => metadata,
        Err(error) => return error.as_errno().as_i64(),
    };
    write_user(buf, stat_to_abi(metadata))
}

/// `STATX_ATTR_MOUNT_ROOT`: the queried path is the root of a mount.
const STATX_ATTR_MOUNT_ROOT: u64 = 0x0000_2000;

/// Path recorded by the file descriptor behind an `AT_EMPTY_PATH` lookup.
///
/// Only regular VFS files keep the path they were opened through; synthetic
/// descriptors (pipes, consoles, pidfds, sockets) return `None`. `statx` then
/// falls back to the root mount as a stand-in for the anonymous-inode mount
/// that this kernel does not model, so a requested mount ID is still nonzero.
fn fd_recorded_path(dirfd: i64) -> Option<String> {
    let fd = u64::try_from(dirfd).ok()?;
    let slot = crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0);
    match crate::fd::fd_fs_class(slot, fd) {
        Ok(crate::fd::FdFsClass::File(Some(path))) => Some(path),
        _ => None,
    }
}

/// Apply the mount identity and mount-root attribute to a `statx` answer.
///
/// `STATX_MNT_ID` and `STATX_MNT_ID_UNIQUE` are reported only when the caller
/// asks for them. This kernel assigns one monotonic ID per mount and never
/// recycles it, so both bits carry the same value; that is documented in the
/// technical docs. The mount-root attribute is independent of the mask, like
/// the other attribute bits.
fn apply_statx_mount(abi: &mut Statx, mask: u64, mount: Option<&MountPoint>, path: Option<&str>) {
    // The kernel supports MOUNT_ROOT regardless of this path having a mount.
    abi.stx_attributes_mask |= STATX_ATTR_MOUNT_ROOT;
    let Some(mount) = mount else {
        return;
    };
    let requested = u64::from(StatxMask::MNT_ID.bits() | StatxMask::MNT_ID_UNIQUE.bits());
    let requested = u32::try_from(mask & requested).unwrap_or(0);
    if requested != 0 {
        abi.stx_mnt_id = mount.id();
        abi.stx_mask |= requested;
    }
    if path == Some(mount.target()) {
        abi.stx_attributes |= STATX_ATTR_MOUNT_ROOT;
    }
}

/// Resolve the `statx` answer without touching user memory.
///
/// Split from [`sys_statx`] so host tests can inspect the mask, mount ID and
/// attributes without mapping a user buffer.
fn statx_answer(dirfd: i64, path: &str, flags: u64, mask: u64) -> KernelResult<Statx> {
    let nofollow = flags & at::SYMLINK_NOFOLLOW as u64 != 0;
    let absolute = if path.is_empty() {
        None
    } else if nofollow {
        resolve_dirfd_nofollow(dirfd, path).ok()
    } else {
        resolve_dirfd(dirfd, path).ok()
    };
    let mount_path = match absolute {
        Some(path) => Some(path),
        None if path.is_empty() => fd_recorded_path(dirfd),
        None => None,
    };
    let metadata = metadata_at(dirfd, path, flags as u32)?;
    let mounts = crate::vfs::mount_table();
    let mount = mount_path
        .as_deref()
        .and_then(|path| kernel_fs::mount::covering_mount(&mounts, path))
        .or_else(|| kernel_fs::mount::covering_mount(&mounts, "/"));
    let mut abi = statx_to_abi(metadata);
    apply_statx_mount(&mut abi, mask, mount, mount_path.as_deref());
    Ok(abi)
}

/// `statx(dirfd, path, flags, mask, buf)`.
///
/// Resolution is the same as [`metadata_at`]: absolute paths ignore the
/// descriptor, `AT_FDCWD` resolves against the cwd, a real directory descriptor
/// resolves relative names against its recorded path and an empty path with
/// `AT_EMPTY_PATH` stats the descriptor itself.
/// The call always reports `STATX_BASIC_STATS`; `STATX_MNT_ID` and
/// `STATX_MNT_ID_UNIQUE` are added to `stx_mask` and `stx_mnt_id` when the
/// caller requests them and a mount covers the path. `STATX_ATTR_MOUNT_ROOT`
/// is reported for a mount target. The output is exactly 256 bytes.
pub(crate) fn sys_statx(dirfd: u64, ptr: u64, flags: u64, mask: u64, buf: u64) -> i64 {
    let dirfd = decode_dirfd(dirfd);
    // Validate the output buffer before walking the path so a bad pointer is
    // EFAULT even when the path is missing.
    if user_slice_mut(buf, size_of::<Statx>()).is_none() {
        return Errno::EFAULT.as_i64();
    }
    let path = match user_cstr(ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    match statx_answer(dirfd, &path, flags, mask) {
        Ok(abi) => write_user(buf, abi),
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `access(path, mode)`: check existence and DAC for `mode`.
pub(crate) fn sys_access(ptr: u64, mode: u64) -> i64 {
    let path = match user_cstr(ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_user_path(&path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let mode = Mode::new((mode as u32) & 0o7);
    match crate::vfs::access_path_mode(&absolute, mode) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `faccessat(dirfd, path, mode)`: same resolution as `newfstatat`, no buffer.
///
/// The plain syscall carries no flags, so empty paths are not resolved through
/// `AT_EMPTY_PATH`.
pub(crate) fn sys_faccessat(dirfd: u64, ptr: u64, mode: u64) -> i64 {
    let dirfd = decode_dirfd(dirfd);
    let path = match user_cstr(ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_dirfd(dirfd, &path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let mode = Mode::new((mode as u32) & 0o7);
    match crate::vfs::access_path_mode(&absolute, mode) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `faccessat2(dirfd, path, mode, flags)`: access with Linux2 flags.
///
/// The kernel has no permission model yet, so a non-empty path only checks
/// existence and the final-symlink policy. Empty paths with `AT_EMPTY_PATH`
/// validate the descriptor itself; this is what glibc's `access_fd(fd, "",
/// AT_EMPTY_PATH)` needs.
pub(crate) fn sys_faccessat2(dirfd: u64, ptr: u64, mode: u64, flags: u64) -> i64 {
    const AT_EACCESS: u32 = 0x200;
    const AT_SYMLINK_NOFOLLOW: u32 = at::SYMLINK_NOFOLLOW as u32;
    const AT_EMPTY_PATH: u32 = at::EMPTY_PATH as u32;
    let flags = match u32::try_from(flags) {
        Ok(flags) if flags & !(AT_EACCESS | AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) == 0 => flags,
        _ => return Errno::EINVAL.as_i64(),
    };
    let dirfd = decode_dirfd(dirfd);
    let path = match user_cstr(ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    if path.is_empty() {
        if flags & AT_EMPTY_PATH == 0 {
            return Errno::ENOENT.as_i64();
        }
        let Ok(fd) = u64::try_from(dirfd) else {
            return Errno::EBADF.as_i64();
        };
        if !crate::vfs::is_open(fd) {
            return Errno::EBADF.as_i64();
        }
        return match crate::vfs::access_fd_mode(fd, Mode::new((mode as u32) & 0o7)) {
            Ok(()) => 0,
            Err(error) => error.as_errno().as_i64(),
        };
    }
    let absolute = if flags & AT_SYMLINK_NOFOLLOW != 0 {
        resolve_dirfd_nofollow(dirfd, &path)
    } else {
        resolve_dirfd(dirfd, &path)
    };
    let absolute = match absolute {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let mode = Mode::new((mode as u32) & 0o7);
    let result = if flags & AT_SYMLINK_NOFOLLOW != 0 {
        crate::vfs::access_path_mode_nofollow(&absolute, mode)
    } else {
        crate::vfs::access_path_mode(&absolute, mode)
    };
    match result {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// Synthetic major number used for every filesystem device identifier.
const FILESYSTEM_DEV_MAJOR: u32 = 0xfe;
/// Width of the filesystem device minor (24 bits).
const FILESYSTEM_DEV_MINOR_MASK: u64 = 0x00ff_ffff;

/// Split a portable VFS device id into `(major, minor)`.
fn filesystem_dev_major_minor(dev: u64) -> (u32, u32) {
    if dev == 0 {
        (0, 0)
    } else {
        (
            FILESYSTEM_DEV_MAJOR,
            (dev & FILESYSTEM_DEV_MINOR_MASK) as u32,
        )
    }
}

/// Encode `(major, minor)` in the Linux x86_64 `st_dev` layout.
fn encode_st_dev(dev: u64) -> u64 {
    let (major, minor) = filesystem_dev_major_minor(dev);
    if major == 0 && minor == 0 {
        return 0;
    }
    let major = u64::from(major & 0xfff) << 8;
    let minor_low = u64::from(minor & 0xff);
    let minor_high = u64::from(minor & !0xff) << 12;
    major | minor_low | minor_high
}

/// Split a Linux `dev_t` value into `(major, minor)`.
fn decode_dev(dev: u64) -> (u32, u32) {
    if dev == 0 {
        return (0, 0);
    }
    let raw = (dev & 0xffff_ffff) as u32;
    let major = (raw >> 8) & 0xfff;
    let minor = (raw & 0xff) | ((raw >> 12) & 0xfff00);
    (major, minor)
}

/// Build the Linux x86_64 `struct stat` from the portable VFS metadata.
///
/// `st_dev` identifies the filesystem instance and `st_rdev` the device node
/// numbers. Owner, link count and timestamp fields come from the inode;
/// drivers that do not track them use the trait defaults. `st_blocks` uses
/// 512-byte units.
fn reported_blocks(meta: &Metadata) -> u64 {
    if meta.blocks != 0 || meta.size == 0 {
        meta.blocks
    } else {
        meta.size.saturating_add(511) / 512
    }
}

pub fn stat_to_abi(meta: Metadata) -> Stat {
    let size = meta.size.min(i64::MAX as u64) as i64;
    let blocks = reported_blocks(&meta).min(i64::MAX as u64) as i64;
    Stat {
        st_dev: encode_st_dev(meta.dev),
        st_ino: meta.ino,
        st_nlink: u64::from(meta.nlink),
        st_mode: meta.mode,
        st_uid: meta.uid,
        st_gid: meta.gid,
        __pad0: 0,
        st_rdev: meta.rdev,
        st_size: size,
        st_blksize: 4096,
        st_blocks: blocks,
        st_atim: meta.atime,
        st_mtim: meta.mtime,
        st_ctim: meta.ctime,
        __unused: [0; 3],
    }
}

fn statx_timestamp(time: Timespec) -> StatxTimestamp {
    StatxTimestamp {
        tv_sec: time.tv_sec,
        tv_nsec: u32::try_from(time.tv_nsec).unwrap_or(0),
        __reserved: 0,
    }
}

/// Build the Linux x86_64 `struct statx` from the portable VFS metadata.
///
/// `stx_mask` is `STATX_BASIC_STATS`; ownership, link count and timestamps come
/// from the inode (root/1/zero for drivers with defaults). The filesystem
/// device is reported in `stx_dev_major`/`stx_dev_minor` and device nodes in
/// `stx_rdev_major`/`stx_rdev_minor`. `stx_blocks` uses 512-byte units. The
/// result is exactly the 256 bytes userspace expects.
pub fn statx_to_abi(meta: Metadata) -> Statx {
    let zero = StatxTimestamp::default();
    let (dev_major, dev_minor) = filesystem_dev_major_minor(meta.dev);
    let (rdev_major, rdev_minor) = decode_dev(meta.rdev);
    Statx {
        stx_mask: StatxMask::BASIC_STATS.bits(),
        stx_blksize: 4096,
        stx_attributes: 0,
        stx_nlink: meta.nlink,
        stx_uid: meta.uid,
        stx_gid: meta.gid,
        stx_mode: (meta.mode & 0xffff) as u16,
        __spare0: [0; 1],
        stx_ino: meta.ino,
        stx_size: meta.size,
        stx_blocks: reported_blocks(&meta),
        stx_attributes_mask: 0,
        stx_atime: statx_timestamp(meta.atime),
        stx_btime: zero,
        stx_ctime: statx_timestamp(meta.ctime),
        stx_mtime: statx_timestamp(meta.mtime),
        stx_rdev_major: rdev_major,
        stx_rdev_minor: rdev_minor,
        stx_dev_major: dev_major,
        stx_dev_minor: dev_minor,
        stx_mnt_id: 0,
        __spare: [0; 13],
    }
}

/// Build the `struct statfs` answer for a filesystem name and mount flags.
///
/// Only the identifiers and the portable capacity subset are modelled: every
/// filesystem reports a coherent `bsize`/`frsize`/`namelen` and non-negative
/// counters, `procfs`/`sysfs` report zero capacity like Linux and `tmpfs`/
/// `devtmpfs`/`ext4` report a plausible fixed size. The magic values are the
/// ones userspace tools use to classify the mount.
pub(crate) fn statfs_for_name(name: &str, readonly: bool) -> Statfs {
    let (f_type, blocks, bfree, files, ffree) = match name {
        "proc" | "sysfs" => (
            if name == "proc" {
                magic::PROC_SUPER_MAGIC
            } else {
                magic::SYSFS_MAGIC
            },
            0,
            0,
            0,
            0,
        ),
        "cgroup2" => (CGROUP2_SUPER_MAGIC, 0, 0, 0, 0),
        "ext4" => (
            magic::EXT4_SUPER_MAGIC,
            1_048_576,
            786_432,
            262_144,
            200_000,
        ),
        "overlay" => (
            magic::OVERLAYFS_SUPER_MAGIC,
            262_144,
            196_608,
            65_536,
            49_152,
        ),
        "9p" => (magic::V9FS_MAGIC, 262_144, 196_608, 65_536, 49_152),
        "vfat" | "msdos" | "fat" => (MSDOS_SUPER_MAGIC, 0, 0, 0, 0),
        "pipe" => (magic::PIPEFS_MAGIC, 0, 0, 0, 0),
        "sockfs" => (magic::SOCKFS_MAGIC, 0, 0, 0, 0),
        "anon_inodefs" => (magic::ANON_INODE_FS_MAGIC, 0, 0, 0, 0),
        "devpts" => (magic::DEVPTS_SUPER_MAGIC, 0, 0, 0, 0),
        "rootfs" | "cpio" | "initramfs" | "ramfs" => (magic::RAMFS_MAGIC, 0, 0, 0, 0),
        _ => (magic::TMPFS_MAGIC, 262_144, 196_608, 65_536, 49_152),
    };
    let flags = if readonly { magic::st::RDONLY } else { 0 };
    Statfs {
        f_type,
        f_bsize: 4096,
        f_blocks: blocks,
        f_bfree: bfree,
        f_bavail: bfree,
        f_files: files,
        f_ffree: ffree,
        f_fsid: Fsid {
            __val: [f_type as i32, (f_type >> 32) as i32],
        },
        f_namelen: 255,
        f_frsize: 4096,
        f_flags: flags,
        f_spare: [0; 4],
    }
}

/// Mount that covers `path`, preferring the longest target.
fn mount_for_path(path: &str) -> Option<MountPoint> {
    crate::vfs::mount_table()
        .into_iter()
        .filter(|mount| mount.covers(path))
        .max_by_key(|mount| mount.target().len())
}

fn statfs_for_mount(mount: &MountPoint) -> Statfs {
    statfs_for_name(mount.fs_name(), mount.flags().contains(MountFlags::RDONLY))
}

/// Overlay live filesystem counters onto the identifier record of `base`.
fn apply_live_statfs(mut base: Statfs, live: kernel_fs::vfs::StatFs) -> Statfs {
    base.f_bsize = i64::from(live.block_size.max(1));
    base.f_frsize = i64::from(live.block_size.max(1));
    base.f_blocks = live.blocks;
    base.f_bfree = live.blocks_free;
    base.f_bavail = live.blocks_available;
    base.f_files = live.files;
    base.f_ffree = live.files_free;
    base.f_namelen = i64::from(live.name_len);
    base
}

/// Build a `statfs` answer from the inode covering `path`, falling back to
/// the mount-level identifiers when the driver does not report counters.
fn statfs_with_live(mount: &MountPoint, inode: Option<&InodeRef>) -> Statfs {
    let base = statfs_for_mount(mount);
    match inode.and_then(|inode| inode.statfs().ok()) {
        Some(live) => apply_live_statfs(base, live),
        None => base,
    }
}

/// `statfs(path, buf)`: report filesystem identifiers and capacity.
///
/// Relative paths resolve against the cwd. A missing path keeps `ENOENT` and
/// an invalid output pointer is `EFAULT`.
pub(crate) fn sys_statfs(ptr: u64, buf: u64) -> i64 {
    let path = match user_cstr(ptr, MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let absolute = match resolve_user_path(&path) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    if let Err(error) = crate::vfs::stat_path(&absolute) {
        return error.as_errno().as_i64();
    }
    let Some(mount) = mount_for_path(&absolute) else {
        return Errno::ENOENT.as_i64();
    };
    let inode = crate::vfs::inode_at(&absolute).ok();
    write_user(buf, statfs_with_live(&mount, inode.as_ref()))
}

/// `fstatfs(fd, buf)`: report the filesystem behind an open descriptor.
///
/// Regular files report their covering mount; pipes, sockets and anonymous
/// inodes report their synthetic filesystem magic and devtmpfs/devpts report
/// their own. A closed descriptor is `EBADF` and a bad output pointer is
/// `EFAULT`.
pub(crate) fn sys_fstatfs(fd: u64, buf: u64) -> i64 {
    let slot = crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0);
    let class = match crate::fd::fd_fs_class(slot, fd) {
        Ok(class) => class,
        Err(error) => return error.as_errno().as_i64(),
    };
    let statfs = match class {
        crate::fd::FdFsClass::File(path) => {
            let inode = crate::vfs::fd_inode(slot, fd).ok();
            match path.and_then(|path| mount_for_path(&path)) {
                Some(mount) => statfs_with_live(&mount, inode.as_ref()),
                None => match mount_for_path("/") {
                    Some(mount) => statfs_with_live(&mount, inode.as_ref()),
                    None => statfs_for_name("tmpfs", false),
                },
            }
        }
        crate::fd::FdFsClass::Console | crate::fd::FdFsClass::CharDevice => {
            statfs_for_name("devtmpfs", false)
        }
        crate::fd::FdFsClass::Pipe => statfs_for_name("pipe", false),
        crate::fd::FdFsClass::Socket => statfs_for_name("sockfs", false),
        crate::fd::FdFsClass::Epoll
        | crate::fd::FdFsClass::Eventfd
        | crate::fd::FdFsClass::Signalfd
        | crate::fd::FdFsClass::Timerfd
        | crate::fd::FdFsClass::FsContext
        | crate::fd::FdFsClass::Namespace => statfs_for_name("anon_inodefs", false),
        crate::fd::FdFsClass::Pty => statfs_for_name("devpts", false),
        crate::fd::FdFsClass::Mount => statfs_for_name("tmpfs", false),
    };
    write_user(buf, statfs)
}

#[cfg(test)]
mod mount_id_tests {
    use super::*;
    use kernel_abi::flags::OpenFlags;
    use kernel_fs::Tmpfs;

    fn mount_at(target: &str) -> MountPoint {
        let fs = Tmpfs::new();
        MountPoint::new(target, fs.root(), MountFlags::empty(), "tmpfs").expect("mount")
    }

    #[test]
    fn statx_mount_mask_reports_only_what_was_requested() {
        let mount = mount_at("/mnt");
        let base = statx_to_abi(Metadata::default());

        let mut none = base;
        apply_statx_mount(&mut none, 0, Some(&mount), Some("/mnt/file"));
        assert_eq!(none.stx_mask, StatxMask::BASIC_STATS.bits());
        assert_eq!(none.stx_mnt_id, 0);

        let mnt_id = u64::from(StatxMask::MNT_ID.bits());
        let mut plain = base;
        apply_statx_mount(&mut plain, mnt_id, Some(&mount), Some("/mnt/file"));
        assert_eq!(
            plain.stx_mask,
            StatxMask::BASIC_STATS.bits() | StatxMask::MNT_ID.bits()
        );
        assert_eq!(plain.stx_mnt_id, mount.id());

        let unique_id = u64::from(StatxMask::MNT_ID_UNIQUE.bits());
        let mut unique = base;
        apply_statx_mount(&mut unique, unique_id, Some(&mount), Some("/mnt/file"));
        assert_eq!(
            unique.stx_mask,
            StatxMask::BASIC_STATS.bits() | StatxMask::MNT_ID_UNIQUE.bits()
        );
        assert_eq!(unique.stx_mnt_id, mount.id());

        let mut both = base;
        apply_statx_mount(
            &mut both,
            mnt_id | unique_id,
            Some(&mount),
            Some("/mnt/file"),
        );
        assert_eq!(
            both.stx_mask,
            StatxMask::BASIC_STATS.bits()
                | StatxMask::MNT_ID.bits()
                | StatxMask::MNT_ID_UNIQUE.bits()
        );
        assert_eq!(both.stx_mnt_id, mount.id());
    }

    #[test]
    fn statx_mount_root_attribute_matches_the_target() {
        let mount = mount_at("/mnt");
        let mut at_root = statx_to_abi(Metadata::default());
        apply_statx_mount(&mut at_root, 0, Some(&mount), Some("/mnt"));
        assert_eq!(
            at_root.stx_attributes & STATX_ATTR_MOUNT_ROOT,
            STATX_ATTR_MOUNT_ROOT
        );
        assert_eq!(
            at_root.stx_attributes_mask & STATX_ATTR_MOUNT_ROOT,
            STATX_ATTR_MOUNT_ROOT
        );

        let mut below = statx_to_abi(Metadata::default());
        apply_statx_mount(&mut below, 0, Some(&mount), Some("/mnt/file"));
        assert_eq!(below.stx_attributes & STATX_ATTR_MOUNT_ROOT, 0);
        assert_eq!(
            below.stx_attributes_mask & STATX_ATTR_MOUNT_ROOT,
            STATX_ATTR_MOUNT_ROOT
        );

        let mut no_mount = statx_to_abi(Metadata::default());
        apply_statx_mount(
            &mut no_mount,
            u64::from(StatxMask::MNT_ID.bits()),
            None,
            None,
        );
        assert_eq!(no_mount.stx_mask, StatxMask::BASIC_STATS.bits());
        assert_eq!(no_mount.stx_mnt_id, 0);
    }

    #[test]
    fn statx_reports_unique_ids_for_nested_mounts() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        crate::vfs::init().expect("vfs init");
        crate::vfs::fd_init(0).expect("fd init");

        let _ = crate::vfs::umount("/mnt");
        crate::vfs::mount("/mnt", "tmpfs", "tmpfs", 0).expect("tmpfs mount");
        let file = crate::vfs::open(
            "/mnt/file",
            OpenFlags::CREAT | OpenFlags::RDWR,
            Mode::new(0o644),
        )
        .expect("create file");
        crate::vfs::close(file).expect("close file");

        let mask = u64::from(StatxMask::MNT_ID.bits());
        let root = statx_answer(i64::from(at::FDCWD), "/", 0, mask).expect("statx /");
        let mnt = statx_answer(i64::from(at::FDCWD), "/mnt", 0, mask).expect("statx /mnt");
        let child =
            statx_answer(i64::from(at::FDCWD), "/mnt/file", 0, mask).expect("statx /mnt/file");

        assert_eq!(
            root.stx_mask,
            StatxMask::BASIC_STATS.bits() | StatxMask::MNT_ID.bits()
        );
        assert_ne!(root.stx_mnt_id, 0);
        assert_ne!(root.stx_mnt_id, mnt.stx_mnt_id);
        assert_eq!(mnt.stx_mnt_id, child.stx_mnt_id);

        let console =
            statx_answer(0, "", u64::from(at::EMPTY_PATH as u32), mask).expect("statx fd 0");
        assert_eq!(console.stx_mnt_id, root.stx_mnt_id);
        assert_eq!(
            console.stx_mask,
            StatxMask::BASIC_STATS.bits() | StatxMask::MNT_ID.bits()
        );
        assert_eq!(
            mnt.stx_attributes & STATX_ATTR_MOUNT_ROOT,
            STATX_ATTR_MOUNT_ROOT
        );
        assert_eq!(child.stx_attributes & STATX_ATTR_MOUNT_ROOT, 0);
        assert_eq!(
            root.stx_attributes_mask & STATX_ATTR_MOUNT_ROOT,
            STATX_ATTR_MOUNT_ROOT
        );
        assert_eq!(
            child.stx_attributes_mask & STATX_ATTR_MOUNT_ROOT,
            STATX_ATTR_MOUNT_ROOT
        );

        crate::vfs::umount("/mnt").expect("umount");
    }
}
