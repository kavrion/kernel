//! Mount and unmount syscall wrappers and filesystem driver selection.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use kernel_abi::Errno;
use kernel_abi::mount as mount_abi;
use kernel_abi::types::Mode;
use kernel_core::console::Console;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::block::{BlockDevice, PartitionDevice};
use kernel_fs::ext4_fs::Ext4Fs;
use kernel_fs::mount::{DetachedMountTree, MountFlags, MountPoint, OpenTree};
use kernel_fs::partition::read_partitions_with_capacity;
use kernel_fs::path;
use kernel_fs::tmpfs::Tmpfs;
use kernel_fs::vfs::InodeRef;
use kernel_fs::{
    Cgroup2Fs, DevFs, DevPtsFs, Iso9660Fs, OverlayFs, ProcFs, SquashFs, SysFs, VFatFs,
};

use crate::vfs::backing::OverlayBackingInode;
use crate::vfs::mutate::mkdir;
use crate::vfs::namespace::{
    mounts_current, mounts_current_try, remove_detached_current, with_vfs, with_vfs_read,
};
use crate::vfs::path::inode_at;
use crate::vfs::path::stat_path;
use crate::vfs::permissions;
use crate::vfs::state::{CGROUP_MOUNT_TARGET, bump_result};

/// Linux mount flags (`MS_*`) understood by [`mount_with_data`].
///
/// `MS_REC` only qualifies a bind or a propagation request. The per-mount
/// translation keeps the internal [`MountFlags`] independent from the ABI.
pub(crate) const MS_RDONLY: u32 = 1;
pub(crate) const MS_NOSUID: u32 = 2;
pub(crate) const MS_NODEV: u32 = 4;
pub(crate) const MS_NOEXEC: u32 = 8;
const MS_SYNCHRONOUS: u32 = 16;
pub(crate) const MS_REMOUNT: u32 = 32;
const MS_MANDLOCK: u32 = 64;
const MS_NOATIME: u32 = 1024;
const MS_NODIRATIME: u32 = 2048;
/// Linux `MS_NOSYMFOLLOW` (bit 8).
pub(crate) const MS_NOSYMFOLLOW: u32 = 256;

/// Internal per-mount flag bit for `nosymfollow`.
///
/// `kernel-fs::MountFlags` has no public spare bit for this Linux feature, so
/// the kernel composition layer tracks it in an otherwise-unused bit of the
/// same `MountFlags` value. The bit is preserved across bind/move/clone and
/// updated explicitly by remount and `mount_setattr`.
pub(crate) const MOUNT_FLAG_NOSYMFOLLOW: u32 = 1 << 31;
pub(crate) const MS_BIND: u32 = 4096;
pub(crate) const MS_MOVE: u32 = 8192;
pub(crate) const MS_REC: u32 = 16384;
pub(crate) const MS_UNBINDABLE: u32 = 1 << 17;
pub(crate) const MS_PRIVATE: u32 = 1 << 18;
pub(crate) const MS_SLAVE: u32 = 1 << 19;
pub(crate) const MS_SHARED: u32 = 1 << 20;
const MS_RELATIME: u32 = 1 << 21;

/// Propagation requests accepted as a no-op until shared subtrees are modelled.
const MS_PROPAGATION: u32 = MS_SHARED | MS_SLAVE | MS_PRIVATE | MS_UNBINDABLE;

/// Next identifier for synthetic detached-mount targets.
static NEXT_DETACHED_MOUNT: AtomicU64 = AtomicU64::new(1);

/// Prefix of the synthetic mount targets used by `fsmount(2)` before
/// `move_mount(2)` attaches the mount to a user-visible path.
pub(crate) const DETACHED_MOUNT_PREFIX: &str = "/@kavrion-mnt-";

/// Translate the accepted Linux `MS_*` bits into internal mount flags.
pub(crate) fn mount_flags_from_ms(flags: u32) -> MountFlags {
    let mut mount_flags = MountFlags::empty();
    if flags & MS_RDONLY != 0 {
        mount_flags |= MountFlags::RDONLY;
    }
    if flags & MS_NOSUID != 0 {
        mount_flags |= MountFlags::NOSUID;
    }
    if flags & MS_NODEV != 0 {
        mount_flags |= MountFlags::NODEV;
    }
    if flags & MS_NOEXEC != 0 {
        mount_flags |= MountFlags::NOEXEC;
    }
    if flags & MS_SYNCHRONOUS != 0 {
        mount_flags |= MountFlags::SYNCHRONOUS;
    }
    if flags & MS_MANDLOCK != 0 {
        mount_flags |= MountFlags::MANDLOCK;
    }
    if flags & MS_NOATIME != 0 {
        mount_flags |= MountFlags::NOATIME;
    }
    if flags & MS_NODIRATIME != 0 {
        mount_flags |= MountFlags::NODIRATIME;
    }
    if flags & MS_RELATIME != 0 {
        mount_flags |= MountFlags::RELATIME;
    }
    if flags & MS_NOSYMFOLLOW != 0 {
        mount_flags |= MountFlags(MOUNT_FLAG_NOSYMFOLLOW);
    }
    mount_flags
}

/// Normalize a `mount(2)` target or source and require an absolute path.
pub(crate) fn absolute_mount_path(path: &str) -> KernelResult<String> {
    let path = path::normalize(path)?;
    if !path::is_absolute(&path) {
        return Err(KernelError::InvalidArgument);
    }
    Ok(path)
}

/// Translate the accepted Linux `MOUNT_ATTR_*` bits from `fsmount(2)` into
/// internal per-mount flags.
pub(crate) fn mount_flags_from_attr(attrs: u32) -> KernelResult<MountFlags> {
    let known = mount_abi::MOUNT_ATTR_RDONLY
        | mount_abi::MOUNT_ATTR_NOSUID
        | mount_abi::MOUNT_ATTR_NODEV
        | mount_abi::MOUNT_ATTR_NOEXEC
        | mount_abi::MOUNT_ATTR_ATIME
        | mount_abi::MOUNT_ATTR_NODIRATIME
        | mount_abi::MOUNT_ATTR_NOSYMFOLLOW;
    if attrs & !known != 0 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    if attrs & mount_abi::MOUNT_ATTR_NOATIME != 0 && attrs & mount_abi::MOUNT_ATTR_STRICTATIME != 0
    {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let mut flags = MountFlags::empty();
    if attrs & mount_abi::MOUNT_ATTR_RDONLY != 0 {
        flags |= MountFlags::RDONLY;
    }
    if attrs & mount_abi::MOUNT_ATTR_NOSUID != 0 {
        flags |= MountFlags::NOSUID;
    }
    if attrs & mount_abi::MOUNT_ATTR_NODEV != 0 {
        flags |= MountFlags::NODEV;
    }
    if attrs & mount_abi::MOUNT_ATTR_NOEXEC != 0 {
        flags |= MountFlags::NOEXEC;
    }
    if attrs & mount_abi::MOUNT_ATTR_NOATIME != 0 {
        flags |= MountFlags::NOATIME;
    }
    if attrs & mount_abi::MOUNT_ATTR_NODIRATIME != 0 {
        flags |= MountFlags::NODIRATIME;
    }
    if attrs & mount_abi::MOUNT_ATTR_STRICTATIME == 0 && attrs & mount_abi::MOUNT_ATTR_NOATIME == 0
    {
        flags |= MountFlags::RELATIME;
    }
    if attrs & mount_abi::MOUNT_ATTR_NOSYMFOLLOW != 0 {
        flags |= MountFlags(MOUNT_FLAG_NOSYMFOLLOW);
    }
    Ok(flags)
}

/// Attach a freshly created filesystem root at a hidden detached-mount target.
pub(crate) fn attach_detached_mount(root: InodeRef, flags: MountFlags) -> KernelResult<String> {
    let id = NEXT_DETACHED_MOUNT.fetch_add(1, Ordering::Relaxed);
    let target = format!("{DETACHED_MOUNT_PREFIX}{id}");
    let mount = MountPoint::new(&target, root, flags, "tmpfs")?;
    with_vfs(|vfs| vfs.mount(mount))?;
    Ok(target)
}

/// Remove a detached mount that was never attached to a user-visible target.
pub(crate) fn remove_detached_mount(path: &str) {
    if !crate::vfs::is_detached_mount_path(path) {
        return;
    }
    remove_detached_current(path);
}

/// Update the internal flags of the mount currently attached at `target`.
pub(crate) fn set_mount_flags(target: &str, flags: MountFlags) -> KernelResult<()> {
    bump_result(with_vfs(|vfs| vfs.remount(target, flags, false)))
}

/// Validate a user-visible mount target and move the detached mount `source`
/// there.
pub(crate) fn move_detached_mount(source: &str, target: &str) -> KernelResult<()> {
    if !crate::vfs::is_detached_mount_path(source) {
        return Err(KernelError::InvalidArgument);
    }
    let target = absolute_mount_path(target)?;
    if target == "/" || crate::vfs::is_detached_mount_path(&target) {
        return Err(KernelError::Busy);
    }
    let metadata = stat_path(&target)?;
    if metadata.mode & kernel_fs::vfs::S_IFMT != kernel_fs::vfs::S_IFDIR {
        return Err(KernelError::Abi(Errno::ENOTDIR));
    }
    bump_result(with_vfs(|vfs| vfs.move_mount(source, &target)))
}

/// Move an already attached mount referenced by path to `target`.
pub(crate) fn move_mount_path(source: &str, target: &str) -> KernelResult<()> {
    let source = absolute_mount_path(source)?;
    let target = absolute_mount_path(target)?;
    if target == "/" || crate::vfs::is_detached_mount_path(&target) {
        return Err(KernelError::Busy);
    }
    let metadata = stat_path(&target)?;
    if metadata.mode & kernel_fs::vfs::S_IFMT != kernel_fs::vfs::S_IFDIR {
        return Err(KernelError::Abi(Errno::ENOTDIR));
    }
    bump_result(with_vfs(|vfs| vfs.move_mount(&source, &target)))
}

/// Mount `fstype` on `target` without options.
pub fn mount(target: &str, source: &str, fstype: &str, flags: u32) -> KernelResult<()> {
    mount_with_data(target, source, Some(fstype), flags, "")
}

/// Implementation of `mount(2)` with optional `fstype` and `data`.
pub fn mount_with_data(
    target: &str,
    source: &str,
    fstype: Option<&str>,
    flags: u32,
    data: &str,
) -> KernelResult<()> {
    permissions::require_sys_admin()?;
    if flags & MS_MOVE != 0 && flags & (MS_REMOUNT | MS_BIND) != 0 {
        return Err(KernelError::InvalidArgument);
    }

    if flags & MS_REMOUNT != 0 {
        let target = absolute_mount_path(target)?;
        let requested_nosymfollow = flags & MS_NOSYMFOLLOW != 0;
        let current_nosymfollow = mount_nosymfollow_for_path(&target);
        if requested_nosymfollow != current_nosymfollow {
            return Err(KernelError::NotSupported);
        }
        let requested = mount_flags_from_ms(flags);
        return bump_result(with_vfs(|vfs| {
            vfs.remount(&target, requested, flags & MS_BIND != 0)
        }));
    }
    if flags & MS_MOVE != 0 {
        let source = absolute_mount_path(source)?;
        let target = absolute_mount_path(target)?;
        return bump_result(with_vfs(|vfs| vfs.move_mount(&source, &target)));
    }
    if flags & MS_BIND != 0 {
        let source = absolute_mount_path(source)?;
        let target = absolute_mount_path(target)?;
        return bump_result(with_vfs(|vfs| {
            vfs.bind_mount(
                &source,
                &target,
                flags & MS_REC != 0,
                mount_flags_from_ms(flags),
            )
        }));
    }
    if flags & MS_PROPAGATION != 0 {
        let target = absolute_mount_path(target)?;
        let kinds = [MS_SHARED, MS_SLAVE, MS_PRIVATE, MS_UNBINDABLE]
            .iter()
            .filter(|bit| flags & **bit != 0)
            .count();
        if kinds != 1 {
            return Err(KernelError::InvalidArgument);
        }
        stat_path(&target)?;
        return Ok(());
    }

    let Some(fstype) = fstype else {
        return Err(KernelError::InvalidArgument);
    };
    let target = absolute_mount_path(target)?;
    let metadata = stat_path(&target)?;
    if metadata.mode & kernel_fs::vfs::S_IFMT != kernel_fs::vfs::S_IFDIR {
        return Err(KernelError::Abi(Errno::ENOTDIR));
    }

    let mount_flags = mount_flags_from_ms(flags);
    bump_result(match fstype {
        "proc" => {
            crate::proc_backend::install();
            with_vfs(|vfs| vfs.mount_fs(&target, &ProcFs::new(), source, mount_flags))
        }
        "tmpfs" => with_vfs(|vfs| {
            vfs.mount_fs_with_data(&target, &Tmpfs::new(), source, mount_flags, data)
        }),
        "devtmpfs" => with_vfs(|vfs| vfs.mount_fs(&target, &DevFs::new(), source, mount_flags)),
        "devpts" => with_vfs(|vfs| {
            vfs.mount_fs(
                &target,
                &DevPtsFs::new(),
                source,
                mount_flags | MountFlags::NOSUID | MountFlags::NOEXEC,
            )
        }),
        "sysfs" => with_vfs(|vfs| vfs.mount_fs(&target, &SysFs::new(), source, mount_flags)),
        "cgroup2" => {
            kernel_fs::cgroup2::set_process_hooks(crate::process::current_pid, |pid| {
                pid == 1
                    || crate::process::process_info(pid).is_some_and(|info| {
                        !matches!(
                            info.state,
                            kernel_core::task::TaskState::Zombie
                                | kernel_core::task::TaskState::Dead
                        )
                    })
            });
            let result = with_vfs(|vfs| {
                vfs.mount_fs(
                    &target,
                    &Cgroup2Fs::new(),
                    source,
                    mount_flags | MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
                )
            });
            if result.is_ok() {
                *CGROUP_MOUNT_TARGET.lock() = Some(target.clone());
                kernel_fs::cgroup2::set_event_hook(crate::vfs::state::cgroup_event_hook);
                kernel_fs::cgroup2::set_pid_cgroup_hook(crate::proc_backend::set_process_cgroup);
            }
            result
        }
        "ext4" => {
            let device = block_device_from_source(source)?;
            let filesystem = Ext4Fs::new_deferred(device)?;
            with_vfs(|vfs| vfs.mount_fs(&target, &filesystem, source, mount_flags))
        }
        "iso9660" | "iso" => {
            let device = block_device_from_source(source)?;
            let filesystem = Iso9660Fs::new(device)?;
            with_vfs(|vfs| {
                vfs.mount_fs(
                    &target,
                    &filesystem,
                    source,
                    mount_flags | MountFlags::RDONLY,
                )
            })
        }
        "squashfs" => {
            let device = block_device_from_source(source)?;
            let filesystem = SquashFs::new(device)?;
            with_vfs(|vfs| {
                vfs.mount_fs(
                    &target,
                    &filesystem,
                    source,
                    mount_flags | MountFlags::RDONLY,
                )
            })
        }
        "overlay" => {
            let options = parse_overlay_options(data)?;
            let lower = inode_at(&options.lower)?;
            let upper = inode_at(&options.upper)?;
            let work = inode_at(&options.work)?;
            let overlay = OverlayFs::new(
                OverlayBackingInode::wrap(lower),
                OverlayBackingInode::wrap(upper),
                OverlayBackingInode::wrap(work),
            )?;
            with_vfs(|vfs| vfs.mount_fs(&target, &overlay, source, mount_flags))
        }
        "vfat" | "msdos" | "fat" => {
            let device = block_device_from_source(source)?;
            let filesystem = VFatFs::new(device)?;
            with_vfs(|vfs| vfs.mount_fs(&target, &filesystem, source, mount_flags))
        }
        _ => Err(KernelError::Abi(Errno::ENODEV)),
    })
}

struct OverlayOptions {
    lower: String,
    upper: String,
    work: String,
}

fn parse_overlay_options(data: &str) -> KernelResult<OverlayOptions> {
    let mut lower = None;
    let mut upper = None;
    let mut work = None;
    for item in data.split(',') {
        if item.is_empty() {
            continue;
        }
        let (key, value) = item.split_once('=').ok_or(KernelError::InvalidArgument)?;
        if value.is_empty() {
            return Err(KernelError::InvalidArgument);
        }
        match key {
            "lowerdir" => {
                if value.contains(':') {
                    return Err(KernelError::NotSupported);
                }
                lower = Some(String::from(value));
            }
            "upperdir" => upper = Some(String::from(value)),
            "workdir" => work = Some(String::from(value)),
            _ => return Err(KernelError::NotSupported),
        }
    }
    Ok(OverlayOptions {
        lower: lower.ok_or(KernelError::InvalidArgument)?,
        upper: upper.ok_or(KernelError::InvalidArgument)?,
        work: work.ok_or(KernelError::InvalidArgument)?,
    })
}

/// Resolve an ext4 `source` through the devfs block registry.
pub(crate) fn block_device_from_source(source: &str) -> KernelResult<Arc<dyn BlockDevice>> {
    let name = source.strip_prefix("/dev/").unwrap_or(source);
    if name.is_empty() || name.contains('/') || name == "." || name == ".." {
        return Err(KernelError::Abi(Errno::ENODEV));
    }
    kernel_fs::devfs::block_device(name).map_err(|_| KernelError::Abi(Errno::ENODEV))
}

/// Mount the boot ext4 filesystem read-only at `/mnt`.
pub fn mount_ext4(device: Arc<dyn BlockDevice>) -> KernelResult<()> {
    let filesystem = Ext4Fs::new(device)?;
    bump_result(with_vfs(|vfs| {
        vfs.mount_fs("/mnt", &filesystem, "virtio-blk", MountFlags::RDONLY)
    }))?;
    crate::console::EARLY_CONSOLE.write_str("kernel: ext4 mounted\n");
    Ok(())
}

/// Mount the ext4 filesystem of a partitioned virtio-blk disk at `/mnt`.
pub fn mount_ext4_disk(device: Arc<dyn BlockDevice>, capacity_sectors: u64) -> KernelResult<()> {
    let partitions = read_partitions_with_capacity(&*device, Some(capacity_sectors))?;
    for partition in partitions {
        let partition_device =
            match PartitionDevice::new(Arc::clone(&device), partition.start_lba, partition.sectors)
            {
                Ok(device) => device,
                Err(_) => continue,
            };
        let block_device: Arc<dyn BlockDevice> = Arc::new(partition_device);
        let Ok(filesystem) = Ext4Fs::new(block_device) else {
            continue;
        };
        bump_result(with_vfs(|vfs| {
            vfs.mount_fs("/mnt", &filesystem, "virtio-blk", MountFlags::RDONLY)
        }))?;
        crate::console::EARLY_CONSOLE.write_str("kernel: ext4 mounted partition=");
        crate::console::write_u64(u64::from(partition.index));
        crate::console::EARLY_CONSOLE.write_str("\n");
        return Ok(());
    }
    mount_ext4(device)
}

/// Mount a writable 9P share at `/host`.
pub fn mount_9p(channel: Arc<dyn kernel_fs::NinePChannel>, tag: &str) -> KernelResult<()> {
    let filesystem = kernel_fs::NinePFs::new(channel, tag)?;
    bump_result(with_vfs(|vfs| {
        vfs.mount_fs("/host", &filesystem, tag, MountFlags::empty())
    }))?;
    Ok(())
}

/// Mount the persistent overlay at `/persist` over the 9P share at `/host`.
pub fn mount_persistent_overlay() -> KernelResult<()> {
    let host_mounted = mount_table()
        .iter()
        .any(|mount| mount.target() == "/host" && mount.fs_name() == "9p");
    if !host_mounted {
        return Err(KernelError::NotFound);
    }
    for directory in [
        "/host/root",
        "/host/root/lower",
        "/host/root/upper",
        "/host/root/work",
    ] {
        match mkdir(directory, Mode::new(0o755)) {
            Ok(()) => {}
            Err(error) if error.as_errno() == Errno::EEXIST => {}
            Err(error) => return Err(error),
        }
    }
    let lower = OverlayBackingInode::wrap(inode_at("/host/root/lower")?);
    let upper = OverlayBackingInode::wrap(inode_at("/host/root/upper")?);
    let work = OverlayBackingInode::wrap(inode_at("/host/root/work")?);
    let overlay = OverlayFs::new(lower, upper, work)?;
    bump_result(with_vfs(|vfs| {
        vfs.mount_fs("/persist", &overlay, "overlay", MountFlags::empty())
    }))
}

fn mount_ids_for_umount(target: &str, detach: bool) -> Vec<u64> {
    let Ok(target) = path::normalize(target) else {
        return Vec::new();
    };
    if target == "/" {
        return Vec::new();
    }
    let mounts = mounts_current();
    mounts
        .iter()
        .filter(|mount| {
            mount.target() == target
                || (detach && kernel_fs::mount::path_covers(&target, mount.target()))
        })
        .map(|mount| mount.id())
        .collect()
}

pub(crate) fn clear_cgroup_mount(target: &str, detach: bool) -> bool {
    let Ok(target) = path::normalize(target) else {
        return false;
    };
    let mut slot = CGROUP_MOUNT_TARGET.lock();
    let covered = match slot.as_deref() {
        Some(current) => {
            current == target || (detach && kernel_fs::mount::path_covers(&target, current))
        }
        None => false,
    };
    if covered {
        *slot = None;
        kernel_fs::cgroup2::clear_pid_cgroup_hook();
        crate::proc_backend::clear_process_cgroups();
    }
    covered
}

/// Detach the mount at `target`.
pub fn umount(target: &str) -> KernelResult<()> {
    permissions::require_sys_admin()?;
    let ids = mount_ids_for_umount(target, false);
    let result = bump_result(with_vfs(|vfs| vfs.umount(target)));
    if result.is_ok() {
        clear_cgroup_mount(target, false);
        crate::fd::Inotify::notify_unmount(&ids);
    }
    result
}

/// `MNT_FORCE`: force unmount; no special backend behavior is implemented.
pub(crate) const MNT_FORCE: u32 = 1;
/// `MNT_DETACH`: lazy detach of the mount and any nested mounts.
pub(crate) const MNT_DETACH: u32 = 2;
/// `UMOUNT_NOFOLLOW`: do not follow a symlink at the final component.
const UMOUNT_NOFOLLOW: u32 = 8;

/// Detach the mount at `target` honoring `umount2(2)` flags.
pub fn umount_with_flags(target: &str, flags: u32) -> KernelResult<()> {
    permissions::require_sys_admin()?;
    if flags & !(MNT_FORCE | MNT_DETACH | UMOUNT_NOFOLLOW) != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let detach = flags & MNT_DETACH != 0;
    let ids = mount_ids_for_umount(target, detach);
    let result = if detach {
        bump_result(with_vfs(|vfs| vfs.umount_detach(target)))
    } else {
        bump_result(with_vfs(|vfs| vfs.umount(target)))
    };
    if result.is_ok() {
        clear_cgroup_mount(target, detach);
        crate::fd::Inotify::notify_unmount(&ids);
    }
    result
}

/// Stable mount identity covering `path`, if the path is mounted.
pub(crate) fn mount_id_of_path(path: &str) -> Option<u64> {
    let absolute = path::resolve_at("/", path).ok()?;
    with_vfs_read(|vfs| vfs.mount_snapshot(&absolute))
        .ok()
        .map(|(mount, _)| mount.id())
}

/// Clone the live mount table for `/proc/mounts`.
pub fn mount_table() -> Vec<MountPoint> {
    mounts_current()
}

/// Clone the live mount table without blocking on the VFS registry.
pub fn mount_table_try() -> Option<Vec<MountPoint>> {
    mounts_current_try()
}

/// Whether the mount covering `path` carries the kernel-tracked nosymfollow
/// flag.
fn mount_nosymfollow_for_path(path: &str) -> bool {
    let mounts = mounts_current();
    kernel_fs::mount::covering_mount(&mounts, path)
        .is_some_and(|mount| mount.flags().bits() & MOUNT_FLAG_NOSYMFOLLOW != 0)
}

/// Apply `mount_setattr(2)` attribute changes in the calling namespace.
///
/// `MOUNT_ATTR_NOSYMFOLLOW` is carried by the kernel-tracked mount bit set at
/// mount creation (`MS_NOSYMFOLLOW`/`fsmount`); changing only that bit through
/// `mount_setattr` is rejected with `EOPNOTSUPP` instead of being silently
/// ignored. Other attribute bits are delegated to the VFS.
pub(crate) fn set_mount_attrs(
    target: &str,
    attr_set: u32,
    attr_clr: u32,
    recursive: bool,
) -> KernelResult<()> {
    permissions::require_sys_admin()?;
    let target = absolute_mount_path(target)?;
    kernel_fs::mount::MountAttrUpdate::new(attr_set, attr_clr).validate()?;
    let nosymfollow = mount_abi::MOUNT_ATTR_NOSYMFOLLOW;
    let current = mount_nosymfollow_for_path(&target);
    if attr_set & nosymfollow != 0 && !current {
        return Err(KernelError::NotSupported);
    }
    if attr_clr & nosymfollow != 0 && current {
        return Err(KernelError::NotSupported);
    }
    let standard_set = attr_set & !nosymfollow;
    let standard_clr = attr_clr & !nosymfollow;
    bump_result(with_vfs(|vfs| {
        vfs.set_mount_attrs(&target, standard_set, standard_clr, recursive)
    }))
}

/// Whether any mount covering `path` in the calling namespace is `nosuid`.
pub(crate) fn mount_nosuid_for_path(path: &str) -> bool {
    let mounts = mounts_current();
    kernel_fs::mount::covering_mount(&mounts, path)
        .is_some_and(|mount| mount.flags().contains(MountFlags::NOSUID))
}

/// `open_tree(2)` helper in the calling namespace.
pub(crate) fn open_tree_current(
    target: &str,
    clone: bool,
    recursive: bool,
) -> KernelResult<OpenTree> {
    let target = absolute_mount_path(target)?;
    with_vfs_read(|vfs| vfs.open_tree(&target, clone, recursive))
}

/// Attach a detached mount tree produced by `open_tree(OPEN_TREE_CLONE)`.
pub(crate) fn attach_detached_tree(tree: &DetachedMountTree, target: &str) -> KernelResult<()> {
    permissions::require_sys_admin()?;
    let target = absolute_mount_path(target)?;
    if target == "/" || crate::vfs::is_detached_mount_path(&target) {
        return Err(KernelError::Busy);
    }
    let metadata = stat_path(&target)?;
    if metadata.mode & kernel_fs::vfs::S_IFMT != kernel_fs::vfs::S_IFDIR {
        return Err(KernelError::Abi(Errno::ENOTDIR));
    }
    bump_result(with_vfs(|vfs| vfs.attach_mount_tree(tree, &target)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nosymfollow_flags_are_tracked_by_both_mount_apis() {
        let legacy = mount_flags_from_ms(MS_NOSYMFOLLOW);
        assert_eq!(
            legacy.bits() & MOUNT_FLAG_NOSYMFOLLOW,
            MOUNT_FLAG_NOSYMFOLLOW
        );
        let attr = mount_flags_from_attr(kernel_abi::mount::MOUNT_ATTR_NOSYMFOLLOW)
            .expect("nosymfollow attr");
        assert_eq!(attr.bits() & MOUNT_FLAG_NOSYMFOLLOW, MOUNT_FLAG_NOSYMFOLLOW);
        assert_eq!(
            mount_flags_from_ms(MS_RDONLY).bits() & MOUNT_FLAG_NOSYMFOLLOW,
            0
        );
    }
}
