//! Text formatters for /proc mounts, devices, partitions and meminfo.

use super::*;
use kernel_core::sync::SpinLock;

type HeapStatsHook = fn() -> (u64, u64);
static HEAP_STATS_HOOK: SpinLock<Option<HeapStatsHook>> = SpinLock::new(None);

/// Register the bootstrap allocator's heap statistics provider.
pub fn set_heap_stats_hook(hook: fn() -> (u64, u64)) {
    *HEAP_STATS_HOOK.lock() = Some(hook);
}

fn heap_stats() -> (u64, u64) {
    let hook = *HEAP_STATS_HOOK.lock();
    hook.map_or((0, 0), |provider| provider())
}

pub(super) fn maps_for(slot: usize) -> (Vec<u8>, u64) {
    let mut vm_size = 0u64;
    let maps = process::with_table(slot, |table| {
        let mut text = String::new();
        for vma in table.as_slice().iter().flatten() {
            vm_size = vm_size.saturating_add(vma.end.saturating_sub(vma.start));
            let path = match vma.kind {
                process::VmaKind::Anon => "[anon]",
                process::VmaKind::File => "[file]",
                process::VmaKind::Device => "[dev]",
            };
            let inode = vma.file.map_or(0, |(_, ino)| ino);
            let _ = writeln!(
                text,
                "{:08x}-{:08x} {} {:08x} 00:00 {} {}",
                vma.start,
                vma.end,
                permissions(vma.prot),
                vma.file_offset,
                inode,
                path,
            );
        }
        text.into_bytes()
    })
    .unwrap_or_default();
    (maps, vm_size)
}

pub(super) fn permissions(prot: u8) -> String {
    let mut text = String::with_capacity(4);
    text.push(if prot & 1 != 0 { 'r' } else { '-' });
    text.push(if prot & 2 != 0 { 'w' } else { '-' });
    text.push(if prot & 4 != 0 { 'x' } else { '-' });
    text.push('p');
    text
}

pub(super) fn state_letter(state: TaskState) -> u8 {
    match state {
        TaskState::Running | TaskState::Runnable => b'R',
        TaskState::Blocked | TaskState::Sleeping => b'S',
        TaskState::Stopped => b'T',
        TaskState::Zombie => b'Z',
        TaskState::Dead => b'X',
    }
}

pub(super) fn meminfo_text() -> Vec<u8> {
    let (free, allocated, freed) = crate::init::with_frames(|frames| {
        (
            frames.free_frames(),
            frames.allocated_frames(),
            frames.freed_frames(),
        )
    });
    let cache = crate::page_cache::stats();
    let (heap_free, heap_largest) = heap_stats();
    let page_kb = PAGE_SIZE as u64 / 1024;
    let heap_free_kb = heap_free / 1024;
    let heap_largest_kb = heap_largest / 1024;
    // The allocator does not expose the boot-time free count, so MemTotal is
    // the tracked free plus net allocations since init.
    let managed = free.saturating_add(allocated.saturating_sub(freed));
    let total_kb = (managed as u64).saturating_mul(page_kb);
    let free_kb = (free as u64).saturating_mul(page_kb);
    let cached_kb = u64::try_from(cache.bytes).unwrap_or(0) / 1024;
    let available_kb = free_kb.saturating_add(cached_kb);
    let pages = u64::try_from(cache.pages).unwrap_or(u64::MAX);
    let pinned_pages = u64::try_from(cache.pinned_pages).unwrap_or(u64::MAX);
    let refs = u64::try_from(cache.refs).unwrap_or(u64::MAX);
    format!(
        "MemTotal:        {total_kb} kB\n\
MemFree:         {free_kb} kB\n\
MemAvailable:    {available_kb} kB\n\
Buffers:             0 kB\n\
Cached:          {cached_kb} kB\n\
PageTables:          0 kB\n\
PageCachePages:  {pages}\n\
PageCachePinned: {pinned_pages}\n\
PageCacheRefs:   {refs}\n\
HeapFree:        {heap_free_kb} kB\n\
HeapLargest:     {heap_largest_kb} kB\n"
    )
    .into_bytes()
}

pub(super) fn format_mounts(mounts: &[MountPoint], root: &str) -> Vec<u8> {
    let mut text = String::new();
    for mount in mounts {
        let Some(target) = mount_target_in_root(mount.target(), root) else {
            continue;
        };
        let filesystem = mount.fs_name();
        let _ = writeln!(
            text,
            "{} {} {} {} 0 0",
            filesystem,
            target,
            filesystem,
            mount_flags(mount.flags()),
        );
    }
    text.into_bytes()
}

/// Build `/proc/self/mountinfo` from the live mount table.
///
/// The first field is [`MountPoint::id`], the same identity published by
/// `statx(STATX_MNT_ID)`/`statx(STATX_MNT_ID_UNIQUE)` and `fdinfo`. Parent IDs
/// point at the longest visible covering mount (or the mount itself for the
/// visible root) so the tree matches the filtered order returned by
/// `mount_table`/`mount_table_try`. The optional-fields section is empty and
/// the separator is the usual `-`; this is enough for libmount/systemd to parse
/// the list.
pub(super) fn format_mountinfo(mounts: &[MountPoint], root: &str) -> Vec<u8> {
    let mut text = String::new();
    for (index, mount) in mounts.iter().enumerate() {
        let Some(target) = mount_target_in_root(mount.target(), root) else {
            continue;
        };
        let id = mount.id();
        let parent = parent_mount_id(mounts, root, mount);
        let filesystem = mount.fs_name();
        let options = mount_flags(mount.flags());
        let _ = writeln!(
            text,
            "{id} {parent} 0:{index} / {target} {options} - {filesystem} {filesystem} {options}",
        );
    }
    text.into_bytes()
}

/// ID of the longest visible mount that strictly covers `mount`.
///
/// The visible root mount reports itself as parent, matching Linux
/// `/proc/self/mountinfo`. Candidates hidden by `root` are ignored so parent
/// IDs stay inside the emitted list.
pub(super) fn parent_mount_id(mounts: &[MountPoint], root: &str, mount: &MountPoint) -> u64 {
    mounts
        .iter()
        .filter(|candidate| mount_target_in_root(candidate.target(), root).is_some())
        .filter(|candidate| {
            candidate.target() != mount.target() && candidate.covers(mount.target())
        })
        .max_by_key(|candidate| candidate.target().len())
        .map_or(mount.id(), MountPoint::id)
}

/// Translate a global mount target into the caller's logical root.
///
/// Mounts outside the current root are hidden, the root mount itself is `/`
/// and nested targets lose the root prefix. systemd/libmount compare these
/// paths with `/proc`, `/sys` and `/dev` after `chroot`.
pub(super) fn mount_target_in_root<'a>(target: &'a str, root: &str) -> Option<&'a str> {
    if root == "/" {
        return Some(target);
    }
    if target == root {
        return Some("/");
    }
    target
        .strip_prefix(root)
        .filter(|rest| rest.starts_with('/'))
}

/// Build `/proc/filesystems` from the built-in drivers plus the live mounts.
pub(super) fn filesystems_text() -> Vec<u8> {
    let mut names: Vec<&'static str> = Vec::new();
    for (name, _) in BUILTIN_FILESYSTEMS {
        if !names.contains(name) {
            names.push(name);
        }
    }
    for mount in crate::vfs::mount_table() {
        let name = mount.fs_name();
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names.sort_unstable();
    let mut text = String::new();
    for name in names {
        let nodev = BUILTIN_FILESYSTEMS
            .iter()
            .find(|(builtin, _)| *builtin == name)
            .map_or(name != "ext4", |(_, nodev)| *nodev);
        if nodev {
            text.push_str("nodev\t");
        }
        text.push_str(name);
        text.push('\n');
    }
    text.into_bytes()
}

/// Build `/proc/devices` from the devfs character and block registries.
pub(super) fn devices_text() -> Vec<u8> {
    let mut text = String::from("Character devices:\n");
    for (name, major, _minor) in kernel_fs::devfs::char_device_numbers() {
        let _ = writeln!(text, "{major:3} {name}");
    }
    text.push_str("\nBlock devices:\n");
    for name in kernel_fs::devfs::block_device_names() {
        if let Some((major, _minor)) = kernel_fs::devfs::block_device_numbers(&name) {
            let _ = writeln!(text, "{major:3} {name}");
        }
    }
    text.into_bytes()
}

/// Build `/proc/partitions` from the devfs block registry.
pub(super) fn partitions_text() -> Vec<u8> {
    let mut text = String::from("major minor  #blocks  name\n");
    for name in kernel_fs::devfs::block_device_names() {
        let Some((major, minor)) = kernel_fs::devfs::block_device_numbers(&name) else {
            continue;
        };
        let bytes = kernel_fs::devfs::block_device_size(&name).unwrap_or(0);
        let _ = writeln!(text, "{major:5} {minor:5} {:9} {name}", bytes / 1024);
    }
    text.into_bytes()
}

pub(super) fn mount_flags(flags: MountFlags) -> String {
    let mut text = String::from(if flags.contains(MountFlags::RDONLY) {
        "ro"
    } else {
        "rw"
    });
    for (flag, name) in [
        (MountFlags::NOSUID, "nosuid"),
        (MountFlags::NODEV, "nodev"),
        (MountFlags::NOEXEC, "noexec"),
        (MountFlags::RELATIME, "relatime"),
        (MountFlags::NOATIME, "noatime"),
        (MountFlags::NODIRATIME, "nodiratime"),
        (MountFlags::SYNCHRONOUS, "sync"),
        (MountFlags::MANDLOCK, "mand"),
    ] {
        if flags.contains(flag) {
            text.push(',');
            text.push_str(name);
        }
    }
    text
}
