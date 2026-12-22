//! Global initial VFS state, mount generation counters and boot setup.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use kernel_abi::structs::Timespec;
use kernel_abi::types::Mode;
use kernel_core::console::Console;
use kernel_core::sync::{Once, SpinLock};
use kernel_core::{KernelError, KernelResult};
use kernel_fs::mount::MountFlags;
use kernel_fs::tmpfs::Tmpfs;
use kernel_fs::vfs::Vfs;
use kernel_fs::{CpioEntrySpec, CpioFs, DevFs, OverlayFs};

/// Portable metadata subset reported by the `stat` family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Metadata {
    /// Non-zero filesystem/device identifier used to populate `st_dev`.
    pub dev: u64,
    /// Linux `dev_t` major/minor encoding for `st_rdev` on device nodes.
    pub rdev: u64,
    pub ino: u64,
    pub mode: u32,
    pub size: u64,
    /// Allocated size in 512-byte blocks; 0 means derive from `size`.
    pub blocks: u64,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub atime: Timespec,
    pub mtime: Timespec,
    pub ctime: Timespec,
}

impl Default for Metadata {
    fn default() -> Self {
        Self {
            dev: 0,
            rdev: 0,
            ino: 0,
            mode: 0,
            size: 0,
            blocks: 0,
            uid: 0,
            gid: 0,
            nlink: 1,
            atime: Timespec::ZERO,
            mtime: Timespec::ZERO,
            ctime: Timespec::ZERO,
        }
    }
}

pub(crate) static VFS: SpinLock<Vfs> = SpinLock::new(Vfs::new());
static INIT: Once = Once::new();
static INIT_OK: AtomicBool = AtomicBool::new(false);
/// Monotonic generation of the user-visible mount table.
///
/// `/proc/self/mountinfo` readers (libmount's epoll monitor) poll this counter
/// to receive one edge-triggered notification per visible mount change.
static MOUNT_GENERATION: AtomicU64 = AtomicU64::new(0);

/// Visible target of the most recently mounted cgroup v2 hierarchy.
///
/// The cgroup driver reports events with paths relative to the hierarchy root;
/// the kernel hook needs the global path to synthesize `cgroup.events`
/// notifications.
pub(crate) static CGROUP_MOUNT_TARGET: SpinLock<Option<String>> = SpinLock::new(None);
/// Paths whose change notification must wait until the caller releases its
/// descriptor or filesystem locks. The cgroup driver runs its hook from inside
/// `Inode::write`, which the descriptor layer calls under the object lock.
static PENDING_NOTIFY_PATHS: SpinLock<Vec<String>> = SpinLock::new(Vec::new());

/// Prefix of the synthetic mount targets used by `fsmount(2)` before
/// `move_mount(2)` attaches the mount to a user-visible path.
///
/// The component is a single level below `/` so the VFS walker finds the
/// mount exact match without requiring a parent directory, and the entries are
/// filtered out of `mount_table()`/`mount_table_try()` so `/proc/mounts` and
/// mount IDs never expose them.
const DETACHED_MOUNT_PREFIX: &str = "/@kavrion-mnt-";

/// Serializes host tests that touch the global VFS and descriptor state.
#[cfg(test)]
pub(crate) static TEST_LOCK: SpinLock<()> = SpinLock::new(());

/// Take the deferred change notifications queued by the cgroup hook.
pub(crate) fn take_pending_notify_paths() -> Vec<String> {
    core::mem::take(&mut *PENDING_NOTIFY_PATHS.lock())
}

pub(crate) fn cgroup_event_hook(event: &kernel_fs::cgroup2::CgroupEvent<'_>) {
    // Directory removal is reported by the VFS `rmdir` hook with the inode
    // identity captured before the tree node disappears.
    if matches!(event.kind, kernel_fs::cgroup2::CgroupEventKind::Removed) {
        return;
    }
    let Some(base) = CGROUP_MOUNT_TARGET.lock().clone() else {
        return;
    };
    let dir = if event.path == "/" || event.path.is_empty() {
        base
    } else {
        format!("{base}{}", event.path)
    };
    let events_path = if dir == "/" {
        String::from("/cgroup.events")
    } else {
        format!("{dir}/cgroup.events")
    };
    let mut pending = PENDING_NOTIFY_PATHS.lock();
    if pending.len() < 256 {
        pending.push(events_path);
    }
}

/// Current visible mount-table generation.
pub fn mount_generation() -> u64 {
    MOUNT_GENERATION.load(Ordering::Acquire)
}

pub(crate) fn bump_mount_generation() {
    MOUNT_GENERATION.fetch_add(1, Ordering::Release);
}

pub(crate) fn bump_result(result: KernelResult<()>) -> KernelResult<()> {
    if result.is_ok() {
        bump_mount_generation();
    }
    result
}

/// True when `path` names an internal detached-mount target.
pub fn is_detached_mount_path(path: &str) -> bool {
    path.starts_with(DETACHED_MOUNT_PREFIX)
}

/// Mount the demo tmpfs and populate it. Only the first call does work.
pub fn init() -> KernelResult<()> {
    INIT.call_once(|| {
        // The console callbacks are global to the devtmpfs driver. Installing
        // them is best effort: without them `console`/`tty` answer `ENXIO`,
        // but the boot path must keep going.
        if kernel_fs::devfs::set_console_io(devfs_console_write, devfs_console_read).is_err() {
            crate::console::EARLY_CONSOLE.write(b"kernel: devfs console error\n");
        }
        // Keep the page cache coherent with writable filesystems (tmpfs,
        // overlay and ext4 RW); immutable cpio never notifies.
        kernel_fs::set_modify_hook(crate::page_cache::invalidate);
        crate::page_cache::set_capacity(crate::page_cache::capacity_for_memory(
            kernel_fs::tmpfs::total_memory_bytes(),
        ));
        // Slot 0 gets the console descriptors first; process::init installs
        // PID 1's table again once the process exists.
        INIT_OK.store(
            setup().is_ok() && crate::fd::fd_init(0).is_ok(),
            Ordering::Release,
        );
    });
    if INIT_OK.load(Ordering::Acquire) {
        Ok(())
    } else {
        Err(KernelError::Io)
    }
}

fn devfs_console_write(bytes: &[u8]) {
    crate::console::EARLY_CONSOLE.write(bytes);
}

fn devfs_console_read(buffer: &mut [u8]) -> usize {
    // The devtmpfs callback cannot report EINTR; the ISIG signal was already
    // queued inside `console_read`, so a zero-length read is the safest result.
    crate::syscall::console_read(buffer).unwrap_or(0)
}

fn setup() -> KernelResult<()> {
    // Install the live procfs backend before the mount target exists; a later
    // `mount -t proc` then serves kernel state instead of the static fallback.
    crate::proc_backend::install();
    // Keep the demo/initramfs root at 0755; only mounts without an explicit
    // mode use the sticky tmpfs default (for example /dev/shm).
    let tmpfs = Tmpfs::with_mount_data("mode=0755")?;
    let mut vfs = VFS.lock();
    vfs.mount_fs("/", &tmpfs, "tmpfs", MountFlags::empty())?;
    for directory in [
        "/etc", "/tmp", "/run", "/bin", "/overlay", "/persist", "/usr", "/lib", "/lib64", "/host",
        "/sys",
    ] {
        vfs.mkdir(directory, Mode::new(0o755))?;
    }
    // Mount target used by systemd for the unified cgroup hierarchy.
    vfs.mkdir("/sys/fs", Mode::new(0o755))?;
    vfs.mkdir("/sys/fs/cgroup", Mode::new(0o755))?;
    // `/dev` is a tmpfs directory only as a mount target: the devtmpfs root
    // hides it once mounted right after the root tmpfs.
    vfs.mkdir("/dev", Mode::new(0o755))?;
    vfs.mount_fs("/dev", &DevFs::new(), "devtmpfs", MountFlags::empty())?;
    // Mount target for procfs; the driver is attached on demand by `mount`.
    vfs.mkdir("/proc", Mode::new(0o555))?;
    // Mount target for the read-only ext4 root on virtio-blk.
    vfs.mkdir("/mnt", Mode::new(0o555))?;
    create_file(&vfs, "/hello.txt", 0o644, b"hello from tmpfs\n")?;
    create_file(&vfs, "/motd", 0o644, b"welcome to kavrion\n")?;

    // Executable metadata for the initramfs programs and busybox applets.
    // The files are empty in the VFS; exec loads the real image from the cpio
    // archive by name, but ash checks these entries with stat before exec.
    const APPLETS: [&str; 36] = [
        "busybox", "ls", "cat", "sh", "pwd", "true", "false", "mkdir", "rmdir", "rm", "mv", "cp",
        "ln", "sleep", "mount", "umount", "ps", "kill", "grep", "sed", "wc", "head", "tail",
        "sort", "uniq", "env", "id", "df", "du", "find", "tar", "chmod", "chown", "readlink",
        "stat", "touch",
    ];
    for name in APPLETS {
        create_file(&vfs, &format!("/bin/{name}"), 0o755, &[])?;
    }
    create_file(&vfs, "/bin/echo", 0o755, &[])?;
    match setup_cpio(&mut vfs) {
        Ok(()) => crate::console::EARLY_CONSOLE.write_str("kernel: cpio ok\n"),
        Err(_) => crate::console::EARLY_CONSOLE.write_str("kernel: cpio error\n"),
    }
    match setup_overlay(&mut vfs) {
        Ok(()) => crate::console::EARLY_CONSOLE.write_str("kernel: overlay ok\n"),
        Err(_) => crate::console::EARLY_CONSOLE.write_str("kernel: overlay error\n"),
    }
    Ok(())
}

/// Mount the initramfs cpio as read-only views at `/usr`, `/lib` and `/lib64`.
fn setup_cpio(vfs: &mut Vfs) -> KernelResult<()> {
    let bytes = crate::init::initramfs().ok_or(KernelError::NotFound)?;
    let archive =
        kernel_libs::cpio::CpioArchive::parse(bytes).map_err(|_| KernelError::Corrupted)?;
    let mut entries = Vec::with_capacity(archive.len());
    for entry in archive.entries() {
        entries.push(CpioEntrySpec {
            name: entry.name,
            mode: entry.mode,
            data: entry.data,
        });
    }
    for (target, prefix) in [("/usr", "usr"), ("/lib", "lib"), ("/lib64", "lib64")] {
        let filesystem = CpioFs::new(prefix, &entries)?;
        vfs.mount_fs(target, &filesystem, "initramfs", MountFlags::RDONLY)?;
    }
    Ok(())
}

/// Build the overlay demo at `/overlay`: a read-only tmpfs lower with
/// `hello.txt` and `dir/a`, an empty writable tmpfs upper and an unused work
/// tmpfs. Writes and whiteouts land in the upper layer.
fn setup_overlay(vfs: &mut Vfs) -> KernelResult<()> {
    let lower_fs = Tmpfs::new();
    let upper_fs = Tmpfs::new();
    let work_fs = Tmpfs::new();
    let lower = lower_fs.root();
    let upper = upper_fs.root();
    let work = work_fs.root();

    let hello = lower.create("hello.txt", Mode::new(0o644))?;
    hello.write(0, b"hello from overlay\n")?;
    let dir = lower.mkdir("dir", Mode::new(0o755))?;
    let a = dir.create("a", Mode::new(0o644))?;
    a.write(0, b"a\n")?;

    let overlay = OverlayFs::new(lower, upper, work)?;
    vfs.mount_fs("/overlay", &overlay, "overlay", MountFlags::empty())
}

/// Mount a read-only fixture exposing `/tmp/link -> /hello.txt`.
///
/// The current `Inode` API has no tmpfs symlink constructor, so host tests use
/// a tiny cpio archive mounted over `/tmp` for the duration of the readlink
/// test and unmount it afterwards.
#[cfg(test)]
pub(crate) fn mount_readlink_fixture() -> KernelResult<()> {
    const ENTRIES: [CpioEntrySpec; 1] = [CpioEntrySpec {
        name: "link",
        mode: 0o120777,
        data: b"/hello.txt",
    }];
    let filesystem = CpioFs::new("", &ENTRIES)?;
    VFS.lock()
        .mount_fs("/tmp", &filesystem, "readlink-test", MountFlags::empty())
}

fn create_file(vfs: &Vfs, path: &str, mode: u32, contents: &[u8]) -> KernelResult<()> {
    let inode = vfs.create(path, Mode::new(mode))?;
    if !contents.is_empty() {
        inode.write(0, contents)?;
    }
    Ok(())
}
