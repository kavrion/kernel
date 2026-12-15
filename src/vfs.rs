//! Kernel VFS state: tmpfs root and mount registry.
//!
//! The mount registry lives in [`kernel_fs::Vfs`] behind `VFS`. Open files are
//! per-process descriptors managed by [`crate::fd`]; the wrappers are
//! re-exported here so callers keep using `crate::vfs::open` and friends.
//! Lock order is strict:
//!
//! 1. `VFS` is taken only to resolve, create or open a path.
//! 2. The `VFS` guard is dropped before the descriptor table is taken.
//! 3. File operations take the descriptor table and the per-object lock; the
//!    per-inode locks inside `kernel-fs` are always acquired beneath them.
//!
//! [`init`] mounts a small demo tree used by the shell and initializes the
//! console descriptors of process slot 0 so the first user image can run
//! before `process::init` re-installs PID 1's table.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use kernel_abi::Errno;
use kernel_abi::flags::OpenFlags;
use kernel_abi::mount as mount_abi;
use kernel_abi::structs::Timespec;
use kernel_abi::types::{Ino, Mode};
use kernel_core::console::Console;
use kernel_core::sync::{Once, SpinLock};
use kernel_core::{KernelError, KernelResult};
use kernel_fs::block::{BlockDevice, PartitionDevice};
use kernel_fs::ext4_fs::Ext4Fs;
use kernel_fs::mount::{MountFlags, MountPoint};
use kernel_fs::partition::read_partitions_with_capacity;
use kernel_fs::path;
use kernel_fs::tmpfs::Tmpfs;
#[cfg(test)]
use kernel_fs::vfs::S_IFCHR;
use kernel_fs::vfs::{
    DirEntry, FileType, Inode, InodeFile, InodeRef, S_IFDIR, S_IFLNK, S_IFMT, S_IFREG, Vfs,
};
use kernel_fs::{Cgroup2Fs, CpioEntrySpec, CpioFs, DevFs, DevPtsFs, OverlayFs, ProcFs, SysFs};
use kernel_libs::cpio::CpioArchive;

#[cfg(test)]
pub(crate) use crate::fd::{DIRENT64_ALIGN, DIRENT64_HEADER};
pub use crate::fd::{
    FD_MAX, FdObject, FdSlot, access, close, dup, dup_min, dup2, dup3, eventfd, fd_access,
    fd_close, fd_close_all, fd_close_cloexec, fd_copy, fd_dup, fd_dup2, fd_dup3, fd_flock_target,
    fd_flock_unlock, fd_get_cloexec, fd_getdents, fd_getdents_classic, fd_init, fd_inode,
    fd_is_console, fd_is_tty, fd_lseek, fd_open, fd_pipe, fd_pipe_read, fd_pipe_write, fd_read,
    fd_set_cloexec, fd_set_status_flags, fd_stat, fd_status_flags, fd_write, get_cloexec, getdents,
    getdents64, is_console, is_open, is_tty, lseek, open, pipe, pipe_read_end, pipe_write_end,
    read, set_cloexec, set_status_flags, stat_fd, status_flags, write,
};

/// Linux mount flags (`MS_*`) understood by [`mount_with_data`].
///
/// `MS_REC` only qualifies a bind or a propagation request. The per-mount
/// translation keeps the internal [`MountFlags`] independent from the ABI.
const MS_RDONLY: u32 = 1;
const MS_NOSUID: u32 = 2;
const MS_NODEV: u32 = 4;
const MS_NOEXEC: u32 = 8;
const MS_SYNCHRONOUS: u32 = 16;
const MS_REMOUNT: u32 = 32;
const MS_MANDLOCK: u32 = 64;
const MS_NOATIME: u32 = 1024;
const MS_NODIRATIME: u32 = 2048;
const MS_BIND: u32 = 4096;
const MS_MOVE: u32 = 8192;
const MS_REC: u32 = 16384;
const MS_UNBINDABLE: u32 = 1 << 17;
const MS_PRIVATE: u32 = 1 << 18;
const MS_SLAVE: u32 = 1 << 19;
const MS_SHARED: u32 = 1 << 20;
const MS_RELATIME: u32 = 1 << 21;

/// Propagation requests accepted as a no-op until mount namespaces exist.
const MS_PROPAGATION: u32 = MS_SHARED | MS_SLAVE | MS_PRIVATE | MS_UNBINDABLE;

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
            uid: 0,
            gid: 0,
            nlink: 1,
            atime: Timespec::ZERO,
            mtime: Timespec::ZERO,
            ctime: Timespec::ZERO,
        }
    }
}

static VFS: SpinLock<Vfs> = SpinLock::new(Vfs::new());
static INIT: Once = Once::new();
static INIT_OK: AtomicBool = AtomicBool::new(false);
static NEXT_DETACHED_MOUNT: AtomicU64 = AtomicU64::new(1);
/// Monotonic generation of the user-visible mount table.
///
/// `/proc/self/mountinfo` readers (libmount's epoll monitor) poll this counter
/// to receive one edge-triggered notification per visible mount change.
static MOUNT_GENERATION: AtomicU64 = AtomicU64::new(0);

/// Current visible mount-table generation.
pub fn mount_generation() -> u64 {
    MOUNT_GENERATION.load(Ordering::Acquire)
}

fn bump_mount_generation() {
    MOUNT_GENERATION.fetch_add(1, Ordering::Release);
}

fn bump_result(result: KernelResult<()>) -> KernelResult<()> {
    if result.is_ok() {
        bump_mount_generation();
    }
    result
}

/// Prefix of the synthetic mount targets used by `fsmount(2)` before
/// `move_mount(2)` attaches the mount to a user-visible path.
///
/// The component is a single level below `/` so the VFS walker finds the
/// mount exact match without requiring a parent directory, and the entries are
/// filtered out of `mount_table()`/`mount_table_try()` so `/proc/mounts` and
/// mount IDs never expose them.
const DETACHED_MOUNT_PREFIX: &str = "/@kavrion-mnt-";

/// True when `path` names an internal detached-mount target.
pub fn is_detached_mount_path(path: &str) -> bool {
    path.starts_with(DETACHED_MOUNT_PREFIX)
}

/// Serializes host tests that touch the global VFS and descriptor state.
#[cfg(test)]
pub(crate) static TEST_LOCK: SpinLock<()> = SpinLock::new(());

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
        // Slot 0 gets the console descriptors first; process::init installs
        // PID 1's table again once the process exists.
        INIT_OK.store(setup().is_ok() && fd_init(0).is_ok(), Ordering::Release);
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
    let tmpfs = Tmpfs::new();
    let mut vfs = VFS.lock();
    vfs.mount_fs("/", &tmpfs, "tmpfs", MountFlags::empty())?;
    for directory in [
        "/etc", "/tmp", "/bin", "/overlay", "/persist", "/usr", "/lib", "/lib64", "/host", "/sys",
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
///
/// The archive is parsed once; each mount indexes the subtree under its usual
/// prefix. The initramfs also contains `/init` and `/bin`, which remain served
/// by the raw cpio loader used by `execve` in this phase.
fn setup_cpio(vfs: &mut Vfs) -> KernelResult<()> {
    let bytes = crate::init::initramfs().ok_or(KernelError::NotFound)?;
    let archive = CpioArchive::parse(bytes).map_err(|_| KernelError::Corrupted)?;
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

/// Translate the accepted Linux `MS_*` bits into internal mount flags.
///
/// Unknown bits are ignored; `proc` is additionally forced read-only by
/// [`mount`].
fn mount_flags_from_ms(flags: u32) -> MountFlags {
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
    mount_flags
}

/// Normalize a `mount(2)` target or source and require an absolute path.
fn absolute_mount_path(path: &str) -> KernelResult<String> {
    let path = path::normalize(path)?;
    if !path::is_absolute(&path) {
        return Err(KernelError::InvalidArgument);
    }
    Ok(path)
}

/// Translate the accepted Linux `MOUNT_ATTR_*` bits from `fsmount(2)` into
/// internal per-mount flags.
///
/// `MOUNT_ATTR_NOSYMFOLLOW` is accepted (systemd passes it for credentials
/// mounts) but the in-memory VFS does not model symlink-follow denial yet, so
/// it is ignored. Unknown bits and `MOUNT_ATTR_IDMAP` (which needs user
/// namespaces and a `userns_fd`) are rejected with `EINVAL`.
pub(crate) fn mount_flags_from_attr(attrs: u32) -> KernelResult<MountFlags> {
    const KNOWN: u32 = mount_abi::MOUNT_ATTR_RDONLY
        | mount_abi::MOUNT_ATTR_NOSUID
        | mount_abi::MOUNT_ATTR_NODEV
        | mount_abi::MOUNT_ATTR_NOEXEC
        | mount_abi::MOUNT_ATTR_ATIME
        | mount_abi::MOUNT_ATTR_NODIRATIME
        | mount_abi::MOUNT_ATTR_NOSYMFOLLOW;
    if attrs & !KNOWN != 0 {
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
        // `MOUNT_ATTR_RELATIME` is value 0, so the absence of both NOATIME
        // and STRICTATIME selects the relative-atime mode.
        flags |= MountFlags::RELATIME;
    }
    Ok(flags)
}

/// Attach a freshly created filesystem root at a hidden detached-mount target.
///
/// Returns the synthetic target path. The mount is visible to VFS path walks
/// (so `openat(mount_fd, ".", ...)` works before `move_mount(2)`) but hidden
/// from `mount_table()` and `/proc`. Callers must eventually either move it
/// with [`move_detached_mount`] or remove it with [`remove_detached_mount`].
pub(crate) fn attach_detached_mount(root: InodeRef, flags: MountFlags) -> KernelResult<String> {
    let id = NEXT_DETACHED_MOUNT.fetch_add(1, Ordering::Relaxed);
    let target = format!("{DETACHED_MOUNT_PREFIX}{id}");
    let mount = MountPoint::new(&target, root, flags, "tmpfs")?;
    VFS.lock().mount(mount)?;
    Ok(target)
}

/// Remove a detached mount that was never attached to a user-visible target.
///
/// Uses `try_lock` so a descriptor drop path never deadlocks if the VFS lock
/// is already held; leaking an invisible detached mount is safer than a
/// self-deadlock in that corner case.
pub(crate) fn remove_detached_mount(path: &str) {
    if !is_detached_mount_path(path) {
        return;
    }
    let Some(mut vfs) = VFS.try_lock() else {
        return;
    };
    let _ = vfs.umount_detach(path);
}

/// Update the internal flags of the mount currently attached at `target`.
pub(crate) fn set_mount_flags(target: &str, flags: MountFlags) -> KernelResult<()> {
    bump_result(VFS.lock().remount(target, flags, false))
}

/// Validate a user-visible mount target and move the detached mount `source`
/// there.
///
/// The target must exist and be a directory, and it may not be `/` or an
/// internal detached-mount path. The mount keeps its identity (`MountPoint`
/// id) across the move.
pub(crate) fn move_detached_mount(source: &str, target: &str) -> KernelResult<()> {
    if !is_detached_mount_path(source) {
        return Err(KernelError::InvalidArgument);
    }
    let target = absolute_mount_path(target)?;
    if target == "/" || is_detached_mount_path(&target) {
        return Err(KernelError::Busy);
    }
    let metadata = stat_path(&target)?;
    if metadata.mode & S_IFMT != S_IFDIR {
        return Err(KernelError::Abi(Errno::ENOTDIR));
    }
    bump_result(VFS.lock().move_mount(source, &target))
}

/// Move an already attached mount referenced by path to `target`.
///
/// This is the path-based variant of `move_mount(2)`: both paths are absolute
/// and the destination must exist and be a directory.
pub(crate) fn move_mount_path(source: &str, target: &str) -> KernelResult<()> {
    let source = absolute_mount_path(source)?;
    let target = absolute_mount_path(target)?;
    if target == "/" || is_detached_mount_path(&target) {
        return Err(KernelError::Busy);
    }
    let metadata = stat_path(&target)?;
    if metadata.mode & S_IFMT != S_IFDIR {
        return Err(KernelError::Abi(Errno::ENOTDIR));
    }
    bump_result(VFS.lock().move_mount(&source, &target))
}

/// Monta `fstype` sobre `target` sin opciones (`data` vacío).
pub fn mount(target: &str, source: &str, fstype: &str, flags: u32) -> KernelResult<()> {
    mount_with_data(target, source, Some(fstype), flags, "")
}

/// Implementación de `mount(2)` con `fstype` y `data` opcionales.
///
/// `fstype == None` habilita las operaciones que Linux identifica por flags en
/// lugar de por driver: `MS_REMOUNT`, `MS_MOVE`, `MS_BIND` (con `MS_REC`) y
/// las peticiones de propagación (`MS_SHARED`/`MS_SLAVE`/`MS_PRIVATE`/
/// `MS_UNBINDABLE`). Sin `fstype` y sin una de esas operaciones devuelve
/// `EINVAL`; con `fstype` monta el driver conocido como [`mount`] hacía antes.
///
/// `data` ya viene copiado de userland por el handler de la syscall. Los
/// drivers actuales no consumen opciones (`tmpfs` acepta `mode=`/`size=`
/// pero todavía no las aplica); el contrato es no fallar por su presencia y
/// mantener el comportamiento previo para `proc`, `tmpfs`, `devtmpfs`,
/// `devpts`, `sysfs`, `cgroup2`, `ext4` y `overlay`.
///
/// Los targets se normalizan y deben ser absolutos. Un montaje nuevo sobre un
/// target ya montado reemplaza al anterior (último gana); no hay pila de
/// montajes ni namespaces por proceso todavía.
pub fn mount_with_data(
    target: &str,
    source: &str,
    fstype: Option<&str>,
    flags: u32,
    data: &str,
) -> KernelResult<()> {
    // `MS_REMOUNT|MS_BIND` is the valid bind-style remount. A move cannot be
    // combined with the other two operations.
    if flags & MS_MOVE != 0 && flags & (MS_REMOUNT | MS_BIND) != 0 {
        return Err(KernelError::InvalidArgument);
    }

    if flags & MS_REMOUNT != 0 {
        let target = absolute_mount_path(target)?;
        let requested = mount_flags_from_ms(flags);
        // `MS_REMOUNT|MS_BIND` only applies the requested flags; a plain
        // remount replaces the mutable flag set.
        return bump_result(VFS.lock().remount(&target, requested, flags & MS_BIND != 0));
    }
    if flags & MS_MOVE != 0 {
        let source = absolute_mount_path(source)?;
        let target = absolute_mount_path(target)?;
        return bump_result(VFS.lock().move_mount(&source, &target));
    }
    if flags & MS_BIND != 0 {
        let source = absolute_mount_path(source)?;
        let target = absolute_mount_path(target)?;
        return bump_result(VFS.lock().bind_mount(
            &source,
            &target,
            flags & MS_REC != 0,
            mount_flags_from_ms(flags),
        ));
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
        // The path must exist, but there is no per-process mount namespace to
        // mark yet. Accept the request so systemd's sandbox setup can proceed.
        stat_path(&target)?;
        return Ok(());
    }

    let Some(fstype) = fstype else {
        return Err(KernelError::InvalidArgument);
    };
    let target = absolute_mount_path(target)?;
    let metadata = stat_path(&target)?;
    if metadata.mode & S_IFMT != S_IFDIR {
        return Err(KernelError::Abi(Errno::ENOTDIR));
    }

    let mount_flags = mount_flags_from_ms(flags);
    let _ = data;
    bump_result(match fstype {
        "proc" => {
            crate::proc_backend::install();
            VFS.lock()
                .mount_fs(&target, &ProcFs::new(), source, mount_flags)
        }
        "tmpfs" => VFS
            .lock()
            .mount_fs(&target, &Tmpfs::new(), source, mount_flags),
        "devtmpfs" => VFS
            .lock()
            .mount_fs(&target, &DevFs::new(), source, mount_flags),
        "devpts" => VFS.lock().mount_fs(
            &target,
            &DevPtsFs::new(),
            source,
            mount_flags | MountFlags::NOSUID | MountFlags::NOEXEC,
        ),
        "sysfs" => VFS
            .lock()
            .mount_fs(&target, &SysFs::new(), source, mount_flags),
        "cgroup2" => {
            // The hierarchy validates PIDs against the live process table
            // and reports the caller as populated once systemd reads procs.
            kernel_fs::cgroup2::set_process_hooks(crate::process::current_pid, |pid| {
                crate::process::process_info(pid).is_some() || pid == 1
            });
            VFS.lock().mount_fs(
                &target,
                &Cgroup2Fs::new(),
                source,
                mount_flags | MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
            )
        }
        "ext4" => {
            let device = block_device_from_source(source)?;
            // Construye la instancia ext4 antes de tomar el candado del VFS:
            // las lecturas del superbloque y descriptores no deben ejecutarse
            // bajo el candado del registro. `Ext4Fs::mount` devuelve EROFS si
            // se pide escritura sobre un dispositivo sin soporte.
            let filesystem = Ext4Fs::new(device)?;
            VFS.lock()
                .mount_fs(&target, &filesystem, source, mount_flags)
        }
        _ => Err(KernelError::Abi(Errno::ENODEV)),
    })
}

/// Resuelve una `source` ext4 mediante el registro de bloque de devfs.
///
/// Se aceptan tanto `/dev/vda1` como `vda1`. Un nombre desconocido o una ruta
/// con componentes extra se reporta como `ENODEV`, igual que el contrato de
/// `mount` del kernel.
fn block_device_from_source(source: &str) -> KernelResult<Arc<dyn BlockDevice>> {
    let name = source.strip_prefix("/dev/").unwrap_or(source);
    if name.is_empty() || name.contains('/') || name == "." || name == ".." {
        return Err(KernelError::Abi(Errno::ENODEV));
    }
    kernel_fs::devfs::block_device(name).map_err(|_| KernelError::Abi(Errno::ENODEV))
}

/// Mount the boot ext4 filesystem read-only at `/mnt`.
///
/// The superblock is validated and the root inode is built before the VFS
/// lock is taken, so block I/O never runs while the mount table is locked.
/// The mount is attached with [`MountFlags::RDONLY`]; success logs
/// `kernel: ext4 mounted`.
pub fn mount_ext4(device: Arc<dyn BlockDevice>) -> KernelResult<()> {
    let filesystem = Ext4Fs::new(device)?;
    bump_result(
        VFS.lock()
            .mount_fs("/mnt", &filesystem, "virtio-blk", MountFlags::RDONLY),
    )?;
    crate::console::EARLY_CONSOLE.write_str("kernel: ext4 mounted\n");
    Ok(())
}

/// Mount the ext4 filesystem of a partitioned virtio-blk disk at `/mnt`.
///
/// The MBR/GPT primary table is scanned first; each partition is tried as an
/// independent block device. A disk without a partition table (for example the
/// small whole-disk ext4 smoke image) falls back to the current whole-device
/// path. The resulting mount is read-only regardless of the device write
/// support. Success logs the partition number when one was used.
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
        bump_result(
            VFS.lock()
                .mount_fs("/mnt", &filesystem, "virtio-blk", MountFlags::RDONLY),
        )?;
        crate::console::EARLY_CONSOLE.write_str("kernel: ext4 mounted partition=");
        crate::console::write_u64(u64::from(partition.index));
        crate::console::EARLY_CONSOLE.write_str("\n");
        return Ok(());
    }
    // No partition table or no ext4 partition: preserve the existing
    // whole-disk behavior used by the ext4 smoke fixture.
    mount_ext4(device)
}

/// Mount a writable 9P share at `/host`.
///
/// The client implements create, mkdir, mknod, symlink, link, rename, unlink,
/// rmdir, write, truncate and metadata updates with 9P2000.L requests. The
/// mount flag stays writable so the VFS forwards namespace and data mutations
/// to the export.
pub fn mount_9p(
    channel: alloc::sync::Arc<dyn kernel_fs::NinePChannel>,
    tag: &str,
) -> KernelResult<()> {
    let filesystem = kernel_fs::NinePFs::new(channel, tag)?;
    bump_result(
        VFS.lock()
            .mount_fs("/host", &filesystem, tag, MountFlags::empty()),
    )?;
    Ok(())
}

/// Mount the persistent overlay at `/persist` over the 9P share at `/host`.
///
/// Creates `/host/root/{lower,upper,work}` (ignoring `EEXIST`) and stacks an
/// [`OverlayFs`]; returns `NotFound` when `/host` is not a mounted 9P share.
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
    bump_result(
        VFS.lock()
            .mount_fs("/persist", &overlay, "overlay", MountFlags::empty()),
    )
}

/// Normalizes overlay control-flow errnos on a 9P backing (`Abi(ENOENT)`/`Abi(EEXIST)`).
struct OverlayBackingInode {
    inner: InodeRef,
}

impl OverlayBackingInode {
    fn wrap(inner: InodeRef) -> InodeRef {
        Arc::new(Self { inner })
    }

    fn map<T>(result: KernelResult<T>) -> KernelResult<T> {
        result.map_err(|error| match error {
            KernelError::Abi(Errno::ENOENT) => KernelError::NotFound,
            KernelError::Abi(Errno::EEXIST) => KernelError::AlreadyExists,
            other => other,
        })
    }
}

macro_rules! delegate_plain {
    ($($name:ident() -> $ret:ty;)*) => {
        $(fn $name(&self) -> $ret { self.inner.$name() })*
    };
}
macro_rules! delegate_result {
    ($($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*) => {
        $(fn $name(&self $(, $arg: $ty)*) -> $ret { Self::map(self.inner.$name($($arg),*)) })*
    };
}
macro_rules! delegate_child {
    ($($name:ident($($arg:ident: $ty:ty),*) -> KernelResult<InodeRef>;)*) => {
        $(fn $name(&self $(, $arg: $ty)*) -> KernelResult<InodeRef> {
            Self::map(self.inner.$name($($arg),*)).map(Self::wrap)
        })*
    };
}

impl Inode for OverlayBackingInode {
    delegate_plain! {
        ino() -> Ino;
        mode() -> Mode;
        size() -> u64;
        filesystem_id() -> Option<u64>;
        relative_path() -> Option<&str>;
        uid() -> u32;
        gid() -> u32;
        nlink() -> u32;
        atime() -> Timespec;
        mtime() -> Timespec;
        ctime() -> Timespec;
    }
    delegate_child! {
        lookup(name: &str) -> KernelResult<InodeRef>;
        create(name: &str, mode: Mode) -> KernelResult<InodeRef>;
        mkdir(name: &str, mode: Mode) -> KernelResult<InodeRef>;
        symlink(name: &str, target: &str) -> KernelResult<InodeRef>;
    }
    delegate_result! {
        readdir() -> KernelResult<Vec<DirEntry>>;
        unlink(name: &str) -> KernelResult<()>;
        rmdir(name: &str) -> KernelResult<()>;
        hard_link(name: &str, target: &InodeRef) -> KernelResult<()>;
        set_mode(mode: Mode) -> KernelResult<()>;
        set_owner(uid: u32, gid: u32) -> KernelResult<()>;
        set_times(atime: Option<Timespec>, mtime: Option<Timespec>) -> KernelResult<()>;
        read(offset: u64, buffer: &mut [u8]) -> KernelResult<usize>;
        write(offset: u64, data: &[u8]) -> KernelResult<usize>;
        truncate(size: u64) -> KernelResult<()>;
    }

    fn list_xattrs(&self) -> KernelResult<Vec<String>> {
        match Self::map(self.inner.list_xattrs()) {
            Ok(names) => Ok(names),
            Err(KernelError::NotSupported) | Err(KernelError::Abi(Errno::EOPNOTSUPP)) => {
                Ok(Vec::new())
            }
            Err(error) => Err(error),
        }
    }
}

/// Detach the mount at `target` (equivalent to `umount2(target, 0)`).
pub fn umount(target: &str) -> KernelResult<()> {
    bump_result(VFS.lock().umount(target))
}

/// `MNT_FORCE`: force unmount; no special backend behavior is implemented.
const MNT_FORCE: u32 = 1;
/// `MNT_DETACH`: lazy detach of the mount and any nested mounts.
const MNT_DETACH: u32 = 2;
/// `UMOUNT_NOFOLLOW`: do not follow a symlink at the final component.
///
/// The path walker already resolves the target through the VFS; the flag is
/// accepted as a no-op because systemd passes it for credentials teardown.
const UMOUNT_NOFOLLOW: u32 = 8;

/// Detach the mount at `target` honoring `umount2(2)` flags.
///
/// `MNT_DETACH` removes the mount and every mount below it even when a nested
/// mount would make a normal unmount fail with `EBUSY`. `MNT_FORCE` is
/// accepted and otherwise behaves like a normal unmount, and
/// `UMOUNT_NOFOLLOW` is accepted as a no-op. The root `/` stays busy and
/// unknown flag bits return `EINVAL`.
pub fn umount_with_flags(target: &str, flags: u32) -> KernelResult<()> {
    if flags & !(MNT_FORCE | MNT_DETACH | UMOUNT_NOFOLLOW) != 0 {
        return Err(KernelError::InvalidArgument);
    }
    if flags & MNT_DETACH != 0 {
        bump_result(VFS.lock().umount_detach(target))
    } else {
        bump_result(VFS.lock().umount(target))
    }
}

/// Stable mount identity covering `path`, if the path is mounted.
///
/// Used to synthesize a lock domain for pseudo filesystems that do not expose
/// a `filesystem_id` (devtmpfs, procfs, sysfs, ...). The path is normalized
/// against `/` before the mount lookup.
pub(crate) fn mount_id_of_path(path: &str) -> Option<u64> {
    let absolute = path::resolve_at("/", path).ok()?;
    let vfs = VFS.lock();
    vfs.mount_snapshot(&absolute)
        .ok()
        .map(|(mount, _)| mount.id())
}

/// Clone the live mount table for `/proc/mounts`.
///
/// The returned handles keep their roots alive without holding the VFS lock,
/// so procfs can format the entries after the registry is released.
pub fn mount_table() -> Vec<MountPoint> {
    let mut mounts = VFS.lock().mounts().to_vec();
    mounts.retain(|mount| !is_detached_mount_path(mount.target()));
    mounts
}

/// Clone the live mount table without blocking on the VFS registry.
///
/// Filesystem callbacks can run while [`Vfs::walk_global`] holds the registry
/// lock; a procfs `fdinfo` lookup reached from a path walk is the current
/// example. Such a callback must never take the same spinlock again: with
/// interrupts masked in the syscall path the CPU would spin forever and the
/// LAPIC timer IRQ would stay pending. Callers that run inside a walk use the
/// `None` answer to return a placeholder (`mnt_id = 0`) and keep the walk
/// moving; readers outside the lock still observe the live table.
pub fn mount_table_try() -> Option<Vec<MountPoint>> {
    VFS.try_lock().map(|vfs| {
        let mut mounts = vfs.mounts().to_vec();
        mounts.retain(|mount| !is_detached_mount_path(mount.target()));
        mounts
    })
}

/// Remove the file at `path`.
///
/// Relative paths are resolved against `/`; the syscall layer passes an
/// absolute path already resolved against the per-process cwd. Creating the
/// whiteout for a lower-only overlay entry happens in the mounted driver.
pub fn unlink(path: &str) -> KernelResult<()> {
    if path.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    let absolute = path::resolve_at("/", path)?;
    if let Some((_, Some(_))) = dev_virtual_path(&absolute) {
        if DEV_LINKS.lock().remove(&absolute).is_none() {
            return Err(KernelError::NotFound);
        }
        crate::fd::notify_delete(&absolute, false);
        return Ok(());
    }
    let (parent, name) = mutable_parent(path)?;
    parent.unlink(&name)?;
    crate::fd::notify_delete(path, false);
    Ok(())
}

/// Create the directory at `path`.
pub fn mkdir(path: &str, mode: Mode) -> KernelResult<()> {
    let absolute = path::resolve_at("/", path)?;
    if absolute == "/" || stat_path(&absolute).is_ok() {
        // The target already exists, including the case where it is the root
        // of a mounted filesystem (systemd calls mkdir on the cgroup root and
        // expects EEXIST). Do not consult the parent mount: it may be
        // read-only (sysfs) even when the mounted child is writable.
        return Err(KernelError::AlreadyExists);
    }
    let (mount, _) = {
        let vfs = VFS.lock();
        vfs.mount_snapshot(&absolute)?
    };
    if mount.flags().contains(MountFlags::RDONLY) {
        return Err(KernelError::Abi(Errno::EROFS));
    }
    VFS.lock().mkdir(&absolute, mode)?;
    crate::fd::notify_create(&absolute, true);
    Ok(())
}

/// Crea un nodo especial o un fichero regular en `path` con `mknod(2)`.
///
/// `mode` conserva los bits de tipo (`S_IFREG`/`S_IFIFO`) y los permisos; el
/// resto de tipos lo decide el driver. `dev` se propaga al inodo pero tmpfs lo
/// ignora porque aún no existen nodos de dispositivo. El padre debe estar en
/// un montaje escribible.
pub fn mknod(path: &str, mode: Mode, dev: u64) -> KernelResult<()> {
    if path.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    let (parent, name) = mutable_parent(path)?;
    parent.mknod(&name, mode, dev)?;
    crate::fd::notify_create(path, mode.get() & S_IFMT == S_IFDIR);
    Ok(())
}

/// Remove the empty directory at `path`.
///
/// Relative paths are resolved against `/`, like [`unlink`].
pub fn rmdir(path: &str) -> KernelResult<()> {
    if path.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    let (parent, name) = mutable_parent(path)?;
    parent.rmdir(&name)?;
    crate::fd::notify_delete(path, true);
    Ok(())
}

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
///
/// The lab devtmpfs exposes a fixed read-only tree without `/dev/char` or
/// `/dev/block`. systemd-udevd creates `/dev/char/<major>:<minor>` for every
/// device; without these directories the whole event fails with `ENOSYS`.
/// Keeping the links in the kernel VFS lets udev finish and emit the `systemd`
/// device tag while leaving the devtmpfs driver untouched.
static DEV_LINKS: SpinLock<BTreeMap<String, String>> = SpinLock::new(BTreeMap::new());

/// Split `.../dev/char[/name]` or `.../dev/block[/name]` into its kind and leaf.
fn dev_virtual_path(path: &str) -> Option<(&'static str, Option<&str>)> {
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

fn dev_virtual_dir_meta() -> Metadata {
    Metadata {
        dev: u64::MAX,
        ino: 1,
        mode: S_IFDIR | 0o755,
        nlink: 2,
        ..Metadata::default()
    }
}

fn dev_virtual_link_target(path: &str) -> Option<String> {
    DEV_LINKS.lock().get(path).cloned()
}

fn dev_virtual_meta(path: &str) -> Option<Metadata> {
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
    // systemd's `stat_is_set()` treats st_dev == 0 as an uninitialized stat
    // and `stat_inode_unmodified()` then always reports a change, making udevd
    // reload its rules on every event. Derive a stable non-zero device from
    // the filesystem instance id; filesystems without one share a fixed id.
    let dev = inode
        .filesystem_id()
        .filter(|id| *id != 0)
        .unwrap_or(u64::MAX);
    Metadata {
        dev,
        rdev: 0,
        ino: inode.ino().get(),
        mode: inode.mode().get(),
        size: inode.size(),
        uid: inode.uid(),
        gid: inode.gid(),
        nlink: inode.nlink(),
        atime: inode.atime(),
        mtime: inode.mtime(),
        ctime: inode.ctime(),
    }
}

/// Translate a global cwd into the path the logical-root walker expects.
///
/// The walker interprets its `cwd` argument relative to the logical root, so a
/// process chrooted to `/mnt` with cwd `/mnt/usr` must present `/usr` to it.
/// A cwd that is not below the root falls back to `/`, which keeps resolution
/// inside the root instead of escaping it.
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
///
/// Lexical only: `.` and `..` are collapsed and an absolute result clamps at
/// `/`. This is the path an absolute symlink target is anchored to.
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
///
/// The result is the canonical *global* VFS path (for example
/// `/mnt/usr/lib/...` for `/lib/...` inside a root mounted at `/mnt`).
/// `cwd` is the global working directory; it is translated to the root view
/// before walking. When `follow_final` is false the final symlink is kept.
///
/// A missing final component is accepted so callers such as `open(O_CREAT)`
/// and `mkdir` can create it: the canonical parent is resolved inside the
/// root and the validated final name is appended. A dangling final symlink is
/// reported as `ENOENT` instead of being bypassed, because the global walker
/// would otherwise follow its target outside the root.
pub(crate) fn resolve_root_path(
    root: &str,
    cwd: &str,
    path: &str,
    follow_final: bool,
) -> KernelResult<String> {
    let cwd = logical_cwd(root, cwd);
    let vfs = VFS.lock();
    match vfs.resolve_from_root_with(root, &cwd, path, follow_final) {
        Ok((_, canonical)) => Ok(canonical),
        Err(KernelError::NotFound) => {
            if follow_final && vfs.resolve_from_root_with(root, &cwd, path, false).is_ok() {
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
            let canonical_parent = vfs.resolve_from_root(root, "/", parent)?;
            if canonical_parent == "/" {
                Ok(format!("/{name}"))
            } else {
                Ok(format!("{canonical_parent}/{name}"))
            }
        }
        Err(error) => Err(error),
    }
}

/// Express a canonical global path as a path inside the logical root.
///
/// `execve` uses this to look up initramfs fallbacks by their in-root name:
/// the root prefix is stripped and the result starts with `/`. A path outside
/// the root is returned unchanged, clamped at `/`.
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
///
/// Direct callers and tests get relative paths resolved against `/`; the
/// syscall layer resolves them against the per-process cwd first and always
/// passes an absolute path here.
pub fn stat_path(path: &str) -> KernelResult<Metadata> {
    if path.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    let absolute = path::resolve_at("/", path)?;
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
    let (mount, normalized) = {
        let vfs = VFS.lock();
        vfs.mount_snapshot(&absolute)?
    };
    let inode = kernel_fs::vfs::walk_mount(&mount, &normalized)?;
    let mut meta = metadata_for(&*inode);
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
    if let Some(meta) = dev_virtual_meta(&absolute) {
        return Ok(meta);
    }
    let (mount, normalized) = {
        let vfs = VFS.lock();
        vfs.mount_snapshot(&absolute)?
    };
    let inode = kernel_fs::vfs::walk_mount_nofollow(&mount, &normalized)?;
    let mut meta = metadata_for(&*inode);
    if mount.fs_name() == "devtmpfs" {
        apply_devfs_rdev(&mut meta, &normalized);
    }
    Ok(meta)
}

/// Read the payload of the symbolic link at `path`.
///
/// The final component is not followed. Relative paths resolve against `/`,
/// like [`stat_path`]; the syscall layer resolves them against the per-process
/// cwd first and always passes an absolute path here. The inode must be a
/// symbolic link (`EINVAL` otherwise) and the payload is bounded by
/// `PATH_MAX` (4096 bytes). Missing paths keep `ENOENT`.
pub fn readlink(path: &str) -> KernelResult<Vec<u8>> {
    if path.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    let absolute = path::resolve_at("/", path)?;
    if let Some(target) = dev_virtual_link_target(&absolute) {
        return Ok(target.into_bytes());
    }
    let (mount, normalized) = {
        let vfs = VFS.lock();
        vfs.mount_snapshot(&absolute)?
    };
    let inode = kernel_fs::vfs::walk_mount_nofollow(&mount, &normalized)?;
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
///
/// Read-only operations (metadata queries, extended-attribute get/list) use
/// this resolver; mutating callers still go through [`target_for_mutation`].
pub fn inode_at(path: &str) -> KernelResult<InodeRef> {
    let absolute = path::resolve_at("/", path)?;
    let (mount, normalized) = {
        let vfs = VFS.lock();
        vfs.mount_snapshot(&absolute)?
    };
    kernel_fs::vfs::walk_mount(&mount, &normalized)
}

/// Resolve `path` and require its mount to be writable.
pub(crate) fn target_for_mutation(path: &str) -> KernelResult<InodeRef> {
    let absolute = path::resolve_at("/", path)?;
    let (mount, normalized) = {
        let vfs = VFS.lock();
        vfs.mount_snapshot(&absolute)?
    };
    if mount.flags().contains(MountFlags::RDONLY) {
        return Err(KernelError::Abi(Errno::EROFS));
    }
    kernel_fs::vfs::walk_mount(&mount, &normalized)
}

/// Resolve the parent directory of `path` and require it to be writable.
fn mutable_parent(path: &str) -> KernelResult<(InodeRef, String)> {
    let absolute = path::resolve_at("/", path)?;
    let (mount, _) = {
        let vfs = VFS.lock();
        vfs.mount_snapshot(&absolute)?
    };
    if mount.flags().contains(MountFlags::RDONLY) {
        return Err(KernelError::Abi(Errno::EROFS));
    }
    VFS.lock().parent(&absolute)
}

/// Create a symbolic link at `link_path` pointing to `target`.
pub fn symlink(target: &str, link_path: &str) -> KernelResult<()> {
    if target.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    let absolute = path::resolve_at("/", link_path)?;
    if let Some((_, Some(_))) = dev_virtual_path(&absolute) {
        let mut links = DEV_LINKS.lock();
        if links.contains_key(&absolute) {
            return Err(KernelError::AlreadyExists);
        }
        links.insert(absolute.clone(), String::from(target));
        drop(links);
        crate::fd::notify_create(&absolute, false);
        return Ok(());
    }
    let (parent, name) = mutable_parent(link_path)?;
    parent.symlink(&name, target)?;
    crate::fd::notify_create(link_path, false);
    Ok(())
}

/// Create a hard link `new_path` to the inode at `old_path`.
pub fn link(old_path: &str, new_path: &str) -> KernelResult<()> {
    let target = target_for_mutation(old_path)?;
    let (parent, name) = mutable_parent(new_path)?;
    if let (Some(target_fs), Some(parent_fs)) = (target.filesystem_id(), parent.filesystem_id())
        && target_fs != parent_fs
    {
        return Err(KernelError::Abi(Errno::EXDEV));
    }
    parent.hard_link(&name, &target)?;
    crate::fd::notify_create(new_path, false);
    Ok(())
}

/// Rename `old_path` to `new_path`.
///
/// The driver owns the rename transaction. In-memory filesystems use the
/// default [`Inode::rename`] (take/put with rollback); 9P overrides it with a
/// single `Trenameat`. Cross-filesystem renames surface as `EXDEV`.
pub fn rename(old_path: &str, new_path: &str) -> KernelResult<()> {
    let old_absolute = path::resolve_at("/", old_path)?;
    let new_absolute = path::resolve_at("/", new_path)?;
    if old_absolute == new_absolute {
        return Ok(());
    }
    let old_virtual = dev_virtual_path(&old_absolute);
    let new_virtual = dev_virtual_path(&new_absolute);
    if matches!(old_virtual, Some((_, Some(_)))) || matches!(new_virtual, Some((_, Some(_)))) {
        let Some((_, Some(_))) = new_virtual else {
            return Err(KernelError::InvalidArgument);
        };
        let mut links = DEV_LINKS.lock();
        let Some(target) = links.remove(&old_absolute) else {
            return Err(KernelError::NotFound);
        };
        links.insert(new_absolute.clone(), target);
        drop(links);
        crate::fd::notify_move(&old_absolute, &new_absolute, false);
        return Ok(());
    }
    let is_dir = inode_at(&old_absolute)
        .map(|inode| inode.file_type().is_dir())
        .unwrap_or(false);
    let (old_parent, old_name) = mutable_parent(&old_absolute)?;
    let (new_parent, new_name) = mutable_parent(&new_absolute)?;
    old_parent.rename(&old_name, &new_parent, &new_name)?;
    crate::fd::notify_move(&old_absolute, &new_absolute, is_dir);
    Ok(())
}

/// Change the permission bits of `path`; the file type bits are preserved.
pub fn chmod(path: &str, mode: Mode) -> KernelResult<()> {
    target_for_mutation(path)?.set_mode(mode)?;
    crate::fd::notify_attrib(path);
    Ok(())
}

/// Change the owner of `path`.
pub fn chown(path: &str, uid: u32, gid: u32) -> KernelResult<()> {
    target_for_mutation(path)?.set_owner(uid, gid)?;
    crate::fd::notify_attrib(path);
    Ok(())
}

/// Update the access and modification times of `path`.
pub fn set_times(path: &str, atime: Option<Timespec>, mtime: Option<Timespec>) -> KernelResult<()> {
    target_for_mutation(path)?.set_times(atime, mtime)?;
    crate::fd::notify_attrib(path);
    Ok(())
}

/// Existence check used by `access`; there are no real permission bits yet.
pub fn access_path(path: &str) -> KernelResult<()> {
    stat_path(path).map(|_| ())
}

/// Open `path` in the VFS without allocating a descriptor.
///
/// [`crate::fd::fd_open`] calls this with an absolute path and installs the
/// returned file in the process table.
pub(crate) fn open_file(path: &str, flags: OpenFlags, mode: Mode) -> KernelResult<InodeFile> {
    let access = flags.bits() & 0o3;
    if access == 0o3 {
        return Err(KernelError::InvalidArgument);
    }
    // Snapshot the mount and walk it after dropping the registry lock: ext4
    // lookups read the block device and must not run under the VFS lock.
    let (mount, absolute) = {
        let vfs = VFS.lock();
        vfs.mount_snapshot(path)?
    };
    // O_CREAT must work when the final component does not exist yet; resolving
    // the full path first would turn a missing name into an error before the
    // create path runs. Try the parent/create fast path first and fall through
    // to the normal open when the entry already exists.
    if flags.contains(OpenFlags::CREAT) {
        if mount.flags().contains(MountFlags::RDONLY) && access != 0 {
            return Err(KernelError::Abi(Errno::EROFS));
        }
        match VFS.lock().create(&absolute, Mode::new(mode.get() & 0o7777)) {
            Ok(inode) => {
                let file = InodeFile::open(inode, flags)?;
                if flags.contains(OpenFlags::TRUNC)
                    && access != 0
                    && file.inode_ref().mode().get() & S_IFMT == S_IFREG
                {
                    file.inode_ref().truncate(0)?;
                }
                crate::fd::notify_create(&absolute, false);
                return Ok(file);
            }
            Err(KernelError::AlreadyExists) => {
                if flags.contains(OpenFlags::EXCL) {
                    return Err(KernelError::AlreadyExists);
                }
            }
            // Device and pseudo-filesystem nodes may not implement create
            // (or reject it with EROFS); O_CREAT on an existing node still has
            // to open it normally. A missing node falls through to the ENOENT
            // branch below, which reports EROFS on read-only mounts.
            Err(KernelError::NotSupported) | Err(KernelError::Abi(Errno::EROFS)) => {}
            Err(error) => return Err(error),
        }
    }
    // `O_PATH|O_NOFOLLOW` references the final symlink itself instead of its
    // target, like Linux; every other open keeps the historical follow rule.
    let inode = if flags.contains(OpenFlags::PATH) && flags.contains(OpenFlags::NOFOLLOW) {
        kernel_fs::vfs::walk_mount_nofollow(&mount, &absolute)
    } else {
        kernel_fs::vfs::walk_mount(&mount, &absolute)
    };
    match inode {
        Ok(inode) => {
            if mount.flags().contains(MountFlags::RDONLY) && access != 0 {
                return Err(KernelError::Abi(Errno::EROFS));
            }
            if flags.contains(OpenFlags::CREAT) && flags.contains(OpenFlags::EXCL) {
                return Err(KernelError::AlreadyExists);
            }
            let file = InodeFile::open(inode, flags)?;
            // O_TRUNC is a regular-file operation; character devices such as
            // /dev/null accept the flag and ignore it, like Linux.
            if flags.contains(OpenFlags::TRUNC)
                && access != 0
                && file.inode_ref().mode().get() & S_IFMT == S_IFREG
            {
                file.inode_ref().truncate(0)?;
                crate::fd::notify_modify(&absolute);
            }
            Ok(file)
        }
        Err(error) if flags.contains(OpenFlags::CREAT) && error.as_errno() == Errno::ENOENT => {
            if mount.flags().contains(MountFlags::RDONLY) {
                return Err(KernelError::Abi(Errno::EROFS));
            }
            let inode = {
                let vfs = VFS.lock();
                vfs.create(&absolute, Mode::new(mode.get() & 0o7777))?
            };
            let file = InodeFile::open(inode, flags)?;
            crate::fd::notify_create(&absolute, false);
            Ok(file)
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests;
