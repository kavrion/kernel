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

use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use kernel_abi::Errno;
use kernel_abi::flags::OpenFlags;
use kernel_abi::types::Mode;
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
use kernel_fs::vfs::{FileType, Inode, InodeFile, S_IFDIR, S_IFMT, S_IFREG, Vfs};
use kernel_fs::{CpioEntrySpec, CpioFs, DevFs, OverlayFs, ProcFs, SysFs};
use kernel_libs::cpio::CpioArchive;

#[cfg(test)]
pub(crate) use crate::fd::{DIRENT64_ALIGN, DIRENT64_HEADER};
pub use crate::fd::{
    FD_MAX, FdObject, FdSlot, access, close, dup, dup_min, dup2, dup3, fd_access, fd_close,
    fd_close_all, fd_close_cloexec, fd_copy, fd_dup, fd_dup2, fd_dup3, fd_get_cloexec, fd_getdents,
    fd_getdents_classic, fd_init, fd_inode, fd_is_console, fd_is_tty, fd_lseek, fd_open, fd_pipe,
    fd_pipe_read, fd_pipe_write, fd_read, fd_set_cloexec, fd_set_status_flags, fd_stat,
    fd_status_flags, fd_write, get_cloexec, getdents, getdents64, is_console, is_open, is_tty,
    lseek, open, pipe, pipe_read_end, pipe_write_end, read, set_cloexec, set_status_flags, stat_fd,
    status_flags, write,
};

/// Linux mount flags (`MS_*`) accepted by [`mount`].
const MS_RDONLY: u32 = 1;
const MS_NOSUID: u32 = 2;
const MS_NODEV: u32 = 4;
const MS_NOEXEC: u32 = 8;

/// Portable metadata subset reported by the `stat` family.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Metadata {
    pub ino: u64,
    pub mode: u32,
    pub size: u64,
}

static VFS: SpinLock<Vfs> = SpinLock::new(Vfs::new());
static INIT: Once = Once::new();
static INIT_OK: AtomicBool = AtomicBool::new(false);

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
        // Keep the page cache coherent with the only writable filesystem in
        // F2; immutable cpio and ext4 never notify.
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
    for directory in ["/etc", "/tmp", "/bin", "/overlay", "/usr", "/lib", "/lib64"] {
        vfs.mkdir(directory, Mode::new(0o755))?;
    }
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
    const APPLETS: [&str; 31] = [
        "busybox", "ls", "cat", "sh", "pwd", "true", "false", "mkdir", "rmdir", "rm", "mv", "cp",
        "ln", "sleep", "mount", "umount", "ps", "kill", "grep", "sed", "wc", "head", "tail",
        "sort", "uniq", "env", "id", "df", "du", "find", "tar",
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
    mount_flags
}

/// Mount `fstype` on `target`.
///
/// The target must be an absolute path to an existing directory. Supported
/// drivers are `proc` (always read-only), `tmpfs`, `devtmpfs` (static character
/// device nodes) and `sysfs` (still a placeholder); anything else returns
/// `ENODEV`. `flags` uses the Linux `MS_*` bits and
/// unsupported bits are ignored. A target that already has a mount returns
/// `AlreadyExists` (`EEXIST`).
pub fn mount(target: &str, source: &str, fstype: &str, flags: u32) -> KernelResult<()> {
    let target = path::normalize(target)?;
    if !path::is_absolute(&target) {
        return Err(KernelError::InvalidArgument);
    }
    let metadata = stat_path(&target)?;
    if metadata.mode & S_IFMT != S_IFDIR {
        return Err(KernelError::Abi(Errno::ENOTDIR));
    }

    let mount_flags = mount_flags_from_ms(flags);
    match fstype {
        "proc" => {
            crate::proc_backend::install();
            VFS.lock().mount_fs(
                &target,
                &ProcFs::new(),
                source,
                mount_flags | MountFlags::RDONLY,
            )
        }
        "tmpfs" => VFS
            .lock()
            .mount_fs(&target, &Tmpfs::new(), source, mount_flags),
        "devtmpfs" => VFS
            .lock()
            .mount_fs(&target, &DevFs::new(), source, mount_flags),
        "sysfs" => VFS
            .lock()
            .mount_fs(&target, &SysFs::new(), source, mount_flags),
        _ => Err(KernelError::Abi(Errno::ENODEV)),
    }
}

/// Mount a read-only ext4 filesystem at `/mnt`.
///
/// The superblock is validated and the root inode is built before the VFS
/// lock is taken, so block I/O never runs while the mount table is locked.
/// The mount is attached with [`MountFlags::RDONLY`]; success logs
/// `kernel: ext4 mounted`.
pub fn mount_ext4(device: Arc<dyn BlockDevice>) -> KernelResult<()> {
    let filesystem = Ext4Fs::new(device)?;
    VFS.lock()
        .mount_fs("/mnt", &filesystem, "virtio-blk", MountFlags::RDONLY)?;
    crate::console::EARLY_CONSOLE.write_str("kernel: ext4 mounted\n");
    Ok(())
}

/// Mount the ext4 filesystem of a partitioned virtio-blk disk at `/mnt`.
///
/// The MBR/GPT primary table is scanned first; each partition is tried as an
/// independent read-only block device. A disk without a partition table (for
/// example the small whole-disk ext4 smoke image) falls back to the current
/// whole-device path. Success logs the partition number when one was used.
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
        VFS.lock()
            .mount_fs("/mnt", &filesystem, "virtio-blk", MountFlags::RDONLY)?;
        crate::console::EARLY_CONSOLE.write_str("kernel: ext4 mounted partition=");
        crate::console::write_u64(u64::from(partition.index));
        crate::console::EARLY_CONSOLE.write_str("\n");
        return Ok(());
    }
    // No partition table or no ext4 partition: preserve the existing
    // whole-disk behavior used by the ext4 smoke fixture.
    mount_ext4(device)
}

/// Detach the mount at `target`.
pub fn umount(target: &str) -> KernelResult<()> {
    VFS.lock().umount(target)
}

/// Clone the live mount table for `/proc/mounts`.
///
/// The returned handles keep their roots alive without holding the VFS lock,
/// so procfs can format the entries after the registry is released.
pub fn mount_table() -> Vec<MountPoint> {
    VFS.lock().mounts().to_vec()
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
    VFS.lock().unlink(&absolute)
}

/// Remove the empty directory at `path`.
///
/// Relative paths are resolved against `/`, like [`unlink`].
pub fn rmdir(path: &str) -> KernelResult<()> {
    if path.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    let absolute = path::resolve_at("/", path)?;
    VFS.lock().rmdir(&absolute)
}

pub(crate) fn metadata_for(inode: &dyn Inode) -> Metadata {
    Metadata {
        ino: inode.ino().get(),
        mode: inode.mode().get(),
        size: inode.size(),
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
    let (mount, normalized) = {
        let vfs = VFS.lock();
        vfs.mount_snapshot(&absolute)?
    };
    let inode = kernel_fs::vfs::walk_mount(&mount, &normalized)?;
    Ok(metadata_for(&*inode))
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
    let (mount, normalized) = {
        let vfs = VFS.lock();
        vfs.mount_snapshot(&absolute)?
    };
    let inode = kernel_fs::vfs::walk_mount(&mount, &normalized)?;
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
    match kernel_fs::vfs::walk_mount(&mount, &absolute) {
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
            }
            Ok(file)
        }
        Err(KernelError::NotFound) if flags.contains(OpenFlags::CREAT) => {
            if mount.flags().contains(MountFlags::RDONLY) {
                return Err(KernelError::Abi(Errno::EROFS));
            }
            let inode = {
                let vfs = VFS.lock();
                vfs.create(&absolute, Mode::new(mode.get() & 0o7777))?
            };
            InodeFile::open(inode, flags)
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests;
