//! Real procfs backend wired to kernel state.
//!
//! The driver lives in `kernel-fs`; this module answers its snapshots from the
//! calibrated monotonic clock, the frame allocator, the page cache, the VFS
//! mount table and the process/VMA tables. Locks are always released before the data reaches
//! procfs: the process table is copied into [`ProcessInfo`], the VMA table is
//! formatted inside its own lock, and the mount table is cloned.
//!
//! Bounded per-PID command lines live outside [`crate::process::Process`], in a
//! fixed table similar to `SIG_ACTIONS`, so the scheduler payload stays small.
//! `execve` updates the entry of the process that successfully replaces its
//! image. A forked child that has not executed yet reports an empty cmdline.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU64, Ordering};

use kernel_abi::flags::OpenFlags;
use kernel_abi::types::seek;
use kernel_core::mem::PAGE_SIZE;
use kernel_core::sync::{Once, SpinLock};
use kernel_core::task::TaskState;
use kernel_fs::MountFlags;
use kernel_fs::mount::MountPoint;
use kernel_fs::procfs::{ProcBackend, ProcFdInfo, ProcProcess, set_backend};

use crate::process::{self, CapabilitySets, ProcessInfo};

/// Maximum stored argument vector, including the trailing NUL.
const CMDLINE_MAX: usize = 256;
/// Maximum stored executable path, without a trailing NUL.
const EXE_MAX: usize = 256;
/// Maximum stored boot command line, without a trailing NUL.
const BOOT_CMDLINE_MAX: usize = 512;
/// Command entries kept for recently executed PIDs.
///
/// Matches `MAX_PROCESSES` so every live process can retain its command and
/// dead entries are pruned before new PIDs are assigned.
const COMMAND_SLOTS: usize = 256;
const _: () = assert!(COMMAND_SLOTS >= 128);

#[derive(Clone, Copy)]
struct Command {
    pid: u64,
    stamp: u64,
    argv_len: usize,
    exe_len: usize,
    argv: [u8; CMDLINE_MAX],
    exe: [u8; EXE_MAX],
}

impl Command {
    const EMPTY: Self = Self {
        pid: 0,
        stamp: 0,
        argv_len: 0,
        exe_len: 0,
        argv: [0; CMDLINE_MAX],
        exe: [0; EXE_MAX],
    };
}

static COMMANDS: SpinLock<[Command; COMMAND_SLOTS]> =
    SpinLock::new([Command::EMPTY; COMMAND_SLOTS]);
static NEXT_STAMP: AtomicU64 = AtomicU64::new(1);
static INSTALL: Once = Once::new();
/// Maximum tracked process-to-cgroup assignments.
const CGROUP_SLOTS: usize = 128;
/// Process-to-cgroup path table backing `/proc/<pid>/cgroup`.
static PROCESS_CGROUPS: SpinLock<Vec<(u64, String)>> = SpinLock::new(Vec::new());

/// Bounded copy of the command line handed over by the boot loader.
struct BootCmdline {
    bytes: [u8; BOOT_CMDLINE_MAX],
    len: usize,
}

impl BootCmdline {
    const EMPTY: Self = Self {
        bytes: [0; BOOT_CMDLINE_MAX],
        len: 0,
    };

    fn set(&mut self, data: &[u8]) {
        let len = data.len().min(BOOT_CMDLINE_MAX);
        self.bytes[..len].copy_from_slice(&data[..len]);
        self.len = len;
    }

    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

static BOOT_CMDLINE: SpinLock<BootCmdline> = SpinLock::new(BootCmdline::EMPTY);

/// Replace the command line served by `/proc/cmdline`.
///
/// The boot path calls this with the loader-supplied command line; host tests
/// use it directly. The value is bounded to [`BOOT_CMDLINE_MAX`] bytes and is
/// copied, so the caller keeps ownership of its buffer.
pub fn set_boot_cmdline(data: &[u8]) {
    BOOT_CMDLINE.lock().set(data);
}

/// Current `/proc/cmdline` payload.
pub fn boot_cmdline() -> Vec<u8> {
    BOOT_CMDLINE.lock().as_slice().to_vec()
}

/// Built-in filesystem drivers listed by `/proc/filesystems`.
///
/// The second field marks pseudo filesystems, which are reported with the
/// `nodev` prefix.
const BUILTIN_FILESYSTEMS: &[(&str, bool)] = &[
    ("proc", true),
    ("sysfs", true),
    ("cgroup2", true),
    ("tmpfs", true),
    ("devtmpfs", true),
    ("devpts", true),
    ("overlay", true),
    ("cpio", true),
    ("initramfs", true),
    ("9p", true),
    ("ext4", false),
];

struct KernelProcBackend;

static BACKEND: KernelProcBackend = KernelProcBackend;

/// Register the kernel backend and seed PID 1's command line.
///
/// Idempotent. `vfs::setup` calls it before `/proc` can be mounted; the mount
/// path calls it again so a direct `mount -t proc` still gets live data.
pub fn install() {
    INSTALL.call_once(|| {
        update_command(1, Some(b"init\0"), Some(b"/init"));
        set_backend(&BACKEND);
        #[cfg(not(test))]
        {
            let device = crate::console::klog::kmsg_device();
            let _ = kernel_fs::devfs::register_char_device(
                "kmsg",
                crate::console::klog::KMSG_MAJOR,
                crate::console::klog::KMSG_MINOR,
                device,
            );
        }
    });
}

/// Record a successful `execve` argument vector for the running process.
///
/// Arguments are joined with NUL bytes and truncated to [`CMDLINE_MAX`];
/// `/proc/<pid>/cmdline` reads the stored bytes verbatim.
pub fn set_current_cmdline(argv: &[String]) {
    let mut bytes = [0u8; CMDLINE_MAX];
    let len = encode_cmdline(argv, &mut bytes);
    update_command(crate::process::current_pid(), Some(&bytes[..len]), None);
}

/// Record a successful `execve` path for `/proc/<pid>/exe`.
pub fn set_current_exe(path: &str) {
    update_command(crate::process::current_pid(), None, Some(path.as_bytes()));
}

/// Record that `pid` belongs to the cgroup at hierarchy-relative `path`.
///
/// Called from the cgroup2 driver when a PID is written to `cgroup.procs` or
/// `cgroup.threads`. Dead entries are pruned before inserting so the table
/// stays bounded by the process-table size; the path is normalized to begin
/// with `/`.
pub fn set_process_cgroup(pid: u64, path: &str) {
    let normalized = if path.starts_with('/') {
        String::from(path)
    } else {
        let mut text = String::from("/");
        text.push_str(path);
        text
    };
    let mut table = PROCESS_CGROUPS.lock();
    table.retain(|(tracked, _)| {
        *tracked == pid
            || process::process_info(*tracked)
                .is_some_and(|info| !matches!(info.state, TaskState::Zombie | TaskState::Dead))
    });
    if let Some(entry) = table.iter_mut().find(|(tracked, _)| *tracked == pid) {
        entry.1 = normalized;
        return;
    }
    if table.len() >= CGROUP_SLOTS {
        table.remove(0);
    }
    table.push((pid, normalized));
}

/// Drop every tracked cgroup assignment (used when the hierarchy unmounts).
pub fn clear_process_cgroups() {
    PROCESS_CGROUPS.lock().clear();
}

/// Hierarchy-relative cgroup path of `pid`, or `/` when unknown.
///
/// Membership follows `fork`/`clone` in Linux, so a PID without an explicit
/// `cgroup.procs` write inherits its parent's recorded path. That keeps
/// `/proc/<pid>/cgroup` correct for children such as login shells spawned by
/// a session leader.
fn process_cgroup_path(pid: u64) -> String {
    const MAX_DEPTH: usize = 64;
    let mut current = pid;
    for _ in 0..MAX_DEPTH {
        if let Some(path) = PROCESS_CGROUPS
            .lock()
            .iter()
            .find(|(tracked, _)| *tracked == current)
            .map(|(_, path)| path.clone())
        {
            return path;
        }
        let Some(info) = process::process_info(current) else {
            break;
        };
        if info.ppid == 0 || info.ppid == current {
            break;
        }
        current = info.ppid;
    }
    String::from("/")
}

/// Clear command entries whose PID is no longer live.
///
/// An all-empty snapshot means the process table is not initialized yet (early
/// boot or host tests); entries seeded in that window are kept.
fn prune_dead(commands: &mut [Command; COMMAND_SLOTS], snapshot: &[Option<ProcessInfo>]) {
    if snapshot.iter().all(Option::is_none) {
        return;
    }
    for command in commands.iter_mut() {
        if command.pid == 0 {
            continue;
        }
        let alive = snapshot.iter().flatten().any(|info| {
            info.pid == command.pid && !matches!(info.state, TaskState::Zombie | TaskState::Dead)
        });
        if !alive {
            *command = Command::EMPTY;
        }
    }
}

/// Slot that should hold `pid`: its existing entry, a free entry, or the
/// oldest entry when the table is full.
fn command_index(commands: &mut [Command; COMMAND_SLOTS], pid: u64) -> usize {
    commands
        .iter()
        .position(|command| command.pid == pid)
        .or_else(|| commands.iter().position(|command| command.pid == 0))
        .unwrap_or_else(|| {
            commands
                .iter()
                .enumerate()
                .min_by_key(|(_, command)| command.stamp)
                .map_or(0, |(index, _)| index)
        })
}

fn update_command(pid: u64, argv: Option<&[u8]>, exe: Option<&[u8]>) {
    let snapshot = process::process_snapshot();
    let stamp = NEXT_STAMP.fetch_add(1, Ordering::Relaxed);
    let mut commands = COMMANDS.lock();
    prune_dead(&mut commands, &snapshot);
    let index = command_index(&mut commands, pid);
    let command = &mut commands[index];
    if command.pid != pid {
        *command = Command::EMPTY;
        command.pid = pid;
    }
    command.stamp = stamp;
    if let Some(argv) = argv {
        command.argv = [0; CMDLINE_MAX];
        command.argv_len = copy_into(&mut command.argv, argv);
    }
    if let Some(exe) = exe {
        command.exe = [0; EXE_MAX];
        command.exe_len = copy_into(&mut command.exe, exe);
    }
}

/// Copy the parent command entry (argv and executable path) to a new child.
///
/// `fork` and `CLONE_THREAD` children inherit the parent's `/proc/<pid>/exe`
/// before any `execve`; without this a freshly forked child reports `ENOENT`
/// on `/proc/self/exe`. Dead entries are pruned first so live parents are not
/// evicted by stale PIDs.
pub fn inherit_command(parent_pid: u64, child_pid: u64) {
    if parent_pid == 0 || child_pid == 0 || parent_pid == child_pid {
        return;
    }
    let snapshot = process::process_snapshot();
    let stamp = NEXT_STAMP.fetch_add(1, Ordering::Relaxed);
    let mut commands = COMMANDS.lock();
    prune_dead(&mut commands, &snapshot);
    let Some(parent) = commands
        .iter()
        .find(|command| command.pid == parent_pid)
        .copied()
    else {
        return;
    };
    let index = command_index(&mut commands, child_pid);
    let mut child = Command::EMPTY;
    child.pid = child_pid;
    child.stamp = stamp;
    child.argv_len = parent.argv_len;
    child.exe_len = parent.exe_len;
    child.argv = parent.argv;
    child.exe = parent.exe;
    commands[index] = child;
}

fn command_for(pid: u64) -> Option<Command> {
    COMMANDS
        .lock()
        .iter()
        .find(|command| command.pid == pid)
        .copied()
}

fn encode_cmdline(argv: &[String], out: &mut [u8]) -> usize {
    let mut len = 0;
    for arg in argv {
        let bytes = arg.as_bytes();
        let room = out.len().saturating_sub(len).saturating_sub(1);
        let count = bytes.len().min(room);
        out[len..len + count].copy_from_slice(&bytes[..count]);
        len += count;
        if len < out.len() {
            out[len] = 0;
            len += 1;
        }
        if len == out.len() || count < bytes.len() {
            break;
        }
    }
    len
}

fn copy_into(destination: &mut [u8], source: &[u8]) -> usize {
    let len = destination.len().min(source.len());
    destination[..len].copy_from_slice(&source[..len]);
    len
}

/// Pidfd marker: `ino == PIDFD_INO_BASE | pid` (mirrors `fd/pidfd.rs`).
const PIDFD_INO_BASE: u64 = 1 << 63;

impl ProcBackend for KernelProcBackend {
    /// Uptime in nanoseconds from the calibrated monotonic clock.
    ///
    /// `ProcBackend` names the unit "ticks"; returning nanoseconds with
    /// `ticks_per_second = 1_000_000_000` lets procfs format `seconds.centiseconds`
    /// with the real monotonic clock instead of the nominal LAPIC tick rate.
    fn uptime_ticks(&self) -> u64 {
        kernel_core::arch::monotonic_nanos()
    }

    fn ticks_per_second(&self) -> u64 {
        kernel_core::time::NANOS_PER_SEC
    }

    fn meminfo(&self) -> Vec<u8> {
        meminfo_text()
    }

    fn mounts(&self) -> Vec<u8> {
        format_mounts(&crate::vfs::mount_table())
    }

    fn filesystems(&self) -> Vec<u8> {
        filesystems_text()
    }

    fn cmdline(&self) -> Vec<u8> {
        boot_cmdline()
    }

    fn loadavg(&self) -> Vec<u8> {
        let snapshot = process::process_snapshot();
        let mut running = 0usize;
        let mut total = 0usize;
        let mut last = 0u64;
        for info in snapshot.iter().flatten() {
            total += 1;
            if matches!(info.state, TaskState::Running | TaskState::Runnable) {
                running += 1;
            }
            last = last.max(info.pid);
        }
        if total == 0 {
            running = 1;
            total = 1;
            last = self.self_pid();
        }
        format!("0.00 0.00 0.00 {running}/{total} {last}\n").into_bytes()
    }

    fn kmsg(&self) -> Vec<u8> {
        crate::console::klog::text_all()
    }

    fn mountinfo(&self) -> Vec<u8> {
        format_mountinfo(
            &crate::vfs::mount_table(),
            crate::process::current_fs_root().as_str(),
        )
    }

    fn cgroup(&self) -> Vec<u8> {
        b"0::/\n".to_vec()
    }

    fn cgroup_for(&self, pid: u64) -> Vec<u8> {
        let path = process_cgroup_path(pid);
        format!("0::{path}\n").into_bytes()
    }

    fn devices(&self) -> Vec<u8> {
        devices_text()
    }

    fn partitions(&self) -> Vec<u8> {
        partitions_text()
    }

    fn process_ids(&self) -> Vec<u64> {
        let snapshot = process::process_snapshot();
        let mut ids = Vec::new();
        for info in snapshot.iter().flatten() {
            ids.push(info.pid);
        }
        if ids.is_empty() && self.self_pid() == 1 {
            ids.push(1);
        }
        ids
    }

    fn process(&self, pid: u64) -> Option<ProcProcess> {
        let info = info_for(pid)?;
        Some(build_process(&info))
    }

    fn process_owner(&self, pid: u64) -> Option<(u32, u32)> {
        match process::credentials_of(pid) {
            Ok(creds) => Some((creds.euid, creds.egid)),
            Err(_) if pid == 1 && process::process_snapshot().iter().all(Option::is_none) => {
                Some((0, 0))
            }
            Err(_) => info_for(pid).map(|_| (0, 0)),
        }
    }

    fn process_fds(&self, pid: u64) -> Vec<u64> {
        let Some(info) = info_for(pid) else {
            return Vec::new();
        };
        let mut fds = Vec::new();
        for fd in 0..crate::fd::FD_MAX as u64 {
            if crate::fd::fd_is_open(info.slot, fd) {
                fds.push(fd);
            }
        }
        fds
    }

    fn fdinfo(&self, pid: u64, fd: u64) -> Option<ProcFdInfo> {
        let info = info_for(pid)?;
        if !crate::fd::fd_is_open(info.slot, fd) {
            return None;
        }
        let metadata = crate::fd::fd_stat(info.slot, fd).ok()?;
        let pidfd = (metadata.ino & PIDFD_INO_BASE != 0).then_some(metadata.ino & !PIDFD_INO_BASE);
        let mut flags = if pidfd.is_some() {
            OpenFlags::RDWR.bits()
        } else {
            crate::fd::fd_status_flags(info.slot, fd).unwrap_or(0)
        };
        if crate::fd::fd_get_cloexec(info.slot, fd).unwrap_or(false) {
            flags |= OpenFlags::CLOEXEC.bits();
        }
        let pos = crate::fd::fd_lseek(info.slot, fd, 0, seek::CUR).unwrap_or(0);
        // Files use their recorded path; synthetic objects fall back to root.
        let path = match crate::fd::fd_fs_class(info.slot, fd) {
            Ok(crate::fd::FdFsClass::File(Some(path))) => path,
            _ => String::from("/"),
        };
        // `fdinfo` is also called from the procfs lookup path while the VFS
        // registry lock is held. Taking it here again would self-deadlock, so
        // a reentrant call falls back to an empty table and reports mnt_id 0;
        // the content read that runs outside the walk sees the live table.
        let mounts = crate::vfs::mount_table_try().unwrap_or_default();
        let mnt_id = kernel_fs::mount::mount_id_for_path(&mounts, &path).unwrap_or(0);
        Some(ProcFdInfo {
            pos,
            flags,
            mnt_id,
            ino: metadata.ino,
            pid: pidfd,
        })
    }

    fn self_pid(&self) -> u64 {
        crate::process::current_pid()
    }

    fn readlink(&self, pid: u64, name: &str) -> Option<Vec<u8>> {
        if name == "exe" {
            let command = command_for(pid)?;
            let root = crate::process::current_fs_root();
            return (command.exe_len != 0)
                .then(|| visible_exe_path(&command.exe[..command.exe_len], root.as_str()));
        }
        if name == "root" {
            let target = process::fs_root_of(pid)?;
            let caller = crate::process::current_fs_root();
            return Some(visible_exe_path(
                target.as_str().as_bytes(),
                caller.as_str(),
            ));
        }
        if name == "cwd" {
            let target = process::cwd_of(pid)?;
            let caller = crate::process::current_fs_root();
            return Some(visible_exe_path(
                target.as_str().as_bytes(),
                caller.as_str(),
            ));
        }
        let fd = name.strip_prefix("fd/")?.parse::<u64>().ok()?;
        let info = process::process_info(pid)?;
        if !crate::fd::fd_is_open(info.slot, fd) {
            return None;
        }
        if crate::fd::fd_pipe_read(info.slot, fd).is_some()
            || crate::fd::fd_pipe_write(info.slot, fd).is_some()
        {
            return Some(format!("pipe:[{fd}]").into_bytes());
        }
        if crate::fd::fd_is_console(info.slot, fd) == Some(true) {
            return Some(b"/dev/console".to_vec());
        }
        if crate::fd::fd_is_tty(info.slot, fd) == Some(true) {
            return Some(b"/dev/tty".to_vec());
        }
        if crate::fd::fd_epoll_state(info.slot, fd).is_ok() {
            return Some(b"anon_inode:[eventpoll]".to_vec());
        }
        // Regular files keep the path they were opened through; synthetic
        // objects without one keep a placeholder target. The stored path is
        // global to the VFS, so strip the caller's chroot root to report the
        // target as that process sees it.
        if let Ok(crate::fd::FdFsClass::File(Some(path))) = crate::fd::fd_fs_class(info.slot, fd) {
            let root = crate::process::current_fs_root();
            let root = root.as_str();
            let visible = if root != "/" {
                path.strip_prefix(root)
                    .filter(|rest| rest.starts_with('/'))
                    .unwrap_or(&path)
            } else {
                &path
            };
            return Some(visible.as_bytes().to_vec());
        }
        Some(format!("file:[{fd}]").into_bytes())
    }

    fn hostname(&self) -> Option<Vec<u8>> {
        Some(crate::process::uts::current_hostname())
    }

    fn domainname(&self) -> Option<Vec<u8>> {
        Some(crate::process::uts::current_domainname())
    }

    fn set_hostname(&self, name: &str) -> Option<kernel_core::KernelResult<()>> {
        Some(crate::process::uts::set_current_hostname(name.as_bytes()))
    }

    fn set_domainname(&self, name: &str) -> Option<kernel_core::KernelResult<()>> {
        Some(crate::process::uts::set_current_domainname(name.as_bytes()))
    }

    fn ping_group_range(&self) -> Option<(u32, u32)> {
        Some(crate::net::ping_group_range())
    }

    fn set_ping_group_range(&self, low: u32, high: u32) -> Option<kernel_core::KernelResult<()>> {
        Some(crate::net::set_ping_group_range(low, high))
    }
}

/// Strip the logical root prefix from a stored executable path.
///
/// `execve` records the global VFS path, which includes the process chroot
/// prefix (for example `/mnt/tmp/tool`). `/proc/<pid>/exe` must report the
/// path as the process sees it (`/tmp/tool`); otherwise following the symlink
/// inside the chroot resolves `/mnt/mnt/tmp/tool` and fails with `ENOENT`.
fn visible_exe_path(path: &[u8], root: &str) -> Vec<u8> {
    if root == "/" {
        return path.to_vec();
    }
    let root = root.as_bytes();
    if path == root {
        return b"/".to_vec();
    }
    if let Some(rest) = path.strip_prefix(root)
        && rest.starts_with(b"/")
    {
        return rest.to_vec();
    }
    path.to_vec()
}

fn info_for(pid: u64) -> Option<ProcessInfo> {
    process::process_info(pid).or_else(|| {
        let empty = process::process_snapshot().iter().all(Option::is_none);
        (pid == 1 && empty).then_some(ProcessInfo {
            slot: 0,
            pid,
            ppid: 0,
            pgid: pid,
            sid: pid,
            state: TaskState::Running,
        })
    })
}

fn build_process(info: &ProcessInfo) -> ProcProcess {
    let (cmdline, exe) = match command_for(info.pid) {
        Some(command) => (
            command.argv[..command.argv_len].to_vec(),
            command.exe[..command.exe_len].to_vec(),
        ),
        None => (Vec::new(), Vec::new()),
    };
    let (maps, vm_size) = maps_for(info.slot);
    // Missing credentials fall back to a conventional root process for the
    // synthetic PID 1 and to empty sets for any other untracked PID, never to
    // an all-ones mask.
    let credentials = process::credentials_of(info.pid);
    let caps = match &credentials {
        Ok(credentials) => credentials.caps,
        Err(_) if info.pid == 1 => CapabilitySets::root(),
        Err(_) => CapabilitySets::empty(),
    };
    let (uid, euid, suid, fsuid, gid, egid, sgid, fsgid) = match &credentials {
        Ok(credentials) => (
            credentials.uid,
            credentials.euid,
            credentials.suid,
            credentials.fsuid,
            credentials.gid,
            credentials.egid,
            credentials.sgid,
            credentials.fsgid,
        ),
        Err(_) => (0, 0, 0, 0, 0, 0, 0, 0),
    };
    let known = CapabilitySets::ALL_KNOWN;
    let (user_ns, system_ns) = process::cpu_time_ns(info.pid).unwrap_or((0, 0));
    const USER_HZ_TICK_NS: u64 = 10_000_000;
    ProcProcess {
        pid: info.pid,
        ppid: info.ppid,
        pgid: info.pgid,
        sid: info.sid,
        state: state_letter(info.state),
        cmdline,
        maps,
        exe,
        vm_size,
        rss_pages: None,
        start_ticks: 0,
        utime_ticks: user_ns / USER_HZ_TICK_NS,
        stime_ticks: system_ns / USER_HZ_TICK_NS,
        cap_inheritable: caps.inheritable & known,
        cap_permitted: caps.permitted & known,
        cap_effective: caps.effective & known,
        cap_bounding: caps.bounding & known,
        cap_ambient: caps.ambient & known,
        uid,
        euid,
        suid,
        fsuid,
        gid,
        egid,
        sgid,
        fsgid,
    }
}

fn maps_for(slot: usize) -> (Vec<u8>, u64) {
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

fn permissions(prot: u8) -> String {
    let mut text = String::with_capacity(4);
    text.push(if prot & 1 != 0 { 'r' } else { '-' });
    text.push(if prot & 2 != 0 { 'w' } else { '-' });
    text.push(if prot & 4 != 0 { 'x' } else { '-' });
    text.push('p');
    text
}

fn state_letter(state: TaskState) -> u8 {
    match state {
        TaskState::Running | TaskState::Runnable => b'R',
        TaskState::Blocked | TaskState::Sleeping => b'S',
        TaskState::Stopped => b'T',
        TaskState::Zombie => b'Z',
        TaskState::Dead => b'X',
    }
}

fn meminfo_text() -> Vec<u8> {
    let (free, allocated, freed) = crate::init::with_frames(|frames| {
        (
            frames.free_frames(),
            frames.allocated_frames(),
            frames.freed_frames(),
        )
    });
    let cache = crate::page_cache::stats();
    let page_kb = PAGE_SIZE as u64 / 1024;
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
PageCacheRefs:   {refs}\n"
    )
    .into_bytes()
}

fn format_mounts(mounts: &[MountPoint]) -> Vec<u8> {
    let mut text = String::new();
    for mount in mounts {
        let filesystem = mount.fs_name();
        let _ = writeln!(
            text,
            "{} {} {} {} 0 0",
            filesystem,
            mount.target(),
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
fn format_mountinfo(mounts: &[MountPoint], root: &str) -> Vec<u8> {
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
fn parent_mount_id(mounts: &[MountPoint], root: &str, mount: &MountPoint) -> u64 {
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
fn mount_target_in_root<'a>(target: &'a str, root: &str) -> Option<&'a str> {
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
fn filesystems_text() -> Vec<u8> {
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
fn devices_text() -> Vec<u8> {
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
fn partitions_text() -> Vec<u8> {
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

fn mount_flags(flags: MountFlags) -> String {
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

#[cfg(test)]
#[path = "proc_backend/tests.rs"]
mod tests;
