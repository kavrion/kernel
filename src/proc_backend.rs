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

/// Thread-group membership recorded when `clone_thread` creates a sibling:
/// `(tid, tgid)` pairs. Pruned against the live process snapshot on use.
static THREAD_GROUPS: SpinLock<Vec<(u64, u64)>> = SpinLock::new(Vec::new());

/// Command names written through `/proc/<pid>/comm` or
/// `/proc/<pid>/task/<tid>/comm`, keyed by task id.
const THREAD_COMM_MAX: usize = 15;
static THREAD_COMMS: SpinLock<Vec<(u64, [u8; THREAD_COMM_MAX], usize)>> = SpinLock::new(Vec::new());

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
    ("ext2", false),
    ("ext3", false),
    ("vfat", false),
    ("iso9660", false),
    ("squashfs", false),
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
        kernel_fs::cgroup2::set_cpu_stat_hook(cgroup_cpu_stat_hook);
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
        format_mounts(
            &crate::vfs::mount_table(),
            crate::process::current_fs_root().as_str(),
        )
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
        crate::process::current_tgid()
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

    fn check_process_access(&self, pid: u64, writable: bool) -> kernel_core::KernelResult<()> {
        if !process::process_table_ready() {
            return Ok(());
        }
        let current_pid = process::current_pid();
        let current_tgid = process::current_tgid();
        if pid == current_pid || pid == current_tgid {
            return Ok(());
        }
        let target = match process::credentials_of(pid) {
            Ok(credentials) => credentials,
            Err(_) => {
                return Err(kernel_core::KernelError::Abi(kernel_abi::Errno::EACCES));
            }
        };
        let caller = match process::current_credentials() {
            Ok(credentials) => credentials,
            Err(_) => {
                return Err(kernel_core::KernelError::Abi(kernel_abi::Errno::EACCES));
            }
        };
        if caller.euid == 0
            || caller.caps.effective & (1u64 << kernel_abi::caps::CAP_SYS_PTRACE) != 0
        {
            return Ok(());
        }
        let same_uid =
            caller.euid == target.uid || caller.euid == target.euid || caller.euid == target.suid;
        if !same_uid {
            return Err(kernel_core::KernelError::Abi(kernel_abi::Errno::EACCES));
        }
        if writable && caller.euid != target.euid && caller.euid != target.uid {
            return Err(kernel_core::KernelError::Abi(kernel_abi::Errno::EACCES));
        }
        Ok(())
    }

    fn proc_stat(&self) -> Vec<u8> {
        proc_stat_text()
    }

    fn cpuinfo(&self) -> Vec<u8> {
        cpuinfo_text()
    }

    fn proc_net(&self, name: &str) -> Option<Vec<u8>> {
        proc_net_text(name)
    }

    fn environ(&self, _pid: u64) -> Vec<u8> {
        // execve does not record envp yet; expose an empty NUL-terminated
        // environment block instead of ENOENT for tools that enumerate it.
        Vec::new()
    }

    fn auxv(&self, _pid: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(48);
        for (key, value) in [(6u64, 4096u64), (17, 100), (0, 0)] {
            out.extend_from_slice(&key.to_le_bytes());
            out.extend_from_slice(&value.to_le_bytes());
        }
        out
    }

    fn smaps(&self, pid: u64) -> Vec<u8> {
        let Some(info) = info_for(pid) else {
            return Vec::new();
        };
        let (maps, _) = maps_for(info.slot);
        let mut out = Vec::new();
        for line in maps.split(|byte| *byte == b'\n') {
            if line.is_empty() {
                continue;
            }
            out.extend_from_slice(line);
            out.push(b'\n');
            let Some(dash) = line.iter().position(|byte| *byte == b'-') else {
                continue;
            };
            let start = core::str::from_utf8(&line[..dash])
                .ok()
                .and_then(|text| u64::from_str_radix(text, 16).ok())
                .unwrap_or(0);
            let end_field = line[dash + 1..]
                .split(|byte| *byte == b' ')
                .next()
                .unwrap_or_default();
            let end = core::str::from_utf8(end_field)
                .ok()
                .and_then(|text| u64::from_str_radix(text, 16).ok())
                .unwrap_or(0);
            let size_kb = end.saturating_sub(start) / 1024;
            out.extend_from_slice(format!("Size:           {size_kb:8} kB\n").as_bytes());
            out.extend_from_slice(b"Rss:                   0 kB\nPss:                   0 kB\nShared_Clean:          0 kB\nShared_Dirty:          0 kB\nPrivate_Clean:         0 kB\nPrivate_Dirty:         0 kB\nAnonymous:             0 kB\n");
        }
        out
    }

    fn io(&self, _pid: u64) -> Vec<u8> {
        b"rchar: 0\nwchar: 0\nsyscr: 0\nsyscw: 0\nread_bytes: 0\nwrite_bytes: 0\ncancelled_write_bytes: 0\n".to_vec()
    }

    fn sched(&self, pid: u64) -> Vec<u8> {
        let Some(process) = self.process(pid) else {
            return Vec::new();
        };
        let threads = self.thread_count(pid);
        let name = display_process_name(pid, &process);
        format!(
            "{name} ({}, #threads: {threads})\nse.exec_start : 0.000000\nse.sum_exec_runtime : {}.{:06}\nnr_switches : 0\n",
            process.pid,
            process.utime_ticks + process.stime_ticks,
            0,
        )
        .into_bytes()
    }

    fn thread_ids(&self, pid: u64) -> Vec<u64> {
        let snapshot = process::process_snapshot();
        let live = |candidate: u64| {
            snapshot.iter().flatten().any(|info| {
                info.pid == candidate && !matches!(info.state, TaskState::Zombie | TaskState::Dead)
            })
        };
        if snapshot.iter().all(Option::is_none) {
            return alloc::vec![pid];
        }
        let actual_tgid = THREAD_GROUPS
            .lock()
            .iter()
            .find(|(tid, _)| *tid == pid)
            .map_or(pid, |(_, tgid)| *tgid);
        let mut ids = Vec::new();
        if live(actual_tgid) || actual_tgid == pid {
            ids.push(actual_tgid);
        }
        {
            let mut groups = THREAD_GROUPS.lock();
            groups.retain(|(tid, _)| live(*tid));
            for (tid, tgid) in groups.iter() {
                if *tgid == actual_tgid && !ids.contains(tid) {
                    ids.push(*tid);
                }
            }
        }
        if ids.is_empty() {
            ids.push(pid);
        }
        ids
    }

    fn comm(&self, pid: u64) -> Option<Vec<u8>> {
        THREAD_COMMS
            .lock()
            .iter()
            .find(|(tid, _, _)| *tid == pid)
            .map(|(_, name, len)| name[..*len].to_vec())
    }

    fn set_comm(&self, pid: u64, name: &[u8]) -> Option<kernel_core::KernelResult<()>> {
        if name.contains(&0) {
            return Some(Err(kernel_core::KernelError::InvalidArgument));
        }
        let len = name.len().min(THREAD_COMM_MAX);
        let mut stored = [0u8; THREAD_COMM_MAX];
        stored[..len].copy_from_slice(&name[..len]);
        let mut table = THREAD_COMMS.lock();
        if let Some(entry) = table.iter_mut().find(|(tid, _, _)| *tid == pid) {
            entry.1 = stored;
            entry.2 = len;
        } else {
            if table.len() >= 256 {
                table.remove(0);
            }
            table.push((pid, stored, len));
        }
        Some(Ok(()))
    }

    fn read_memory(
        &self,
        pid: u64,
        offset: u64,
        buf: &mut [u8],
    ) -> Option<kernel_core::KernelResult<usize>> {
        if pid != process::current_tgid() && pid != process::current_pid() {
            return Some(Err(kernel_core::KernelError::Abi(
                kernel_abi::Errno::EACCES,
            )));
        }
        if buf.is_empty() {
            return Some(Ok(0));
        }
        let Some(source) = crate::syscall::user::user_slice(offset, buf.len()) else {
            return Some(Err(kernel_core::KernelError::Abi(
                kernel_abi::Errno::EFAULT,
            )));
        };
        buf.copy_from_slice(source);
        Some(Ok(buf.len()))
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
    let signal_status = process::signal_status_for_pid(info.pid).unwrap_or_default();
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
        signal_blocked: signal_status.blocked,
        signal_pending: signal_status.pending,
        signal_ignored: signal_status.ignored,
        signal_caught: signal_status.caught,
    }
}

mod commands;
mod support;
mod text;
use commands::*;
pub use commands::{
    clear_process_cgroups, inherit_command, set_current_cmdline, set_current_exe,
    set_process_cgroup,
};
use support::*;
pub use support::{current_comm, set_current_comm, set_task_comm};
pub use text::set_heap_stats_hook;
use text::*;

#[cfg(test)]
#[path = "proc_backend/desktop_tests.rs"]
mod desktop_tests;
#[cfg(test)]
#[path = "proc_backend/tests.rs"]
mod tests;
