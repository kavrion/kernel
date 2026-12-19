//! Process table, per-process state and slot management.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut, Index, IndexMut};
use core::sync::atomic::{AtomicBool, Ordering};

use kernel_abi::Errno;
use kernel_abi::caps::CAP_SYS_RESOURCE;
use kernel_abi::structs::Rlimit;
use kernel_core::arch::x86_64::exceptions::InterruptFrame;
use kernel_core::arch::x86_64::syscall::{USER_BASE, set_kernel_stack};
use kernel_core::arch::x86_64::tss;
use kernel_core::fpu::{self, FpuState};
use kernel_core::mem::{Frame, PAGE_SIZE};
use kernel_core::sync::{Once, SpinLock};
use kernel_core::task::TaskState;
use kernel_core::{KernelError, KernelResult};

use crate::sched::NICE_0_LOAD;
use crate::signals::{SIGNAL_COUNT, SigAction};
use crate::user::USER_STACK_BOTTOM;

use super::cred::Credentials;
use super::robust::RobustList;
use super::sched::{on_page_fault, on_syscall_exit, on_timer};
use super::{CWD_MAX, DEFAULT_UMASK, KERNEL_STACK_SIZE, MAX_PROCESSES};

// Every process, PID 1 included, gets a heap-backed stack so the deep
// `clone_address_space` path never overruns a 16 KiB static stack.

/// Current working directory, always absolute and without a NUL.
///
/// The root is allocation-free; longer paths live behind an `Arc` so
/// `fork`/`clone` share the immutable bytes without copying up to [`CWD_MAX`]
/// bytes. `set` is the only mutator, allocates fallibly and keeps the UTF-8
/// invariant because it copies a `&str`.
#[derive(Clone, Debug)]
pub struct Cwd {
    bytes: Option<Arc<Vec<u8>>>,
}

impl Cwd {
    /// Root directory, the value used by PID 1 and before process init.
    pub fn root() -> Self {
        Self { bytes: None }
    }

    /// View the stored path.
    pub fn as_str(&self) -> &str {
        match &self.bytes {
            None => "/",
            // `set` only stores `&str` bytes, so invalid UTF-8 means a broken
            // invariant; report `/` instead of panicking.
            Some(bytes) => core::str::from_utf8(bytes.as_slice()).unwrap_or("/"),
        }
    }

    /// Replace the path, rejecting relative paths, embedded NULs and paths
    /// longer than [`CWD_MAX`].
    pub fn set(&mut self, path: &str) -> KernelResult<()> {
        if !path.starts_with('/') || path.as_bytes().contains(&0) {
            return Err(KernelError::InvalidArgument);
        }
        if path.len() > CWD_MAX {
            return Err(KernelError::Abi(Errno::ENAMETOOLONG));
        }
        if path == "/" {
            self.bytes = None;
            return Ok(());
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(path.len())
            .map_err(|_| KernelError::NoMemory)?;
        bytes.extend_from_slice(path.as_bytes());
        self.bytes = Some(Arc::new(bytes));
        Ok(())
    }
}

impl PartialEq for Cwd {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for Cwd {}

impl Default for Cwd {
    fn default() -> Self {
        Self::root()
    }
}

/// `SS_DISABLE` value of `stack_t.ss_flags` on x86_64 Linux.
pub const ALTSTACK_SS_DISABLE: u32 = 2;

/// Per-process alternate signal stack saved by `sigaltstack(2)`.
///
/// Signal delivery switches to this stack for handlers installed with
/// `SA_ONSTACK`, matching the Linux ABI used by Go, Qt and libc runtimes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AltStack {
    pub sp: u64,
    pub size: u64,
    pub flags: u32,
}

impl AltStack {
    /// Disabled alternate stack, the Linux default.
    pub const fn disabled() -> Self {
        Self {
            sp: 0,
            size: 0,
            flags: ALTSTACK_SS_DISABLE,
        }
    }

    pub const fn is_disabled(&self) -> bool {
        self.flags & ALTSTACK_SS_DISABLE != 0
    }
}

impl Default for AltStack {
    fn default() -> Self {
        Self::disabled()
    }
}

/// Number of Linux `RLIMIT_*` resources (0..=15).
pub const RLIMIT_COUNT: usize = 16;
/// Linux `RLIMIT_*` resource numbers (x86_64).
pub const RLIMIT_CPU: u64 = 0;
pub const RLIMIT_FSIZE: u64 = 1;
pub const RLIMIT_DATA: u64 = 2;
pub const RLIMIT_STACK: u64 = 3;
pub const RLIMIT_CORE: u64 = 4;
pub const RLIMIT_RSS: u64 = 5;
pub const RLIMIT_NPROC: u64 = 6;
pub const RLIMIT_NOFILE: u64 = 7;
pub const RLIMIT_MEMLOCK: u64 = 8;
pub const RLIMIT_AS: u64 = 9;
pub const RLIMIT_LOCKS: u64 = 10;
pub const RLIMIT_SIGPENDING: u64 = 11;
pub const RLIMIT_MSGQUEUE: u64 = 12;
pub const RLIMIT_NICE: u64 = 13;
pub const RLIMIT_RTPRIO: u64 = 14;
pub const RLIMIT_RTTIME: u64 = 15;
/// Linux `RLIM_INFINITY`.
pub const RLIM_INFINITY: u64 = u64::MAX;

const RLIMIT_STACK_INDEX: usize = RLIMIT_STACK as usize;
const RLIMIT_CORE_INDEX: usize = RLIMIT_CORE as usize;
const RLIMIT_NOFILE_INDEX: usize = RLIMIT_NOFILE as usize;
const RLIMIT_MEMLOCK_INDEX: usize = RLIMIT_MEMLOCK as usize;

const fn default_rlimit(resource: usize) -> Rlimit {
    let infinite = Rlimit {
        rlim_cur: RLIM_INFINITY,
        rlim_max: RLIM_INFINITY,
    };
    match resource {
        RLIMIT_STACK_INDEX => Rlimit {
            rlim_cur: 8 * 1024 * 1024,
            rlim_max: 8 * 1024 * 1024,
        },
        RLIMIT_CORE_INDEX => Rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        },
        RLIMIT_NOFILE_INDEX => Rlimit {
            rlim_cur: crate::fd::FD_MAX as u64,
            rlim_max: crate::fd::FD_MAX as u64,
        },
        RLIMIT_MEMLOCK_INDEX => Rlimit {
            rlim_cur: 64 * 1024,
            rlim_max: 64 * 1024,
        },
        _ => infinite,
    }
}

/// Default per-process resource limits.
pub const DEFAULT_RLIMITS: [Rlimit; RLIMIT_COUNT] = [
    default_rlimit(0),
    default_rlimit(1),
    default_rlimit(2),
    default_rlimit(3),
    default_rlimit(4),
    default_rlimit(5),
    default_rlimit(6),
    default_rlimit(7),
    default_rlimit(8),
    default_rlimit(9),
    default_rlimit(10),
    default_rlimit(11),
    default_rlimit(12),
    default_rlimit(13),
    default_rlimit(14),
    default_rlimit(15),
];

#[derive(Clone, Debug)]
pub(super) struct Process {
    pub(super) pid: u64,
    pub(super) ppid: u64,
    /// Process group ID; inherited by fork and preserved by exec.
    pub(super) pgid: u64,
    /// Session ID; a new session starts with `pgid == sid == pid`.
    pub(super) sid: u64,
    /// Thread group ID. It equals `pid` for a process leader and the leader's
    /// PID for every thread created with `CLONE_THREAD`.
    pub(super) tgid: u64,
    /// Slot index of the group leader that owns the root, VMAs, descriptors,
    /// signal actions, cwd and umask. A process leader points at its own slot.
    pub(super) group_leader: usize,
    /// True for slots created with `CLONE_THREAD`; they are not waitable.
    pub(super) is_thread: bool,
    /// User `int *` stored by `set_tid_address`/`CLONE_CHILD_CLEARTID`.
    ///
    /// On thread exit the kernel writes zero and wakes futex waiters.
    pub(super) clear_child_tid: u64,
    pub(super) state: TaskState,
    /// Stop signal that parked the thread group, or 0 when not stopped.
    pub(super) stop_signal: u64,
    /// The parent has already consumed the `WUNTRACED` status for this stop.
    pub(super) stop_reported: bool,
    /// A `SIGCONT` event has not been consumed by a `WCONTINUED` wait yet.
    pub(super) continue_pending: bool,
    pub(super) root: Frame,
    pub(super) kstack_top: u64,
    /// Saved user context, restored when this process is scheduled again.
    pub(super) user: InterruptFrame,
    /// User FS base (TLS pointer) restored on task switch.
    pub(super) fs_base: u64,
    /// Saved x87/SSE state restored when this process resumes.
    pub(super) fpu: FpuState,
    /// Virtual runtime accumulated while running, in nice-0 tick units.
    pub(super) vruntime: u64,
    /// User-mode CPU time accumulated from timer ticks, in nanoseconds.
    pub(super) utime_ns: u64,
    /// Kernel-mode CPU time accumulated around syscalls, in nanoseconds.
    pub(super) stime_ns: u64,
    /// Scheduling weight; fixed at [`NICE_0_LOAD`] until a nice syscall exists.
    pub(super) weight: u32,
    /// Current program break (end of the brk heap).
    pub(super) brk: u64,
    /// Lowest address of the anonymous mmap region; grows downward.
    pub(super) mmap_base: u64,
    /// Current working directory, inherited by fork and preserved by exec.
    pub(super) cwd: Cwd,
    /// Logical filesystem root (`chroot`), inherited by fork and preserved by
    /// exec. It is a global VFS path such as `/mnt`; `/` means the real root.
    pub(super) fs_root: Cwd,
    /// Blocked signal mask; delivery skips every set bit.
    pub(super) sig_blocked: u64,
    /// Pending signals; signal `n` is bit `n - 1`.
    pub(super) sig_pending: u64,
    /// The process is inside `rt_sigsuspend`; its old mask must be restored.
    pub(super) in_sigsuspend: bool,
    /// Mask saved by `rt_sigsuspend`, restored when the handler returns.
    pub(super) sigsuspend_old_mask: u64,
    /// Alternate signal stack configured by `sigaltstack(2)`.
    pub(super) altstack: AltStack,
    /// File-creation mask.
    pub(super) umask: u32,
    /// POSIX identity, supplementary groups and capability sets.
    ///
    /// PID 1 starts as root; `fork` and `CLONE_THREAD` copy the caller's value.
    pub(super) cred: Credentials,
    /// Per-process Linux resource limits shared by the thread group.
    pub(super) limits: [Rlimit; RLIMIT_COUNT],
    /// Robust futex list saved by `set_robust_list` (stored, not processed).
    pub(super) robust_list: RobustList,
    pub(super) exit_status: i32,
}

/// Heap-backed slot vector that still exposes slice-like access.
///
/// Keeping the slots on the heap avoids placing a multi-megabyte array on the
/// kernel stack when tests or early code construct a temporary table. The
/// global table starts empty and is initialized fallibly before first use.
pub(super) struct ProcessSlots {
    slots: Vec<Option<Process>>,
}

impl ProcessSlots {
    pub(super) const fn empty() -> Self {
        Self { slots: Vec::new() }
    }

    pub(super) fn try_init(&mut self) -> KernelResult<()> {
        if self.slots.len() == MAX_PROCESSES {
            return Ok(());
        }
        if self.slots.len() > MAX_PROCESSES {
            self.slots.truncate(MAX_PROCESSES);
            return Ok(());
        }
        let missing = MAX_PROCESSES - self.slots.len();
        self.slots
            .try_reserve_exact(missing)
            .map_err(|_| KernelError::NoMemory)?;
        self.slots.resize_with(MAX_PROCESSES, || None);
        Ok(())
    }

    fn ensure_init(&mut self) {
        if self.slots.len() != MAX_PROCESSES {
            let _ = self.try_init();
        }
    }
}

impl Deref for ProcessSlots {
    type Target = [Option<Process>];

    fn deref(&self) -> &Self::Target {
        &self.slots
    }
}

impl DerefMut for ProcessSlots {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.ensure_init();
        &mut self.slots
    }
}

impl Index<usize> for ProcessSlots {
    type Output = Option<Process>;

    fn index(&self, index: usize) -> &Self::Output {
        &self.slots[index]
    }
}

impl IndexMut<usize> for ProcessSlots {
    fn index_mut(&mut self, index: usize) -> &mut Self::Output {
        self.ensure_init();
        &mut self.slots[index]
    }
}

pub(super) struct ProcessTable {
    pub(super) slots: ProcessSlots,
    pub(super) current: usize,
    pub(super) next_pid: u64,
}

/// Immutable process identity and state for `/proc` snapshots.
///
/// The process table lock is released before this value reaches a caller, so
/// formatting or VMA collection never runs under `PROCESSES`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessInfo {
    /// Slot index in the process and VMA tables.
    pub slot: usize,
    pub pid: u64,
    pub ppid: u64,
    pub pgid: u64,
    pub sid: u64,
    pub state: TaskState,
}

impl ProcessTable {
    pub(super) const fn empty() -> Self {
        Self {
            slots: ProcessSlots::empty(),
            current: 0,
            next_pid: 2,
        }
    }

    #[cfg(test)]
    pub(super) fn new() -> Self {
        let mut table = Self::empty();
        let _ = table.slots.try_init();
        table
    }
}

pub(super) static PROCESSES: SpinLock<ProcessTable> = SpinLock::new(ProcessTable::empty());
pub(super) static INIT: Once = Once::new();
pub(super) static INIT_OK: AtomicBool = AtomicBool::new(false);

/// Per-process signal actions, indexed by process slot and `signal - 1`.
///
/// Keeping the table outside [`Process`] avoids growing every slot and lets
/// `fork` copy it without moving the FPU image. Lock order is
/// `PROCESSES -> SIG_ACTIONS`; nothing takes them in the opposite order.
pub(super) static SIG_ACTIONS: SpinLock<[[SigAction; SIGNAL_COUNT]; MAX_PROCESSES]> =
    SpinLock::new([[SigAction::DEFAULT; SIGNAL_COUNT]; MAX_PROCESSES]);

/// Side table of per-process I/O priorities (Linux `ioprio` words).
///
/// `Process` is copied by value in many tests outside this module, so the
/// priority lives in a bounded table keyed by PID like the nice-value table.
/// The default is zero (`IOPRIO_CLASS_NONE`, data 0); the syscall layer
/// validates class and level before storing. Fork inheritance is not wired
/// here yet (it belongs in `fork.rs`).
#[derive(Clone, Copy)]
struct IoprioEntry {
    pid: u64,
    value: u16,
}

const EMPTY_IOPRIO: IoprioEntry = IoprioEntry { pid: 0, value: 0 };
static IOPRIOS: SpinLock<[IoprioEntry; MAX_PROCESSES]> =
    SpinLock::new([EMPTY_IOPRIO; MAX_PROCESSES]);

impl ProcessInfo {
    /// Stored I/O priority word of `pid`, or `0` when none was set.
    pub fn ioprio_of(pid: u64) -> u16 {
        if pid == 0 {
            return 0;
        }
        IOPRIOS
            .lock()
            .iter()
            .find(|entry| entry.pid == pid)
            .map_or(0, |entry| entry.value)
    }

    /// Store the I/O priority word of `pid` in the bounded side table.
    ///
    /// Live PIDs are unique, so an entry is updated in place, a free slot is
    /// used next and a full table falls back to overwriting a hashed slot
    /// (which can only discard an entry of a PID that no longer has a slot).
    pub fn set_ioprio_of(pid: u64, value: u16) {
        if pid == 0 {
            return;
        }
        let mut entries = IOPRIOS.lock();
        if let Some(entry) = entries.iter_mut().find(|entry| entry.pid == pid) {
            entry.value = value;
            return;
        }
        if let Some(entry) = entries.iter_mut().find(|entry| entry.pid == 0) {
            *entry = IoprioEntry { pid, value };
            return;
        }
        drop(entries);
        let snapshot = process_snapshot();
        let mut entries = IOPRIOS.lock();
        if let Some(entry) = entries.iter_mut().find(|entry| entry.pid == pid) {
            entry.value = value;
            return;
        }
        if let Some(entry) = entries
            .iter_mut()
            .find(|entry| entry.pid != 0 && !snapshot.iter().flatten().any(|p| p.pid == entry.pid))
        {
            *entry = IoprioEntry { pid, value };
            return;
        }
        if let Some(entry) = entries.iter_mut().find(|entry| entry.pid == 0) {
            *entry = IoprioEntry { pid, value };
            return;
        }
        let index = usize::try_from(pid).unwrap_or(0) % MAX_PROCESSES;
        entries[index] = IoprioEntry { pid, value };
    }
}

/// Heap-backed kernel stacks, indexed by process slot.
///
/// Stacks are allocated lazily on first use and owned by the slot while it is
/// live: allocating every slot eagerly would reserve
/// `MAX_PROCESSES * KERNEL_STACK_SIZE` (256 MiB at 2048 slots) at boot even
/// when most slots stay empty. Reaped slots release their stack back to the heap so
/// a burst of short-lived children does not pin one 128 KiB stack per slot
/// used and fragment the arena. PID 1 also uses a heap stack; the passed
/// bootstrap stack is only a fallback.
static KERNEL_STACKS: SpinLock<[Option<alloc::boxed::Box<[u128]>>; MAX_PROCESSES]> =
    SpinLock::new([const { None }; MAX_PROCESSES]);

/// Create PID 1 and install the scheduling hooks.
///
/// Idempotent: the first successful call creates the table, later calls are
/// no-ops. Without a valid root, kernel stack or `brk` nothing is created. The
/// anonymous mmap region starts at [`USER_STACK_BOTTOM`]. Returns an error
/// when the table was never created.
pub fn init(root: Frame, bootstrap_stack: u64, brk: u64) -> KernelResult<()> {
    if root.start().get() == 0 || bootstrap_stack == 0 {
        return Err(KernelError::InvalidArgument);
    }
    if !(USER_BASE..=USER_STACK_BOTTOM).contains(&brk) {
        return Err(KernelError::InvalidArgument);
    }

    INIT.call_once(|| {
        // PID 1 no longer uses the 16 KiB bootstrap syscall stack:
        // `clone_address_space` is deep enough to overflow it and clobber the
        // GS area next to it. The slot stack is allocated lazily here; the
        // bootstrap stack remains the fallback if the allocation fails.
        let stack_top = kernel_stack_top(0).unwrap_or(bootstrap_stack);
        {
            let mut table = PROCESSES.lock();
            if table.slots.try_init().is_err() {
                return;
            }
            table.slots[0] = Some(Process {
                pid: 1,
                ppid: 0,
                pgid: 1,
                sid: 1,
                tgid: 1,
                group_leader: 0,
                is_thread: false,
                clear_child_tid: 0,
                state: TaskState::Running,
                stop_signal: 0,
                stop_reported: false,
                continue_pending: false,
                root,
                kstack_top: stack_top,
                user: InterruptFrame::zeroed(),
                fs_base: 0,
                fpu: fpu::default_state(),
                vruntime: 0,
                utime_ns: 0,
                stime_ns: 0,
                weight: NICE_0_LOAD,
                brk,
                mmap_base: USER_STACK_BOTTOM,
                cwd: Cwd::root(),
                fs_root: Cwd::root(),
                sig_blocked: 0,
                sig_pending: 0,
                in_sigsuspend: false,
                sigsuspend_old_mask: 0,
                altstack: AltStack::disabled(),
                umask: DEFAULT_UMASK,
                cred: Credentials::root(),
                limits: DEFAULT_RLIMITS,
                robust_list: RobustList::EMPTY,
                exit_status: 0,
            });
            table.current = 0;
            table.next_pid = 2;
        }
        super::vma::register_root(0, root);

        // PID 1 owns descriptor slot 0: stdin, stdout and stderr are the
        // serial console until a redirection replaces them.
        if crate::vfs::fd_init(0).is_err() {
            return;
        }

        tss::set_rsp0(stack_top);
        set_kernel_stack(stack_top);
        kernel_core::cpu::write_fs_base(0);
        kernel_core::arch::set_syscall_exit_hook(on_syscall_exit);
        // IRQ 32 preempts a ring-3 task even when it never issues a syscall.
        kernel_core::arch::x86_64::timer::set_timer_hook(on_timer);
        // A ring-3 page fault is delivered as SIGSEGV, never as a kernel halt.
        kernel_core::arch::x86_64::exceptions::set_page_fault_hook(on_page_fault);
        kernel_core::arch::x86_64::exceptions::set_user_exception_hook(
            super::sched::on_user_exception,
        );
        INIT_OK.store(true, Ordering::Release);
    });

    if INIT_OK.load(Ordering::Acquire) {
        Ok(())
    } else {
        Err(KernelError::InvalidArgument)
    }
}

/// Slot index of the running process in the process and descriptor tables.
///
/// Returns `None` before the process table exists or when the current slot has
/// no process. The process lock is released before the caller touches the
/// descriptor tables.
pub fn current_index() -> Option<usize> {
    if !INIT_OK.load(Ordering::Acquire) {
        return None;
    }
    let table = PROCESSES.lock();
    table
        .slots
        .get(table.current)
        .and_then(|slot| slot.as_ref())
        .map(|_| table.current)
}

/// PID (thread ID) of the running slot, or 1 before initialization.
pub fn current_pid() -> u64 {
    current_ids().0
}

/// Thread-group ID of the running slot, or 1 before initialization.
///
/// Every thread of a process returns the leader's PID here, so userspace can
/// distinguish `getpid` from `gettid`.
pub fn current_tgid() -> u64 {
    if !INIT_OK.load(Ordering::Acquire) {
        return 1;
    }
    let table = PROCESSES.lock();
    process_tgid(&table)
}

/// Parent PID of the running process, or 0 before initialization.
pub fn current_ppid() -> u64 {
    current_ids().1
}

/// Leader slot that owns the shared resources of the running slot.
///
/// Threads created with `CLONE_THREAD` point at the slot that owns the root,
/// VMA table, descriptors, signal actions, cwd and umask. The result is
/// validated against the live process table; a corrupted or stale leader falls
/// back to the running slot so the kernel never indexes outside the table.
pub fn current_resource_slot() -> Option<usize> {
    if !INIT_OK.load(Ordering::Acquire) {
        return None;
    }
    let table = PROCESSES.lock();
    resource_index(&table)
}

/// Root page-table frame of the running process.
///
/// Returns `None` before the process table is initialized or when the current
/// slot has no process.
pub fn current_root() -> Option<Frame> {
    if !INIT_OK.load(Ordering::Acquire) {
        return None;
    }
    let table = PROCESSES.lock();
    process_root(&table)
}

/// Replace the root page-table frame of the running process.
///
/// The root must be non-zero and page aligned. The caller activates it with
/// [`kernel_core::cpu::switch_address_space`]; this only updates the process
/// table entry.
pub fn set_current_root(root: Frame) -> KernelResult<()> {
    if !INIT_OK.load(Ordering::Acquire) {
        return Err(KernelError::WouldBlock);
    }
    let previous = {
        let mut table = PROCESSES.lock();
        let previous = process_root(&table).unwrap_or_default();
        set_root(&mut table, root)?;
        previous
    };
    if previous != root {
        super::mm::release_root_for_exec(previous);
    }
    Ok(())
}

/// User FS base (TLS pointer) of the running process, or 0 before init.
pub fn current_fs_base() -> u64 {
    if !INIT_OK.load(Ordering::Acquire) {
        return 0;
    }
    let table = PROCESSES.lock();
    process_fs_base(&table)
}

/// Replace the FS base of the running process and program `IA32_FS_BASE`.
///
/// The slot is updated first; the MSR write only happens once the process
/// table accepted the value. Returns `EAGAIN` (`WouldBlock`) before the table
/// exists.
pub fn set_current_fs_base(base: u64) -> KernelResult<()> {
    if !INIT_OK.load(Ordering::Acquire) {
        return Err(KernelError::WouldBlock);
    }
    {
        let mut table = PROCESSES.lock();
        set_fs_base(&mut table, base)?;
    }
    kernel_core::cpu::write_fs_base(base);
    Ok(())
}

/// Store the user `clear_child_tid` pointer of the running thread.
///
/// The pointer is per thread and is written on exit; `set_tid_address` returns
/// the calling thread's PID. Returns `EAGAIN` before the process table exists.
pub fn set_current_clear_child_tid(address: u64) -> KernelResult<u64> {
    if !INIT_OK.load(Ordering::Acquire) {
        return Err(KernelError::WouldBlock);
    }
    let mut table = PROCESSES.lock();
    let index = table.current;
    let process = table
        .slots
        .get_mut(index)
        .and_then(|slot| slot.as_mut())
        .ok_or(KernelError::WouldBlock)?;
    process.clear_child_tid = address;
    Ok(process.pid)
}

/// Program break of the running process, or [`USER_BASE`] before init.
pub fn current_brk() -> u64 {
    if !INIT_OK.load(Ordering::Acquire) {
        return USER_BASE;
    }
    let table = PROCESSES.lock();
    process_brk(&table)
}

/// Replace the program break of the running process.
///
/// The value must stay inside the user window; it does not need to be page
/// aligned because the break follows the Linux byte-granular contract. Returns
/// `EAGAIN` (`WouldBlock`) before the process table exists.
pub fn set_current_brk(brk: u64) -> KernelResult<()> {
    if !INIT_OK.load(Ordering::Acquire) {
        return Err(KernelError::WouldBlock);
    }
    let mut table = PROCESSES.lock();
    set_brk(&mut table, brk)
}

/// Lowest anonymous mmap address of the running process, or
/// [`USER_STACK_BOTTOM`] before init.
pub fn current_mmap_base() -> u64 {
    if !INIT_OK.load(Ordering::Acquire) {
        return USER_STACK_BOTTOM;
    }
    let table = PROCESSES.lock();
    process_mmap_base(&table)
}

/// Replace the lowest anonymous mmap address of the running process.
///
/// The base must be 4 KiB-aligned and inside the user window. Returns `EAGAIN`
/// (`WouldBlock`) before the process table exists.
pub fn set_current_mmap_base(base: u64) -> KernelResult<()> {
    if !INIT_OK.load(Ordering::Acquire) {
        return Err(KernelError::WouldBlock);
    }
    let mut table = PROCESSES.lock();
    set_mmap_base(&mut table, base)
}

/// Working directory of the running process, or `/` before init.
pub fn current_cwd() -> Cwd {
    if !INIT_OK.load(Ordering::Acquire) {
        return Cwd::root();
    }
    let table = PROCESSES.lock();
    process_cwd(&table)
}

/// Replace the working directory of the running process.
///
/// The path must be absolute and NUL-free; it is stored verbatim, so callers
/// resolve `.`/`..` first. Returns `EAGAIN` before the process table exists.
pub fn set_current_cwd(path: &str) -> KernelResult<()> {
    if !INIT_OK.load(Ordering::Acquire) {
        return Err(KernelError::WouldBlock);
    }
    let mut table = PROCESSES.lock();
    set_cwd(&mut table, path)
}

/// Logical filesystem root of the running process, or `/` before init.
pub fn current_fs_root() -> Cwd {
    if !INIT_OK.load(Ordering::Acquire) {
        return Cwd::root();
    }
    let table = PROCESSES.lock();
    process_fs_root(&table)
}

/// Replace the logical filesystem root of the running process.
///
/// The path must be absolute and NUL-free; callers resolve it and require a
/// directory first. The value is stored verbatim as a global VFS path and
/// inherited by fork. Returns `EAGAIN` before the process table exists.
pub fn set_current_fs_root(path: &str) -> KernelResult<()> {
    if !INIT_OK.load(Ordering::Acquire) {
        return Err(KernelError::WouldBlock);
    }
    let mut table = PROCESSES.lock();
    set_fs_root(&mut table, path)
}

/// File-creation mask of the running process, or [`DEFAULT_UMASK`] before init.
pub fn current_umask() -> u32 {
    if !INIT_OK.load(Ordering::Acquire) {
        return DEFAULT_UMASK;
    }
    let table = PROCESSES.lock();
    process_umask(&table)
}

/// Replace the file-creation mask and return the previous one.
///
/// Returns `EAGAIN` before the process table exists.
pub fn set_current_umask(mask: u32) -> KernelResult<u32> {
    if !INIT_OK.load(Ordering::Acquire) {
        return Err(KernelError::WouldBlock);
    }
    let mut table = PROCESSES.lock();
    update_umask(&mut table, mask)
}

/// Current limit for Linux `RLIMIT_*` resource `resource`.
///
/// Unknown resource numbers are `EINVAL`. Before the process table exists the
/// default limit is returned so early callers and unit tests observe a usable
/// value.
pub fn current_rlimit(resource: u64) -> KernelResult<Rlimit> {
    let index = usize::try_from(resource).map_err(|_| KernelError::Abi(Errno::EINVAL))?;
    if index >= RLIMIT_COUNT {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    if !INIT_OK.load(Ordering::Acquire) {
        return Ok(DEFAULT_RLIMITS[index]);
    }
    let table = PROCESSES.lock();
    Ok(resource_process(&table).map_or(DEFAULT_RLIMITS[index], |process| process.limits[index]))
}

/// Replace one resource limit of the current process (thread-group shared) and
/// return the previous value.
///
/// The new soft limit must not exceed the hard limit. Raising the hard limit
/// requires `CAP_SYS_RESOURCE`. Before the process table exists the request is
/// accepted as a no-op returning the default, matching the previous global
/// rlimit surface.
pub fn set_current_rlimit(resource: u64, limit: Rlimit) -> KernelResult<Rlimit> {
    let index = usize::try_from(resource).map_err(|_| KernelError::Abi(Errno::EINVAL))?;
    if index >= RLIMIT_COUNT {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    if limit.rlim_cur > limit.rlim_max {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    if !INIT_OK.load(Ordering::Acquire) {
        return Ok(DEFAULT_RLIMITS[index]);
    }
    let mut table = PROCESSES.lock();
    let Some(process) = resource_process_mut(&mut table) else {
        return Ok(DEFAULT_RLIMITS[index]);
    };
    let previous = process.limits[index];
    if limit.rlim_max > previous.rlim_max && !process.cred.has_cap_effective(CAP_SYS_RESOURCE) {
        return Err(KernelError::Abi(Errno::EPERM));
    }
    process.limits[index] = limit;
    Ok(previous)
}

/// Soft limit of `resource` for process slot `slot`.
///
/// Used by enforcement hooks outside the process module (`fd_insert`, mmap).
/// It merges the process-table copy with the per-PID table maintained by
/// `syscall::process` so a limit lowered through `prlimit64` is enforced.
pub(crate) fn rlimit_cur_for_slot(slot: usize, resource: usize) -> u64 {
    if resource >= RLIMIT_COUNT {
        return RLIM_INFINITY;
    }
    if !INIT_OK.load(Ordering::Acquire) {
        return DEFAULT_RLIMITS[resource].rlim_cur;
    }
    let table = PROCESSES.lock();
    rlimit_cur_for_table(&table, slot, resource)
}

/// Soft limit of `resource` for process slot `slot` using an already-locked
/// process table.
///
/// Completion paths run with `PROCESSES` held and must use this variant so
/// descriptor installation or address-space checks never re-lock the table.
pub(crate) fn rlimit_cur_for_table(table: &ProcessTable, slot: usize, resource: usize) -> u64 {
    if resource >= RLIMIT_COUNT {
        return RLIM_INFINITY;
    }
    if !INIT_OK.load(Ordering::Acquire) {
        return DEFAULT_RLIMITS[resource].rlim_cur;
    }
    let leader = resource_slot_for(table, slot);
    let (own, pid) = match table.slots.get(leader).and_then(|slot| slot.as_ref()) {
        Some(process) => (process.limits[resource].rlim_cur, Some(process.pid)),
        None => (DEFAULT_RLIMITS[resource].rlim_cur, None),
    };
    match pid {
        Some(pid) => crate::syscall::limit_of_pid_for_enforcement(pid, resource as u64)
            .map_or(own, |limit| own.min(limit.rlim_cur)),
        None => own,
    }
}

/// Read all resource limits for `pid` from the syscall-layer table.
///
/// Used when copying limits into a child on `fork`/`clone` so limits lowered
/// or raised through `prlimit64` survive process creation.
pub(super) fn external_limits_for_pid(pid: u64) -> [Rlimit; RLIMIT_COUNT] {
    let mut limits = DEFAULT_RLIMITS;
    for (index, slot) in limits.iter_mut().enumerate() {
        if let Some(limit) = crate::syscall::limit_of_pid_for_enforcement(pid, index as u64) {
            *slot = limit;
        }
    }
    limits
}

/// Combine two limit tables by taking the stricter soft and hard limits.
pub(super) fn merge_limits(
    left: &[Rlimit; RLIMIT_COUNT],
    right: &[Rlimit; RLIMIT_COUNT],
) -> [Rlimit; RLIMIT_COUNT] {
    let mut merged = DEFAULT_RLIMITS;
    for index in 0..RLIMIT_COUNT {
        merged[index] = Rlimit {
            rlim_cur: left[index].rlim_cur.min(right[index].rlim_cur),
            rlim_max: left[index].rlim_max.min(right[index].rlim_max),
        };
    }
    merged
}

fn current_ids() -> (u64, u64) {
    if !INIT_OK.load(Ordering::Acquire) {
        return (1, 0);
    }
    let table = PROCESSES.lock();
    process_ids(&table)
}

/// Slot that owns the shared resources of the running slot.
///
/// The group leader is accepted only while its slot is occupied. A stale
/// leader falls back to the running slot so a malformed table cannot make the
/// kernel index another process by accident.
pub(crate) fn resource_slot_for(table: &ProcessTable, slot: usize) -> usize {
    let Some(process) = table.slots.get(slot).and_then(|slot| slot.as_ref()) else {
        return slot;
    };
    let leader = process.group_leader;
    if table
        .slots
        .get(leader)
        .and_then(|slot| slot.as_ref())
        .is_some_and(|leader| leader.tgid == process.tgid)
    {
        leader
    } else {
        slot
    }
}

pub(super) fn resource_index(table: &ProcessTable) -> Option<usize> {
    let process = current_process(table)?;
    let leader = process.group_leader;
    if table
        .slots
        .get(leader)
        .and_then(|slot| slot.as_ref())
        .is_some_and(|leader| leader.tgid == process.tgid)
    {
        Some(leader)
    } else {
        Some(table.current)
    }
}

pub(super) fn resource_process(table: &ProcessTable) -> Option<&Process> {
    let index = resource_index(table)?;
    table.slots.get(index).and_then(|slot| slot.as_ref())
}

/// Root page table and resource slot of the running process.
pub(super) fn mapping_target() -> KernelResult<(Frame, usize)> {
    let table = PROCESSES.lock();
    let index = resource_index(&table).ok_or(KernelError::WouldBlock)?;
    let Some(process) = table.slots.get(index).and_then(|slot| slot.as_ref()) else {
        return Err(KernelError::WouldBlock);
    };
    Ok((process.root, index))
}

fn resource_process_mut(table: &mut ProcessTable) -> Option<&mut Process> {
    let index = resource_index(table)?;
    table.slots.get_mut(index).and_then(|slot| slot.as_mut())
}

pub(super) fn set_root(table: &mut ProcessTable, root: Frame) -> KernelResult<()> {
    let value = root.start().get();
    if value == 0 || !value.is_multiple_of(PAGE_SIZE as u64) {
        return Err(KernelError::InvalidArgument);
    }
    let index = resource_index(table).ok_or(KernelError::WouldBlock)?;
    let process = resource_process_mut(table).ok_or(KernelError::WouldBlock)?;
    process.root = root;
    super::vma::register_root(index, root);
    Ok(())
}

pub(super) fn process_fs_base(table: &ProcessTable) -> u64 {
    current_process(table).map_or(0, |process| process.fs_base)
}

pub(super) fn set_fs_base(table: &mut ProcessTable, base: u64) -> KernelResult<()> {
    let index = table.current;
    let process = table
        .slots
        .get_mut(index)
        .and_then(|slot| slot.as_mut())
        .ok_or(KernelError::WouldBlock)?;
    process.fs_base = base;
    Ok(())
}

pub(super) fn process_root(table: &ProcessTable) -> Option<Frame> {
    resource_process(table).map(|process| process.root)
}

pub(super) fn process_brk(table: &ProcessTable) -> u64 {
    resource_process(table).map_or(USER_BASE, |process| process.brk)
}

pub(super) fn set_brk(table: &mut ProcessTable, brk: u64) -> KernelResult<()> {
    if !(USER_BASE..=USER_STACK_BOTTOM).contains(&brk) {
        return Err(KernelError::InvalidArgument);
    }
    let process = resource_process_mut(table).ok_or(KernelError::WouldBlock)?;
    process.brk = brk;
    Ok(())
}

pub(super) fn process_mmap_base(table: &ProcessTable) -> u64 {
    resource_process(table).map_or(USER_STACK_BOTTOM, |process| process.mmap_base)
}

pub(super) fn set_mmap_base(table: &mut ProcessTable, base: u64) -> KernelResult<()> {
    if !base.is_multiple_of(PAGE_SIZE as u64) || !(USER_BASE..=USER_STACK_BOTTOM).contains(&base) {
        return Err(KernelError::InvalidArgument);
    }
    let process = resource_process_mut(table).ok_or(KernelError::WouldBlock)?;
    process.mmap_base = base;
    Ok(())
}

pub(super) fn process_cwd(table: &ProcessTable) -> Cwd {
    resource_process(table).map_or_else(Cwd::root, |process| process.cwd.clone())
}

pub(super) fn set_cwd(table: &mut ProcessTable, path: &str) -> KernelResult<()> {
    let process = resource_process_mut(table).ok_or(KernelError::WouldBlock)?;
    process.cwd.set(path)
}

pub(super) fn process_fs_root(table: &ProcessTable) -> Cwd {
    resource_process(table).map_or_else(Cwd::root, |process| process.fs_root.clone())
}

pub(super) fn set_fs_root(table: &mut ProcessTable, path: &str) -> KernelResult<()> {
    let process = resource_process_mut(table).ok_or(KernelError::WouldBlock)?;
    process.fs_root.set(path)
}

pub(super) fn process_umask(table: &ProcessTable) -> u32 {
    resource_process(table).map_or(DEFAULT_UMASK, |process| process.umask)
}

pub(super) fn update_umask(table: &mut ProcessTable, mask: u32) -> KernelResult<u32> {
    let process = resource_process_mut(table).ok_or(KernelError::WouldBlock)?;
    let previous = process.umask;
    process.umask = mask;
    Ok(previous)
}

pub(super) fn process_ids(table: &ProcessTable) -> (u64, u64) {
    current_process(table).map_or((1, 0), |process| (process.pid, process.ppid))
}

pub(super) fn process_tgid(table: &ProcessTable) -> u64 {
    current_process(table).map_or(1, |process| process.tgid)
}

/// Copy the live process table into a heap snapshot.
///
/// The snapshot keeps the same slot positions as the process table and is
/// allocated fallibly on the heap so a large table never places a multi-KiB
/// array on the kernel stack. The lock is held only for the copy. Procfs uses
/// the snapshot to format files and to resolve a PID to its descriptor and VMA
/// slots without keeping `PROCESSES` locked.
pub fn process_snapshot() -> Vec<Option<ProcessInfo>> {
    let table = PROCESSES.lock();
    let len = table.slots.len();
    let mut snapshot = Vec::new();
    if snapshot.try_reserve_exact(len).is_err() {
        return Vec::new();
    }
    snapshot.resize_with(len, || None);
    for (slot, entry) in table.slots.iter().enumerate() {
        if let Some(process) = entry {
            snapshot[slot] = Some(ProcessInfo {
                slot,
                pid: process.pid,
                ppid: process.ppid,
                pgid: process.pgid,
                sid: process.sid,
                state: process.state,
            });
        }
    }
    snapshot
}

/// Snapshot one process by PID.
pub fn process_info(pid: u64) -> Option<ProcessInfo> {
    process_snapshot()
        .into_iter()
        .flatten()
        .find(|process| process.pid == pid)
}

/// Logical filesystem root (`chroot`) of `pid`, or `None` when it does not
/// exist.
///
/// Used by procfs to answer `/proc/<pid>/root` for other processes.
pub fn fs_root_of(pid: u64) -> Option<Cwd> {
    let table = PROCESSES.lock();
    table
        .slots
        .iter()
        .flatten()
        .find(|process| process.pid == pid)
        .map(|process| process.fs_root.clone())
}

/// Current working directory of `pid`, or `None` when it does not exist.
///
/// Used by procfs to answer `/proc/<pid>/cwd` for other processes.
pub fn cwd_of(pid: u64) -> Option<Cwd> {
    let table = PROCESSES.lock();
    table
        .slots
        .iter()
        .flatten()
        .find(|process| process.pid == pid)
        .map(|process| process.cwd.clone())
}

/// Whether the real process table has been initialized.
pub fn process_table_ready() -> bool {
    INIT_OK.load(Ordering::Acquire)
}

/// User and system CPU nanoseconds accumulated by `pid`.
pub fn cpu_time_ns(pid: u64) -> Option<(u64, u64)> {
    let table = PROCESSES.lock();
    table
        .slots
        .iter()
        .flatten()
        .find(|process| process.pid == pid)
        .map(|process| (process.utime_ns, process.stime_ns))
}

/// Charge `nanos` of kernel execution time to the running process.
pub fn account_system_nanos(nanos: u64) {
    if nanos == 0 || !INIT_OK.load(Ordering::Acquire) {
        return;
    }
    let mut table = PROCESSES.lock();
    let current = table.current;
    if let Some(process) = table.slots.get_mut(current).and_then(|slot| slot.as_mut()) {
        process.stime_ns = process.stime_ns.saturating_add(nanos);
    }
}

pub(super) fn current_process(table: &ProcessTable) -> Option<&Process> {
    table
        .slots
        .get(table.current)
        .and_then(|slot| slot.as_ref())
}

pub(super) fn current_process_mut(table: &mut ProcessTable) -> Option<&mut Process> {
    table
        .slots
        .get_mut(table.current)
        .and_then(|slot| slot.as_mut())
}

/// Reserve the lowest free child slot, never slot 0 (PID 1).
///
/// A full table reports `NoMemory` (`ENOMEM`) instead of `WouldBlock`
/// (`EAGAIN`): `fork`/`clone` fail with `ENOMEM` when the fixed process table
/// has no free slot, and a reaped slot is returned by the next call.
pub(super) fn free_slot(slots: &[Option<Process>]) -> KernelResult<usize> {
    slots
        .iter()
        .enumerate()
        .skip(1)
        .find_map(|(index, slot)| slot.is_none().then_some(index))
        .ok_or(KernelError::NoMemory)
}

/// Allocate the private 128 KiB kernel stack of `slot` on first use.
///
/// Returns `None` when the slot is out of range or the heap cannot satisfy the
/// request; callers translate that into `NoMemory` instead of panicking.
pub(super) fn kernel_stack_top(slot: usize) -> Option<u64> {
    let mut stacks = KERNEL_STACKS.lock();
    let entry = stacks.get_mut(slot)?;
    if let Some(stack) = entry.as_ref() {
        return Some(stack.as_ptr() as u64 + KERNEL_STACK_SIZE as u64);
    }
    // `u128` gives the 16-byte alignment the syscall frame expects. Reserve
    // explicitly so an exhausted heap fails the fork rather than aborting.
    let mut stack: alloc::vec::Vec<u128> = alloc::vec::Vec::new();
    if stack.try_reserve_exact(KERNEL_STACK_SIZE / 16).is_err() {
        return None;
    }
    stack.resize(KERNEL_STACK_SIZE / 16, 0u128);
    let boxed = stack.into_boxed_slice();
    let top = boxed.as_ptr() as u64 + KERNEL_STACK_SIZE as u64;
    *entry = Some(boxed);
    Some(top)
}

/// Return the private kernel stack of `slot` to the heap.
///
/// Must only be called once the slot no longer runs on that stack (a reaped
/// child or a thread freed by another task). The currently running slot keeps
/// its stack cached until it is reaped or reused.
pub(super) fn release_kernel_stack(slot: usize) {
    let stack = KERNEL_STACKS.lock().get_mut(slot).and_then(Option::take);
    drop(stack);
}

/// Move the kernel stack allocation from one slot to another.
///
/// Used when an `execve` from a non-leader thread promotes the calling thread
/// into the group-leader slot; the caller keeps executing on its own kernel
/// stack, so that allocation must follow the slot.
pub(super) fn move_kernel_stack(from: usize, to: usize) {
    if from == to || from >= MAX_PROCESSES || to >= MAX_PROCESSES {
        return;
    }
    let mut stacks = KERNEL_STACKS.lock();
    let Some(stack) = stacks.get_mut(from).and_then(Option::take) else {
        return;
    };
    stacks[to] = Some(stack);
}
