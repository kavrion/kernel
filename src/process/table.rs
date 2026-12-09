//! Process table, per-process state and slot management.

use core::sync::atomic::{AtomicBool, Ordering};

use kernel_abi::Errno;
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

use super::robust::RobustList;
use super::sched::{on_page_fault, on_syscall_exit, on_timer};
use super::{CWD_MAX, DEFAULT_UMASK, KERNEL_STACK_SIZE, MAX_PROCESSES};

// Every process, PID 1 included, gets a heap-backed stack so the deep
// `clone_address_space` path never overruns a 16 KiB static stack.

/// Inline current working directory, always absolute and without a NUL.
///
/// The storage is fixed so `fork` and scheduling never allocate. `set` is the
/// only mutator and keeps the UTF-8 invariant because it copies a `&str`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cwd {
    bytes: [u8; CWD_MAX],
    len: usize,
}

impl Cwd {
    /// Root directory, the value used by PID 1 and before process init.
    pub const fn root() -> Self {
        let mut bytes = [0u8; CWD_MAX];
        bytes[0] = b'/';
        Self { bytes, len: 1 }
    }

    /// View the stored path.
    pub fn as_str(&self) -> &str {
        let len = self.len.min(CWD_MAX);
        // `set` only stores `&str` bytes, so invalid UTF-8 means a broken
        // invariant; report `/` instead of panicking.
        core::str::from_utf8(&self.bytes[..len]).unwrap_or("/")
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
        self.bytes = [0u8; CWD_MAX];
        self.bytes[..path.len()].copy_from_slice(path.as_bytes());
        self.len = path.len();
        Ok(())
    }
}

impl Default for Cwd {
    fn default() -> Self {
        Self::root()
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Process {
    pub(super) pid: u64,
    pub(super) ppid: u64,
    /// Process group ID; inherited by fork and preserved by exec.
    pub(super) pgid: u64,
    /// Session ID; a new session starts with `pgid == sid == pid`.
    pub(super) sid: u64,
    pub(super) state: TaskState,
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
    /// Scheduling weight; fixed at [`NICE_0_LOAD`] until a nice syscall exists.
    pub(super) weight: u32,
    /// Current program break (end of the brk heap).
    pub(super) brk: u64,
    /// Lowest address of the anonymous mmap region; grows downward.
    pub(super) mmap_base: u64,
    /// Current working directory, inherited by fork and preserved by exec.
    pub(super) cwd: Cwd,
    /// Blocked signal mask; delivery skips every set bit.
    pub(super) sig_blocked: u64,
    /// Pending signals; signal `n` is bit `n - 1`.
    pub(super) sig_pending: u64,
    /// The process is inside `rt_sigsuspend`; its old mask must be restored.
    pub(super) in_sigsuspend: bool,
    /// Mask saved by `rt_sigsuspend`, restored when the handler returns.
    pub(super) sigsuspend_old_mask: u64,
    /// File-creation mask.
    pub(super) umask: u32,
    /// Robust futex list saved by `set_robust_list` (stored, not processed).
    pub(super) robust_list: RobustList,
    pub(super) exit_status: i32,
}

pub(super) struct ProcessTable {
    pub(super) slots: [Option<Process>; MAX_PROCESSES],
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
    pub(super) const fn new() -> Self {
        Self {
            slots: [None; MAX_PROCESSES],
            current: 0,
            next_pid: 2,
        }
    }
}

pub(super) static PROCESSES: SpinLock<ProcessTable> = SpinLock::new(ProcessTable::new());
pub(super) static INIT: Once = Once::new();
pub(super) static INIT_OK: AtomicBool = AtomicBool::new(false);

/// Per-process signal actions, indexed by process slot and `signal - 1`.
///
/// Keeping the table outside [`Process`] avoids growing every slot and lets
/// `fork` copy it without moving the FPU image. Lock order is
/// `PROCESSES -> SIG_ACTIONS`; nothing takes them in the opposite order.
pub(super) static SIG_ACTIONS: SpinLock<[[SigAction; SIGNAL_COUNT]; MAX_PROCESSES]> =
    SpinLock::new([[SigAction::DEFAULT; SIGNAL_COUNT]; MAX_PROCESSES]);

/// Heap-backed kernel stack tops, indexed by process slot. PID 1 also uses a
/// heap stack; the passed bootstrap stack is only a fallback.
static STACK_TOPS: SpinLock<[u64; MAX_PROCESSES]> = SpinLock::new([0; MAX_PROCESSES]);
static STACKS_INIT: Once = Once::new();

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
        // Allocate every process stack before PID 1 is published. PID 1 no
        // longer uses the 16 KiB bootstrap syscall stack: `clone_address_space`
        // is deep enough to overflow it and clobber the GS area next to it.
        init_kernel_stacks();
        let stack_top = kernel_stack_top(0).unwrap_or(bootstrap_stack);
        {
            let mut table = PROCESSES.lock();
            table.slots[0] = Some(Process {
                pid: 1,
                ppid: 0,
                pgid: 1,
                sid: 1,
                state: TaskState::Running,
                root,
                kstack_top: stack_top,
                user: InterruptFrame::zeroed(),
                fs_base: 0,
                fpu: fpu::default_state(),
                vruntime: 0,
                weight: NICE_0_LOAD,
                brk,
                mmap_base: USER_STACK_BOTTOM,
                cwd: Cwd::root(),
                sig_blocked: 0,
                sig_pending: 0,
                in_sigsuspend: false,
                sigsuspend_old_mask: 0,
                umask: DEFAULT_UMASK,
                robust_list: RobustList::EMPTY,
                exit_status: 0,
            });
            table.current = 0;
            table.next_pid = 2;
        }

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

/// PID of the running process, or 1 before the table is initialized.
pub fn current_pid() -> u64 {
    current_ids().0
}

/// Parent PID of the running process, or 0 before initialization.
pub fn current_ppid() -> u64 {
    current_ids().1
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
    let mut table = PROCESSES.lock();
    set_root(&mut table, root)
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

fn current_ids() -> (u64, u64) {
    if !INIT_OK.load(Ordering::Acquire) {
        return (1, 0);
    }
    let table = PROCESSES.lock();
    process_ids(&table)
}

pub(super) fn set_root(table: &mut ProcessTable, root: Frame) -> KernelResult<()> {
    let value = root.start().get();
    if value == 0 || !value.is_multiple_of(PAGE_SIZE as u64) {
        return Err(KernelError::InvalidArgument);
    }
    let index = table.current;
    let process = table
        .slots
        .get_mut(index)
        .and_then(|slot| slot.as_mut())
        .ok_or(KernelError::WouldBlock)?;
    process.root = root;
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
    current_process(table).map(|process| process.root)
}

pub(super) fn process_brk(table: &ProcessTable) -> u64 {
    current_process(table).map_or(USER_BASE, |process| process.brk)
}

pub(super) fn set_brk(table: &mut ProcessTable, brk: u64) -> KernelResult<()> {
    if !(USER_BASE..=USER_STACK_BOTTOM).contains(&brk) {
        return Err(KernelError::InvalidArgument);
    }
    let index = table.current;
    let process = table
        .slots
        .get_mut(index)
        .and_then(|slot| slot.as_mut())
        .ok_or(KernelError::WouldBlock)?;
    process.brk = brk;
    Ok(())
}

pub(super) fn process_mmap_base(table: &ProcessTable) -> u64 {
    current_process(table).map_or(USER_STACK_BOTTOM, |process| process.mmap_base)
}

pub(super) fn set_mmap_base(table: &mut ProcessTable, base: u64) -> KernelResult<()> {
    if !base.is_multiple_of(PAGE_SIZE as u64) || !(USER_BASE..=USER_STACK_BOTTOM).contains(&base) {
        return Err(KernelError::InvalidArgument);
    }
    let index = table.current;
    let process = table
        .slots
        .get_mut(index)
        .and_then(|slot| slot.as_mut())
        .ok_or(KernelError::WouldBlock)?;
    process.mmap_base = base;
    Ok(())
}

pub(super) fn process_cwd(table: &ProcessTable) -> Cwd {
    current_process(table).map_or(Cwd::root(), |process| process.cwd)
}

pub(super) fn set_cwd(table: &mut ProcessTable, path: &str) -> KernelResult<()> {
    let index = table.current;
    let process = table
        .slots
        .get_mut(index)
        .and_then(|slot| slot.as_mut())
        .ok_or(KernelError::WouldBlock)?;
    process.cwd.set(path)
}

pub(super) fn process_umask(table: &ProcessTable) -> u32 {
    current_process(table).map_or(DEFAULT_UMASK, |process| process.umask)
}

pub(super) fn update_umask(table: &mut ProcessTable, mask: u32) -> KernelResult<u32> {
    let index = table.current;
    let process = table
        .slots
        .get_mut(index)
        .and_then(|slot| slot.as_mut())
        .ok_or(KernelError::WouldBlock)?;
    let previous = process.umask;
    process.umask = mask;
    Ok(previous)
}

pub(super) fn process_ids(table: &ProcessTable) -> (u64, u64) {
    current_process(table).map_or((1, 0), |process| (process.pid, process.ppid))
}

/// Copy the live process table into a fixed snapshot.
///
/// The lock is held only for the copy. Procfs uses the snapshot to format
/// files and to resolve a PID to its descriptor and VMA slots without keeping
/// `PROCESSES` locked.
pub fn process_snapshot() -> [Option<ProcessInfo>; MAX_PROCESSES] {
    let table = PROCESSES.lock();
    let mut snapshot = [None; MAX_PROCESSES];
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

pub(super) fn free_slot(slots: &[Option<Process>; MAX_PROCESSES]) -> Option<usize> {
    slots
        .iter()
        .enumerate()
        .skip(1)
        .find_map(|(index, slot)| slot.is_none().then_some(index))
}

fn init_kernel_stacks() {
    STACKS_INIT.call_once(|| {
        let mut tops = STACK_TOPS.lock();
        for top in tops.iter_mut() {
            // `u128` gives the 16-byte alignment the syscall frame expects.
            let stack: alloc::boxed::Box<[u128]> =
                alloc::vec![0u128; KERNEL_STACK_SIZE / 16].into_boxed_slice();
            *top = stack.as_ptr() as u64 + KERNEL_STACK_SIZE as u64;
            alloc::boxed::Box::leak(stack);
        }
    });
}

pub(super) fn kernel_stack_top(slot: usize) -> Option<u64> {
    if slot >= MAX_PROCESSES {
        return None;
    }
    init_kernel_stacks();
    let top = STACK_TOPS.lock()[slot];
    (top != 0).then_some(top)
}
