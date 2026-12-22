//! Seccomp classic BPF filters and `no_new_privs` per process slot.
//!
//! Filters are stored per slot as a stack of classic BPF programs. `fork` and
//! `clone` inherit the caller's filter stack and `execve` preserves it; the
//! syscall dispatcher evaluates every filter before running a handler and
//! combines the resulting actions by Linux precedence.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use kernel_abi::Errno;
use kernel_abi::seccomp::{
    AUDIT_ARCH_X86_64, BPF_MAXINSNS, SECCOMP_RET_ACTION_FULL, SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO,
    SECCOMP_RET_KILL_PROCESS, SECCOMP_RET_KILL_THREAD, SECCOMP_RET_LOG, SECCOMP_RET_TRAP,
    SeccompData, SockFilter,
};
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use super::MAX_PROCESSES;

/// Combined seccomp verdict for one syscall.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SeccompResult {
    Allow,
    Log,
    Errno(u16),
    Trap,
    KillThread,
    KillProcess,
}

impl SeccompResult {
    fn precedence(self) -> u8 {
        match self {
            Self::KillProcess => 0,
            Self::KillThread => 1,
            Self::Trap => 2,
            Self::Errno(_) => 3,
            Self::Log => 4,
            Self::Allow => 5,
        }
    }
}

/// Complete seccomp state of one process slot.
struct SeccompSlot {
    no_new_privs: bool,
    filters: Vec<Arc<[SockFilter]>>,
}

impl SeccompSlot {
    fn new(no_new_privs: bool) -> Self {
        Self {
            no_new_privs,
            filters: Vec::new(),
        }
    }
}

static SECCOMP: SpinLock<[Option<SeccompSlot>; MAX_PROCESSES]> =
    SpinLock::new([const { None }; MAX_PROCESSES]);
/// Fast path: cleared until at least one filter is installed.
static FILTERS_ACTIVE: AtomicBool = AtomicBool::new(false);

fn current_slot() -> usize {
    crate::process::current_slot_lenient()
}

/// Decode a raw `SECCOMP_RET_*` word into an action.
///
/// Unknown or unsupported action bases fail closed with `KILL_PROCESS`.
pub(crate) fn decode_action(raw: u32) -> SeccompResult {
    let base = raw & SECCOMP_RET_ACTION_FULL;
    match base {
        SECCOMP_RET_KILL_PROCESS => SeccompResult::KillProcess,
        SECCOMP_RET_KILL_THREAD => SeccompResult::KillThread,
        SECCOMP_RET_TRAP => SeccompResult::Trap,
        SECCOMP_RET_ERRNO => SeccompResult::Errno((raw & 0xffff) as u16),
        SECCOMP_RET_LOG => SeccompResult::Log,
        SECCOMP_RET_ALLOW => SeccompResult::Allow,
        _ => SeccompResult::KillProcess,
    }
}

fn valid_return_action(raw: u32) -> bool {
    matches!(
        raw & SECCOMP_RET_ACTION_FULL,
        SECCOMP_RET_KILL_PROCESS
            | SECCOMP_RET_KILL_THREAD
            | SECCOMP_RET_TRAP
            | SECCOMP_RET_ERRNO
            | SECCOMP_RET_LOG
            | SECCOMP_RET_ALLOW
    )
}

const BPF_LD: u16 = 0x00;
const BPF_LDX: u16 = 0x01;
const BPF_ST: u16 = 0x02;
const BPF_STX: u16 = 0x03;
const BPF_ALU: u16 = 0x04;
const BPF_JMP: u16 = 0x05;
const BPF_RET: u16 = 0x06;
const BPF_MISC: u16 = 0x07;

/// Validate a classic BPF seccomp program.
///
/// Enforces the 4096-instruction limit, the allowed opcode set, aligned
/// `seccomp_data` loads within its 64 bytes, forward-only jump targets inside
/// the program, scratch-memory bounds, division by a zero immediate and a
/// final `RET` instruction.
pub(crate) fn verify_filter(filter: &[SockFilter]) -> KernelResult<()> {
    if filter.is_empty() || filter.len() > BPF_MAXINSNS {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let len = filter.len();
    for (pc, insn) in filter.iter().enumerate() {
        if insn.code > 0xff {
            return Err(KernelError::Abi(Errno::EINVAL));
        }
        let class = insn.code & 0x07;
        match class {
            BPF_LD => match insn.code {
                0x00 | 0x80 => {}
                0x20 => {
                    if insn.k >= 64 || insn.k % 4 != 0 {
                        return Err(KernelError::Abi(Errno::EINVAL));
                    }
                }
                0x60 => {
                    if insn.k >= 16 {
                        return Err(KernelError::Abi(Errno::EINVAL));
                    }
                }
                _ => return Err(KernelError::Abi(Errno::EINVAL)),
            },
            BPF_LDX => match insn.code {
                0x01 | 0x81 => {}
                0x61 => {
                    if insn.k >= 16 {
                        return Err(KernelError::Abi(Errno::EINVAL));
                    }
                }
                _ => return Err(KernelError::Abi(Errno::EINVAL)),
            },
            BPF_ST | BPF_STX => {
                if insn.code != class || insn.k >= 16 {
                    return Err(KernelError::Abi(Errno::EINVAL));
                }
            }
            BPF_ALU => {
                if insn.code & !0xf8 != 0x04 {
                    return Err(KernelError::Abi(Errno::EINVAL));
                }
                let op = insn.code & 0xf0;
                if !matches!(
                    op,
                    0x00 | 0x10 | 0x20 | 0x30 | 0x40 | 0x50 | 0x60 | 0x70 | 0x80 | 0x90 | 0xa0
                ) {
                    return Err(KernelError::Abi(Errno::EINVAL));
                }
                if (op == 0x30 || op == 0x90) && insn.code & 0x08 == 0 && insn.k == 0 {
                    return Err(KernelError::Abi(Errno::EINVAL));
                }
            }
            BPF_JMP => match insn.code {
                0x05 => {
                    let target = pc
                        .checked_add(1)
                        .and_then(|next| next.checked_add(insn.k as usize))
                        .ok_or(KernelError::Abi(Errno::EINVAL))?;
                    if target >= len {
                        return Err(KernelError::Abi(Errno::EINVAL));
                    }
                }
                0x15 | 0x25 | 0x35 | 0x45 | 0x1d | 0x2d | 0x3d | 0x4d => {
                    let taken = pc
                        .checked_add(1)
                        .and_then(|next| next.checked_add(usize::from(insn.jt)))
                        .ok_or(KernelError::Abi(Errno::EINVAL))?;
                    let fallthrough = pc
                        .checked_add(1)
                        .and_then(|next| next.checked_add(usize::from(insn.jf)))
                        .ok_or(KernelError::Abi(Errno::EINVAL))?;
                    if taken >= len || fallthrough >= len {
                        return Err(KernelError::Abi(Errno::EINVAL));
                    }
                }
                _ => return Err(KernelError::Abi(Errno::EINVAL)),
            },
            BPF_RET => match insn.code {
                0x06 => {
                    if !valid_return_action(insn.k) {
                        return Err(KernelError::Abi(Errno::EINVAL));
                    }
                }
                0x16 => {}
                _ => return Err(KernelError::Abi(Errno::EINVAL)),
            },
            BPF_MISC => {
                if !matches!(insn.code, 0x07 | 0x87) {
                    return Err(KernelError::Abi(Errno::EINVAL));
                }
            }
            _ => return Err(KernelError::Abi(Errno::EINVAL)),
        }
    }
    if filter[len - 1].code & 0x07 != BPF_RET {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    Ok(())
}

fn load_word(data: &SeccompData, offset: u32) -> u32 {
    match offset {
        0 => data.nr as u32,
        4 => data.arch,
        8 => data.instruction_pointer as u32,
        12 => (data.instruction_pointer >> 32) as u32,
        16..=60 => {
            let index = ((offset - 16) / 8) as usize;
            let arg = data.args[index];
            if (offset - 16) % 8 == 4 {
                (arg >> 32) as u32
            } else {
                arg as u32
            }
        }
        _ => 0,
    }
}

/// Evaluate one verified classic BPF program against `data`.
pub(crate) fn run_program(filter: &[SockFilter], data: &SeccompData) -> SeccompResult {
    let mut a = 0u32;
    let mut x = 0u32;
    let mut memory = [0u32; 16];
    let mut pc = 0usize;
    let mut steps = 0usize;
    while pc < filter.len() {
        steps += 1;
        if steps > filter.len() + 1 {
            return SeccompResult::KillProcess;
        }
        let insn = filter[pc];
        let class = insn.code & 0x07;
        let mut next = pc + 1;
        match class {
            BPF_LD => match insn.code {
                0x00 => a = insn.k,
                0x20 => a = load_word(data, insn.k),
                0x60 => a = memory[(insn.k & 15) as usize],
                0x80 => a = 64,
                _ => return SeccompResult::KillProcess,
            },
            BPF_LDX => match insn.code {
                0x01 => x = insn.k,
                0x61 => x = memory[(insn.k & 15) as usize],
                0x81 => x = 64,
                _ => return SeccompResult::KillProcess,
            },
            BPF_ST => memory[(insn.k & 15) as usize] = a,
            BPF_STX => memory[(insn.k & 15) as usize] = x,
            BPF_ALU => {
                let source = if insn.code & 0x08 != 0 { x } else { insn.k };
                match insn.code & 0xf0 {
                    0x00 => a = a.wrapping_add(source),
                    0x10 => a = a.wrapping_sub(source),
                    0x20 => a = a.wrapping_mul(source),
                    0x30 => {
                        if source == 0 {
                            return SeccompResult::KillProcess;
                        }
                        a /= source;
                    }
                    0x40 => a |= source,
                    0x50 => a &= source,
                    0x60 => {
                        a = if source >= 32 { 0 } else { a << source };
                    }
                    0x70 => {
                        a = if source >= 32 { 0 } else { a >> source };
                    }
                    0x80 => a = a.wrapping_neg(),
                    0x90 => {
                        if source == 0 {
                            return SeccompResult::KillProcess;
                        }
                        a %= source;
                    }
                    0xa0 => a ^= source,
                    _ => return SeccompResult::KillProcess,
                }
            }
            BPF_JMP => match insn.code {
                0x05 => {
                    next = pc.saturating_add(1).saturating_add(insn.k as usize);
                }
                0x15 | 0x1d | 0x25 | 0x2d | 0x35 | 0x3d | 0x45 | 0x4d => {
                    let rhs = if insn.code & 0x08 != 0 { x } else { insn.k };
                    let taken = match insn.code & 0xf0 {
                        0x10 => a == rhs,
                        0x20 => a > rhs,
                        0x30 => a >= rhs,
                        0x40 => (a & rhs) != 0,
                        _ => false,
                    };
                    let offset = if taken { insn.jt } else { insn.jf };
                    next = pc.saturating_add(1).saturating_add(usize::from(offset));
                }
                _ => return SeccompResult::KillProcess,
            },
            BPF_RET => match insn.code {
                0x06 => return decode_action(insn.k),
                0x16 => return decode_action(a),
                _ => return SeccompResult::KillProcess,
            },
            BPF_MISC => match insn.code {
                0x07 => x = a,
                0x87 => a = x,
                _ => return SeccompResult::KillProcess,
            },
            _ => return SeccompResult::KillProcess,
        }
        pc = next;
    }
    SeccompResult::KillProcess
}

/// Evaluate every filter of the calling slot for one syscall.
pub(crate) fn evaluate_syscall(nr: i32, args: [u64; 6], instruction_pointer: u64) -> SeccompResult {
    if !FILTERS_ACTIVE.load(Ordering::Acquire) {
        return SeccompResult::Allow;
    }
    let slot = current_slot();
    let guard = SECCOMP.lock();
    let Some(state) = guard.get(slot).and_then(|state| state.as_ref()) else {
        return SeccompResult::Allow;
    };
    if state.filters.is_empty() {
        return SeccompResult::Allow;
    }
    let data = SeccompData {
        nr,
        arch: AUDIT_ARCH_X86_64,
        instruction_pointer,
        args,
    };
    let mut best = SeccompResult::Allow;
    let mut best_rank = best.precedence();
    for program in state.filters.iter().rev() {
        let result = run_program(program, &data);
        let rank = result.precedence();
        if rank < best_rank {
            best = result;
            best_rank = rank;
        }
    }
    best
}

/// Return whether the calling slot has `no_new_privs` set.
pub(crate) fn no_new_privs() -> bool {
    let slot = current_slot();
    SECCOMP
        .lock()
        .get(slot)
        .and_then(|entry| entry.as_ref())
        .is_some_and(|state| state.no_new_privs)
}

/// Set the irreversible `no_new_privs` flag on the calling slot.
pub(crate) fn set_no_new_privs() -> KernelResult<()> {
    let slot = current_slot();
    let mut guard = SECCOMP.lock();
    let entry = guard.get_mut(slot).ok_or(KernelError::InvalidArgument)?;
    match entry {
        Some(state) => state.no_new_privs = true,
        None => *entry = Some(SeccompSlot::new(true)),
    }
    Ok(())
}

/// Install a verified filter program, optionally across the thread group.
pub(crate) fn install_filter(filter: Vec<SockFilter>, tsync: bool) -> KernelResult<()> {
    let program: Arc<[SockFilter]> = Arc::from(filter);
    let slots = if tsync {
        crate::process::current_tgid_slots()?
    } else {
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(1)
            .map_err(|_| KernelError::NoMemory)?;
        slots.push(current_slot());
        slots
    };
    let mut guard = SECCOMP.lock();
    for slot in &slots {
        let entry = guard.get_mut(*slot).ok_or(KernelError::InvalidArgument)?;
        let state = entry.get_or_insert_with(|| SeccompSlot::new(false));
        state.filters.push(Arc::clone(&program));
    }
    FILTERS_ACTIVE.store(true, Ordering::Release);
    Ok(())
}

/// Install the Linux `SECCOMP_SET_MODE_STRICT` filter: only `read`, `write`,
/// `rt_sigreturn` and `_exit` are allowed; everything else kills the thread.
pub(crate) fn install_strict_filter() -> KernelResult<()> {
    let mut filter = Vec::new();
    filter
        .try_reserve_exact(7)
        .map_err(|_| KernelError::NoMemory)?;
    filter.push(SockFilter {
        code: 0x20,
        jt: 0,
        jf: 0,
        k: 0,
    });
    let allowed = [0u32, 1, 15, 60];
    for (index, nr) in allowed.iter().enumerate() {
        filter.push(SockFilter {
            code: 0x15,
            jt: (allowed.len() - index) as u8,
            jf: 0,
            k: *nr,
        });
    }
    filter.push(SockFilter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_KILL_THREAD,
    });
    filter.push(SockFilter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });
    verify_filter(&filter)?;
    install_filter(filter, false)
}

/// Inherit the caller's seccomp state into `child_slot`.
pub(crate) fn inherit(parent_slot: usize, child_slot: usize) {
    if child_slot >= MAX_PROCESSES {
        return;
    }
    let state = SECCOMP
        .lock()
        .get(parent_slot)
        .and_then(|entry| entry.as_ref())
        .cloned();
    if let Some(entry) = SECCOMP.lock().get_mut(child_slot) {
        *entry = state;
    }
}

/// Apply a lethal or trapping seccomp verdict to the calling task.
///
/// `SECCOMP_RET_KILL_THREAD` and `SECCOMP_RET_KILL_PROCESS` terminate the
/// target slots immediately through the process exit machinery instead of
/// relying on a deliverable `SIGSYS`. `SECCOMP_RET_TRAP` forces `SIGSYS`
/// pending on the calling thread with its block mask cleared; an ignored
/// `SIGSYS` is treated as lethal so the verdict can never be swallowed.
pub(crate) fn queue_sigsys_current(action: SeccompResult) {
    match action {
        SeccompResult::KillThread => terminate_current(false),
        SeccompResult::KillProcess => terminate_current(true),
        SeccompResult::Trap => force_sigsys_trap(),
        _ => {}
    }
}

fn force_sigsys_trap() {
    use crate::signals::{Disposition, SIGSYS};
    use kernel_core::task::TaskState;

    let mut table = super::table::PROCESSES.lock();
    let current = table.current;
    let bit = crate::signals::signal_bit(SIGSYS);
    let ignored = super::signal::action_for_slot(current, SIGSYS);
    if crate::signals::disposition(ignored, SIGSYS) == Disposition::Ignore {
        super::exit::terminate_slot(&mut table, current, SIGSYS, false);
        return;
    }
    let Some(process) = table.slots.get_mut(current).and_then(|slot| slot.as_mut()) else {
        return;
    };
    process.sig_pending |= bit;
    process.sig_blocked &= !bit;
    if process.state == TaskState::Blocked {
        process.state = TaskState::Runnable;
    }
}

fn terminate_current(kill_group: bool) {
    use crate::signals::SIGSYS;

    let mut table = super::table::PROCESSES.lock();
    let current = table.current;
    if !kill_group {
        super::exit::terminate_slot(&mut table, current, SIGSYS, false);
        return;
    }
    let Some(tgid) = table
        .slots
        .get(current)
        .and_then(|slot| slot.as_ref())
        .map(|process| process.tgid)
    else {
        return;
    };
    let mut targets = alloc::vec::Vec::new();
    for (index, slot) in table.slots.iter().enumerate() {
        if slot.as_ref().is_some_and(|process| process.tgid == tgid) {
            targets.push(index);
        }
    }
    for index in targets {
        super::exit::terminate_slot(&mut table, index, SIGSYS, false);
    }
}

/// Drop the seccomp state of a freed slot.
pub(crate) fn reset(slot: usize) {
    if slot >= MAX_PROCESSES {
        return;
    }
    if let Some(entry) = SECCOMP.lock().get_mut(slot) {
        *entry = None;
    }
}

/// Reset all seccomp state (host test cleanup).
#[cfg(test)]
pub(crate) fn reset_all() {
    let mut guard = SECCOMP.lock();
    for entry in guard.iter_mut() {
        *entry = None;
    }
    FILTERS_ACTIVE.store(false, Ordering::Release);
}

// SeccompSlot needs Clone for inheritance.
impl Clone for SeccompSlot {
    fn clone(&self) -> Self {
        Self {
            no_new_privs: self.no_new_privs,
            filters: self.filters.clone(),
        }
    }
}

#[cfg(test)]
mod tests;
