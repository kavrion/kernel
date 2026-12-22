//! Signal-related syscalls.

use kernel_abi::Errno;
use kernel_abi::signal::{SI_TKILL, SIGRTMAX, sig};
use kernel_abi::structs::Timespec;
use kernel_core::arch::monotonic_nanos;

use super::decode_pid;
use super::user::{
    read_user, read_user_u64, user_slice, user_slice_mut, write_user, write_user_u64,
};
use super::{KERNEL_SIGSET_SIZE, SIGACTION_SIZE};

/// `siginfo_t` size on x86_64.
const SIGINFO_SIZE: usize = 128;

fn read_le_i32(bytes: &[u8], offset: usize) -> i32 {
    i32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn read_le_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ])
}

/// Validate a `sigqueue` signal number and read the `siginfo_t` payload.
fn read_queued_signal(signal: u64, info_ptr: u64) -> Result<(u64, i32, u64), Errno> {
    let signal = match i32::try_from(signal) {
        Ok(value) if (1..=SIGRTMAX).contains(&value) => value as u64,
        _ => return Err(Errno::EINVAL),
    };
    let bytes = user_slice(info_ptr, SIGINFO_SIZE).ok_or(Errno::EFAULT)?;
    if read_le_i32(bytes, 0) != signal as i32 {
        return Err(Errno::EINVAL);
    }
    let code = read_le_i32(bytes, 8);
    if code >= 0 || code == SI_TKILL {
        return Err(Errno::EPERM);
    }
    Ok((signal, code, read_le_u64(bytes, 24)))
}

fn record_queued_siginfo(target_pid: u64, signal: u64, code: i32, value: u64) -> Option<usize> {
    let target = crate::process::process_info(target_pid)?;
    let sender_pid = u32::try_from(crate::process::current_pid()).unwrap_or(u32::MAX);
    let sender_uid = crate::process::current_uid().unwrap_or_default();
    crate::fd::store_queued_siginfo(
        target.slot,
        signal,
        crate::fd::QueuedSiginfo {
            code,
            pid: sender_pid,
            uid: sender_uid,
            value,
        },
    );
    Some(target.slot)
}

/// Refresh signalfd caches and wake poll/epoll waiters of a signal target.
pub(super) fn wake_signal_waiters(pid: i64, signal: u64) {
    if signal != 0
        && pid > 0
        && let Some(target) = crate::process::process_info(pid as u64)
    {
        crate::fd::notify_signalfd_signal(target.slot, signal);
    }
    crate::process::wake_poll_waiters();
}

/// Send `signal` with a user `siginfo_t` payload to process `pid`.
pub(super) fn queue_signal_info_to_pid(pid: i64, signal: u64, info_ptr: u64) -> i64 {
    let (signal, code, value) = match read_queued_signal(signal, info_ptr) {
        Ok(payload) => payload,
        Err(errno) => return errno.as_i64(),
    };
    if pid <= 0 {
        return Errno::ESRCH.as_i64();
    }
    match crate::process::send_signal(pid, signal) {
        Ok(()) => {
            if let Some(slot) = record_queued_siginfo(pid as u64, signal, code, value) {
                crate::fd::notify_signalfd_signal(slot, signal);
            }
            crate::process::wake_poll_waiters();
            0
        }
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `rt_sigqueueinfo(pid, sig, info)`: queue a signal with a `siginfo_t`.
pub(super) fn sys_rt_sigqueueinfo(pid: u64, signal: u64, info: u64) -> i64 {
    queue_signal_info_to_pid(decode_pid(pid), signal, info)
}

/// `rt_tgsigqueueinfo(tgid, tid, sig, info)`: queue a signal to one thread.
pub(super) fn sys_rt_tgsigqueueinfo(tgid: u64, tid: u64, signal: u64, info: u64) -> i64 {
    let (signal, code, value) = match read_queued_signal(signal, info) {
        Ok(payload) => payload,
        Err(errno) => return errno.as_i64(),
    };
    let tgid = decode_pid(tgid);
    let tid = decode_pid(tid);
    if tgid <= 0 || tid <= 0 {
        return Errno::ESRCH.as_i64();
    }
    match crate::process::tgkill(tgid, tid, signal) {
        Ok(()) => {
            if let Some(slot) = record_queued_siginfo(tid as u64, signal, code, value) {
                crate::fd::notify_signalfd_signal(slot, signal);
            }
            crate::process::wake_poll_waiters();
            0
        }
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `signalfd4(fd, mask, sizemask, flags)`: create or update a signalfd.
///
/// `sizemask` must be the 8-byte kernel `sigset_t`; `flags` may only contain
/// `SFD_CLOEXEC` and `SFD_NONBLOCK`. `fd == -1` installs a new descriptor,
/// while an existing signalfd replaces its mask and ignores the flags.
pub(super) fn sys_signalfd4(fd: u64, mask_ptr: u64, sizemask: u64, flags: u64) -> i64 {
    if sizemask != KERNEL_SIGSET_SIZE {
        return Errno::EINVAL.as_i64();
    }
    let allowed = crate::fd::SFD_CLOEXEC | crate::fd::SFD_NONBLOCK;
    if flags & !allowed != 0 {
        return Errno::EINVAL.as_i64();
    }
    let mask = match read_user_u64(mask_ptr) {
        Ok(mask) => mask,
        Err(errno) => return errno.as_i64(),
    };
    let slot = crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0);
    let fd = fd as u32 as i32;
    if fd == -1 {
        return match crate::fd::fd_signalfd(slot, mask, flags) {
            Ok(fd) => match i64::try_from(fd) {
                Ok(fd) => fd,
                Err(_) => Errno::EOVERFLOW.as_i64(),
            },
            Err(error) => error.as_errno().as_i64(),
        };
    }
    if fd < 0 {
        return Errno::EBADF.as_i64();
    }
    let fd = fd as u64;
    match crate::fd::fd_signalfd_update(slot, fd, mask) {
        Ok(()) => i64::try_from(fd).unwrap_or(Errno::EOVERFLOW.as_i64()),
        Err(error) => error.as_errno().as_i64(),
    }
}

/// Read the kernel `struct sigaction` at `ptr` (32 bytes).
///
/// Layout: handler at 0, flags at 8, restorer at 16 and mask at 24. Every field
/// is read with [`read_user_u64`], so a null or out-of-window pointer (or one
/// that crosses the window end) yields `EFAULT`.
fn read_sigaction(ptr: u64) -> Result<crate::signals::SigAction, Errno> {
    let flags = ptr.checked_add(8).ok_or(Errno::EFAULT)?;
    let restorer = ptr.checked_add(16).ok_or(Errno::EFAULT)?;
    let mask = ptr.checked_add(24).ok_or(Errno::EFAULT)?;
    Ok(crate::signals::SigAction {
        handler: read_user_u64(ptr)?,
        flags: read_user_u64(flags)?,
        restorer: read_user_u64(restorer)?,
        mask: read_user_u64(mask)?,
    })
}

/// `rt_sigaction(sig, act, oldact, sigsetsize)`.
///
/// Every signal in `1..=64` stores the 32-byte kernel `struct sigaction`
/// (`handler`@0, `flags`@8, `restorer`@16, `mask`@24) and writes the previous
/// action to `oldact`. `SIGKILL` and `SIGSTOP` cannot be captured: a handler
/// above `SIG_IGN` is `EINVAL`. A wrong `sigsetsize` is `EINVAL`, bad pointers
/// are `EFAULT` and a missing process table is `EAGAIN`.
pub(super) fn sys_rt_sigaction(sig: u64, act: u64, oldact: u64, sigsetsize: u64) -> i64 {
    if sig == 0 || sig > SIGRTMAX as u64 || sigsetsize != KERNEL_SIGSET_SIZE {
        return Errno::EINVAL.as_i64();
    }
    let new_action = if act != 0 {
        match read_sigaction(act) {
            Ok(action) => Some(action),
            Err(errno) => return errno.as_i64(),
        }
    } else {
        None
    };
    if let Some(action) = new_action
        && matches!(sig, crate::signals::SIGKILL | crate::signals::SIGSTOP)
        && action.handler > crate::signals::SIG_IGN
    {
        return Errno::EINVAL.as_i64();
    }
    if oldact != 0 && user_slice_mut(oldact, SIGACTION_SIZE).is_none() {
        return Errno::EFAULT.as_i64();
    }
    let previous = crate::process::signal_action(sig);
    if let Some(action) = new_action
        && let Err(error) = crate::process::set_signal_action(sig, action)
    {
        return error.as_errno().as_i64();
    }
    if oldact != 0 {
        return write_user(oldact, previous);
    }
    0
}

/// `rt_sigprocmask(how, set, oldset, sigsetsize)`: update the blocked mask.
///
/// `how` is 0 (block), 1 (unblock) or 2 (set). `set` and `oldset` are 8-byte
/// `sigset_t` values. `SIGKILL` can never be blocked: its bit is cleared before
/// the mask is stored.
pub(super) fn sys_rt_sigprocmask(how: u64, set_ptr: u64, oldset: u64, sigsetsize: u64) -> i64 {
    if sigsetsize != KERNEL_SIGSET_SIZE {
        return Errno::EINVAL.as_i64();
    }
    let how = match how {
        value
            if value == sig::BLOCK as u64
                || value == sig::UNBLOCK as u64
                || value == sig::SETMASK as u64 =>
        {
            value as u32
        }
        _ => return Errno::EINVAL.as_i64(),
    };

    let old = crate::process::current_sig_blocked();
    if set_ptr != 0 {
        let set = match read_user_u64(set_ptr) {
            Ok(set) => set,
            Err(errno) => return errno.as_i64(),
        };
        let mask = match crate::process::signal_mask_after(old, set, how) {
            Ok(mask) => mask,
            Err(error) => return error.as_errno().as_i64(),
        };
        if let Err(error) = crate::process::set_current_sig_blocked(mask) {
            return error.as_errno().as_i64();
        }
    }
    if oldset != 0 {
        return write_user_u64(oldset, old);
    }
    0
}

/// `rt_sigpending(set)`: report the pending-and-unblocked signal mask.
pub(super) fn sys_rt_sigpending(ptr: u64) -> i64 {
    write_user_u64(ptr, crate::process::current_sig_pending())
}

/// `sizeof(stack_t)` on x86_64 (`sp`, `flags`, padding, `size`).
const STACK_T_SIZE: usize = 24;
/// Minimum alternate signal stack size accepted on x86_64 (glibc default).
const MINSIGSTKSZ: u64 = 2048;
/// `SS_ONSTACK`: the process is currently executing on its alternate stack.
const SS_ONSTACK: u32 = 1;

fn encode_stack_t(stack: &crate::process::AltStack) -> [u8; STACK_T_SIZE] {
    let mut bytes = [0u8; STACK_T_SIZE];
    bytes[0..8].copy_from_slice(&stack.sp.to_le_bytes());
    bytes[8..12].copy_from_slice(&(stack.flags as i32).to_le_bytes());
    bytes[16..24].copy_from_slice(&stack.size.to_le_bytes());
    bytes
}

/// `sigaltstack(ss, old_ss)`: store or query the per-process alternate stack.
///
/// `ss` is a 24-byte `stack_t` (`ss_sp` at 0, `ss_flags` at 8, `ss_size` at
/// 16). `ss_flags` may be 0 (enabled, `ss_size >= MINSIGSTKSZ`) or
/// `SS_DISABLE` (disabled with zero sp/size). `old_ss`, when non-null, receives
/// the previous state before `ss` is applied. Signal delivery switches to the
/// alternate stack when `SA_ONSTACK` is set and the stack is enabled.
pub(super) fn sys_sigaltstack(ss_ptr: u64, old_ss_ptr: u64) -> i64 {
    let previous = match crate::process::current_altstack() {
        Ok(stack) => stack,
        Err(error) => return error.as_errno().as_i64(),
    };
    if old_ss_ptr != 0 && user_slice_mut(old_ss_ptr, STACK_T_SIZE).is_none() {
        return Errno::EFAULT.as_i64();
    }
    let new_stack = if ss_ptr == 0 {
        None
    } else {
        let Some(bytes) = user_slice(ss_ptr, STACK_T_SIZE) else {
            return Errno::EFAULT.as_i64();
        };
        let sp = read_le_u64(bytes, 0);
        let flags = read_le_i32(bytes, 8) as u32;
        let size = read_le_u64(bytes, 16);
        if flags & !(SS_ONSTACK | crate::process::ALTSTACK_SS_DISABLE) != 0
            || flags & SS_ONSTACK != 0
        {
            return Errno::EINVAL.as_i64();
        }
        if flags & crate::process::ALTSTACK_SS_DISABLE != 0 {
            Some(crate::process::AltStack::disabled())
        } else {
            if size < MINSIGSTKSZ {
                return Errno::ENOMEM.as_i64();
            }
            if sp == 0 || sp.checked_add(size).is_none() {
                return Errno::EINVAL.as_i64();
            }
            Some(crate::process::AltStack { sp, size, flags: 0 })
        }
    };
    if old_ss_ptr != 0 {
        let encoded = encode_stack_t(&previous);
        let Some(buffer) = user_slice_mut(old_ss_ptr, STACK_T_SIZE) else {
            return Errno::EFAULT.as_i64();
        };
        buffer.copy_from_slice(&encoded);
    }
    if let Some(stack) = new_stack
        && let Err(error) = crate::process::set_current_altstack(stack)
    {
        return error.as_errno().as_i64();
    }
    0
}

/// `rt_sigtimedwait(set, info, timeout, sigsetsize)`.
///
/// Consumes the lowest pending signal selected by the 8-byte `sigset_t` without
/// running its handler, writes an optional 128-byte `siginfo_t`, and returns
/// the signal number. With no pending selection the process blocks in
/// `Pending::SignalWait`; an optional `timespec` is a relative timeout mapped
/// to an absolute monotonic deadline (`EAGAIN` on expiry) and a deliverable
/// signal outside the set interrupts with `EINTR`. A zero timeout returns
/// `EAGAIN` when the set only becomes pending later.
pub(super) fn sys_rt_sigtimedwait(
    set_ptr: u64,
    info_ptr: u64,
    timeout_ptr: u64,
    sigsetsize: u64,
) -> i64 {
    if sigsetsize != KERNEL_SIGSET_SIZE {
        return Errno::EINVAL.as_i64();
    }
    let mask = match read_user_u64(set_ptr) {
        Ok(mask) => mask,
        Err(errno) => return errno.as_i64(),
    };
    if info_ptr != 0 && user_slice_mut(info_ptr, SIGINFO_SIZE).is_none() {
        return Errno::EFAULT.as_i64();
    }
    let deadline_ns = if timeout_ptr == 0 {
        None
    } else {
        let timespec = match read_user::<Timespec>(timeout_ptr) {
            Ok(timespec) => timespec,
            Err(errno) => return errno.as_i64(),
        };
        let duration = match super::time::timespec_to_nanos(timespec) {
            Ok(duration) => duration,
            Err(errno) => return errno.as_i64(),
        };
        Some(monotonic_nanos().saturating_add(duration))
    };
    match crate::process::begin_sigtimedwait(mask, info_ptr, deadline_ns) {
        Ok(crate::process::SigTimedWaitOutcome::Signal { slot, signal }) => {
            let queued = crate::fd::take_queued_siginfo(slot, signal);
            if info_ptr != 0 {
                let bytes = crate::process::signal_wait_siginfo(signal, queued);
                let Some(buffer) = user_slice_mut(info_ptr, SIGINFO_SIZE) else {
                    return Errno::EFAULT.as_i64();
                };
                buffer.copy_from_slice(&bytes);
            }
            signal as i64
        }
        Ok(crate::process::SigTimedWaitOutcome::Interrupted) => Errno::EINTR.as_i64(),
        Ok(crate::process::SigTimedWaitOutcome::TimedOut) => Errno::EAGAIN.as_i64(),
        Ok(crate::process::SigTimedWaitOutcome::Blocked) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `rt_sigsuspend(mask, sigsetsize)`: block until a signal is delivered.
///
/// The mask atomically replaces the blocked set and the old set is remembered
/// for `rt_sigreturn`. If a deliverable signal is already pending the call
/// returns 0 without blocking and the syscall exit hook builds the signal
/// frame; otherwise the process becomes `Blocked` and the hook saves its frame
/// until `kill`/`tgkill` or a child exit wakes it. The result is always 0.
pub(super) fn sys_rt_sigsuspend(mask: u64, sigsetsize: u64) -> i64 {
    if sigsetsize != KERNEL_SIGSET_SIZE {
        return Errno::EINVAL.as_i64();
    }
    let new_mask = if mask == 0 {
        0
    } else {
        match read_user_u64(mask) {
            Ok(value) => value,
            Err(errno) => return errno.as_i64(),
        }
    };
    match crate::process::begin_sigsuspend(new_mask) {
        Ok(_) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `rt_sigreturn()`: restore the context saved by [`crate::signals::deliver`].
///
/// The current frame is rebuilt from the user stack and the saved mask is
/// restored on the process. Returns the interrupted syscall result (`rax`) so
/// the dispatcher stores it in the rebuilt frame; a missing frame or a bad
/// magic is `EFAULT`.
pub(super) fn sys_rt_sigreturn() -> i64 {
    let Some(frame) = kernel_core::arch::x86_64::syscall::current_frame() else {
        return Errno::EFAULT.as_i64();
    };
    match crate::signals::sigreturn(frame) {
        Some((result, mask)) => {
            let _ = crate::process::set_current_sig_blocked(mask);
            super::time::complete_interrupted_sleep();
            result
        }
        None => Errno::EFAULT.as_i64(),
    }
}

/// `kill(pid, sig)`: queue `sig` for a PID or process group.
///
/// `sig == 0` only checks existence. `pid > 0` names a process, `pid == 0` the
/// caller's process group and `pid < 0` the group `-pid`; no match is `ESRCH`.
/// Signals in `1..=64` become pending, and a blocked destination that does not
/// block the signal becomes runnable.
pub(super) fn sys_kill(pid: u64, signal: u64) -> i64 {
    let signal = match i32::try_from(signal) {
        Ok(signal) if (0..=SIGRTMAX).contains(&signal) => signal as u64,
        _ => return Errno::EINVAL.as_i64(),
    };
    match crate::process::send_signal(decode_pid(pid), signal) {
        Ok(()) => {
            if signal != 0 {
                wake_signal_waiters(decode_pid(pid), signal);
            }
            0
        }
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `tgkill(tgid, tid, sig)`: deliver to one thread of a thread group.
///
/// There are no real threads, so `tgid` and `tid` must be the same existing
/// PID; otherwise the call is `ESRCH`.
pub(super) fn sys_tgkill(tgid: u64, tid: u64, signal: u64) -> i64 {
    let signal = match i32::try_from(signal) {
        Ok(signal) if (0..=SIGRTMAX).contains(&signal) => signal as u64,
        _ => return Errno::EINVAL.as_i64(),
    };
    match crate::process::tgkill(decode_pid(tgid), decode_pid(tid), signal) {
        Ok(()) => {
            if signal != 0 {
                wake_signal_waiters(decode_pid(tid), signal);
            }
            0
        }
        Err(error) => error.as_errno().as_i64(),
    }
}
