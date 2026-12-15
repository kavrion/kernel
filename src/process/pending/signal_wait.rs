//! `rt_sigtimedwait` completion and x86_64 `siginfo_t` serialization.

use kernel_abi::Errno;
use kernel_abi::signal::SI_USER;
use kernel_core::arch::monotonic_nanos;
use kernel_core::arch::x86_64::exceptions::InterruptFrame;
use kernel_core::arch::x86_64::syscall::set_frame_result;
use kernel_core::mem::Frame;
use kernel_core::task::TaskState;

use crate::fd::QueuedSiginfo;
use crate::process::SIGINFO_SIZE;
use crate::process::signal::{pending_deliverable, take_pending_signal_in};
use crate::process::table::ProcessTable;

use super::PendingOutcome;

/// Build the 128-byte x86_64 `siginfo_t` for a consumed pending signal.
///
/// Layout: `si_signo` at 0, `si_errno` at 4, `si_code` at 8 and the `_kill`/
/// `_rt` union at 16 (`si_pid`, `si_uid`, `si_value`). Signals queued through
/// `rt_sigqueueinfo` keep their code/pid/uid/value; plain `kill`/`tgkill`
/// report `SI_USER` with zero sender fields because the pending bitmap does
/// not retain the sender.
pub(crate) fn signal_wait_siginfo(
    signal: u64,
    queued: Option<QueuedSiginfo>,
) -> [u8; SIGINFO_SIZE] {
    let mut bytes = [0u8; SIGINFO_SIZE];
    let signal = i32::try_from(signal).unwrap_or(0);
    bytes[0..4].copy_from_slice(&signal.to_le_bytes());
    match queued {
        Some(info) => {
            bytes[8..12].copy_from_slice(&info.code.to_le_bytes());
            bytes[16..20].copy_from_slice(&info.pid.to_le_bytes());
            bytes[20..24].copy_from_slice(&info.uid.to_le_bytes());
            bytes[24..32].copy_from_slice(&info.value.to_le_bytes());
        }
        None => {
            bytes[8..12].copy_from_slice(&SI_USER.to_le_bytes());
        }
    }
    bytes
}

/// Finish a woken `rt_sigtimedwait` in the target address space.
///
/// Precedence matches Linux and the other pending paths: a selected pending
/// signal is consumed and returned even if another signal is pending; an
/// unblocked deliverable signal outside the set interrupts with `-EINTR`; an
/// expired timeout returns `-EAGAIN`; otherwise a spurious wake re-blocks.
pub(crate) fn complete_signal_wait(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut InterruptFrame,
    mask: u64,
    info_ptr: u64,
    deadline_ns: Option<u64>,
) -> PendingOutcome {
    if let Some(signal) = take_pending_signal_in(table, slot, mask) {
        let queued = crate::fd::take_queued_siginfo(slot, signal);
        let result = if info_ptr == 0 {
            Ok(())
        } else {
            let root = table
                .slots
                .get(slot)
                .and_then(|slot| slot.as_ref())
                .map_or(Frame::default(), |process| process.root);
            let bytes = signal_wait_siginfo(signal, queued);
            match crate::syscall::user_slice_mut_for(root, info_ptr, SIGINFO_SIZE) {
                Some(buffer) => {
                    buffer.copy_from_slice(&bytes);
                    Ok(())
                }
                None => Err(()),
            }
        };
        let value = match result {
            Ok(()) => signal as i64,
            Err(()) => Errno::EFAULT.as_i64(),
        };
        set_frame_result(frame, value);
        set_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    if pending_deliverable(table, slot) {
        set_frame_result(frame, Errno::EINTR.as_i64());
        set_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    if deadline_ns.is_some_and(|deadline| monotonic_nanos() >= deadline) {
        set_frame_result(frame, Errno::EAGAIN.as_i64());
        set_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    set_state(table, slot, TaskState::Blocked);
    PendingOutcome::Blocked
}

fn set_state(table: &mut ProcessTable, slot: usize, state: TaskState) {
    if let Some(process) = table.slots.get_mut(slot).and_then(|slot| slot.as_mut()) {
        process.state = state;
    }
}
