//! Process groups and sessions.

use core::sync::atomic::Ordering;

use kernel_abi::Errno;
use kernel_core::{KernelError, KernelResult};

use super::table::{
    INIT_OK, PROCESSES, Process, ProcessTable, current_process, current_process_mut,
};

/// Process group ID of the running process, or 1 before initialization.
pub fn current_pgid() -> u64 {
    if !INIT_OK.load(Ordering::Acquire) {
        return 1;
    }
    let table = PROCESSES.lock();
    current_process(&table).map_or(1, |process| process.pgid)
}

/// Session ID of the running process, or 1 before initialization.
pub fn current_sid() -> u64 {
    if !INIT_OK.load(Ordering::Acquire) {
        return 1;
    }
    let table = PROCESSES.lock();
    current_process(&table).map_or(1, |process| process.sid)
}

/// `getpgid(pid)` / `getpgrp()`: process group of `pid`, or of the caller when
/// `pid` is zero.
///
/// A negative PID, an unknown PID or a missing process table reports `ESRCH`.
pub fn pgid_of(pid: i64) -> KernelResult<u64> {
    pgid_like(pid, |process| process.pgid)
}

/// `getsid(pid)`: session of `pid`, or of the caller when `pid` is zero.
///
/// A negative PID, an unknown PID or a missing process table reports `ESRCH`.
pub fn sid_of(pid: i64) -> KernelResult<u64> {
    pgid_like(pid, |process| process.sid)
}

pub(super) fn pgid_like(pid: i64, field: fn(&Process) -> u64) -> KernelResult<u64> {
    if !INIT_OK.load(Ordering::Acquire) {
        return if pid == 0 || pid == 1 {
            Ok(1)
        } else {
            Err(KernelError::Abi(Errno::ESRCH))
        };
    }
    let table = PROCESSES.lock();
    pgid_from_table(&table, pid, field)
}

pub(super) fn pgid_from_table(
    table: &ProcessTable,
    pid: i64,
    field: fn(&Process) -> u64,
) -> KernelResult<u64> {
    let target = if pid == 0 {
        current_process(table).ok_or(KernelError::WouldBlock)?.pid
    } else if pid < 0 {
        return Err(KernelError::Abi(Errno::ESRCH));
    } else {
        pid as u64
    };
    table
        .slots
        .iter()
        .flatten()
        .find(|process| process.pid == target)
        .map_or(Err(KernelError::Abi(Errno::ESRCH)), |process| {
            Ok(field(process))
        })
}

/// `setpgid(pid, pgid)`: move the caller or one of its children to a group.
///
/// `pid == 0` means the caller and `pgid == 0` means "use the target PID".
/// The target must be the caller or a direct child in the same session, and it
/// cannot be a session leader. A new group is only accepted for the target
/// itself; other groups must already exist in the session. Unlike Linux, a
/// child that has already executed `execve` may still be moved.
pub fn setpgid(pid: i64, pgid: i64) -> KernelResult<()> {
    if !INIT_OK.load(Ordering::Acquire) {
        return Err(KernelError::WouldBlock);
    }
    let mut table = PROCESSES.lock();
    setpgid_in(&mut table, pid, pgid)
}

pub(super) fn setpgid_in(table: &mut ProcessTable, pid: i64, pgid: i64) -> KernelResult<()> {
    let current = current_process(table).ok_or(KernelError::WouldBlock)?;
    if current.is_thread {
        return Err(KernelError::Abi(Errno::EPERM));
    }
    let current_pid = current.pid;
    let current_sid = current.sid;
    let target_pid = if pid == 0 {
        current_pid
    } else if pid < 0 {
        return Err(KernelError::Abi(Errno::ESRCH));
    } else {
        pid as u64
    };
    if pgid < 0 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let target_index = table
        .slots
        .iter()
        .position(|slot| {
            slot.as_ref()
                .is_some_and(|process| process.pid == target_pid)
        })
        .ok_or(KernelError::Abi(Errno::ESRCH))?;
    let target = table.slots[target_index]
        .as_ref()
        .ok_or(KernelError::Abi(Errno::ESRCH))?;
    if target.is_thread {
        return Err(KernelError::Abi(Errno::EPERM));
    }
    if target_pid != current_pid && target.ppid != current_pid {
        return Err(KernelError::Abi(Errno::EPERM));
    }
    if target.sid != current_sid || target.pid == target.sid {
        return Err(KernelError::Abi(Errno::EPERM));
    }
    let new_pgid = if pgid == 0 { target_pid } else { pgid as u64 };
    if new_pgid != target_pid
        && !table
            .slots
            .iter()
            .flatten()
            .any(|process| process.pgid == new_pgid && process.sid == target.sid)
    {
        return Err(KernelError::Abi(Errno::EPERM));
    }
    if let Some(target) = table.slots[target_index].as_mut() {
        target.pgid = new_pgid;
    }
    Ok(())
}

/// `setsid()`: start a new session whose process group is the caller.
///
/// Fails with `EPERM` when the caller already leads a process group
/// (`pgid == pid`). Returns the new session ID, equal to the PID.
pub fn setsid() -> KernelResult<u64> {
    if !INIT_OK.load(Ordering::Acquire) {
        return Err(KernelError::WouldBlock);
    }
    let mut table = PROCESSES.lock();
    setsid_in(&mut table)
}

pub(super) fn setsid_in(table: &mut ProcessTable) -> KernelResult<u64> {
    let slot = table.current;
    let process = current_process_mut(table).ok_or(KernelError::WouldBlock)?;
    if process.is_thread || process.pgid == process.pid {
        return Err(KernelError::Abi(Errno::EPERM));
    }
    process.pgid = process.pid;
    process.sid = process.pid;
    let pid = process.pid;
    // A new session starts without a controlling terminal.
    super::tty::clear_slot(slot);
    Ok(pid)
}
