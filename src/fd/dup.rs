//! `dup`/`dup2`/`dup3` descriptor duplication.

use alloc::sync::Arc;

use kernel_abi::Errno;
use kernel_core::{KernelError, KernelResult};

use super::table::{FD_MAX, FD_TABLES, FdSlot, fd_index, table_mut, table_ref};

/// Duplicate `old` into the lowest free descriptor at or above `min`.
///
/// The new descriptor shares the file object (and therefore its offset) but
/// is not close-on-exec. `EINVAL` when `min` is out of range, `EBADF` when
/// `old` is closed and `EMFILE` when no descriptor at or above `min` is free.
pub fn fd_dup(slot: usize, old: u64, min: u64) -> KernelResult<u64> {
    fd_dup_min(slot, old, min, false)
}

pub(super) fn fd_dup_min(slot: usize, old: u64, min: u64, cloexec: bool) -> KernelResult<u64> {
    let min = usize::try_from(min).map_err(|_| KernelError::InvalidArgument)?;
    if min >= FD_MAX {
        return Err(KernelError::InvalidArgument);
    }
    let nofile = crate::process::rlimit_cur_for_slot(slot, 7);
    let cap = usize::try_from(nofile.min(FD_MAX as u64)).unwrap_or(0);
    if min >= cap {
        return Err(KernelError::InvalidArgument);
    }
    let old_index = fd_index(old)?;
    let mut tables = FD_TABLES.lock();
    let table = table_mut(&mut tables, slot)?;
    let Some(source) = table.slots[old_index].as_ref() else {
        return Err(KernelError::Abi(Errno::EBADF));
    };
    let object = Arc::clone(&source.object);
    let Some(index) = table
        .slots
        .iter()
        .take(cap)
        .enumerate()
        .skip(min)
        .find_map(|(index, entry)| entry.is_none().then_some(index))
    else {
        return Err(KernelError::Abi(Errno::EMFILE));
    };
    table.slots[index] = Some(FdSlot {
        object,
        cloexec,
        token: super::table::next_slot_token(),
    });
    Ok(index as u64)
}

/// Duplicate `source_fd` from `source_slot` into the lowest free descriptor of
/// `destination_slot`.
///
/// The destination slot references the same `Arc<SpinLock<FdObject>>`, so both
/// descriptors share the open file description: cursor, status flags, socket
/// state, pipe ends and `flock` owner. `cloexec` is stored only on the new slot.
/// The lookup and insertion happen under one `FD_TABLES` guard without taking
/// the per-object lock, though cross-slot delivery now uses `fd_install_shared` directly without
/// holding any lock across process slots. Invalid slots are `InvalidArgument`,
/// a closed source is `EBADF` and a full destination is `EMFILE`.
pub fn fd_dup_from(
    source_slot: usize,
    source_fd: u64,
    destination_slot: usize,
    cloexec: bool,
) -> KernelResult<u64> {
    let source_index = fd_index(source_fd)?;
    let nofile = crate::process::rlimit_cur_for_slot(destination_slot, 7);
    let cap = usize::try_from(nofile.min(FD_MAX as u64)).unwrap_or(0);
    let mut tables = FD_TABLES.lock();
    let object = {
        let source = table_ref(&tables, source_slot)?;
        source
            .and_then(|table| table.slots.get(source_index))
            .and_then(|entry| entry.as_ref())
            .map(|entry| Arc::clone(&entry.object))
            .ok_or(KernelError::Abi(Errno::EBADF))?
    };
    let destination = table_mut(&mut tables, destination_slot)?;
    let Some(index) = destination.slots.iter().take(cap).position(Option::is_none) else {
        return Err(KernelError::Abi(Errno::EMFILE));
    };
    destination.slots[index] = Some(FdSlot {
        object,
        cloexec,
        token: super::table::next_slot_token(),
    });
    Ok(index as u64)
}

/// `dup2`: make `new` refer to the same object as `old`.
///
/// `old == new` on an open descriptor is a successful no-op. The destination
/// is closed first, `old` must be open and `new` must be in `0..FD_MAX`.
pub fn fd_dup2(slot: usize, old: u64, new: u64) -> KernelResult<u64> {
    fd_dup_to(slot, old, new, false, false)
}

/// `dup3`: like [`fd_dup2`] but rejects `old == new` and records close-on-exec.
pub fn fd_dup3(slot: usize, old: u64, new: u64, cloexec: bool) -> KernelResult<u64> {
    fd_dup_to(slot, old, new, cloexec, true)
}

fn fd_dup_to(
    slot: usize,
    old: u64,
    new: u64,
    cloexec: bool,
    reject_same: bool,
) -> KernelResult<u64> {
    let old_index = fd_index(old)?;
    let new_index = fd_index(new)?;
    let removed = {
        let mut tables = FD_TABLES.lock();
        let table = table_mut(&mut tables, slot)?;
        let Some(source) = table.slots[old_index].as_ref() else {
            return Err(KernelError::Abi(Errno::EBADF));
        };
        if old_index == new_index {
            return if reject_same {
                Err(KernelError::InvalidArgument)
            } else {
                Ok(new)
            };
        }
        let object = Arc::clone(&source.object);
        table.slots[new_index].replace(FdSlot {
            object,
            cloexec,
            token: super::table::next_slot_token(),
        })
    };
    // Replacing the destination may drop the last pipe end reference.
    drop(removed);
    Ok(new)
}
