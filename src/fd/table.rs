//! Per-process descriptor tables, slot objects and lookup helpers.
//!
//! The table is a fixed array indexed by process slot. Objects are shared
//! through `Arc<SpinLock<FdObject>>` so `fork` and the `dup` family can refer to
//! the same open file or pipe end without copying it.

use alloc::boxed::Box;
use alloc::sync::Arc;

use kernel_abi::Errno;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::vfs::File;

use crate::process::MAX_PROCESSES;
use crate::pty::PtyEnd;

use super::epoll::EpollState;
use super::pipe::{PipeReadEnd, PipeWriteEnd};

/// Maximum number of descriptors per process.
pub const FD_MAX: usize = 64;

/// Object behind an open descriptor.
pub enum FdObject {
    /// The serial console, with the directions this descriptor may use.
    Console { read: bool, write: bool },
    /// An open VFS file (or character device) with its own offset.
    File(Box<dyn File>),
    /// Read end of an anonymous pipe.
    PipeRead(Arc<PipeReadEnd>),
    /// Write end of an anonymous pipe.
    PipeWrite(Arc<PipeWriteEnd>),
    /// An epoll instance shared by every duplicate of this descriptor.
    Epoll(Arc<EpollState>),
    /// Master end of a pseudo-terminal.
    PtyMaster(PtyEnd),
    /// Slave end of a pseudo-terminal.
    PtySlave(PtyEnd),
}

/// One descriptor table entry.
pub struct FdSlot {
    pub(super) object: Arc<SpinLock<FdObject>>,
    pub(super) cloexec: bool,
}

impl FdSlot {
    pub(super) fn console(read: bool, write: bool) -> Self {
        Self {
            object: Arc::new(SpinLock::new(FdObject::Console { read, write })),
            cloexec: false,
        }
    }
}

pub(super) struct FdTable {
    pub(super) slots: [Option<FdSlot>; FD_MAX],
}

impl FdTable {
    pub(super) const fn new() -> Self {
        Self {
            slots: [const { None }; FD_MAX],
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.slots.iter().all(Option::is_none)
    }
}

pub(super) static FD_TABLES: SpinLock<[FdTable; MAX_PROCESSES]> =
    SpinLock::new([const { FdTable::new() }; MAX_PROCESSES]);

/// Slot used by the slot-less wrappers when no process table exists.
///
/// Threads share the descriptor table of their group leader, so this resolves
/// through [`crate::process::current_resource_slot`] first. The host tests
/// exercise the wrappers after [`crate::vfs::init`] without creating PID 1, and
/// early console users run before `process::init`; those fall back to the
/// running slot and finally to slot 0.
pub(super) fn active_slot() -> usize {
    crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0)
}

pub(super) fn table_mut(
    tables: &mut [FdTable; MAX_PROCESSES],
    slot: usize,
) -> KernelResult<&mut FdTable> {
    tables.get_mut(slot).ok_or(KernelError::InvalidArgument)
}

pub(super) fn fd_index(fd: u64) -> KernelResult<usize> {
    let index = usize::try_from(fd).map_err(|_| KernelError::Abi(Errno::EBADF))?;
    if index >= FD_MAX {
        return Err(KernelError::Abi(Errno::EBADF));
    }
    Ok(index)
}

/// Clone the object behind `fd` and release the table lock.
pub(super) fn fd_object(slot: usize, fd: u64) -> KernelResult<Arc<SpinLock<FdObject>>> {
    let index = fd_index(fd)?;
    let tables = FD_TABLES.lock();
    let table = tables.get(slot).ok_or(KernelError::InvalidArgument)?;
    table
        .slots
        .get(index)
        .and_then(|entry| entry.as_ref())
        .map(|entry| Arc::clone(&entry.object))
        .ok_or(KernelError::Abi(Errno::EBADF))
}

/// Install `object` in the lowest free descriptor of `slot`.
pub(super) fn fd_insert(slot: usize, object: FdObject, cloexec: bool) -> KernelResult<u64> {
    let mut tables = FD_TABLES.lock();
    let table = table_mut(&mut tables, slot)?;
    let Some(index) = table.slots.iter().position(Option::is_none) else {
        drop(tables);
        return Err(KernelError::Abi(Errno::EMFILE));
    };
    table.slots[index] = Some(FdSlot {
        object: Arc::new(SpinLock::new(object)),
        cloexec,
    });
    Ok(index as u64)
}
