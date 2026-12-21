//! Descriptor operations and the slot-less wrappers used by the syscalls.
//!
//! Split by responsibility:
//! - [`open`] contains `fd_open`, `fd_dir_path` and the `flock` target helpers;
//! - [`file`] contains memfd allocation, truncation, fallocate and seals;
//! - [`io`] contains read/write/pread/pwrite/lseek and the page-cache path;
//! - [`meta`] contains getdents, fstat, flags, readiness and filesystem class.

mod file;
mod io;
mod meta;
mod open;

pub use file::{fd_add_seals, fd_fallocate, fd_get_seals, fd_memfd_alloc, fd_truncate};
pub use io::{LARGE_READ_BYPASS, fd_lseek, fd_pread, fd_pwrite, fd_read, fd_write};
pub(crate) use meta::is_devfs_console_file;
pub use meta::{
    FdFsClass, fd_access, fd_console_readable, fd_fs_class, fd_get_cloexec, fd_getdents,
    fd_getdents_classic, fd_inode, fd_is_console, fd_is_nonblock, fd_is_tty, fd_pipe_read,
    fd_pipe_write, fd_pty_nonblock, fd_set_cloexec, fd_set_status_flags, fd_stat, fd_status_flags,
};
pub use open::{fd_dir_path, fd_flock_target, fd_flock_unlock, fd_open, fd_recorded_path};
pub(crate) use open::parse_proc_fd_path;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_abi::flags::OpenFlags;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::vfs::InodeRef;

use crate::net::{IcmpKind, IcmpSocket, NetSocket, TcpSocket, UdpSocket, UnixSocket};
use crate::pty::{self, PtyEnd, PtyPath};

use super::pipe::Pipe;
use super::table::{FD_TABLES, FdObject, FdSlot, FdTable, fd_index, fd_insert, table_mut};

/// Initialize the descriptor table of process `slot`.
pub fn fd_init(slot: usize) -> KernelResult<()> {
    super::signalfd::clear_queued_siginfo(slot);
    let removed = {
        let mut tables = FD_TABLES.lock();
        let table = table_mut(&mut tables, slot)?;
        let mut removed = Vec::new();
        for entry in &mut table.slots {
            if let Some(slot) = entry.take() {
                removed.push(slot);
            }
        }
        table.slots[0] = Some(FdSlot::console(true, false));
        table.slots[1] = Some(FdSlot::console(false, true));
        table.slots[2] = Some(FdSlot::console(false, true));
        removed
    };
    drop(removed);
    Ok(())
}

/// Clone the parent descriptor table into an empty child table.
pub fn fd_copy(parent: usize, child: usize) -> KernelResult<()> {
    super::signalfd::clear_queued_siginfo(child);
    let mut tables = FD_TABLES.lock();
    if parent >= crate::process::MAX_PROCESSES || parent == child {
        return Err(KernelError::InvalidArgument);
    }
    if tables.get(parent).is_none() || tables.get(child).is_none() {
        return Err(KernelError::InvalidArgument);
    }
    if let Some(existing) = tables[child].as_ref()
        && !existing.is_empty()
    {
        return Err(KernelError::Busy);
    }
    let (left, right) = tables.split_at_mut(parent.max(child));
    let (parent_entry, child_entry) = if parent < child {
        (&left[parent], &mut right[0])
    } else {
        (&right[0], &mut left[child])
    };
    let mut child_table = FdTable::new();
    if let Some(parent_table) = parent_entry.as_deref() {
        for (destination, source) in child_table.slots.iter_mut().zip(parent_table.slots.iter()) {
            *destination = source.as_ref().map(|entry| FdSlot {
                object: Arc::clone(&entry.object),
                cloexec: entry.cloexec,
                token: entry.token,
            });
        }
    }
    *child_entry = Some(Box::new(child_table));
    Ok(())
}

fn close_write_candidate(object: &Arc<SpinLock<FdObject>>) -> Option<(String, InodeRef)> {
    let entry = object.lock();
    let FdObject::File(file) = &*entry else {
        return None;
    };
    if file.path_only() || file.access_flags() == 0 {
        return None;
    }
    let path = file.path().map(String::from)?;
    Some((path, Arc::clone(file.inode())))
}

fn release_removed_slots(removed: Vec<FdSlot>, had_socket: bool) -> Vec<(String, InodeRef)> {
    let mut close_writes = Vec::new();
    for entry in removed {
        let candidate = if Arc::strong_count(&entry.object) == 1 {
            close_write_candidate(&entry.object)
        } else {
            None
        };
        drop(entry);
        if let Some(candidate) = candidate {
            close_writes.push(candidate);
        }
    }
    if had_socket {
        crate::process::wake_net_waiters();
    }
    close_writes
}

fn notify_close_writes(targets: Vec<(String, InodeRef)>) {
    for (path, inode) in targets {
        let identity = crate::vfs::identity_for_inode(inode.as_ref(), Some(&path));
        super::inotify::notify_close_write_inode(&path, identity);
    }
}

/// Close every descriptor of `slot`, including 0..=2.
pub fn fd_close_all(slot: usize) {
    let (removed, had_socket) = {
        let mut tables = FD_TABLES.lock();
        let Some(table) = tables.get_mut(slot).and_then(Option::as_deref_mut) else {
            return;
        };
        let mut removed = Vec::new();
        let mut had_socket = false;
        for entry in &mut table.slots {
            if let Some(slot) = entry.take() {
                had_socket |= matches!(&*slot.object.lock(), FdObject::Socket(_));
                removed.push(slot);
            }
        }
        (removed, had_socket)
    };
    let close_writes = release_removed_slots(removed, had_socket);
    notify_close_writes(close_writes);
}

/// Close only the descriptors marked close-on-exec, keeping the rest.
pub fn fd_close_cloexec(slot: usize) {
    let (removed, had_socket) = {
        let mut tables = FD_TABLES.lock();
        let Some(table) = tables.get_mut(slot).and_then(Option::as_deref_mut) else {
            return;
        };
        let mut removed = Vec::new();
        let mut had_socket = false;
        for entry in &mut table.slots {
            if entry.as_ref().is_some_and(|slot| slot.cloexec)
                && let Some(slot) = entry.take()
            {
                had_socket |= matches!(&*slot.object.lock(), FdObject::Socket(_));
                removed.push(slot);
            }
        }
        (removed, had_socket)
    };
    let close_writes = release_removed_slots(removed, had_socket);
    notify_close_writes(close_writes);
}

/// Create an anonymous pipe in `slot` and install both ends.
pub fn fd_pipe(slot: usize, nonblock: bool, cloexec: bool) -> KernelResult<(u64, u64)> {
    let (read, write) = Pipe::create(nonblock);
    let read_fd = fd_insert(slot, FdObject::PipeRead(read), cloexec)?;
    match fd_insert(slot, FdObject::PipeWrite(write), cloexec) {
        Ok(write_fd) => Ok((read_fd, write_fd)),
        Err(error) => {
            let _ = fd_close(slot, read_fd);
            Err(error)
        }
    }
}

/// Instala un socket UDP nuevo en el primer descriptor libre de `slot`.
pub fn fd_socket_alloc(slot: usize, cloexec: bool) -> KernelResult<u64> {
    fd_insert(
        slot,
        FdObject::Socket(Arc::new(NetSocket::Udp(UdpSocket::new()))),
        cloexec,
    )
}

/// Instala un socket ICMP (`SOCK_DGRAM` ping o `SOCK_RAW`) nuevo.
pub fn fd_icmp_socket_alloc(
    slot: usize,
    kind: IcmpKind,
    nonblock: bool,
    cloexec: bool,
) -> KernelResult<u64> {
    let socket = IcmpSocket::new(kind);
    socket.set_nonblock(nonblock);
    fd_insert(
        slot,
        FdObject::Socket(Arc::new(NetSocket::Icmp(socket))),
        cloexec,
    )
}

/// Instala un socket TCP cliente nuevo en el primer descriptor libre.
pub fn fd_tcp_socket_alloc(slot: usize, cloexec: bool) -> KernelResult<u64> {
    fd_insert(
        slot,
        FdObject::Socket(Arc::new(NetSocket::Tcp(TcpSocket::new()))),
        cloexec,
    )
}

/// Instala un socket `AF_UNIX` nuevo (`SOCK_STREAM`, `SOCK_DGRAM` o `SOCK_SEQPACKET`).
pub fn fd_unix_socket_alloc(
    slot: usize,
    kind: crate::net::UnixSocketType,
    nonblock: bool,
    cloexec: bool,
) -> KernelResult<u64> {
    let socket = UnixSocket::new(kind);
    socket.set_nonblock(nonblock);
    fd_insert(
        slot,
        FdObject::Socket(Arc::new(NetSocket::Unix(socket))),
        cloexec,
    )
}

/// Clona el socket (UDP, TCP, UNIX o netlink) que hay detrás de `fd`.
pub fn fd_socket(slot: usize, fd: u64) -> KernelResult<Arc<NetSocket>> {
    let object = super::table::fd_object(slot, fd)?;
    let entry = object.lock();
    match &*entry {
        FdObject::Socket(socket) => Ok(Arc::clone(socket)),
        _ => Err(KernelError::Abi(Errno::ENOTSOCK)),
    }
}

/// Close `fd`. Console and pipe descriptors may be closed like any other.
pub fn fd_close(slot: usize, fd: u64) -> KernelResult<()> {
    let index = fd_index(fd)?;
    let removed = {
        let mut tables = FD_TABLES.lock();
        let table = table_mut(&mut tables, slot)?;
        table
            .slots
            .get_mut(index)
            .and_then(|entry| entry.take())
            .ok_or(KernelError::Abi(Errno::EBADF))?
    };
    let (socket, close_write) = {
        let entry = removed.object.lock();
        let socket = matches!(&*entry, FdObject::Socket(_));
        let close_write = if Arc::strong_count(&removed.object) == 1 {
            match &*entry {
                FdObject::File(file) if !file.path_only() && file.access_flags() != 0 => file
                    .path()
                    .map(|path| (String::from(path), Arc::clone(file.inode()))),
                _ => None,
            }
        } else {
            None
        };
        (socket, close_write)
    };
    drop(removed);
    if socket {
        crate::process::wake_net_waiters();
    }
    if let Some((path, inode)) = close_write {
        let identity = crate::vfs::identity_for_inode(inode.as_ref(), Some(&path));
        super::inotify::notify_close_write_inode(&path, identity);
    }
    Ok(())
}

/// True when `fd` names an open descriptor, console and pipes included.
pub fn fd_is_open(slot: usize, fd: u64) -> bool {
    super::table::fd_object(slot, fd).is_ok()
}

/// Clone the PTY pair behind `fd` together with the endpoint side.
pub fn fd_pty(slot: usize, fd: u64) -> Option<(Arc<crate::pty::PtyPair>, crate::pty::PtySide)> {
    meta::fd_pty(slot, fd)
}

/// Install the slave end of the unlocked PTY pair `number` in `slot`.
///
/// Used by `ioctl(TIOCGPTPEER)` to obtain a slave descriptor without walking
/// `/dev/pts/N`; the same lock check as opening the devpts path applies.
pub fn fd_install_pty_slave(slot: usize, number: u32, flags: OpenFlags) -> KernelResult<u64> {
    install_pty(slot, PtyPath::Slave(number), flags)
}

/// Install a PTY object selected by `node` in `slot`.
pub(super) fn install_pty(slot: usize, node: PtyPath, flags: OpenFlags) -> KernelResult<u64> {
    let object = match node {
        PtyPath::Master => {
            let pair = pty::open_master()?;
            FdObject::PtyMaster(PtyEnd::master(pair, flags))
        }
        PtyPath::Slave(number) => {
            let pair = pty::open_slave(number)?;
            FdObject::PtySlave(PtyEnd::slave(pair, flags))
        }
    };
    fd_insert(slot, object, flags.contains(OpenFlags::CLOEXEC))
}
