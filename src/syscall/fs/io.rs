//! Descriptor, directory-listing, positional I/O and OFD-lock syscalls.

use core::mem::size_of;

use kernel_abi::Errno;
use kernel_abi::flags::OpenFlags;
use kernel_abi::types::seek;
use kernel_core::{KernelError, KernelResult};

use super::super::io::{iovec_count, read_iovec, validate_iovecs};
use super::super::user::{read_user, user_slice, user_slice_mut, write_user};

pub(crate) fn sys_close(fd: u64) -> i64 {
    match crate::vfs::close(fd) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `dup(old)`: lowest free descriptor sharing the same open file.
pub(crate) fn sys_dup(old: u64) -> i64 {
    match crate::vfs::dup(old) {
        Ok(fd) => match i64::try_from(fd) {
            Ok(fd) => fd,
            Err(_) => Errno::EOVERFLOW.as_i64(),
        },
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `dup2(old, new)`: redirect `new` to `old`, closing the destination.
pub(crate) fn sys_dup2(old: u64, new: u64) -> i64 {
    match crate::vfs::dup2(old, new) {
        Ok(fd) => match i64::try_from(fd) {
            Ok(fd) => fd,
            Err(_) => Errno::EOVERFLOW.as_i64(),
        },
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `dup3(old, new, flags)`: flags may only contain `O_CLOEXEC`.
pub(crate) fn sys_dup3(old: u64, new: u64, flags: u64) -> i64 {
    if flags & !u64::from(OpenFlags::CLOEXEC.bits()) != 0 {
        return Errno::EINVAL.as_i64();
    }
    if old == new {
        return Errno::EINVAL.as_i64();
    }
    let cloexec = flags & u64::from(OpenFlags::CLOEXEC.bits()) != 0;
    match crate::vfs::dup3(old, new, cloexec) {
        Ok(fd) => match i64::try_from(fd) {
            Ok(fd) => fd,
            Err(_) => Errno::EOVERFLOW.as_i64(),
        },
        Err(error) => error.as_errno().as_i64(),
    }
}

pub(crate) fn sys_getdents64(fd: u64, ptr: u64, len: u64) -> i64 {
    sys_getdents_common(fd, ptr, len, false)
}

/// `getdents(fd, buf, count)`: legacy `struct linux_dirent` records.
pub(crate) fn sys_getdents(fd: u64, ptr: u64, len: u64) -> i64 {
    sys_getdents_common(fd, ptr, len, true)
}

/// Descriptor-table slot of the running process (slot 0 before init).
fn active_slot() -> usize {
    crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0)
}

const DIRENT64_HEADER: usize = 19;
const DIRENT_HEADER: usize = 18;
const DIRENT_ALIGN: usize = 8;

fn record_len(name_len: usize, classic: bool) -> usize {
    let header = if classic {
        DIRENT_HEADER
    } else {
        DIRENT64_HEADER
    };
    (header + name_len + 1).next_multiple_of(DIRENT_ALIGN)
}

const fn dirent_type(file_type: kernel_fs::vfs::FileType) -> u8 {
    use kernel_fs::vfs::FileType;
    match file_type {
        FileType::Dir => 4,
        FileType::File => 8,
        FileType::Symlink => 10,
        FileType::CharDevice => 2,
        FileType::BlockDevice => 6,
        FileType::Fifo => 1,
        FileType::Socket => 12,
        FileType::Unknown => 0,
    }
}

fn pack_record(
    record: &mut [u8],
    entry: &kernel_fs::vfs::DirEntry,
    next: i64,
    classic: bool,
) -> KernelResult<()> {
    record.fill(0);
    let length = u16::try_from(record.len()).map_err(|_| KernelError::Abi(Errno::ENAMETOOLONG))?;
    record[0..8].copy_from_slice(&entry.ino.get().to_le_bytes());
    let name = entry.name.as_bytes();
    if classic {
        record[8..16].copy_from_slice(&(next as u64).to_le_bytes());
        record[16..18].copy_from_slice(&length.to_le_bytes());
        record[DIRENT_HEADER..DIRENT_HEADER + name.len()].copy_from_slice(name);
    } else {
        record[8..16].copy_from_slice(&next.to_le_bytes());
        record[16..18].copy_from_slice(&length.to_le_bytes());
        record[18] = dirent_type(entry.file_type);
        record[DIRENT64_HEADER..DIRENT64_HEADER + name.len()].copy_from_slice(name);
    }
    Ok(())
}

/// Pack records straight from the shared directory listing.
///
/// The descriptor cursor is the index of the next entry, as in Linux. The
/// inode listing is read once and cached by ext4/tmpfs, so repeated calls do
/// not rescan a directory or clone all names.
fn getdents_cached(slot: usize, fd: u64, buffer: &mut [u8], classic: bool) -> KernelResult<usize> {
    use kernel_abi::types::seek;

    if !matches!(
        crate::fd::fd_fs_class(slot, fd)?,
        crate::fd::FdFsClass::File(_)
    ) {
        return Err(KernelError::Abi(Errno::ENOTDIR));
    }
    let inode = crate::fd::fd_inode(slot, fd)?;
    // For `O_PATH` descriptors this returns `EBADF` before the directory
    // check, matching the generic getdents path.
    let offset = crate::fd::fd_lseek(slot, fd, 0, seek::CUR)?;
    if !inode.file_type().is_dir() {
        return Err(KernelError::Abi(Errno::ENOTDIR));
    }
    let entries = inode.readdir_cached()?;
    let mut index = usize::try_from(offset).map_err(|_| KernelError::Abi(Errno::EOVERFLOW))?;
    if index >= entries.len() {
        return Ok(0);
    }
    let mut written = 0usize;
    while index < entries.len() {
        let entry = &entries[index];
        let length = record_len(entry.name.len(), classic);
        let remaining = buffer.len().saturating_sub(written);
        if length > remaining {
            if written == 0 {
                return Err(KernelError::Abi(Errno::EINVAL));
            }
            break;
        }
        let next = i64::try_from(index + 1).map_err(|_| KernelError::Abi(Errno::EOVERFLOW))?;
        let record = buffer
            .get_mut(written..written + length)
            .ok_or(KernelError::Abi(Errno::EINVAL))?;
        pack_record(record, entry, next, classic)?;
        written += length;
        index += 1;
    }
    let next_offset = i64::try_from(index).map_err(|_| KernelError::Abi(Errno::EOVERFLOW))?;
    crate::fd::fd_lseek(slot, fd, next_offset, seek::SET)?;
    Ok(written)
}

pub(crate) fn sys_getdents_common(fd: u64, ptr: u64, len: u64, classic: bool) -> i64 {
    if !crate::vfs::is_open(fd) {
        return Errno::EBADF.as_i64();
    }
    let Ok(len) = usize::try_from(len) else {
        return Errno::EINVAL.as_i64();
    };
    if len == 0 {
        return Errno::EINVAL.as_i64();
    }
    let Some(buffer) = user_slice_mut(ptr, len) else {
        return Errno::EFAULT.as_i64();
    };
    match getdents_cached(active_slot(), fd, buffer, classic) {
        Ok(written) => written as i64,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `F_OFD_*` open-file-description record-lock commands (Linux x86_64).
const F_OFD_GETLK: u64 = 36;
const F_OFD_SETLK: u64 = 37;
const F_OFD_SETLKW: u64 = 38;
const F_RDLCK: i16 = 0;
const F_WRLCK: i16 = 1;
const F_UNLCK: i16 = 2;

/// Linux x86_64 `struct flock` (32 bytes) used by the OFD lock commands.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FlockRecord {
    l_type: i16,
    l_whence: i16,
    l_start: i64,
    l_len: i64,
    l_pid: i32,
}

const _: () = assert!(size_of::<FlockRecord>() == 32);

/// `fcntl(fd, cmd, arg)` with OFD record-lock commands.
///
/// Open-file-description locks are owned by the shared descriptor object
/// (`dup`/`fork` share them) and stored as `l_pid = -1` in the conflict table.
/// `F_OFD_SETLKW` blocks until completion acquires the range.
pub(crate) fn sys_fcntl(fd: u64, cmd: u64, arg: u64) -> i64 {
    if !matches!(cmd, F_OFD_GETLK | F_OFD_SETLK | F_OFD_SETLKW) {
        return super::super::io::sys_fcntl(fd, cmd, arg);
    }
    if !crate::vfs::is_open(fd) {
        return Errno::EBADF.as_i64();
    }
    let request = match read_user::<FlockRecord>(arg) {
        Ok(request) => request,
        Err(errno) => return errno.as_i64(),
    };
    let getlk = cmd == F_OFD_GETLK;
    let valid_type =
        matches!(request.l_type, F_RDLCK | F_WRLCK) || (!getlk && request.l_type == F_UNLCK);
    if !valid_type {
        return Errno::EINVAL.as_i64();
    }
    let whence = i32::from(request.l_whence);
    if whence != seek::SET && whence != seek::CUR && whence != seek::END {
        return Errno::EINVAL.as_i64();
    }
    let slot = active_slot();
    let (key, owner) = match crate::vfs::fd_flock_target(slot, fd) {
        Ok(target) => target,
        Err(error) => return error.as_errno().as_i64(),
    };
    let target_offset = if whence == seek::CUR {
        match crate::vfs::fd_lseek(slot, fd, 0, seek::CUR) {
            Ok(offset) => offset,
            Err(error) => return error.as_errno().as_i64(),
        }
    } else {
        0
    };
    let target_size = if whence == seek::END {
        match crate::vfs::fd_inode(slot, fd) {
            Ok(inode) => inode.size(),
            Err(error) => return error.as_errno().as_i64(),
        }
    } else {
        0
    };
    let (start, end) = match crate::fd::flock_range(
        whence,
        request.l_start,
        request.l_len,
        target_offset,
        target_size,
    ) {
        Ok(range) => range,
        Err(errno) => return errno.as_i64(),
    };
    if getlk {
        let reply = match crate::fd::record_query(key, owner, request.l_type == F_WRLCK, start, end)
        {
            Some(conflict) => FlockRecord {
                l_type: if conflict.exclusive { F_WRLCK } else { F_RDLCK },
                l_whence: i16::try_from(seek::SET).unwrap_or(0),
                l_start: i64::try_from(conflict.start).unwrap_or(i64::MAX),
                l_len: if conflict.end == u64::MAX || conflict.end <= conflict.start {
                    0
                } else {
                    i64::try_from(conflict.end - conflict.start).unwrap_or(0)
                },
                l_pid: -1,
            },
            None => FlockRecord {
                l_type: F_UNLCK,
                l_whence: i16::try_from(seek::SET).unwrap_or(0),
                l_start: 0,
                l_len: 0,
                l_pid: 0,
            },
        };
        if write_user(arg, reply) == 0 {
            return 0;
        }
        return Errno::EFAULT.as_i64();
    }
    if request.l_type == F_UNLCK {
        crate::fd::record_unlock(key, owner, start, end);
        return 0;
    }
    let exclusive = request.l_type == F_WRLCK;
    match crate::fd::record_try_lock(key, owner, -1, exclusive, start, end) {
        Ok(()) => 0,
        Err(kernel_core::KernelError::WouldBlock) if cmd == F_OFD_SETLK => Errno::EAGAIN.as_i64(),
        Err(kernel_core::KernelError::WouldBlock) => {
            match crate::process::block_on_record_lock(key, owner, -1, exclusive, start, end) {
                Ok(()) => 0,
                Err(error) => error.as_errno().as_i64(),
            }
        }
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `pwrite64(fd, buf, count, offset)`: positional write to a regular file.
///
/// The descriptor cursor is not modified and the offset must fit in a signed
/// `off_t`. A zero `count` still validates the descriptor (closed `EBADF`,
/// stream `ESPIPE`) without touching the user buffer.
pub(crate) fn sys_pwrite64(fd: u64, ptr: u64, count: u64, offset: u64) -> i64 {
    let Ok(count) = usize::try_from(count) else {
        return Errno::EINVAL.as_i64();
    };
    if offset > i64::MAX as u64 {
        return Errno::EINVAL.as_i64();
    }
    if count == 0 {
        return match crate::fd::pwrite(fd, &[], offset) {
            Ok(_) => 0,
            Err(error) => error.as_errno().as_i64(),
        };
    }
    let Some(bytes) = user_slice(ptr, count) else {
        return Errno::EFAULT.as_i64();
    };
    match crate::fd::pwrite(fd, bytes, offset) {
        Ok(written) => written as i64,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `preadv(fd, iov, iovcnt, offset)`: positional gather read.
///
/// Mirrors [`sys_pread64`] across the user iovec array without moving the
/// descriptor cursor. A short read ends the transfer and the offset advances
/// by the bytes already transferred.
pub(crate) fn sys_preadv(fd: u64, iov_ptr: u64, iovcnt: u64, offset: u64) -> i64 {
    let count = match iovec_count(iovcnt) {
        Ok(count) => count,
        Err(errno) => return errno.as_i64(),
    };
    if count == 0 {
        return 0;
    }
    if offset > i64::MAX as u64 {
        return Errno::EINVAL.as_i64();
    }
    match crate::vfs::access(fd) {
        Some((true, _)) => {}
        _ => return Errno::EBADF.as_i64(),
    }
    if let Err(errno) = validate_iovecs(iov_ptr, count, true) {
        return errno.as_i64();
    }

    let mut total = 0u64;
    for index in 0..count {
        let (base, len) = match read_iovec(iov_ptr, index as u64) {
            Ok(iovec) => iovec,
            Err(errno) => return errno.as_i64(),
        };
        if len == 0 {
            continue;
        }
        let Ok(len) = usize::try_from(len) else {
            return Errno::EINVAL.as_i64();
        };
        let Some(buffer) = user_slice_mut(base, len) else {
            return Errno::EFAULT.as_i64();
        };
        let Some(position) = offset.checked_add(total) else {
            return Errno::EOVERFLOW.as_i64();
        };
        let read = match crate::fd::pread(fd, buffer, position) {
            Ok(read) => read,
            Err(error) => return error.as_errno().as_i64(),
        };
        total = match total.checked_add(read as u64) {
            Some(total) => total,
            None => return Errno::EOVERFLOW.as_i64(),
        };
        if read < len {
            break;
        }
    }
    i64::try_from(total).unwrap_or(Errno::EOVERFLOW.as_i64())
}

/// `pwritev(fd, iov, iovcnt, offset)`: positional scatter write.
///
/// Mirrors [`sys_pwrite64`] across the user iovec array without moving the
/// descriptor cursor. On x86_64 the full 64-bit offset arrives in the fourth
/// argument (the kernel's pos_l); glibc passes zero as the fifth argument.
pub(crate) fn sys_pwritev(fd: u64, iov_ptr: u64, iovcnt: u64, offset: u64) -> i64 {
    let count = match iovec_count(iovcnt) {
        Ok(count) => count,
        Err(errno) => return errno.as_i64(),
    };
    if count == 0 {
        return 0;
    }
    if offset > i64::MAX as u64 {
        return Errno::EINVAL.as_i64();
    }
    match crate::vfs::access(fd) {
        Some((_, true)) => {}
        _ => return Errno::EBADF.as_i64(),
    }
    if let Err(errno) = validate_iovecs(iov_ptr, count, false) {
        return errno.as_i64();
    }

    let mut total = 0u64;
    for index in 0..count {
        let (base, len) = match read_iovec(iov_ptr, index as u64) {
            Ok(iovec) => iovec,
            Err(errno) => return errno.as_i64(),
        };
        if len == 0 {
            continue;
        }
        let Ok(len) = usize::try_from(len) else {
            return Errno::EINVAL.as_i64();
        };
        let Some(bytes) = user_slice(base, len) else {
            return Errno::EFAULT.as_i64();
        };
        let Some(position) = offset.checked_add(total) else {
            return Errno::EOVERFLOW.as_i64();
        };
        let written = match crate::fd::pwrite(fd, bytes, position) {
            Ok(written) => written,
            Err(error) => return error.as_errno().as_i64(),
        };
        total = match total.checked_add(written as u64) {
            Some(total) => total,
            None => return Errno::EOVERFLOW.as_i64(),
        };
        if written < len {
            break;
        }
    }
    i64::try_from(total).unwrap_or(Errno::EOVERFLOW.as_i64())
}

/// `fsync(fd)` / `fdatasync(fd)`.
///
/// Flushes the filesystem behind the descriptor through
/// [`kernel_fs::vfs::Inode::sync`], which reaches the block device barrier for
/// ext4 and the host `fsync` for a 9P export.
pub(crate) fn sys_fsync(fd: u64) -> i64 {
    let slot = active_slot();
    match crate::vfs::fd_inode(slot, fd) {
        Ok(inode) => match inode.sync() {
            Ok(()) => 0,
            Err(error) => error.as_errno().as_i64(),
        },
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `syncfs(fd)`: flush the filesystem that owns the open descriptor.
pub(crate) fn sys_syncfs(fd: u64) -> i64 {
    let slot = active_slot();
    match crate::vfs::fd_inode(slot, fd) {
        Ok(inode) => match inode.sync() {
            Ok(()) => 0,
            Err(error) => error.as_errno().as_i64(),
        },
        Err(error) => error.as_errno().as_i64(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;
    use alloc::vec;

    use kernel_abi::types::Ino;
    use kernel_fs::vfs::{DirEntry, FileType};

    #[test]
    fn packs_dirent64_and_classic_records_with_padding() {
        let entry = DirEntry::new(
            String::from("abc"),
            Ino::new(0x1122_3344_5566_7788),
            FileType::File,
        );
        assert_eq!(record_len(3, false), 24);
        assert_eq!(record_len(3, true), 24);

        let mut record64 = vec![0xAAu8; record_len(3, false)];
        pack_record(&mut record64, &entry, 7, false).unwrap();
        assert_eq!(&record64[0..8], &0x1122_3344_5566_7788u64.to_le_bytes());
        assert_eq!(&record64[8..16], &7i64.to_le_bytes());
        assert_eq!(&record64[16..18], &24u16.to_le_bytes());
        assert_eq!(record64[18], 8);
        assert_eq!(&record64[19..22], b"abc");
        assert_eq!(&record64[22..24], &[0, 0]);

        let mut classic = vec![0xAAu8; record_len(3, true)];
        pack_record(&mut classic, &entry, 7, true).unwrap();
        assert_eq!(&classic[0..8], &0x1122_3344_5566_7788u64.to_le_bytes());
        assert_eq!(&classic[8..16], &7u64.to_le_bytes());
        assert_eq!(&classic[16..18], &24u16.to_le_bytes());
        assert_eq!(&classic[18..21], b"abc");
        assert_eq!(&classic[21..24], &[0, 0, 0]);
    }

    #[test]
    fn record_lengths_align_to_eight_bytes() {
        for name_len in 0..=255usize {
            let d64 = record_len(name_len, false);
            let classic = record_len(name_len, true);
            assert_eq!(d64 % DIRENT_ALIGN, 0);
            assert_eq!(classic % DIRENT_ALIGN, 0);
            assert!(d64 > DIRENT64_HEADER + name_len);
            assert!(classic > DIRENT_HEADER + name_len);
        }
    }
}
