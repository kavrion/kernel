//! Extra filesystem syscalls: `openat2`, `fadvise64`, `copy_file_range` and
//! `setxattrat`.
//!
//! The calls keep validated, non-blocking semantics over the existing VFS and
//! descriptor paths. `openat2` supports `open_how` v0 with the Linux
//! `RESOLVE_*` flag mask accepted and delegated to the existing path walker
//! (full containment and no-symlink enforcement remain best-effort),
//! `fadvise64` validates the advice,
//! offsets and descriptor class as a no-op for regular files/directories,
//! `copy_file_range` transfers between regular files with explicit or cursor
//! offsets, and `setxattrat` wires the new `xattr_args` ABI into the existing
//! xattr path.

use core::mem::size_of;

use kernel_abi::Errno;
use kernel_abi::flags::OpenFlags;
use kernel_abi::flags::xattr::{CREATE as XATTR_CREATE, REPLACE as XATTR_REPLACE};
use kernel_abi::structs::{OpenHow, XattrArgs};
use kernel_abi::types::at;
use kernel_fs::vfs::FileType;

use super::fs::{decode_dirfd, resolve_dirfd, resolve_dirfd_nofollow, sys_openat};
use super::user::{read_user, user_cstr, user_slice, user_slice_mut};
use super::xattr::{fd_inode, read_name, read_value, set_xattr_inode, write_inode_path};

const OPEN_HOW_SIZE: usize = size_of::<OpenHow>();
const MAX_OPEN_HOW_SIZE: usize = 4096;
const OPEN_HOW_RESOLVE_SUPPORTED: u64 = 0x3f;
const RESOLVE_BENEATH: u64 = 0x08;
const RESOLVE_IN_ROOT: u64 = 0x10;
const O_CREAT: u64 = 0o100;
const O_TMPFILE: u64 = 0o20200000;
const O_PATH: u64 = 0o10000000;
const OPENAT2_ALLOWED_FLAGS: u64 = 0o3
    | O_CREAT
    | 0o200
    | 0o400
    | 0o1000
    | 0o2000
    | 0o4000
    | 0o10000
    | 0o20000
    | 0o40000
    | 0o100000
    | 0o200000
    | 0o400000
    | 0o1000000
    | 0o2000000
    | 0o4010000
    | O_PATH
    | O_TMPFILE;

const AT_SYMLINK_NOFOLLOW: u32 = at::SYMLINK_NOFOLLOW as u32;
const AT_EMPTY_PATH: u32 = at::EMPTY_PATH as u32;

const FADV_NORMAL: i32 = 0;
const FADV_NOREUSE: i32 = 5;

const COPY_CHUNK: usize = 4096;

const MAX_XATTR_ARGS_SIZE: usize = 4096;

fn active_slot() -> usize {
    crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0)
}

fn decode_fd(value: u64) -> Result<u64, Errno> {
    let fd = value as u32 as i32;
    if fd < 0 {
        Err(Errno::EBADF)
    } else {
        Ok(fd as u64)
    }
}

/// `openat2(dirfd, path, how, size)`: validated `open_how` v0 delegated to
/// `openat`.
pub(super) fn sys_openat2(dirfd: u64, path_ptr: u64, how_ptr: u64, size: u64) -> i64 {
    let Ok(size) = usize::try_from(size) else {
        return Errno::EINVAL.as_i64();
    };
    if !(OPEN_HOW_SIZE..=MAX_OPEN_HOW_SIZE).contains(&size) {
        return Errno::EINVAL.as_i64();
    }
    let how = match read_user::<OpenHow>(how_ptr) {
        Ok(how) => how,
        Err(errno) => return errno.as_i64(),
    };
    if size > OPEN_HOW_SIZE {
        let extra = size - OPEN_HOW_SIZE;
        let Some(tail_ptr) = how_ptr.checked_add(OPEN_HOW_SIZE as u64) else {
            return Errno::EFAULT.as_i64();
        };
        let Some(tail) = user_slice(tail_ptr, extra) else {
            return Errno::EFAULT.as_i64();
        };
        if tail.iter().any(|byte| *byte != 0) {
            return Errno::EINVAL.as_i64();
        }
    }
    if how.flags & !OPENAT2_ALLOWED_FLAGS != 0 {
        return Errno::EINVAL.as_i64();
    }
    if how.flags & 0o3 == 0o3 {
        return Errno::EINVAL.as_i64();
    }
    if how.mode & !0o7777 != 0 {
        return Errno::EINVAL.as_i64();
    }
    let creates = how.flags & (O_CREAT | O_TMPFILE) != 0;
    if !creates && how.mode != 0 {
        return Errno::EINVAL.as_i64();
    }
    if how.resolve & !OPEN_HOW_RESOLVE_SUPPORTED != 0
        || how.resolve & RESOLVE_BENEATH != 0 && how.resolve & RESOLVE_IN_ROOT != 0
    {
        return Errno::EINVAL.as_i64();
    }
    sys_openat(decode_dirfd(dirfd), path_ptr, how.flags, how.mode)
}

/// `fadvise64(fd, offset, len, advice)`: validate and accept the hint as a
/// no-op for regular files and directories.
pub(super) fn sys_fadvise64(fd: u64, offset: u64, len: u64, advice: u64) -> i64 {
    let fd = match decode_fd(fd) {
        Ok(fd) => fd,
        Err(errno) => return errno.as_i64(),
    };
    let advice = advice as u32 as i32;
    if !(FADV_NORMAL..=FADV_NOREUSE).contains(&advice) {
        return Errno::EINVAL.as_i64();
    }
    let offset = offset as i64;
    let len = len as i64;
    if offset < 0 || len < 0 {
        return Errno::EINVAL.as_i64();
    }
    let slot = active_slot();
    let class = match crate::fd::fd_fs_class(slot, fd) {
        Ok(class) => class,
        Err(error) => return error.as_errno().as_i64(),
    };
    match class {
        crate::fd::FdFsClass::File(_) => {
            let metadata = match crate::fd::fd_stat(slot, fd) {
                Ok(metadata) => metadata,
                Err(error) => return error.as_errno().as_i64(),
            };
            match metadata.mode & kernel_fs::vfs::S_IFMT {
                kernel_fs::vfs::S_IFREG | kernel_fs::vfs::S_IFDIR => 0,
                _ => Errno::ESPIPE.as_i64(),
            }
        }
        crate::fd::FdFsClass::Console
        | crate::fd::FdFsClass::CharDevice
        | crate::fd::FdFsClass::Pipe
        | crate::fd::FdFsClass::Pty
        | crate::fd::FdFsClass::Socket => Errno::ESPIPE.as_i64(),
        _ => Errno::EINVAL.as_i64(),
    }
}

fn read_offset(ptr: u64) -> Result<Option<u64>, Errno> {
    if ptr == 0 {
        return Ok(None);
    }
    let Some(bytes) = user_slice_mut(ptr, size_of::<i64>()) else {
        return Err(Errno::EFAULT);
    };
    let mut raw = [0u8; 8];
    raw.copy_from_slice(bytes);
    let value = i64::from_le_bytes(raw);
    if value < 0 {
        return Err(Errno::EINVAL);
    }
    Ok(Some(value as u64))
}

fn write_offset(ptr: u64, value: u64) -> Result<(), Errno> {
    let value = i64::try_from(value).map_err(|_| Errno::EOVERFLOW)?;
    let Some(bytes) = user_slice_mut(ptr, size_of::<i64>()) else {
        return Err(Errno::EFAULT);
    };
    bytes.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn advance_offset(position: u64, bytes: usize) -> Result<u64, Errno> {
    let bytes = u64::try_from(bytes).map_err(|_| Errno::EOVERFLOW)?;
    let next = position.checked_add(bytes).ok_or(Errno::EOVERFLOW)?;
    if next > i64::MAX as u64 {
        return Err(Errno::EOVERFLOW);
    }
    Ok(next)
}

fn current_position(slot: usize, fd: u64) -> Result<u64, Errno> {
    let position = crate::fd::fd_lseek(slot, fd, 0, kernel_abi::types::seek::CUR)
        .map_err(|error| error.as_errno())?;
    if position > i64::MAX as u64 {
        return Err(Errno::EOVERFLOW);
    }
    Ok(position)
}

fn set_position(slot: usize, fd: u64, position: u64) -> Result<(), Errno> {
    let position = i64::try_from(position).map_err(|_| Errno::EOVERFLOW)?;
    crate::fd::fd_lseek(slot, fd, position, kernel_abi::types::seek::SET)
        .map(|_| ())
        .map_err(|error| error.as_errno())
}

fn classify_copy_fd(slot: usize, fd: u64, readable: bool) -> Result<(), Errno> {
    let inode = crate::fd::fd_inode(slot, fd).map_err(|error| error.as_errno())?;
    if inode.file_type() != FileType::File {
        return Err(Errno::EINVAL);
    }
    let flags = crate::fd::fd_status_flags(slot, fd).map_err(|error| error.as_errno())?;
    if flags & O_PATH as u32 != 0 {
        return Err(Errno::EBADF);
    }
    let access = flags & 0o3;
    if readable && access == 0o1 {
        return Err(Errno::EBADF);
    }
    if !readable && access == 0o0 {
        return Err(Errno::EBADF);
    }
    Ok(())
}

/// `copy_file_range(fd_in, off_in, fd_out, off_out, len, flags)`: copy bytes
/// between regular files through pread/pwrite.
pub(super) fn sys_copy_file_range(
    fd_in_arg: u64,
    off_in: u64,
    fd_out_arg: u64,
    off_out: u64,
    len: u64,
    flags: u64,
) -> i64 {
    if flags != 0 {
        return Errno::EINVAL.as_i64();
    }
    let fd_in = match decode_fd(fd_in_arg) {
        Ok(fd) => fd,
        Err(errno) => return errno.as_i64(),
    };
    let fd_out = match decode_fd(fd_out_arg) {
        Ok(fd) => fd,
        Err(errno) => return errno.as_i64(),
    };
    let slot = active_slot();
    if let Err(errno) = classify_copy_fd(slot, fd_in, true) {
        return errno.as_i64();
    }
    if let Err(errno) = classify_copy_fd(slot, fd_out, false) {
        return errno.as_i64();
    }
    let in_offset = match read_offset(off_in) {
        Ok(offset) => offset,
        Err(errno) => return errno.as_i64(),
    };
    let out_offset = match read_offset(off_out) {
        Ok(offset) => offset,
        Err(errno) => return errno.as_i64(),
    };
    let mut in_pos = match in_offset {
        Some(position) => position,
        None => match current_position(slot, fd_in) {
            Ok(position) => position,
            Err(errno) => return errno.as_i64(),
        },
    };
    let mut out_pos = match out_offset {
        Some(position) => position,
        None => match current_position(slot, fd_out) {
            Ok(position) => position,
            Err(errno) => return errno.as_i64(),
        },
    };
    if len == 0 {
        return 0;
    }
    let mut buffer = [0u8; COPY_CHUNK];
    let mut total = 0u64;
    let mut error = None;
    while total < len {
        let want = usize::try_from((len - total).min(COPY_CHUNK as u64)).unwrap_or(COPY_CHUNK);
        let read = match crate::fd::fd_pread(slot, fd_in, &mut buffer[..want], in_pos) {
            Ok(0) => break,
            Ok(read) => read,
            Err(failure) => {
                if total == 0 {
                    error = Some(failure.as_errno());
                }
                break;
            }
        };
        let mut written = 0usize;
        while written < read {
            match crate::fd::fd_pwrite(slot, fd_out, &buffer[written..read], out_pos) {
                Ok(0) => break,
                Ok(count) => {
                    let Ok(next_out) = advance_offset(out_pos, count) else {
                        if total == 0 && written == 0 {
                            error = Some(Errno::EOVERFLOW);
                        }
                        break;
                    };
                    written += count;
                    out_pos = next_out;
                }
                Err(failure) => {
                    if total == 0 && written == 0 {
                        error = Some(failure.as_errno());
                    }
                    break;
                }
            }
        }
        if written > 0 {
            match advance_offset(in_pos, written) {
                Ok(next_in) => in_pos = next_in,
                Err(errno) => {
                    if total == 0 {
                        error = Some(errno);
                    }
                    total += written as u64;
                    break;
                }
            }
            total += written as u64;
        }
        if written < read {
            break;
        }
    }
    if total > 0 || error.is_none() {
        if off_in != 0 {
            let _ = write_offset(off_in, in_pos);
        } else if total > 0 && set_position(slot, fd_in, in_pos).is_err() {
            error = Some(Errno::EOVERFLOW);
        }
        if off_out != 0 {
            let _ = write_offset(off_out, out_pos);
        } else if total > 0 && set_position(slot, fd_out, out_pos).is_err() {
            error = Some(Errno::EOVERFLOW);
        }
    }
    match error {
        Some(errno) if total == 0 => errno.as_i64(),
        _ => match i64::try_from(total) {
            Ok(total) => total,
            Err(_) => Errno::EOVERFLOW.as_i64(),
        },
    }
}

/// `setxattrat(dfd, path, at_flags, name, args, size)`: path/dirfd-aware
/// `setxattr` using the extensible `xattr_args` structure.
pub(super) fn sys_setxattrat(
    dirfd: u64,
    path_ptr: u64,
    at_flags: u64,
    name_ptr: u64,
    args_ptr: u64,
    size: u64,
) -> i64 {
    let Ok(at_flags) = u32::try_from(at_flags) else {
        return Errno::EINVAL.as_i64();
    };
    if at_flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return Errno::EINVAL.as_i64();
    }
    let Ok(size) = usize::try_from(size) else {
        return Errno::EINVAL.as_i64();
    };
    if size < size_of::<XattrArgs>() || size > MAX_XATTR_ARGS_SIZE {
        return Errno::EINVAL.as_i64();
    }
    let name = match read_name(name_ptr) {
        Ok(name) => name,
        Err(errno) => return errno.as_i64(),
    };
    let args = match read_user::<XattrArgs>(args_ptr) {
        Ok(args) => args,
        Err(errno) => return errno.as_i64(),
    };
    if size > size_of::<XattrArgs>() {
        let extra = size - size_of::<XattrArgs>();
        let Some(tail_ptr) = args_ptr.checked_add(size_of::<XattrArgs>() as u64) else {
            return Errno::EFAULT.as_i64();
        };
        let Some(tail) = user_slice(tail_ptr, extra) else {
            return Errno::EFAULT.as_i64();
        };
        if tail.iter().any(|byte| *byte != 0) {
            return Errno::EINVAL.as_i64();
        }
    }
    if args.flags != 0 && args.flags & !(XATTR_CREATE | XATTR_REPLACE) != 0 {
        return Errno::EINVAL.as_i64();
    }
    let value = match read_value(args.value, u64::from(args.size)) {
        Ok(value) => value,
        Err(errno) => return errno.as_i64(),
    };
    let path = match user_cstr(path_ptr, kernel_fs::path::MAX_PATH_LEN) {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let dirfd = decode_dirfd(dirfd);
    if path.is_empty() {
        if at_flags & AT_EMPTY_PATH == 0 {
            return Errno::ENOENT.as_i64();
        }
        let Ok(fd) = u64::try_from(dirfd) else {
            return Errno::EBADF.as_i64();
        };
        let (inode, recorded) = match fd_inode(fd) {
            Ok(inode) => inode,
            Err(errno) => return errno.as_i64(),
        };
        return set_xattr_inode(&inode, recorded.as_deref(), &name, value, args.flags);
    }
    let absolute = if at_flags & AT_SYMLINK_NOFOLLOW != 0 {
        resolve_dirfd_nofollow(dirfd, &path)
    } else {
        resolve_dirfd(dirfd, &path)
    };
    let absolute = match absolute {
        Ok(path) => path,
        Err(errno) => return errno.as_i64(),
    };
    let (inode, absolute) = match write_inode_path(&absolute) {
        Ok(inode) => inode,
        Err(errno) => return errno.as_i64(),
    };
    set_xattr_inode(&inode, Some(&absolute), &name, value, args.flags)
}

/// Keep the file small and document the `OpenFlags` relation used by callers.
const _: () = assert!(OpenFlags::PATH.bits() as u64 == O_PATH);

#[cfg(test)]
mod tests;
