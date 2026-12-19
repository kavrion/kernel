//! Extended-attribute syscalls (`xattr(7)`, Linux numbers 188-199).
//!
//! Path variants resolve relative names against the current working directory.
//! The `set*`/`remove*` calls require a writable mount and go through
//! [`crate::vfs::target_for_mutation`]; `get*`/`list*` use
//! [`crate::vfs::inode_at`] and also work on read-only mounts. The `f*`
//! variants resolve the inode from the descriptor table with
//! [`crate::vfs::fd_inode`].
//!
//! The VFS walker is still lexical and does not follow a final symbolic link,
//! so the `l*` variants currently behave exactly like their plain
//! counterparts.

use alloc::string::String;
use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_abi::flags::xattr;
use kernel_core::KernelError;
use kernel_fs::path::MAX_PATH_LEN;
use kernel_fs::vfs::InodeRef;

use super::fs::resolve_user_path;
use super::user::{user_cstr, user_slice, user_slice_mut};

/// Read an attribute name from the user window.
///
/// Empty names are rejected with `EINVAL`; names longer than
/// [`xattr::NAME_MAX`] return `ERANGE` after being copied (the copy bound is
/// `PATH_MAX`, which is well above the attribute-name limit).
pub(super) fn read_name(ptr: u64) -> Result<String, Errno> {
    let name = user_cstr(ptr, MAX_PATH_LEN)?;
    if name.is_empty() {
        return Err(Errno::EINVAL);
    }
    if name.len() > xattr::NAME_MAX {
        return Err(Errno::ERANGE);
    }
    Ok(name)
}

/// Read an attribute value from the user window.
///
/// A zero length is valid with a null pointer and yields an empty slice. The
/// size limit is checked before the pointer is touched, matching Linux.
pub(super) fn read_value(ptr: u64, size: u64) -> Result<&'static [u8], Errno> {
    if size > xattr::SIZE_MAX as u64 {
        return Err(Errno::E2BIG);
    }
    if size == 0 {
        return Ok(&[]);
    }
    let len = usize::try_from(size).map_err(|_| Errno::E2BIG)?;
    user_slice(ptr, len).ok_or(Errno::EFAULT)
}

/// Resolve a user path to an inode without requiring a writable mount.
fn read_inode(path_ptr: u64) -> Result<(InodeRef, String), Errno> {
    let path = user_cstr(path_ptr, MAX_PATH_LEN)?;
    let absolute = resolve_user_path(&path)?;
    let inode = crate::vfs::inode_at(&absolute).map_err(KernelError::as_errno)?;
    Ok((inode, absolute))
}

/// Resolve an absolute path to an inode on a writable mount.
pub(super) fn write_inode_path(absolute: &str) -> Result<(InodeRef, String), Errno> {
    let inode = crate::vfs::target_for_mutation(absolute).map_err(KernelError::as_errno)?;
    Ok((inode, String::from(absolute)))
}

/// Resolve a user path to an inode on a writable mount.
fn write_inode(path_ptr: u64) -> Result<(InodeRef, String), Errno> {
    let path = user_cstr(path_ptr, MAX_PATH_LEN)?;
    let absolute = resolve_user_path(&path)?;
    write_inode_path(&absolute)
}

/// Resolve a descriptor to its inode and recorded path.
pub(super) fn fd_inode(fd: u64) -> Result<(InodeRef, Option<String>), Errno> {
    let slot = crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0);
    let inode = crate::vfs::fd_inode(slot, fd).map_err(KernelError::as_errno)?;
    let path = match crate::fd::fd_fs_class(slot, fd) {
        Ok(crate::fd::FdFsClass::File(Some(path))) => Some(path),
        _ => None,
    };
    Ok((inode, path))
}

pub(super) fn set_xattr_inode(
    inode: &InodeRef,
    path: Option<&str>,
    name: &str,
    value: &[u8],
    flags: u32,
) -> i64 {
    if name == crate::vfs::SECURITY_CAPABILITY {
        if let Err(error) = crate::vfs::require_setfcap() {
            return error.as_errno().as_i64();
        }
        if let Err(error) = crate::process::FileCapability::parse(value) {
            return error.as_errno().as_i64();
        }
        // Filesystems with persistent xattr support (ext4) store the
        // capability on disk; the RAM table remains the fallback for drivers
        // that reject security.* attributes (tmpfs, 9p, devfs).
        match inode.set_xattr(name, value, flags) {
            Ok(()) => return 0,
            Err(KernelError::NotSupported) => {}
            Err(KernelError::Abi(Errno::EOPNOTSUPP)) => {}
            Err(error) => return error.as_errno().as_i64(),
        }
        return match crate::vfs::store_capability(inode.as_ref(), path, value, flags) {
            Ok(()) => 0,
            Err(error) => error.as_errno().as_i64(),
        };
    }
    match inode.set_xattr(name, value, flags) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

fn remove_xattr_inode(inode: &InodeRef, path: Option<&str>, name: &str) -> i64 {
    if name == crate::vfs::SECURITY_CAPABILITY {
        if let Err(error) = crate::vfs::require_setfcap() {
            return error.as_errno().as_i64();
        }
        match inode.remove_xattr(name) {
            Ok(()) => return 0,
            Err(KernelError::NotSupported) | Err(KernelError::Abi(Errno::EOPNOTSUPP)) => {}
            Err(KernelError::Abi(Errno::ENODATA)) => {
                return match crate::vfs::remove_capability(inode.as_ref(), path) {
                    Ok(()) => 0,
                    Err(error) => error.as_errno().as_i64(),
                };
            }
            Err(error) => return error.as_errno().as_i64(),
        }
        return match crate::vfs::remove_capability(inode.as_ref(), path) {
            Ok(()) => 0,
            Err(error) => error.as_errno().as_i64(),
        };
    }
    match inode.remove_xattr(name) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// Shared `getxattr` body: length query, exact copy and `ERANGE` on a short
/// buffer.
fn get_xattr_inode(
    inode: &InodeRef,
    path: Option<&str>,
    name: &str,
    value_ptr: u64,
    size: u64,
) -> i64 {
    let value = if name == crate::vfs::SECURITY_CAPABILITY {
        match crate::vfs::read_capability_inode(inode.as_ref(), path) {
            Some(value) => value,
            None => return Errno::ENODATA.as_i64(),
        }
    } else {
        match inode.get_xattr(name) {
            Ok(value) => value.to_vec(),
            Err(error) => return error.as_errno().as_i64(),
        }
    };
    let needed = value.len();
    if size == 0 {
        return needed as i64;
    }
    if size < needed as u64 {
        return Errno::ERANGE.as_i64();
    }
    if needed == 0 {
        return 0;
    }
    let Some(buffer) = user_slice_mut(value_ptr, needed) else {
        return Errno::EFAULT.as_i64();
    };
    buffer.copy_from_slice(&value);
    needed as i64
}

/// Copy a NUL-separated attribute listing into the user buffer.
///
/// `size == 0` returns the required length. A requested size above
/// [`xattr::LIST_MAX`] or a listing above that limit returns `E2BIG`.
fn list_xattrs_inode(inode: &InodeRef, path: Option<&str>, list_ptr: u64, size: u64) -> i64 {
    let mut names = match inode.list_xattrs() {
        Ok(names) => names,
        Err(error) => {
            if crate::vfs::stored_capability(inode.as_ref(), path).is_some() {
                Vec::new()
            } else {
                return error.as_errno().as_i64();
            }
        }
    };
    crate::vfs::extend_xattr_list(inode.as_ref(), path, &mut names);
    let mut total = 0usize;
    for name in &names {
        let Some(next) = total.checked_add(name.len() + 1) else {
            return Errno::E2BIG.as_i64();
        };
        total = next;
    }
    if total > xattr::LIST_MAX {
        return Errno::E2BIG.as_i64();
    }
    if size == 0 {
        return total as i64;
    }
    if size < total as u64 {
        return Errno::ERANGE.as_i64();
    }
    if total == 0 {
        return 0;
    }
    let Some(buffer) = user_slice_mut(list_ptr, total) else {
        return Errno::EFAULT.as_i64();
    };
    let mut offset = 0usize;
    for name in &names {
        let bytes = name.as_bytes();
        buffer[offset..offset + bytes.len()].copy_from_slice(bytes);
        offset += bytes.len();
        buffer[offset] = 0;
        offset += 1;
    }
    total as i64
}

/// `setxattr(path, name, value, size, flags)`.
pub(super) fn sys_setxattr(
    path_ptr: u64,
    name_ptr: u64,
    value_ptr: u64,
    size: u64,
    flags: u64,
) -> i64 {
    let name = match read_name(name_ptr) {
        Ok(name) => name,
        Err(errno) => return errno.as_i64(),
    };
    let Ok(flags) = u32::try_from(flags) else {
        return Errno::EINVAL.as_i64();
    };
    let value = match read_value(value_ptr, size) {
        Ok(value) => value,
        Err(errno) => return errno.as_i64(),
    };
    let (inode, absolute) = match write_inode(path_ptr) {
        Ok(inode) => inode,
        Err(errno) => return errno.as_i64(),
    };
    set_xattr_inode(&inode, Some(&absolute), &name, value, flags)
}

/// `lsetxattr(path, name, value, size, flags)`.
pub(super) fn sys_lsetxattr(
    path_ptr: u64,
    name_ptr: u64,
    value_ptr: u64,
    size: u64,
    flags: u64,
) -> i64 {
    sys_setxattr(path_ptr, name_ptr, value_ptr, size, flags)
}

/// `fsetxattr(fd, name, value, size, flags)`.
pub(super) fn sys_fsetxattr(fd: u64, name_ptr: u64, value_ptr: u64, size: u64, flags: u64) -> i64 {
    let name = match read_name(name_ptr) {
        Ok(name) => name,
        Err(errno) => return errno.as_i64(),
    };
    let Ok(flags) = u32::try_from(flags) else {
        return Errno::EINVAL.as_i64();
    };
    let value = match read_value(value_ptr, size) {
        Ok(value) => value,
        Err(errno) => return errno.as_i64(),
    };
    let (inode, path) = match fd_inode(fd) {
        Ok(inode) => inode,
        Err(errno) => return errno.as_i64(),
    };
    set_xattr_inode(&inode, path.as_deref(), &name, value, flags)
}

/// `getxattr(path, name, value, size)`.
pub(super) fn sys_getxattr(path_ptr: u64, name_ptr: u64, value_ptr: u64, size: u64) -> i64 {
    let name = match read_name(name_ptr) {
        Ok(name) => name,
        Err(errno) => return errno.as_i64(),
    };
    if size > xattr::SIZE_MAX as u64 {
        return Errno::E2BIG.as_i64();
    }
    let (inode, absolute) = match read_inode(path_ptr) {
        Ok(inode) => inode,
        Err(errno) => return errno.as_i64(),
    };
    get_xattr_inode(&inode, Some(&absolute), &name, value_ptr, size)
}

/// `lgetxattr(path, name, value, size)`.
pub(super) fn sys_lgetxattr(path_ptr: u64, name_ptr: u64, value_ptr: u64, size: u64) -> i64 {
    sys_getxattr(path_ptr, name_ptr, value_ptr, size)
}

/// `fgetxattr(fd, name, value, size)`.
pub(super) fn sys_fgetxattr(fd: u64, name_ptr: u64, value_ptr: u64, size: u64) -> i64 {
    let name = match read_name(name_ptr) {
        Ok(name) => name,
        Err(errno) => return errno.as_i64(),
    };
    if size > xattr::SIZE_MAX as u64 {
        return Errno::E2BIG.as_i64();
    }
    let (inode, path) = match fd_inode(fd) {
        Ok(inode) => inode,
        Err(errno) => return errno.as_i64(),
    };
    get_xattr_inode(&inode, path.as_deref(), &name, value_ptr, size)
}

/// `listxattr(path, list, size)`.
pub(super) fn sys_listxattr(path_ptr: u64, list_ptr: u64, size: u64) -> i64 {
    if size > xattr::LIST_MAX as u64 {
        return Errno::E2BIG.as_i64();
    }
    let (inode, absolute) = match read_inode(path_ptr) {
        Ok(inode) => inode,
        Err(errno) => return errno.as_i64(),
    };
    list_xattrs_inode(&inode, Some(&absolute), list_ptr, size)
}

/// `llistxattr(path, list, size)`.
pub(super) fn sys_llistxattr(path_ptr: u64, list_ptr: u64, size: u64) -> i64 {
    sys_listxattr(path_ptr, list_ptr, size)
}

/// `flistxattr(fd, list, size)`.
pub(super) fn sys_flistxattr(fd: u64, list_ptr: u64, size: u64) -> i64 {
    if size > xattr::LIST_MAX as u64 {
        return Errno::E2BIG.as_i64();
    }
    let (inode, path) = match fd_inode(fd) {
        Ok(inode) => inode,
        Err(errno) => return errno.as_i64(),
    };
    list_xattrs_inode(&inode, path.as_deref(), list_ptr, size)
}

/// `removexattr(path, name)`.
pub(super) fn sys_removexattr(path_ptr: u64, name_ptr: u64) -> i64 {
    let name = match read_name(name_ptr) {
        Ok(name) => name,
        Err(errno) => return errno.as_i64(),
    };
    let (inode, absolute) = match write_inode(path_ptr) {
        Ok(inode) => inode,
        Err(errno) => return errno.as_i64(),
    };
    remove_xattr_inode(&inode, Some(&absolute), &name)
}

/// `lremovexattr(path, name)`.
pub(super) fn sys_lremovexattr(path_ptr: u64, name_ptr: u64) -> i64 {
    sys_removexattr(path_ptr, name_ptr)
}

/// `fremovexattr(fd, name)`.
pub(super) fn sys_fremovexattr(fd: u64, name_ptr: u64) -> i64 {
    let name = match read_name(name_ptr) {
        Ok(name) => name,
        Err(errno) => return errno.as_i64(),
    };
    let (inode, path) = match fd_inode(fd) {
        Ok(inode) => inode,
        Err(errno) => return errno.as_i64(),
    };
    remove_xattr_inode(&inode, path.as_deref(), &name)
}

#[cfg(test)]
mod tests;
