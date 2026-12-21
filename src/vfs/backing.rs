//! Adapter normalizing 9P backing control-flow errors for persistent overlay.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_abi::structs::Timespec;
use kernel_abi::types::{Ino, Mode};
use kernel_core::{KernelError, KernelResult};
use kernel_fs::vfs::{DirEntry, Inode, InodeRef};

/// Normalizes overlay control-flow errnos on a 9P backing.
pub(crate) struct OverlayBackingInode {
    inner: InodeRef,
}

impl OverlayBackingInode {
    pub(crate) fn wrap(inner: InodeRef) -> InodeRef {
        Arc::new(Self { inner })
    }

    fn map<T>(result: KernelResult<T>) -> KernelResult<T> {
        result.map_err(|error| match error {
            KernelError::Abi(Errno::ENOENT) => KernelError::NotFound,
            KernelError::Abi(Errno::EEXIST) => KernelError::AlreadyExists,
            other => other,
        })
    }
}

macro_rules! delegate_plain {
    ($($name:ident() -> $ret:ty;)*) => {
        $(fn $name(&self) -> $ret { self.inner.$name() })*
    };
}
macro_rules! delegate_result {
    ($($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*) => {
        $(fn $name(&self $(, $arg: $ty)*) -> $ret { Self::map(self.inner.$name($($arg),*)) })*
    };
}
macro_rules! delegate_child {
    ($($name:ident($($arg:ident: $ty:ty),*) -> KernelResult<InodeRef>;)*) => {
        $(fn $name(&self $(, $arg: $ty)*) -> KernelResult<InodeRef> {
            Self::map(self.inner.$name($($arg),*)).map(Self::wrap)
        })*
    };
}

impl Inode for OverlayBackingInode {
    delegate_plain! {
        ino() -> Ino;
        mode() -> Mode;
        size() -> u64;
        blocks() -> u64;
        filesystem_id() -> Option<u64>;
        relative_path() -> Option<&str>;
        uid() -> u32;
        gid() -> u32;
        nlink() -> u32;
        atime() -> Timespec;
        mtime() -> Timespec;
        ctime() -> Timespec;
        rdev() -> u64;
        cache_id() -> Option<kernel_fs::vfs::CacheId>;
        cache_sharable() -> bool;
        shared_writable() -> bool;
    }
    delegate_child! {
        lookup(name: &str) -> KernelResult<InodeRef>;
        create(name: &str, mode: Mode) -> KernelResult<InodeRef>;
        mkdir(name: &str, mode: Mode) -> KernelResult<InodeRef>;
        symlink(name: &str, target: &str) -> KernelResult<InodeRef>;
    }
    delegate_result! {
        readdir() -> KernelResult<Vec<DirEntry>>;
        unlink(name: &str) -> KernelResult<()>;
        rmdir(name: &str) -> KernelResult<()>;
        hard_link(name: &str, target: &InodeRef) -> KernelResult<()>;
        set_mode(mode: Mode) -> KernelResult<()>;
        set_owner(uid: u32, gid: u32) -> KernelResult<()>;
        set_times(atime: Option<Timespec>, mtime: Option<Timespec>) -> KernelResult<()>;
        read(offset: u64, buffer: &mut [u8]) -> KernelResult<usize>;
        write(offset: u64, data: &[u8]) -> KernelResult<usize>;
        truncate(size: u64) -> KernelResult<()>;
        sync() -> KernelResult<()>;
        statfs() -> KernelResult<kernel_fs::vfs::StatFs>;
        get_xattr(name: &str) -> KernelResult<Arc<[u8]>>;
        set_xattr(name: &str, value: &[u8], flags: u32) -> KernelResult<()>;
        remove_xattr(name: &str) -> KernelResult<()>;
    }

    fn list_xattrs(&self) -> KernelResult<Vec<String>> {
        match Self::map(self.inner.list_xattrs()) {
            Ok(names) => Ok(names),
            Err(KernelError::NotSupported) | Err(KernelError::Abi(Errno::EOPNOTSUPP)) => {
                Ok(Vec::new())
            }
            Err(error) => Err(error),
        }
    }
}
