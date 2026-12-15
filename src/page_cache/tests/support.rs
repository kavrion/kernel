//! Shared host-test helpers for the page cache.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use kernel_abi::types::{Ino, Mode};
use kernel_core::{KernelError, KernelResult};
use kernel_fs::vfs::{Inode, InodeRef, S_IFREG};

use super::super::{CacheId, PageBuf, PageCache};

pub(super) const ID: CacheId = (1, 42);

pub(super) struct MockInode {
    ino: Ino,
    size: u64,
    pub(super) data: Vec<u8>,
    reads: AtomicUsize,
    fail: AtomicBool,
    limit: usize,
}

impl MockInode {
    pub(super) fn new(ino: u64, size: usize, seed: u8) -> Arc<Self> {
        Self::with_limit(ino, size, seed, usize::MAX)
    }

    pub(super) fn with_limit(ino: u64, size: usize, seed: u8, limit: usize) -> Arc<Self> {
        let data = (0..size)
            .map(|index| seed.wrapping_add(index as u8))
            .collect();
        Arc::new(Self {
            ino: Ino::new(ino),
            size: size as u64,
            data,
            reads: AtomicUsize::new(0),
            fail: AtomicBool::new(false),
            limit,
        })
    }

    pub(super) fn reads(&self) -> usize {
        self.reads.load(Ordering::Relaxed)
    }

    pub(super) fn set_failing(&self, fail: bool) {
        self.fail.store(fail, Ordering::Relaxed);
    }
}

impl Inode for MockInode {
    fn ino(&self) -> Ino {
        self.ino
    }

    fn mode(&self) -> Mode {
        Mode::new(S_IFREG | 0o644)
    }

    fn size(&self) -> u64 {
        self.size
    }

    fn read(&self, offset: u64, buffer: &mut [u8]) -> KernelResult<usize> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        if self.fail.load(Ordering::Relaxed) {
            return Err(KernelError::Io);
        }
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        if start >= self.data.len() {
            return Ok(0);
        }
        let available = self.data.len() - start;
        let count = core::cmp::min(core::cmp::min(buffer.len(), available), self.limit);
        buffer[..count].copy_from_slice(&self.data[start..start + count]);
        Ok(count)
    }
}

/// Sparse inode that synthesizes bytes without allocating a data buffer.
pub(super) struct SparseInode {
    ino: Ino,
    size: u64,
    seed: u8,
    reads: AtomicUsize,
}

impl SparseInode {
    pub(super) fn new(ino: u64, size: u64, seed: u8) -> Arc<Self> {
        Arc::new(Self {
            ino: Ino::new(ino),
            size,
            seed,
            reads: AtomicUsize::new(0),
        })
    }

    pub(super) fn reads(&self) -> usize {
        self.reads.load(Ordering::Relaxed)
    }
}

impl Inode for SparseInode {
    fn ino(&self) -> Ino {
        self.ino
    }

    fn mode(&self) -> Mode {
        Mode::new(S_IFREG | 0o644)
    }

    fn size(&self) -> u64 {
        self.size
    }

    fn read(&self, offset: u64, buffer: &mut [u8]) -> KernelResult<usize> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        let available = self.size.saturating_sub(offset);
        let count = core::cmp::min(
            buffer.len(),
            usize::try_from(available).unwrap_or(usize::MAX),
        );
        for (index, byte) in buffer[..count].iter_mut().enumerate() {
            let position = offset.wrapping_add(index as u64) & 0xff;
            *byte = self.seed.wrapping_add(position as u8);
        }
        Ok(count)
    }
}

pub(super) fn as_ref(mock: &Arc<MockInode>) -> InodeRef {
    Arc::clone(mock) as InodeRef
}

pub(super) fn sparse_ref(inode: &Arc<SparseInode>) -> InodeRef {
    Arc::clone(inode) as InodeRef
}

pub(super) fn page(
    cache: &mut PageCache,
    inode: &Arc<MockInode>,
    index: u64,
) -> KernelResult<Arc<PageBuf>> {
    cache.read_page(ID, &as_ref(inode), index)
}

pub(super) fn pin(
    cache: &mut PageCache,
    inode: &Arc<MockInode>,
    index: u64,
) -> KernelResult<Arc<PageBuf>> {
    pin_id(cache, ID, inode, index)
}

pub(super) fn pin_id(
    cache: &mut PageCache,
    id: CacheId,
    inode: &Arc<MockInode>,
    index: u64,
) -> KernelResult<Arc<PageBuf>> {
    cache.pin_page(id, &as_ref(inode), index)
}
