//! Host tests for the large-read page-cache bypass.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use kernel_abi::flags::OpenFlags;
use kernel_abi::types::{Ino, Mode, seek};
use kernel_core::{KernelError, KernelResult};
use kernel_fs::vfs::{Inode, InodeFile, InodeRef, S_IFREG};

use crate::fd::LARGE_READ_BYPASS;
use crate::fd::table::fd_insert;
use crate::fd::{FdObject, FileObject, fd_close, fd_init, fd_lseek, fd_pread, fd_read};

use super::{PARENT, setup};

const FS_ID: u64 = 0xABCD_1234;

/// Sparse inode with a read counter and optional short-read limit.
struct CountingInode {
    ino: Ino,
    id: (u64, u64),
    size: u64,
    seed: u8,
    limit: usize,
    reads: AtomicUsize,
}

impl CountingInode {
    fn new(ino: u64, size: u64, seed: u8, limit: usize) -> Arc<Self> {
        Arc::new(Self {
            ino: Ino::new(ino),
            id: (FS_ID, ino),
            size,
            seed,
            limit,
            reads: AtomicUsize::new(0),
        })
    }

    fn id(&self) -> (u64, u64) {
        self.id
    }

    fn reads(&self) -> usize {
        self.reads.load(Ordering::Relaxed)
    }
}

impl Inode for CountingInode {
    fn ino(&self) -> Ino {
        self.ino
    }

    fn mode(&self) -> Mode {
        Mode::new(S_IFREG | 0o644)
    }

    fn size(&self) -> u64 {
        self.size
    }

    fn cache_id(&self) -> Option<(u64, u64)> {
        Some(self.id)
    }

    fn read(&self, offset: u64, buffer: &mut [u8]) -> KernelResult<usize> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        if offset >= self.size {
            return Ok(0);
        }
        let available = self.size - offset;
        let count = core::cmp::min(
            buffer.len(),
            usize::try_from(available).unwrap_or(usize::MAX),
        );
        let count = core::cmp::min(count, self.limit);
        for (index, byte) in buffer[..count].iter_mut().enumerate() {
            let position = offset.wrapping_add(index as u64) % 251;
            *byte = self.seed.wrapping_add(position as u8);
        }
        Ok(count)
    }
}

fn expected(seed: u8, offset: u64, length: usize) -> Vec<u8> {
    (0..length)
        .map(|index| {
            let position = offset.wrapping_add(index as u64) % 251;
            seed.wrapping_add(position as u8)
        })
        .collect()
}

fn install(ino: Arc<CountingInode>, flags: OpenFlags) -> u64 {
    let inode_ref = Arc::clone(&ino) as InodeRef;
    let file = InodeFile::new(inode_ref, flags);
    fd_insert(
        PARENT,
        FdObject::File(FileObject::new(Box::new(file), None)),
        false,
    )
    .unwrap()
}

#[test]
fn large_read_bypasses_page_cache_for_read_and_pread() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);

    let inode = CountingInode::new(1, 2 * LARGE_READ_BYPASS as u64 + 500, 11, usize::MAX);
    let id = inode.id();
    let fd = install(Arc::clone(&inode), OpenFlags::RDONLY);

    let mut buffer = vec![0u8; LARGE_READ_BYPASS];
    assert_eq!(fd_read(PARENT, fd, &mut buffer).unwrap(), LARGE_READ_BYPASS);
    assert_eq!(buffer, expected(11, 0, LARGE_READ_BYPASS));
    assert_eq!(inode.reads(), 1);
    assert_eq!(
        fd_lseek(PARENT, fd, 0, seek::CUR).unwrap(),
        LARGE_READ_BYPASS as u64
    );

    let mut positional = vec![0u8; LARGE_READ_BYPASS];
    let offset = 4096u64;
    assert_eq!(
        fd_pread(PARENT, fd, &mut positional, offset).unwrap(),
        LARGE_READ_BYPASS
    );
    assert_eq!(positional, expected(11, offset, LARGE_READ_BYPASS));
    assert_eq!(inode.reads(), 2);
    assert_eq!(
        fd_lseek(PARENT, fd, 0, seek::CUR).unwrap(),
        LARGE_READ_BYPASS as u64
    );

    // No page of the unique cache id was inserted by either bypassed read.
    for page in 0..=33u64 {
        assert!(crate::page_cache::resident_page(id, page).is_none());
    }

    fd_close(PARENT, fd).unwrap();
    fd_init(PARENT).unwrap();
}

#[test]
fn read_below_threshold_still_uses_page_cache() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);

    let inode = CountingInode::new(2, 2 * LARGE_READ_BYPASS as u64, 13, usize::MAX);
    let id = inode.id();
    let fd = install(Arc::clone(&inode), OpenFlags::RDONLY);

    let near = LARGE_READ_BYPASS - 1;
    let mut buffer = vec![0u8; near];
    assert_eq!(fd_pread(PARENT, fd, &mut buffer, 0).unwrap(), near);
    assert_eq!(buffer, expected(13, 0, near));
    assert!(inode.reads() > 1);
    let page = crate::page_cache::resident_page(id, 0).unwrap();
    assert_eq!(
        page.as_slice(),
        &expected(13, 0, crate::page_cache::PAGE)[..]
    );

    // Small reads are served by the page cache and advance the cursor.
    assert_eq!(fd_lseek(PARENT, fd, 0, seek::SET).unwrap(), 0);
    let mut small = [0u8; 100];
    assert_eq!(fd_read(PARENT, fd, &mut small).unwrap(), 100);
    assert_eq!(&small[..], &expected(13, 0, 100)[..]);
    let reads_after_small = inode.reads();
    assert_eq!(fd_lseek(PARENT, fd, 0, seek::SET).unwrap(), 0);
    assert_eq!(fd_read(PARENT, fd, &mut small).unwrap(), 100);
    assert_eq!(&small[..], &expected(13, 0, 100)[..]);
    assert_eq!(inode.reads(), reads_after_small);
    assert_eq!(fd_lseek(PARENT, fd, 0, seek::CUR).unwrap(), 100);

    fd_close(PARENT, fd).unwrap();
    fd_init(PARENT).unwrap();
}

#[test]
fn large_read_respects_eof_cursor_and_partial_reads() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);

    // Requested length is above the threshold even though the file is shorter.
    let short_size = LARGE_READ_BYPASS / 2;
    let short = CountingInode::new(3, short_size as u64, 17, usize::MAX);
    let short_id = short.id();
    let fd = install(Arc::clone(&short), OpenFlags::RDONLY);
    let mut buffer = vec![0u8; LARGE_READ_BYPASS];
    assert_eq!(fd_read(PARENT, fd, &mut buffer).unwrap(), short_size);
    assert_eq!(&buffer[..short_size], &expected(17, 0, short_size)[..]);
    assert_eq!(short.reads(), 1);
    assert_eq!(
        fd_lseek(PARENT, fd, 0, seek::CUR).unwrap(),
        short_size as u64
    );
    assert_eq!(fd_read(PARENT, fd, &mut buffer).unwrap(), 0);
    assert_eq!(short.reads(), 1);
    assert!(crate::page_cache::resident_page(short_id, 0).is_none());

    // A positional read clips at EOF and leaves the cursor untouched.
    assert_eq!(
        fd_pread(PARENT, fd, &mut buffer, short_size as u64 - 10).unwrap(),
        10
    );
    assert_eq!(&buffer[..10], &expected(17, short_size as u64 - 10, 10)[..]);
    assert_eq!(short.reads(), 2);
    assert_eq!(
        fd_lseek(PARENT, fd, 0, seek::CUR).unwrap(),
        short_size as u64
    );
    fd_close(PARENT, fd).unwrap();

    // Short reads from the inode return only the bytes delivered.
    let partial = CountingInode::new(4, 2 * LARGE_READ_BYPASS as u64, 19, 1000);
    let partial_id = partial.id();
    let fd = install(Arc::clone(&partial), OpenFlags::RDONLY);
    let mut buffer = vec![0u8; LARGE_READ_BYPASS];
    assert_eq!(fd_read(PARENT, fd, &mut buffer).unwrap(), 1000);
    assert_eq!(&buffer[..1000], &expected(19, 0, 1000)[..]);
    assert_eq!(partial.reads(), 1);
    assert_eq!(fd_lseek(PARENT, fd, 0, seek::CUR).unwrap(), 1000);
    assert_eq!(fd_read(PARENT, fd, &mut buffer).unwrap(), 1000);
    assert_eq!(&buffer[..1000], &expected(19, 1000, 1000)[..]);
    assert_eq!(partial.reads(), 2);
    assert_eq!(fd_lseek(PARENT, fd, 0, seek::CUR).unwrap(), 2000);
    assert!(crate::page_cache::resident_page(partial_id, 0).is_none());

    fd_close(PARENT, fd).unwrap();
    fd_init(PARENT).unwrap();
}

#[test]
fn large_read_rejects_offsets_beyond_signed_off_t() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);

    let inode = CountingInode::new(5, u64::MAX, 23, usize::MAX);
    let fd = install(Arc::clone(&inode), OpenFlags::RDONLY);
    let mut buffer = vec![0u8; LARGE_READ_BYPASS];
    let too_far = i64::MAX as u64 + 1;
    assert_eq!(
        fd_pread(PARENT, fd, &mut buffer, too_far).unwrap_err(),
        KernelError::InvalidArgument
    );
    let overflow = i64::MAX as u64 - 10;
    assert_eq!(
        fd_pread(PARENT, fd, &mut buffer, overflow).unwrap_err(),
        KernelError::InvalidArgument
    );
    assert_eq!(inode.reads(), 0);

    // EOF wins before the signed offset check when the file is small.
    let small = CountingInode::new(6, 16, 29, usize::MAX);
    let small_fd = install(Arc::clone(&small), OpenFlags::RDONLY);
    assert_eq!(fd_pread(PARENT, small_fd, &mut buffer, too_far).unwrap(), 0);
    assert_eq!(small.reads(), 0);

    fd_close(PARENT, fd).unwrap();
    fd_close(PARENT, small_fd).unwrap();
    fd_init(PARENT).unwrap();
}
