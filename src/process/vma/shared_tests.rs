//! Host tests for shared writable file mappings (`MAP_SHARED|PROT_WRITE`).
#![cfg(all(target_os = "linux", target_arch = "x86_64", not(miri)))]

use alloc::sync::Arc;

use kernel_abi::Errno;
use kernel_abi::flags::OpenFlags;
use kernel_abi::types::{Ino, Mode};
use kernel_core::KernelError;
use kernel_core::frame::BitmapFrameAllocator;
use kernel_core::mem::{Frame, PAGE_SIZE};
use kernel_core::paging::{IdentityPageMemory, PageTableBuilder, PageTableEntry, PageTableMemory};
use kernel_fs::vfs::{Inode, InodeRef, S_IFREG};

use crate::process::mm::{
    fault_in_for_test, madvise_for_test, mmap_for_test, mprotect_for_test, munmap_for_test,
};
use crate::process::vma::{Vma, VmaKind, file_sharing_policy};

use super::tests::VMA_TEST_LOCK;

const SLOT: usize = crate::process::MAX_PROCESSES - 1;
const PAGE: u64 = PAGE_SIZE as u64;
const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 1 << 1;
const MAP_SHARED: u64 = 0x01;
const MAP_PRIVATE: u64 = 0x02;
const MAP_ANONYMOUS: u64 = 0x20;

#[cfg(all(target_os = "linux", target_arch = "x86_64", not(miri)))]
mod host_pool {
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicUsize, Ordering};

    const ADDR: usize = 0x0200_0000;
    const LEN: usize = 0x0040_0000;
    const PROT_READ: i32 = 1;
    const PROT_WRITE: i32 = 2;
    const MAP_PRIVATE: i32 = 0x02;
    const MAP_ANONYMOUS: i32 = 0x20;
    const MAP_FIXED_NOREPLACE: i32 = 0x10_0000;

    unsafe extern "C" {
        fn mmap(
            addr: *mut c_void,
            len: usize,
            prot: i32,
            flags: i32,
            fd: i32,
            offset: i64,
        ) -> *mut c_void;
    }

    static POOL: AtomicUsize = AtomicUsize::new(0);

    /// Fixed low host mapping used as the fake physical frame pool.
    pub fn pool() -> (u64, u64) {
        let existing = POOL.load(Ordering::Relaxed);
        if existing != 0 {
            return (existing as u64, LEN as u64);
        }
        // SAFETY: test-only anonymous mapping of a fixed low address below
        // 16 GiB so the identity-mapped allocator can address it; the
        // arguments match the Linux x86_64 mmap ABI.
        let pointer = unsafe {
            mmap(
                ADDR as *mut c_void,
                LEN,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                -1,
                0,
            )
        };
        assert_ne!(pointer as isize, -1, "host frame pool mmap failed");
        assert_eq!(pointer as usize, ADDR);
        POOL.store(pointer as usize, Ordering::Relaxed);
        (pointer as u64, LEN as u64)
    }
}

pub(super) struct Cleanup;

impl Drop for Cleanup {
    fn drop(&mut self) {
        crate::process::reset_slot(SLOT);
        crate::fd::fd_close_all(SLOT);
        crate::init::with_frames(|frames| *frames = BitmapFrameAllocator::new());
    }
}

pub(super) fn setup() -> (Frame, Cleanup) {
    crate::vfs::init().unwrap();
    crate::fd::fd_init(SLOT).unwrap();
    crate::process::reset_slot(SLOT);
    let (base, len) = host_pool::pool();
    let root = crate::init::with_frames(|frames| {
        let regions = [kernel_boot::MemoryRegion {
            start: base,
            len,
            kind: kernel_boot::MemoryKind::Conventional,
        }];
        frames.init(&regions).unwrap();
        let builder = PageTableBuilder::new(IdentityPageMemory, &mut *frames).unwrap();
        builder.root()
    });
    (root, Cleanup)
}

pub(super) fn open_tmpfs_file(name: &str, size: u64) -> (u64, InodeRef, (u64, u64)) {
    let path = alloc::format!("/tmp/{name}");
    let fd = crate::vfs::fd_open(
        SLOT,
        &path,
        OpenFlags::RDWR | OpenFlags::CREAT,
        Mode::new(0o644),
    )
    .unwrap();
    crate::fd::fd_truncate(SLOT, fd, size).unwrap();
    let inode = crate::vfs::fd_inode(SLOT, fd).unwrap();
    let id = inode.cache_id().expect("tmpfs file has a cache identity");
    (fd, inode, id)
}

pub(super) fn vma_at(slot: usize, address: u64) -> Option<Vma> {
    crate::process::with_table(slot, |vmas| {
        vmas.as_slice()
            .iter()
            .flatten()
            .find(|vma| vma.start <= address && address < vma.end)
            .copied()
    })
    .flatten()
}

pub(super) fn leaf(root: Frame, address: u64) -> PageTableEntry {
    let memory = IdentityPageMemory;
    let address = address & !(PAGE - 1);
    let pml4 = memory.table(root).entries[((address >> 39) & 0x1ff) as usize];
    assert!(pml4.is_present() && !pml4.is_huge());
    let pdpt = memory.table(Frame(pml4.address())).entries[((address >> 30) & 0x1ff) as usize];
    assert!(pdpt.is_present() && !pdpt.is_huge());
    let pd = memory.table(Frame(pdpt.address())).entries[((address >> 21) & 0x1ff) as usize];
    assert!(pd.is_present() && !pd.is_huge());
    let entry = memory.table(Frame(pd.address())).entries[((address >> 12) & 0x1ff) as usize];
    assert!(entry.is_present() && !entry.is_huge());
    entry
}

fn write_phys(physical: u64, offset: usize, bytes: &[u8]) {
    assert_ne!(physical, 0);
    assert!(offset + bytes.len() <= PAGE_SIZE);
    // SAFETY: `physical` is the page-aligned address of a page-cache `PageBuf`
    // pinned by the live mapping; the helper writes only inside that page and
    // no Rust reference to the page is live.
    unsafe {
        core::ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            (physical as *mut u8).add(offset),
            bytes.len(),
        );
    }
}

fn read_phys(physical: u64, offset: usize, bytes: &mut [u8]) {
    assert_ne!(physical, 0);
    assert!(offset + bytes.len() <= PAGE_SIZE);
    // SAFETY: `physical` is the page-aligned address of a page-cache `PageBuf`
    // pinned by the live mapping; the helper reads only inside that page.
    unsafe {
        core::ptr::copy_nonoverlapping(
            (physical as *const u8).add(offset),
            bytes.as_mut_ptr(),
            bytes.len(),
        );
    }
}

struct PolicyInode {
    ino: Ino,
    sharable: bool,
}

impl PolicyInode {
    fn inode(ino: u64, sharable: bool) -> InodeRef {
        Arc::new(Self {
            ino: Ino::new(ino),
            sharable,
        })
    }
}

impl Inode for PolicyInode {
    fn ino(&self) -> Ino {
        self.ino
    }

    fn mode(&self) -> Mode {
        Mode::new(S_IFREG | 0o644)
    }

    fn size(&self) -> u64 {
        PAGE
    }

    fn cache_id(&self) -> Option<(u64, u64)> {
        Some((0xdead_beef, self.ino.get()))
    }

    fn cache_sharable(&self) -> bool {
        self.sharable
    }
}

#[test]
fn shared_writable_mapping_shares_pages_and_sees_writes() {
    let _vma = VMA_TEST_LOCK.lock();
    let _vfs = crate::vfs::TEST_LOCK.lock();
    let (root, _cleanup) = setup();
    let (fd, inode, _id) = open_tmpfs_file("shared_rw", 2 * PAGE);
    let baseline = crate::page_cache::stats().refs;

    let first = mmap_for_test(
        SLOT,
        root,
        SLOT,
        0,
        2 * PAGE,
        PROT_READ | PROT_WRITE,
        MAP_SHARED,
        fd as i64,
        0,
    )
    .unwrap();
    let vma = vma_at(SLOT, first).expect("first VMA");
    assert_eq!(vma.kind, VmaKind::File);
    assert!(vma.pinned && vma.shared && vma.shared_dirty);
    let first_leaf = leaf(root, first);
    assert!(first_leaf.is_shared() && first_leaf.is_writable() && first_leaf.is_user());

    let second = mmap_for_test(
        SLOT,
        root,
        SLOT,
        0,
        2 * PAGE,
        PROT_READ,
        MAP_SHARED,
        fd as i64,
        0,
    )
    .unwrap();
    let second_vma = vma_at(SLOT, second).expect("second VMA");
    assert!(second_vma.pinned && second_vma.shared && !second_vma.shared_dirty);
    let second_leaf = leaf(root, second);
    assert!(second_leaf.is_shared() && !second_leaf.is_writable());
    assert_eq!(second_leaf.address(), first_leaf.address());
    assert_eq!(crate::page_cache::stats().refs, baseline + 4);

    write_phys(first_leaf.address().get(), 16, b"shared-write");
    let mut readback = [0u8; 12];
    read_phys(second_leaf.address().get(), 16, &mut readback);
    assert_eq!(&readback, b"shared-write");

    // The writeback helper used by msync updates the inode while mapped.
    let vma = vma_at(SLOT, first).unwrap();
    vma.writeback_shared_range(vma.start, vma.end).unwrap();
    let mut from_inode = [0u8; 12];
    assert_eq!(inode.read(16, &mut from_inode).unwrap(), 12);
    assert_eq!(&from_inode, b"shared-write");

    munmap_for_test(SLOT, root, first, 2 * PAGE).unwrap();
    munmap_for_test(SLOT, root, second, 2 * PAGE).unwrap();
    assert_eq!(crate::page_cache::stats().refs, baseline);
}

#[test]
fn mprotect_ro_to_rw_keeps_shared_pins_and_page() {
    let _vma = VMA_TEST_LOCK.lock();
    let _vfs = crate::vfs::TEST_LOCK.lock();
    let (root, _cleanup) = setup();
    let (fd, inode, _id) = open_tmpfs_file("shared_mprotect", PAGE);
    let baseline = crate::page_cache::stats().refs;
    let start = mmap_for_test(
        SLOT, root, SLOT, 0, PAGE, PROT_READ, MAP_SHARED, fd as i64, 0,
    )
    .unwrap();
    let before = vma_at(SLOT, start).unwrap();
    assert!(before.pinned && before.shared && !before.shared_dirty);
    let before_leaf = leaf(root, start);
    assert!(before_leaf.is_shared() && !before_leaf.is_writable());
    assert_eq!(crate::page_cache::stats().refs, baseline + 1);

    mprotect_for_test(SLOT, root, start, PAGE, PROT_READ | PROT_WRITE).unwrap();
    let after = vma_at(SLOT, start).unwrap();
    assert_eq!(after.prot as u64, PROT_READ | PROT_WRITE);
    assert!(after.pinned && after.shared && after.shared_dirty);
    assert_eq!(crate::page_cache::stats().refs, baseline + 1);
    let after_leaf = leaf(root, start);
    assert_eq!(after_leaf.address(), before_leaf.address());
    assert!(after_leaf.is_shared() && after_leaf.is_writable());

    write_phys(after_leaf.address().get(), 0, b"ok");
    munmap_for_test(SLOT, root, start, PAGE).unwrap();
    let mut data = [0u8; 2];
    assert_eq!(inode.read(0, &mut data).unwrap(), 2);
    assert_eq!(&data, b"ok");
    assert_eq!(crate::page_cache::stats().refs, baseline);
}

#[test]
fn shared_write_is_rejected_without_shared_writable() {
    let _vma = VMA_TEST_LOCK.lock();
    let _vfs = crate::vfs::TEST_LOCK.lock();
    let (root, _cleanup) = setup();

    let plain = PolicyInode::inode(1, false);
    assert_eq!(
        file_sharing_policy(&plain, true, PROT_READ | PROT_WRITE).unwrap_err(),
        KernelError::Abi(Errno::EINVAL)
    );
    assert_eq!(
        file_sharing_policy(&plain, true, PROT_READ).unwrap(),
        (false, false)
    );
    let immutable = PolicyInode::inode(2, true);
    assert_eq!(
        file_sharing_policy(&immutable, true, PROT_READ).unwrap(),
        (true, false)
    );
    assert_eq!(
        file_sharing_policy(&immutable, true, PROT_READ | PROT_WRITE).unwrap_err(),
        KernelError::Abi(Errno::EINVAL)
    );
    assert_eq!(
        file_sharing_policy(&immutable, false, PROT_READ).unwrap(),
        (true, false)
    );
    assert_eq!(
        file_sharing_policy(&immutable, false, PROT_READ | PROT_WRITE).unwrap(),
        (false, false)
    );

    let id = plain.cache_id().unwrap();
    crate::page_cache::register_inode(id, &plain);
    let start = crate::user::USER_HIGH_MMAP_FLOOR;
    assert_eq!(
        crate::process::with_table(SLOT, |vmas| {
            vmas.insert(Vma::file(start, start + PAGE, PROT_READ as u8, id, 0).with_shared(true))
        }),
        Some(Ok(()))
    );
    assert_eq!(
        mprotect_for_test(SLOT, root, start, PAGE, PROT_READ | PROT_WRITE),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    crate::process::reset_slot(SLOT);
}

#[test]
fn teardown_writes_back_and_clips_to_inode_size() {
    let _vma = VMA_TEST_LOCK.lock();
    let _vfs = crate::vfs::TEST_LOCK.lock();
    let (root, _cleanup) = setup();
    let baseline = crate::page_cache::stats().refs;
    let (fd, inode, _id) = open_tmpfs_file("shared_clip", 100);

    let start = mmap_for_test(
        SLOT,
        root,
        SLOT,
        0,
        PAGE,
        PROT_READ | PROT_WRITE,
        MAP_SHARED,
        fd as i64,
        0,
    )
    .unwrap();
    let mapping = leaf(root, start);
    let payload = [0x5a; 100];
    write_phys(mapping.address().get(), 0, &payload);
    // Bytes beyond the current EOF must not extend the file on writeback.
    write_phys(mapping.address().get(), 120, &[0xaa; 16]);
    munmap_for_test(SLOT, root, start, PAGE).unwrap();
    assert_eq!(inode.size(), 100);
    let mut readback = [0u8; 100];
    assert_eq!(inode.read(0, &mut readback).unwrap(), 100);
    assert_eq!(readback, payload);
    assert_eq!(crate::page_cache::stats().refs, baseline);

    let (fd, inode, _id) = open_tmpfs_file("shared_reset", 300);
    let start = mmap_for_test(
        SLOT,
        root,
        SLOT,
        0,
        PAGE,
        PROT_READ | PROT_WRITE,
        MAP_SHARED,
        fd as i64,
        0,
    )
    .unwrap();
    let mapping = leaf(root, start);
    write_phys(mapping.address().get(), 0, b"xyz");
    write_phys(mapping.address().get(), 200, &[0xbb; 8]);
    // Shrink while the mapping is live; the pinned page keeps the old bytes
    // until teardown clips the writeback to the new size.
    crate::fd::fd_truncate(SLOT, fd, 150).unwrap();
    crate::process::reset_slot(SLOT);
    assert_eq!(inode.size(), 150);
    let mut readback = [0u8; 150];
    assert_eq!(inode.read(0, &mut readback).unwrap(), 150);
    assert_eq!(&readback[..3], b"xyz");
    assert_eq!(crate::page_cache::stats().refs, baseline);
}

#[test]
fn private_and_read_only_mappings_keep_their_semantics() {
    let _vma = VMA_TEST_LOCK.lock();
    let _vfs = crate::vfs::TEST_LOCK.lock();
    let (root, _cleanup) = setup();
    let baseline = crate::page_cache::stats().refs;
    let (fd, inode, _id) = open_tmpfs_file("private_ro", PAGE);
    assert_eq!(inode.write(0, b"initial").unwrap(), 7);

    let private = mmap_for_test(
        SLOT,
        root,
        SLOT,
        0,
        PAGE,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE,
        fd as i64,
        0,
    )
    .unwrap();
    let private_vma = vma_at(SLOT, private).unwrap();
    assert!(!private_vma.shared && !private_vma.pinned && !private_vma.shared_dirty);
    assert!(!kernel_core::user_space::user_page_present(
        &IdentityPageMemory,
        root,
        private
    ));
    assert!(fault_in_for_test(SLOT, root, private, true));
    let private_leaf = leaf(root, private);
    assert!(!private_leaf.is_shared() && private_leaf.is_writable());
    write_phys(private_leaf.address().get(), 0, b"private");
    munmap_for_test(SLOT, root, private, PAGE).unwrap();
    let mut data = [0u8; 7];
    assert_eq!(inode.read(0, &mut data).unwrap(), 7);
    assert_eq!(&data, b"initial");

    let shared_ro = mmap_for_test(
        SLOT, root, SLOT, 0, PAGE, PROT_READ, MAP_SHARED, fd as i64, 0,
    )
    .unwrap();
    let shared_vma = vma_at(SLOT, shared_ro).unwrap();
    assert!(shared_vma.shared && shared_vma.pinned && !shared_vma.shared_dirty);
    let shared_leaf = leaf(root, shared_ro);
    assert!(shared_leaf.is_shared() && !shared_leaf.is_writable());
    assert_eq!(crate::page_cache::stats().refs, baseline + 1);
    // Even if the pinned cache page changes, a read-only mapping is not dirty
    // and teardown must not write it back.
    write_phys(shared_leaf.address().get(), 0, b"changed");
    munmap_for_test(SLOT, root, shared_ro, PAGE).unwrap();
    let mut data = [0u8; 7];
    assert_eq!(inode.read(0, &mut data).unwrap(), 7);
    assert_eq!(&data, b"initial");
    assert_eq!(crate::page_cache::stats().refs, baseline);
}

#[test]
fn anonymous_mapping_is_lazy_and_madvise_drops_private_pages() {
    let _vma = VMA_TEST_LOCK.lock();
    let _vfs = crate::vfs::TEST_LOCK.lock();
    let (root, _cleanup) = setup();
    let start = mmap_for_test(
        SLOT,
        root,
        SLOT,
        0,
        2 * PAGE,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0,
    )
    .unwrap();
    assert!(!kernel_core::user_space::user_page_present(
        &IdentityPageMemory,
        root,
        start
    ));
    assert!(!kernel_core::user_space::user_page_present(
        &IdentityPageMemory,
        root,
        start + PAGE
    ));
    assert!(fault_in_for_test(SLOT, root, start, true));
    assert!(fault_in_for_test(SLOT, root, start + PAGE, false));
    let first = leaf(root, start);
    write_phys(first.address().get(), 0, b"lazy");

    madvise_for_test(SLOT, root, start, 2 * PAGE).unwrap();
    assert!(!kernel_core::user_space::user_page_present(
        &IdentityPageMemory,
        root,
        start
    ));
    assert!(!kernel_core::user_space::user_page_present(
        &IdentityPageMemory,
        root,
        start + PAGE
    ));

    assert!(fault_in_for_test(SLOT, root, start, false));
    let reloaded = leaf(root, start);
    let mut bytes = [1u8; 4];
    read_phys(reloaded.address().get(), 0, &mut bytes);
    assert_eq!(&bytes, &[0, 0, 0, 0]);
    munmap_for_test(SLOT, root, start, 2 * PAGE).unwrap();
}

#[test]
fn private_file_mapping_faults_from_page_cache_and_reloads_after_drop() {
    let _vma = VMA_TEST_LOCK.lock();
    let _vfs = crate::vfs::TEST_LOCK.lock();
    let (root, _cleanup) = setup();
    let (fd, inode, _id) = open_tmpfs_file("lazy_private_file", PAGE);
    assert_eq!(inode.write(0, b"initial").unwrap(), 7);

    let start = mmap_for_test(
        SLOT,
        root,
        SLOT,
        0,
        PAGE,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE,
        fd as i64,
        0,
    )
    .unwrap();
    assert!(!kernel_core::user_space::user_page_present(
        &IdentityPageMemory,
        root,
        start
    ));
    assert!(fault_in_for_test(SLOT, root, start, true));
    let mapping = leaf(root, start);
    assert!(!mapping.is_shared() && mapping.is_writable());
    let mut bytes = [0u8; 7];
    read_phys(mapping.address().get(), 0, &mut bytes);
    assert_eq!(&bytes, b"initial");
    write_phys(mapping.address().get(), 0, b"changed");

    madvise_for_test(SLOT, root, start, PAGE).unwrap();
    assert!(!kernel_core::user_space::user_page_present(
        &IdentityPageMemory,
        root,
        start
    ));
    assert!(fault_in_for_test(SLOT, root, start, false));
    let reloaded = leaf(root, start);
    read_phys(reloaded.address().get(), 0, &mut bytes);
    assert_eq!(&bytes, b"initial");
    let mut disk = [0u8; 7];
    assert_eq!(inode.read(0, &mut disk).unwrap(), 7);
    assert_eq!(&disk, b"initial");
    munmap_for_test(SLOT, root, start, PAGE).unwrap();
}

#[test]
fn mprotect_grants_access_to_untouched_lazy_anonymous_pages() {
    let _vma = VMA_TEST_LOCK.lock();
    let _vfs = crate::vfs::TEST_LOCK.lock();
    let (root, _cleanup) = setup();
    let start = mmap_for_test(
        SLOT,
        root,
        SLOT,
        0,
        PAGE,
        0,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0,
    )
    .unwrap();
    assert!(!kernel_core::user_space::user_page_present(
        &IdentityPageMemory,
        root,
        start
    ));
    mprotect_for_test(SLOT, root, start, PAGE, PROT_READ | PROT_WRITE).unwrap();
    assert!(!kernel_core::user_space::user_page_present(
        &IdentityPageMemory,
        root,
        start
    ));
    assert!(fault_in_for_test(SLOT, root, start, true));
    assert!(leaf(root, start).is_writable());
    mprotect_for_test(SLOT, root, start, PAGE, PROT_READ).unwrap();
    assert!(!leaf(root, start).is_writable());
    munmap_for_test(SLOT, root, start, PAGE).unwrap();
}

#[test]
fn zero_writeback_keeps_sparse_ranges_and_persists_overwrites() {
    let _vma = VMA_TEST_LOCK.lock();
    let _vfs = crate::vfs::TEST_LOCK.lock();
    let (root, _cleanup) = setup();
    let (fd, inode, _id) = open_tmpfs_file("shared_zero", 2 * PAGE);
    assert_eq!(inode.write(0, b"nonzero").unwrap(), 7);

    let start = mmap_for_test(
        SLOT,
        root,
        SLOT,
        0,
        2 * PAGE,
        PROT_READ | PROT_WRITE,
        MAP_SHARED,
        fd as i64,
        0,
    )
    .unwrap();
    let mapping = leaf(root, start);
    // Overwrite the first bytes with zeros; leave the second page untouched.
    write_phys(mapping.address().get(), 0, &[0u8; 7]);
    munmap_for_test(SLOT, root, start, 2 * PAGE).unwrap();

    let mut data = [0xffu8; 7];
    assert_eq!(inode.read(0, &mut data).unwrap(), 7);
    assert_eq!(&data, &[0u8; 7]);
    let mut untouched = [0xffu8; 16];
    let read = inode.read(PAGE - 8, &mut untouched).unwrap();
    assert_eq!(read, 16);
    assert!(untouched.iter().all(|byte| *byte == 0));
}
