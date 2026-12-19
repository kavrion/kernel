//! Host tests for the Linux-compatible W^X policy on user mappings.
//!
//! Anonymous private mappings may be `PROT_WRITE | PROT_EXEC` in `mmap` and
//! `mprotect` (libffi/ctypes/JITs); file-backed and device mappings reject it
//! with `EINVAL`.
#![cfg(all(target_os = "linux", target_arch = "x86_64", not(miri)))]

use kernel_abi::Errno;
use kernel_core::KernelError;
use kernel_core::mem::PAGE_SIZE;
use kernel_core::paging::PageTableEntry;

use crate::process::mm::{fault_in_for_test, mmap_for_test, mprotect_for_test, munmap_for_test};
use crate::process::vma::{Vma, VmaKind, VmaTable};

use super::shared_tests::{leaf, open_tmpfs_file, setup, vma_at};
use super::tests::VMA_TEST_LOCK;

const SLOT: usize = crate::process::MAX_PROCESSES - 1;
const PAGE: u64 = PAGE_SIZE as u64;
const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 1 << 1;
const PROT_EXEC: u64 = 1 << 2;
const PROT_RWX: u64 = PROT_READ | PROT_WRITE | PROT_EXEC;
const MAP_SHARED: u64 = 0x01;
const MAP_PRIVATE: u64 = 0x02;
const MAP_ANONYMOUS: u64 = 0x20;

#[test]
fn vma_table_protect_allows_anonymous_wx_and_rejects_file_wx() {
    let mut table = VmaTable::new();
    let anon = Vma::anon(0x1000, 0x2000, PROT_READ as u8);
    let file = Vma::file(0x3000, 0x4000, PROT_READ as u8, (7, 42), 0x3000);
    assert_eq!(table.insert(anon), Ok(()));
    assert_eq!(table.insert(file), Ok(()));

    // Linux allows W+X on anonymous private mappings (libffi/ctypes/JITs).
    assert_eq!(table.protect_range(0x1000, 0x2000, PROT_RWX as u8), Ok(()));
    assert_eq!(
        table.get(0),
        Some(Vma::anon(0x1000, 0x2000, PROT_RWX as u8))
    );

    // File-backed mappings stay W^X-enforced and keep their previous state.
    assert_eq!(
        table.protect_range(0x3000, 0x4000, PROT_RWX as u8),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(table.get(1), Some(file));
}

#[test]
fn vma_table_protect_rejects_mixed_anon_and_file_wx() {
    let mut table = VmaTable::new();
    assert_eq!(table.insert(Vma::anon(0x1000, 0x2000, 1)), Ok(()));
    assert_eq!(
        table.insert(Vma::file(0x2000, 0x3000, 1, (7, 42), 0x2000)),
        Ok(())
    );

    assert_eq!(
        table.protect_range(0x1000, 0x3000, PROT_RWX as u8),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(table.len(), 2);
    assert_eq!(table.get(0), Some(Vma::anon(0x1000, 0x2000, 1)));
    assert_eq!(
        table.get(1),
        Some(Vma::file(0x2000, 0x3000, 1, (7, 42), 0x2000))
    );
}

#[test]
fn anonymous_private_rwx_faults_and_mprotects() {
    let _vma = VMA_TEST_LOCK.lock();
    let _vfs = crate::vfs::TEST_LOCK.lock();
    let (root, _cleanup) = setup();
    let start = mmap_for_test(
        SLOT,
        root,
        SLOT,
        0,
        PAGE,
        PROT_RWX,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0,
    )
    .unwrap();
    let vma = vma_at(SLOT, start).expect("anonymous RWX VMA");
    assert_eq!(vma.kind, VmaKind::Anon);
    assert_eq!(vma.prot as u64, PROT_RWX);
    assert!(!vma.pinned && !vma.shared);

    // Demand paging materializes an executable writable page.
    assert!(fault_in_for_test(SLOT, root, start, true));
    let entry = leaf(root, start);
    assert!(entry.is_user() && entry.is_writable());
    assert_eq!(entry.bits() & PageTableEntry::NO_EXECUTE, 0);

    // RWX -> RX.
    mprotect_for_test(SLOT, root, start, PAGE, PROT_READ | PROT_EXEC).unwrap();
    let entry = leaf(root, start);
    assert!(entry.is_user() && !entry.is_writable());
    assert_eq!(entry.bits() & PageTableEntry::NO_EXECUTE, 0);

    // RX -> RW.
    mprotect_for_test(SLOT, root, start, PAGE, PROT_READ | PROT_WRITE).unwrap();
    let entry = leaf(root, start);
    assert!(entry.is_user() && entry.is_writable());
    assert_ne!(entry.bits() & PageTableEntry::NO_EXECUTE, 0);

    // RW -> RWX.
    mprotect_for_test(SLOT, root, start, PAGE, PROT_RWX).unwrap();
    let entry = leaf(root, start);
    assert!(entry.is_user() && entry.is_writable());
    assert_eq!(entry.bits() & PageTableEntry::NO_EXECUTE, 0);
    munmap_for_test(SLOT, root, start, PAGE).unwrap();
}

#[test]
fn anonymous_prot_none_materializes_rwx() {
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
        &kernel_core::paging::IdentityPageMemory,
        root,
        start
    ));
    mprotect_for_test(SLOT, root, start, PAGE, PROT_RWX).unwrap();
    assert!(fault_in_for_test(SLOT, root, start, true));
    let entry = leaf(root, start);
    assert!(entry.is_user() && entry.is_writable());
    assert_eq!(entry.bits() & PageTableEntry::NO_EXECUTE, 0);
    munmap_for_test(SLOT, root, start, PAGE).unwrap();
}

#[test]
fn file_backed_rwx_is_rejected_by_mmap_and_mprotect() {
    let _vma = VMA_TEST_LOCK.lock();
    let _vfs = crate::vfs::TEST_LOCK.lock();
    let (root, _cleanup) = setup();
    let (fd, _inode, _id) = open_tmpfs_file("wx_file", PAGE);

    assert_eq!(
        mmap_for_test(
            SLOT,
            root,
            SLOT,
            8,
            PAGE,
            PROT_RWX,
            MAP_PRIVATE,
            fd as i64,
            0,
        ),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    assert_eq!(
        mmap_for_test(
            SLOT, root, SLOT, 8, PAGE, PROT_RWX, MAP_SHARED, fd as i64, 0,
        ),
        Err(KernelError::Abi(Errno::EINVAL))
    );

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
    assert_eq!(
        mprotect_for_test(SLOT, root, private, PAGE, PROT_RWX),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    assert_eq!(
        vma_at(SLOT, private).map(|vma| vma.prot as u64),
        Some(PROT_READ | PROT_WRITE)
    );

    let shared = mmap_for_test(
        SLOT, root, SLOT, 0, PAGE, PROT_READ, MAP_SHARED, fd as i64, 0,
    )
    .unwrap();
    assert_eq!(
        mprotect_for_test(SLOT, root, shared, PAGE, PROT_RWX),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    assert_eq!(
        vma_at(SLOT, shared).map(|vma| vma.prot as u64),
        Some(PROT_READ)
    );

    munmap_for_test(SLOT, root, private, PAGE).unwrap();
    munmap_for_test(SLOT, root, shared, PAGE).unwrap();
}

#[test]
fn shared_anonymous_rwx_remains_rejected() {
    let _vma = VMA_TEST_LOCK.lock();
    let _vfs = crate::vfs::TEST_LOCK.lock();
    let (root, _cleanup) = setup();
    assert_eq!(
        mmap_for_test(
            SLOT,
            root,
            SLOT,
            0,
            PAGE,
            PROT_RWX,
            MAP_SHARED | MAP_ANONYMOUS,
            -1,
            0,
        ),
        Err(KernelError::Abi(Errno::EINVAL))
    );
}
