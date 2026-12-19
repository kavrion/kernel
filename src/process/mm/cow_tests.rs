//! Host tests for copy-on-write address-space cloning.
#![cfg(all(target_os = "linux", target_arch = "x86_64", not(miri)))]

use kernel_core::arch::x86_64::syscall::USER_BASE;
use kernel_core::frame::BitmapFrameAllocator;
use kernel_core::mem::{Frame, PAGE_SIZE};
use kernel_core::paging::{IdentityPageMemory, PageTableEntry};
use kernel_core::user_space::USER_HIGH_BASE;

use crate::process::vma::{Vma, with_table};

use super::super::{MEM_LOCK, PAGE, mprotect_for_test};
use super::{
    COW_PAGE, COW_WRITE, break_cow_page_locked, clone_address_space_cow, cow_refs,
    destroy_address_space_cow, has_cow_bit, leaf_slot, root_is_registered, unmap_user_range_cow,
};

const SLOT: usize = crate::process::MAX_PROCESSES - 1;
const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 1 << 1;

mod host_pool {
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicUsize, Ordering};

    const ADDR: usize = 0x0400_0000;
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

    pub fn pool() -> (u64, u64) {
        let existing = POOL.load(Ordering::Relaxed);
        if existing != 0 {
            return (existing as u64, LEN as u64);
        }
        // SAFETY: test-only anonymous mapping at a fixed address below 16 GiB
        // so the identity-backed frame allocator can address it; arguments
        // match the Linux x86_64 mmap ABI.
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

struct Cleanup;

impl Drop for Cleanup {
    fn drop(&mut self) {
        crate::process::reset_slot(SLOT);
        crate::init::with_frames(|frames| *frames = BitmapFrameAllocator::new());
    }
}

fn setup() -> (Frame, Cleanup) {
    crate::process::reset_slot(SLOT);
    let (base, len) = host_pool::pool();
    let root = crate::init::with_frames(|frames| {
        let regions = [kernel_boot::MemoryRegion {
            start: base,
            len,
            kind: kernel_boot::MemoryKind::Conventional,
        }];
        frames.init(&regions).unwrap();
        let builder =
            kernel_core::paging::PageTableBuilder::new(IdentityPageMemory, &mut *frames).unwrap();
        builder.root()
    });
    crate::user::map_anon(root, USER_BASE, USER_BASE + PAGE).unwrap();
    crate::user::map_anon(root, USER_HIGH_BASE, USER_HIGH_BASE + PAGE).unwrap();
    (root, Cleanup)
}

fn leaf(root: Frame, address: u64) -> PageTableEntry {
    let memory = IdentityPageMemory;
    let (_, _, entry) = leaf_slot(&memory, root, address & !(PAGE - 1))
        .unwrap()
        .expect("present leaf");
    entry
}

fn read_phys(frame: Frame, bytes: &mut [u8]) {
    assert!(bytes.len() <= PAGE_SIZE);
    // SAFETY: frame comes from the host pool mapped at its physical address;
    // the test reads only inside the frame.
    unsafe {
        core::ptr::copy_nonoverlapping(
            frame.start().get() as *const u8,
            bytes.as_mut_ptr(),
            bytes.len(),
        );
    }
}

fn write_phys(frame: Frame, bytes: &[u8]) {
    assert!(bytes.len() <= PAGE_SIZE);
    // SAFETY: frame comes from the host pool mapped at its physical address;
    // the test writes only inside the frame.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), frame.start().get() as *mut u8, bytes.len());
    }
}

fn free_frames() -> (usize, usize, usize) {
    crate::init::with_frames(|frames| {
        (
            frames.free_frames(),
            frames.double_frees(),
            frames.invalid_frees(),
        )
    })
}

#[test]
fn fork_clone_shares_private_pages_with_cow_markers() {
    let _vma = crate::process::vma::VMA_TEST_LOCK.lock();
    let (root, _cleanup) = setup();
    let low = USER_BASE;
    let high = USER_HIGH_BASE;
    let low_frame = Frame(leaf(root, low).address());
    let high_frame = Frame(leaf(root, high).address());
    write_phys(low_frame, b"low-parent");
    write_phys(high_frame, b"high-parent");
    assert!(leaf(root, low).is_writable());
    assert!(leaf(root, high).is_writable());

    let child = clone_address_space_cow(root).unwrap();
    assert_ne!(root, child);
    for address in [low, high] {
        let parent_entry = leaf(root, address);
        let child_entry = leaf(child, address);
        assert_eq!(parent_entry.address(), child_entry.address());
        assert!(!parent_entry.is_writable());
        assert!(!child_entry.is_writable());
        assert!(has_cow_bit(parent_entry));
        assert!(has_cow_bit(child_entry));
        assert_ne!(parent_entry.bits() & COW_WRITE, 0);
        assert_ne!(child_entry.bits() & COW_WRITE, 0);
        assert_eq!(cow_refs(Frame(parent_entry.address())), 2);
    }
    let mut bytes = [0u8; 10];
    read_phys(low_frame, &mut bytes);
    assert_eq!(&bytes, b"low-parent");

    destroy_address_space_cow(child);
    let parent_entry = leaf(root, low);
    assert_eq!(cow_refs(Frame(parent_entry.address())), 1);
    assert!(has_cow_bit(parent_entry));
    destroy_address_space_cow(root);
    assert!(!root_is_registered(child));
    assert!(!root_is_registered(root));
    let (_, doubles, invalid) = free_frames();
    assert_eq!(doubles, 0);
    assert_eq!(invalid, 0);
}

#[test]
fn cow_write_fault_copies_and_isolates_pages() {
    let _vma = crate::process::vma::VMA_TEST_LOCK.lock();
    let (root, _cleanup) = setup();
    let page = USER_HIGH_BASE;
    let old_frame = Frame(leaf(root, page).address());
    write_phys(old_frame, b"parent-data");
    let child = clone_address_space_cow(root).unwrap();
    let shared = Frame(leaf(child, page).address());
    assert_eq!(shared, old_frame);
    assert_eq!(cow_refs(shared), 2);
    let allocated_before = crate::init::with_frames(|frames| frames.allocated_frames());

    {
        let _mem = MEM_LOCK.lock();
        assert!(break_cow_page_locked(child, page));
    }
    let child_entry = leaf(child, page);
    assert!(child_entry.is_writable());
    assert_eq!(child_entry.bits() & (COW_PAGE | COW_WRITE), 0);
    let child_frame = Frame(child_entry.address());
    assert_ne!(child_frame, old_frame);
    assert_eq!(cow_refs(old_frame), 1);
    write_phys(child_frame, b"child-data");
    let mut child_bytes = [0u8; 10];
    let mut parent_bytes = [0u8; 11];
    read_phys(child_frame, &mut child_bytes);
    read_phys(old_frame, &mut parent_bytes);
    assert_eq!(&child_bytes, b"child-data");
    assert_eq!(&parent_bytes, b"parent-data");

    let allocated_mid = crate::init::with_frames(|frames| frames.allocated_frames());
    assert_eq!(allocated_mid, allocated_before + 1);
    {
        let _mem = MEM_LOCK.lock();
        assert!(break_cow_page_locked(root, page));
    }
    let parent_entry = leaf(root, page);
    assert!(parent_entry.is_writable());
    assert_eq!(parent_entry.bits() & (COW_PAGE | COW_WRITE), 0);
    assert_eq!(parent_entry.address().get(), old_frame.start().get());
    assert_eq!(cow_refs(old_frame), 0);
    let allocated_after = crate::init::with_frames(|frames| frames.allocated_frames());
    assert_eq!(allocated_after, allocated_mid);
    write_phys(old_frame, b"parent-new");
    read_phys(old_frame, &mut parent_bytes);
    assert_eq!(&parent_bytes[..10], b"parent-new");

    destroy_address_space_cow(child);
    destroy_address_space_cow(root);
    let (_, doubles, invalid) = free_frames();
    assert_eq!(doubles, 0);
    assert_eq!(invalid, 0);
}

#[test]
fn cow_unmap_and_destroy_release_references_once() {
    let _vma = crate::process::vma::VMA_TEST_LOCK.lock();
    let (root, _cleanup) = setup();
    let page = USER_HIGH_BASE;
    let frame = Frame(leaf(root, page).address());
    let child = clone_address_space_cow(root).unwrap();
    assert_eq!(cow_refs(frame), 2);
    let free_before = crate::init::with_frames(|frames| frames.free_frames());
    {
        let _mem = MEM_LOCK.lock();
        unmap_user_range_cow(child, page, page + PAGE).unwrap();
    }
    assert_eq!(cow_refs(frame), 1);
    let free_after_unmap = crate::init::with_frames(|frames| frames.free_frames());
    assert_eq!(free_after_unmap, free_before);
    let memory = IdentityPageMemory;
    assert!(leaf_slot(&memory, child, page).unwrap().is_none());

    destroy_address_space_cow(child);
    assert_eq!(cow_refs(frame), 1);
    assert!(leaf(root, page).is_present());
    destroy_address_space_cow(root);
    assert_eq!(cow_refs(frame), 0);
    let (_, doubles, invalid) = free_frames();
    assert_eq!(doubles, 0);
    assert_eq!(invalid, 0);
}

#[test]
fn mprotect_keeps_cow_pages_read_only_until_write() {
    let _vma = crate::process::vma::VMA_TEST_LOCK.lock();
    let (root, _cleanup) = setup();
    let page = USER_HIGH_BASE;
    with_table(SLOT, |table| {
        table
            .insert(Vma::anon(page, page + PAGE, (PROT_READ | PROT_WRITE) as u8))
            .unwrap();
    });
    let child = clone_address_space_cow(root).unwrap();
    assert!(leaf(root, page).bits() & COW_WRITE != 0);

    mprotect_for_test(SLOT, root, page, PAGE, PROT_READ | PROT_WRITE).unwrap();
    let after_rw = leaf(root, page);
    assert!(!after_rw.is_writable());
    assert!(has_cow_bit(after_rw));
    assert_ne!(after_rw.bits() & COW_WRITE, 0);

    mprotect_for_test(SLOT, root, page, PAGE, PROT_READ).unwrap();
    let after_read = leaf(root, page);
    assert!(!after_read.is_writable());
    assert!(has_cow_bit(after_read));
    assert_eq!(after_read.bits() & COW_WRITE, 0);

    mprotect_for_test(SLOT, root, page, PAGE, PROT_READ | PROT_WRITE).unwrap();
    let after_rw = leaf(root, page);
    assert!(!after_rw.is_writable());
    assert_ne!(after_rw.bits() & COW_WRITE, 0);
    destroy_address_space_cow(child);
    destroy_address_space_cow(root);
}

#[test]
fn low_and_high_frames_survive_protection_faults() {
    let _vma = crate::process::vma::VMA_TEST_LOCK.lock();
    let (root, _cleanup) = setup();
    let child = clone_address_space_cow(root).unwrap();
    for address in [USER_BASE, USER_HIGH_BASE] {
        let entry = leaf(root, address);
        let frame = Frame(entry.address());
        assert_eq!(cow_refs(frame), 2);
        let _mem = MEM_LOCK.lock();
        assert!(break_cow_page_locked(root, address));
    }
    let mut seen = [0u64; 2];
    seen[0] = leaf(root, USER_BASE).address().get();
    seen[1] = leaf(root, USER_HIGH_BASE).address().get();
    assert_ne!(seen[0], leaf(child, USER_BASE).address().get());
    assert_ne!(seen[1], leaf(child, USER_HIGH_BASE).address().get());
    assert!(leaf(child, USER_BASE).bits() & COW_PAGE != 0);
    destroy_address_space_cow(child);
    destroy_address_space_cow(root);
}
