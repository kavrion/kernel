//! Host test that materializes the synthetic static PIE through `dynamic::load`.

use core::ffi::c_void;

use super::test_support::{
    RW_MARKER, RW_PAGE_OFFSET, RW_VADDR, RX_MARKER, RX_OFFSET, static_pie_image,
};
use super::*;
use alloc::string::String;
use kernel_boot::{MemoryKind, MemoryRegion};
use kernel_core::arch::x86_64::syscall::USER_BASE;
use kernel_core::frame::BitmapFrameAllocator;
use kernel_core::mem::{Frame, PAGE_SIZE};
use kernel_core::paging::{IdentityPageMemory, PageTableBuilder, PageTableEntry, PageTableMemory};
use kernel_libs::elf::Elf64Header;

const MAP_POOL_ADDR: usize = 0x0800_0000;
const MAP_POOL_LEN: usize = 16 * 1024 * 1024;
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

fn map_pool() -> u64 {
    // SAFETY: test-only anonymous mapping of a fixed low address below
    // 16 GiB so the identity-mapped frame backend can address it; the
    // arguments match the Linux x86_64 mmap ABI.
    let pointer = unsafe {
        mmap(
            MAP_POOL_ADDR as *mut c_void,
            MAP_POOL_LEN,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
            -1,
            0,
        )
    };
    assert_ne!(pointer as isize, -1, "host frame pool mmap failed");
    assert_eq!(pointer as usize, MAP_POOL_ADDR);
    pointer as u64
}

fn leaf(memory: &IdentityPageMemory, root: Frame, address: u64) -> PageTableEntry {
    let address = address & !(PAGE_SIZE as u64 - 1);
    let pml4 = memory.table(root).entries[((address >> 39) & 0x1ff) as usize];
    assert!(pml4.is_present() && !pml4.is_huge());
    let pdpt = memory.table(Frame(pml4.address())).entries[((address >> 30) & 0x1ff) as usize];
    assert!(pdpt.is_present() && !pdpt.is_huge());
    let pd = memory.table(Frame(pdpt.address())).entries[((address >> 21) & 0x1ff) as usize];
    assert!(pd.is_present() && !pd.is_huge());
    memory.table(Frame(pd.address())).entries[((address >> 12) & 0x1ff) as usize]
}

#[test]
fn static_pie_load_maps_bias_wx_segments_entry_brk_and_stack() {
    let base = map_pool();
    let mut frames = BitmapFrameAllocator::new();
    let regions = [MemoryRegion {
        start: base,
        len: MAP_POOL_LEN as u64,
        kind: MemoryKind::Conventional,
    }];
    frames.init(&regions).expect("frame allocator");
    let mut builder = PageTableBuilder::new(IdentityPageMemory, &mut frames).expect("builder");

    let image = static_pie_image();
    let header = Elf64Header::parse(&image).expect("header");
    let plan = dynamic::plan_main(&header, &image).expect("plan");
    let values = auxv_for(&plan, None);
    let argv = [String::from("ldconfig")];
    let envp = [String::from("PATH=/usr/bin")];
    let random = [0x11u8; 16];
    let stack =
        dynamic::build_stack(&argv, &envp, "/usr/bin/ldconfig", &values, &random).expect("stack");
    let loaded = dynamic::load(&mut builder, &image, &plan, None, &stack).expect("load");

    assert_eq!(loaded.entry, plan.entry);
    assert_eq!(loaded.entry, USER_BASE + RX_OFFSET as u64);
    assert_eq!(loaded.brk, USER_BASE + 0x5000);
    assert_eq!(loaded.stack_top, stack.start);

    let root = builder.root();
    let memory = IdentityPageMemory;

    let ro = leaf(&memory, root, plan.bias);
    assert!(ro.is_present() && ro.is_user() && !ro.is_writable());
    assert_ne!(ro.bits() & PageTableEntry::NO_EXECUTE, 0);

    let rx = leaf(&memory, root, plan.bias + RX_OFFSET as u64);
    assert!(rx.is_present() && rx.is_user() && !rx.is_writable());
    assert_eq!(rx.bits() & PageTableEntry::NO_EXECUTE, 0);
    let physical = rx.address().get();
    // SAFETY: `physical` addresses one page inside the fixed host frame pool,
    // which is normal readable host memory, and the loader is finished with
    // that page while this slice is alive.
    let marker = unsafe { core::slice::from_raw_parts(physical as *const u8, RX_MARKER.len()) };
    assert_eq!(marker, &RX_MARKER[..]);

    let rw = leaf(
        &memory,
        root,
        plan.bias + (RW_VADDR as u64 & !(PAGE_SIZE as u64 - 1)),
    );
    assert!(rw.is_present() && rw.is_user() && rw.is_writable());
    assert_ne!(rw.bits() & PageTableEntry::NO_EXECUTE, 0);
    let rw_physical = rw.address().get();
    // SAFETY: `rw_physical` addresses one page inside the fixed host frame
    // pool, which is normal readable host memory, and the loader is finished
    // with that page while this slice is alive. The segment data starts at
    // `RW_PAGE_OFFSET` inside the page because `vaddr - offset` is one page.
    let rw_marker = unsafe {
        core::slice::from_raw_parts(
            (rw_physical as *const u8).add(RW_PAGE_OFFSET),
            RW_MARKER.len(),
        )
    };
    assert_eq!(rw_marker, &RW_MARKER[..]);

    let stack_page = leaf(&memory, root, stack.start & !(PAGE_SIZE as u64 - 1));
    assert!(stack_page.is_present() && stack_page.is_user() && stack_page.is_writable());
    assert_ne!(stack_page.bits() & PageTableEntry::NO_EXECUTE, 0);
}
