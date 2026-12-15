//! Host tests for the F6 syscall shims: ioprio, fchdir, splice, mremap and the
//! edge-triggered epoll/oneshot behavior at descriptor level.

use kernel_abi::Errno;
use kernel_abi::flags::OpenFlags;
use kernel_abi::syscall::{ioprio as ioprio_abi, nr};
use kernel_abi::types::{Mode, seek};
use kernel_core::user_space::USER_HIGH_BASE;

use crate::fd::{fd_close, fd_close_all, fd_init, fd_lseek, fd_pipe, fd_pread, fd_read, fd_write};
use crate::process::test_support;
use crate::process::{Vma, VmaKind, VmaTable, with_table};
use crate::syscall::dispatch;
use crate::syscall::fchdir::fchdir_target;
use crate::syscall::ioprio::validate_ioprio_value;
use crate::syscall::splice::{SPLICE_F_NONBLOCK, splice_with_offsets};

const SLOT: usize = 0;

fn setup() {
    crate::vfs::init().unwrap();
    fd_init(SLOT).unwrap();
}

fn cleanup() {
    fd_close_all(SLOT);
    fd_init(SLOT).unwrap();
}

#[test]
fn ioprio_validation_and_roundtrip() {
    let none = 0u64;
    let be = u64::from(ioprio_abi::prio_value(ioprio_abi::CLASS_BE, 4));
    let idle = u64::from(ioprio_abi::prio_value(ioprio_abi::CLASS_IDLE, 0));
    let rt = u64::from(ioprio_abi::prio_value(ioprio_abi::CLASS_RT, 0));
    assert_eq!(validate_ioprio_value(none, false), Ok(0));
    assert_eq!(validate_ioprio_value(be, false), Ok(be as u16));
    assert_eq!(validate_ioprio_value(idle, false), Ok(idle as u16));
    assert_eq!(validate_ioprio_value(rt, false), Err(Errno::EPERM));
    assert_eq!(validate_ioprio_value(rt, true), Ok(rt as u16));
    let idle_data = u64::from(ioprio_abi::prio_value(ioprio_abi::CLASS_IDLE, 5));
    assert_eq!(
        validate_ioprio_value(idle_data, false),
        Ok(idle_data as u16)
    );
    // NONE and IDLE carry no data; BE/RT levels stop at 7; classes > 3 fail.
    for bad in [
        1u64,
        u64::from(ioprio_abi::prio_value(ioprio_abi::CLASS_BE, 8)),
        0x8000,
        u64::MAX,
    ] {
        assert_eq!(validate_ioprio_value(bad, true), Err(Errno::EINVAL));
    }

    let _table = test_support::TABLE_TEST_LOCK.lock();
    test_support::clear();
    assert_eq!(dispatch(nr::IOPRIO_GET, 1, 0, 0, 0, 0, 0), 0);
    assert_eq!(dispatch(nr::IOPRIO_SET, 1, 0, be, 0, 0, 0), 0);
    assert_eq!(dispatch(nr::IOPRIO_GET, 1, 0, 0, 0, 0, 0), be as i64);
    assert_eq!(dispatch(nr::IOPRIO_SET, 1, 0, idle, 0, 0, 0), 0);
    assert_eq!(dispatch(nr::IOPRIO_GET, 1, 0, 0, 0, 0, 0), idle as i64);
    // Group/user selectors resolve the pseudo current process without a table.
    assert_eq!(dispatch(nr::IOPRIO_GET, 2, 0, 0, 0, 0, 0), idle as i64);
    assert_eq!(dispatch(nr::IOPRIO_GET, 3, 0, 0, 0, 0, 0), idle as i64);
    assert_eq!(dispatch(nr::IOPRIO_SET, 1, 0, none, 0, 0, 0), 0);
    assert_eq!(dispatch(nr::IOPRIO_GET, 1, 0, 0, 0, 0, 0), 0);

    // Errors: unknown selector, bad priority, missing task.
    for which in [0u64, 4, u64::MAX] {
        assert_eq!(
            dispatch(nr::IOPRIO_SET, which, 0, be, 0, 0, 0),
            Errno::EINVAL.as_i64()
        );
        assert_eq!(
            dispatch(nr::IOPRIO_GET, which, 0, 0, 0, 0, 0),
            Errno::EINVAL.as_i64()
        );
    }
    assert_eq!(
        dispatch(nr::IOPRIO_SET, 1, 0, 0x8000, 0, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::IOPRIO_SET, 1, 99, be, 0, 0, 0),
        Errno::ESRCH.as_i64()
    );
    assert_eq!(
        dispatch(nr::IOPRIO_GET, 1, 99, 0, 0, 0, 0),
        Errno::ESRCH.as_i64()
    );
    // RT as the pre-init pseudo root succeeds.
    assert_eq!(dispatch(nr::IOPRIO_SET, 1, 0, rt, 0, 0, 0), 0);
    assert_eq!(dispatch(nr::IOPRIO_GET, 1, 0, 0, 0, 0, 0), rt as i64);
    assert_eq!(dispatch(nr::IOPRIO_SET, 1, 0, none, 0, 0, 0), 0);
    // fork inherits the priority through inherit_priority.
    assert_eq!(dispatch(nr::IOPRIO_SET, 1, 0, be, 0, 0, 0), 0);
    crate::syscall::inherit_priority(1, 41);
    assert_eq!(crate::process::ProcessInfo::ioprio_of(41), be as u16);
    crate::process::ProcessInfo::set_ioprio_of(41, 0);
    assert_eq!(dispatch(nr::IOPRIO_SET, 1, 0, none, 0, 0, 0), 0);
    test_support::clear();
}

#[test]
fn fchdir_requires_a_directory_descriptor() {
    let _vfs = crate::vfs::TEST_LOCK.lock();
    setup();
    assert_eq!(
        dispatch(nr::FCHDIR, 63, 0, 0, 0, 0, 0),
        Errno::EBADF.as_i64()
    );
    let file = crate::vfs::open("/hello.txt", OpenFlags::RDONLY, Mode::new(0o644)).unwrap();
    assert_eq!(
        dispatch(nr::FCHDIR, file, 0, 0, 0, 0, 0),
        Errno::ENOTDIR.as_i64()
    );
    fd_close(SLOT, file).unwrap();
    let dir = crate::vfs::open(
        "/tmp",
        OpenFlags::RDONLY | OpenFlags::DIRECTORY,
        Mode::new(0o755),
    )
    .unwrap();
    // Valid directory, but host tests have no live process table.
    assert_eq!(
        dispatch(nr::FCHDIR, dir, 0, 0, 0, 0, 0),
        Errno::EAGAIN.as_i64()
    );
    fd_close(SLOT, dir).unwrap();
    cleanup();
    assert_eq!(fchdir_target("/mnt/tmp", "/mnt").as_deref(), Ok("/mnt/tmp"));
    assert_eq!(fchdir_target("/tmp", "/mnt"), Err(Errno::ENOENT));
}

#[test]
fn splice_copies_pipe_to_file_and_file_to_pipe() {
    let _vfs = crate::vfs::TEST_LOCK.lock();
    setup();
    let out = crate::vfs::open(
        "/tmp/splice-out",
        OpenFlags::RDWR | OpenFlags::CREAT | OpenFlags::TRUNC,
        Mode::new(0o600),
    )
    .unwrap();
    let (read_end, write_end) = fd_pipe(SLOT, false, false).unwrap();
    assert_eq!(fd_write(SLOT, write_end, b"abcdef").unwrap(), 6);
    assert_eq!(dispatch(nr::SPLICE, read_end, 0, out, 0, 4, 0), 4);
    assert_eq!(fd_lseek(SLOT, out, 0, seek::CUR).unwrap(), 4);
    let mut buffer = [0u8; 8];
    let mut raw = [0u8; 8];
    assert_eq!(fd_pread(SLOT, out, &mut raw[..4], 0).unwrap(), 4);
    assert_eq!(&raw[..4], b"abcd");
    // Remaining pipe bytes follow the file cursor.
    assert_eq!(dispatch(nr::SPLICE, read_end, 0, out, 0, 8, 0), 2);
    assert_eq!(fd_lseek(SLOT, out, 0, seek::CUR).unwrap(), 6);

    let hello = crate::vfs::open("/hello.txt", OpenFlags::RDONLY, Mode::new(0o644)).unwrap();
    let (read2, write2) = fd_pipe(SLOT, false, false).unwrap();
    assert_eq!(dispatch(nr::SPLICE, hello, 0, write2, 0, 5, 0), 5);
    assert_eq!(fd_lseek(SLOT, hello, 0, seek::CUR).unwrap(), 5);
    assert_eq!(fd_read(SLOT, read2, &mut buffer[..5]).unwrap(), 5);
    assert_eq!(&buffer[..5], b"hello");

    // Explicit offsets leave both file cursors untouched.
    let mut out_buffer = [0u8; 8];
    assert_eq!(fd_write(SLOT, write_end, b"XYZ").unwrap(), 3);
    let outcome = splice_with_offsets(SLOT, read_end, None, out, Some(10), 3, 0).unwrap();
    assert_eq!(outcome.total, 3);
    assert_eq!(outcome.out_offset, Some(13));
    assert_eq!(crate::fd::fd_lseek(SLOT, out, 0, seek::CUR).unwrap(), 6);
    assert_eq!(fd_pread(SLOT, out, &mut out_buffer[..3], 10).unwrap(), 3);
    assert_eq!(&out_buffer[..3], b"XYZ");

    let (read3, write3) = fd_pipe(SLOT, false, false).unwrap();
    let before = fd_lseek(SLOT, hello, 0, seek::CUR).unwrap();
    let outcome = splice_with_offsets(SLOT, hello, Some(6), write3, None, 5, 0).unwrap();
    assert_eq!(outcome.total, 5);
    assert_eq!(outcome.in_offset, Some(11));
    assert_eq!(fd_lseek(SLOT, hello, 0, seek::CUR).unwrap(), before);
    assert_eq!(fd_read(SLOT, read3, &mut out_buffer[..5]).unwrap(), 5);
    assert_eq!(&out_buffer[..5], b"from ");

    // EOF leaves both offsets unchanged and reports zero.
    assert_eq!(fd_lseek(SLOT, hello, 0, seek::END).unwrap(), 17);
    let cursor = fd_lseek(SLOT, hello, 0, seek::CUR).unwrap();
    assert_eq!(dispatch(nr::SPLICE, hello, 0, write3, 0, 4, 0), 0);
    assert_eq!(fd_lseek(SLOT, hello, 0, seek::CUR).unwrap(), cursor);

    for fd in [
        out, read_end, write_end, hello, read2, write2, read3, write3,
    ] {
        fd_close(SLOT, fd).unwrap();
    }
    cleanup();
}

#[test]
fn splice_validates_flags_descriptors_and_offsets() {
    let _vfs = crate::vfs::TEST_LOCK.lock();
    setup();
    let hello = crate::vfs::open("/hello.txt", OpenFlags::RDONLY, Mode::new(0o644)).unwrap();
    let out = crate::vfs::open(
        "/tmp/splice-validation",
        OpenFlags::RDWR | OpenFlags::CREAT | OpenFlags::TRUNC,
        Mode::new(0o600),
    )
    .unwrap();
    let (read_end, write_end) = fd_pipe(SLOT, false, false).unwrap();

    // Both regular files: Linux requires one pipe.
    assert_eq!(
        dispatch(nr::SPLICE, hello, 0, out, 0, 4, 0),
        Errno::EINVAL.as_i64()
    );
    // Unknown flag bit.
    assert_eq!(
        dispatch(nr::SPLICE, read_end, 0, out, 0, 4, 0x10),
        Errno::EINVAL.as_i64()
    );
    // Offsets are only valid for regular files.
    assert_eq!(
        dispatch(nr::SPLICE, read_end, 1, out, 0, 4, 0),
        Errno::ESPIPE.as_i64()
    );
    assert_eq!(
        dispatch(nr::SPLICE, hello, 0, write_end, 1, 4, 0),
        Errno::ESPIPE.as_i64()
    );
    // Closed descriptor and direction errors.
    assert_eq!(
        dispatch(nr::SPLICE, 63, 0, out, 0, 4, 0),
        Errno::EBADF.as_i64()
    );
    assert_eq!(
        dispatch(nr::SPLICE, write_end, 0, out, 0, 4, 0),
        Errno::EBADF.as_i64()
    );
    assert_eq!(
        dispatch(nr::SPLICE, hello, 0, read_end, 0, 4, 0),
        Errno::EBADF.as_i64()
    );
    assert_eq!(
        dispatch(nr::SPLICE, read_end, 0, hello, 0, 4, 0),
        Errno::EBADF.as_i64()
    );
    // Non-blocking empty pipe and full pipe return EAGAIN without moving files.
    assert_eq!(
        dispatch(nr::SPLICE, read_end, 0, out, 0, 4, SPLICE_F_NONBLOCK),
        Errno::EAGAIN.as_i64()
    );
    assert_eq!(fd_lseek(SLOT, out, 0, seek::CUR).unwrap(), 0);
    let fill = [b'x'; 4096];
    assert_eq!(fd_write(SLOT, write_end, &fill).unwrap(), 4096);
    assert_eq!(fd_lseek(SLOT, hello, 0, seek::CUR).unwrap(), 0);
    assert_eq!(
        dispatch(nr::SPLICE, hello, 0, write_end, 0, 4, SPLICE_F_NONBLOCK),
        Errno::EAGAIN.as_i64()
    );
    assert_eq!(fd_lseek(SLOT, hello, 0, seek::CUR).unwrap(), 0);

    for fd in [hello, out, read_end, write_end] {
        fd_close(SLOT, fd).unwrap();
    }
    cleanup();
}

#[test]
fn mremap_dispatch_validates_arguments() {
    const MAYMOVE: u64 = 1;
    const FIXED: u64 = 2;
    const DONTUNMAP: u64 = 4;
    let page = 0x1000u64;
    let base = USER_HIGH_BASE + 0x0200_0000;
    assert_eq!(
        dispatch(nr::MREMAP, base + 1, page, page, MAYMOVE, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::MREMAP, base, 0, page, MAYMOVE, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::MREMAP, base, page, 0, MAYMOVE, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::MREMAP, base, page, page, 0x10, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::MREMAP, base, page, page, FIXED, base + 0x2000, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::MREMAP, base, page, page, DONTUNMAP, 0, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(
            nr::MREMAP,
            base,
            page,
            page,
            MAYMOVE | FIXED | DONTUNMAP,
            base + 0x2000,
            0
        ),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::MREMAP, base, page, page, MAYMOVE | FIXED, base + 1, 0),
        Errno::EINVAL.as_i64()
    );
    assert_eq!(
        dispatch(nr::MREMAP, 0, page, page, MAYMOVE, 0, 0),
        Errno::EFAULT.as_i64()
    );
    assert_eq!(
        dispatch(nr::MREMAP, base, page, page, MAYMOVE | FIXED, 0, 0),
        Errno::EINVAL.as_i64()
    );
    // A request larger than the whole high user region exhausts address space.
    assert_eq!(
        dispatch(
            nr::MREMAP,
            base,
            page,
            USER_HIGH_BASE + 0x1000_0000,
            MAYMOVE,
            0,
            0
        ),
        Errno::ENOMEM.as_i64()
    );
    // Validation passes, then the missing process table reports EAGAIN.
    assert_eq!(
        dispatch(nr::MREMAP, base, page, page * 2, MAYMOVE, 0, 0),
        Errno::EAGAIN.as_i64()
    );
    assert_eq!(
        VmaTable::mremap_validate_for_test(base, page, page, MAYMOVE, 0),
        Ok(())
    );
}

#[cfg(all(target_os = "linux", target_arch = "x86_64", not(miri)))]
mod mremap_pages {
    use super::*;

    use core::ffi::c_void;
    use core::sync::atomic::{AtomicUsize, Ordering};

    use kernel_core::KernelResult;
    use kernel_core::frame::BitmapFrameAllocator;
    use kernel_core::mem::{Frame, PAGE_SIZE, PageFlags};
    use kernel_core::paging::{
        IdentityPageMemory, PageTableBuilder, PageTableEntry, PageTableMemory,
    };
    use kernel_core::user_space;

    use crate::process::{MAX_PROCESSES, reset_slot};
    use crate::user::{USER_HIGH_MMAP_FLOOR, USER_HIGH_MMAP_TOP};

    const SLOT: usize = MAX_PROCESSES - 1;
    const PAGE: u64 = PAGE_SIZE as u64;
    const PROT_READ: u64 = 1;
    const PROT_WRITE: u64 = 1 << 1;
    const MAYMOVE: u64 = 1;
    const FIXED: u64 = 2;
    const DONTUNMAP: u64 = 4;

    mod host_pool {
        use super::*;

        const ADDR: usize = 0x0300_0000;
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
            // SAFETY: test-only fixed anonymous mapping used as a fake frame
            // pool; arguments match the Linux x86_64 mmap ABI.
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
            reset_slot(SLOT);
            crate::init::with_frames(|frames| *frames = BitmapFrameAllocator::new());
        }
    }

    fn setup() -> (Frame, Cleanup) {
        crate::vfs::init().unwrap();
        reset_slot(SLOT);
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

    fn flags_for(protection: u64) -> PageFlags {
        let mut flags = PageFlags::USER;
        if protection & PROT_READ != 0 {
            flags = flags.union(PageFlags::READ);
        }
        if protection & PROT_WRITE != 0 {
            flags = flags.union(PageFlags::WRITE);
        }
        flags
    }

    fn map_anon_pages(root: Frame, slot: usize, start: u64, length: u64, protection: u64) -> u64 {
        let end = start + length;
        crate::user::map_anon(root, start, end).unwrap();
        user_space::protect_user_range(
            &mut IdentityPageMemory,
            root,
            start,
            end,
            flags_for(protection),
        )
        .unwrap();
        with_table(slot, |vmas| {
            vmas.insert(Vma::anon(start, end, protection as u8))
        })
        .unwrap()
        .unwrap();
        start
    }

    fn vma_at(slot: usize, address: u64) -> Option<Vma> {
        with_table(slot, |vmas| {
            vmas.as_slice()
                .iter()
                .flatten()
                .find(|vma| vma.start <= address && address < vma.end)
                .copied()
        })
        .flatten()
    }

    fn leaf(root: Frame, address: u64) -> Option<PageTableEntry> {
        let memory = IdentityPageMemory;
        let address = address & !(PAGE - 1);
        let pml4 = memory.table(root).entries[((address >> 39) & 0x1ff) as usize];
        if !pml4.is_present() || pml4.is_huge() {
            return None;
        }
        let pdpt = memory.table(Frame(pml4.address())).entries[((address >> 30) & 0x1ff) as usize];
        if !pdpt.is_present() || pdpt.is_huge() {
            return None;
        }
        let pd = memory.table(Frame(pdpt.address())).entries[((address >> 21) & 0x1ff) as usize];
        if !pd.is_present() || pd.is_huge() {
            return None;
        }
        let entry = memory.table(Frame(pd.address())).entries[((address >> 12) & 0x1ff) as usize];
        entry.is_present().then_some(entry)
    }

    fn write_phys(physical: u64, offset: usize, bytes: &[u8]) {
        assert_ne!(physical, 0);
        assert!(offset + bytes.len() <= PAGE_SIZE);
        // SAFETY: test-only write into the mapped fake physical page pool.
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
        // SAFETY: test-only read from the mapped fake physical page pool.
        unsafe {
            core::ptr::copy_nonoverlapping(
                (physical as *const u8).add(offset),
                bytes.as_mut_ptr(),
                bytes.len(),
            );
        }
    }

    fn result<T>(value: KernelResult<T>) -> Result<T, Errno> {
        value.map_err(|error| error.as_errno())
    }

    #[test]
    fn mremap_grows_shrinks_and_preserves_contents() {
        let _vfs = crate::vfs::TEST_LOCK.lock();
        let (root, _cleanup) = setup();
        let start = USER_HIGH_MMAP_FLOOR;
        map_anon_pages(root, SLOT, start, 2 * PAGE, PROT_READ | PROT_WRITE);
        let first = leaf(root, start).expect("first leaf");
        write_phys(first.address().get(), 0, b"keep");

        // Grow in place without MREMAP_MAYMOVE because the gap is free.
        assert_eq!(
            result(VmaTable::mremap_for_test(
                SLOT,
                root,
                start,
                2 * PAGE,
                4 * PAGE,
                0,
                0
            )),
            Ok(start)
        );
        let grown = vma_at(SLOT, start).expect("grown VMA");
        assert_eq!((grown.start, grown.end), (start, start + 4 * PAGE));
        let kept = leaf(root, start).expect("kept leaf");
        assert_eq!(kept.address(), first.address());
        let mut bytes = [0u8; 4];
        read_phys(kept.address().get(), 0, &mut bytes);
        assert_eq!(&bytes, b"keep");
        let extra = leaf(root, start + 2 * PAGE).expect("zero page materialized");
        assert!(extra.is_user() && extra.is_writable());
        let mut zeros = [0xffu8; 4];
        read_phys(extra.address().get(), 0, &mut zeros);
        assert_eq!(zeros, [0u8; 4]);

        // Shrink in place removes the tail pages and keeps the prefix.
        assert_eq!(
            result(VmaTable::mremap_for_test(
                SLOT,
                root,
                start,
                4 * PAGE,
                PAGE,
                0,
                0
            )),
            Ok(start)
        );
        let shrunk = vma_at(SLOT, start).expect("shrunk VMA");
        assert_eq!((shrunk.start, shrunk.end), (start, start + PAGE));
        assert!(leaf(root, start + PAGE).is_none());
        let kept = leaf(root, start).expect("prefix leaf");
        read_phys(kept.address().get(), 0, &mut bytes);
        assert_eq!(&bytes, b"keep");
    }

    #[test]
    fn mremap_moves_to_a_free_gap_and_replaces_fixed_destination() {
        let _vfs = crate::vfs::TEST_LOCK.lock();
        let (root, _cleanup) = setup();
        let start = USER_HIGH_MMAP_FLOOR;
        map_anon_pages(root, SLOT, start, PAGE, PROT_READ | PROT_WRITE);
        let old_leaf = leaf(root, start).expect("source leaf");
        write_phys(old_leaf.address().get(), 0, b"move");
        // A blocker right after the source forces a move on growth.
        let blocker = start + PAGE;
        with_table(SLOT, |vmas| {
            vmas.insert(Vma::anon(blocker, blocker + PAGE, PROT_READ as u8))
        })
        .unwrap()
        .unwrap();
        let moved = result(VmaTable::mremap_for_test(
            SLOT,
            root,
            start,
            PAGE,
            2 * PAGE,
            MAYMOVE,
            0,
        ))
        .unwrap();
        assert_ne!(moved, start);
        assert!(vma_at(SLOT, start).is_none());
        assert!(leaf(root, start).is_none());
        let new_vma = vma_at(SLOT, moved).expect("moved VMA");
        assert_eq!(new_vma.end, moved + 2 * PAGE);
        let new_leaf = leaf(root, moved).expect("moved leaf");
        let mut bytes = [0u8; 4];
        read_phys(new_leaf.address().get(), 0, &mut bytes);
        assert_eq!(&bytes, b"move");
        assert!(leaf(root, moved + PAGE).is_some());
        assert!(leaf(root, moved).is_some());

        // Fixed move to a destination that already has a mapping replaces it.
        let dest = USER_HIGH_MMAP_TOP - 4 * PAGE;
        map_anon_pages(root, SLOT, dest, PAGE, PROT_READ | PROT_WRITE);
        let fixed_leaf = leaf(root, dest).expect("dest leaf");
        write_phys(fixed_leaf.address().get(), 0, b"old!");
        assert_eq!(
            result(VmaTable::mremap_for_test(
                SLOT,
                root,
                moved,
                2 * PAGE,
                PAGE,
                MAYMOVE | FIXED,
                dest,
            )),
            Ok(dest)
        );
        assert!(vma_at(SLOT, moved).is_none());
        assert!(leaf(root, moved).is_none());
        let dest_vma = vma_at(SLOT, dest).expect("fixed destination VMA");
        assert_eq!((dest_vma.start, dest_vma.end), (dest, dest + PAGE));
        let dest_leaf = leaf(root, dest).expect("fixed destination leaf");
        read_phys(dest_leaf.address().get(), 0, &mut bytes);
        assert_eq!(&bytes, b"move");
    }

    #[test]
    fn mremap_dontunmap_copies_private_anon_and_preserves_file_metadata() {
        let _vfs = crate::vfs::TEST_LOCK.lock();
        let (root, _cleanup) = setup();
        let start = USER_HIGH_MMAP_FLOOR;
        map_anon_pages(root, SLOT, start, PAGE, PROT_READ | PROT_WRITE);
        let old_leaf = leaf(root, start).expect("source leaf");
        write_phys(old_leaf.address().get(), 0, b"orig");
        let copy = result(VmaTable::mremap_for_test(
            SLOT,
            root,
            start,
            PAGE,
            PAGE,
            MAYMOVE | DONTUNMAP,
            0,
        ))
        .unwrap();
        assert_ne!(copy, start);
        assert!(vma_at(SLOT, start).is_some());
        assert!(vma_at(SLOT, copy).is_some());
        let old_after = leaf(root, start).expect("source kept");
        let copy_leaf = leaf(root, copy).expect("copied leaf");
        assert_ne!(copy_leaf.address(), old_after.address());
        let mut bytes = [0u8; 4];
        read_phys(copy_leaf.address().get(), 0, &mut bytes);
        assert_eq!(&bytes, b"orig");
        write_phys(copy_leaf.address().get(), 0, b"copy");
        read_phys(old_after.address().get(), 0, &mut bytes);
        assert_eq!(&bytes, b"orig");

        // A file VMA cannot use MREMAP_DONTUNMAP and its metadata is moved by
        // a plain MREMAP_FIXED move.
        let file_start = start + 8 * PAGE;
        let file_dest = start + 10 * PAGE;
        with_table(SLOT, |vmas| {
            vmas.insert(Vma::file(
                file_start,
                file_start + PAGE,
                PROT_READ as u8,
                (77, 88),
                2 * PAGE,
            ))
        })
        .unwrap()
        .unwrap();
        assert_eq!(
            result(VmaTable::mremap_for_test(
                SLOT,
                root,
                file_start,
                PAGE,
                PAGE,
                MAYMOVE | DONTUNMAP,
                0,
            )),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            result(VmaTable::mremap_for_test(
                SLOT,
                root,
                file_start,
                PAGE,
                PAGE,
                MAYMOVE | FIXED,
                file_dest,
            )),
            Ok(file_dest)
        );
        assert!(vma_at(SLOT, file_start).is_none());
        let moved_file = vma_at(SLOT, file_dest).expect("moved file VMA");
        assert_eq!(moved_file.kind, VmaKind::File);
        assert_eq!(moved_file.file, Some((77, 88)));
        assert_eq!(moved_file.file_offset, 2 * PAGE);
        assert_eq!(moved_file.start, file_dest);
    }
}
