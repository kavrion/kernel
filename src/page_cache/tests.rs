use super::*;

use alloc::vec::Vec;
use kernel_abi::types::Mode;

use support::*;

mod support;

#[test]
fn miss_fills_and_hit_reuses_the_same_page() {
    let inode = MockInode::new(42, PAGE * 2, 7);
    let mut cache = PageCache::with_capacity(4);

    let first = page(&mut cache, &inode, 0).unwrap();
    assert_eq!(first.len(), PAGE);
    assert_eq!(&first[..], &inode.data[..PAGE]);
    assert_eq!(inode.reads(), 1);
    assert_eq!(cache.stats().misses, 1);
    assert_eq!(cache.stats().fills, 1);

    let second = page(&mut cache, &inode, 0).unwrap();
    assert!(Arc::ptr_eq(&first, &second));
    assert_eq!(inode.reads(), 1);
    assert_eq!(cache.stats().hits, 1);
}

#[test]
fn partial_tail_page_is_zero_padded() {
    let size = PAGE + 904;
    let inode = MockInode::new(42, size, 3);
    let mut cache = PageCache::with_capacity(4);

    let tail = page(&mut cache, &inode, 1).unwrap();
    assert_eq!(&tail[..904], &inode.data[PAGE..]);
    assert!(tail[904..].iter().all(|byte| *byte == 0));
    assert_eq!(inode.reads(), 1);
}

#[test]
fn past_eof_is_a_cached_zero_page() {
    let inode = MockInode::new(42, 100, 9);
    let mut cache = PageCache::with_capacity(4);

    let zeros = page(&mut cache, &inode, 7).unwrap();
    assert!(zeros.iter().all(|byte| *byte == 0));
    assert_eq!(inode.reads(), 0);

    let again = page(&mut cache, &inode, 7).unwrap();
    assert!(Arc::ptr_eq(&zeros, &again));
    assert_eq!(inode.reads(), 0);
    assert_eq!(cache.stats().hits, 1);
}

#[test]
fn read_error_is_propagated_and_not_cached() {
    let inode = MockInode::new(42, PAGE, 1);
    inode.set_failing(true);
    let mut cache = PageCache::with_capacity(4);

    assert_eq!(page(&mut cache, &inode, 0).unwrap_err(), KernelError::Io);
    assert_eq!(inode.reads(), 1);
    let stats = cache.stats();
    assert_eq!((stats.pages, stats.bytes), (0, 0));
    assert_eq!((stats.misses, stats.fills), (1, 0));

    inode.set_failing(false);
    let filled = page(&mut cache, &inode, 0).unwrap();
    assert_eq!(&filled[..], &inode.data[..]);
    assert_eq!(inode.reads(), 2);
    assert_eq!(cache.stats().pages, 1);
}

#[test]
fn short_read_leaves_the_tail_zeroed() {
    let inode = MockInode::with_limit(42, PAGE, 5, 100);
    let mut cache = PageCache::with_capacity(4);

    let short = page(&mut cache, &inode, 0).unwrap();
    assert_eq!(&short[..100], &inode.data[..100]);
    assert!(short[100..].iter().all(|byte| *byte == 0));
    assert_eq!(inode.reads(), 1);
}

#[test]
fn zero_read_with_positive_want_is_a_zero_page() {
    let inode = MockInode::with_limit(42, PAGE, 5, 0);
    let mut cache = PageCache::with_capacity(4);

    let zeros = page(&mut cache, &inode, 0).unwrap();
    assert!(zeros.iter().all(|byte| *byte == 0));
    assert_eq!(inode.reads(), 1);
    let _ = page(&mut cache, &inode, 0).unwrap();
    assert_eq!(inode.reads(), 1);
}

#[test]
fn exact_page_has_no_trailing_garbage() {
    let inode = MockInode::new(42, PAGE, 0xAA);
    let mut cache = PageCache::with_capacity(4);

    let full = page(&mut cache, &inode, 0).unwrap();
    assert_eq!(full.len(), PAGE);
    assert_eq!(&full[..], &inode.data[..]);
    assert_ne!(full[PAGE - 1], 0);
}

#[test]
fn invalidate_forces_a_refill_and_keeps_other_ids() {
    let inode = MockInode::new(42, PAGE, 2);
    let other = MockInode::new(43, PAGE, 4);
    let mut cache = PageCache::with_capacity(4);

    let _ = page(&mut cache, &inode, 0).unwrap();
    let other_page = cache.read_page((1, 43), &as_ref(&other), 0).unwrap();
    cache.invalidate(ID);
    assert_eq!(cache.stats().pages, 1);
    assert_eq!(cache.stats().bytes, PAGE);

    let refilled = page(&mut cache, &inode, 0).unwrap();
    assert_eq!(&refilled[..], &inode.data[..]);
    assert_eq!(inode.reads(), 2);
    assert_eq!(other.reads(), 1);

    let other_again = cache.read_page((1, 43), &as_ref(&other), 0).unwrap();
    assert!(Arc::ptr_eq(&other_page, &other_again));
    assert_eq!(other.reads(), 1);
}

#[test]
fn invalidate_all_forces_refills() {
    let a = MockInode::new(1, PAGE, 1);
    let b = MockInode::new(2, PAGE, 2);
    let mut cache = PageCache::with_capacity(4);

    let _ = cache.read_page((1, 1), &as_ref(&a), 0).unwrap();
    let _ = cache.read_page((1, 2), &as_ref(&b), 0).unwrap();
    cache.invalidate_all();
    let stats = cache.stats();
    assert_eq!((stats.pages, stats.bytes), (0, 0));

    let _ = cache.read_page((1, 1), &as_ref(&a), 0).unwrap();
    let _ = cache.read_page((1, 2), &as_ref(&b), 0).unwrap();
    assert_eq!(a.reads(), 2);
    assert_eq!(b.reads(), 2);
}

#[test]
fn distinct_ids_do_not_collide() {
    let first = MockInode::new(42, PAGE, 1);
    let other_fs = MockInode::new(42, PAGE, 2);
    let other_ino = MockInode::new(43, PAGE, 3);
    let mut cache = PageCache::with_capacity(4);

    let a = cache.read_page((1, 42), &as_ref(&first), 0).unwrap();
    let b = cache.read_page((2, 42), &as_ref(&other_fs), 0).unwrap();
    let c = cache.read_page((1, 43), &as_ref(&other_ino), 0).unwrap();
    assert_eq!(&a[..], &first.data[..]);
    assert_eq!(&b[..], &other_fs.data[..]);
    assert_eq!(&c[..], &other_ino.data[..]);
    assert_eq!(cache.stats().pages, 3);
    assert_eq!(first.reads() + other_fs.reads() + other_ino.reads(), 3);

    let a2 = cache.read_page((1, 42), &as_ref(&first), 0).unwrap();
    let b2 = cache.read_page((2, 42), &as_ref(&other_fs), 0).unwrap();
    let c2 = cache.read_page((1, 43), &as_ref(&other_ino), 0).unwrap();
    assert!(Arc::ptr_eq(&a, &a2) && Arc::ptr_eq(&b, &b2) && Arc::ptr_eq(&c, &c2));
    assert_eq!(first.reads() + other_fs.reads() + other_ino.reads(), 3);
}

#[test]
fn lru_evicts_the_oldest_entry_with_capacity_two() {
    let a = MockInode::new(1, PAGE, 1);
    let b = MockInode::new(2, PAGE, 2);
    let c = MockInode::new(3, PAGE, 3);
    let mut cache = PageCache::with_capacity(2);

    let _ = cache.read_page((1, 1), &as_ref(&a), 0).unwrap();
    let _ = cache.read_page((1, 2), &as_ref(&b), 0).unwrap();
    let _ = cache.read_page((1, 1), &as_ref(&a), 0).unwrap();
    let _ = cache.read_page((1, 3), &as_ref(&c), 0).unwrap();

    assert_eq!(cache.stats().evictions, 1);
    assert_eq!(cache.stats().pages, 2);
    let _ = cache.read_page((1, 1), &as_ref(&a), 0).unwrap();
    let _ = cache.read_page((1, 3), &as_ref(&c), 0).unwrap();
    assert_eq!(a.reads(), 1);
    assert_eq!(c.reads(), 1);

    let _ = cache.read_page((1, 2), &as_ref(&b), 0).unwrap();
    assert_eq!(b.reads(), 2);
    assert_eq!(cache.stats().evictions, 2);
}

#[test]
fn lru_evicts_the_oldest_entry_with_capacity_three() {
    let a = MockInode::new(1, PAGE, 1);
    let b = MockInode::new(2, PAGE, 2);
    let c = MockInode::new(3, PAGE, 3);
    let d = MockInode::new(4, PAGE, 4);
    let mut cache = PageCache::with_capacity(3);

    let _ = cache.read_page((1, 1), &as_ref(&a), 0).unwrap();
    let _ = cache.read_page((1, 2), &as_ref(&b), 0).unwrap();
    let _ = cache.read_page((1, 3), &as_ref(&c), 0).unwrap();
    let _ = cache.read_page((1, 1), &as_ref(&a), 0).unwrap();
    let _ = cache.read_page((1, 4), &as_ref(&d), 0).unwrap();

    assert_eq!(cache.stats().evictions, 1);
    let _ = cache.read_page((1, 1), &as_ref(&a), 0).unwrap();
    let _ = cache.read_page((1, 3), &as_ref(&c), 0).unwrap();
    let _ = cache.read_page((1, 4), &as_ref(&d), 0).unwrap();
    assert_eq!(a.reads(), 1);
    assert_eq!(c.reads(), 1);
    assert_eq!(d.reads(), 1);

    let _ = cache.read_page((1, 2), &as_ref(&b), 0).unwrap();
    assert_eq!(b.reads(), 2);
}

#[test]
fn capacity_one_replaces_the_previous_page() {
    let a = MockInode::new(1, PAGE, 1);
    let b = MockInode::new(2, PAGE, 2);
    let mut cache = PageCache::with_capacity(1);

    let _ = cache.read_page((1, 1), &as_ref(&a), 0).unwrap();
    assert_eq!(cache.stats().pages, 1);
    let _ = cache.read_page((1, 2), &as_ref(&b), 0).unwrap();
    let stats = cache.stats();
    assert_eq!(stats.pages, 1);
    assert_eq!(stats.evictions, 1);

    let _ = cache.read_page((1, 1), &as_ref(&a), 0).unwrap();
    assert_eq!(a.reads(), 2);
    let stats = cache.stats();
    assert_eq!((stats.pages, stats.fills, stats.evictions), (1, 3, 2));
}

#[test]
fn stats_describe_state_and_events() {
    let a = MockInode::new(1, PAGE, 1);
    let b = MockInode::new(2, PAGE, 2);
    let mut cache = PageCache::with_capacity(1);

    let _ = cache.read_page((1, 1), &as_ref(&a), 0).unwrap();
    let _ = cache.read_page((1, 1), &as_ref(&a), 0).unwrap();
    let _ = cache.read_page((1, 2), &as_ref(&b), 0).unwrap();
    let stats = cache.stats();
    assert_eq!(stats.pages, 1);
    assert_eq!(stats.bytes, PAGE);
    assert_eq!((stats.hits, stats.misses), (1, 2));
    assert_eq!((stats.fills, stats.evictions), (2, 1));

    cache.invalidate_all();
    let stats = cache.stats();
    assert_eq!((stats.pages, stats.bytes), (0, 0));
    assert_eq!((stats.hits, stats.misses), (1, 2));
    assert_eq!((stats.fills, stats.evictions), (2, 1));
}

#[test]
fn overflowing_page_index_is_rejected() {
    let inode = MockInode::new(42, PAGE, 1);
    let mut cache = PageCache::with_capacity(4);

    assert_eq!(
        page(&mut cache, &inode, u64::MAX).unwrap_err(),
        KernelError::InvalidArgument
    );
    assert_eq!(inode.reads(), 0);
    assert_eq!(cache.stats().pages, 0);
}

#[test]
fn page_buffers_are_page_aligned_and_exactly_one_page() {
    let inode = MockInode::new(42, PAGE, 1);
    let mut cache = PageCache::with_capacity(1);

    let cached = page(&mut cache, &inode, 0).unwrap();
    assert_eq!(cached.len(), PAGE);
    assert_eq!(cached.as_slice().as_ptr() as usize % PAGE, 0);
    assert_eq!(cached.physical_address() as usize % PAGE, 0);
}

#[test]
fn pinned_entries_are_never_evicted() {
    let a = MockInode::new(1, PAGE, 1);
    let b = MockInode::new(2, PAGE, 2);
    let c = MockInode::new(3, PAGE, 3);
    let mut cache = PageCache::with_capacity(1);

    let pinned = pin(&mut cache, &a, 0).unwrap();
    let _ = cache.read_page((1, 2), &as_ref(&b), 0).unwrap();
    let _ = cache.read_page((1, 3), &as_ref(&c), 0).unwrap();

    let again = page(&mut cache, &a, 0).unwrap();
    assert!(Arc::ptr_eq(&pinned, &again));
    assert_eq!(a.reads(), 1);
    assert_eq!(cache.stats().pinned_pages, 1);
    assert_eq!(cache.stats().refs, 1);
}

#[test]
fn pinned_entries_may_exceed_capacity() {
    let a = MockInode::new(1, PAGE, 1);
    let b = MockInode::new(2, PAGE, 2);
    let mut cache = PageCache::with_capacity(1);

    let _ = pin(&mut cache, &a, 0).unwrap();
    let _ = pin_id(&mut cache, (1, 2), &b, 0).unwrap();

    let stats = cache.stats();
    assert_eq!((stats.pages, stats.pinned_pages, stats.refs), (2, 2, 2));
    assert_eq!(stats.evictions, 0);
    assert_eq!(stats.pin_events, 2);
}

#[test]
fn unpin_allows_eviction() {
    let a = MockInode::new(1, PAGE, 1);
    let b = MockInode::new(2, PAGE, 2);
    let mut cache = PageCache::with_capacity(1);

    let _ = pin(&mut cache, &a, 0).unwrap();
    assert!(cache.unpin(ID, 0));
    let _ = cache.read_page((1, 2), &as_ref(&b), 0).unwrap();

    let _ = page(&mut cache, &a, 0).unwrap();
    assert_eq!(a.reads(), 2);
    assert_eq!(cache.stats().unpin_events, 1);
}

#[test]
fn invalidate_skips_pinned_entries() {
    let a = MockInode::new(1, PAGE, 1);
    let mut cache = PageCache::with_capacity(2);

    let pinned = pin(&mut cache, &a, 0).unwrap();
    cache.invalidate(ID);
    assert_eq!(cache.stats().pages, 1);
    assert_eq!(cache.stats().pinned_skips, 1);

    let hit = page(&mut cache, &a, 0).unwrap();
    assert!(Arc::ptr_eq(&pinned, &hit));
    assert_eq!(a.reads(), 1);

    assert!(cache.unpin(ID, 0));
    cache.invalidate(ID);
    assert_eq!(cache.stats().pages, 0);
    let _ = page(&mut cache, &a, 0).unwrap();
    assert_eq!(a.reads(), 2);
}

#[test]
fn double_unpin_counts_underflow_without_changing_the_page() {
    let a = MockInode::new(1, PAGE, 1);
    let mut cache = PageCache::with_capacity(1);

    let _ = pin(&mut cache, &a, 0).unwrap();
    assert!(cache.unpin(ID, 0));
    assert!(!cache.unpin(ID, 0));
    assert!(!cache.unpin(ID, 9));
    let stats = cache.stats();
    assert_eq!(stats.pin_underflows, 2);
    assert_eq!(stats.pinned_pages, 0);
    assert_eq!(stats.refs, 0);
}

#[test]
fn resident_page_lookup_does_not_fill_or_change_pins() {
    let a = MockInode::new(1, PAGE, 1);
    let mut cache = PageCache::with_capacity(2);

    assert!(cache.resident_page(ID, 0).is_none());
    let pinned = pin(&mut cache, &a, 0).unwrap();
    let found = cache.resident_page(ID, 0).unwrap();
    assert!(Arc::ptr_eq(&pinned, &found));
    let stats = cache.stats();
    assert_eq!((stats.pages, stats.fills, stats.misses), (1, 1, 1));
    assert_eq!((stats.pinned_pages, stats.refs), (1, 1));
    assert!(cache.resident_page(ID, 1).is_none());
}

#[test]
fn pin_existing_requires_a_resident_page() {
    let a = MockInode::new(1, PAGE, 1);
    let mut cache = PageCache::with_capacity(1);

    assert_eq!(
        cache.pin_existing(ID, 0).unwrap_err(),
        KernelError::NotFound
    );
    let _ = page(&mut cache, &a, 0).unwrap();
    let _ = cache.pin_existing(ID, 0).unwrap();
    assert_eq!(cache.stats().refs, 1);
    assert_eq!(a.reads(), 1);
}

#[test]
fn fork_style_pins_are_counted_per_pte() {
    let a = MockInode::new(1, PAGE, 1);
    let mut cache = PageCache::with_capacity(1);

    let parent = pin(&mut cache, &a, 0).unwrap();
    let child = cache.pin_existing(ID, 0).unwrap();
    assert!(Arc::ptr_eq(&parent, &child));
    assert_eq!(cache.stats().refs, 2);

    assert!(cache.unpin(ID, 0));
    assert_eq!(cache.stats().pinned_pages, 1);
    assert!(cache.unpin(ID, 0));
    assert_eq!(cache.stats().pinned_pages, 0);
    assert_eq!(a.reads(), 1);
}

#[test]
fn pin_and_unpin_range_cover_multiple_pages() {
    let a = MockInode::new(1, PAGE * 3, 1);
    let mut cache = PageCache::with_capacity(4);

    for index in 0..3 {
        let _ = pin(&mut cache, &a, index).unwrap();
    }
    assert_eq!(cache.stats().refs, 3);
    cache.unpin_range(ID, 0, 3);
    assert_eq!(cache.stats().refs, 0);
    assert_eq!(cache.stats().pin_underflows, 0);
}

#[test]
fn fill_error_does_not_insert_or_pin() {
    let a = MockInode::new(1, PAGE, 1);
    a.set_failing(true);
    let mut cache = PageCache::with_capacity(2);

    assert_eq!(pin(&mut cache, &a, 0).unwrap_err(), KernelError::Io);
    let stats = cache.stats();
    assert_eq!((stats.pages, stats.pinned_pages, stats.refs), (0, 0, 0));
    assert_eq!(stats.pin_events, 0);
}

#[test]
fn fd_read_uses_pages_and_write_invalidates_them() {
    use crate::fd::{fd_close, fd_init, fd_lseek, fd_open, fd_read, fd_write};
    use kernel_abi::flags::OpenFlags;
    use kernel_abi::types::seek;

    let _guard = crate::vfs::TEST_LOCK.lock();
    crate::vfs::init().unwrap();
    fd_init(0).unwrap();
    let path = "/tmp/fd-read-page-cache";
    let fd = fd_open(
        0,
        path,
        OpenFlags::CREAT | OpenFlags::RDWR | OpenFlags::TRUNC,
        Mode::new(0o600),
    )
    .unwrap();
    let mut payload = Vec::new();
    for index in 0..5000u32 {
        payload.push((index % 251) as u8);
    }
    assert_eq!(fd_write(0, fd, &payload).unwrap(), payload.len());

    // Read the first bytes twice; the second read is served from page 0.
    assert_eq!(fd_lseek(0, fd, 0, seek::SET).unwrap(), 0);
    let mut first = [0u8; 100];
    assert_eq!(fd_read(0, fd, &mut first).unwrap(), first.len());
    assert_eq!(&first[..], &payload[..100]);
    assert_eq!(fd_lseek(0, fd, 0, seek::CUR).unwrap(), 100);
    let hits_before = crate::page_cache::stats().hits;
    assert_eq!(fd_lseek(0, fd, 0, seek::SET).unwrap(), 0);
    let mut second = [0u8; 100];
    assert_eq!(fd_read(0, fd, &mut second).unwrap(), second.len());
    assert_eq!(&second[..], &payload[..100]);
    assert!(crate::page_cache::stats().hits > hits_before);

    // A read crossing the 4 KiB boundary fills page 1 and stops at EOF.
    assert_eq!(fd_lseek(0, fd, 4080, seek::SET).unwrap(), 4080);
    let mut tail = [0u8; 1024];
    assert_eq!(fd_read(0, fd, &mut tail).unwrap(), 5000 - 4080);
    assert_eq!(&tail[..5000 - 4080], &payload[4080..]);
    assert_eq!(fd_lseek(0, fd, 0, seek::CUR).unwrap(), 5000);
    let mut eof = [0u8; 16];
    assert_eq!(fd_read(0, fd, &mut eof).unwrap(), 0);

    // Writing through the descriptor invalidates the cached pages.
    assert_eq!(fd_lseek(0, fd, 0, seek::SET).unwrap(), 0);
    assert_eq!(fd_write(0, fd, b"Z").unwrap(), 1);
    assert_eq!(fd_lseek(0, fd, 0, seek::SET).unwrap(), 0);
    let mut changed = [0u8; 8];
    assert_eq!(fd_read(0, fd, &mut changed).unwrap(), changed.len());
    assert_eq!(changed[0], b'Z');
    assert_eq!(&changed[1..], &payload[1..8]);

    fd_close(0, fd).unwrap();
}

#[test]
fn global_read_page_fills_an_aligned_readahead_window() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    let inode = MockInode::new(901, 8 * PAGE, 9);
    let id = (0xFEED, 901);
    crate::page_cache::invalidate(id);
    crate::page_cache::set_capacity(READAHEAD_PAGES * 4);
    let first = crate::page_cache::read_page(id, &as_ref(&inode), 0).unwrap();
    assert_eq!(&first[..], &inode.data[..PAGE]);
    assert_eq!(inode.reads(), 1);
    /* In this small inode the window is clipped to the 8 file pages. */
    for page_index in 0..8u64 {
        assert!(crate::page_cache::resident_page(id, page_index).is_some());
    }
    assert!(crate::page_cache::resident_page(id, 8).is_none());
    let stats = crate::page_cache::stats();
    assert!(stats.readahead_windows >= 1);
    assert!(stats.readahead_pages >= 8);
    let hit = crate::page_cache::read_page(id, &as_ref(&inode), 1).unwrap();
    assert!(!Arc::ptr_eq(&first, &hit));
    assert_eq!(inode.reads(), 1);
    crate::page_cache::invalidate(id);
    crate::page_cache::set_capacity(DEFAULT_CAPACITY);
}

mod lru;

#[test]
fn read_pages_window_returns_a_contiguous_run_with_one_readahead() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    let total_pages = 64u64;
    let inode = MockInode::new(902, 64 * PAGE, 21);
    let id = (0xFEED, 902);
    crate::page_cache::invalidate(id);
    crate::page_cache::set_capacity(DEFAULT_CAPACITY);
    let pages = crate::page_cache::read_pages_window(id, &as_ref(&inode), 2, 16).expect("window");
    assert_eq!(pages.len(), 16);
    for (offset, page) in pages.iter().enumerate() {
        let start = (2 + offset) * PAGE;
        assert_eq!(&page[..], &inode.data[start..start + PAGE]);
    }
    let _ = total_pages;
    assert_eq!(inode.reads(), 1);
    // A second overlapping window hits the resident read-ahead pages.
    let again =
        crate::page_cache::read_pages_window(id, &as_ref(&inode), 4, 8).expect("window hit");
    assert_eq!(again.len(), 8);
    for pair in pages[2..10].iter().zip(again.iter()) {
        assert!(Arc::ptr_eq(pair.0, pair.1));
    }
    assert_eq!(inode.reads(), 1);
    assert!(
        crate::page_cache::read_pages_window(id, &as_ref(&inode), 0, 0)
            .expect("empty")
            .is_empty()
    );
    crate::page_cache::invalidate(id);
}

#[test]
fn slab_pool_reuses_slots_across_eviction_churn() {
    let inode = SparseInode::new(9, 2048 * PAGE as u64, 5);
    let mut cache = PageCache::with_capacity(128);
    let mut held = Vec::new();
    for index in 0..2048u64 {
        let page = cache.read_page(ID, &sparse_ref(&inode), index).unwrap();
        if index % 64 == 0 {
            held.push(page);
        }
    }
    drop(held);
    for index in 0..2048u64 {
        let _ = cache.read_page(ID, &sparse_ref(&inode), index).unwrap();
    }
    let mut slabs = alloc::collections::BTreeSet::new();
    for entry in cache.entries.values() {
        slabs.insert(entry.page.slab_id());
    }
    let max_slabs = 128usize.div_ceil(super::slab::SLAB_MAX_PAGES) + 2;
    assert!(
        slabs.len() <= max_slabs,
        "128 live pages should occupy at most {} slabs, got {}",
        max_slabs,
        slabs.len()
    );
}
