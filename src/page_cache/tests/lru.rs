use super::*;

#[test]
fn lru_order_tracks_pin_existing_touch_and_unpin() {
    let a = MockInode::new(1, PAGE, 1);
    let b = MockInode::new(2, PAGE, 2);
    let c = MockInode::new(3, PAGE, 3);
    let mut cache = PageCache::with_capacity(2);

    let _ = cache.read_page((1, 1), &as_ref(&a), 0).unwrap();
    let _ = cache.read_page((1, 2), &as_ref(&b), 0).unwrap();
    let _ = cache.pin_existing((1, 1), 0).unwrap();
    assert_eq!(cache.stats().pinned_pages, 1);
    assert!(cache.unpin((1, 1), 0));
    assert_eq!(cache.stats().unpin_events, 1);

    // `b` is now the oldest unpinned entry even though `a` was filled first.
    let _ = cache.read_page((1, 3), &as_ref(&c), 0).unwrap();
    assert_eq!(cache.stats().evictions, 1);
    let _ = cache.read_page((1, 1), &as_ref(&a), 0).unwrap();
    let _ = cache.read_page((1, 3), &as_ref(&c), 0).unwrap();
    assert_eq!(a.reads(), 1);
    assert_eq!(c.reads(), 1);
    let _ = cache.read_page((1, 2), &as_ref(&b), 0).unwrap();
    assert_eq!(b.reads(), 2);
}

#[test]
fn pinned_insert_does_not_evict_unpinned_entries() {
    let a = MockInode::new(1, PAGE, 1);
    let b = MockInode::new(2, PAGE, 2);
    let c = MockInode::new(3, PAGE, 3);
    let mut cache = PageCache::with_capacity(1);

    let _ = cache.read_page((1, 1), &as_ref(&a), 0).unwrap();
    let _ = pin_id(&mut cache, (1, 2), &b, 0).unwrap();

    let stats = cache.stats();
    assert_eq!(
        (stats.pages, stats.pinned_pages, stats.evictions),
        (2, 1, 0)
    );
    let _ = cache.read_page((1, 1), &as_ref(&a), 0).unwrap();
    assert_eq!(a.reads(), 1);

    // The unpinned part still obeys the capacity on the next unpinned fill.
    let _ = cache.read_page((1, 3), &as_ref(&c), 0).unwrap();
    assert_eq!(cache.stats().evictions, 1);
    let _ = cache.read_page((1, 3), &as_ref(&c), 0).unwrap();
    assert_eq!(c.reads(), 1);
    assert_eq!(
        cache.pin_existing((1, 1), 0).unwrap_err(),
        KernelError::NotFound
    );
    let _ = cache.read_page((1, 1), &as_ref(&a), 0).unwrap();
    assert_eq!(a.reads(), 2);
}

#[test]
fn probe_shared_pins_a_resident_page_and_removes_it_from_eviction() {
    let a = MockInode::new(1, PAGE, 1);
    let b = MockInode::new(2, PAGE, 2);
    let c = MockInode::new(3, PAGE, 3);
    let d = MockInode::new(4, PAGE, 4);
    let e = MockInode::new(5, PAGE, 5);
    let mut cache = PageCache::with_capacity(2);

    let _ = cache.read_page((1, 1), &as_ref(&a), 0).unwrap();
    let shared = cache.pin_page((1, 1), &as_ref(&a), 0).unwrap();
    assert_eq!(a.reads(), 1);
    assert_eq!(cache.stats().pinned_pages, 1);
    assert_eq!(cache.stats().pin_events, 1);
    let resident = cache.resident_page((1, 1), 0).unwrap();
    assert!(Arc::ptr_eq(&shared, &resident));

    // New pinned entries do not consume unpinned capacity.
    let _ = cache.pin_page((1, 2), &as_ref(&b), 0).unwrap();
    let _ = cache.read_page((1, 3), &as_ref(&c), 0).unwrap();
    let _ = cache.read_page((1, 4), &as_ref(&d), 0).unwrap();
    let stats = cache.stats();
    assert_eq!((stats.pinned_pages, stats.evictions), (2, 0));
    assert_eq!(stats.pages, 4);
    assert_eq!(cache.evictable.len(), 2);

    // The third unpinned page evicts the oldest unpinned one (`c`).
    let _ = cache.read_page((1, 5), &as_ref(&e), 0).unwrap();
    let stats = cache.stats();
    assert_eq!((stats.pages, stats.evictions), (4, 1));
    assert!(cache.resident_page((1, 1), 0).is_some());
    assert!(cache.resident_page((1, 2), 0).is_some());
    let _ = cache.read_page((1, 3), &as_ref(&c), 0).unwrap();
    assert_eq!(c.reads(), 2);
    assert_eq!(b.reads(), 1);
}

#[test]
fn live_pinned_key_is_not_replaced_by_another_inode() {
    let a = MockInode::new(1, PAGE, 1);
    let b = MockInode::new(1, PAGE, 2);
    let mut cache = PageCache::with_capacity(2);

    let pinned = cache.pin_page(ID, &as_ref(&a), 0).unwrap();
    let hit = cache.read_page(ID, &as_ref(&b), 0).unwrap();
    assert!(Arc::ptr_eq(&pinned, &hit));
    assert_eq!(b.reads(), 0);

    let replacement = Arc::new(PageBuf::new_zeroed().unwrap());
    let key = Key { id: ID, page: 0 };
    let kept = cache.insert_filled(key, Arc::clone(&replacement), 0);
    assert!(Arc::ptr_eq(&kept, &pinned));
    assert_eq!(cache.stats().pinned_skips, 1);
    assert_eq!(b.reads(), 0);
}

#[test]
fn default_capacity_is_4096_pages_of_16_mib() {
    assert_eq!(DEFAULT_CAPACITY, 4096);
    assert_eq!(DEFAULT_CAPACITY * PAGE, 16 * 1024 * 1024);

    let inode = SparseInode::new(77, (DEFAULT_CAPACITY as u64 + 2) * PAGE as u64, 5);
    let inode_ref = sparse_ref(&inode);
    let mut cache = PageCache::new();
    assert_eq!(cache.capacity, DEFAULT_CAPACITY);

    for index in 0..=DEFAULT_CAPACITY as u64 {
        let cached = cache.read_page(ID, &inode_ref, index).unwrap();
        assert_eq!(cached[0], 5);
        assert_eq!(cached[1], 6);
    }
    let stats = cache.stats();
    assert_eq!(stats.pages, DEFAULT_CAPACITY);
    assert_eq!(stats.bytes, 16 * 1024 * 1024);
    assert_eq!((stats.fills, stats.evictions), (4097, 1));
    assert_eq!(inode.reads(), 4097);

    // Page 0 was the oldest and was evicted; page 4096 is still resident.
    let hits_before = cache.stats().hits;
    let _ = cache
        .read_page(ID, &inode_ref, DEFAULT_CAPACITY as u64)
        .unwrap();
    assert_eq!(cache.stats().hits, hits_before + 1);
    assert_eq!(inode.reads(), 4097);
    let _ = cache.read_page(ID, &inode_ref, 0).unwrap();
    assert_eq!(inode.reads(), 4098);
    assert_eq!(cache.stats().evictions, 2);
}

#[test]
fn eviction_stress_keeps_working_set_bounded() {
    const CAPACITY: usize = 128;
    const PAGES: u64 = 512;
    const STEPS: u64 = 4096;

    let inode = SparseInode::new(99, PAGES * PAGE as u64, 7);
    let inode_ref = sparse_ref(&inode);
    let mut cache = PageCache::with_capacity(CAPACITY);

    for step in 0..STEPS {
        let index = step % PAGES;
        let cached = cache.read_page(ID, &inode_ref, index).unwrap();
        assert_eq!(cached[0], 7);
        assert_eq!(cached[PAGE - 1], 7u8.wrapping_add((PAGE - 1) as u8));
    }

    let stats = cache.stats();
    assert_eq!(stats.pages, CAPACITY);
    assert_eq!(stats.bytes, CAPACITY * PAGE);
    assert_eq!(stats.misses, STEPS);
    assert_eq!(stats.fills, STEPS);
    assert_eq!(stats.hits, 0);
    assert_eq!(stats.evictions, STEPS - CAPACITY as u64);
    assert_eq!(inode.reads() as u64, STEPS);
    assert_eq!(cache.evictable.len(), CAPACITY);

    cache.invalidate(ID);
    assert_eq!(cache.stats().pages, 0);
    assert_eq!(cache.evictable.len(), 0);
}

#[test]
fn invalidate_clears_eviction_order_for_refilled_entries() {
    let a = MockInode::new(1, PAGE, 1);
    let b = MockInode::new(2, PAGE, 2);
    let c = MockInode::new(3, PAGE, 3);
    let d = MockInode::new(4, PAGE, 4);
    let mut cache = PageCache::with_capacity(2);

    let _ = cache.read_page((1, 1), &as_ref(&a), 0).unwrap();
    let _ = cache.read_page((1, 2), &as_ref(&b), 0).unwrap();
    cache.invalidate_all();
    assert_eq!(cache.evictable.len(), 0);
    let _ = cache.read_page((1, 3), &as_ref(&c), 0).unwrap();
    let _ = cache.read_page((1, 4), &as_ref(&d), 0).unwrap();
    assert_eq!(cache.stats().evictions, 0);
    assert_eq!(cache.stats().pages, 2);
    assert_eq!(cache.evictable.len(), 2);
}

#[test]
fn invalidate_all_keeps_pinned_and_rebuilds_order_after_unpin() {
    let a = MockInode::new(1, PAGE, 1);
    let b = MockInode::new(2, PAGE, 2);
    let c = MockInode::new(3, PAGE, 3);
    let mut cache = PageCache::with_capacity(1);

    let _ = cache.pin_page((1, 1), &as_ref(&a), 0).unwrap();
    let _ = cache.read_page((1, 2), &as_ref(&b), 0).unwrap();
    cache.invalidate_all();
    let stats = cache.stats();
    assert_eq!(
        (stats.pages, stats.pinned_pages, stats.pinned_skips),
        (1, 1, 1)
    );
    assert_eq!(cache.evictable.len(), 0);

    assert!(cache.unpin((1, 1), 0));
    let _ = cache.read_page((1, 3), &as_ref(&c), 0).unwrap();
    assert_eq!(cache.stats().evictions, 1);
    let _ = cache.read_page((1, 1), &as_ref(&a), 0).unwrap();
    assert_eq!(a.reads(), 2);
}
