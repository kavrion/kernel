//! Device VMA accounting tests.

use alloc::sync::Arc;
use core::sync::atomic::AtomicUsize;

use super::tests::{PAGE, READ, VMA_TEST_LOCK, WRITE};
use super::*;

/// Host-only device mapping that records retain/release traffic.
struct MockDeviceMapping {
    pages: u64,
    retained: AtomicUsize,
    released: AtomicUsize,
}

impl MockDeviceMapping {
    fn new(pages: u64) -> Self {
        Self {
            pages,
            retained: AtomicUsize::new(0),
            released: AtomicUsize::new(0),
        }
    }
}

impl kernel_fs::char::DeviceMapping for MockDeviceMapping {
    fn len(&self) -> u64 {
        self.pages.saturating_mul(PAGE)
    }

    fn page_physical(&self, index: u64) -> Option<u64> {
        (index < self.pages).then_some(0x1000_0000 + index * PAGE)
    }

    fn retain(&self, _first_page: u64, pages: u64) {
        self.retained
            .fetch_add(pages as usize, core::sync::atomic::Ordering::Relaxed);
    }

    fn release(&self, _first_page: u64, pages: u64) {
        self.released
            .fetch_add(pages as usize, core::sync::atomic::Ordering::Relaxed);
    }
}

#[test]
fn device_vmas_retain_fork_copies_and_release_on_teardown() {
    let _guard = VMA_TEST_LOCK.lock();
    reset_slot(0);
    reset_slot(1);
    kernel_fs::char::reset_device_mappings();

    let mock = Arc::new(MockDeviceMapping::new(4));
    let mapping = Arc::clone(&mock) as Arc<dyn kernel_fs::char::DeviceMapping>;
    let token = kernel_fs::char::register_device_mapping(&mapping, 4);
    assert_eq!(
        with_table(0, |table| table.insert(Vma::device(
            0x1000_0000,
            0x1000_4000,
            READ | WRITE,
            token,
            0
        ))),
        Some(Ok(()))
    );

    copy_slot(0, 1).expect("copy slot");
    assert_eq!(mock.retained.load(core::sync::atomic::Ordering::Relaxed), 4);
    assert!(kernel_fs::char::device_mapping(token).is_some());

    reset_slot(1);
    assert_eq!(mock.released.load(core::sync::atomic::Ordering::Relaxed), 4);
    assert!(kernel_fs::char::device_mapping(token).is_some());

    // Split the parent VMA and release the removed middle range separately.
    let removed = with_table(0, |table| {
        table.remove_range_reporting(0x1000_1000, 0x1000_3000)
    })
    .unwrap()
    .unwrap();
    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0].file_offset, PAGE);
    release_vma(&removed[0]);
    assert_eq!(mock.released.load(core::sync::atomic::Ordering::Relaxed), 6);
    assert!(kernel_fs::char::device_mapping(token).is_some());

    reset_slot(0);
    assert_eq!(mock.released.load(core::sync::atomic::Ordering::Relaxed), 8);
    assert!(kernel_fs::char::device_mapping(token).is_none());
    kernel_fs::char::reset_device_mappings();
}
