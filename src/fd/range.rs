//! Bulk descriptor operations used by `close_range(2)`.

use alloc::vec::Vec;

use super::table::{FD_TABLES, table_mut};

/// Descriptor window `first..=last`, clamped to the table length.
fn bounds(len: usize, first: u64, last: u64) -> (usize, usize) {
    let start = usize::try_from(first).unwrap_or(usize::MAX).min(len);
    let end = if last == u64::MAX {
        len
    } else {
        usize::try_from(last.saturating_add(1))
            .unwrap_or(usize::MAX)
            .min(len)
    };
    (start, end)
}

/// Close every open descriptor in `first..=last`.
pub fn close_range(slot: usize, first: u64, last: u64) {
    let removed = {
        let mut tables = FD_TABLES.lock();
        let Ok(table) = table_mut(&mut tables, slot) else {
            return;
        };
        let (start, end) = bounds(table.slots.len(), first, last);
        let mut removed = Vec::new();
        for entry in &mut table.slots[start..end] {
            if let Some(slot) = entry.take() {
                removed.push(slot);
            }
        }
        removed
    };
    drop(removed);
}

/// Mark every open descriptor in `first..=last` close-on-exec.
pub fn set_cloexec_range(slot: usize, first: u64, last: u64) {
    let mut tables = FD_TABLES.lock();
    let Ok(table) = table_mut(&mut tables, slot) else {
        return;
    };
    let (start, end) = bounds(table.slots.len(), first, last);
    for entry in &mut table.slots[start..end] {
        if let Some(entry) = entry.as_mut() {
            entry.cloexec = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kernel_abi::flags::OpenFlags;
    use kernel_abi::types::Mode;

    #[test]
    fn bounds_clamp_to_the_table_and_cover_the_last_descriptor() {
        assert_eq!(bounds(512, 3, u64::MAX), (3, 512));
        assert_eq!(bounds(512, 3, 9), (3, 10));
        assert_eq!(bounds(512, 600, 700), (512, 512));
        assert_eq!(bounds(4, 0, u64::from(u32::MAX)), (0, 4));
    }

    #[test]
    fn close_range_closes_only_the_window_and_keeps_others() {
        let _vfs = crate::vfs::TEST_LOCK.lock();
        crate::vfs::init().expect("vfs init");
        crate::fd::fd_init(0).expect("fd init");
        let fd = crate::fd::fd_open(0, "/hello.txt", OpenFlags::RDONLY, Mode::new(0))
            .expect("open hello");
        assert_eq!(fd, 3);
        close_range(0, 3, 3);
        assert!(!crate::fd::fd_is_open(0, 3));
        assert!(crate::fd::fd_is_open(0, 0));
        assert!(crate::fd::fd_is_open(0, 1));
    }

    #[test]
    fn cloexec_range_marks_descriptors_without_closing_them() {
        let _vfs = crate::vfs::TEST_LOCK.lock();
        crate::vfs::init().expect("vfs init");
        crate::fd::fd_init(0).expect("fd init");
        let fd = crate::fd::fd_open(0, "/hello.txt", OpenFlags::RDONLY, Mode::new(0))
            .expect("open hello");
        set_cloexec_range(0, fd, fd);
        assert!(crate::fd::fd_is_open(0, fd));
        assert_eq!(crate::fd::fd_get_cloexec(0, fd), Ok(true));
        crate::fd::fd_close(0, fd).expect("close");
    }
}
