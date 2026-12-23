//! Host tests for the minimal VMA table.

use kernel_core::KernelError;

use crate::process::MAX_PROCESSES;

use super::*;

pub(super) const PAGE: u64 = 4096;
pub(super) const READ: u8 = 0x1;
pub(super) const WRITE: u8 = 0x2;
const EXEC: u8 = 0x4;

/// Serializes tests that touch the global per-slot table.
pub(crate) use super::VMA_TEST_LOCK;

const FILE_ID: (u64, u64) = (7, 42);

fn anon(start: u64, end: u64, prot: u8) -> Vma {
    Vma::anon(start, end, prot)
}

fn file(start: u64, end: u64, prot: u8, offset: u64) -> Vma {
    Vma::file(start, end, prot, FILE_ID, offset)
}

#[test]
fn new_and_default_are_empty() {
    let table = VmaTable::new();
    assert!(table.is_empty());
    assert_eq!(table.len(), 0);
    assert_eq!(table.get(0), None);
    assert!(table.as_slice().is_empty());

    let table = VmaTable::default();
    assert!(table.is_empty());
}

#[test]
fn insert_keeps_entries_sorted() {
    let mut table = VmaTable::new();
    assert_eq!(table.insert(anon(0x5000, 0x6000, READ)), Ok(()));
    assert_eq!(table.insert(anon(0x1000, 0x2000, READ)), Ok(()));
    assert_eq!(table.insert(anon(0x3000, 0x4000, WRITE)), Ok(()));

    assert_eq!(table.len(), 3);
    assert!(!table.is_empty());
    assert_eq!(table.get(0), Some(anon(0x1000, 0x2000, READ)));
    assert_eq!(table.get(1), Some(anon(0x3000, 0x4000, WRITE)));
    assert_eq!(table.get(2), Some(anon(0x5000, 0x6000, READ)));
    assert_eq!(table.get(3), None);
    assert_eq!(table.as_slice()[0], Some(anon(0x1000, 0x2000, READ)));
    assert_eq!(table.as_slice().len(), 3);
}

#[test]
fn insert_merges_compatible_adjacent_entries() {
    let mut table = VmaTable::new();
    assert_eq!(table.insert(anon(0x1000, 0x2000, READ)), Ok(()));
    assert_eq!(table.insert(anon(0x2000, 0x3000, READ)), Ok(()));
    assert_eq!(table.insert(anon(0x3000, 0x4000, READ)), Ok(()));
    assert_eq!(table.insert(anon(0x4000, 0x5000, WRITE)), Ok(()));
    assert_eq!(table.len(), 2);
    assert_eq!(table.get(0), Some(anon(0x1000, 0x4000, READ)));
    assert_eq!(table.get(1), Some(anon(0x4000, 0x5000, WRITE)));

    let mut files = VmaTable::new();
    assert_eq!(files.insert(file(0x2000, 0x3000, READ, 0x1000)), Ok(()));
    assert_eq!(files.insert(file(0x1000, 0x2000, READ, 0)), Ok(()));
    assert_eq!(files.insert(file(0x3000, 0x4000, READ, 0x2000)), Ok(()));
    assert_eq!(files.len(), 1);
    assert_eq!(files.get(0), Some(file(0x1000, 0x4000, READ, 0)));

    assert_eq!(files.insert(file(0x5000, 0x6000, READ, 0x1000)), Ok(()));
    assert_eq!(files.len(), 2);
}

#[test]
fn insert_rejects_overlaps_and_duplicates() {
    let mut table = VmaTable::new();
    assert_eq!(table.insert(anon(0x2000, 0x4000, READ)), Ok(()));

    let overlaps = [
        anon(0x2000, 0x4000, WRITE),
        anon(0x1000, 0x3000, READ),
        anon(0x3000, 0x5000, READ),
        anon(0x1000, 0x5000, READ),
        anon(0x2000, 0x3000, READ),
        anon(0x3000, 0x4000, READ),
    ];
    for vma in overlaps {
        assert_eq!(table.insert(vma), Err(KernelError::AlreadyExists));
    }
    assert_eq!(table.len(), 1);

    assert_eq!(table.insert(anon(0x4000, 0x5000, EXEC)), Ok(()));
    assert_eq!(table.insert(anon(0x1000, 0x2000, WRITE)), Ok(()));
    assert_eq!(table.len(), 3);
}

#[test]
fn insert_rejects_capacity() {
    let mut table = VmaTable::new();
    for index in 0..MAX_VMAS {
        let start = 0x100_0000 + (index as u64) * 2 * PAGE;
        assert_eq!(table.insert(anon(start, start + PAGE, READ)), Ok(()));
    }
    assert_eq!(table.len(), MAX_VMAS);

    let start = 0x100_0000 + (MAX_VMAS as u64) * 2 * PAGE;
    assert_eq!(
        table.insert(anon(start, start + PAGE, READ)),
        Err(KernelError::NoMemory)
    );
    assert_eq!(table.len(), MAX_VMAS);
}

#[test]
fn insert_rejects_empty_and_misaligned_ranges() {
    let mut table = VmaTable::new();
    let invalid = [
        (0, 0),
        (0x1000, 0x1000),
        (0x2000, 0x1000),
        (0x1001, 0x2000),
        (0x1000, 0x2001),
        (0x1001, 0x1001),
    ];
    for (start, end) in invalid {
        assert_eq!(
            table.insert(anon(start, end, READ)),
            Err(KernelError::InvalidArgument)
        );
    }
    assert!(table.is_empty());
}

#[test]
fn table_tracks_more_than_256_vmas_and_places_new_gaps() {
    let mut table = VmaTable::new();
    for index in 0..600u64 {
        let start = 0x100_0000 + index * 2 * PAGE;
        assert_eq!(table.insert(anon(start, start + PAGE, READ)), Ok(()));
    }
    assert_eq!(table.len(), 600);
    let placed = table
        .place_top_down(0x200_0000, 0x1000, PAGE, PAGE)
        .expect("gap above 600 VMAs");
    assert_eq!(placed, 0x200_0000 - PAGE);
    assert_eq!(table.insert(anon(placed, placed + PAGE, READ)), Ok(()));
    assert_eq!(table.len(), 601);

    // Splitting a multi-page VMA while the table is large still succeeds.
    let split_start = 0x300_0000;
    assert_eq!(
        table.insert(anon(split_start, split_start + 4 * PAGE, READ)),
        Ok(())
    );
    assert_eq!(
        table.remove_range(split_start + PAGE, split_start + 2 * PAGE),
        Ok(())
    );
    assert_eq!(table.len(), 603);
}

#[test]
fn insert_accepts_valid_file_mapping() {
    let mut table = VmaTable::new();
    let vma = file(0x1000, 0x5000, READ | EXEC, 0x4000);
    assert_eq!(table.insert(vma), Ok(()));

    assert_eq!(table.len(), 1);
    let stored = table.get(0).expect("file mapping");
    assert_eq!(stored, vma);
    assert_eq!(stored.kind, VmaKind::File);
    assert_eq!(stored.file, Some(FILE_ID));
    assert_eq!(stored.file_offset, 0x4000);

    // A file mapping at offset zero is also valid.
    assert_eq!(table.insert(file(0x5000, 0x6000, READ, 0)), Ok(()));
    assert_eq!(table.get(1), Some(file(0x5000, 0x6000, READ, 0)));
}

#[test]
fn insert_rejects_inconsistent_backing_metadata() {
    let mut table = VmaTable::new();
    let invalid = [
        // File kind without an identity.
        Vma {
            file: None,
            ..file(0x1000, 0x2000, READ, 0)
        },
        // File offset not aligned to 4 KiB.
        Vma {
            file_offset: 0x1800,
            ..file(0x1000, 0x2000, READ, 0)
        },
        // Anonymous mapping with an identity.
        Vma {
            file: Some(FILE_ID),
            ..anon(0x1000, 0x2000, READ)
        },
        // Anonymous mapping with a file offset.
        Vma {
            file_offset: PAGE,
            ..anon(0x1000, 0x2000, READ)
        },
    ];
    for vma in invalid {
        assert_eq!(table.insert(vma), Err(KernelError::InvalidArgument));
    }
    assert!(table.is_empty());

    assert_eq!(table.insert(anon(0x1000, 0x2000, READ)), Ok(()));
    assert_eq!(table.insert(file(0x2000, 0x3000, READ, 0)), Ok(()));
    assert_eq!(table.len(), 2);
}

#[test]
fn contains_requires_uninterrupted_coverage() {
    let mut table = VmaTable::new();
    assert_eq!(table.insert(anon(0x1000, 0x3000, READ)), Ok(()));
    assert_eq!(table.insert(anon(0x3000, 0x5000, READ)), Ok(()));

    assert!(table.contains(0x1000, 0x5000));
    assert!(table.contains(0x2000, 0x4000));
    assert!(table.contains(0x1000, 0x2000));
    assert!(!table.contains(0x1000, 0x6000));
    assert!(!table.contains(0, 0x2000));
    assert!(!table.contains(0x1000, 0x1000));
    assert!(!table.contains(0x1001, 0x2000));

    let mut table = VmaTable::new();
    assert_eq!(table.insert(anon(0x1000, 0x2000, READ)), Ok(()));
    assert_eq!(table.insert(anon(0x3000, 0x4000, READ)), Ok(()));
    assert!(!table.contains(0x1000, 0x4000));
}

#[test]
fn backing_kind_does_not_affect_contains_or_lookup() {
    let mut table = VmaTable::new();
    assert_eq!(table.insert(anon(0x1000, 0x3000, READ)), Ok(()));
    assert_eq!(table.insert(file(0x3000, 0x5000, EXEC, 0x1000)), Ok(()));

    assert!(table.contains(0x1000, 0x5000));
    assert!(table.contains(0x2000, 0x4000));
    assert!(table.contains(0x3000, 0x4000));
    assert!(!table.contains(0x1000, 0x6000));
    assert!(!table.contains(0x2000, 0x6000));
    assert_eq!(table.get(0), Some(anon(0x1000, 0x3000, READ)));
    assert_eq!(table.get(1), Some(file(0x3000, 0x5000, EXEC, 0x1000)));
    assert_eq!(table.get(2), None);
}

#[test]
fn remove_trims_left_and_right_edges() {
    let mut left = VmaTable::new();
    assert_eq!(left.insert(anon(0x1000, 0x5000, WRITE)), Ok(()));
    assert_eq!(left.remove_range(0x1000, 0x3000), Ok(()));
    assert_eq!(left.len(), 1);
    assert_eq!(left.get(0), Some(anon(0x3000, 0x5000, WRITE)));

    let mut right = VmaTable::new();
    assert_eq!(right.insert(anon(0x1000, 0x5000, WRITE)), Ok(()));
    assert_eq!(right.remove_range(0x3000, 0x5000), Ok(()));
    assert_eq!(right.len(), 1);
    assert_eq!(right.get(0), Some(anon(0x1000, 0x3000, WRITE)));
}

#[test]
fn remove_splits_a_middle_hole() {
    let mut table = VmaTable::new();
    assert_eq!(table.insert(anon(0x1000, 0x5000, WRITE)), Ok(()));
    assert_eq!(table.remove_range(0x2000, 0x3000), Ok(()));

    assert_eq!(table.len(), 2);
    assert_eq!(table.get(0), Some(anon(0x1000, 0x2000, WRITE)));
    assert_eq!(table.get(1), Some(anon(0x3000, 0x5000, WRITE)));
}

#[test]
fn remove_split_preserves_file_metadata() {
    let mut table = VmaTable::new();
    assert_eq!(table.insert(file(0x1000, 0x5000, READ, 0x3000)), Ok(()));
    assert_eq!(table.remove_range(0x2000, 0x3000), Ok(()));

    assert_eq!(table.len(), 2);
    assert_eq!(table.get(0), Some(file(0x1000, 0x2000, READ, 0x3000)));
    assert_eq!(table.get(1), Some(file(0x3000, 0x5000, READ, 0x5000)));
}

#[test]
fn remove_trim_preserves_file_metadata() {
    let mut left = VmaTable::new();
    assert_eq!(left.insert(file(0x1000, 0x5000, WRITE, 0x2000)), Ok(()));
    assert_eq!(left.remove_range(0x1000, 0x3000), Ok(()));
    assert_eq!(left.get(0), Some(file(0x3000, 0x5000, WRITE, 0x4000)));

    let mut right = VmaTable::new();
    assert_eq!(right.insert(file(0x1000, 0x5000, WRITE, 0x2000)), Ok(()));
    assert_eq!(right.remove_range(0x3000, 0x5000), Ok(()));
    assert_eq!(right.get(0), Some(file(0x1000, 0x3000, WRITE, 0x2000)));
}

#[test]
fn remove_across_multiple_entries() {
    let mut table = VmaTable::new();
    assert_eq!(table.insert(anon(0x1000, 0x3000, READ)), Ok(()));
    assert_eq!(table.insert(anon(0x4000, 0x6000, WRITE)), Ok(()));
    assert_eq!(table.insert(anon(0x7000, 0x9000, READ)), Ok(()));

    assert_eq!(table.remove_range(0x2000, 0x8000), Ok(()));
    assert_eq!(table.len(), 2);
    assert_eq!(table.get(0), Some(anon(0x1000, 0x2000, READ)));
    assert_eq!(table.get(1), Some(anon(0x8000, 0x9000, READ)));
}

#[test]
fn remove_uncovered_ranges_succeed() {
    let mut table = VmaTable::new();
    assert_eq!(table.insert(anon(0x1000, 0x2000, READ)), Ok(()));

    assert_eq!(table.remove_range(0x3000, 0x4000), Ok(()));
    assert_eq!(table.remove_range(0x2000, 0x3000), Ok(()));
    assert_eq!(table.len(), 1);
    assert_eq!(table.get(0), Some(anon(0x1000, 0x2000, READ)));

    let mut empty = VmaTable::new();
    assert_eq!(empty.remove_range(0x1000, 0x2000), Ok(()));
    assert!(empty.is_empty());
}

#[test]
fn remove_is_idempotent() {
    let mut table = VmaTable::new();
    assert_eq!(table.insert(anon(0x1000, 0x5000, READ)), Ok(()));
    assert_eq!(table.remove_range(0x2000, 0x3000), Ok(()));
    assert_eq!(table.remove_range(0x2000, 0x3000), Ok(()));

    assert_eq!(table.len(), 2);
    assert_eq!(table.get(0), Some(anon(0x1000, 0x2000, READ)));
    assert_eq!(table.get(1), Some(anon(0x3000, 0x5000, READ)));
}

#[test]
fn remove_rejects_empty_and_invalid_ranges() {
    let mut table = VmaTable::new();
    for (start, end) in [
        (0x1000, 0x1000),
        (0x2000, 0x1000),
        (0x1001, 0x2000),
        (0x1000, 0x2001),
    ] {
        assert_eq!(
            table.remove_range(start, end),
            Err(KernelError::InvalidArgument)
        );
    }
}

#[test]
fn remove_split_returns_nomemory_when_full() {
    let mut table = VmaTable::new();
    assert_eq!(table.insert(anon(0x1000, 0x10000, READ)), Ok(()));
    for index in 1..MAX_VMAS {
        let start = 0x100_0000 + (index as u64) * 2 * PAGE;
        assert_eq!(table.insert(anon(start, start + PAGE, READ)), Ok(()));
    }
    assert_eq!(table.len(), MAX_VMAS);

    assert_eq!(
        table.remove_range(0x2000, 0x3000),
        Err(KernelError::NoMemory)
    );
    assert_eq!(table.len(), MAX_VMAS);
    assert_eq!(table.get(0), Some(anon(0x1000, 0x10000, READ)));
}

#[test]
fn protect_splits_and_updates_only_covered_parts() {
    let mut table = VmaTable::new();
    assert_eq!(table.insert(anon(0x1000, 0x5000, READ | WRITE)), Ok(()));

    assert_eq!(table.protect_range(0x2000, 0x4000, READ), Ok(()));
    assert_eq!(table.len(), 3);
    assert_eq!(table.get(0), Some(anon(0x1000, 0x2000, READ | WRITE)));
    assert_eq!(table.get(1), Some(anon(0x2000, 0x4000, READ)));
    assert_eq!(table.get(2), Some(anon(0x4000, 0x5000, READ | WRITE)));
}

#[test]
fn protect_split_preserves_file_metadata() {
    let mut table = VmaTable::new();
    assert_eq!(
        table.insert(file(0x1000, 0x5000, READ | WRITE, 0x2000)),
        Ok(())
    );

    assert_eq!(table.protect_range(0x2000, 0x4000, READ), Ok(()));
    assert_eq!(table.len(), 3);
    assert_eq!(
        table.get(0),
        Some(file(0x1000, 0x2000, READ | WRITE, 0x2000))
    );
    assert_eq!(table.get(1), Some(file(0x2000, 0x4000, READ, 0x3000)));
    assert_eq!(
        table.get(2),
        Some(file(0x4000, 0x5000, READ | WRITE, 0x5000))
    );
}

#[test]
fn protect_across_multiple_entries_merges_covered_pieces() {
    let mut table = VmaTable::new();
    assert_eq!(table.insert(anon(0x1000, 0x3000, READ)), Ok(()));
    assert_eq!(table.insert(anon(0x3000, 0x5000, READ | WRITE)), Ok(()));

    assert_eq!(table.protect_range(0x2000, 0x4000, EXEC), Ok(()));
    assert_eq!(table.len(), 3);
    assert_eq!(table.get(0), Some(anon(0x1000, 0x2000, READ)));
    assert_eq!(table.get(1), Some(anon(0x2000, 0x4000, EXEC)));
    assert_eq!(table.get(2), Some(anon(0x4000, 0x5000, READ | WRITE)));
}

#[test]
fn protect_requires_full_coverage() {
    let mut table = VmaTable::new();
    assert_eq!(table.insert(anon(0x2000, 0x4000, READ)), Ok(()));

    assert_eq!(
        table.protect_range(0x1000, 0x3000, WRITE),
        Err(KernelError::NotFound)
    );
    assert_eq!(table.len(), 1);
    assert_eq!(table.get(0), Some(anon(0x2000, 0x4000, READ)));

    assert_eq!(
        VmaTable::new().protect_range(0x1000, 0x2000, READ),
        Err(KernelError::NotFound)
    );
}

#[test]
fn protect_rejects_invalid_ranges() {
    let mut table = VmaTable::new();
    assert_eq!(table.insert(anon(0x1000, 0x2000, READ)), Ok(()));

    for (start, end) in [
        (0x1000, 0x1000),
        (0x2000, 0x1000),
        (0x1001, 0x2000),
        (0x1000, 0x2001),
    ] {
        assert_eq!(
            table.protect_range(start, end, READ),
            Err(KernelError::InvalidArgument)
        );
    }
    assert_eq!(table.get(0), Some(anon(0x1000, 0x2000, READ)));
}

#[test]
fn protect_split_returns_nomemory_when_full() {
    let mut table = VmaTable::new();
    assert_eq!(table.insert(anon(0x1000, 0x10000, READ)), Ok(()));
    for index in 1..MAX_VMAS {
        let start = 0x100_0000 + (index as u64) * 2 * PAGE;
        assert_eq!(table.insert(anon(start, start + PAGE, READ)), Ok(()));
    }
    assert_eq!(table.len(), MAX_VMAS);

    assert_eq!(
        table.protect_range(0x2000, 0x3000, WRITE),
        Err(KernelError::NoMemory)
    );
    assert_eq!(table.len(), MAX_VMAS);
    assert_eq!(table.get(0), Some(anon(0x1000, 0x10000, READ)));
}

#[test]
fn place_empty_table_uses_the_top() {
    let table = VmaTable::new();
    assert_eq!(
        table.place_top_down(0x10_0000, 0x1000, 0x1000, 0x1000),
        Some(0x0F_F000)
    );
    // `len` is rounded up from 0x1234 to 0x2000.
    assert_eq!(
        table.place_top_down(0x10_0000, 0x1000, 0x1234, 0x1000),
        Some(0x0F_E000)
    );
    assert_eq!(table.place_top_down(0x10_0000, 0x1000, 0, 0x1000), None);
    assert_eq!(table.place_top_down(0x800, 0, 0x1000, 0), None);
    assert_eq!(table.place_top_down(0x1000, 0x2000, 0x1000, 0), None);
    assert_eq!(table.place_top_down(u64::MAX, 0, u64::MAX, 0), None);
}

#[test]
fn place_respects_guard_above_and_below() {
    let mut above = VmaTable::new();
    assert_eq!(above.insert(anon(0xF0000, 0xF1000, READ)), Ok(()));
    assert_eq!(
        above.place_top_down(0x10_0000, 0x1000, 0x1000, 0x1000),
        Some(0x0F_F000)
    );

    let mut below = VmaTable::new();
    assert_eq!(below.insert(anon(0xF9000, 0xFA000, READ)), Ok(()));
    assert_eq!(
        below.place_top_down(0x10_0000, 0x1000, 0x8000, 0x1000),
        Some(0x0F_0000)
    );
}

#[test]
fn place_respects_floor_and_guard_zero() {
    let table = VmaTable::new();
    assert_eq!(
        table.place_top_down(0x10_0000, 0xE000, 0x2000, 0),
        Some(0x0F_E000)
    );
    assert_eq!(
        table.place_top_down(0x10_0000, 0x0F_F000, 0x1000, 0),
        Some(0x0F_F000)
    );
    assert_eq!(table.place_top_down(0x10_0000, 0x0F_F001, 0x1000, 0), None);

    let mut adjacent = VmaTable::new();
    assert_eq!(adjacent.insert(anon(0xF0000, 0x10_0000, READ)), Ok(()));
    assert_eq!(
        adjacent.place_top_down(0x10_0000, 0x1000, 0x1000, 0),
        Some(0xEF000)
    );
}

#[test]
fn place_insert_place_moves_down_without_overlap() {
    let mut table = VmaTable::new();
    let first = table
        .place_top_down(0x10_0000, 0x1000, 0x2000, 0x1000)
        .expect("first placement");
    assert_eq!(first, 0x0F_E000);
    assert_eq!(table.insert(anon(first, first + 0x2000, READ)), Ok(()));

    let second = table
        .place_top_down(0x10_0000, 0x1000, 0x2000, 0x1000)
        .expect("second placement");
    assert_eq!(second, 0x0F_B000);
    assert_eq!(table.insert(anon(second, second + 0x2000, READ)), Ok(()));

    let third = table
        .place_top_down(0x10_0000, 0x1000, 0x2000, 0x1000)
        .expect("third placement");
    assert_eq!(third, 0x0F_8000);
    assert_eq!(table.insert(anon(third, third + 0x2000, READ)), Ok(()));

    assert!(second + 0x2000 + 0x1000 <= first);
    assert!(third + 0x2000 + 0x1000 <= second);
}

#[test]
fn place_handles_overflow_and_huge_guard() {
    let table = VmaTable::new();
    assert_eq!(table.place_top_down(u64::MAX, 0, u64::MAX - 0x800, 0), None);

    let mut table = VmaTable::new();
    assert_eq!(table.insert(anon(0x1000, 0x2000, READ)), Ok(()));
    assert_eq!(table.place_top_down(0x10_0000, 0, 0x1000, u64::MAX), None);
}

#[test]
fn place_ignores_backing_kind() {
    let mut anon_table = VmaTable::new();
    assert_eq!(anon_table.insert(anon(0xF0000, 0xFA000, READ)), Ok(()));

    let mut file_table = VmaTable::new();
    assert_eq!(
        file_table.insert(file(0xF0000, 0xFA000, READ, 0x3000)),
        Ok(())
    );

    for guard in [0, PAGE] {
        for len in [PAGE, 0x2000] {
            assert_eq!(
                file_table.place_top_down(0x10_0000, 0x1000, len, guard),
                anon_table.place_top_down(0x10_0000, 0x1000, len, guard)
            );
        }
    }
    assert_eq!(
        file_table.place_top_down(0x10_0000, 0x1000, 0x8000, PAGE),
        Some(0x0E_7000)
    );
}

#[test]
fn place_matches_bruteforce_on_small_tables() {
    let layouts: &[&[(u64, u64)]] = &[
        &[],
        &[(1, 3)],
        &[(5, 7)],
        &[(10, 12)],
        &[(20, 21), (21, 24)],
        &[(1, 3), (5, 7), (10, 12), (20, 21), (21, 24), (30, 32)],
        &[(2, 6), (8, 9), (12, 18), (22, 23)],
        &[(0, 1)],
        &[(40, 42)],
        &[(0, 1), (10, 12), (40, 42)],
    ];
    for ranges in layouts {
        let mut table = VmaTable::new();
        for &(start, end) in *ranges {
            assert_eq!(table.insert(anon(start * PAGE, end * PAGE, READ)), Ok(()));
        }
        for guard in [0, PAGE, 2 * PAGE] {
            for len in [PAGE, 2 * PAGE, 3 * PAGE] {
                for floor in [PAGE, 3 * PAGE, 7 * PAGE] {
                    let expected = brute_place(&table, 32 * PAGE, floor, len, guard);
                    assert_eq!(
                        table.place_top_down(32 * PAGE, floor, len, guard),
                        expected,
                        "ranges={ranges:?} guard={guard} len={len} floor={floor}"
                    );
                }
            }
        }
    }
}

fn brute_place(table: &VmaTable, ceiling: u64, floor: u64, len: u64, guard: u64) -> Option<u64> {
    let len = len.checked_add(PAGE - 1).map(|value| value & !(PAGE - 1))?;
    if len == 0 || floor > ceiling {
        return None;
    }
    let mut start = ceiling.checked_sub(len)? & !(PAGE - 1);
    loop {
        if start < floor {
            return None;
        }
        let end = start.checked_add(len)?;
        let fits = table.as_slice().iter().flatten().all(|vma| {
            end.saturating_add(guard) <= vma.start || start >= vma.end.saturating_add(guard)
        });
        if end <= ceiling && fits {
            return Some(start);
        }
        if start == 0 {
            return None;
        }
        start -= PAGE;
    }
}

#[test]
fn copy_from_is_independent() {
    let mut source = VmaTable::new();
    assert_eq!(source.insert(anon(0x1000, 0x2000, READ)), Ok(()));

    let mut destination = VmaTable::new();
    assert_eq!(destination.insert(anon(0x9000, 0xA000, WRITE)), Ok(()));
    destination.copy_from(&source).expect("copy");
    assert_eq!(destination.len(), 1);
    assert_eq!(destination.get(0), Some(anon(0x1000, 0x2000, READ)));

    assert_eq!(source.remove_range(0x1000, 0x2000), Ok(()));
    assert!(source.is_empty());
    assert_eq!(destination.get(0), Some(anon(0x1000, 0x2000, READ)));

    assert_eq!(source.insert(anon(0x3000, 0x4000, WRITE)), Ok(()));
    assert_eq!(destination.len(), 1);
    assert_eq!(destination.get(0), Some(anon(0x1000, 0x2000, READ)));

    destination.reset();
    assert_eq!(source.len(), 1);
}

#[test]
fn copy_from_copies_file_metadata() {
    let mut source = VmaTable::new();
    assert_eq!(
        source.insert(file(0x1000, 0x3000, READ | EXEC, 0x5000)),
        Ok(())
    );

    let mut destination = VmaTable::new();
    assert_eq!(destination.insert(anon(0x9000, 0xA000, WRITE)), Ok(()));
    destination.copy_from(&source).expect("copy");

    assert_eq!(destination.len(), 1);
    let copied = destination.get(0).expect("copied VMA");
    assert_eq!(copied, file(0x1000, 0x3000, READ | EXEC, 0x5000));
    assert_eq!(copied.kind, VmaKind::File);
    assert_eq!(copied.file, Some(FILE_ID));
    assert_eq!(copied.file_offset, 0x5000);

    assert_eq!(source.remove_range(0x1000, 0x3000), Ok(()));
    assert!(source.is_empty());
    assert_eq!(
        destination.get(0),
        Some(file(0x1000, 0x3000, READ | EXEC, 0x5000))
    );
}

#[test]
fn slot_helpers_copy_reset_and_ignore_bad_slots() {
    let _guard = VMA_TEST_LOCK.lock();
    reset_slot(0);
    reset_slot(1);

    assert_eq!(with_table(0, |table| table.is_empty()), Some(true));
    assert_eq!(
        with_table(0, |table| table.insert(anon(0x1000, 0x2000, READ))),
        Some(Ok(()))
    );
    assert_eq!(with_table(0, |table| table.len()), Some(1));

    copy_slot(0, 1).expect("copy slot");
    assert_eq!(with_table(1, |table| table.len()), Some(1));
    assert_eq!(
        with_table(1, |table| table.get(0)),
        Some(Some(anon(0x1000, 0x2000, READ)))
    );

    reset_slot(0);
    assert_eq!(with_table(0, |table| table.len()), Some(0));
    assert_eq!(with_table(1, |table| table.len()), Some(1));

    assert_eq!(with_table(MAX_PROCESSES, |table| table.len()), None);
    reset_slot(MAX_PROCESSES);
    copy_slot(MAX_PROCESSES, 1).expect("out of range parent");
    assert_eq!(with_table(1, |table| table.len()), Some(1));
    copy_slot(1, MAX_PROCESSES).expect("out of range child");
    assert_eq!(with_table(1, |table| table.len()), Some(1));
    copy_slot(1, 1).expect("same slot");
    assert_eq!(with_table(1, |table| table.len()), Some(1));

    reset_slot(1);
}

#[test]
fn slot_copy_from_an_empty_parent_clears_the_child() {
    let _guard = VMA_TEST_LOCK.lock();
    reset_slot(0);
    reset_slot(1);
    assert_eq!(
        with_table(1, |table| table.insert(anon(0x1000, 0x2000, READ))),
        Some(Ok(()))
    );

    copy_slot(0, 1).expect("copy slot");
    assert_eq!(with_table(1, |table| table.len()), Some(0));
}

#[test]
fn pinned_defaults_to_false_and_with_pinned_sets_it() {
    assert!(!anon(0x1000, 0x2000, READ).pinned);
    assert!(!file(0x1000, 0x2000, READ, 0).pinned);
    assert!(file(0x1000, 0x2000, READ, 0).with_pinned(true).pinned);
}

#[test]
fn remove_range_reporting_returns_trimmed_file_ranges() {
    let mut table = VmaTable::new();
    assert_eq!(table.insert(file(0x1000, 0x5000, READ, 0x2000)), Ok(()));

    let removed = table.remove_range_reporting(0x2000, 0x4000).unwrap();
    assert_eq!(removed.len(), 1);
    assert_eq!((removed[0].start, removed[0].end), (0x2000, 0x4000));
    assert_eq!(removed[0].file_offset, 0x3000);
    assert_eq!(removed[0].file, Some(FILE_ID));

    assert_eq!(table.len(), 2);
    assert_eq!(table.get(0), Some(file(0x1000, 0x2000, READ, 0x2000)));
    assert_eq!(table.get(1), Some(file(0x4000, 0x5000, READ, 0x5000)));
}

#[test]
fn remove_range_reporting_is_idempotent() {
    let mut table = VmaTable::new();
    assert_eq!(table.insert(file(0x1000, 0x2000, READ, 0)), Ok(()));

    let removed = table.remove_range_reporting(0x1000, 0x2000).unwrap();
    assert_eq!(removed.len(), 1);
    assert_eq!((removed[0].start, removed[0].end), (0x1000, 0x2000));
    assert!(table.is_empty());
    assert!(
        table
            .remove_range_reporting(0x1000, 0x2000)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn protect_range_with_pinned_updates_only_the_covered_pieces() {
    let mut table = VmaTable::new();
    assert_eq!(
        table.insert(file(0x1000, 0x5000, READ, 0).with_pinned(true)),
        Ok(())
    );

    assert_eq!(
        table.protect_range_with_pinned(0x2000, 0x4000, WRITE, false),
        Ok(())
    );
    assert!(table.get(0).unwrap().pinned);
    assert_eq!(table.get(1).unwrap().prot, WRITE);
    assert!(!table.get(1).unwrap().pinned);
    assert!(table.get(2).unwrap().pinned);
}

#[test]
fn copy_from_replaces_the_destination_table() {
    let mut source = VmaTable::new();
    assert_eq!(source.insert(anon(0x1000, 0x3000, READ)), Ok(()));
    assert_eq!(source.insert(anon(0x3000, 0x5000, READ | WRITE)), Ok(()));

    let mut destination = VmaTable::new();
    assert_eq!(
        destination.insert(file(0x8000, 0x9000, READ, 0x8000)),
        Ok(())
    );
    destination.copy_from(&source).expect("copy");

    assert_eq!(destination.len(), 2);
    assert_eq!(destination.get(0), Some(anon(0x1000, 0x3000, READ)));
    assert_eq!(destination.get(1), Some(anon(0x3000, 0x5000, READ | WRITE)));
}

#[test]
fn copy_slot_preserves_the_pin_ledger() {
    let _guard = VMA_TEST_LOCK.lock();
    reset_slot(0);
    reset_slot(1);
    assert_eq!(
        with_table(0, |table| table
            .insert(file(0x1000, 0x3000, READ, 0).with_pinned(true))),
        Some(Ok(()))
    );

    copy_slot(0, 1).expect("copy slot");
    assert_eq!(
        with_table(1, |table| table.get(0)),
        Some(Some(file(0x1000, 0x3000, READ, 0).with_pinned(true)))
    );
    reset_slot(0);
    reset_slot(1);
}
