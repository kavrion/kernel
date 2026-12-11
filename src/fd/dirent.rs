//! `getdents`/`getdents64` record packing.

use kernel_abi::Errno;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::vfs::{DirEntry, FileType};

pub(crate) const DIRENT64_HEADER: usize = 19;
pub(crate) const DIRENT64_ALIGN: usize = 8;
pub(crate) const DIRENT_HEADER: usize = 18;
pub(crate) const DIRENT_ALIGN: usize = 8;

pub(super) fn dirent64_record_len(name_len: usize) -> usize {
    (DIRENT64_HEADER + name_len + 1).next_multiple_of(DIRENT64_ALIGN)
}

pub(super) fn dirent_record_len(name_len: usize) -> usize {
    (DIRENT_HEADER + name_len + 1).next_multiple_of(DIRENT_ALIGN)
}

pub(super) fn pack_dirent64(record: &mut [u8], entry: &DirEntry, next: i64) -> KernelResult<()> {
    record.fill(0);
    let record_len =
        u16::try_from(record.len()).map_err(|_| KernelError::Abi(Errno::ENAMETOOLONG))?;
    record[0..8].copy_from_slice(&entry.ino.get().to_le_bytes());
    record[8..16].copy_from_slice(&next.to_le_bytes());
    record[16..18].copy_from_slice(&record_len.to_le_bytes());
    record[18] = dirent_type(entry.file_type);
    let name = entry.name.as_bytes();
    record[DIRENT64_HEADER..DIRENT64_HEADER + name.len()].copy_from_slice(name);
    Ok(())
}

pub(super) fn pack_dirent(record: &mut [u8], entry: &DirEntry, next: i64) -> KernelResult<()> {
    record.fill(0);
    let record_len =
        u16::try_from(record.len()).map_err(|_| KernelError::Abi(Errno::ENAMETOOLONG))?;
    record[0..8].copy_from_slice(&entry.ino.get().to_le_bytes());
    record[8..16].copy_from_slice(&(next as u64).to_le_bytes());
    record[16..18].copy_from_slice(&record_len.to_le_bytes());
    let name = entry.name.as_bytes();
    record[DIRENT_HEADER..DIRENT_HEADER + name.len()].copy_from_slice(name);
    Ok(())
}

pub(super) const fn dirent_type(file_type: FileType) -> u8 {
    match file_type {
        FileType::Dir => 4,
        FileType::File => 8,
        FileType::Symlink => 10,
        FileType::CharDevice => 2,
        FileType::BlockDevice => 6,
        FileType::Fifo => 1,
        FileType::Socket => 12,
        FileType::Unknown => 0,
    }
}
