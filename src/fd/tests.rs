//! Host tests for descriptor tables, file operations and pipes.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_abi::flags::OpenFlags;
use kernel_abi::types::{Mode, seek};
use kernel_core::KernelError;
use kernel_fs::vfs::{DirEntry, FileType, S_IFCHR, S_IFIFO, S_IFREG, S_IFSOCK};

use crate::process::MAX_PROCESSES;

use super::dirent::{
    dirent_record_len, dirent_type, dirent64_record_len, pack_dirent, pack_dirent64,
};
use super::*;

const HELLO: &[u8] = b"hello from tmpfs\n";
const PARENT: usize = 0;
const CHILD: usize = 1;

fn setup(parent: usize) {
    crate::vfs::init().unwrap();
    fd_init(parent).unwrap();
    fd_close_all(CHILD);
}

fn open_hello(slot: usize) -> u64 {
    fd_open(slot, "/hello.txt", OpenFlags::RDONLY, Mode::new(0o644)).unwrap()
}

#[test]
fn init_installs_console_descriptors() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    fd_init(PARENT).unwrap();

    for fd in 0..3u64 {
        let metadata = fd_stat(PARENT, fd).unwrap();
        assert_eq!(metadata.ino, fd + 1);
        assert_eq!(metadata.mode, S_IFCHR | 0o620);
        assert_eq!(metadata.size, 0);
    }

    let mut buffer = [0xaa; 8];
    assert_eq!(fd_read(PARENT, 0, &mut buffer).unwrap(), 0);
    assert_eq!(
        fd_read(PARENT, 1, &mut buffer).unwrap_err(),
        KernelError::Abi(Errno::EBADF)
    );
    assert_eq!(fd_write(PARENT, 1, b"ignored").unwrap(), 7);
    assert_eq!(fd_write(PARENT, 2, b"ignored").unwrap(), 7);
    assert_eq!(
        fd_write(PARENT, 0, b"ignored").unwrap_err(),
        KernelError::Abi(Errno::EBADF)
    );
    assert_eq!(
        fd_lseek(PARENT, 0, 0, seek::SET).unwrap_err(),
        KernelError::Abi(Errno::ESPIPE)
    );
    assert_eq!(fd_is_console(PARENT, 0), Some(true));
    assert_eq!(fd_access(PARENT, 0), Some((true, false)));
    assert_eq!(fd_access(PARENT, 1), Some((false, true)));
}

#[test]
fn close_reuses_the_lowest_descriptor_including_console() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);

    fd_close(PARENT, 1).unwrap();
    assert_eq!(
        fd_open(PARENT, "/dev/null", OpenFlags::WRONLY, Mode::new(0)).unwrap(),
        1
    );
    assert_eq!(fd_is_console(PARENT, 1), Some(false));
    fd_close(PARENT, 1).unwrap();
    assert_eq!(
        fd_close(PARENT, 1).unwrap_err(),
        KernelError::Abi(Errno::EBADF)
    );
    fd_init(PARENT).unwrap();
}

#[test]
fn copy_clones_arcs_and_cloexec_but_keeps_child_empty() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);

    let fd = fd_open(
        PARENT,
        "/hello.txt",
        OpenFlags::RDONLY | OpenFlags::CLOEXEC,
        Mode::new(0o644),
    )
    .unwrap();
    fd_copy(PARENT, CHILD).unwrap();

    assert_eq!(fd_stat(CHILD, fd).unwrap(), fd_stat(PARENT, fd).unwrap());
    assert!(fd_get_cloexec(CHILD, fd).unwrap());
    assert_eq!(fd_copy(PARENT, CHILD).unwrap_err(), KernelError::Busy);

    fd_close_cloexec(CHILD);
    assert!(fd_stat(CHILD, fd).is_err());
    assert!(fd_stat(CHILD, 0).is_ok());
    assert!(fd_stat(CHILD, 1).is_ok());
    assert!(fd_stat(CHILD, 2).is_ok());
    assert!(fd_get_cloexec(PARENT, fd).unwrap());

    fd_close_all(PARENT);
    fd_close_all(CHILD);
    fd_init(PARENT).unwrap();
}

#[test]
fn dup_dup2_and_dup3_follow_linux_rules() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);

    let fd = open_hello(PARENT);
    assert_eq!(fd, 3);
    let duplicate = fd_dup(PARENT, fd, 0).unwrap();
    assert_eq!(duplicate, 4);
    assert_eq!(fd_dup(PARENT, fd, 10).unwrap(), 10);

    assert_eq!(fd_dup2(PARENT, fd, fd).unwrap(), fd);
    assert_eq!(fd_dup2(PARENT, fd, 20).unwrap(), 20);
    assert_eq!(fd_stat(PARENT, 20).unwrap(), fd_stat(PARENT, fd).unwrap());
    assert_eq!(
        fd_dup3(PARENT, fd, fd, false).unwrap_err(),
        KernelError::InvalidArgument
    );
    assert_eq!(fd_dup3(PARENT, fd, 21, false).unwrap(), 21);
    assert_eq!(fd_dup3(PARENT, fd, 22, true).unwrap(), 22);
    assert!(fd_get_cloexec(PARENT, 22).unwrap());
    assert!(!fd_get_cloexec(PARENT, 21).unwrap());

    assert_eq!(
        fd_dup(PARENT, 63, 0).unwrap_err(),
        KernelError::Abi(Errno::EBADF)
    );
    assert_eq!(
        fd_dup(PARENT, fd, FD_MAX as u64).unwrap_err(),
        KernelError::InvalidArgument
    );
    assert_eq!(
        fd_dup2(PARENT, fd, FD_MAX as u64).unwrap_err(),
        KernelError::Abi(Errno::EBADF)
    );
    assert_eq!(
        fd_dup3(PARENT, 63, 10, false).unwrap_err(),
        KernelError::Abi(Errno::EBADF)
    );

    // Closing the destination makes dup2 install the source there.
    fd_close(PARENT, 20).unwrap();
    assert_eq!(fd_dup2(PARENT, fd, 20).unwrap(), 20);
    assert_eq!(
        fd_stat(PARENT, 20).unwrap().ino,
        fd_stat(PARENT, fd).unwrap().ino
    );
    fd_close_all(PARENT);
    fd_init(PARENT).unwrap();
}

#[test]
fn dup_after_closing_console_uses_descriptor_zero() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);

    let fd = open_hello(PARENT);
    fd_close(PARENT, 0).unwrap();
    assert_eq!(fd_dup(PARENT, fd, 0).unwrap(), 0);
    assert!(fd_stat(PARENT, 0).is_ok());
    fd_close_all(PARENT);
    fd_init(PARENT).unwrap();
}

#[test]
fn open_read_seek_getdents_and_close() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);

    let fd = open_hello(PARENT);
    let mut buffer = [0u8; 32];
    let read = fd_read(PARENT, fd, &mut buffer).unwrap();
    assert_eq!(&buffer[..read], HELLO);
    assert_eq!(fd_lseek(PARENT, fd, 0, seek::SET).unwrap(), 0);
    let mut again = [0u8; 32];
    let read = fd_read(PARENT, fd, &mut again).unwrap();
    assert_eq!(&again[..read], HELLO);
    assert_eq!(fd_stat(PARENT, fd).unwrap().size, HELLO.len() as u64);
    assert_eq!(
        fd_getdents(PARENT, fd, &mut buffer).unwrap_err(),
        KernelError::Abi(Errno::ENOTDIR)
    );
    fd_close(PARENT, fd).unwrap();
    assert_eq!(
        fd_read(PARENT, fd, &mut buffer).unwrap_err(),
        KernelError::Abi(Errno::EBADF)
    );
    fd_close_all(PARENT);
    fd_init(PARENT).unwrap();
}

#[test]
fn fd_inode_resolves_files_and_rejects_uncacheable_objects() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);

    let fd = open_hello(PARENT);
    let inode = fd_inode(PARENT, fd).unwrap();
    assert_eq!(inode.size(), HELLO.len() as u64);
    let mut buffer = [0u8; 32];
    let read = inode.read(0, &mut buffer).unwrap();
    assert_eq!(&buffer[..read], HELLO);

    // The cloned inode outlives the descriptor used to reach it.
    fd_close(PARENT, fd).unwrap();
    assert_eq!(inode.size(), HELLO.len() as u64);
    assert_eq!(
        fd_inode(PARENT, fd).err(),
        Some(KernelError::Abi(Errno::EBADF))
    );
    assert_eq!(
        fd_inode(PARENT, FD_MAX as u64).err(),
        Some(KernelError::Abi(Errno::EBADF))
    );

    // Console, pipe and epoll descriptors have no cacheable inode.
    for fd in 0..2u64 {
        assert_eq!(
            fd_inode(PARENT, fd).err(),
            Some(KernelError::Abi(Errno::EINVAL))
        );
    }
    let (read_fd, write_fd) = fd_pipe(PARENT, false, false).unwrap();
    let epoll_fd = fd_epoll_create(PARENT, false).unwrap();
    for fd in [read_fd, write_fd, epoll_fd] {
        assert_eq!(
            fd_inode(PARENT, fd).err(),
            Some(KernelError::Abi(Errno::EINVAL))
        );
    }

    fd_close_all(PARENT);
    fd_init(PARENT).unwrap();
}

#[test]
fn getdents_packs_records_and_advances_the_offset() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);

    let fd = fd_open(
        PARENT,
        "/",
        OpenFlags::RDONLY | OpenFlags::DIRECTORY,
        Mode::new(0o755),
    )
    .unwrap();
    let mut buffer = [0u8; 1024];
    let written = fd_getdents(PARENT, fd, &mut buffer).unwrap();
    assert!(written > 0);
    assert!(
        buffer[..written]
            .windows(9)
            .any(|window| window == b"hello.txt")
    );
    assert_eq!(fd_getdents(PARENT, fd, &mut buffer).unwrap(), 0);
    assert_eq!(
        fd_getdents(PARENT, 0, &mut buffer).unwrap_err(),
        KernelError::Abi(Errno::ENOTDIR)
    );
    fd_close_all(PARENT);
    fd_init(PARENT).unwrap();
}

#[test]
fn table_full_returns_emfile() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);

    let fd = open_hello(PARENT);
    while fd_dup(PARENT, fd, 0).is_ok() {}
    assert_eq!(
        fd_dup(PARENT, fd, 0).unwrap_err(),
        KernelError::Abi(Errno::EMFILE)
    );
    assert_eq!(
        fd_open(PARENT, "/dev/null", OpenFlags::RDONLY, Mode::new(0)).unwrap_err(),
        KernelError::Abi(Errno::EMFILE)
    );
    fd_close_all(PARENT);
    fd_init(PARENT).unwrap();
}

#[test]
fn close_on_exec_and_access_flags() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);

    let fd = open_hello(PARENT);
    assert!(!fd_get_cloexec(PARENT, fd).unwrap());
    fd_set_cloexec(PARENT, fd, true).unwrap();
    assert!(fd_get_cloexec(PARENT, fd).unwrap());
    fd_set_cloexec(PARENT, fd, false).unwrap();
    assert!(!fd_get_cloexec(PARENT, fd).unwrap());
    assert_eq!(fd_access(PARENT, fd), Some((true, true)));
    assert_eq!(
        fd_get_cloexec(PARENT, 63).unwrap_err(),
        KernelError::Abi(Errno::EBADF)
    );
    assert_eq!(fd_access(PARENT, 63), None);
    assert_eq!(fd_is_console(PARENT, 63), None);
    fd_close_all(PARENT);
    fd_init(PARENT).unwrap();
}

#[test]
fn invalid_slots_and_descriptors_are_rejected() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    assert_eq!(
        fd_init(MAX_PROCESSES).unwrap_err(),
        KernelError::InvalidArgument
    );
    assert_eq!(
        fd_open(MAX_PROCESSES, "/hello.txt", OpenFlags::RDONLY, Mode::new(0)).unwrap_err(),
        KernelError::InvalidArgument
    );
    setup(PARENT);
    assert_eq!(
        fd_close(PARENT, FD_MAX as u64).unwrap_err(),
        KernelError::Abi(Errno::EBADF)
    );
    assert_eq!(
        fd_read(PARENT, FD_MAX as u64, &mut []).unwrap_err(),
        KernelError::Abi(Errno::EBADF)
    );
    fd_close_all(PARENT);
    fd_init(PARENT).unwrap();
}

#[test]
fn dirent_record_layout_is_aligned() {
    assert_eq!(dirent64_record_len(1), 24);
    assert_eq!(dirent64_record_len(8), 32);
    assert_eq!(dirent_record_len(1), 24);
    assert_eq!(dirent_record_len(8), 32);
    assert_eq!(dirent_type(FileType::Dir), 4);
    assert_eq!(dirent_type(FileType::File), 8);
    let entry = DirEntry {
        name: String::from("x"),
        ino: kernel_abi::types::Ino::new(7),
        file_type: FileType::File,
    };
    let mut record = [0u8; 24];
    pack_dirent64(&mut record, &entry, 3).unwrap();
    assert_eq!(u64::from_le_bytes(record[0..8].try_into().unwrap()), 7);
    assert_eq!(i64::from_le_bytes(record[8..16].try_into().unwrap()), 3);
    assert_eq!(u16::from_le_bytes(record[16..18].try_into().unwrap()), 24);
    assert_eq!(record[18], 8);
    assert_eq!(&record[19..20], b"x");

    let mut classic = [0u8; 24];
    pack_dirent(&mut classic, &entry, 3).unwrap();
    assert_eq!(u64::from_le_bytes(classic[0..8].try_into().unwrap()), 7);
    assert_eq!(u64::from_le_bytes(classic[8..16].try_into().unwrap()), 3);
    assert_eq!(u16::from_le_bytes(classic[16..18].try_into().unwrap()), 24);
    assert_eq!(&classic[18..19], b"x");
    assert_eq!(&classic[19..24], &[0u8; 5]);
    let _: Vec<u8> = Vec::new();
}

#[test]
fn classic_getdents_packs_the_same_entries() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);

    let fd = fd_open(
        PARENT,
        "/",
        OpenFlags::RDONLY | OpenFlags::DIRECTORY,
        Mode::new(0o755),
    )
    .unwrap();
    let mut buffer = [0u8; 1024];
    let written = fd_getdents_classic(PARENT, fd, &mut buffer).unwrap();
    assert!(written > 0);
    let mut offset = 0;
    let mut names = Vec::new();
    while offset < written {
        let ino = u64::from_le_bytes(buffer[offset..offset + 8].try_into().unwrap());
        let next = u64::from_le_bytes(buffer[offset + 8..offset + 16].try_into().unwrap());
        let reclen =
            u16::from_le_bytes(buffer[offset + 16..offset + 18].try_into().unwrap()) as usize;
        assert_eq!(reclen % DIRENT_ALIGN, 0);
        assert!(reclen > DIRENT_HEADER);
        let name_start = offset + DIRENT_HEADER;
        let name_end = buffer[name_start..offset + reclen]
            .iter()
            .position(|byte| *byte == 0)
            .unwrap()
            + name_start;
        let name = core::str::from_utf8(&buffer[name_start..name_end]).unwrap();
        assert!(ino > 0);
        assert!(next > 0);
        names.push(String::from(name));
        offset += reclen;
    }
    assert_eq!(offset, written);
    assert!(names.iter().any(|name| name == "hello.txt"));
    assert_eq!(fd_getdents_classic(PARENT, fd, &mut buffer).unwrap(), 0);
    assert_eq!(
        fd_getdents_classic(PARENT, 0, &mut buffer).unwrap_err(),
        KernelError::Abi(Errno::ENOTDIR)
    );
    fd_close_all(PARENT);
    fd_init(PARENT).unwrap();
}

#[test]
fn devtmpfs_tty_is_a_tty_but_regular_files_are_not() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);

    let tty = fd_open(PARENT, "/dev/tty", OpenFlags::RDWR, Mode::new(0)).unwrap();
    let console = fd_open(PARENT, "/dev/console", OpenFlags::RDWR, Mode::new(0)).unwrap();
    let hello = open_hello(PARENT);
    assert_eq!(fd_is_tty(PARENT, 0), Some(true));
    assert_eq!(fd_is_tty(PARENT, tty), Some(true));
    assert_eq!(fd_is_tty(PARENT, console), Some(true));
    assert_eq!(fd_is_tty(PARENT, hello), Some(false));
    assert_eq!(fd_is_tty(PARENT, 63), None);
    assert_eq!(fd_is_console(PARENT, tty), Some(false));
    fd_close_all(PARENT);
    fd_init(PARENT).unwrap();
}

#[test]
fn fifo_opens_share_one_pipe_and_close_produces_eof() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);

    let path = "/tmp/fifo-open-test";
    let _ = crate::vfs::unlink(path);
    crate::vfs::mknod(path, Mode::new(S_IFIFO | 0o600), 0).unwrap();

    // Un FIFO abierto en sólo lectura no bloquea y aún no tiene escritores.
    let read_fd = fd_open(
        PARENT,
        path,
        OpenFlags::RDONLY | OpenFlags::NONBLOCK,
        Mode::new(0),
    )
    .unwrap();
    assert_eq!(
        fd_status_flags(PARENT, read_fd).unwrap(),
        OpenFlags::NONBLOCK.bits()
    );
    assert_eq!(fd_stat(PARENT, read_fd).unwrap().mode, S_IFIFO | 0o600);

    let write_fd = fd_open(
        PARENT,
        path,
        OpenFlags::WRONLY | OpenFlags::NONBLOCK,
        Mode::new(0),
    )
    .unwrap();
    assert_eq!(
        fd_status_flags(PARENT, write_fd).unwrap(),
        OpenFlags::NONBLOCK.bits()
    );
    let read_end = pipe_read_end(read_fd).unwrap();
    let write_end = pipe_write_end(write_fd).unwrap();
    assert!(Arc::ptr_eq(read_end.pipe_arc(), write_end.pipe_arc()));
    // Las copias locales no deben mantener vivos los extremos al cerrar sus fd.
    drop(write_end);
    drop(read_end);

    assert_eq!(fd_write(PARENT, write_fd, b"f").unwrap(), 1);
    let mut buffer = [0u8; 1];
    assert_eq!(fd_read(PARENT, read_fd, &mut buffer).unwrap(), 1);
    assert_eq!(&buffer, b"f");

    // Cerrar el último escritor deja el pipe sin escritores: EOF inmediato.
    fd_close(PARENT, write_fd).unwrap();
    assert_eq!(fd_read(PARENT, read_fd, &mut buffer).unwrap(), 0);
    fd_close(PARENT, read_fd).unwrap();

    // Sin extremos vivos, una apertura nueva no reutiliza el pipe viejo.
    let read_fd = fd_open(
        PARENT,
        path,
        OpenFlags::RDONLY | OpenFlags::NONBLOCK,
        Mode::new(0),
    )
    .unwrap();
    assert_eq!(fd_read(PARENT, read_fd, &mut buffer).unwrap(), 0);
    fd_close(PARENT, read_fd).unwrap();

    crate::vfs::unlink(path).unwrap();
    fd_close_all(PARENT);
    fd_init(PARENT).unwrap();
}

#[test]
fn fifo_rejects_read_write_open() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);

    let path = "/tmp/fifo-rdwr-test";
    let _ = crate::vfs::unlink(path);
    crate::vfs::mknod(path, Mode::new(S_IFIFO | 0o600), 0).unwrap();
    assert_eq!(
        fd_open(PARENT, path, OpenFlags::RDWR, Mode::new(0)).unwrap_err(),
        KernelError::InvalidArgument
    );
    crate::vfs::unlink(path).unwrap();

    fd_close_all(PARENT);
    fd_init(PARENT).unwrap();
}

#[test]
fn pipe_read_write_eof_and_metadata() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);

    let (read_fd, write_fd) = fd_pipe(PARENT, false, false).unwrap();
    assert_eq!((read_fd, write_fd), (3, 4));
    assert_eq!(fd_access(PARENT, read_fd), Some((true, false)));
    assert_eq!(fd_access(PARENT, write_fd), Some((false, true)));
    assert_eq!(fd_stat(PARENT, read_fd).unwrap().mode, S_IFIFO | 0o600);
    assert_eq!(fd_stat(PARENT, read_fd).unwrap().ino, read_fd + 1);
    assert_eq!(fd_is_console(PARENT, read_fd), Some(false));
    assert_eq!(fd_is_tty(PARENT, read_fd), Some(false));
    assert_eq!(
        fd_lseek(PARENT, read_fd, 0, seek::SET).unwrap_err(),
        KernelError::Abi(Errno::ESPIPE)
    );
    assert_eq!(
        fd_getdents(PARENT, read_fd, &mut [0u8; 64]).unwrap_err(),
        KernelError::Abi(Errno::ENOTDIR)
    );
    assert_eq!(
        fd_write(PARENT, read_fd, b"x").unwrap_err(),
        KernelError::Abi(Errno::EBADF)
    );

    assert_eq!(fd_write(PARENT, write_fd, b"abc").unwrap(), 3);
    assert_eq!(pipe_read_end(read_fd).unwrap().pipe_arc().buffered(), 3);
    let mut buffer = [0u8; 8];
    assert_eq!(fd_read(PARENT, read_fd, &mut buffer).unwrap(), 3);
    assert_eq!(&buffer[..3], b"abc");
    assert_eq!(
        fd_read(PARENT, read_fd, &mut buffer).unwrap_err(),
        KernelError::WouldBlock
    );
    fd_close(PARENT, write_fd).unwrap();
    assert_eq!(fd_read(PARENT, read_fd, &mut buffer).unwrap(), 0);
    assert_eq!(
        fd_read(PARENT, write_fd, &mut buffer).unwrap_err(),
        KernelError::Abi(Errno::EBADF)
    );

    fd_close_all(PARENT);
    fd_init(PARENT).unwrap();
}

#[test]
fn pipe_dup_tracks_end_counts_and_epipe() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);

    let (read_fd, write_fd) = fd_pipe(PARENT, false, false).unwrap();
    let read_dup = fd_dup(PARENT, read_fd, 0).unwrap();
    let write_dup = fd_dup(PARENT, write_fd, 0).unwrap();
    fd_close(PARENT, read_fd).unwrap();
    fd_close(PARENT, write_fd).unwrap();

    // Both ends remain open through their duplicates.
    assert_eq!(fd_write(PARENT, write_dup, b"z").unwrap(), 1);
    let mut buffer = [0u8; 1];
    assert_eq!(fd_read(PARENT, read_dup, &mut buffer).unwrap(), 1);
    assert_eq!(&buffer, b"z");

    // The last read end closes: the writer now sees EPIPE.
    fd_close(PARENT, read_dup).unwrap();
    assert_eq!(
        fd_write(PARENT, write_dup, b"q").unwrap_err(),
        KernelError::Abi(Errno::EPIPE)
    );

    fd_close(PARENT, write_dup).unwrap();
    fd_close_all(PARENT);
    fd_init(PARENT).unwrap();
}

#[test]
fn fd_dir_path_reports_only_directories_and_their_absolute_path() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);

    let dir = fd_open(
        PARENT,
        "/tmp",
        OpenFlags::RDONLY | OpenFlags::DIRECTORY,
        Mode::new(0o755),
    )
    .unwrap();
    assert_eq!(
        fd_dir_path(PARENT, dir).unwrap(),
        Some(String::from("/tmp"))
    );

    let file = open_hello(PARENT);
    assert_eq!(
        fd_dir_path(PARENT, file).unwrap_err(),
        KernelError::Abi(Errno::ENOTDIR)
    );
    let (read_fd, write_fd) = fd_pipe(PARENT, false, false).unwrap();
    assert_eq!(
        fd_dir_path(PARENT, read_fd).unwrap_err(),
        KernelError::Abi(Errno::ENOTDIR)
    );
    fd_close(PARENT, file).unwrap();
    assert_eq!(
        fd_dir_path(PARENT, file).unwrap_err(),
        KernelError::Abi(Errno::EBADF)
    );

    // A directory file created without going through `fd_open` has no path.
    let pathless_file = crate::vfs::open_file(
        "/tmp",
        OpenFlags::RDONLY | OpenFlags::DIRECTORY,
        Mode::new(0o755),
    )
    .unwrap();
    let pathless = super::table::fd_insert(
        PARENT,
        FdObject::File(FileObject::new(alloc::boxed::Box::new(pathless_file), None)),
        false,
    )
    .unwrap();
    assert_eq!(fd_dir_path(PARENT, pathless).unwrap(), None);

    fd_close(PARENT, write_fd).unwrap();
    fd_close_all(PARENT);
    fd_init(PARENT).unwrap();
}

#[test]
fn o_path_descriptors_reference_paths_without_io() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);

    let file = fd_open(PARENT, "/hello.txt", OpenFlags::PATH, Mode::new(0)).unwrap();
    assert_eq!(
        fd_stat(PARENT, file).unwrap(),
        crate::vfs::stat_path("/hello.txt").unwrap()
    );
    assert_eq!(
        fd_status_flags(PARENT, file).unwrap(),
        OpenFlags::PATH.bits()
    );
    let mut buffer = [0u8; 8];
    assert_eq!(
        fd_read(PARENT, file, &mut buffer).unwrap_err(),
        KernelError::Abi(Errno::EBADF)
    );
    assert_eq!(
        fd_pread(PARENT, file, &mut buffer, 0).unwrap_err(),
        KernelError::Abi(Errno::EBADF)
    );
    assert_eq!(
        fd_write(PARENT, file, b"x").unwrap_err(),
        KernelError::Abi(Errno::EBADF)
    );
    assert_eq!(
        fd_lseek(PARENT, file, 0, seek::SET).unwrap_err(),
        KernelError::Abi(Errno::EBADF)
    );
    assert_eq!(
        fd_getdents(PARENT, file, &mut buffer).unwrap_err(),
        KernelError::Abi(Errno::EBADF)
    );
    assert_eq!(
        fd_dir_path(PARENT, file).unwrap_err(),
        KernelError::Abi(Errno::ENOTDIR)
    );
    fd_close(PARENT, file).unwrap();

    // F_GETFL must report the access mode: glibc's fdopen("w") rejects a
    // write-only descriptor that claims to be O_RDONLY.
    let write_only = fd_open(PARENT, "/hello.txt", OpenFlags::WRONLY, Mode::new(0)).unwrap();
    assert_eq!(
        fd_status_flags(PARENT, write_only).unwrap(),
        OpenFlags::WRONLY.bits()
    );
    let read_write = fd_open(PARENT, "/hello.txt", OpenFlags::RDWR, Mode::new(0)).unwrap();
    assert_eq!(
        fd_status_flags(PARENT, read_write).unwrap(),
        OpenFlags::RDWR.bits()
    );
    fd_close(PARENT, write_only).unwrap();
    fd_close(PARENT, read_write).unwrap();

    let dir = fd_open(
        PARENT,
        "/tmp",
        OpenFlags::PATH | OpenFlags::DIRECTORY | OpenFlags::CLOEXEC,
        Mode::new(0o755),
    )
    .unwrap();
    assert_eq!(
        fd_dir_path(PARENT, dir).unwrap(),
        Some(String::from("/tmp"))
    );
    assert_eq!(fd_stat(PARENT, dir).unwrap().mode & 0o170000, 0o040000);
    assert_eq!(
        fd_getdents(PARENT, dir, &mut buffer).unwrap_err(),
        KernelError::Abi(Errno::EBADF)
    );
    assert!(fd_get_cloexec(PARENT, dir).unwrap());
    let dup = fd_dup(PARENT, dir, 0).unwrap();
    assert_eq!(
        fd_status_flags(PARENT, dup).unwrap(),
        OpenFlags::PATH.bits()
    );
    assert_eq!(
        fd_dir_path(PARENT, dup).unwrap(),
        Some(String::from("/tmp"))
    );
    fd_close(PARENT, dup).unwrap();
    fd_close(PARENT, dir).unwrap();

    // Linux rejects flags other than O_DIRECTORY/O_NOFOLLOW/O_CLOEXEC.
    assert_eq!(
        fd_open(
            PARENT,
            "/hello.txt",
            OpenFlags::PATH | OpenFlags::WRONLY,
            Mode::new(0)
        )
        .unwrap_err(),
        KernelError::InvalidArgument
    );
    assert_eq!(
        fd_open(
            PARENT,
            "/hello.txt",
            OpenFlags::PATH | OpenFlags::CREAT,
            Mode::new(0o644)
        )
        .unwrap_err(),
        KernelError::InvalidArgument
    );
    // O_DIRECTORY still requires a directory.
    assert_eq!(
        fd_open(
            PARENT,
            "/hello.txt",
            OpenFlags::PATH | OpenFlags::DIRECTORY,
            Mode::new(0)
        )
        .unwrap_err(),
        KernelError::Abi(Errno::ENOTDIR)
    );

    fd_close_all(PARENT);
    fd_init(PARENT).unwrap();
}

#[test]
fn pipe_buffer_is_bounded_and_partial_writes_make_progress() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);

    let (read_fd, write_fd) = fd_pipe(PARENT, true, false).unwrap();
    let read_end = pipe_read_end(read_fd).unwrap();
    let write_end = pipe_write_end(write_fd).unwrap();
    assert!(read_end.nonblock());
    assert!(write_end.nonblock());
    assert_eq!(
        fd_status_flags(PARENT, read_fd).unwrap() & OpenFlags::NONBLOCK.bits(),
        OpenFlags::NONBLOCK.bits()
    );

    // F_SETFL can clear O_NONBLOCK on the shared open end.
    fd_set_status_flags(PARENT, write_fd, 0).unwrap();
    assert!(!write_end.nonblock());

    let full = [0x5a; PIPE_CAPACITY];
    assert_eq!(fd_write(PARENT, write_fd, &full).unwrap(), PIPE_CAPACITY);
    assert_eq!(
        fd_write(PARENT, write_fd, b"x").unwrap_err(),
        KernelError::WouldBlock
    );
    let mut buffer = [0u8; PIPE_CAPACITY];
    assert_eq!(
        fd_read(PARENT, read_fd, &mut buffer).unwrap(),
        PIPE_CAPACITY
    );
    assert_eq!(fd_write(PARENT, write_fd, b"x").unwrap(), 1);

    fd_close_all(PARENT);
    fd_init(PARENT).unwrap();
}

#[test]
fn pipe_attach_helpers_increment_counts_and_keep_flags() {
    let (read, write) = Pipe::create(false);
    let pipe = Arc::clone(read.pipe_arc());
    assert_eq!((pipe.readers(), pipe.writers()), (1, 1));

    let extra_read = Pipe::attach_read(Arc::clone(&pipe), true);
    let extra_write = Pipe::attach_write(Arc::clone(&pipe), true);
    assert_eq!((pipe.readers(), pipe.writers()), (2, 2));
    assert!(extra_read.nonblock());
    assert!(extra_write.nonblock());
    assert!(!read.nonblock());
    assert!(!write.nonblock());

    drop(extra_read);
    drop(extra_write);
    assert_eq!((pipe.readers(), pipe.writers()), (1, 1));
    drop(read);
    drop(write);
    assert!(pipe.is_closed());
}

#[test]
fn pipe_end_drop_counts_match_the_arc_lifetime() {
    let (read, write) = Pipe::create(false);
    let pipe = Arc::clone(read.pipe_arc());
    assert_eq!(pipe.readers(), 1);
    assert_eq!(pipe.writers(), 1);
    assert!(!pipe.is_closed());

    let read_clone = Arc::clone(&read);
    drop(read);
    assert_eq!(pipe.readers(), 1);
    drop(read_clone);
    assert_eq!(pipe.readers(), 0);
    assert!(!pipe.is_closed());

    drop(write);
    assert_eq!(pipe.writers(), 0);
    assert!(pipe.is_closed());
}

#[test]
fn pipe_cloexec_closes_both_ends() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);

    let (read_fd, write_fd) = fd_pipe(PARENT, false, true).unwrap();
    assert!(fd_get_cloexec(PARENT, read_fd).unwrap());
    assert!(fd_get_cloexec(PARENT, write_fd).unwrap());
    fd_close_cloexec(PARENT);
    assert!(!fd_is_open(PARENT, read_fd));
    assert!(!fd_is_open(PARENT, write_fd));

    fd_close_all(PARENT);
    fd_init(PARENT).unwrap();
}

#[test]
fn tcp_socket_descriptor_stat_and_io_without_stack() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);

    let fd = fd_tcp_socket_alloc(PARENT, true).unwrap();
    let metadata = fd_stat(PARENT, fd).unwrap();
    assert_eq!(metadata.mode, S_IFSOCK | 0o600);
    assert_eq!(metadata.ino, fd + 1);
    assert_eq!(metadata.size, 0);
    assert!(fd_get_cloexec(PARENT, fd).unwrap());
    assert_eq!(fd_is_tty(PARENT, fd), Some(false));
    assert_eq!(
        fd_inode(PARENT, fd).err(),
        Some(KernelError::Abi(Errno::EINVAL))
    );
    assert_eq!(fd_access(PARENT, fd), Some((false, false)));
    assert_eq!(fd_poll(PARENT, fd, POLLIN | POLLOUT), 0);
    assert_eq!(
        fd_read(PARENT, fd, &mut [0u8; 4]).unwrap_err(),
        KernelError::Abi(Errno::ENETDOWN)
    );
    assert_eq!(
        fd_write(PARENT, fd, b"ping").unwrap_err(),
        KernelError::Abi(Errno::ENETDOWN)
    );
    fd_close(PARENT, fd).unwrap();
    fd_init(PARENT).unwrap();
}

#[test]
fn pipe_rolls_back_when_only_one_descriptor_fits() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);

    let hello = open_hello(PARENT);
    for _ in 0..(FD_MAX - 5) {
        let _ = fd_dup(PARENT, hello, 0).unwrap();
    }
    assert!(!fd_is_open(PARENT, FD_MAX as u64 - 1));
    assert_eq!(
        fd_pipe(PARENT, false, false).unwrap_err(),
        KernelError::Abi(Errno::EMFILE)
    );
    // The read end installed in the last free slot was rolled back.
    assert!(!fd_is_open(PARENT, FD_MAX as u64 - 1));

    fd_close_all(PARENT);
    fd_init(PARENT).unwrap();
}

#[test]
fn socket_descriptor_stat_io_and_poll_without_stack() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);

    let fd = fd_socket_alloc(PARENT, false).unwrap();
    let metadata = fd_stat(PARENT, fd).unwrap();
    assert_eq!(metadata.mode, S_IFSOCK | 0o600);
    assert_eq!(metadata.ino, fd + 1);
    assert_eq!(metadata.size, 0);

    // Sin pila de red, las operaciones de datos fallan con ENETDOWN; un
    // buffer vacío no toca la cola y devuelve 0.
    let mut buffer = [0u8; 8];
    assert_eq!(
        fd_read(PARENT, fd, &mut buffer).unwrap_err(),
        KernelError::Abi(Errno::ENETDOWN)
    );
    assert_eq!(fd_read(PARENT, fd, &mut []).unwrap(), 0);
    assert_eq!(
        fd_write(PARENT, fd, b"ping").unwrap_err(),
        KernelError::Abi(Errno::ENETDOWN)
    );

    // Los sockets son streams: no hay cursor ni lectura posicional, y el
    // descriptor no se considera terminal ni inode cacheable.
    assert_eq!(
        fd_lseek(PARENT, fd, 0, seek::SET).unwrap_err(),
        KernelError::Abi(Errno::ESPIPE)
    );
    assert_eq!(
        fd_pread(PARENT, fd, &mut buffer, 0).unwrap_err(),
        KernelError::Abi(Errno::ESPIPE)
    );
    assert_eq!(fd_is_tty(PARENT, fd), Some(false));
    assert_eq!(fd_is_console(PARENT, fd), Some(false));
    assert_eq!(
        fd_inode(PARENT, fd).err(),
        Some(KernelError::Abi(Errno::EINVAL))
    );
    assert_eq!(fd_access(PARENT, fd), Some((false, false)));
    assert_eq!(fd_poll(PARENT, fd, POLLIN | POLLOUT), 0);

    // Cerrar libera el puerto (aunque no hubiera pila) y reutiliza el slot.
    fd_close(PARENT, fd).unwrap();
    assert_eq!(
        fd_read(PARENT, fd, &mut buffer).unwrap_err(),
        KernelError::Abi(Errno::EBADF)
    );
    fd_init(PARENT).unwrap();
}

#[test]
fn memfd_alloc_reads_writes_and_truncates() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);

    let fd = fd_memfd_alloc(PARENT, true, true).unwrap();
    assert!(fd_get_cloexec(PARENT, fd).unwrap());
    let metadata = fd_stat(PARENT, fd).unwrap();
    assert_eq!(metadata.mode, S_IFREG | 0o600);
    assert_eq!(metadata.size, 0);

    assert_eq!(fd_write(PARENT, fd, b"serialized").unwrap(), 10);
    assert_eq!(fd_lseek(PARENT, fd, 0, seek::SET).unwrap(), 0);
    let mut buffer = [0u8; 16];
    assert_eq!(fd_read(PARENT, fd, &mut buffer).unwrap(), 10);
    assert_eq!(&buffer[..10], b"serialized");

    fd_truncate(PARENT, fd, 4).unwrap();
    assert_eq!(fd_stat(PARENT, fd).unwrap().size, 4);
    assert_eq!(fd_lseek(PARENT, fd, 0, seek::SET).unwrap(), 0);
    let mut tail = [0u8; 8];
    assert_eq!(fd_read(PARENT, fd, &mut tail).unwrap(), 4);
    assert_eq!(&tail[..4], b"seri");

    // memfd seals: WRITE blocks further writes, SEAL blocks new seals, and
    // SHRINK blocks truncation below the current size.
    fd_add_seals(PARENT, fd, 0x0f).unwrap();
    assert_eq!(fd_get_seals(PARENT, fd).unwrap(), 0x0f);
    assert_eq!(
        fd_write(PARENT, fd, b"x").unwrap_err(),
        KernelError::Abi(Errno::EPERM)
    );
    assert_eq!(
        fd_truncate(PARENT, fd, 2).unwrap_err(),
        KernelError::Abi(Errno::EPERM)
    );
    assert_eq!(
        fd_add_seals(PARENT, fd, 0).unwrap_err(),
        KernelError::Abi(Errno::EPERM)
    );

    let (read_end, _write_end) = fd_pipe(PARENT, false, false).unwrap();
    assert_eq!(
        fd_truncate(PARENT, read_end, 0).unwrap_err(),
        KernelError::Abi(Errno::EINVAL)
    );
    fd_close(PARENT, fd).unwrap();
    fd_init(PARENT).unwrap();
}

#[test]
fn fallocate_extends_regular_files_and_validates_modes() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);

    let fd = fd_open(
        PARENT,
        "/tmp/fallocate-test",
        OpenFlags::CREAT | OpenFlags::RDWR,
        Mode::new(0o600),
    )
    .unwrap();
    assert_eq!(fd_stat(PARENT, fd).unwrap().size, 0);

    // Mode 0 extends the file with zeroed bytes.
    fd_fallocate(PARENT, fd, 0, 0, 16).unwrap();
    assert_eq!(fd_stat(PARENT, fd).unwrap().size, 16);
    assert_eq!(fd_lseek(PARENT, fd, 0, seek::SET).unwrap(), 0);
    let mut zeros = [0xffu8; 16];
    assert_eq!(fd_read(PARENT, fd, &mut zeros).unwrap(), 16);
    assert_eq!(zeros, [0u8; 16]);

    // FALLOC_FL_KEEP_SIZE validates the range without changing the size.
    fd_fallocate(PARENT, fd, 0x1, 32, 8).unwrap();
    assert_eq!(fd_stat(PARENT, fd).unwrap().size, 16);

    // The syscall dispatch reaches the same helper.
    assert_eq!(
        crate::syscall::dispatch(kernel_abi::syscall::nr::FALLOCATE, fd, 0, 0, 32, 0, 0),
        0
    );
    assert_eq!(fd_stat(PARENT, fd).unwrap().size, 32);
    assert_eq!(
        crate::syscall::dispatch(kernel_abi::syscall::nr::FALLOCATE, fd, 0, u64::MAX, 1, 0, 0),
        Errno::EINVAL.as_i64()
    );

    assert_eq!(
        fd_fallocate(PARENT, fd, 0x2, 0, 8).unwrap_err(),
        KernelError::Abi(Errno::EOPNOTSUPP)
    );
    let read_only = fd_open(PARENT, "/hello.txt", OpenFlags::RDONLY, Mode::new(0o644)).unwrap();
    assert_eq!(
        fd_fallocate(PARENT, read_only, 0, 0, 8).unwrap_err(),
        KernelError::Abi(Errno::EBADF)
    );
    let (read_end, write_end) = fd_pipe(PARENT, false, false).unwrap();
    assert_eq!(
        fd_fallocate(PARENT, read_end, 0, 0, 8).unwrap_err(),
        KernelError::Abi(Errno::EBADF)
    );

    fd_close(PARENT, read_only).unwrap();
    fd_close(PARENT, read_end).unwrap();
    fd_close(PARENT, write_end).unwrap();
    fd_close(PARENT, fd).unwrap();
    crate::vfs::unlink("/tmp/fallocate-test").unwrap();
    fd_init(PARENT).unwrap();
}

#[test]
fn positional_pwrite_preserves_cursor_and_extends_regular_files() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup(PARENT);

    let fd = fd_open(
        PARENT,
        "/tmp/pwrite-test",
        OpenFlags::CREAT | OpenFlags::RDWR,
        Mode::new(0o600),
    )
    .unwrap();
    assert_eq!(fd_write(PARENT, fd, b"abcdef").unwrap(), 6);
    assert_eq!(fd_lseek(PARENT, fd, 2, seek::SET).unwrap(), 2);

    // Positional write at offset 4 leaves the descriptor cursor at 2.
    assert_eq!(fd_pwrite(PARENT, fd, b"XY", 4).unwrap(), 2);
    assert_eq!(fd_lseek(PARENT, fd, 0, seek::CUR).unwrap(), 2);
    let mut contents = [0u8; 6];
    assert_eq!(fd_pread(PARENT, fd, &mut contents, 0).unwrap(), 6);
    assert_eq!(&contents, b"abcdXY");

    // A write past EOF zero-fills the hole.
    assert_eq!(fd_pwrite(PARENT, fd, b"!", 8).unwrap(), 1);
    let mut extended = [0u8; 9];
    assert_eq!(fd_pread(PARENT, fd, &mut extended, 0).unwrap(), 9);
    assert_eq!(&extended, b"abcdXY\0\0!");
    assert_eq!(fd_stat(PARENT, fd).unwrap().size, 9);

    // Read-only and stream descriptors keep positional-write errors.
    let read_only = fd_open(PARENT, "/hello.txt", OpenFlags::RDONLY, Mode::new(0o644)).unwrap();
    assert_eq!(
        fd_pwrite(PARENT, read_only, b"x", 0).unwrap_err(),
        KernelError::Abi(Errno::EBADF)
    );
    let (read_end, write_end) = fd_pipe(PARENT, false, false).unwrap();
    assert_eq!(
        fd_pwrite(PARENT, write_end, b"x", 0).unwrap_err(),
        KernelError::Abi(Errno::ESPIPE)
    );
    assert_eq!(
        fd_pwrite(PARENT, read_end, b"x", 0).unwrap_err(),
        KernelError::Abi(Errno::ESPIPE)
    );

    fd_close(PARENT, read_only).unwrap();
    fd_close(PARENT, read_end).unwrap();
    fd_close(PARENT, write_end).unwrap();
    fd_close(PARENT, fd).unwrap();
    crate::vfs::unlink("/tmp/pwrite-test").unwrap();
    fd_init(PARENT).unwrap();
}
