//! Host tests for inotify watches, identity matching and event delivery.

use alloc::string::String;
use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_abi::flags::OpenFlags;
use kernel_abi::syscall::inotify::{
    ALL_EVENTS, ATTRIB, CLOSE_WRITE, CREATE, DELETE, IGNORED, ISDIR, MASK_ADD, MASK_CREATE, MODIFY,
    MOVED_FROM, MOVED_TO, ONLYDIR,
};
use kernel_abi::types::Mode;
use kernel_core::KernelError;
use kernel_core::sync::SpinLock;
use kernel_core::task::TaskState;
use kernel_fs::vfs::S_IFREG;

use crate::fd::{
    INOTIFY_EVENT_HEADER, POLLIN, POLLOUT, fd_close, fd_close_all, fd_get_cloexec, fd_init,
    fd_inotify_add_watch, fd_inotify_init, fd_inotify_object, fd_inotify_rm_watch, fd_lseek,
    fd_poll, fd_read, fd_stat, fd_status_flags, fd_write,
};

pub(super) const SLOT: usize = 0;
static TEST_DIRS: SpinLock<Vec<String>> = SpinLock::new(Vec::new());

pub(super) fn setup() {
    crate::vfs::init().unwrap();
    fd_init(SLOT).unwrap();
}

fn remove_tree(path: &str) {
    let Ok(meta) = crate::vfs::lstat_path(path) else {
        return;
    };
    if meta.mode & kernel_fs::vfs::S_IFMT == kernel_fs::vfs::S_IFDIR {
        if let Ok(inode) = crate::vfs::inode_at(path)
            && let Ok(entries) = inode.readdir()
        {
            for entry in entries {
                if entry.name == "." || entry.name == ".." {
                    continue;
                }
                let child = if path == "/" {
                    alloc::format!("/{}", entry.name)
                } else {
                    alloc::format!("{path}/{}", entry.name)
                };
                remove_tree(&child);
            }
        }
        let _ = crate::vfs::rmdir(path);
    } else {
        let _ = crate::vfs::unlink(path);
    }
}

pub(super) fn cleanup() {
    fd_close_all(SLOT);
    fd_init(SLOT).unwrap();
    let dirs = {
        let mut pending = TEST_DIRS.lock();
        core::mem::take(&mut *pending)
    };
    for path in dirs {
        remove_tree(&path);
    }
}

pub(super) fn fresh_dir(path: &str) {
    let _ = crate::vfs::rmdir(path);
    crate::vfs::mkdir(path, Mode::new(0o755)).unwrap();
    TEST_DIRS.lock().push(String::from(path));
}

pub(super) fn drain(fd: u64) -> Vec<(i32, u32, u32, Option<String>)> {
    drain_slot(SLOT, fd)
}

pub(super) fn drain_slot(slot: usize, fd: u64) -> Vec<(i32, u32, u32, Option<String>)> {
    let mut events = Vec::new();
    loop {
        let mut buffer = [0u8; 512];
        let read = match fd_read(slot, fd, &mut buffer) {
            Ok(read) => read,
            Err(KernelError::WouldBlock) => break,
            Err(error) => panic!("read failed: {error:?}"),
        };
        let mut offset = 0;
        while offset < read {
            let wd = i32::from_le_bytes(buffer[offset..offset + 4].try_into().unwrap());
            let mask = u32::from_le_bytes(buffer[offset + 4..offset + 8].try_into().unwrap());
            let cookie = u32::from_le_bytes(buffer[offset + 8..offset + 12].try_into().unwrap());
            let len =
                u32::from_le_bytes(buffer[offset + 12..offset + 16].try_into().unwrap()) as usize;
            let name = if len == 0 {
                None
            } else {
                let bytes = &buffer[offset + 16..offset + 16 + len];
                let end = bytes.iter().position(|byte| *byte == 0).unwrap_or(len);
                Some(String::from_utf8_lossy(&bytes[..end]).into_owned())
            };
            events.push((wd, mask, cookie, name));
            offset += INOTIFY_EVENT_HEADER + len;
        }
    }
    events
}

pub(super) fn create_empty(path: &str) {
    let file =
        crate::vfs::open(path, OpenFlags::CREAT | OpenFlags::WRONLY, Mode::new(0o644)).unwrap();
    crate::vfs::close(file).unwrap();
}

#[test]
fn init_flags_and_descriptor_behavior() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();

    let blocking = fd_inotify_init(SLOT, false, false).unwrap();
    assert_eq!(fd_status_flags(SLOT, blocking).unwrap(), 0);
    assert!(!fd_get_cloexec(SLOT, blocking).unwrap());
    assert_eq!(fd_stat(SLOT, blocking).unwrap().mode, S_IFREG | 0o600);

    let nonblock = fd_inotify_init(SLOT, true, true).unwrap();
    assert_ne!(
        fd_status_flags(SLOT, nonblock).unwrap() & OpenFlags::NONBLOCK.bits(),
        0
    );
    assert!(fd_get_cloexec(SLOT, nonblock).unwrap());
    assert_eq!(
        fd_lseek(SLOT, nonblock, 0, 0).unwrap_err(),
        KernelError::Abi(Errno::ESPIPE)
    );
    assert_eq!(
        fd_write(SLOT, nonblock, b"x").unwrap_err(),
        KernelError::Abi(Errno::EINVAL)
    );
    assert_eq!(fd_poll(SLOT, nonblock, POLLIN | POLLOUT), 0);

    fd_close(SLOT, blocking).unwrap();
    fd_close(SLOT, nonblock).unwrap();
    cleanup();
}

#[test]
fn watch_add_merge_and_remove() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    fresh_dir("/ino-merge");

    let fd = fd_inotify_init(SLOT, true, false).unwrap();
    let wd = fd_inotify_add_watch(SLOT, fd, "/ino-merge", CREATE | DELETE).unwrap();
    assert!(wd > 0);
    assert_eq!(
        fd_inotify_add_watch(SLOT, fd, "/ino-merge", CREATE).unwrap(),
        wd
    );
    assert_eq!(
        fd_inotify_add_watch(SLOT, fd, "/ino-merge", MASK_CREATE | CREATE).unwrap_err(),
        KernelError::AlreadyExists
    );
    // The second call without IN_MASK_ADD replaced the mask with CREATE.
    fd_inotify_add_watch(SLOT, fd, "/ino-merge", MASK_ADD | MODIFY).unwrap();
    let inotify = fd_inotify_object(SLOT, fd).unwrap();
    assert_eq!(inotify.watch_mask(wd), Some(CREATE | MODIFY));

    // Replacement drops the previous mask.
    fd_inotify_add_watch(SLOT, fd, "/ino-merge", MODIFY).unwrap();
    assert_eq!(inotify.watch_mask(wd), Some(MODIFY));

    assert_eq!(
        fd_inotify_add_watch(SLOT, fd, "/ino-merge", 0).unwrap_err(),
        KernelError::Abi(Errno::EINVAL)
    );
    assert_eq!(
        fd_inotify_add_watch(SLOT, fd, "/ino-missing", CREATE).unwrap_err(),
        KernelError::NotFound
    );
    assert_eq!(
        fd_inotify_add_watch(SLOT, fd, "/ino-merge", MASK_ADD | MASK_CREATE | CREATE).unwrap_err(),
        KernelError::Abi(Errno::EINVAL)
    );

    create_empty("/ino-merge/file");
    assert_eq!(
        fd_inotify_add_watch(SLOT, fd, "/ino-merge/file", ONLYDIR | CREATE).unwrap_err(),
        KernelError::Abi(Errno::ENOTDIR)
    );

    fd_inotify_rm_watch(SLOT, fd, wd).unwrap();
    let events = drain(fd);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].0, wd);
    assert_eq!(events[0].1, IGNORED);
    assert_eq!(
        fd_inotify_rm_watch(SLOT, fd, wd).unwrap_err(),
        KernelError::Abi(Errno::EINVAL)
    );
    fd_close(SLOT, fd).unwrap();
    cleanup();
}

#[test]
fn reads_serialize_padded_events_and_honor_nonblock() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    fresh_dir("/ino-read");

    let fd = fd_inotify_init(SLOT, true, false).unwrap();
    let wd = fd_inotify_add_watch(SLOT, fd, "/ino-read", ALL_EVENTS).unwrap();
    assert_eq!(
        fd_read(SLOT, fd, &mut [0u8; INOTIFY_EVENT_HEADER - 1]).unwrap_err(),
        KernelError::Abi(Errno::EINVAL)
    );
    assert_eq!(
        fd_read(SLOT, fd, &mut [0u8; 64]).unwrap_err(),
        KernelError::WouldBlock
    );

    let file = crate::vfs::open(
        "/ino-read/g",
        OpenFlags::CREAT | OpenFlags::WRONLY,
        Mode::new(0o644),
    )
    .unwrap();
    crate::vfs::close(file).unwrap();
    assert_eq!(fd_poll(SLOT, fd, POLLIN | POLLOUT), POLLIN);

    let mut buffer = [0xffu8; 32];
    let read = fd_read(SLOT, fd, &mut buffer).unwrap();
    assert_eq!(read, INOTIFY_EVENT_HEADER + 4);
    assert_eq!(i32::from_le_bytes(buffer[0..4].try_into().unwrap()), wd);
    assert_eq!(u32::from_le_bytes(buffer[4..8].try_into().unwrap()), CREATE);
    assert_eq!(u32::from_le_bytes(buffer[8..12].try_into().unwrap()), 0);
    assert_eq!(u32::from_le_bytes(buffer[12..16].try_into().unwrap()), 4);
    assert_eq!(&buffer[16..20], b"g\0\0\0");

    // Closing the writable description queued IN_CLOSE_WRITE after the
    // create, so the queue still has one record.
    assert_eq!(fd_poll(SLOT, fd, POLLIN), POLLIN);
    let closing = drain(fd);
    assert_eq!(closing.len(), 1);
    assert_eq!(closing[0].1, CLOSE_WRITE);
    assert_eq!(closing[0].3.as_deref(), Some("g"));
    assert_eq!(fd_poll(SLOT, fd, POLLIN), 0);

    crate::vfs::mkdir("/ino-read/sub", Mode::new(0o755)).unwrap();
    let events = drain(fd);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].1, CREATE | ISDIR);
    assert_eq!(events[0].3.as_deref(), Some("sub"));

    assert_eq!(
        fd_read(SLOT, fd, &mut [0u8; 20]).unwrap_err(),
        KernelError::WouldBlock
    );
    fd_close(SLOT, fd).unwrap();
    cleanup();
}

#[test]
fn mutations_emit_create_modify_attrib_move_and_delete() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    fresh_dir("/ino-events");

    let fd = fd_inotify_init(SLOT, true, false).unwrap();
    let wd = fd_inotify_add_watch(SLOT, fd, "/ino-events", ALL_EVENTS).unwrap();
    let file = crate::vfs::open(
        "/ino-events/a",
        OpenFlags::CREAT | OpenFlags::WRONLY,
        Mode::new(0o644),
    )
    .unwrap();
    assert_eq!(crate::vfs::write(file, b"data").unwrap(), 4);
    crate::vfs::chmod("/ino-events/a", Mode::new(0o600)).unwrap();
    crate::vfs::rename("/ino-events/a", "/ino-events/b").unwrap();
    crate::vfs::close(file).unwrap();
    crate::vfs::unlink("/ino-events/b").unwrap();

    let events = drain(fd);
    let mut masks = Vec::new();
    let mut cookies = Vec::new();
    for (event_wd, mask, cookie, name) in &events {
        assert_eq!(*event_wd, wd);
        masks.push(*mask);
        if *mask & (MOVED_FROM | MOVED_TO) != 0 {
            cookies.push((*mask & ALL_EVENTS, *cookie));
        }
        if *mask & (MODIFY | ATTRIB | CREATE | DELETE) != 0 {
            let expected = if *mask & (DELETE | MOVED_TO) != 0 {
                "b"
            } else {
                "a"
            };
            assert_eq!(name.as_deref(), Some(expected));
        }
    }
    assert!(masks.contains(&CREATE));
    assert!(masks.contains(&MODIFY));
    assert!(masks.contains(&ATTRIB));
    assert!(masks.contains(&MOVED_FROM));
    assert!(masks.contains(&MOVED_TO));
    assert!(masks.contains(&DELETE));
    assert_eq!(cookies.len(), 2);
    assert_eq!(cookies[0].0, MOVED_FROM);
    assert_eq!(cookies[1].0, MOVED_TO);
    assert_eq!(cookies[0].1, cookies[1].1);
    assert_ne!(cookies[0].1, 0);

    fd_close(SLOT, fd).unwrap();
    cleanup();
}

#[test]
fn file_watch_reports_without_name_and_close_clears_state() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    fresh_dir("/ino-file");

    create_empty("/ino-file/a");
    let fd = fd_inotify_init(SLOT, true, false).unwrap();
    let wd = fd_inotify_add_watch(SLOT, fd, "/ino-file/a", ALL_EVENTS).unwrap();
    let file = crate::vfs::open("/ino-file/a", OpenFlags::WRONLY, Mode::new(0)).unwrap();
    crate::vfs::write(file, b"x").unwrap();
    crate::vfs::close(file).unwrap();

    let events = drain(fd);
    assert!(events.iter().any(|(event_wd, mask, _, name)| {
        *event_wd == wd && *mask & MODIFY != 0 && name.is_none()
    }));

    fd_close(SLOT, fd).unwrap();
    assert!(fd_inotify_object(SLOT, fd).is_none());
    let fresh = fd_inotify_init(SLOT, false, false).unwrap();
    let wd = fd_inotify_add_watch(SLOT, fresh, "/ino-file", CREATE).unwrap();
    assert_eq!(wd, 1);
    fd_close(SLOT, fresh).unwrap();
    cleanup();
}

#[test]
fn blocking_read_installs_pending_and_event_wakes_it() {
    let _vfs_guard = crate::vfs::TEST_LOCK.lock();
    let _table_guard = crate::process::test_support::TABLE_TEST_LOCK.lock();
    crate::process::test_support::clear();
    crate::process::test_support::install(1, 80, TaskState::Running);
    crate::process::test_support::set_current(1);
    setup();
    crate::process::clear_pending(1);
    fresh_dir("/ino-block");

    let fd = fd_inotify_init(1, false, true).unwrap();
    fd_inotify_add_watch(1, fd, "/ino-block", CREATE).unwrap();
    let inotify = fd_inotify_object(1, fd).unwrap();
    crate::process::block_on_inotify_read(inotify, 0x1000, 128).unwrap();
    assert_eq!(
        crate::process::test_support::state(1),
        Some(TaskState::Blocked)
    );
    assert!(crate::process::has_pending(1));

    crate::vfs::mkdir("/ino-block/x", Mode::new(0o755)).unwrap();
    assert_eq!(
        crate::process::test_support::state(1),
        Some(TaskState::Runnable)
    );

    crate::process::clear_pending(1);
    fd_close(1, fd).unwrap();
    crate::process::test_support::clear();
    cleanup();
}
