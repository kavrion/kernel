//! Host tests for the evdev conversion, metadata, ioctl helpers and routing.

use alloc::sync::Arc;

use kernel_abi::Errno;
use kernel_abi::flags::OpenFlags;
use kernel_abi::types::Mode;
use kernel_core::KernelError;
use kernel_gfx::input::InputEvent;

use super::*;

use crate::fd::{
    fd_close, fd_close_all, fd_init, fd_open, fd_read, fd_set_status_flags, fd_status_flags,
};

fn info() -> InputInfo {
    let mut info = InputInfo::new();
    info.name[..3].copy_from_slice(b"Kbd");
    info.name_len = 3;
    info.ev_bits[0] = 0x03; // EV_SYN | EV_KEY
    info.ev_bits_len = 1;
    info.key_bits[3] = 0x40; // bit 30 (KEY_A)
    info.key_bits_len = KEY_BITS_BYTES;
    info.ids = VirtioInputDevIds {
        bustype: 3,
        vendor: 0x0627,
        product: 0x0001,
        version: 0x0001,
    };
    info
}

fn install() {
    *INPUT.lock() = Some(Input {
        backend: None,
        queue: EventQueue::with_who(INPUT_WHO),
        info: info(),
    });
}

fn clear() {
    *INPUT.lock() = None;
}

fn push(event: InputEvent, sec: i64, usec: i64) {
    let mut guard = INPUT.lock();
    let input = guard.as_mut().expect("input installed");
    assert_eq!(input.queue.push_at(sec, usec, event), PushOutcome::Queued);
}

#[test]
fn input_event_conversion_fills_timestamp_type_code_value() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    install();
    push(InputEvent::raw(1, 30, 1), 7, 123);
    push(InputEvent::raw(1, 30, 0), 7, 124);

    let mut buffer = [0u8; 2 * INPUT_EVENT_BYTES];
    assert_eq!(read_events(&mut buffer).unwrap(), buffer.len());

    assert_eq!(i64::from_le_bytes(buffer[0..8].try_into().unwrap()), 7);
    assert_eq!(i64::from_le_bytes(buffer[8..16].try_into().unwrap()), 123);
    assert_eq!(u16::from_le_bytes([buffer[16], buffer[17]]), 1);
    assert_eq!(u16::from_le_bytes([buffer[18], buffer[19]]), 30);
    assert_eq!(i32::from_le_bytes(buffer[20..24].try_into().unwrap()), 1);

    let second = INPUT_EVENT_BYTES;
    assert_eq!(
        i64::from_le_bytes(buffer[second + 8..second + 16].try_into().unwrap()),
        124
    );
    assert_eq!(
        i32::from_le_bytes(buffer[second + 20..second + 24].try_into().unwrap()),
        0
    );
    clear();
}

#[test]
fn empty_queue_is_would_block_and_short_buffers_are_einval() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    install();
    let mut buffer = [0u8; INPUT_EVENT_BYTES];
    assert_eq!(read_events(&mut buffer), Err(KernelError::WouldBlock));
    assert_eq!(
        read_events(&mut [0u8; INPUT_EVENT_BYTES - 1]),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    assert_eq!(poll_ready(POLLIN), 0);
    clear();
}

#[test]
fn poll_ready_reports_queued_events_and_respects_the_mask() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    install();
    push(InputEvent::raw(0, 0, 0), 0, 0);
    assert_eq!(poll_ready(POLLIN), POLLIN);
    assert_eq!(poll_ready(0), 0);
    let mut buffer = [0u8; INPUT_EVENT_BYTES];
    assert_eq!(read_events(&mut buffer).unwrap(), INPUT_EVENT_BYTES);
    assert_eq!(poll_ready(POLLIN), 0);
    clear();
}

#[test]
fn encode_event_matches_the_linux_layout() {
    let event = InputEvent::raw(1, 30, -2).stamped(9, 500);
    let mut bytes = [0u8; INPUT_EVENT_BYTES];
    encode_event(&event, &mut bytes);
    assert_eq!(core::mem::size_of::<InputEvent>(), INPUT_EVENT_BYTES);
    assert_eq!(i64::from_le_bytes(bytes[0..8].try_into().unwrap()), 9);
    assert_eq!(i64::from_le_bytes(bytes[8..16].try_into().unwrap()), 500);
    assert_eq!(bytes[16..18], 1i16.to_le_bytes());
    assert_eq!(bytes[18..20], 30i16.to_le_bytes());
    assert_eq!(bytes[20..24], (-2i32).to_le_bytes());
}

#[test]
fn split_monotonic_nanos_matches_evdev_timeval() {
    assert_eq!(split_monotonic_nanos(0), (0, 0));
    assert_eq!(split_monotonic_nanos(1_000), (0, 1));
    assert_eq!(split_monotonic_nanos(1_500_000_000), (1, 500_000));
    assert_eq!(split_monotonic_nanos(u64::MAX), (18_446_744_073, 709_551));
}

#[test]
fn name_and_bitmap_helpers_match_evdev_semantics() {
    let info = info();
    let mut name = [0xffu8; NAME_IOCTL_BYTES];
    fill_name(&info, &mut name);
    assert_eq!(&name[..4], b"Kbd\0");
    assert!(name[4..].iter().all(|byte| *byte == 0));

    let mut ev = [0xffu8; EV_BITS_BYTES];
    fill_bits(&info.ev_bits, info.ev_bits_len, &mut ev);
    assert_eq!(ev, [0x03, 0, 0, 0]);

    let mut keys = [0xffu8; KEY_BITS_BYTES];
    fill_bits(&info.key_bits, info.key_bits_len, &mut keys);
    assert_eq!(keys[3] & 0x40, 0x40);
    assert!(keys[4..].iter().all(|byte| *byte == 0));
}

#[test]
fn evdev_ioctls_report_version_id_and_reject_bad_pointers() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    install();

    assert_eq!(
        ioctl(EVIOCGVERSION, 0),
        Err(KernelError::Abi(Errno::EFAULT))
    );
    assert_eq!(ioctl(EVIOCGID, 0), Err(KernelError::Abi(Errno::EFAULT)));
    assert_eq!(
        ioctl(EVIOCGNAME_256, 0),
        Err(KernelError::Abi(Errno::EFAULT))
    );
    assert_eq!(ioctl(EVIOCGBIT_EV, 0), Err(KernelError::Abi(Errno::EFAULT)));
    assert_eq!(
        ioctl(EVIOCGBIT_KEY, 0),
        Err(KernelError::Abi(Errno::EFAULT))
    );
    assert_eq!(ioctl(0xdead_beef, 0), Err(KernelError::Abi(Errno::ENOTTY)));

    clear();
    assert_eq!(
        ioctl(EVIOCGNAME_256, 0),
        Err(KernelError::Abi(Errno::EFAULT))
    );
}

#[test]
fn read_without_a_device_is_enodev() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    clear();
    assert_eq!(
        read_events(&mut [0u8; INPUT_EVENT_BYTES]),
        Err(KernelError::Abi(Errno::ENODEV))
    );
    assert_eq!(poll_ready(POLLIN), 0);
}

#[test]
fn nonblocking_character_descriptors_surface_would_block_and_flags() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    clear();
    crate::vfs::init().unwrap();
    fd_init(0).unwrap();
    kernel_fs::devfs::reset_char_devices();
    kernel_fs::devfs::register_char_device("test/input0", 13, 64, Arc::new(WouldBlockChar))
        .unwrap();

    let blocking = fd_open(0, "/dev/test/input0", OpenFlags::RDONLY, Mode::new(0o600)).unwrap();
    assert_eq!(blocking, 3);
    assert_eq!(fd_status_flags(0, blocking).unwrap(), 0);

    let nonblock = fd_open(
        0,
        "/dev/test/input0",
        OpenFlags::RDONLY | OpenFlags::NONBLOCK,
        Mode::new(0o600),
    )
    .unwrap();
    assert_eq!(
        fd_status_flags(0, nonblock).unwrap(),
        OpenFlags::NONBLOCK.bits()
    );
    assert_eq!(
        fd_read(0, nonblock, &mut [0u8; 4]),
        Err(KernelError::WouldBlock)
    );
    fd_set_status_flags(0, nonblock, 0).unwrap();
    assert_eq!(fd_status_flags(0, nonblock).unwrap(), 0);
    fd_set_status_flags(0, nonblock, OpenFlags::NONBLOCK.bits()).unwrap();
    assert_ne!(fd_status_flags(0, nonblock).unwrap(), 0);

    fd_close(0, blocking).unwrap();
    fd_close(0, nonblock).unwrap();
    kernel_fs::devfs::unregister_char_device("test/input0").unwrap();
    kernel_fs::devfs::reset_char_devices();
    fd_close_all(0);
    fd_init(0).unwrap();
}

/// Dynamic node whose read always reports an empty queue.
struct WouldBlockChar;

impl kernel_fs::char::CharDevice for WouldBlockChar {
    fn read(&self, _offset: u64, _buffer: &mut [u8]) -> KernelResult<usize> {
        Err(KernelError::WouldBlock)
    }

    fn poll(&self, _events: i16) -> i16 {
        0
    }
}
