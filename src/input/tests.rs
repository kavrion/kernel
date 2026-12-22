//! Host tests for evdev conversion, metadata, ioctl wrappers and routing.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_abi::flags::OpenFlags;
use kernel_abi::types::Mode;
use kernel_core::KernelError;
use kernel_drivers::virtio_input;
use kernel_drivers::virtio_input::VirtioInputDevIds;
use kernel_gfx::input::{InputEvent, PushOutcome};

use super::evdev::observe_event;
use super::*;

use crate::fd::{
    fd_close, fd_close_all, fd_init, fd_open, fd_read, fd_set_status_flags, fd_status_flags,
};

fn info() -> InputInfo {
    let mut info = InputInfo::new();
    info.set_name(b"Kbd");
    info.key_bits[3] = 0x40; // bit 30 (KEY_A)
    info.key_bits_len = KEY_BITS_BYTES;
    info.abs_bits[0] = 0x03;
    info.abs_bits_len = 8;
    info.rebuild_ev_bits();
    info.ids = VirtioInputDevIds {
        bustype: 3,
        vendor: 0x0627,
        product: 0x0001,
        version: 0x0001,
    };
    info
}

fn install() {
    let info = info();
    let mut guard = INPUTS.lock();
    guard.clear();
    guard.push(Input {
        backend: None,
        queue: EventQueue::with_who(INPUT_WHO),
        clients: Vec::new(),
        info,
        state: EvdevState::new(),
        grab: None,
    });
}

fn clear() {
    INPUTS.lock().clear();
}

fn push(event: InputEvent, sec: i64, usec: i64) {
    let mut guard = INPUTS.lock();
    let input = guard.first_mut().expect("input installed");
    assert_eq!(input.queue.push_at(sec, usec, event), PushOutcome::Queued);
}

fn broadcast_to_clients(input: &mut Input, event: InputEvent, sec: i64, usec: i64) {
    let Input {
        queue,
        clients,
        grab,
        ..
    } = input;
    let mut broadcast = EventBroadcast {
        legacy: queue,
        clients,
        grab: *grab,
        sec,
        usec,
    };
    assert_eq!(broadcast.push(event), PushOutcome::Queued);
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
fn encode_event_matches_the_linux_layout_and_realtime_clock() {
    let event = InputEvent::raw(1, 30, -2).stamped(9, 500);
    let mut bytes = [0u8; INPUT_EVENT_BYTES];
    encode_event(&event, &mut bytes);
    assert_eq!(core::mem::size_of::<InputEvent>(), INPUT_EVENT_BYTES);
    assert_eq!(i64::from_le_bytes(bytes[0..8].try_into().unwrap()), 9);
    assert_eq!(i64::from_le_bytes(bytes[8..16].try_into().unwrap()), 500);
    assert_eq!(bytes[16..18], 1i16.to_le_bytes());
    assert_eq!(bytes[18..20], 30i16.to_le_bytes());
    assert_eq!(bytes[20..24], (-2i32).to_le_bytes());

    let mut realtime = [0u8; INPUT_EVENT_BYTES];
    encode_event_clock(&event, ioctl::CLOCK_REALTIME, &mut realtime);
    let expected = 9i64.saturating_add(kernel_core::time::realtime_epoch());
    assert_eq!(
        i64::from_le_bytes(realtime[0..8].try_into().unwrap()),
        expected
    );
    assert_eq!(i64::from_le_bytes(realtime[8..16].try_into().unwrap()), 500);
}

#[test]
fn split_monotonic_nanos_matches_evdev_timeval() {
    assert_eq!(split_monotonic_nanos(0), (0, 0));
    assert_eq!(split_monotonic_nanos(1_000), (0, 1));
    assert_eq!(split_monotonic_nanos(1_500_000_000), (1, 500_000));
    assert_eq!(split_monotonic_nanos(u64::MAX), (18_446_744_073, 709_551));
}

#[test]
fn metadata_rebuilds_type_bitmap_and_abs_capabilities() {
    let mut info = InputInfo::new();
    info.set_name(b"Tablet");
    info.set_phys(b"virtio-input");
    info.set_uniq(b"serial-1");
    info.key_bits[3] = 0x40;
    info.abs_bits[0] = 0x03; // ABS_X | ABS_Y
    info.rel_bits[0] = 0x03; // REL_X | REL_Y
    info.led_bits[0] = 0x01;
    info.rebuild_ev_bits();
    assert_eq!(info.ev_bits[0] & 0x0f, 0x0f); // SYN|KEY|REL|ABS
    assert_ne!(info.ev_bits[2] & 0x02, 0); // EV_LED bit 17
    assert!(info.supports_abs(0));
    assert!(info.supports_abs(1));
    assert!(!info.supports_abs(2));
    assert!(!info.supports_abs(64));
    let state = EvdevState::new();
    assert_eq!(state.key[0], 0);
}

#[test]
fn observe_event_updates_key_led_switch_and_abs_state() {
    let mut state = EvdevState::new();
    let mut abs = [evdev::InputAbsInfo::ZERO; evdev::ABS_CNT];
    let press = virtio_input::VirtioInputEvent {
        type_: evdev::EV_KEY,
        code: 30,
        value: 1,
    };
    observe_event(&press, &mut state, &mut abs);
    assert_eq!(state.key[30 / 8] & (1 << (30 % 8)), 1 << (30 % 8));
    let release = virtio_input::VirtioInputEvent {
        type_: evdev::EV_KEY,
        code: 30,
        value: 0,
    };
    observe_event(&release, &mut state, &mut abs);
    assert_eq!(state.key[30 / 8] & (1 << (30 % 8)), 0);
    observe_event(
        &virtio_input::VirtioInputEvent {
            type_: evdev::EV_ABS,
            code: 0,
            value: 1234,
        },
        &mut state,
        &mut abs,
    );
    assert_eq!(abs[0].value, 1234);
    observe_event(
        &virtio_input::VirtioInputEvent {
            type_: evdev::EV_SW,
            code: 0,
            value: 1,
        },
        &mut state,
        &mut abs,
    );
    assert_eq!(state.sw[0] & 1, 1);
    let event = InputEvent::raw(evdev::EV_LED, 0, 1);
    evdev::observe_input_event(&event, &mut state, &mut abs);
    assert_eq!(state.led[0] & 1, 1);
}

#[test]
fn evdev_ioctls_report_version_id_and_reject_bad_pointers() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    install();

    assert_eq!(
        ioctl(ioctl::EVIOCGVERSION, 0),
        Err(KernelError::Abi(Errno::EFAULT))
    );
    assert_eq!(
        ioctl(ioctl::EVIOCGID, 0),
        Err(KernelError::Abi(Errno::EFAULT))
    );
    assert_eq!(
        ioctl(ioctl::EVIOCGNAME_256, 0),
        Err(KernelError::Abi(Errno::EFAULT))
    );
    assert_eq!(
        ioctl(ioctl::EVIOCGPHYS_256, 0),
        Err(KernelError::Abi(Errno::EFAULT))
    );
    assert_eq!(
        ioctl(ioctl::EVIOCGUNIQ_256, 0),
        Err(KernelError::Abi(Errno::EFAULT))
    );
    assert_eq!(
        ioctl(ioctl::EVIOCGBIT_EV, 0),
        Err(KernelError::Abi(Errno::EFAULT))
    );
    assert_eq!(
        ioctl(ioctl::EVIOCGBIT_KEY, 0),
        Err(KernelError::Abi(Errno::EFAULT))
    );
    assert_eq!(
        ioctl(ioctl::EVIOCGKEY_96, 0),
        Err(KernelError::Abi(Errno::EFAULT))
    );
    assert_eq!(
        ioctl(ioctl::EVIOCGABS_X, 0),
        Err(KernelError::Abi(Errno::EFAULT))
    );
    assert_eq!(
        ioctl(ioctl::EVIOCSABS_X, 0),
        Err(KernelError::Abi(Errno::EFAULT))
    );
    assert_eq!(
        ioctl(ioctl::EVIOCSCLOCKID, 0),
        Err(KernelError::Abi(Errno::EFAULT))
    );
    assert_eq!(ioctl(0xdead_beef, 0), Err(KernelError::Abi(Errno::ENOTTY)));

    clear();
    assert_eq!(
        ioctl(ioctl::EVIOCGNAME_256, 0),
        Err(KernelError::Abi(Errno::ENODEV))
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

fn keyboard_info() -> InputInfo {
    let mut info = InputInfo::new();
    info.set_name(b"Keyboard");
    info.key_bits[3] = 0x40; // KEY_A (30)
    info.rebuild_ev_bits();
    info
}

fn pointer_info() -> InputInfo {
    let mut info = InputInfo::new();
    info.set_name(b"Pointer");
    // BTN_LEFT (0x110) lives in key word 4, bit 16.
    info.key_bits[0x110 / 8] = 1 << (0x110 % 8);
    info.rel_bits[0] = 0x03; // REL_X | REL_Y
    info.rebuild_ev_bits();
    info
}

#[test]
fn capabilities_classify_keyboard_pointer_and_other() {
    assert_eq!(keyboard_info().classify(), InputClass::Keyboard);
    assert_eq!(pointer_info().classify(), InputClass::Pointer);
    let mut plain = InputInfo::new();
    plain.rebuild_ev_bits();
    assert_eq!(plain.classify(), InputClass::Other);
    // A combined keyboard with pointer axes still counts as a keyboard so the
    // pointer slot is reserved for a dedicated pointer.
    let mut combined = keyboard_info();
    combined.rel_bits[0] = 0x01;
    combined.rebuild_ev_bits();
    assert_eq!(combined.classify(), InputClass::Keyboard);
}

#[test]
fn device_selection_prefers_keyboard_then_pointer_and_keeps_single_event0() {
    let selected = select_devices(vec![(10u32, pointer_info()), (20u32, keyboard_info())]);
    assert_eq!(selected.len(), 2);
    assert_eq!(selected[0].0, 20);
    assert_eq!(selected[1].0, 10);

    let single = select_devices(vec![(7u32, pointer_info())]);
    assert_eq!(single.len(), 1);
    assert_eq!(single[0].0, 7);

    let remaining = select_devices(vec![
        (1u32, pointer_info()),
        (2u32, keyboard_info()),
        (3u32, keyboard_info()),
    ]);
    assert_eq!(
        remaining.iter().map(|item| item.0).collect::<Vec<_>>(),
        vec![2, 1, 3]
    );
}

#[test]
fn independent_devices_keep_separate_queues_and_grabs() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    {
        let mut guard = INPUTS.lock();
        guard.clear();
        guard.push(Input {
            backend: None,
            queue: EventQueue::with_who(INPUT_WHO),
            clients: Vec::new(),
            info: keyboard_info(),
            state: EvdevState::new(),
            grab: None,
        });
        guard.push(Input {
            backend: None,
            queue: EventQueue::with_who(INPUT_WHO),
            clients: Vec::new(),
            info: pointer_info(),
            state: EvdevState::new(),
            grab: None,
        });
        assert_eq!(
            guard[0].queue.push_at(1, 1, InputEvent::raw(1, 30, 1)),
            PushOutcome::Queued
        );
        assert_eq!(
            guard[1].queue.push_at(1, 2, InputEvent::raw(2, 0, 5)),
            PushOutcome::Queued
        );
    }
    let mut clock = DEFAULT_CLOCK;
    assert_eq!(
        ioctl::dispatch(0, 1, &mut clock, ioctl::EVIOCGRAB, 1),
        Ok(0)
    );
    assert_eq!(
        ioctl::dispatch(1, 2, &mut clock, ioctl::EVIOCGRAB, 1),
        Ok(0)
    );
    let mut keyboard = [0u8; INPUT_EVENT_BYTES];
    let mut pointer = [0u8; INPUT_EVENT_BYTES];
    assert_eq!(
        read_events_for(0, Some(1), DEFAULT_CLOCK, &mut keyboard).unwrap(),
        INPUT_EVENT_BYTES
    );
    assert_eq!(
        read_events_for(1, Some(2), DEFAULT_CLOCK, &mut pointer).unwrap(),
        INPUT_EVENT_BYTES
    );
    assert_eq!(u16::from_le_bytes([keyboard[16], keyboard[17]]), 1);
    assert_eq!(u16::from_le_bytes([keyboard[18], keyboard[19]]), 30);
    assert_eq!(u16::from_le_bytes([pointer[16], pointer[17]]), 2);
    assert_eq!(i32::from_le_bytes(pointer[20..24].try_into().unwrap()), 5);
    // Grabs are per device: file 2 is blocked on device 0 but owns device 1.
    assert_eq!(
        read_events_for(0, Some(2), DEFAULT_CLOCK, &mut keyboard),
        Err(KernelError::WouldBlock)
    );
    assert_eq!(poll_ready_for(1, Some(2), POLLIN), 0);
    assert_eq!(
        ioctl::dispatch(0, 1, &mut clock, ioctl::EVIOCGRAB, 0),
        Ok(0)
    );
    assert_eq!(
        ioctl::dispatch(1, 2, &mut clock, ioctl::EVIOCGRAB, 0),
        Ok(0)
    );
    clear();
}
#[test]
fn registered_event0_and_event1_nodes_bind_files_to_their_devices() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    clear();
    {
        let mut guard = INPUTS.lock();
        for info in [keyboard_info(), pointer_info()] {
            guard.push(Input {
                backend: None,
                queue: EventQueue::with_who(INPUT_WHO),
                clients: Vec::new(),
                info,
                state: EvdevState::new(),
                grab: None,
            });
        }
    }
    kernel_fs::devfs::reset_char_devices();
    kernel_fs::devfs::register_char_device(
        "input/event0",
        INPUT_MAJOR,
        INPUT_MINOR,
        Arc::new(InputNode { device: 0 }),
    )
    .unwrap();
    kernel_fs::devfs::register_char_device(
        "input/event1",
        INPUT_MAJOR,
        INPUT_MINOR + 1,
        Arc::new(InputNode { device: 1 }),
    )
    .unwrap();
    let node0 = kernel_fs::devfs::char_device("input/event0").unwrap();
    let node1 = kernel_fs::devfs::char_device("input/event1").unwrap();
    let file0 = node0.open().unwrap().unwrap();
    let file1 = node1.open().unwrap().unwrap();
    {
        let mut guard = INPUTS.lock();
        broadcast_to_clients(&mut guard[0], InputEvent::raw(1, 30, 1), 1, 1);
        broadcast_to_clients(&mut guard[1], InputEvent::raw(2, 0, 7), 1, 2);
    }
    let mut keyboard = [0u8; INPUT_EVENT_BYTES];
    let mut pointer = [0u8; INPUT_EVENT_BYTES];
    assert_eq!(file0.read(0, &mut keyboard).unwrap(), INPUT_EVENT_BYTES);
    assert_eq!(file1.read(0, &mut pointer).unwrap(), INPUT_EVENT_BYTES);
    assert_eq!(u16::from_le_bytes([keyboard[16], keyboard[17]]), 1);
    assert_eq!(u16::from_le_bytes([pointer[16], pointer[17]]), 2);
    assert_eq!(file0.poll(POLLIN), 0);
    assert_eq!(file1.poll(POLLIN), 0);
    drop(file0);
    drop(file1);
    kernel_fs::devfs::unregister_char_device("input/event0").unwrap();
    kernel_fs::devfs::unregister_char_device("input/event1").unwrap();
    assert_eq!(
        kernel_fs::devfs::char_device("input/event0").err(),
        Some(KernelError::NotFound)
    );
    kernel_fs::devfs::reset_char_devices();
    clear();
}

#[test]
fn multiple_open_files_receive_independent_event_copies() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    clear();
    {
        let mut guard = INPUTS.lock();
        guard.push(Input {
            backend: None,
            queue: EventQueue::with_who(INPUT_WHO),
            clients: Vec::new(),
            info: keyboard_info(),
            state: EvdevState::new(),
            grab: None,
        });
    }
    kernel_fs::devfs::reset_char_devices();
    kernel_fs::devfs::register_char_device(
        "input/event0",
        INPUT_MAJOR,
        INPUT_MINOR,
        Arc::new(InputNode { device: 0 }),
    )
    .unwrap();
    let node = kernel_fs::devfs::char_device("input/event0").unwrap();
    let first = node.open().unwrap().unwrap();
    let second = node.open().unwrap().unwrap();

    broadcast_to_clients(&mut INPUTS.lock()[0], InputEvent::raw(1, 30, 1), 4, 5);

    let mut one = [0u8; INPUT_EVENT_BYTES];
    let mut two = [0u8; INPUT_EVENT_BYTES];
    assert_eq!(first.read(0, &mut one).unwrap(), INPUT_EVENT_BYTES);
    // Reading one open file must not remove the event from another client.
    assert_eq!(second.poll(POLLIN), POLLIN);
    assert_eq!(second.read(0, &mut two).unwrap(), INPUT_EVENT_BYTES);
    assert_eq!(one, two);
    assert_eq!(u16::from_le_bytes([one[16], one[17]]), 1);
    assert_eq!(u16::from_le_bytes([one[18], one[19]]), 30);
    assert_eq!(i32::from_le_bytes(one[20..24].try_into().unwrap()), 1);

    // Closing one client keeps the other registered and receiving events.
    drop(first);
    broadcast_to_clients(&mut INPUTS.lock()[0], InputEvent::raw(1, 31, 0), 4, 6);
    assert_eq!(second.read(0, &mut two).unwrap(), INPUT_EVENT_BYTES);
    assert_eq!(u16::from_le_bytes([two[18], two[19]]), 31);

    drop(second);
    kernel_fs::devfs::unregister_char_device("input/event0").unwrap();
    kernel_fs::devfs::reset_char_devices();
    clear();
}
