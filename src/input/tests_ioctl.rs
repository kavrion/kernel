//! Host tests for the extended evdev ioctl surface with an in-memory user
//! window, covering every ioctl and user-pointer validation path.

use alloc::vec;
use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_core::KernelError;
use kernel_drivers::virtio_input::{VirtioInputDevIds, VirtioInputEvent};
use kernel_gfx::input::{EventQueue, InputEvent, PushOutcome};

use super::evdev::{self, InputAbsInfo, InputInfo};
use super::ioctl::{self, UserCopy};
use super::*;

const FAKE_BASE: u64 = 0x2000_0000;
const FAKE_LEN: usize = 4096;

struct FakeUser {
    bytes: Vec<u8>,
}

impl FakeUser {
    fn new() -> Self {
        Self {
            bytes: vec![0u8; FAKE_LEN],
        }
    }

    fn ptr(&self, offset: usize) -> u64 {
        FAKE_BASE + offset as u64
    }

    fn write_i32(&mut self, offset: usize, value: i32) {
        self.bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn read_i32(&self, offset: usize) -> i32 {
        i32::from_le_bytes(self.bytes[offset..offset + 4].try_into().unwrap())
    }

    fn write_bytes(&mut self, offset: usize, data: &[u8]) {
        self.bytes[offset..offset + data.len()].copy_from_slice(data);
    }

    fn read_bytes(&self, offset: usize, len: usize) -> Vec<u8> {
        self.bytes[offset..offset + len].to_vec()
    }
}

impl UserCopy for FakeUser {
    fn copy_in(&mut self, ptr: u64, out: &mut [u8]) -> Result<(), Errno> {
        if out.is_empty() {
            return Ok(());
        }
        let start = ptr.checked_sub(FAKE_BASE).ok_or(Errno::EFAULT)? as usize;
        let end = start.checked_add(out.len()).ok_or(Errno::EFAULT)?;
        if ptr < FAKE_BASE || end > self.bytes.len() {
            return Err(Errno::EFAULT);
        }
        out.copy_from_slice(&self.bytes[start..end]);
        Ok(())
    }

    fn copy_out(&mut self, ptr: u64, data: &[u8]) -> Result<(), Errno> {
        if data.is_empty() {
            return Ok(());
        }
        let start = ptr.checked_sub(FAKE_BASE).ok_or(Errno::EFAULT)? as usize;
        let end = start.checked_add(data.len()).ok_or(Errno::EFAULT)?;
        if ptr < FAKE_BASE || end > self.bytes.len() {
            return Err(Errno::EFAULT);
        }
        self.bytes[start..end].copy_from_slice(data);
        Ok(())
    }
}

fn rich_info() -> InputInfo {
    let mut info = InputInfo::new();
    info.set_name(b"Test Kbd");
    info.set_phys(b"virtio-input/0");
    info.set_uniq(b"SER123");
    info.ids = VirtioInputDevIds {
        bustype: 0x0003,
        vendor: 0x0627,
        product: 0x0001,
        version: 0x0002,
    };
    info.prop_bits[0] = 0x01;
    info.prop_bits_len = 8;
    info.key_bits[3] = 0x40;
    info.key_bits_len = 96;
    info.rel_bits[0] = 0x07;
    info.rel_bits_len = 8;
    info.abs_bits[0] = 0x03;
    info.abs_bits_len = 8;
    info.msc_bits[0] = 0x01;
    info.msc_bits_len = 8;
    info.sw_bits[0] = 0x01;
    info.sw_bits_len = 8;
    info.led_bits[0] = 0x03;
    info.led_bits_len = 8;
    info.snd_bits[0] = 0x01;
    info.snd_bits_len = 8;
    info.abs_info[0] = InputAbsInfo {
        value: 100,
        minimum: 0,
        maximum: 1000,
        fuzz: 1,
        flat: 2,
        resolution: 3,
    };
    info.abs_info[1] = InputAbsInfo {
        value: 250,
        minimum: 0,
        maximum: 500,
        fuzz: 0,
        flat: 0,
        resolution: 4,
    };
    info.rebuild_ev_bits();
    info
}

fn install_rich() {
    let info = rich_info();
    let mut state = evdev::EvdevState::new();
    state.key[3] = 0x40;
    state.led[0] = 0x01;
    state.sw[0] = 0x03;
    let mut guard = INPUTS.lock();
    guard.clear();
    guard.push(Input {
        backend: None,
        queue: EventQueue::with_who(INPUT_WHO),
        clients: Vec::new(),
        info,
        state,
        grab: None,
    });
}

fn clear() {
    INPUTS.lock().clear();
}

fn call(
    file_id: u64,
    clock: &mut i32,
    request: u32,
    arg: u64,
    user: &mut FakeUser,
) -> KernelResult<i64> {
    ioctl::dispatch_with(0, file_id, clock, request, arg, user)
}

fn ok_request(file_id: u64, request: u32, arg: u64) -> FakeUser {
    let mut user = FakeUser::new();
    let mut clock = ioctl::DEFAULT_CLOCK;
    assert_eq!(
        call(file_id, &mut clock, request, arg, &mut user),
        Ok(0),
        "request {request:#x}"
    );
    user
}

fn ioc(dir: u32, nr: u8, size: usize) -> u32 {
    ((dir & 3) << 30) | ((b'E' as u32) << 8) | u32::from(nr) | (((size as u32) & 0x3fff) << 16)
}

#[test]
fn version_id_name_phys_uniq_and_props_roundtrip() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    install_rich();

    let user = ok_request(1, ioctl::EVIOCGVERSION, FAKE_BASE);
    assert_eq!(user.read_i32(0), evdev::EV_VERSION);

    let user = ok_request(1, ioctl::EVIOCGID, FAKE_BASE);
    let id = user.read_bytes(0, 8);
    assert_eq!(&id[0..2], &0x0003u16.to_le_bytes());
    assert_eq!(&id[2..4], &0x0627u16.to_le_bytes());
    assert_eq!(&id[4..6], &0x0001u16.to_le_bytes());
    assert_eq!(&id[6..8], &0x0002u16.to_le_bytes());

    let user = ok_request(1, ioctl::EVIOCGNAME_256, FAKE_BASE);
    assert_eq!(&user.read_bytes(0, 10), b"Test Kbd\0\0");
    assert!(user.read_bytes(10, 32).iter().all(|byte| *byte == 0));

    let user = ok_request(1, ioctl::EVIOCGPHYS_256, FAKE_BASE);
    assert_eq!(&user.read_bytes(0, 16), b"virtio-input/0\0\0");

    let user = ok_request(1, ioctl::EVIOCGUNIQ_256, FAKE_BASE);
    assert_eq!(&user.read_bytes(0, 7), b"SER123\0");

    let user = ok_request(1, ioctl::EVIOCGPROP_32, FAKE_BASE);
    assert_eq!(user.read_bytes(0, 8), vec![0x01, 0, 0, 0, 0, 0, 0, 0]);

    // Signed size-limited string copy keeps NUL within the user capacity.
    let user = ok_request(1, ioc(2, 0x06, 8), FAKE_BASE);
    assert_eq!(user.read_bytes(0, 8), b"Test Kb\0");

    let mut user = FakeUser::new();
    let mut clock = ioctl::DEFAULT_CLOCK;
    assert_eq!(
        call(1, &mut clock, ioc(2, 0x06, 0), FAKE_BASE, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    assert_eq!(
        call(1, &mut clock, ioc(1, 0x06, 256), FAKE_BASE, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );
}

#[test]
fn bitmaps_filter_by_type_and_request_size() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    install_rich();

    let user = ok_request(1, ioctl::EVIOCGBIT_EV, FAKE_BASE);
    let ev = user.read_bytes(0, 4);
    assert_ne!(ev[0] & 0x01, 0); // EV_SYN
    assert_ne!(ev[0] & 0x02, 0); // EV_KEY
    assert_ne!(ev[0] & 0x04, 0); // EV_REL
    assert_ne!(ev[0] & 0x08, 0); // EV_ABS
    assert_ne!(ev[0] & 0x10, 0); // EV_MSC
    assert_ne!(ev[0] & 0x20, 0); // EV_SW
    assert_eq!(ev[2] & 0x06, 0x06); // EV_LED | EV_SND in second word

    let user = ok_request(1, ioctl::EVIOCGBIT_KEY, FAKE_BASE);
    assert_eq!(user.read_bytes(3, 1)[0] & 0x40, 0x40);
    let user = ok_request(1, ioc(2, 0x21, 8), FAKE_BASE);
    assert_eq!(user.read_bytes(0, 4), vec![0, 0, 0, 0x40]);
    let user = ok_request(1, ioctl::EVIOCGBIT_REL, FAKE_BASE);
    assert_eq!(user.read_bytes(0, 1), vec![0x07]);
    let user = ok_request(1, ioctl::EVIOCGBIT_ABS, FAKE_BASE);
    assert_eq!(user.read_bytes(0, 1), vec![0x03]);
    let user = ok_request(1, ioctl::EVIOCGBIT_MSC, FAKE_BASE);
    assert_eq!(user.read_bytes(0, 1), vec![0x01]);
    let user = ok_request(1, ioctl::EVIOCGBIT_SW, FAKE_BASE);
    assert_eq!(user.read_bytes(0, 1), vec![0x01]);
    let user = ok_request(1, ioctl::EVIOCGBIT_LED, FAKE_BASE);
    assert_eq!(user.read_bytes(0, 1), vec![0x03]);
    let user = ok_request(1, ioctl::EVIOCGBIT_SND, FAKE_BASE);
    assert_eq!(user.read_bytes(0, 1), vec![0x01]);

    let mut user = FakeUser::new();
    let mut clock = ioctl::DEFAULT_CLOCK;
    // Unsupported-but-valid event types report zero bits (libevdev probes
    // every type through EV_MAX) instead of EINVAL.
    assert_eq!(
        call(1, &mut clock, ioc(2, 0x3e, 4), FAKE_BASE, &mut user),
        Ok(0)
    );
    assert_eq!(user.read_bytes(0, 4), vec![0, 0, 0, 0]);
    assert_eq!(
        call(1, &mut clock, ioc(2, 0x21, 0), FAKE_BASE, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    assert_eq!(
        call(1, &mut clock, ioc(1, 0x20, 4), FAKE_BASE, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );
}

#[test]
fn state_bitmaps_and_abs_get_set_roundtrip() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    install_rich();

    let user = ok_request(1, ioctl::EVIOCGKEY_96, FAKE_BASE);
    assert_eq!(user.read_bytes(3, 1)[0] & 0x40, 0x40);
    let user = ok_request(1, ioctl::EVIOCGLED_16, FAKE_BASE);
    assert_eq!(user.read_bytes(0, 1), vec![0x01]);
    let user = ok_request(1, ioctl::EVIOCGSW_16, FAKE_BASE);
    assert_eq!(user.read_bytes(0, 1), vec![0x03]);
    let user = ok_request(1, ioctl::EVIOCGSND_16, FAKE_BASE);
    assert_eq!(user.read_bytes(0, 1), vec![0x00]);

    let user = ok_request(1, ioctl::EVIOCGABS_X, FAKE_BASE);
    let raw = user.read_bytes(0, 24);
    let info = ioctl::decode_abs_for_test(&raw.try_into().unwrap());
    assert_eq!(
        info,
        InputAbsInfo {
            value: 100,
            minimum: 0,
            maximum: 1000,
            fuzz: 1,
            flat: 2,
            resolution: 3,
        }
    );

    let mut user = FakeUser::new();
    let updated = InputAbsInfo {
        value: 999,
        minimum: 10,
        maximum: 900,
        fuzz: 5,
        flat: 6,
        resolution: 7,
    };
    user.write_bytes(0, &ioctl::encode_abs_for_test(updated));
    let mut clock = ioctl::DEFAULT_CLOCK;
    assert_eq!(
        call(1, &mut clock, ioctl::EVIOCSABS_X, FAKE_BASE, &mut user),
        Ok(0)
    );
    let user = ok_request(1, ioctl::EVIOCGABS_X, FAKE_BASE);
    let raw = user.read_bytes(0, 24);
    let info = ioctl::decode_abs_for_test(&raw.try_into().unwrap());
    assert_eq!(info.value, 100);
    assert_eq!(info.minimum, 10);
    assert_eq!(info.maximum, 900);
    assert_eq!(info.fuzz, 5);
    assert_eq!(info.flat, 6);
    assert_eq!(info.resolution, 7);

    let mut user = FakeUser::new();
    let mut clock = ioctl::DEFAULT_CLOCK;
    assert_eq!(
        call(1, &mut clock, ioc(2, 0x45, 24), FAKE_BASE, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    assert_eq!(
        call(1, &mut clock, ioc(1, 0xc5, 24), FAKE_BASE, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    assert_eq!(
        call(1, &mut clock, ioc(2, 0x40, 8), FAKE_BASE, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    assert_eq!(
        call(1, &mut clock, ioc(1, 0xc0, 8), FAKE_BASE, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );
}

#[test]
fn grab_and_clock_selection_follow_file_ownership() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    install_rich();

    let mut user = FakeUser::new();
    let mut clock = ioctl::DEFAULT_CLOCK;
    assert_eq!(call(1, &mut clock, ioctl::EVIOCGRAB, 1, &mut user), Ok(0));
    assert_eq!(
        call(2, &mut clock, ioctl::EVIOCGRAB, 1, &mut user),
        Err(KernelError::Abi(Errno::EBUSY))
    );
    assert_eq!(
        call(2, &mut clock, ioctl::EVIOCGRAB, 0, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    // Other clients receive no events while grabbed.
    {
        let mut guard = INPUTS.lock();
        let input = guard.first_mut().unwrap();
        assert_eq!(
            input.queue.push_at(1, 2, InputEvent::raw(1, 30, 1)),
            PushOutcome::Queued
        );
    }
    let mut buffer = [0u8; INPUT_EVENT_BYTES];
    assert_eq!(
        read_events_for(0, Some(2), ioctl::CLOCK_MONOTONIC, &mut buffer),
        Err(KernelError::WouldBlock)
    );
    assert_eq!(poll_ready_for(0, Some(2), POLLIN), 0);
    assert_eq!(
        read_events_for(0, Some(1), ioctl::CLOCK_MONOTONIC, &mut buffer).unwrap(),
        INPUT_EVENT_BYTES
    );
    assert_eq!(call(1, &mut clock, ioctl::EVIOCGRAB, 0, &mut user), Ok(0));
    assert_eq!(
        call(1, &mut clock, ioctl::EVIOCGRAB, 0, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    assert_eq!(call(2, &mut clock, ioctl::EVIOCGRAB, 1, &mut user), Ok(0));
    release_grab(0, 2);
    assert_eq!(call(1, &mut clock, ioctl::EVIOCGRAB, 1, &mut user), Ok(0));
    release_grab(0, 1);

    // Clock selection is validated and stored per file.
    let mut user = FakeUser::new();
    user.write_i32(0, ioctl::CLOCK_REALTIME);
    let mut clock = ioctl::DEFAULT_CLOCK;
    assert_eq!(
        call(1, &mut clock, ioctl::EVIOCSCLOCKID, FAKE_BASE, &mut user),
        Ok(0)
    );
    assert_eq!(clock, ioctl::CLOCK_REALTIME);
    user.write_i32(0, ioctl::CLOCK_MONOTONIC);
    assert_eq!(
        call(1, &mut clock, ioctl::EVIOCSCLOCKID, FAKE_BASE, &mut user),
        Ok(0)
    );
    assert_eq!(clock, ioctl::CLOCK_MONOTONIC);
    user.write_i32(0, 2);
    assert_eq!(
        call(1, &mut clock, ioctl::EVIOCSCLOCKID, FAKE_BASE, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    assert_eq!(clock, ioctl::CLOCK_MONOTONIC);
    assert_eq!(
        call(1, &mut clock, ioctl::EVIOCSCLOCKID, 0, &mut user),
        Err(KernelError::Abi(Errno::EFAULT))
    );

    // Dropping a per-open file releases its grab.
    let file = super::InputFile::new(0);
    let mut user = FakeUser::new();
    let mut clock = ioctl::DEFAULT_CLOCK;
    assert_eq!(
        call(file.id(), &mut clock, ioctl::EVIOCGRAB, 1, &mut user),
        Ok(0)
    );
    assert!(INPUTS.lock().first().unwrap().grab.is_some());
    drop(file);
    assert!(INPUTS.lock().first().unwrap().grab.is_none());
}

#[test]
fn every_user_pointer_ioctl_rejects_null_and_out_of_range_pointers() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    install_rich();
    let requests = [
        ioctl::EVIOCGVERSION,
        ioctl::EVIOCGID,
        ioctl::EVIOCGNAME_256,
        ioctl::EVIOCGPHYS_256,
        ioctl::EVIOCGUNIQ_256,
        ioctl::EVIOCGPROP_32,
        ioctl::EVIOCGKEY_96,
        ioctl::EVIOCGLED_16,
        ioctl::EVIOCGSND_16,
        ioctl::EVIOCGSW_16,
        ioctl::EVIOCGBIT_EV,
        ioctl::EVIOCGBIT_KEY,
        ioctl::EVIOCGBIT_REL,
        ioctl::EVIOCGBIT_ABS,
        ioctl::EVIOCGBIT_MSC,
        ioctl::EVIOCGBIT_SW,
        ioctl::EVIOCGBIT_LED,
        ioctl::EVIOCGBIT_SND,
        ioctl::EVIOCGABS_X,
        ioctl::EVIOCSABS_X,
        ioctl::EVIOCSCLOCKID,
    ];
    for request in requests {
        let mut user = FakeUser::new();
        let mut clock = ioctl::DEFAULT_CLOCK;
        assert_eq!(
            call(1, &mut clock, request, 0, &mut user),
            Err(KernelError::Abi(Errno::EFAULT)),
            "null pointer {request:#x}"
        );
        assert_eq!(
            call(1, &mut clock, request, 1, &mut user),
            Err(KernelError::Abi(Errno::EFAULT)),
            "bad pointer {request:#x}"
        );
    }
}

#[test]
fn malformed_requests_and_faults_are_rejected() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    install_rich();

    let mut user = FakeUser::new();
    let mut clock = ioctl::DEFAULT_CLOCK;
    assert_eq!(
        call(1, &mut clock, 0x1234, 0, &mut user),
        Err(KernelError::Abi(Errno::ENOTTY))
    );
    assert_eq!(
        call(1, &mut clock, ioc(2, 0x01, 8), FAKE_BASE, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    assert_eq!(
        call(1, &mut clock, ioc(2, 0x02, 4), FAKE_BASE, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    assert_eq!(
        call(1, &mut clock, ioc(1, 0x90, 8), FAKE_BASE, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    assert_eq!(
        call(1, &mut clock, ioc(1, 0xa0, 8), FAKE_BASE, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    assert_eq!(
        call(1, &mut clock, ioc(2, 0x18, 0), FAKE_BASE, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    assert_eq!(
        call(1, &mut clock, ioctl::EVIOCGNAME_256, 1, &mut user),
        Err(KernelError::Abi(Errno::EFAULT))
    );
    assert_eq!(
        call(1, &mut clock, ioctl::EVIOCGBIT_KEY, 1, &mut user),
        Err(KernelError::Abi(Errno::EFAULT))
    );
    assert_eq!(
        call(1, &mut clock, ioctl::EVIOCGABS_X, 1, &mut user),
        Err(KernelError::Abi(Errno::EFAULT))
    );
    assert_eq!(
        call(1, &mut clock, ioctl::EVIOCSABS_X, 1, &mut user),
        Err(KernelError::Abi(Errno::EFAULT))
    );

    clear();
    let mut user = FakeUser::new();
    let mut clock = ioctl::DEFAULT_CLOCK;
    for request in [
        ioctl::EVIOCGID,
        ioctl::EVIOCGNAME_256,
        ioctl::EVIOCGBIT_EV,
        ioctl::EVIOCGKEY_96,
        ioctl::EVIOCGABS_X,
        ioctl::EVIOCGRAB,
    ] {
        assert_eq!(
            call(1, &mut clock, request, FAKE_BASE, &mut user),
            Err(KernelError::Abi(Errno::ENODEV)),
            "{request:#x}"
        );
    }
}

#[test]
fn repeat_settings_and_multitouch_slots_roundtrip() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    install_rich();

    let user = ok_request(1, ioctl::EVIOCGREP, FAKE_BASE);
    let rep = user.read_bytes(0, 8);
    assert_eq!(u32::from_le_bytes(rep[0..4].try_into().unwrap()), 250);
    assert_eq!(u32::from_le_bytes(rep[4..8].try_into().unwrap()), 33);

    let mut user = FakeUser::new();
    let mut clock = ioctl::DEFAULT_CLOCK;
    user.write_bytes(0, &400u32.to_le_bytes());
    user.write_bytes(4, &50u32.to_le_bytes());
    assert_eq!(
        call(1, &mut clock, ioctl::EVIOCSREP, FAKE_BASE, &mut user),
        Ok(0)
    );
    // A zero repeat period is rejected.
    user.write_bytes(4, &0u32.to_le_bytes());
    assert_eq!(
        call(1, &mut clock, ioctl::EVIOCSREP, FAKE_BASE, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    let user = ok_request(1, ioctl::EVIOCGREP, FAKE_BASE);
    let rep = user.read_bytes(0, 8);
    assert_eq!(u32::from_le_bytes(rep[0..4].try_into().unwrap()), 400);
    assert_eq!(u32::from_le_bytes(rep[4..8].try_into().unwrap()), 50);

    // Populate two multitouch slots through the event path.
    let mut state = evdev::EvdevState::new();
    let mut abs = [InputAbsInfo::ZERO; evdev::ABS_CNT];
    let events = [
        (evdev::EV_ABS, 0x2f, 0),
        (evdev::EV_ABS, 0x35, 120),
        (evdev::EV_ABS, 0x36, 340),
        (evdev::EV_ABS, 0x2f, 1),
        (evdev::EV_ABS, 0x35, 500),
    ];
    for (type_, code, value) in events {
        evdev::observe_event(
            &VirtioInputEvent { type_, code, value },
            &mut state,
            &mut abs,
        );
    }
    {
        let mut guard = INPUTS.lock();
        guard[0].state = state;
    }
    let mut user = FakeUser::new();
    let mut clock = ioctl::DEFAULT_CLOCK;
    let size = 4 + 2 * 4;
    let request = ioc(2, 0x0a, size);
    user.write_i32(0, 0x35);
    assert_eq!(call(1, &mut clock, request, FAKE_BASE, &mut user), Ok(0));
    assert_eq!(user.read_i32(0), 0x35);
    assert_eq!(user.read_i32(4), 120);
    assert_eq!(user.read_i32(8), 500);
    // Non-MT codes are rejected.
    user.write_i32(0, 0x00);
    assert_eq!(
        call(1, &mut clock, request, FAKE_BASE, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );
}

#[test]
fn force_feedback_effects_upload_and_erase() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    install_rich();
    {
        let mut guard = INPUTS.lock();
        let info = &mut guard[0].info;
        info.ff_bits[10] = 0x01; // FF_RUMBLE (0x50)
        info.ff_bits_len = 16;
        info.rebuild_ev_bits();
    }
    let user = ok_request(1, ioctl::EVIOCGEFFECTS, FAKE_BASE);
    assert_eq!(user.read_i32(0), 4);

    let mut user = FakeUser::new();
    let mut clock = ioctl::DEFAULT_CLOCK;
    let mut effect = [0u8; 48];
    effect[0] = 0x50; // FF_RUMBLE
    effect[2..4].copy_from_slice(&(-1i16).to_le_bytes());
    user.write_bytes(0, &effect);
    assert_eq!(
        call(1, &mut clock, ioctl::EVIOCSFF, FAKE_BASE, &mut user),
        Ok(0)
    );
    let id = i16::from_le_bytes([user.bytes[2], user.bytes[3]]);
    assert!(id >= 0);
    user.write_i32(16, i32::from(id));
    let id_ptr = user.ptr(16);
    assert_eq!(
        call(1, &mut clock, ioctl::EVIOCRMFF, id_ptr, &mut user),
        Ok(0)
    );
    // Without EV_FF the ioctl is rejected.
    install_rich();
    assert_eq!(
        call(1, &mut clock, ioctl::EVIOCSFF, FAKE_BASE, &mut user),
        Err(KernelError::Abi(Errno::EINVAL))
    );
}

#[test]
fn output_led_write_and_console_key_routing() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    install_rich();
    let mut record = [0u8; INPUT_EVENT_BYTES];
    record[16..18].copy_from_slice(&evdev::EV_LED.to_le_bytes());
    record[18..20].copy_from_slice(&0u16.to_le_bytes());
    record[20..24].copy_from_slice(&0i32.to_le_bytes());
    assert_eq!(write_events_for(0, &record), Ok(INPUT_EVENT_BYTES));
    let user = ok_request(1, ioctl::EVIOCGLED_16, FAKE_BASE);
    assert_eq!(user.read_bytes(0, 1), vec![0x00]);
    assert_eq!(
        write_events_for(0, &[0u8; 7]),
        Err(KernelError::Abi(Errno::EINVAL))
    );

    let mut state = evdev::EvdevState::new();
    let press = |code, value| VirtioInputEvent {
        type_: evdev::EV_KEY,
        code,
        value,
    };
    let routed = |event: &VirtioInputEvent, state: &mut evdev::EvdevState| {
        evdev::route_console_event(event, state).map(|sequence| sequence.as_bytes().to_vec())
    };
    assert_eq!(routed(&press(30, 1), &mut state), Some(vec![b'a']));
    assert_eq!(routed(&press(42, 1), &mut state), None);
    assert_eq!(routed(&press(30, 1), &mut state), Some(vec![b'A']));
    assert_eq!(routed(&press(30, 0), &mut state), None);
    assert_eq!(routed(&press(42, 0), &mut state), None);
    assert_eq!(routed(&press(30, 1), &mut state), Some(vec![b'a']));
    assert_eq!(routed(&press(57, 1), &mut state), Some(vec![b' ']));
    assert_eq!(routed(&press(28, 1), &mut state), Some(vec![b'\r']));
    assert_eq!(routed(&press(96, 1), &mut state), Some(vec![b'\r']));
    assert_eq!(routed(&press(103, 1), &mut state), Some(b"\x1b[A".to_vec()));
    assert_eq!(
        routed(&press(111, 1), &mut state),
        Some(b"\x1b[3~".to_vec())
    );
    assert_eq!(routed(&press(14, 1), &mut state), Some(vec![0x7f]));
    assert_eq!(routed(&press(103, 0), &mut state), None);
    assert_eq!(routed(&press(29, 1), &mut state), None);
    assert_eq!(routed(&press(46, 1), &mut state), Some(vec![0x03]));
    assert_eq!(routed(&press(29, 0), &mut state), None);
}
