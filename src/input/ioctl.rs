//! Generic evdev ioctl dispatcher with a byte-oriented user-copy backend.
//!
//! Supports the standard libinput/libevdev probe surface: version/ids, name,
//! phys, uniq, properties, per-type bitmaps, absolute axis info, key/LED/
//! switch state, exclusive grab/ungrab and timestamp clock selection. Unknown
//! or malformed requests return `ENOTTY`/`EINVAL` without touching user memory.

// ABI request constants and abs helpers are referenced by host tests and kept
// as documentation of the exact x86_64 request encodings.
#![allow(dead_code)]

use alloc::vec;

use kernel_abi::Errno;
use kernel_core::{KernelError, KernelResult};
use kernel_drivers::virtio_input::VirtioInputDevIds;

use super::super::syscall::user::{user_slice, user_slice_mut};
use super::evdev::{
    ABS_CNT, EV_FF, EV_VERSION, FF_EFFECT_BYTES, FF_MAX_EFFECTS, InputAbsInfo, KEY_BITS_BYTES,
    LED_BITS_BYTES, MT_SLOTS, SND_BITS_BYTES, STRING_IOCTL_MAX, SW_BITS_BYTES, bitmap_for_type,
    is_mt_code, mt_slot_value, valid_event_type,
};

/// `_IOC_READ`.
const IOC_READ: u32 = 2;
/// `_IOC_WRITE`.
const IOC_WRITE: u32 = 1;
/// evdev ioctl type (`'E'`).
const EVDEV_IOC_TYPE: u8 = b'E';

/// `CLOCK_REALTIME`.
pub(crate) const CLOCK_REALTIME: i32 = 0;
/// `CLOCK_MONOTONIC`.
pub(crate) const CLOCK_MONOTONIC: i32 = 1;
/// Default clock of this driver: monotonic calibrated timestamps.
pub(crate) const DEFAULT_CLOCK: i32 = CLOCK_MONOTONIC;

/// Encode `_IOC(dir, 'E', nr, size)` for x86_64 Linux.
pub(crate) const fn ev_ioc(dir: u32, nr: u8, size: usize) -> u32 {
    ((dir & 3) << 30)
        | ((EVDEV_IOC_TYPE as u32) << 8)
        | (nr as u32)
        | (((size as u32) & 0x3fff) << 16)
}

pub(crate) const EVIOCGVERSION: u32 = ev_ioc(IOC_READ, 0x01, 4);
pub(crate) const EVIOCGID: u32 = ev_ioc(IOC_READ, 0x02, 8);
pub(crate) const EVIOCGREP: u32 = ev_ioc(IOC_READ, 0x03, 8);
pub(crate) const EVIOCSREP: u32 = ev_ioc(IOC_WRITE, 0x03, 8);
pub(crate) const EVIOCGMTSLOTS: u32 = ev_ioc(IOC_READ, 0x0a, 8);
pub(crate) const EVIOCSFF: u32 = ev_ioc(IOC_WRITE, 0x80, FF_EFFECT_BYTES);
pub(crate) const EVIOCRMFF: u32 = ev_ioc(IOC_WRITE, 0x81, 4);
pub(crate) const EVIOCGEFFECTS: u32 = ev_ioc(IOC_READ, 0x84, 4);
pub(crate) const EVIOCGNAME_256: u32 = ev_ioc(IOC_READ, 0x06, 256);
pub(crate) const EVIOCGPHYS_256: u32 = ev_ioc(IOC_READ, 0x07, 256);
pub(crate) const EVIOCGUNIQ_256: u32 = ev_ioc(IOC_READ, 0x08, 256);
pub(crate) const EVIOCGPROP_32: u32 = ev_ioc(IOC_READ, 0x09, 32);
pub(crate) const EVIOCGKEY_96: u32 = ev_ioc(IOC_READ, 0x18, 96);
pub(crate) const EVIOCGLED_16: u32 = ev_ioc(IOC_READ, 0x19, 16);
pub(crate) const EVIOCGSND_16: u32 = ev_ioc(IOC_READ, 0x1a, 16);
pub(crate) const EVIOCGSW_16: u32 = ev_ioc(IOC_READ, 0x1b, 16);
pub(crate) const EVIOCGBIT_EV: u32 = ev_ioc(IOC_READ, 0x20, 4);
pub(crate) const EVIOCGBIT_KEY: u32 = ev_ioc(IOC_READ, 0x21, 96);
pub(crate) const EVIOCGBIT_REL: u32 = ev_ioc(IOC_READ, 0x22, 8);
pub(crate) const EVIOCGBIT_ABS: u32 = ev_ioc(IOC_READ, 0x23, 8);
pub(crate) const EVIOCGBIT_MSC: u32 = ev_ioc(IOC_READ, 0x24, 4);
pub(crate) const EVIOCGBIT_SW: u32 = ev_ioc(IOC_READ, 0x25, 4);
pub(crate) const EVIOCGBIT_LED: u32 = ev_ioc(IOC_READ, 0x31, 8);
pub(crate) const EVIOCGBIT_SND: u32 = ev_ioc(IOC_READ, 0x32, 4);
pub(crate) const EVIOCGABS_X: u32 = ev_ioc(IOC_READ, 0x40, 24);
pub(crate) const EVIOCSABS_X: u32 = ev_ioc(IOC_WRITE, 0xc0, 24);
pub(crate) const EVIOCGRAB: u32 = ev_ioc(IOC_WRITE, 0x90, 4);
/// Linux has no separate ungrab request: `EVIOCGRAB` with a zero argument.
pub(crate) const EVIOCUNGRAB: u32 = EVIOCGRAB;
pub(crate) const EVIOCSCLOCKID: u32 = ev_ioc(IOC_WRITE, 0xa0, 4);

/// Byte-oriented user copy abstraction.
pub(super) trait UserCopy {
    fn copy_in(&mut self, ptr: u64, out: &mut [u8]) -> Result<(), Errno>;
    fn copy_out(&mut self, ptr: u64, data: &[u8]) -> Result<(), Errno>;
}

/// Production user-copy backend backed by syscall validators.
pub(super) struct KernelUser;

impl UserCopy for KernelUser {
    fn copy_in(&mut self, ptr: u64, out: &mut [u8]) -> Result<(), Errno> {
        if out.is_empty() {
            return Ok(());
        }
        let source = user_slice(ptr, out.len()).ok_or(Errno::EFAULT)?;
        out.copy_from_slice(source);
        Ok(())
    }

    fn copy_out(&mut self, ptr: u64, data: &[u8]) -> Result<(), Errno> {
        if data.is_empty() {
            return Ok(());
        }
        let target = user_slice_mut(ptr, data.len()).ok_or(Errno::EFAULT)?;
        target.copy_from_slice(data);
        Ok(())
    }
}

fn write_i32<U: UserCopy>(user: &mut U, ptr: u64, value: i32) -> KernelResult<i64> {
    user.copy_out(ptr, &value.to_le_bytes())
        .map_err(KernelError::Abi)?;
    Ok(0)
}

fn read_i32<U: UserCopy>(user: &mut U, ptr: u64) -> KernelResult<i32> {
    let mut bytes = [0u8; 4];
    user.copy_in(ptr, &mut bytes).map_err(KernelError::Abi)?;
    Ok(i32::from_le_bytes(bytes))
}

fn encode_id(ids: VirtioInputDevIds) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0..2].copy_from_slice(&ids.bustype.to_le_bytes());
    out[2..4].copy_from_slice(&ids.vendor.to_le_bytes());
    out[4..6].copy_from_slice(&ids.product.to_le_bytes());
    out[6..8].copy_from_slice(&ids.version.to_le_bytes());
    out
}

fn encode_abs(info: InputAbsInfo) -> [u8; 24] {
    let mut out = [0u8; 24];
    let fields = [
        info.value,
        info.minimum,
        info.maximum,
        info.fuzz,
        info.flat,
        info.resolution,
    ];
    for (index, value) in fields.iter().enumerate() {
        out[index * 4..index * 4 + 4].copy_from_slice(&value.to_le_bytes());
    }
    out
}

fn decode_abs(bytes: &[u8; 24]) -> InputAbsInfo {
    let field = |index: usize| {
        i32::from_le_bytes([
            bytes[index * 4],
            bytes[index * 4 + 1],
            bytes[index * 4 + 2],
            bytes[index * 4 + 3],
        ])
    };
    InputAbsInfo {
        value: field(0),
        minimum: field(1),
        maximum: field(2),
        fuzz: field(3),
        flat: field(4),
        resolution: field(5),
    }
}

fn require_dir(dir: u32, expected: u32) -> KernelResult<()> {
    if dir != expected {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    Ok(())
}

fn copy_string<U: UserCopy>(
    source: &[u8],
    dir: u32,
    size: usize,
    arg: u64,
    user: &mut U,
) -> KernelResult<i64> {
    require_dir(dir, IOC_READ)?;
    if size == 0 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let len = size.min(STRING_IOCTL_MAX);
    let mut buffer = vec![0u8; len];
    let copy = source.len().min(len.saturating_sub(1));
    buffer[..copy].copy_from_slice(&source[..copy]);
    user.copy_out(arg, &buffer).map_err(KernelError::Abi)?;
    Ok(0)
}

fn copy_bitmap<U: UserCopy>(
    source: &[u8],
    source_len: usize,
    dir: u32,
    size: usize,
    arg: u64,
    user: &mut U,
) -> KernelResult<i64> {
    require_dir(dir, IOC_READ)?;
    if size == 0 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let max_len = source.len();
    let len = size.min(max_len);
    let mut buffer = vec![0u8; len];
    let copy = source_len.min(source.len()).min(len);
    buffer[..copy].copy_from_slice(&source[..copy]);
    user.copy_out(arg, &buffer).map_err(KernelError::Abi)?;
    Ok(0)
}

/// Dispatch one evdev ioctl against an explicit file id and clock.
pub(super) fn dispatch_with<U: UserCopy>(
    device: usize,
    file_id: u64,
    clock: &mut i32,
    request: u32,
    arg: u64,
    user: &mut U,
) -> KernelResult<i64> {
    let ioc_type = ((request >> 8) & 0xff) as u8;
    if ioc_type != EVDEV_IOC_TYPE {
        return Err(KernelError::Abi(Errno::ENOTTY));
    }
    // Keep key/LED/switch/ABS state current before reporting it.
    let _ = super::poll();
    let dir = (request >> 30) & 3;
    let nr = (request & 0xff) as u8;
    let size = ((request >> 16) & 0x3fff) as usize;

    match nr {
        0x01 => {
            require_dir(dir, IOC_READ)?;
            if size != 4 {
                return Err(KernelError::Abi(Errno::EINVAL));
            }
            write_i32(user, arg, EV_VERSION)
        }
        0x02 => {
            require_dir(dir, IOC_READ)?;
            if size != 8 {
                return Err(KernelError::Abi(Errno::EINVAL));
            }
            let ids = with_input(device, |input| input.info.ids)?;
            user.copy_out(arg, &encode_id(ids))
                .map_err(KernelError::Abi)?;
            Ok(0)
        }
        0x03 if dir == IOC_READ => {
            if size != 8 {
                return Err(KernelError::Abi(Errno::EINVAL));
            }
            let (delay, period) = with_input(device, |input| {
                (input.state.repeat_delay_ms, input.state.repeat_period_ms)
            })?;
            let mut bytes = [0u8; 8];
            bytes[..4].copy_from_slice(&delay.to_le_bytes());
            bytes[4..8].copy_from_slice(&period.to_le_bytes());
            user.copy_out(arg, &bytes).map_err(KernelError::Abi)?;
            Ok(0)
        }
        0x03 if dir == IOC_WRITE => {
            if size != 8 {
                return Err(KernelError::Abi(Errno::EINVAL));
            }
            let mut bytes = [0u8; 8];
            user.copy_in(arg, &mut bytes).map_err(KernelError::Abi)?;
            let delay = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            let period = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
            if period == 0 {
                return Err(KernelError::Abi(Errno::EINVAL));
            }
            let mut guard = super::INPUTS.lock();
            let input = guard
                .get_mut(device)
                .ok_or(KernelError::Abi(Errno::ENODEV))?;
            input.state.repeat_delay_ms = delay;
            input.state.repeat_period_ms = period;
            Ok(0)
        }
        0x0a => {
            require_dir(dir, IOC_READ)?;
            if size < 8 || !size.is_multiple_of(4) {
                return Err(KernelError::Abi(Errno::EINVAL));
            }
            let code_raw = read_i32(user, arg)?;
            let Ok(code) = u16::try_from(code_raw) else {
                return Err(KernelError::Abi(Errno::EINVAL));
            };
            if !is_mt_code(code) {
                return Err(KernelError::Abi(Errno::EINVAL));
            }
            let slots = size / 4 - 1;
            let values = with_input(device, |input| {
                let mut values = vec![0i32; slots];
                for (slot, value) in values.iter_mut().enumerate() {
                    *value = mt_slot_value(&input.state, code, slot);
                }
                values
            })?;
            let mut bytes = vec![0u8; size];
            bytes[..4].copy_from_slice(&code_raw.to_le_bytes());
            for (slot, value) in values.iter().enumerate().take(MT_SLOTS.min(slots)) {
                let offset = 4 + slot * 4;
                bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            }
            user.copy_out(arg, &bytes).map_err(KernelError::Abi)?;
            Ok(0)
        }
        0x80 => {
            require_dir(dir, IOC_WRITE)?;
            if size != FF_EFFECT_BYTES {
                return Err(KernelError::Abi(Errno::EINVAL));
            }
            let mut bytes = [0u8; FF_EFFECT_BYTES];
            user.copy_in(arg, &mut bytes).map_err(KernelError::Abi)?;
            let id = i16::from_le_bytes([bytes[2], bytes[3]]);
            let mut guard = super::INPUTS.lock();
            let input = guard
                .get_mut(device)
                .ok_or(KernelError::Abi(Errno::ENODEV))?;
            if !input.info.supports_ev(EV_FF) {
                return Err(KernelError::Abi(Errno::EINVAL));
            }
            let slot = if id < 0 {
                input
                    .state
                    .ff_used
                    .iter()
                    .position(|used| !*used)
                    .ok_or(KernelError::Abi(Errno::ENOSPC))?
            } else {
                usize::try_from(id).map_err(|_| KernelError::Abi(Errno::EINVAL))?
            };
            if slot >= FF_MAX_EFFECTS {
                return Err(KernelError::Abi(Errno::EINVAL));
            }
            let assigned = i16::try_from(slot).map_err(|_| KernelError::Abi(Errno::EINVAL))?;
            bytes[2..4].copy_from_slice(&assigned.to_le_bytes());
            input.state.ff_effects[slot] = bytes;
            input.state.ff_used[slot] = true;
            drop(guard);
            user.copy_out(arg, &bytes).map_err(KernelError::Abi)?;
            Ok(0)
        }
        0x81 => {
            require_dir(dir, IOC_WRITE)?;
            if size != 4 {
                return Err(KernelError::Abi(Errno::EINVAL));
            }
            let id = read_i32(user, arg)?;
            let mut guard = super::INPUTS.lock();
            let input = guard
                .get_mut(device)
                .ok_or(KernelError::Abi(Errno::ENODEV))?;
            if id >= 0
                && let Ok(slot) = usize::try_from(id)
                && slot < FF_MAX_EFFECTS
            {
                input.state.ff_used[slot] = false;
            }
            Ok(0)
        }
        0x84 => {
            require_dir(dir, IOC_READ)?;
            if size != 4 {
                return Err(KernelError::Abi(Errno::EINVAL));
            }
            let count = with_input(device, |input| {
                if input.info.supports_ev(EV_FF) {
                    FF_MAX_EFFECTS as i32
                } else {
                    0
                }
            })?;
            write_i32(user, arg, count)
        }
        0x06 => {
            let (source, len) = with_input(device, |input| {
                let mut copy = [0u8; 128];
                let len = input.info.name_len.min(copy.len());
                copy[..len].copy_from_slice(&input.info.name[..len]);
                (copy, len)
            })?;
            copy_string(&source[..len], dir, size, arg, user)
        }
        0x07 => {
            let (source, len) = with_input(device, |input| {
                let mut copy = [0u8; 64];
                let len = input.info.phys_len.min(copy.len());
                copy[..len].copy_from_slice(&input.info.phys[..len]);
                (copy, len)
            })?;
            copy_string(&source[..len], dir, size, arg, user)
        }
        0x08 => {
            let (source, len) = with_input(device, |input| {
                let mut copy = [0u8; 64];
                let len = input.info.uniq_len.min(copy.len());
                copy[..len].copy_from_slice(&input.info.uniq[..len]);
                (copy, len)
            })?;
            copy_string(&source[..len], dir, size, arg, user)
        }
        0x09 => {
            let (source, len) = with_input(device, |input| {
                (input.info.prop_bits, input.info.prop_bits_len)
            })?;
            copy_bitmap(&source, len, dir, size, arg, user)
        }
        0x18 => {
            let (source, len) = with_input(device, |input| (input.state.key, KEY_BITS_BYTES))?;
            copy_bitmap(&source, len, dir, size, arg, user)
        }
        0x19 => {
            let (source, len) = with_input(device, |input| (input.state.led, LED_BITS_BYTES))?;
            copy_bitmap(&source, len, dir, size, arg, user)
        }
        0x1a => {
            let (source, len) = with_input(device, |input| (input.state.snd, SND_BITS_BYTES))?;
            copy_bitmap(&source, len, dir, size, arg, user)
        }
        0x1b => {
            let (source, len) = with_input(device, |input| (input.state.sw, SW_BITS_BYTES))?;
            copy_bitmap(&source, len, dir, size, arg, user)
        }
        0x20..=0x3f => {
            let event_type = u16::from(nr - 0x20);
            require_dir(dir, IOC_READ)?;
            if !valid_event_type(event_type) {
                return Err(KernelError::Abi(Errno::EINVAL));
            }
            let (source, len) = with_input(device, |input| {
                match bitmap_for_type(&input.info, event_type) {
                    Some((bits, len)) => {
                        let mut copy = [0u8; KEY_BITS_BYTES];
                        let copy_len = len.min(bits.len()).min(copy.len());
                        copy[..copy_len].copy_from_slice(&bits[..copy_len]);
                        (copy, copy_len)
                    }
                    // libevdev probes every event type through EV_MAX; types
                    // without a bitmap must report zero bits, not EINVAL.
                    None => ([0u8; KEY_BITS_BYTES], KEY_BITS_BYTES),
                }
            })?;
            copy_bitmap(&source[..len], len, dir, size, arg, user)
        }
        0x40..=0x7f => {
            let axis = usize::from(nr - 0x40);
            require_dir(dir, IOC_READ)?;
            if size != 24 {
                return Err(KernelError::Abi(Errno::EINVAL));
            }
            let info = with_input(device, |input| {
                if input.info.supports_abs(axis) {
                    Ok(input.info.abs_info[axis])
                } else {
                    Err(KernelError::Abi(Errno::EINVAL))
                }
            })??;
            user.copy_out(arg, &encode_abs(info))
                .map_err(KernelError::Abi)?;
            Ok(0)
        }
        0x90 => {
            require_dir(dir, IOC_WRITE)?;
            if size != 4 {
                return Err(KernelError::Abi(Errno::EINVAL));
            }
            let mut guard = super::INPUTS.lock();
            let input = guard
                .get_mut(device)
                .ok_or(KernelError::Abi(Errno::ENODEV))?;
            if arg != 0 {
                if input.grab.is_some() {
                    return Err(KernelError::Abi(Errno::EBUSY));
                }
                input.grab = Some(file_id);
            } else {
                match input.grab {
                    Some(owner) if owner == file_id => input.grab = None,
                    _ => return Err(KernelError::Abi(Errno::EINVAL)),
                }
            }
            Ok(0)
        }
        0xa0 => {
            require_dir(dir, IOC_WRITE)?;
            if size != 4 {
                return Err(KernelError::Abi(Errno::EINVAL));
            }
            let requested = read_i32(user, arg)?;
            if requested != CLOCK_REALTIME && requested != CLOCK_MONOTONIC {
                return Err(KernelError::Abi(Errno::EINVAL));
            }
            *clock = requested;
            Ok(0)
        }
        0xc0..=0xff => {
            let axis = usize::from(nr - 0xc0);
            require_dir(dir, IOC_WRITE)?;
            if size != 24 || axis >= ABS_CNT {
                return Err(KernelError::Abi(Errno::EINVAL));
            }
            let mut bytes = [0u8; 24];
            user.copy_in(arg, &mut bytes).map_err(KernelError::Abi)?;
            let mut incoming = decode_abs(&bytes);
            let mut guard = super::INPUTS.lock();
            let input = guard
                .get_mut(device)
                .ok_or(KernelError::Abi(Errno::ENODEV))?;
            if !input.info.supports_abs(axis) {
                return Err(KernelError::Abi(Errno::EINVAL));
            }
            incoming.value = input.info.abs_info[axis].value;
            input.info.abs_info[axis] = incoming;
            Ok(0)
        }
        _ => Err(KernelError::Abi(Errno::ENOTTY)),
    }
}

/// Run `f` with the installed input state of `device` immutably.
fn with_input<R>(device: usize, f: impl FnOnce(&super::Input) -> R) -> KernelResult<R> {
    let guard = super::INPUTS.lock();
    let input = guard.get(device).ok_or(KernelError::Abi(Errno::ENODEV))?;
    Ok(f(input))
}

/// Production dispatch with the syscall user-copy backend.
pub(super) fn dispatch(
    device: usize,
    file_id: u64,
    clock: &mut i32,
    request: u32,
    arg: u64,
) -> KernelResult<i64> {
    let mut user = KernelUser;
    dispatch_with(device, file_id, clock, request, arg, &mut user)
}

/// Helper used by tests to decode an absolute info record.
#[cfg(test)]
pub(crate) fn decode_abs_for_test(bytes: &[u8; 24]) -> InputAbsInfo {
    decode_abs(bytes)
}

/// Helper used by tests to encode an absolute info record.
#[cfg(test)]
pub(crate) fn encode_abs_for_test(info: InputAbsInfo) -> [u8; 24] {
    encode_abs(info)
}
