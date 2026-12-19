//! evdev metadata, bitmaps and per-device state.
//!
//! The structs and limits follow the x86_64 Linux evdev uAPI: word-rounded
//! bitmaps (8 bytes for everything except `EV_KEY`, which uses 96 bytes for
//! `KEY_MAX = 0x2ff`), `struct input_absinfo` (24 bytes) for absolute axes and
//! a default driver version of `0x00010001`.

use kernel_drivers::virtio_input::{VirtioInputDevIds, VirtioInputEvent};

use kernel_gfx::input::InputEvent;

/// Size of one Linux `input_event` on x86_64.
pub(crate) const INPUT_EVENT_BYTES: usize = 24;
/// `EV_VERSION` reported by `EVIOCGVERSION`.
pub(crate) const EV_VERSION: i32 = 0x0001_0001;
/// `EV_SYN`, `EV_KEY`, `EV_REL`, `EV_ABS`, `EV_MSC`, `EV_SW`, `EV_LED`, `EV_SND`.
pub(crate) const EV_SYN: u16 = 0x00;
pub(crate) const EV_KEY: u16 = 0x01;
pub(crate) const EV_REL: u16 = 0x02;
pub(crate) const EV_ABS: u16 = 0x03;
pub(crate) const EV_MSC: u16 = 0x04;
pub(crate) const EV_SW: u16 = 0x05;
pub(crate) const EV_LED: u16 = 0x11;
pub(crate) const EV_SND: u16 = 0x12;
/// `KEY_MAX` (`0x2ff`).
pub(crate) const KEY_MAX: u16 = 0x2ff;
/// `ABS_MAX` (`0x3f`).
pub(crate) const ABS_MAX: u16 = 0x3f;
/// Number of absolute axes tracked in [`InputInfo`].
pub(crate) const ABS_CNT: usize = ABS_MAX as usize + 1;
/// `LED_MAX`.
pub(crate) const LED_MAX: u16 = 0x0f;
/// `SW_MAX`.
pub(crate) const SW_MAX: u16 = 0x11;
/// `SND_MAX`.
pub(crate) const SND_MAX: u16 = 0x07;
/// `EV_MAX`.
pub(crate) const EV_MAX: u16 = 0x1f;

/// `EV_BITS` bitmap bytes (word-rounded on x86_64).
pub(crate) const EV_BITS_BYTES: usize = 8;
/// `KEY_BITS` bitmap bytes (`BITS_TO_LONGS(0x2ff) * 8`).
pub(crate) const KEY_BITS_BYTES: usize = 96;
/// `REL_BITS` bitmap bytes (word-rounded).
pub(crate) const REL_BITS_BYTES: usize = 8;
/// `ABS_BITS` bitmap bytes.
pub(crate) const ABS_BITS_BYTES: usize = 8;
/// `MSC_BITS` bitmap bytes.
pub(crate) const MSC_BITS_BYTES: usize = 8;
/// `SW_BITS` bitmap bytes.
pub(crate) const SW_BITS_BYTES: usize = 8;
/// `LED_BITS` bitmap bytes.
pub(crate) const LED_BITS_BYTES: usize = 8;
/// `SND_BITS` bitmap bytes.
pub(crate) const SND_BITS_BYTES: usize = 8;
/// `INPUT_PROP_BITS` bitmap bytes.
pub(crate) const PROP_BITS_BYTES: usize = 8;
/// Maximum string payload accepted from configuration.
pub(crate) const MAX_NAME_BYTES: usize = 128;
/// Maximum physical-location string bytes.
pub(crate) const MAX_PHYS_BYTES: usize = 64;
/// Maximum unique-id string bytes.
pub(crate) const MAX_UNIQ_BYTES: usize = 64;
/// Maximum user buffer processed for string ioctls.
pub(crate) const STRING_IOCTL_MAX: usize = 256;
/// First keyboard key code (`KEY_ESC`); standard keys live below `0x100`.
const KEY_ESC: u16 = 0x01;
/// Last standard keyboard key considered for classification (`KEY_MAX` of the
/// classic PC keyboard range).
const KEY_LAST: u16 = 0x7f;
/// `BTN_LEFT`/`BTN_MOUSE`, the primary pointer button.
const BTN_LEFT: u16 = 0x110;
/// `BTN_TOUCH`, present on tablets and touchpads.
const BTN_TOUCH: u16 = 0x14a;
/// `REL_X`.
const REL_X: u16 = 0x00;
/// `REL_Y`.
const REL_Y: u16 = 0x01;
/// `ABS_X`.
const ABS_X: u16 = 0x00;
/// `ABS_Y`.
const ABS_Y: u16 = 0x01;

/// Coarse evdev class used to pick the primary keyboard and pointer nodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InputClass {
    Keyboard,
    Pointer,
    Other,
}

/// Linux `struct input_absinfo` (24 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct InputAbsInfo {
    pub(crate) value: i32,
    pub(crate) minimum: i32,
    pub(crate) maximum: i32,
    pub(crate) fuzz: i32,
    pub(crate) flat: i32,
    pub(crate) resolution: i32,
}

impl InputAbsInfo {
    pub(crate) const ZERO: Self = Self {
        value: 0,
        minimum: 0,
        maximum: 0,
        fuzz: 0,
        flat: 0,
        resolution: 0,
    };
}

/// Validated device metadata read from the backend.
pub(crate) struct InputInfo {
    pub(crate) name: [u8; MAX_NAME_BYTES],
    pub(crate) name_len: usize,
    pub(crate) phys: [u8; MAX_PHYS_BYTES],
    pub(crate) phys_len: usize,
    pub(crate) uniq: [u8; MAX_UNIQ_BYTES],
    pub(crate) uniq_len: usize,
    pub(crate) ev_bits: [u8; EV_BITS_BYTES],
    pub(crate) ev_bits_len: usize,
    pub(crate) prop_bits: [u8; PROP_BITS_BYTES],
    pub(crate) prop_bits_len: usize,
    pub(crate) key_bits: [u8; KEY_BITS_BYTES],
    pub(crate) key_bits_len: usize,
    pub(crate) rel_bits: [u8; REL_BITS_BYTES],
    pub(crate) rel_bits_len: usize,
    pub(crate) abs_bits: [u8; ABS_BITS_BYTES],
    pub(crate) abs_bits_len: usize,
    pub(crate) msc_bits: [u8; MSC_BITS_BYTES],
    pub(crate) msc_bits_len: usize,
    pub(crate) sw_bits: [u8; SW_BITS_BYTES],
    pub(crate) sw_bits_len: usize,
    pub(crate) led_bits: [u8; LED_BITS_BYTES],
    pub(crate) led_bits_len: usize,
    pub(crate) snd_bits: [u8; SND_BITS_BYTES],
    pub(crate) snd_bits_len: usize,
    pub(crate) abs_info: [InputAbsInfo; ABS_CNT],
    pub(crate) ids: VirtioInputDevIds,
}

impl InputInfo {
    pub(crate) fn new() -> Self {
        Self {
            name: [0; MAX_NAME_BYTES],
            name_len: 0,
            phys: [0; MAX_PHYS_BYTES],
            phys_len: 0,
            uniq: [0; MAX_UNIQ_BYTES],
            uniq_len: 0,
            ev_bits: [0; EV_BITS_BYTES],
            ev_bits_len: 0,
            prop_bits: [0; PROP_BITS_BYTES],
            prop_bits_len: 0,
            key_bits: [0; KEY_BITS_BYTES],
            key_bits_len: 0,
            rel_bits: [0; REL_BITS_BYTES],
            rel_bits_len: 0,
            abs_bits: [0; ABS_BITS_BYTES],
            abs_bits_len: 0,
            msc_bits: [0; MSC_BITS_BYTES],
            msc_bits_len: 0,
            sw_bits: [0; SW_BITS_BYTES],
            sw_bits_len: 0,
            led_bits: [0; LED_BITS_BYTES],
            led_bits_len: 0,
            snd_bits: [0; SND_BITS_BYTES],
            snd_bits_len: 0,
            abs_info: [InputAbsInfo::ZERO; ABS_CNT],
            ids: VirtioInputDevIds::default(),
        }
    }

    pub(crate) fn set_name(&mut self, source: &[u8]) {
        let copy = source.len().min(MAX_NAME_BYTES - 1);
        self.name[..copy].copy_from_slice(&source[..copy]);
        self.name_len = copy;
    }

    pub(crate) fn set_phys(&mut self, source: &[u8]) {
        let copy = source.len().min(MAX_PHYS_BYTES - 1);
        self.phys[..copy].copy_from_slice(&source[..copy]);
        self.phys_len = copy;
    }

    pub(crate) fn set_uniq(&mut self, source: &[u8]) {
        let copy = source.len().min(MAX_UNIQ_BYTES - 1);
        self.uniq[..copy].copy_from_slice(&source[..copy]);
        self.uniq_len = copy;
    }

    /// Whether absolute axis `axis` is advertised in `ABS_BITS`.
    pub(crate) fn supports_abs(&self, axis: usize) -> bool {
        if axis >= ABS_CNT {
            return false;
        }
        self.abs_bits
            .get(axis / 8)
            .is_some_and(|byte| byte & (1 << (axis % 8)) != 0)
    }

    /// Whether event type `event_type` is advertised in `EV_BITS`.
    pub(crate) fn supports_ev(&self, event_type: u16) -> bool {
        let index = usize::from(event_type / 8);
        self.ev_bits
            .get(index)
            .is_some_and(|byte| byte & (1 << (event_type % 8)) != 0)
    }

    /// Whether key/button code `code` is advertised in `KEY_BITS`.
    pub(crate) fn supports_key(&self, code: u16) -> bool {
        let index = usize::from(code / 8);
        self.key_bits
            .get(index)
            .is_some_and(|byte| byte & (1 << (code % 8)) != 0)
    }

    /// Whether relative axis `code` is advertised in `REL_BITS`.
    pub(crate) fn supports_rel(&self, code: u16) -> bool {
        let index = usize::from(code / 8);
        self.rel_bits
            .get(index)
            .is_some_and(|byte| byte & (1 << (code % 8)) != 0)
    }

    /// Whether this device exposes standard keyboard keys.
    pub(crate) fn has_keyboard_keys(&self) -> bool {
        self.supports_ev(EV_KEY) && (KEY_ESC..=KEY_LAST).any(|code| self.supports_key(code))
    }

    /// Whether this device exposes pointer axes or buttons.
    pub(crate) fn is_pointer(&self) -> bool {
        let buttons = self.supports_ev(EV_KEY)
            && (self.supports_key(BTN_LEFT) || self.supports_key(BTN_TOUCH));
        let axes = (self.supports_ev(EV_REL)
            && (self.supports_rel(REL_X) || self.supports_rel(REL_Y)))
            || (self.supports_ev(EV_ABS)
                && (self.supports_abs(usize::from(ABS_X))
                    || self.supports_abs(usize::from(ABS_Y))));
        buttons || axes
    }

    /// Classify the device from its evdev capability bitmaps.
    pub(crate) fn classify(&self) -> InputClass {
        if self.has_keyboard_keys() {
            InputClass::Keyboard
        } else if self.is_pointer() {
            InputClass::Pointer
        } else {
            InputClass::Other
        }
    }

    /// Rebuild the `EV_BITS` type bitmap from the per-type bitmaps.
    pub(crate) fn rebuild_ev_bits(&mut self) {
        self.ev_bits = [0; EV_BITS_BYTES];
        set_bit(&mut self.ev_bits, EV_SYN);
        if self.key_bits.iter().any(|byte| *byte != 0) {
            set_bit(&mut self.ev_bits, EV_KEY);
        }
        if self.rel_bits.iter().any(|byte| *byte != 0) {
            set_bit(&mut self.ev_bits, EV_REL);
        }
        if self.abs_bits.iter().any(|byte| *byte != 0) {
            set_bit(&mut self.ev_bits, EV_ABS);
        }
        if self.msc_bits.iter().any(|byte| *byte != 0) {
            set_bit(&mut self.ev_bits, EV_MSC);
        }
        if self.sw_bits.iter().any(|byte| *byte != 0) {
            set_bit(&mut self.ev_bits, EV_SW);
        }
        if self.led_bits.iter().any(|byte| *byte != 0) {
            set_bit(&mut self.ev_bits, EV_LED);
        }
        if self.snd_bits.iter().any(|byte| *byte != 0) {
            set_bit(&mut self.ev_bits, EV_SND);
        }
        self.ev_bits_len = EV_BITS_BYTES;
    }
}

/// Set bit `bit` in a little-endian bitmap.
pub(crate) fn set_bit(bitmap: &mut [u8], bit: u16) {
    let index = usize::from(bit / 8);
    if let Some(byte) = bitmap.get_mut(index) {
        *byte |= 1 << (bit % 8);
    }
}

/// Live evdev state bitmaps reported by `EVIOCGKEY`/`EVIOCGLED`/`EVIOCGSW`.
pub(crate) struct EvdevState {
    pub(crate) key: [u8; KEY_BITS_BYTES],
    pub(crate) led: [u8; LED_BITS_BYTES],
    pub(crate) sw: [u8; SW_BITS_BYTES],
    pub(crate) snd: [u8; SND_BITS_BYTES],
    pub(crate) dropped: u64,
}

impl EvdevState {
    pub(crate) const fn new() -> Self {
        Self {
            key: [0; KEY_BITS_BYTES],
            led: [0; LED_BITS_BYTES],
            sw: [0; SW_BITS_BYTES],
            snd: [0; SND_BITS_BYTES],
            dropped: 0,
        }
    }
}

fn set_state_bit(bitmap: &mut [u8], code: u16, pressed: bool) {
    let index = usize::from(code / 8);
    if let Some(byte) = bitmap.get_mut(index) {
        let mask = 1 << (code % 8);
        if pressed {
            *byte |= mask;
        } else {
            *byte &= !mask;
        }
    }
}

/// Fold one device event into the reported key/LED/switch/ABS state.
pub(crate) fn observe_event(
    event: &VirtioInputEvent,
    state: &mut EvdevState,
    abs_info: &mut [InputAbsInfo; ABS_CNT],
) {
    match event.type_ {
        EV_KEY => {
            if event.code <= KEY_MAX {
                set_state_bit(&mut state.key, event.code, event.value != 0);
            }
        }
        EV_LED => {
            if event.code <= LED_MAX {
                set_state_bit(&mut state.led, event.code, event.value != 0);
            }
        }
        EV_SW => {
            if event.code <= SW_MAX {
                set_state_bit(&mut state.sw, event.code, event.value != 0);
            }
        }
        EV_SND => {
            if event.code <= SND_MAX {
                set_state_bit(&mut state.snd, event.code, event.value != 0);
            }
        }
        EV_ABS => {
            if (event.code <= ABS_MAX)
                && let Some(info) = abs_info.get_mut(usize::from(event.code))
            {
                info.value = event.value;
            }
        }
        _ => {}
    }
}

/// Update state from an already-queued `InputEvent`.
#[cfg(test)]
pub(crate) fn observe_input_event(
    event: &InputEvent,
    state: &mut EvdevState,
    abs_info: &mut [InputAbsInfo; ABS_CNT],
) {
    let wire = VirtioInputEvent {
        type_: event.type_,
        code: event.code,
        value: event.value,
    };
    observe_event(&wire, state, abs_info);
}

/// Per-event-type default bitmap lookup used by `EVIOCGBIT`.
pub(crate) fn bitmap_for_type(info: &InputInfo, event_type: u16) -> Option<(&[u8], usize)> {
    match event_type {
        EV_SYN => Some((&info.ev_bits, EV_BITS_BYTES)),
        EV_KEY => Some((&info.key_bits, KEY_BITS_BYTES.min(info.key_bits.len()))),
        EV_REL => Some((&info.rel_bits, REL_BITS_BYTES)),
        EV_ABS => Some((&info.abs_bits, ABS_BITS_BYTES)),
        EV_MSC => Some((&info.msc_bits, MSC_BITS_BYTES)),
        EV_SW => Some((&info.sw_bits, SW_BITS_BYTES)),
        EV_LED => Some((&info.led_bits, LED_BITS_BYTES)),
        EV_SND => Some((&info.snd_bits, SND_BITS_BYTES)),
        _ => None,
    }
}

/// `true` when the event type is one of the standard evdev types.
pub(crate) fn valid_event_type(event_type: u16) -> bool {
    event_type <= EV_MAX
}

/// Convert a raw evdev event into the public `InputEvent` type.
pub(crate) fn public_event(event: VirtioInputEvent) -> InputEvent {
    InputEvent::raw(event.type_, event.code, event.value)
}

/// Split monotonic nanoseconds into seconds and microseconds for evdev.
pub(crate) fn split_monotonic_nanos(nanos: u64) -> (i64, i64) {
    let seconds = i64::try_from(nanos / 1_000_000_000).unwrap_or(i64::MAX);
    let micros = (nanos % 1_000_000_000) / 1_000;
    let micros = i64::try_from(micros).unwrap_or(0);
    (seconds, micros)
}
