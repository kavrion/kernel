//! Polling PS/2 (i8042) keyboard and mouse backend.
//!
//! One shared controller state demultiplexes keyboard and auxiliary bytes into
//! separate decoded event queues consumed by the keyboard and pointer evdev
//! devices. The controller is polled from [`crate::input::poll`]; no IRQ
//! handler is required.

use alloc::sync::Arc;
use alloc::vec::Vec;

use kernel_core::sync::SpinLock;
use kernel_drivers::X86PortIo;
use kernel_drivers::i8042::{I8042, Ps2EventKind, Ps2Keyboard, Ps2Mouse};
use kernel_drivers::virtio_input::VirtioInputEvent;

use super::EV_BITS_BYTES;
use super::evdev::{EV_KEY, EV_REL, InputInfo, KEY_BITS_BYTES};

/// Decoded event role of one published PS/2 device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Ps2Role {
    Keyboard,
    Mouse,
}

struct Ps2Shared {
    controller: I8042<X86PortIo>,
    keyboard: Ps2Keyboard,
    mouse: Ps2Mouse,
    mouse_ready: bool,
    keyboard_events: Vec<VirtioInputEvent>,
    mouse_events: Vec<VirtioInputEvent>,
}

impl Ps2Shared {
    fn pump(&mut self) {
        for _ in 0..64 {
            let Some((aux, byte)) = self.controller.read_output() else {
                break;
            };
            if aux {
                if self.mouse_ready
                    && let Some(report) = self.mouse.feed(byte)
                {
                    for event in self.mouse.events(report).as_slice().iter().flatten() {
                        let type_ = match event.kind {
                            Ps2EventKind::Key => EV_KEY,
                            Ps2EventKind::Rel => EV_REL,
                        };
                        if self.mouse_events.len() < 256 {
                            self.mouse_events.push(VirtioInputEvent {
                                type_,
                                code: event.code,
                                value: event.value,
                            });
                        }
                    }
                }
            } else if let Some(event) = self.keyboard.decode(byte)
                && event.kind == Ps2EventKind::Key
                && self.keyboard_events.len() < 256
            {
                self.keyboard_events.push(VirtioInputEvent {
                    type_: EV_KEY,
                    code: event.code,
                    value: event.value,
                });
            }
        }
    }
}

/// One PS/2 evdev device sharing the i8042 controller with its peer.
pub(super) struct Ps2Input {
    shared: Arc<SpinLock<Ps2Shared>>,
    role: Ps2Role,
}

impl Ps2Input {
    pub(super) fn poll(&mut self) -> Vec<VirtioInputEvent> {
        let mut shared = self.shared.lock();
        shared.pump();
        match self.role {
            Ps2Role::Keyboard => core::mem::take(&mut shared.keyboard_events),
            Ps2Role::Mouse => core::mem::take(&mut shared.mouse_events),
        }
    }
}

/// Probe the i8042 controller and build the keyboard/mouse devices.
///
/// Returns the backend metadata for each detected port. A missing controller
/// or both ports failing returns `NotFound`.
pub(super) fn probe() -> kernel_core::KernelResult<Vec<(Ps2Input, InputInfo)>> {
    let mut controller = I8042::new(X86PortIo);
    let info = controller
        .initialize()
        .map_err(kernel_core::KernelError::from)?;
    if !info.keyboard && !info.mouse {
        return Err(kernel_core::KernelError::NotFound);
    }
    let mouse_ready = if info.mouse {
        controller.enable_mouse().is_ok()
    } else {
        false
    };
    let shared = Arc::new(SpinLock::new(Ps2Shared {
        controller,
        keyboard: Ps2Keyboard::new(),
        mouse: Ps2Mouse::new(false),
        mouse_ready,
        keyboard_events: Vec::new(),
        mouse_events: Vec::new(),
    }));
    let mut devices = Vec::new();
    if info.keyboard {
        devices.push((
            Ps2Input {
                shared: Arc::clone(&shared),
                role: Ps2Role::Keyboard,
            },
            keyboard_info(),
        ));
    }
    if mouse_ready {
        devices.push((
            Ps2Input {
                shared,
                role: Ps2Role::Mouse,
            },
            mouse_info(),
        ));
    }
    Ok(devices)
}

fn key_bitmap(info: &mut InputInfo) {
    let mut keys = [0u8; KEY_BITS_BYTES];
    kernel_drivers::xhci::fill_key_bitmap(&mut keys);
    info.key_bits[..KEY_BITS_BYTES].copy_from_slice(&keys);
    info.key_bits_len = KEY_BITS_BYTES;
}

fn ids(
    bustype: u16,
    vendor: u16,
    product: u16,
    version: u16,
) -> kernel_drivers::virtio_input::VirtioInputDevIds {
    kernel_drivers::virtio_input::VirtioInputDevIds {
        bustype,
        vendor,
        product,
        version,
    }
}

fn keyboard_info() -> InputInfo {
    let mut info = InputInfo::new();
    info.set_name(b"AT Translated Set 2 keyboard");
    info.set_phys(b"isa0060/serio0/input0");
    key_bitmap(&mut info);
    info.ids = ids(0x11, 0x0001, 0x0001, 0xab83);
    info.rebuild_ev_bits();
    info.ev_bits_len = EV_BITS_BYTES;
    info
}

fn mouse_info() -> InputInfo {
    let mut info = InputInfo::new();
    info.set_name(b"PS/2 Generic Mouse");
    info.set_phys(b"isa0060/serio1/input0");
    key_bitmap(&mut info);
    for code in [0x00u16, 0x01, 0x08] {
        let index = usize::from(code / 8);
        if let Some(byte) = info.rel_bits.get_mut(index) {
            *byte |= 1 << (code % 8);
        }
    }
    info.rel_bits_len = 8;
    info.ids = ids(0x11, 0x0002, 0x0001, 0x0000);
    info.rebuild_ev_bits();
    info.ev_bits_len = EV_BITS_BYTES;
    info
}
