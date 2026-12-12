//! Virtio-input / xHCI keyboards and the `/dev/input/event0` evdev subset.
//!
//! [`init`] probes the modern virtio-pci function `1af4:1052`, programs the
//! event split queue over a contiguous DMA window, negotiates
//! `VIRTIO_F_VERSION_1`, and reads the device name, `EV_BITS` and device ids
//! from the device-configuration capability. When no virtio-input device is
//! found (or its probe fails), the xHCI boot-keyboard fallback in [`xhci`]
//! enumerates `qemu-xhci`/`usb-kbd` or a real xHCI controller and publishes the
//! same node. A device that is present is published as `/dev/input/event0`
//! (major 13, minor 64, mode `0600`); a missing or broken device leaves the
//! node absent and the boot path intact.
//!
//! The driver is polled, not interrupt driven. [`poll`] drains completed event
//! buffers into a shared [`kernel_gfx::input::EventQueue`] and is called from
//! the timer hook, the syscall-exit hook, `read` and `poll`. Each event is
//! timestamped from the monotonic LAPIC tick counter and tagged with source id
//! zero before it is queued.
//!
//! The character node implements `read`, `poll` and the minimal evdev ioctl
//! set: `EVIOCGVERSION`, `EVIOCGID`, `EVIOCGNAME(256)`, `EVIOCGBIT(0,4)` and
//! `EVIOCGBIT(EV_KEY,96)`. Reads return whole 24-byte `input_event` records;
//! the descriptor layer turns an empty blocking read into a bounded wait and a
//! non-blocking descriptor into `EAGAIN`.
//!
//! Limits: one keyboard event node only, no mouse/absolute axes, no repeat
//! timer, no LED/status queue, no `EVIOCGRAB`/`EVIOCSCLOCKID`, no multi-node
//! evdev enumeration, and no MSI-X/IRQ (polling only). The xHCI fallback adds
//! its own limits: one boot-protocol keyboard on a root port, no hubs, no
//! streams/isochronous transfers and no hot-unplug recovery.

#![cfg_attr(not(all(target_arch = "x86_64", not(test))), allow(dead_code))]

#[cfg(all(target_arch = "x86_64", not(test)))]
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};

use kernel_abi::Errno;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_drivers::virtio_input::{self, VirtioInput, VirtioInputDevIds};
use kernel_fs::char::CharDevice;
#[cfg(all(target_arch = "x86_64", not(test)))]
use kernel_fs::devfs;
use kernel_gfx::input::{EventQueue, InputEvent, PushOutcome};

mod probe;
mod queue;
mod xhci;

use queue::ModernInputQueue;

/// Linux input major.
pub(crate) const INPUT_MAJOR: u32 = 13;
/// `event0` minor.
pub(crate) const INPUT_MINOR: u32 = 64;

/// Size of one Linux `input_event` on x86_64.
pub(crate) const INPUT_EVENT_BYTES: usize = 24;
/// `EV_VERSION` reported by `EVIOCGVERSION`.
const EV_VERSION: i32 = 0x0001_0001;
/// `EVIOCGVERSION`: _IOR('E', 0x01, int).
const EVIOCGVERSION: u32 = 0x8004_4501;
/// `EVIOCGID`: _IOR('E', 0x02, struct input_id).
const EVIOCGID: u32 = 0x8008_4502;
/// `EVIOCGNAME(256)`: _IOC(_IOC_READ, 'E', 0x06, 256).
const EVIOCGNAME_256: u32 = 0x8100_4506;
/// `EVIOCGBIT(EV_SYN, 4)`: event-type bitmap.
const EVIOCGBIT_EV: u32 = 0x8004_4520;
/// `EVIOCGBIT(EV_KEY, 96)`: key bitmap (`KEY_MAX` = 0x2ff).
const EVIOCGBIT_KEY: u32 = 0x8060_4521;

/// Bytes accepted from `VIRTIO_INPUT_CFG_ID_NAME`.
const MAX_NAME_BYTES: usize = 128;
/// Bytes in the `EV_BITS(EV_SYN)` bitmap.
const EV_BITS_BYTES: usize = 4;
/// Bytes in the `EV_BITS(EV_KEY)` bitmap.
const KEY_BITS_BYTES: usize = 96;
/// Size of the user `EVIOCGNAME` buffer in the supported request.
const NAME_IOCTL_BYTES: usize = 256;

/// POLLIN readiness bit used by the event node.
const POLLIN: i16 = 0x0001;

/// Source id stored in every queued [`kernel_gfx::input::EventRecord`].
const INPUT_WHO: u32 = 0;

/// Installed device, if any. The node is published only when this is `Some`.
static INPUT: SpinLock<Option<Input>> = SpinLock::new(None);
/// Fast path for the timer/syscall hooks when no device was found.
static PRESENT: AtomicBool = AtomicBool::new(false);

/// Validated metadata read from the virtio-input device configuration.
struct InputInfo {
    name: [u8; MAX_NAME_BYTES],
    name_len: usize,
    ev_bits: [u8; MAX_NAME_BYTES],
    ev_bits_len: usize,
    key_bits: [u8; MAX_NAME_BYTES],
    key_bits_len: usize,
    ids: VirtioInputDevIds,
}

impl InputInfo {
    fn new() -> Self {
        Self {
            name: [0; MAX_NAME_BYTES],
            name_len: 0,
            ev_bits: [0; MAX_NAME_BYTES],
            ev_bits_len: 0,
            key_bits: [0; MAX_NAME_BYTES],
            key_bits_len: 0,
            ids: VirtioInputDevIds::default(),
        }
    }
}

/// One probed virtio-input device plus its event ring.
struct InputDevice {
    virtio: VirtioInput,
    ring: ModernInputQueue,
}

/// Installed input backend. virtio-input always wins when present; xHCI is the
/// fallback used when no virtio keyboard is published.
enum Backend {
    Virtio(InputDevice),
    Xhci(xhci::XhciInput),
}

/// Global input state: the optional backend and the kernel-gfx queue.
struct Input {
    backend: Option<Backend>,
    queue: EventQueue,
    info: InputInfo,
}

impl Input {
    fn new(backend: Backend, info: InputInfo) -> Self {
        Self {
            backend: Some(backend),
            queue: EventQueue::with_who(INPUT_WHO),
            info,
        }
    }

    /// Drain every completed device buffer into the shared queue.
    ///
    /// Returns `true` when at least one evdev event was queued. Transport
    /// errors are swallowed after flushing the recycled descriptors: the next
    /// timer tick retries, and a permanently broken device simply stops
    /// producing events instead of spamming the console.
    fn drain(&mut self) -> bool {
        let Input {
            backend,
            queue,
            info: _,
        } = self;
        let Some(backend) = backend.as_mut() else {
            return false;
        };
        let (sec, usec) = split_ticks(kernel_core::arch::x86_64::timer::ticks());
        queue.set_now(sec, usec);
        match backend {
            Backend::Virtio(device) => {
                let mut sink = QueueSink { queue };
                let InputDevice { virtio, ring } = device;
                let queued = match virtio.poll_events(ring, &mut sink) {
                    Ok(report) => report.events != 0,
                    Err(_) => false,
                };
                let _ = ring.flush();
                queued
            }
            Backend::Xhci(device) => {
                let mut sink = XhciQueueSink { queue };
                match device.poll(&mut sink) {
                    Ok(report) => report.events != 0,
                    Err(_) => false,
                }
            }
        }
    }
}

/// [`xhci::HostEventSink`] adapter feeding the shared queue.
struct XhciQueueSink<'a> {
    queue: &'a mut EventQueue,
}

impl kernel_drivers::xhci::HostEventSink for XhciQueueSink<'_> {
    fn push_event(&mut self, type_: u16, code: u16, value: i32) -> bool {
        let input = InputEvent::raw(type_, code, value);
        matches!(self.queue.push_now(input), PushOutcome::Queued)
    }
}

/// [`virtio_input::EventSink`] adapter feeding the shared queue.
struct QueueSink<'a> {
    queue: &'a mut EventQueue,
}

impl virtio_input::EventSink for QueueSink<'_> {
    fn push_event(&mut self, event: virtio_input::VirtioInputEvent) -> bool {
        let input = InputEvent::raw(event.type_, event.code, event.value);
        matches!(self.queue.push_now(input), PushOutcome::Queued)
    }
}

/// Probe and publish `/dev/input/event0` when a device is present.
///
/// virtio-input is probed first and keeps its node when present; otherwise the
/// xHCI boot-keyboard fallback is probed. The logs are
/// `kernel: virtio-input name=<name>` or `kernel: virtio-input none|error`,
/// followed by `kernel: xhci ...`/`kernel: xhci none|error` only when the
/// fallback runs. A missing device is `NotFound` and never stops the boot path.
pub(crate) fn init() -> KernelResult<()> {
    #[cfg(all(target_arch = "x86_64", not(test)))]
    {
        use kernel_core::console::Console;

        if PRESENT.load(Ordering::Acquire) {
            return Err(KernelError::AlreadyExists);
        }
        match probe::probe() {
            Ok((device, info)) => install(Backend::Virtio(device), info),
            Err(virtio_error) => {
                if virtio_error == KernelError::NotFound {
                    crate::console::EARLY_CONSOLE.write_str("kernel: virtio-input none\n");
                } else {
                    crate::console::EARLY_CONSOLE.write_str("kernel: virtio-input error\n");
                }
                init_xhci()
            }
        }
    }
    #[cfg(not(all(target_arch = "x86_64", not(test))))]
    {
        Err(KernelError::NotSupported)
    }
}

/// Publish the xHCI backend after the virtio-input probe did not publish one.
#[cfg(all(target_arch = "x86_64", not(test)))]
fn init_xhci() -> KernelResult<()> {
    use kernel_core::console::Console;

    let probe = match xhci::probe() {
        Ok(probe) => probe,
        Err(KernelError::NotFound) => {
            crate::console::EARLY_CONSOLE.write_str("kernel: xhci none\n");
            return Err(KernelError::NotFound);
        }
        Err(error) => {
            crate::console::EARLY_CONSOLE.write_str("kernel: xhci error\n");
            return Err(error);
        }
    };
    xhci::log_probe(&probe);
    let info = probe.info;
    let device = xhci::XhciInput::new(probe.controller);
    install(Backend::Xhci(device), info)?;
    crate::console::EARLY_CONSOLE.write_str("kernel: xhci ready\n");
    Ok(())
}

/// Install an evdev backend and register `/dev/input/event0`.
#[cfg(all(target_arch = "x86_64", not(test)))]
fn install(backend: Backend, info: InputInfo) -> KernelResult<()> {
    use kernel_core::console::Console;

    if let Backend::Virtio(_) = backend {
        let console = &crate::console::EARLY_CONSOLE;
        console.write_str("kernel: virtio-input name=");
        let name = core::str::from_utf8(&info.name[..info.name_len]).unwrap_or("?");
        console.write_str(name);
        console.write_str("\n");
    }
    *INPUT.lock() = Some(Input::new(backend, info));
    PRESENT.store(true, Ordering::Release);
    let node: Arc<dyn CharDevice> = Arc::new(InputNode);
    if let Err(error) = devfs::register_char_device("input/event0", INPUT_MAJOR, INPUT_MINOR, node)
    {
        *INPUT.lock() = None;
        PRESENT.store(false, Ordering::Release);
        return Err(error);
    }
    Ok(())
}

/// Drain the device and wake `poll`/`epoll` waiters when events arrived.
///
/// Called from the timer hook and the syscall-exit hook. The fast atomic check
/// keeps the no-device path to a single load.
pub(crate) fn poll() -> bool {
    if !PRESENT.load(Ordering::Acquire) {
        return false;
    }
    let drained = {
        let mut guard = INPUT.lock();
        match guard.as_mut() {
            Some(input) => input.drain(),
            None => false,
        }
    };
    if drained {
        crate::process::wake_poll_waiters();
    }
    drained
}

/// Read queued events into `buffer` as 24-byte `input_event` records.
///
/// The device is drained first. `WouldBlock` means the queue is empty; the
/// descriptor layer decides between `EAGAIN` and a bounded blocking wait.
pub(crate) fn read_events(buffer: &mut [u8]) -> KernelResult<usize> {
    if buffer.len() < INPUT_EVENT_BYTES {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let mut guard = INPUT.lock();
    let input = guard.as_mut().ok_or(KernelError::Abi(Errno::ENODEV))?;
    input.drain();
    let mut count = 0;
    while (count + 1) * INPUT_EVENT_BYTES <= buffer.len() {
        let Some(record) = input.queue.pop() else {
            break;
        };
        let start = count * INPUT_EVENT_BYTES;
        encode_event(&record.event, &mut buffer[start..start + INPUT_EVENT_BYTES]);
        count += 1;
    }
    if count == 0 {
        Err(KernelError::WouldBlock)
    } else {
        Ok(count * INPUT_EVENT_BYTES)
    }
}

/// Readiness of the event node for `poll`.
pub(crate) fn poll_ready(events: i16) -> i16 {
    let mut guard = INPUT.lock();
    let Some(input) = guard.as_mut() else {
        return 0;
    };
    input.drain();
    if events & POLLIN != 0 && !input.queue.is_empty() {
        POLLIN
    } else {
        0
    }
}

/// Encode one queued event in the Linux x86_64 `input_event` layout.
fn encode_event(event: &InputEvent, out: &mut [u8]) {
    let Some(slot) = out.get_mut(..INPUT_EVENT_BYTES) else {
        return;
    };
    slot[0..8].copy_from_slice(&event.sec.to_le_bytes());
    slot[8..16].copy_from_slice(&event.usec.to_le_bytes());
    slot[16..18].copy_from_slice(&event.type_.to_le_bytes());
    slot[18..20].copy_from_slice(&event.code.to_le_bytes());
    slot[20..24].copy_from_slice(&event.value.to_le_bytes());
}

/// Split a monotonic tick count into seconds and microseconds.
fn split_ticks(ticks: u64) -> (i64, i64) {
    let frequency = crate::syscall::TIMER_TICKS_PER_SEC.max(1);
    let seconds = ticks / frequency;
    let micros = (ticks % frequency).saturating_mul(1_000_000 / frequency);
    let Ok(seconds) = i64::try_from(seconds) else {
        return (i64::MAX, 0);
    };
    let Ok(micros) = i64::try_from(micros) else {
        return (seconds, 0);
    };
    (seconds, micros)
}

/// Linux `struct input_id` returned by `EVIOCGID`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct InputId {
    bustype: u16,
    vendor: u16,
    product: u16,
    version: u16,
}

/// Write a plain-old-data value to a user buffer, reporting `EFAULT`.
fn write_arg<T>(arg: u64, value: T) -> KernelResult<i64> {
    if crate::syscall::user::write_user(arg, value) == 0 {
        Ok(0)
    } else {
        Err(KernelError::Abi(Errno::EFAULT))
    }
}

/// Device-specific ioctl dispatcher.
fn ioctl(request: u32, arg: u64) -> KernelResult<i64> {
    match request {
        EVIOCGVERSION => write_arg(arg, EV_VERSION),
        EVIOCGID => {
            let ids = with_input(|input| InputId {
                bustype: input.info.ids.bustype,
                vendor: input.info.ids.vendor,
                product: input.info.ids.product,
                version: input.info.ids.version,
            })?;
            write_arg(arg, ids)
        }
        EVIOCGNAME_256 => copy_name(arg),
        EVIOCGBIT_EV => copy_bits(arg, false),
        EVIOCGBIT_KEY => copy_bits(arg, true),
        _ => Err(KernelError::Abi(Errno::ENOTTY)),
    }
}

/// Copy the device name and its NUL terminator into a 256-byte user buffer.
fn copy_name(arg: u64) -> KernelResult<i64> {
    let target = crate::syscall::user::user_slice_mut(arg, NAME_IOCTL_BYTES)
        .ok_or(KernelError::Abi(Errno::EFAULT))?;
    with_input(|input| fill_name(&input.info, target))?;
    Ok(0)
}

/// Copy an evdev bitmap into the user buffer, zero-padding short sources.
fn copy_bits(arg: u64, keys: bool) -> KernelResult<i64> {
    let len = if keys { KEY_BITS_BYTES } else { EV_BITS_BYTES };
    let target =
        crate::syscall::user::user_slice_mut(arg, len).ok_or(KernelError::Abi(Errno::EFAULT))?;
    with_input(|input| {
        let (source, source_len) = if keys {
            (&input.info.key_bits[..], input.info.key_bits_len)
        } else {
            (&input.info.ev_bits[..], input.info.ev_bits_len)
        };
        fill_bits(source, source_len, target);
    })?;
    Ok(0)
}

/// Fill a user-sized name buffer with the configured name plus a NUL.
fn fill_name(info: &InputInfo, target: &mut [u8]) {
    target.fill(0);
    if target.is_empty() {
        return;
    }
    let len = info.name_len.min(target.len() - 1).min(info.name.len());
    target[..len].copy_from_slice(&info.name[..len]);
}

/// Fill a user-sized bitmap buffer, zero-padding a shorter device bitmap.
fn fill_bits(source: &[u8], source_len: usize, target: &mut [u8]) {
    target.fill(0);
    let copy = source_len.min(target.len()).min(source.len());
    target[..copy].copy_from_slice(&source[..copy]);
}

/// Run `f` with the installed input metadata.
fn with_input<R>(f: impl FnOnce(&Input) -> R) -> KernelResult<R> {
    let guard = INPUT.lock();
    let input = guard.as_ref().ok_or(KernelError::Abi(Errno::ENODEV))?;
    Ok(f(input))
}

/// Registered devtmpfs node. All descriptors share the single queue.
struct InputNode;

impl CharDevice for InputNode {
    fn read(&self, _offset: u64, buffer: &mut [u8]) -> KernelResult<usize> {
        read_events(buffer)
    }

    fn poll(&self, events: i16) -> i16 {
        poll_ready(events)
    }

    fn ioctl(&self, request: u32, arg: u64) -> KernelResult<i64> {
        ioctl(request, arg)
    }
}

#[cfg(test)]
#[path = "input/tests.rs"]
mod tests;
