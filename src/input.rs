//! Virtio-input / xHCI keyboard, pointer and the `/dev/input/eventN` evdev nodes.
//!
//! [`init`] probes every modern virtio-pci input function `1af4:1052`,
//! programs each event split queue over a contiguous DMA window, negotiates
//! `VIRTIO_F_VERSION_1`, and reads the device name, serial/unique id,
//! properties, `EV_BITS`, `ABS_INFO` and device ids from the device
//! configuration capability. When no virtio-input device is found (or every
//! probe fails), the xHCI boot-keyboard fallback in [`xhci`] enumerates
//! `qemu-xhci`/`usb-kbd` or a real xHCI controller and publishes a single
//! keyboard node. Probed devices are classified from their evdev capability
//! bitmaps: the first keyboard is published as `/dev/input/event0` and the
//! first pointer as `/dev/input/event1` (remaining devices follow up to
//! [`MAX_INPUT_DEVICES`]); a single device keeps `/dev/input/event0` as before.
//! Each node uses command major 13 and minor `64 + index` with mode `0600`; a
//! missing or broken device leaves its node absent and the boot path intact.
//!
//! The driver is polled, not interrupt driven. [`poll`] drains completed event
//! buffers from every installed device into its own
//! [`kernel_gfx::input::EventQueue`] and is called from the timer hook, the
//! syscall-exit hook, `read` and `poll`. Each event is timestamped from the
//! calibrated monotonic clock (readable with `IF=0`) and tagged with source id
//! zero before it is queued; `EVIOCSCLOCKID` can select monotonic or realtime
//! rendering per open file.
//!
//! Each open descriptor gets its own [`InputFile`] bound to one evdev device,
//! with a unique id for exclusive grab/ungrab and timestamp clock selection,
//! while the device, event queue and metadata remain shared per node. The
//! evdev ioctl surface supports version/ids/name/phys/uniq/properties,
//! per-type bitmaps, ABS info, key/LED/switch state, grab/ungrab and clock
//! selection.
//!
//! Limits: at most [`MAX_INPUT_DEVICES`] virtio-input nodes, polling only, no
//! repeat timer, no LED output queue, no force feedback, no multi-touch slots
//! and no MSI-X/IRQ. The xHCI fallback adds its own limits: one boot-protocol
//! keyboard on a root port, no hubs, no streams/isochronous transfers and no
//! hot-unplug recovery.

#![cfg_attr(not(all(target_arch = "x86_64", not(test))), allow(dead_code))]

#[cfg(all(target_arch = "x86_64", not(test)))]
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};

use kernel_abi::Errno;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_drivers::virtio_input::{VirtioInput, VirtioInputEvent};
use kernel_fs::char::CharDevice;
#[cfg(all(target_arch = "x86_64", not(test)))]
use kernel_fs::devfs;
use kernel_gfx::input::{EventQueue, InputEvent, PushOutcome};

mod clients;
mod evdev;
mod ioctl;
mod probe;
mod ps2;
mod queue;
mod xhci;

use clients::{ClientQueue, EventBroadcast, QueueSink, XhciQueueSink};
#[cfg(test)]
pub(super) use evdev::KEY_BITS_BYTES;
pub(super) use evdev::{EV_BITS_BYTES, InputClass, InputInfo, MAX_NAME_BYTES};
use evdev::{EvdevState, split_monotonic_nanos};
use ioctl::DEFAULT_CLOCK;
use queue::ModernInputQueue;

/// Linux input major.
pub(crate) const INPUT_MAJOR: u32 = 13;
/// `event0` minor; device `index` uses `INPUT_MINOR + index`.
pub(crate) const INPUT_MINOR: u32 = 64;
/// Maximum number of evdev nodes published (`event0`..`event7`).
pub(crate) const MAX_INPUT_DEVICES: usize = 32;
/// Size of one Linux `input_event` on x86_64.
pub(crate) const INPUT_EVENT_BYTES: usize = evdev::INPUT_EVENT_BYTES;
/// POLLIN readiness bit used by the event node.
const POLLIN: i16 = 0x0001;
/// Source id stored in every queued [`kernel_gfx::input::EventRecord`].
const INPUT_WHO: u32 = 0;

/// Installed devices, ordered as `/dev/input/event0`, `event1`, ... .
static INPUTS: SpinLock<Vec<Input>> = SpinLock::new(Vec::new());
/// Fast path for the timer/syscall hooks when no device was found.
static PRESENT: AtomicBool = AtomicBool::new(false);
/// Unique per-open file id used for grab ownership.
static NEXT_FILE_ID: AtomicU64 = AtomicU64::new(1);

fn allocate_file_id() -> u64 {
    let id = NEXT_FILE_ID.fetch_add(1, Ordering::Relaxed);
    if id == 0 { 1 } else { id }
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
    Ps2(ps2::Ps2Input),
}

/// Global input state: optional backend, per-open client queues, metadata and
/// evdev state.
struct Input {
    backend: Option<Backend>,
    queue: EventQueue,
    clients: Vec<Arc<ClientQueue>>,
    info: InputInfo,
    state: EvdevState,
    grab: Option<u64>,
}

impl Input {
    fn new(backend: Backend, info: InputInfo) -> Self {
        Self {
            backend: Some(backend),
            queue: EventQueue::with_who(INPUT_WHO),
            clients: Vec::new(),
            info,
            state: EvdevState::new(),
            grab: None,
        }
    }

    /// Drain every completed device buffer and broadcast it to all open
    /// per-file client queues.
    ///
    /// Returns `true` when at least one evdev event was decoded. Transport
    /// errors are swallowed after flushing the recycled descriptors: the next
    /// timer tick retries, and a permanently broken device simply stops
    /// producing events instead of spamming the console.
    fn drain(&mut self) -> bool {
        let Input {
            backend,
            queue,
            clients,
            info,
            state,
            grab,
        } = self;
        let Some(backend) = backend.as_mut() else {
            return false;
        };
        let now_ns = kernel_core::arch::monotonic_nanos();
        let (sec, usec) = split_monotonic_nanos(now_ns);
        let route_console = info.classify() == InputClass::Keyboard && grab.is_none();
        let queued = {
            let mut broadcast = EventBroadcast {
                legacy: queue,
                clients,
                grab: *grab,
                sec,
                usec,
            };
            match backend {
                Backend::Virtio(device) => {
                    let mut sink = QueueSink {
                        broadcast: &mut broadcast,
                        state,
                        abs_info: &mut info.abs_info,
                        now_ns,
                        route_console,
                    };
                    let InputDevice { virtio, ring } = device;
                    let queued = match virtio.poll_events(ring, &mut sink) {
                        Ok(report) => report.events != 0,
                        Err(_) => false,
                    };
                    let _ = ring.flush();
                    queued
                }
                Backend::Xhci(device) => {
                    let mut sink = XhciQueueSink {
                        broadcast: &mut broadcast,
                        state,
                        abs_info: &mut info.abs_info,
                        now_ns,
                        route_console,
                    };
                    match device.poll(&mut sink) {
                        Ok(report) => report.events != 0,
                        Err(_) => false,
                    }
                }
                Backend::Ps2(device) => {
                    let events = device.poll();
                    let mut any = false;
                    for wire in events {
                        evdev::observe_event_at(&wire, state, &mut info.abs_info, now_ns);
                        if route_console
                            && let Some(sequence) = evdev::route_console_event(&wire, state)
                        {
                            let _ = crate::console::push_keyboard_bytes(sequence.as_bytes());
                        }
                        match broadcast.push(evdev::public_event(wire)) {
                            PushOutcome::Queued => any = true,
                            PushOutcome::Dropped => {
                                state.dropped = state.dropped.saturating_add(1);
                            }
                        }
                    }
                    any
                }
            }
        };
        let mut queued = queued;
        while let Some(code) = state.next_repeat(now_ns) {
            let wire = VirtioInputEvent {
                type_: evdev::EV_KEY,
                code,
                value: 2,
            };
            if route_console && let Some(sequence) = evdev::route_console_event(&wire, state) {
                let _ = crate::console::push_keyboard_bytes(sequence.as_bytes());
            }
            let mut broadcast = EventBroadcast {
                legacy: queue,
                clients,
                grab: *grab,
                sec,
                usec,
            };
            let _ = broadcast.push(evdev::public_event(wire));
            queued = true;
        }
        queued
    }
}

/// Convert one driver snapshot into the public `kernel-fs` sysfs model.
fn to_sysfs_info(info: &InputInfo) -> kernel_fs::sysfs::InputDeviceInfo {
    let mut sysfs = kernel_fs::sysfs::InputDeviceInfo::new(&info_string(&info.name, info.name_len));
    sysfs.phys = info_string(&info.phys, info.phys_len);
    sysfs.uniq = info_string(&info.uniq, info.uniq_len);
    sysfs.bustype = info.ids.bustype;
    sysfs.vendor = info.ids.vendor;
    sysfs.product = info.ids.product;
    sysfs.version = info.ids.version;
    sysfs.ev_bits = u64::from_le_bytes(info.ev_bits);
    sysfs.key_bits = key_words(&info.key_bits);
    sysfs.rel_bits = u64::from_le_bytes(info.rel_bits);
    sysfs.abs_bits = u64::from_le_bytes(info.abs_bits);
    sysfs.msc_bits = u64::from_le_bytes(info.msc_bits);
    sysfs.sw_bits = u64::from_le_bytes(info.sw_bits);
    sysfs.led_bits = u64::from_le_bytes(info.led_bits);
    sysfs.snd_bits = u64::from_le_bytes(info.snd_bits);
    let mut ff_bits = [0u8; 8];
    ff_bits.copy_from_slice(&info.ff_bits[..8]);
    sysfs.ff_bits = u64::from_le_bytes(ff_bits);
    sysfs.prop_bits = u64::from_le_bytes(info.prop_bits);
    for (index, axis) in info.abs_info.iter().enumerate() {
        if let Some(target) = sysfs.abs_info.get_mut(index) {
            target.minimum = axis.minimum;
            target.maximum = axis.maximum;
            target.fuzz = axis.fuzz;
            target.flat = axis.flat;
            target.resolution = axis.resolution;
        }
    }
    sysfs
}

fn info_string(bytes: &[u8], len: usize) -> String {
    let end = len.min(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn key_words(bytes: &[u8; evdev::KEY_BITS_BYTES]) -> [u64; evdev::KEY_BITS_BYTES / 8] {
    let (chunks, _) = bytes.as_chunks::<8>();
    let mut words = [0u64; evdev::KEY_BITS_BYTES / 8];
    for (index, chunk) in chunks.iter().enumerate() {
        if let Some(slot) = words.get_mut(index) {
            *slot = u64::from_le_bytes(*chunk);
        }
    }
    words
}

/// Live evdev inventory served to `/sys/class/input/eventN`.
fn sysfs_input_devices() -> Vec<kernel_fs::sysfs::InputDeviceInfo> {
    let guard = INPUTS.lock();
    guard
        .iter()
        .map(|input| to_sysfs_info(&input.info))
        .collect()
}

/// Probe and publish `/dev/input/event0` (and `/dev/input/event1`, ...) when
/// devices are present.
///
/// virtio-input is probed first and keeps its nodes when present; otherwise the
/// xHCI boot-keyboard fallback is probed. Each virtio device logs
/// `kernel: virtio-input name=<name>`; no device logs
/// `kernel: virtio-input none|error`, followed by
/// `kernel: xhci ...`/`kernel: xhci none|error` only when the fallback runs. A
/// missing device is `NotFound` and never stops the boot path.
pub(crate) fn init() -> KernelResult<()> {
    #[cfg(all(target_arch = "x86_64", not(test)))]
    {
        use kernel_core::console::Console;

        kernel_fs::sysfs::set_input_devices_hook(sysfs_input_devices);
        if PRESENT.load(Ordering::Acquire) {
            return Err(KernelError::AlreadyExists);
        }
        match probe::probe_all() {
            Ok(probed) => {
                let selected = select_devices(probed);
                let devices: Vec<(Backend, InputInfo)> = selected
                    .into_iter()
                    .map(|(device, info)| (Backend::Virtio(device), info))
                    .collect();
                install_all(devices)
            }
            Err(virtio_error) => {
                if virtio_error == KernelError::NotFound {
                    crate::console::EARLY_CONSOLE.write_str("kernel: virtio-input none\n");
                } else {
                    crate::console::EARLY_CONSOLE.write_str("kernel: virtio-input error\n");
                }
                match init_xhci() {
                    Ok(()) => Ok(()),
                    Err(_) => init_ps2(),
                }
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
    install_all(Vec::from([(Backend::Xhci(device), info)]))?;
    crate::console::EARLY_CONSOLE.write_str("kernel: xhci ready\n");
    Ok(())
}

/// Publish the PS/2 fallback when neither virtio-input nor xHCI provided a
/// keyboard or pointer.
#[cfg(all(target_arch = "x86_64", not(test)))]
fn init_ps2() -> KernelResult<()> {
    use kernel_core::console::Console;

    let devices = match ps2::probe() {
        Ok(devices) => devices,
        Err(KernelError::NotFound) => {
            crate::console::EARLY_CONSOLE.write_str("kernel: ps2 none\n");
            return Err(KernelError::NotFound);
        }
        Err(error) => {
            crate::console::EARLY_CONSOLE.write_str("kernel: ps2 error\n");
            return Err(error);
        }
    };
    let count = devices.len();
    let devices: Vec<(Backend, InputInfo)> = devices
        .into_iter()
        .map(|(device, info)| (Backend::Ps2(device), info))
        .collect();
    install_all(devices)?;
    crate::console::EARLY_CONSOLE.write_str("kernel: ps2 ready devices=");
    crate::console::EARLY_CONSOLE.write_u64(count as u64);
    crate::console::EARLY_CONSOLE.write_str("\n");
    Ok(())
}

/// Order probed devices so the first keyboard becomes `event0`, the first
/// pointer `event1`, and any remaining devices follow in probe order.
fn select_devices<T>(probed: Vec<(T, InputInfo)>) -> Vec<(T, InputInfo)> {
    let mut items: Vec<Option<(T, InputInfo)>> = probed.into_iter().map(Some).collect();
    let mut kinds = Vec::with_capacity(items.len());
    for (_, info) in items.iter().flatten() {
        kinds.push(info.classify());
    }
    let mut order: Vec<usize> = Vec::new();
    if let Some(index) = kinds.iter().position(|kind| *kind == InputClass::Keyboard) {
        order.push(index);
    }
    for (index, kind) in kinds.iter().enumerate() {
        if *kind == InputClass::Pointer && !order.contains(&index) {
            order.push(index);
            break;
        }
    }
    for index in 0..items.len() {
        if order.len() >= MAX_INPUT_DEVICES {
            break;
        }
        if !order.contains(&index) {
            order.push(index);
        }
    }
    let mut selected = Vec::with_capacity(order.len().min(MAX_INPUT_DEVICES));
    for index in order.into_iter().take(MAX_INPUT_DEVICES) {
        if let Some(item) = items.get_mut(index).and_then(Option::take) {
            selected.push(item);
        }
    }
    selected
}

/// Install every backend and register `/dev/input/event0`, `event1`, ... .
///
/// A failed registration rolls back every node published by this call and
/// leaves the device table empty.
#[cfg(all(target_arch = "x86_64", not(test)))]
fn install_all(devices: Vec<(Backend, InputInfo)>) -> KernelResult<()> {
    use kernel_core::console::Console;

    if devices.is_empty() {
        return Err(KernelError::NotFound);
    }
    let mut table = INPUTS.lock();
    if !table.is_empty() {
        return Err(KernelError::AlreadyExists);
    }
    table.reserve(devices.len());
    for (index, (backend, info)) in devices.into_iter().enumerate() {
        if let Backend::Virtio(_) = backend {
            let console = &crate::console::EARLY_CONSOLE;
            console.write_str("kernel: virtio-input name=");
            let name = core::str::from_utf8(&info.name[..info.name_len]).unwrap_or("?");
            console.write_str(name);
            console.write_str("\n");
        }
        let minor = INPUT_MINOR.saturating_add(index as u32);
        let name = format!("input/event{index}");
        let node: Arc<dyn CharDevice> = Arc::new(InputNode { device: index });
        if let Err(error) = devfs::register_char_device(&name, INPUT_MAJOR, minor, node) {
            for rollback in 0..table.len() {
                let _ = devfs::unregister_char_device(&format!("input/event{rollback}"));
            }
            table.clear();
            return Err(error);
        }
        table.push(Input::new(backend, info));
    }
    PRESENT.store(true, Ordering::Release);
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
        let mut guard = INPUTS.lock();
        let mut any = false;
        for input in guard.iter_mut() {
            any |= input.drain();
        }
        any
    };
    if drained {
        crate::process::wake_poll_waiters();
    }
    drained
}

/// Read queued events into `buffer` as 24-byte `input_event` records.
///
/// Legacy helper using the default monotonic clock and no grab ownership.
#[cfg(test)]
pub(crate) fn read_events(buffer: &mut [u8]) -> KernelResult<usize> {
    read_events_for(0, None, DEFAULT_CLOCK, buffer)
}

fn pop_queue_into(queue: &mut EventQueue, clock_id: i32, buffer: &mut [u8]) -> KernelResult<usize> {
    let mut count = 0;
    while (count + 1) * INPUT_EVENT_BYTES <= buffer.len() {
        let Some(record) = queue.pop() else {
            break;
        };
        let start = count * INPUT_EVENT_BYTES;
        encode_event_clock(
            &record.event,
            clock_id,
            &mut buffer[start..start + INPUT_EVENT_BYTES],
        );
        count += 1;
    }
    if count == 0 {
        Err(KernelError::WouldBlock)
    } else {
        Ok(count * INPUT_EVENT_BYTES)
    }
}

fn read_events_for(
    device: usize,
    file_id: Option<u64>,
    clock_id: i32,
    buffer: &mut [u8],
) -> KernelResult<usize> {
    if buffer.len() < INPUT_EVENT_BYTES {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let mut guard = INPUTS.lock();
    let input = guard
        .get_mut(device)
        .ok_or(KernelError::Abi(Errno::ENODEV))?;
    input.drain();
    if let (Some(id), Some(owner)) = (file_id, input.grab)
        && owner != id
    {
        return Err(KernelError::WouldBlock);
    }
    let client =
        file_id.and_then(|id| input.clients.iter().find(|client| client.id == id).cloned());
    if let Some(client) = client {
        drop(guard);
        let mut queue = client.queue.lock();
        return pop_queue_into(&mut queue, clock_id, buffer);
    }
    pop_queue_into(&mut input.queue, clock_id, buffer)
}

/// Readiness of the event node for `poll` (legacy no-owner helper).
#[cfg(test)]
pub(crate) fn poll_ready(events: i16) -> i16 {
    poll_ready_for(0, None, events)
}

fn poll_ready_for(device: usize, file_id: Option<u64>, events: i16) -> i16 {
    let mut guard = INPUTS.lock();
    let Some(input) = guard.get_mut(device) else {
        return 0;
    };
    input.drain();
    if let (Some(id), Some(owner)) = (file_id, input.grab)
        && owner != id
    {
        return 0;
    }
    if events & POLLIN == 0 {
        return 0;
    }
    if let Some(client) =
        file_id.and_then(|id| input.clients.iter().find(|client| client.id == id).cloned())
    {
        let ready = !client.queue.lock().is_empty();
        return if ready { POLLIN } else { 0 };
    }
    if !input.queue.is_empty() { POLLIN } else { 0 }
}

/// Encode one queued event with the default monotonic clock.
#[cfg(test)]
fn encode_event(event: &InputEvent, out: &mut [u8]) {
    encode_event_clock(event, DEFAULT_CLOCK, out);
}

/// Encode one event in the Linux x86_64 `input_event` layout, converting the
/// stored monotonic timestamp to the selected clock.
fn encode_event_clock(event: &InputEvent, clock_id: i32, out: &mut [u8]) {
    let Some(slot) = out.get_mut(..INPUT_EVENT_BYTES) else {
        return;
    };
    let seconds = if clock_id == ioctl::CLOCK_REALTIME {
        event
            .sec
            .saturating_add(kernel_core::time::realtime_epoch())
    } else {
        event.sec
    };
    slot[0..8].copy_from_slice(&seconds.to_le_bytes());
    slot[8..16].copy_from_slice(&event.usec.to_le_bytes());
    slot[16..18].copy_from_slice(&event.type_.to_le_bytes());
    slot[18..20].copy_from_slice(&event.code.to_le_bytes());
    slot[20..24].copy_from_slice(&event.value.to_le_bytes());
}

/// Device-specific ioctl dispatcher (legacy no-owner wrapper for tests).
#[cfg(test)]
fn ioctl(request: u32, arg: u64) -> KernelResult<i64> {
    let mut clock = DEFAULT_CLOCK;
    ioctl::dispatch(0, 0, &mut clock, request, arg)
}

/// Release `file_id`'s exclusive grab on `device` when its descriptor closes.
fn release_grab(device: usize, file_id: u64) {
    let mut guard = INPUTS.lock();
    if let Some(input) = guard.get_mut(device)
        && input.grab == Some(file_id)
    {
        input.grab = None;
    }
}

/// Remove a closed file's client queue from `device`.
fn unregister_client(device: usize, file_id: u64) {
    let mut guard = INPUTS.lock();
    if let Some(input) = guard.get_mut(device)
        && let Some(index) = input.clients.iter().position(|client| client.id == file_id)
    {
        input.clients.swap_remove(index);
    }
}

/// Per-open evdev file state: device index, unique id, timestamp clock.
pub(crate) struct InputFile {
    device: usize,
    id: u64,
    clock_id: AtomicI32,
}

impl InputFile {
    fn new(device: usize) -> Self {
        let id = allocate_file_id();
        let client = Arc::new(ClientQueue {
            id,
            queue: SpinLock::new(EventQueue::with_who(INPUT_WHO)),
        });
        {
            let mut guard = INPUTS.lock();
            if let Some(input) = guard.get_mut(device) {
                input.clients.push(client);
            }
        }
        Self {
            device,
            id,
            clock_id: AtomicI32::new(DEFAULT_CLOCK),
        }
    }

    #[cfg(test)]
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    pub(crate) fn clock_id(&self) -> i32 {
        self.clock_id.load(Ordering::Relaxed)
    }
}

/// Handle an evdev output write (LED/SND/FF events) from userland.
fn write_events_for(device: usize, data: &[u8]) -> KernelResult<usize> {
    if data.is_empty() {
        return Ok(0);
    }
    if !data.len().is_multiple_of(INPUT_EVENT_BYTES) {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let mut guard = INPUTS.lock();
    let input = guard
        .get_mut(device)
        .ok_or(KernelError::Abi(Errno::ENODEV))?;
    let mut offset = 0;
    while offset + INPUT_EVENT_BYTES <= data.len() {
        let record = &data[offset..offset + INPUT_EVENT_BYTES];
        let type_ = u16::from_le_bytes([record[16], record[17]]);
        let code = u16::from_le_bytes([record[18], record[19]]);
        let value = i32::from_le_bytes([record[20], record[21], record[22], record[23]]);
        let event = VirtioInputEvent { type_, code, value };
        if !evdev::handle_output_event(&event, &mut input.state) {
            return Err(KernelError::Abi(Errno::EINVAL));
        }
        offset += INPUT_EVENT_BYTES;
    }
    Ok(offset)
}

impl CharDevice for InputFile {
    fn read(&self, _offset: u64, buffer: &mut [u8]) -> KernelResult<usize> {
        read_events_for(self.device, Some(self.id), self.clock_id(), buffer)
    }

    fn write(&self, _offset: u64, data: &[u8]) -> KernelResult<usize> {
        write_events_for(self.device, data)
    }

    fn poll(&self, events: i16) -> i16 {
        poll_ready_for(self.device, Some(self.id), events)
    }

    fn ioctl(&self, request: u32, arg: u64) -> KernelResult<i64> {
        let mut clock = self.clock_id();
        let result = ioctl::dispatch(self.device, self.id, &mut clock, request, arg);
        if result.is_ok() && clock != self.clock_id() {
            self.clock_id.store(clock, Ordering::Relaxed);
        }
        result
    }
}

impl Drop for InputFile {
    fn drop(&mut self) {
        release_grab(self.device, self.id);
        unregister_client(self.device, self.id);
    }
}

/// Registered devtmpfs node. Opens create per-file state bound to this device;
/// the device queue and metadata stay shared.
struct InputNode {
    device: usize,
}

impl CharDevice for InputNode {
    fn open(&self) -> KernelResult<Option<Arc<dyn CharDevice>>> {
        Ok(Some(Arc::new(InputFile::new(self.device))))
    }

    fn read(&self, _offset: u64, buffer: &mut [u8]) -> KernelResult<usize> {
        read_events_for(self.device, None, DEFAULT_CLOCK, buffer)
    }

    fn write(&self, _offset: u64, data: &[u8]) -> KernelResult<usize> {
        write_events_for(self.device, data)
    }

    fn poll(&self, events: i16) -> i16 {
        poll_ready_for(self.device, None, events)
    }

    fn ioctl(&self, request: u32, arg: u64) -> KernelResult<i64> {
        let mut clock = DEFAULT_CLOCK;
        ioctl::dispatch(self.device, 0, &mut clock, request, arg)
    }
}

#[cfg(test)]
#[path = "input/tests.rs"]
mod tests;
#[cfg(test)]
#[path = "input/tests_ioctl.rs"]
mod tests_ioctl;
