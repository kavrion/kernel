//! xHCI boot-keyboard probe and kernel input adapter.
//!
//! This module is the hardware-facing half of the xHCI fallback: [`probe`]
//! locates the xHCI function by PCI class (`0c:03:30`) on bus 0, maps BAR0
//! through [`ActivePageTablesMapper`], allocates one contiguous DMA window for
//! the controller, and runs the full reset/enumeration sequence in
//! [`XhciController::start`]. A boot keyboard is published through the evdev
//! metadata read by [`super::init`].
//!
//! The controller is polled from [`crate::input::poll`]; MSI-X is optional:
//! [`probe`] registers vector [`XHCI_MSI_VECTOR`] and sets `IMAN.IE` when the
//! PCI function exposes the capability, while polling stays authoritative. The
//! DMA window is never freed because `DmaBuffer` has no release path yet. A
//! missing controller (or a controller without a boot keyboard) returns
//! `NotFound`, so the boot path logs `kernel: xhci none` and keeps running.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use kernel_core::console::Console;
use kernel_core::dma::DmaBuffer;
use kernel_core::mem::PhysAddr;
use kernel_core::mmio::MmioRegion;
use kernel_core::{KernelError, KernelResult};
use kernel_drivers::pci::{
    Bar, CAP_ID_MSIX, LegacyPciConfig, MAX_DEVICE, MsixCapability, PciAddress, PciConfig,
    find_capability, read_bars,
};
use kernel_drivers::xhci::{
    HostEventSink, KEY_BITS_BYTES, KeyboardInfo, XhciController, XhciError, XhciPollReport,
    fill_key_bitmap, probe_layout,
};

use super::{EV_BITS_BYTES, InputInfo};
use crate::mmio_mapper::ActivePageTablesMapper;

/// PCI bus scanned for the xHCI function (q35 root bus).
const PCI_BUS: u8 = 0;
/// PCI command register offset.
const PCI_COMMAND: u16 = 0x04;
/// PCI command: respond to memory-space accesses.
const PCI_COMMAND_MEMORY: u16 = 1 << 1;
/// PCI command: become a bus master (needed for DMA).
const PCI_COMMAND_BUS_MASTER: u16 = 1 << 2;
/// `0xffff` is the "no device" vendor id.
const PCI_NO_VENDOR: u16 = 0xffff;
/// PCI class: serial bus controller.
const PCI_CLASS_SERIAL: u8 = 0x0c;
/// PCI subclass: USB controller.
const PCI_CLASS_USB: u8 = 0x03;
/// PCI programming interface: xHCI.
const PCI_CLASS_XHCI: u8 = 0x30;
/// Largest physical address representable by four-level paging.
const MAX_PHYS_EXCLUSIVE: u64 = 1 << 52;
/// evdev name reported for the fallback keyboard.
const XHCI_NAME: &[u8] = b"xhci-kbd";
/// MSI vector assigned to the xHCI controller (0x50 is e1000e, 0x51 NVMe).
pub(crate) const XHCI_MSI_VECTOR: u8 = 0x52;

static XHCI_IRQ: AtomicU64 = AtomicU64::new(0);
static XHCI_MSIX: AtomicBool = AtomicBool::new(false);
static XHCI_IRQ_LOGGED: AtomicBool = AtomicBool::new(false);

fn xhci_irq() {
    XHCI_IRQ.fetch_add(1, Ordering::Relaxed);
}

/// MSI-X interrupts delivered by the xHCI controller since boot.
#[allow(dead_code)]
pub(crate) fn irq_count() -> u64 {
    XHCI_IRQ.load(Ordering::Relaxed)
}

/// Whether the xHCI controller is running with MSI-X and `IMAN.IE` set.
#[allow(dead_code)]
pub(crate) fn msix_enabled() -> bool {
    XHCI_MSIX.load(Ordering::Relaxed)
}

/// Emit one `kernel: xhci irq=N` line after the first delivered interrupt.
///
/// The boot line can only report zero before any keyboard event; this late
/// one-shot gives the smoke a positive counter after `sendkey`.
fn log_irq_once() {
    if !XHCI_MSIX.load(Ordering::Relaxed) {
        return;
    }
    let count = XHCI_IRQ.load(Ordering::Relaxed);
    if count == 0 || XHCI_IRQ_LOGGED.swap(true, Ordering::Relaxed) {
        return;
    }
    let console = &crate::console::EARLY_CONSOLE;
    console.write_str("kernel: xhci irq=");
    console.write_u64(count);
    console.write_str("\n");
}

/// One initialized controller plus the PCI location used for logging.
pub(crate) struct XhciProbe {
    pub(crate) controller: XhciController<MmioRegion, DmaBuffer>,
    pub(crate) info: InputInfo,
    pub(crate) address: PciAddress,
    pub(crate) bar: PhysAddr,
}

/// Fast path data for `EVIOCGID`.
pub(crate) struct XhciIds {
    pub(crate) bustype: u16,
    pub(crate) vendor: u16,
    pub(crate) product: u16,
    pub(crate) version: u16,
}

/// Locate `0c:03:30` on bus 0.
fn find_xhci(config: &LegacyPciConfig) -> KernelResult<PciAddress> {
    for device in 0..=MAX_DEVICE {
        let first = PciAddress::new(PCI_BUS, device, 0)?;
        if config.vendor_id(first)? == PCI_NO_VENDOR {
            continue;
        }
        let functions = if config.header_type(first)? & 0x80 != 0 {
            8
        } else {
            1
        };
        for function in 0..functions {
            let address = PciAddress::new(PCI_BUS, device, function)?;
            if config.vendor_id(address)? == PCI_NO_VENDOR {
                continue;
            }
            let class = config.class(address)?;
            if class.base == PCI_CLASS_SERIAL
                && class.subclass == PCI_CLASS_USB
                && class.interface == PCI_CLASS_XHCI
            {
                return Ok(address);
            }
        }
    }
    Err(KernelError::NotFound)
}

/// Enable memory-space decoding and bus mastering.
fn enable_pci(config: &mut LegacyPciConfig, address: PciAddress) -> KernelResult<()> {
    let command = config.read16(address, PCI_COMMAND)?;
    config.write16(
        address,
        PCI_COMMAND,
        command | PCI_COMMAND_MEMORY | PCI_COMMAND_BUS_MASTER,
    )
}

/// Decode and validate BAR0 before mapping it.
fn bar0(bars: &[Bar; 6]) -> KernelResult<(PhysAddr, u64)> {
    let Bar::Memory { base, size, .. } = bars[0] else {
        return Err(KernelError::NotSupported);
    };
    let start = base.get();
    if size < 0x1000
        || start == 0
        || !start.is_multiple_of(0x1000)
        || start
            .checked_add(size)
            .is_none_or(|end| end > MAX_PHYS_EXCLUSIVE)
    {
        return Err(KernelError::Corrupted);
    }
    Ok((base, size))
}

/// Build the evdev metadata published for the xHCI keyboard.
fn input_info(ids: XhciIds) -> InputInfo {
    let mut info = InputInfo::new();
    let copy = XHCI_NAME.len().min(info.name.len() - 1);
    info.name[..copy].copy_from_slice(&XHCI_NAME[..copy]);
    info.name_len = copy;
    info.ev_bits[0] = 0x01 | 0x02; // EV_SYN | EV_KEY
    info.ev_bits_len = EV_BITS_BYTES;
    let mut key_bits = [0u8; KEY_BITS_BYTES];
    fill_key_bitmap(&mut key_bits);
    info.key_bits[..KEY_BITS_BYTES].copy_from_slice(&key_bits);
    info.key_bits_len = KEY_BITS_BYTES;
    info.ids = kernel_drivers::virtio_input::VirtioInputDevIds {
        bustype: ids.bustype,
        vendor: ids.vendor,
        product: ids.product,
        version: ids.version,
    };
    info
}

/// Log a probe failure with its stage and typed driver error.
fn fail(stage: &str, error: KernelError) -> KernelError {
    log_error(stage, error_name(&error));
    error
}

fn fail_xhci(stage: &str, error: XhciError) -> KernelError {
    let console = &crate::console::EARLY_CONSOLE;
    console.write_str("kernel: xhci error stage=");
    console.write_str(stage);
    console.write_str(" reason=");
    console.write_str(error.name());
    match error {
        XhciError::Command { trb_type, code } => {
            console.write_str(" trb_type=");
            console.write_u64(u64::from(trb_type));
            console.write_str(" code=");
            console.write_u64(u64::from(code));
        }
        XhciError::Transfer { endpoint, code } => {
            console.write_str(" endpoint=");
            console.write_u64(u64::from(endpoint));
            console.write_str(" code=");
            console.write_u64(u64::from(code));
        }
        _ => {}
    }
    console.write_str("\n");
    KernelError::from(error)
}

fn error_name(error: &KernelError) -> &'static str {
    match error {
        KernelError::NoMemory => "no-memory",
        KernelError::InvalidArgument => "invalid-argument",
        KernelError::NotSupported => "not-supported",
        KernelError::NotFound => "not-found",
        KernelError::Corrupted => "corrupted",
        _ => "error",
    }
}

fn log_error(stage: &str, name: &str) {
    let console = &crate::console::EARLY_CONSOLE;
    console.write_str("kernel: xhci error stage=");
    console.write_str(stage);
    console.write_str(" reason=");
    console.write_str(name);
    console.write_str("\n");
}

/// Enable MSI-X on the running controller when the function exposes it.
///
/// The table usually lives in BAR0; a capability pointing at another BAR is
/// mapped here and programmed through the explicit-table entry point. Failure
/// leaves the polling path untouched.
fn enable_msix(
    controller: &mut XhciController<MmioRegion, DmaBuffer>,
    config: &mut LegacyPciConfig,
    address: PciAddress,
    bars: &[Bar; 6],
    mapper: &mut ActivePageTablesMapper,
) -> usize {
    let Ok(Some(capability)) = find_capability(config, address, CAP_ID_MSIX) else {
        return 0;
    };
    let Ok(msix) = MsixCapability::parse(config, address, capability) else {
        return 0;
    };
    if kernel_core::arch::x86_64::msi::register(XHCI_MSI_VECTOR, xhci_irq).is_err() {
        return 0;
    }
    let apic_base = kernel_core::arch::x86_64::timer::apic_base();
    let apic_id = kernel_core::arch::x86_64::apic::LocalApic::new(apic_base).id() as u8;
    let result = if msix.table_bar() == 0 {
        controller.enable_msix(config, address, bars, apic_id, XHCI_MSI_VECTOR)
    } else {
        match bars.get(usize::from(msix.table_bar())).copied() {
            Some(Bar::Memory { base, size, .. }) => match MmioRegion::map(mapper, base, size) {
                Ok(mut table) => controller.enable_msix_with_table(
                    config,
                    address,
                    bars,
                    &mut table,
                    apic_id,
                    XHCI_MSI_VECTOR,
                ),
                Err(error) => Err(XhciError::Kernel(error)),
            },
            _ => Err(XhciError::NotSupported),
        }
    };
    match result {
        Ok(vectors) => {
            XHCI_MSIX.store(true, Ordering::Relaxed);
            vectors
        }
        Err(error) => {
            let console = &crate::console::EARLY_CONSOLE;
            console.write_str("kernel: xhci msix error=");
            console.write_str(crate::acpi::error_tag(KernelError::from(error)));
            console.write_str("\n");
            0
        }
    }
}

/// Probe and initialize the xHCI keyboard.
pub(crate) fn probe() -> KernelResult<XhciProbe> {
    let mut config = LegacyPciConfig;
    let address = match find_xhci(&config) {
        Ok(address) => address,
        // No xHCI function is a normal boot, not a probe error.
        Err(KernelError::NotFound) => return Err(KernelError::NotFound),
        Err(error) => return Err(fail("pci", error)),
    };
    let bars = read_bars(&mut config, address).map_err(|error| fail("bars", error))?;
    let (bar, bar_size) = bar0(&bars).map_err(|error| fail("bar", error))?;
    enable_pci(&mut config, address).map_err(|error| fail("enable", error))?;

    let mut mapper = ActivePageTablesMapper::new().map_err(|error| fail("mapper", error))?;
    let region = MmioRegion::map(&mut mapper, bar, bar_size).map_err(|error| fail("map", error))?;

    let layout = probe_layout(&region).map_err(|error| fail_xhci("caps", error))?;
    let dma = crate::init::with_frames(|frames| DmaBuffer::alloc(frames, layout.frames()))
        .ok_or_else(|| fail("dma", KernelError::NoMemory))?;
    let mut controller = match XhciController::start(region, dma) {
        Ok(controller) => controller,
        // A controller without a boot keyboard is a normal boot: the node
        // stays absent and the caller logs `kernel: xhci none`.
        Err(XhciError::NoDevice) => return Err(KernelError::NotFound),
        Err(error) => return Err(fail_xhci("start", error)),
    };
    let vectors = enable_msix(&mut controller, &mut config, address, &bars, &mut mapper);
    let console = &crate::console::EARLY_CONSOLE;
    console.write_str("kernel: xhci msix=");
    console.write_str(if vectors > 0 { "1" } else { "0" });
    console.write_str("\n");
    let keyboard = *controller.info();
    let ids = XhciIds {
        bustype: keyboard.bustype(),
        vendor: keyboard.vendor,
        product: keyboard.product,
        version: keyboard.version,
    };
    Ok(XhciProbe {
        controller,
        info: input_info(ids),
        address,
        bar,
    })
}

/// Write the xHCI probe lines consumed by the boot and smoke logs.
pub(crate) fn log_probe(probe: &XhciProbe) {
    let console = &crate::console::EARLY_CONSOLE;
    console.write_str("kernel: xhci bus=");
    console.write_u64(u64::from(probe.address.bus()));
    console.write_str(" device=");
    console.write_u64(u64::from(probe.address.device()));
    console.write_str(" function=");
    console.write_u64(u64::from(probe.address.function()));
    console.write_str(" bar=");
    console.write_hex(probe.bar.get());
    console.write_str(" ports=");
    console.write_u64(u64::from(probe.controller.caps().max_ports));
    console.write_str(" slots=");
    console.write_u64(u64::from(probe.controller.caps().max_slots));
    console.write_str(" scratchpads=");
    console.write_u64(u64::from(probe.controller.layout().scratchpads()));
    console.write_str("\n");

    match keyboard_info(probe) {
        Some(info) => {
            console.write_str("kernel: xhci keyboard vendor=");
            console.write_hex(u64::from(info.vendor));
            console.write_str(" product=");
            console.write_hex(u64::from(info.product));
            console.write_str(" endpoint=");
            console.write_hex(u64::from(info.endpoint));
            console.write_str(" port=");
            console.write_u64(u64::from(info.port));
            console.write_str(" speed=");
            console.write_u64(u64::from(info.speed));
            console.write_str(" report=");
            console.write_u64(u64::from(info.report_length));
            console.write_str("\n");
        }
        None => console.write_str("kernel: xhci keyboard none\n"),
    }
}

fn keyboard_info(probe: &XhciProbe) -> Option<KeyboardInfo> {
    let info = *probe.controller.info();
    if info.endpoint == 0 { None } else { Some(info) }
}

/// Adapter exposing the controller poll to the kernel input state.
pub(crate) struct XhciInput {
    controller: XhciController<MmioRegion, DmaBuffer>,
}

impl XhciInput {
    pub(crate) fn new(controller: XhciController<MmioRegion, DmaBuffer>) -> Self {
        Self { controller }
    }

    pub(crate) fn poll<S: HostEventSink>(
        &mut self,
        sink: &mut S,
    ) -> Result<XhciPollReport, XhciError> {
        let report = self.controller.poll_events(sink)?;
        log_irq_once();
        Ok(report)
    }
}
