//! Adaptador del controlador Intel 82574L (`e1000e`) a [`NetDevice`].
//!
//! El driver genérico vive en `kernel_drivers::e1000e` y no conoce PCI ni la
//! pila de red: este módulo enumera el bus 0 con `LegacyPciConfig`, habilita
//! memoria y bus-master, decodifica BAR0, mapea la ventana con
//! [`ActivePageTablesMapper`] y reserva un [`DmaBuffer`] contiguo para los
//! anillos RX/TX y sus buffers. Después envuelve el controlador en un
//! `SpinLock` y lo publica como [`NetDevice`] bajo el nombre `eth0`.
//!
//! El camino es polling puro: no hay MSI-X ni IRQ. [`E1000eNet::recv`] llama a
//! [`E1000e::service`] antes de leer el anillo RX para reciclar los
//! descriptores TX completados y refrescar el link; [`E1000eNet::send`] reintenta
//! una vez tras `QueueFull` con un `service` acotado. Los frames DMA quedan
//! reservados toda la vida del kernel porque el allocator todavía no libera
//! frames.
//!
//! Límites heredados del driver: descriptores legacy de 16 bytes, una cola RX y
//! una TX, MTU 1500, sin VLAN, EEPROM writes, checksum offload ni jumbo frames.
//! [`init`] es idempotente y cachea también el fallo: si no hay dispositivo el
//! arranque continúa con `net none`.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};

use kernel_core::console::Console;
use kernel_core::dma::DmaBuffer;
use kernel_core::mem::{PAGE_SIZE, PhysAddr};
use kernel_core::mmio::MmioRegion;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_drivers::e1000e::{
    DMA_FRAMES, E1000e, E1000eError, InitOptions, MIN_BAR_BYTES, MTU, pci_ids,
};
use kernel_drivers::pci::{
    Bar, CAP_ID_MSIX, LegacyPciConfig, MAX_DEVICE, MsixCapability, MsixTable, PciAddress,
    PciConfig, find_capability, read_bars,
};
use kernel_drivers::vtd;
use kernel_net::{MacAddr, NetDevice, NetdevFlags};

use crate::mmio_mapper::ActivePageTablesMapper;

/// Desplazamiento del registro de comandos PCI.
const PCI_COMMAND: u16 = 0x04;
/// PCI command: responder a accesos de memoria.
const PCI_COMMAND_MEMORY: u16 = 1 << 1;
/// PCI command: ser bus-master (necesario para el DMA de RX/TX).
const PCI_COMMAND_BUS_MASTER: u16 = 1 << 2;
/// `0xffff` es el vendor ID de "sin dispositivo".
const PCI_NO_VENDOR: u16 = 0xffff;
/// Solo se escanea el bus 0 (bus raíz de q35).
const PCI_BUS: u8 = 0;
/// Límite físico de cuatro niveles de paging.
const MAX_PHYS_EXCLUSIVE: u64 = 1 << 52;
/// Tamaño de página como `u64` para validar la BAR.
const PAGE_BYTES: u64 = PAGE_SIZE as u64;

/// Estado de la sonda única, incluidos los fallos para no reescanear PCI.
enum ProbeState {
    Unprobed,
    Ready(Option<Arc<E1000eNet>>),
    Failed(KernelError),
}

/// Resultado de una sonda con la etapa que falló, para el log de arranque.
struct ProbeError {
    stage: &'static str,
    error: KernelError,
}

impl ProbeError {
    fn new(stage: &'static str, error: KernelError) -> Self {
        Self { stage, error }
    }
}

/// Registro global del dispositivo inicializado (o del fallo cacheado).
static E1000E: SpinLock<ProbeState> = SpinLock::new(ProbeState::Unprobed);

/// Contador de interrupciones MSI-X atendidas.
static E1000E_IRQ: AtomicU64 = AtomicU64::new(0);

fn e1000e_irq() {
    E1000E_IRQ.fetch_add(1, Ordering::Relaxed);
}

/// Interrupciones MSI-X atendidas desde el arranque.
pub(crate) fn irq_count() -> u64 {
    E1000E_IRQ.load(Ordering::Relaxed)
}

/// NIC Intel 82574L enlazada como [`NetDevice`].
pub struct E1000eNet {
    name: &'static str,
    mac: MacAddr,
    state: SpinLock<E1000e<MmioRegion, DmaBuffer>>,
}

impl E1000eNet {
    /// Estado actual del link leído por el último `service`/init.
    fn link_up(&self) -> bool {
        self.state.lock().link_up()
    }
}

impl NetDevice for E1000eNet {
    fn name(&self) -> &str {
        self.name
    }

    fn mac(&self) -> MacAddr {
        self.mac
    }

    fn mtu(&self) -> usize {
        MTU
    }

    fn flags(&self) -> NetdevFlags {
        let mut flags = NetdevFlags::UP | NetdevFlags::BROADCAST | NetdevFlags::MULTICAST;
        if self.link_up() {
            flags |= NetdevFlags::RUNNING;
        }
        flags
    }

    fn send(&self, frame: &[u8]) -> KernelResult<()> {
        let mut state = self.state.lock();
        match state.transmit(frame) {
            Ok(()) => Ok(()),
            // El anillo TX tiene 15 huecos; un drenaje acotado suele liberar
            // los descriptores que QEMU ya completó antes de reintentar.
            Err(E1000eError::QueueFull) => {
                let _ = state.service();
                state.transmit(frame).map_err(KernelError::from)
            }
            Err(error) => Err(KernelError::from(error)),
        }
    }

    fn recv(&self, buf: &mut [u8]) -> KernelResult<Option<usize>> {
        let mut state = self.state.lock();
        // Recicla TX y refresca el link; un fallo de service no impide leer el
        // siguiente descriptor RX, que informa su propio error.
        let _ = state.service();
        state.receive(buf).map_err(KernelError::from)
    }
}

/// Localiza un 82574L/82574LA/82583V en el bus 0.
fn find_e1000e(config: &LegacyPciConfig) -> KernelResult<PciAddress> {
    for device in 0..=MAX_DEVICE {
        let first = PciAddress::new(PCI_BUS, device, 0)?;
        let vendor = config.vendor_id(first)?;
        if vendor == PCI_NO_VENDOR {
            continue;
        }
        let functions = if config.header_type(first)? & 0x80 != 0 {
            8
        } else {
            1
        };
        for function in 0..functions {
            let address = PciAddress::new(PCI_BUS, device, function)?;
            let vendor = config.vendor_id(address)?;
            if vendor == PCI_NO_VENDOR {
                continue;
            }
            if pci_ids::is_supported(vendor, config.device_id(address)?) {
                return Ok(address);
            }
        }
    }
    Err(KernelError::NotFound)
}

/// Habilita memoria y bus-master conservando el resto del registro command.
fn enable_pci(config: &mut LegacyPciConfig, address: PciAddress) -> KernelResult<()> {
    let command = config.read16(address, PCI_COMMAND)?;
    config.write16(
        address,
        PCI_COMMAND,
        command | PCI_COMMAND_MEMORY | PCI_COMMAND_BUS_MASTER,
    )
}

/// Decodifica y valida BAR0 antes de mapearla.
fn bar0(config: &mut LegacyPciConfig, address: PciAddress) -> KernelResult<(PhysAddr, u64)> {
    let bars = read_bars(config, address)?;
    let Bar::Memory { base, size, .. } = bars[0] else {
        return Err(KernelError::NotSupported);
    };
    let start = base.get();
    if size < MIN_BAR_BYTES
        || start == 0
        || !start.is_multiple_of(PAGE_BYTES)
        || start
            .checked_add(size)
            .is_none_or(|end| end > MAX_PHYS_EXCLUSIVE)
    {
        return Err(KernelError::Corrupted);
    }
    Ok((base, size))
}

/// Prueba PCI, mapea la BAR y arranca el controlador.
fn probe() -> Result<E1000eNet, ProbeError> {
    let mut config = LegacyPciConfig;
    let address = find_e1000e(&config).map_err(|error| ProbeError::new("pci", error))?;
    let ir_route = crate::iommu::interrupt_route(address.bdf());
    let (bar, bar_size) =
        bar0(&mut config, address).map_err(|error| ProbeError::new("bar", error))?;
    enable_pci(&mut config, address).map_err(|error| ProbeError::new("enable", error))?;

    let mut mapper =
        ActivePageTablesMapper::new().map_err(|error| ProbeError::new("mapper", error))?;
    let region = MmioRegion::map(&mut mapper, bar, bar_size)
        .map_err(|error| ProbeError::new("map", error))?;

    // 17 frames contiguos (~66 KiB): anillos y buffers de 16 descriptores.
    let dma = crate::init::with_frames(|frames| DmaBuffer::alloc(frames, DMA_FRAMES))
        .ok_or_else(|| ProbeError::new("dma", KernelError::NoMemory))?;

    let bars = read_bars(&mut config, address).map_err(|error| ProbeError::new("bars", error))?;

    // QEMU puede tardar en levantar el link; el fallback DHCP/estático del
    // stack tolera un arranque con `link=down`.
    let mut nic = E1000e::init_with_options(region, dma, InitOptions::default().allow_link_down())
        .map_err(|error| ProbeError::new("init", KernelError::from(error)))?;

    let apic_base = kernel_core::arch::x86_64::timer::apic_base();
    let apic_id = kernel_core::arch::x86_64::apic::LocalApic::new(apic_base).id() as u8;
    let vector = kernel_core::arch::x86_64::msi::MSI_VECTOR_BASE;
    let mut vectors = 0usize;
    if let Ok(Some(capability)) = find_capability(&config, address, CAP_ID_MSIX)
        && let Ok(mut msix) = MsixCapability::parse(&config, address, capability)
        && kernel_core::arch::x86_64::msi::register(vector, e1000e_irq).is_ok()
    {
        {
            let table_bar = usize::from(msix.table_bar());
            if let Some(Bar::Memory { base, size, .. }) = bars.get(table_bar).copied() {
                match MmioRegion::map(&mut mapper, base, size) {
                    Ok(mut table_window) => {
                        let message_vector = ir_route.map_or(vector, |route| route.vector);
                        match nic.enable_msix(
                            &mut config,
                            address,
                            &bars,
                            msix,
                            &mut table_window,
                            apic_id,
                            message_vector,
                        ) {
                            Ok(count) => {
                                vectors = count;
                                if let Some(route) = ir_route {
                                    // Replace the direct MSI-X message written
                                    // by `enable_msix` with the remappable
                                    // handle format consumed by VT-d.
                                    match MsixTable::new(&mut table_window, &msix).and_then(
                                        |mut table| {
                                            table.program(
                                                0,
                                                u64::from(vtd::msi_address_for_handle(
                                                    route.handle,
                                                )),
                                                vtd::msi_data_for_handle(route.handle),
                                            )
                                        },
                                    ) {
                                        Ok(()) => log_line("kernel: e1000e msix ir=1\n"),
                                        Err(error) => {
                                            let _ = msix.set_enabled(&mut config, address, false);
                                            vectors = 0;
                                            log_line("kernel: e1000e msix ir error=");
                                            log_line(crate::acpi::error_tag(error));
                                            log_line("\n");
                                        }
                                    }
                                }
                            }
                            Err(error) => {
                                log_line("kernel: e1000e msix error=");
                                log_line(crate::acpi::error_tag(KernelError::from(error)));
                                log_line("\n");
                            }
                        }
                    }
                    Err(error) => {
                        log_line("kernel: e1000e msix error=");
                        log_line(crate::acpi::error_tag(error));
                        log_line("\n");
                    }
                }
            }
        }
    }
    log_line("kernel: e1000e msix=");
    log_line(if vectors > 0 { "1" } else { "0" });
    log_line("\n");

    Ok(E1000eNet {
        name: "eth0",
        mac: MacAddr::new(nic.mac()),
        state: SpinLock::new(nic),
    })
}

fn log_line(text: &str) {
    crate::console::EARLY_CONSOLE.write_str(text);
}

/// Log de arranque `kernel: e1000e mac=... link=...`.
fn log_probe(device: &E1000eNet) {
    let mut mac = [0u8; 17];
    crate::virtio_net::format_mac(device.mac(), &mut mac);
    log_line("kernel: e1000e mac=");
    if let Ok(text) = core::str::from_utf8(&mac) {
        log_line(text);
    }
    log_line(if device.link_up() {
        " link=up\n"
    } else {
        " link=down\n"
    });
}

/// Inicializa una sola vez el adaptador e1000e.
///
/// Devuelve `Ok(None)` cuando no hay una función soportada; un dispositivo
/// presente pero inutilizable devuelve el error cacheado. El log de la primera
/// sonda es `kernel: e1000e mac=... link=...`, `kernel: e1000e none` o
/// `kernel: e1000e error stage=...`. Las llamadas repetidas no reescanear PCI
/// ni vuelven a escribir el log.
pub fn init() -> KernelResult<Option<Arc<E1000eNet>>> {
    let mut slot = E1000E.lock();
    match &*slot {
        ProbeState::Ready(device) => return Ok(device.as_ref().map(Arc::clone)),
        ProbeState::Failed(error) => return Err(*error),
        ProbeState::Unprobed => {}
    }

    match probe() {
        Ok(device) => {
            log_probe(&device);
            let device = Arc::new(device);
            *slot = ProbeState::Ready(Some(Arc::clone(&device)));
            Ok(Some(device))
        }
        Err(failure) if failure.error == KernelError::NotFound => {
            log_line("kernel: e1000e none\n");
            *slot = ProbeState::Ready(None);
            Ok(None)
        }
        Err(failure) => {
            log_line("kernel: e1000e error stage=");
            log_line(failure.stage);
            log_line("\n");
            *slot = ProbeState::Failed(failure.error);
            Err(failure.error)
        }
    }
}
