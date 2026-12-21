//! Driver legacy virtio-net 0.9 sobre el transporte PCI de puertos de E/S.
//!
//! El driver busca en el bus PCI 0 el dispositivo legacy `1AF4:1000`, habilita
//! E/S y bus-master, negocia `VIRTIO_NET_F_MAC` cuando el dispositivo lo ofrece
//! y publica dos colas split: la 0 para recepción y la 1 para envío. Cada cola
//! vive en su propio buffer DMA contiguo de cuatro páginas; el anillo se
//! dimensiona con el Queue Size real del dispositivo (QEMU legacy suele
//! anunciar 256) y deja una zona de datos de 2048 bytes.
//!
//! El camino es síncrono y sin interrupciones: [`VirtioNet::send`] publica un
//! descriptor TX y espera al used ring; [`VirtioNet::recv`] consulta el used
//! ring RX, copia la trama sin la cabecera virtio-net de 10 bytes y rearma el
//! descriptor. El estado mutable está protegido por un `SpinLock`, de modo que
//! solo hay una operación en vuelo sobre el dispositivo.
//!
//! Los buffers DMA nunca se liberan: `kernel-core` todavía no tiene un camino
//! de liberación de frames para `DmaBuffer`, así que sus ocho frames quedan
//! reservados durante toda la vida del kernel.
//!
//! La cabecera virtio-net se escribe a cero (sin offloads, GSO ni checksum) y
//! el dispositivo no usa buffers RX fusionables: cada recepción entrega una
//! trama completa precedida por esa cabecera.

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::sync::atomic::{Ordering, fence};

use kernel_core::console::Console;
use kernel_core::dma::DmaBuffer;
use kernel_core::mem::PAGE_SIZE;
use kernel_core::mmio::MmioRegion;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_drivers::driver::X86PortIo;
use kernel_drivers::pci::{LegacyPciConfig, PciAddress, PciConfig};
use kernel_drivers::virtio::{
    VIRTQ_AVAIL_ALIGN, VIRTQ_DESC_ALIGN, VIRTQ_DESC_F_WRITE, VirtqDesc, feature, net, status,
};
use kernel_drivers::virtio_pci::LegacyVirtioPci;
use kernel_drivers::virtio_pci_modern::{ModernVirtioPci, SplitQueue};
use kernel_net::{MacAddr, NetDevice, NetdevFlags};

/// Desplazamiento del registro de comandos PCI.
const PCI_COMMAND: u16 = 0x04;
/// Registro de comandos PCI: habilitación de E/S.
const PCI_COMMAND_IO: u16 = 1 << 0;
/// Registro de comandos PCI: habilitación de bus-master.
const PCI_COMMAND_BUS_MASTER: u16 = 1 << 2;
/// Desplazamiento de la configuración de BAR0.
const PCI_BAR0: u16 = 0x10;
/// `0xFFFF` es el vendor ID de "sin dispositivo".
/// El driver solo escanea el bus 0 (bus raíz de q35).
/// El último byte del registro legacy es `DEVICE_CONFIG + 8 - 1` (`0x1B`).
const LEGACY_WINDOW_BYTES: u32 = 0x1c;

/// Virtqueue usada para recepción.
const RX_QUEUE: u16 = 0;
/// Virtqueue usada para transmisión.
const TX_QUEUE: u16 = 1;
/// Tamaño de cola mínimo que acepta el driver.
const MIN_QUEUE_SIZE: u16 = 8;
/// Tamaño de cola máximo que cabe en el layout de cuatro páginas.
///
/// Virtio legacy no negocia el tamaño de cola: el dispositivo deriva los
/// desplazamientos de los anillos available y used de su propio registro
/// Queue Size (QEMU legacy virtio-net anuncia 256), así que el layout debe
/// seguir ese valor.
const MAX_QUEUE_SIZE: u16 = 256;
/// Frames DMA contiguos que respaldan una cola (anillos y buffer de datos).
const DMA_FRAMES: usize = 4;
/// Tamaño de un buffer de datos RX o TX.
const DATA_BUFFER_BYTES: usize = 2048;
/// Cabecera `virtio_net_hdr_v1` (con `num_buffers`) que exige virtio 1.0.
const MODERN_HEADER_SIZE: usize = 12;
/// Presupuesto de polling para una transmisión.
const MAX_POLL_ITERATIONS: u32 = 10_000_000;

/// Desplazamiento de `idx` desde el inicio del anillo available.
const AVAIL_IDX: usize = 2;
/// Desplazamiento de `ring[]` desde el inicio del anillo available.
const AVAIL_RING: usize = 4;
/// Desplazamiento de `idx` desde el inicio del anillo used.
const USED_IDX: usize = 2;
/// Desplazamiento de `ring[]` desde el inicio del anillo used.
const USED_RING: usize = 4;
/// Un elemento del anillo used es `{ id: u32, len: u32 }`.
const USED_ELEM_BYTES: usize = 8;

/// El descriptor RX 0 apunta al buffer de datos y lo escribe el dispositivo.
const RX_DESC_FLAGS: u16 = VIRTQ_DESC_F_WRITE;
/// El descriptor TX 0 es legible por el dispositivo y no encadena.
const TX_DESC_FLAGS: u16 = 0;

/// Registro global del dispositivo inicializado.
static VIRTIO_NET: SpinLock<Option<Arc<VirtioNet>>> = SpinLock::new(None);

/// Cabecera legacy `virtio_net_hdr` sin buffers RX fusionables (10 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct NetHeader {
    flags: u8,
    gso_type: u8,
    hdr_len: u16,
    gso_size: u16,
    csum_start: u16,
    csum_offset: u16,
}

impl NetHeader {
    /// Cabecera a cero: sin offloads, GSO ni checksum.
    const ZERO: Self = Self {
        flags: 0,
        gso_type: 0,
        hdr_len: 0,
        gso_size: 0,
        csum_start: 0,
        csum_offset: 0,
    };

    /// Representación wire en little-endian.
    fn to_bytes(self) -> [u8; net::VIRTIO_NET_HDR_SIZE] {
        let hdr_len = self.hdr_len.to_le_bytes();
        let gso_size = self.gso_size.to_le_bytes();
        let csum_start = self.csum_start.to_le_bytes();
        let csum_offset = self.csum_offset.to_le_bytes();
        [
            self.flags,
            self.gso_type,
            hdr_len[0],
            hdr_len[1],
            gso_size[0],
            gso_size[1],
            csum_start[0],
            csum_start[1],
            csum_offset[0],
            csum_offset[1],
        ]
    }
}

/// Desplazamientos de bytes de los anillos y del buffer de datos en una
/// ventana DMA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RingLayout {
    /// Tamaño de cola usado para el módulo de los anillos avail/used.
    size: u16,
    /// Desplazamiento de la tabla de descriptores (siempre cero).
    descriptors: usize,
    /// Desplazamiento del anillo available.
    available: usize,
    /// Desplazamiento del anillo used.
    used: usize,
    /// Desplazamiento del buffer de datos.
    data: usize,
    /// Un byte después del último byte reservado.
    end: usize,
}

impl RingLayout {
    /// Construye el layout para `size` descriptores, o `None` si no cabe.
    fn for_size(size: u16) -> Option<Self> {
        if !valid_queue_size(size) {
            return None;
        }
        let count = usize::from(size);
        let descriptors = 0;
        let available = align_up(count * VIRTQ_DESC_ALIGN, VIRTQ_AVAIL_ALIGN);
        let available_bytes = 6 + 2 * count;
        let used = align_up(available + available_bytes, PAGE_SIZE);
        let used_bytes = 6 + USED_ELEM_BYTES * count;
        let data = align_up(used + used_bytes, VIRTQ_DESC_ALIGN);
        let end = data + DATA_BUFFER_BYTES;
        if end > DMA_FRAMES * PAGE_SIZE {
            return None;
        }
        Some(Self {
            size,
            descriptors,
            available,
            used,
            data,
            end,
        })
    }
}

/// Tamaño de cola que aceptan tanto el dispositivo como el driver.
const fn valid_queue_size(size: u16) -> bool {
    size >= MIN_QUEUE_SIZE && size <= MAX_QUEUE_SIZE && size.is_power_of_two()
}

/// Valida el tamaño de cola del dispositivo.
///
/// El transporte legacy no negocia el tamaño de cola: el dispositivo deriva
/// los desplazamientos avail/used de este mismo valor, así que un máximo que
/// no sea potencia de dos o demasiado grande no puede redondearse sin corromper
/// la geometría de los anillos.
const fn choose_queue_size(max_size: u16) -> Option<u16> {
    if valid_queue_size(max_size) {
        Some(max_size)
    } else {
        None
    }
}

/// Rechaza tramas vacías y tramas mayores que MTU + cabecera Ethernet.
const fn valid_frame_len(len: usize) -> bool {
    len != 0 && len <= net::MAX_FRAME_SIZE
}

/// Longitud del descriptor para una trama TX, o `None` si no cabe.
fn tx_descriptor_len(frame_len: usize, header_size: usize) -> Option<u32> {
    if !valid_frame_len(frame_len) {
        return None;
    }
    let total = header_size.checked_add(frame_len)?;
    if total > DATA_BUFFER_BYTES {
        return None;
    }
    u32::try_from(total).ok()
}

/// Longitud de trama de un completion del used ring, sin la cabecera.
fn frame_len_from_used(used_len: u32, header_size: usize) -> Option<usize> {
    let used_len = usize::try_from(used_len).ok()?;
    if !(header_size..=DATA_BUFFER_BYTES).contains(&used_len) {
        return None;
    }
    Some(used_len - header_size)
}

/// Ensambla la MAC desde los dos dwords de configuración en el offset 0.
fn mac_from_config(low: u32, high: u32) -> MacAddr {
    let low = low.to_le_bytes();
    let high = high.to_le_bytes();
    MacAddr::new([low[0], low[1], low[2], low[3], high[0], high[1]])
}

/// Escribe `mac` como `aa:bb:cc:dd:ee:ff` en `out`.
pub(crate) fn format_mac(mac: MacAddr, out: &mut [u8; 17]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (index, byte) in mac.octets().iter().copied().enumerate() {
        let base = index * 3;
        out[base] = HEX[usize::from(byte >> 4)];
        out[base + 1] = HEX[usize::from(byte & 0x0f)];
        if index < 5 {
            out[base + 2] = b':';
        }
    }
}

/// Slot del anillo available usado por `index`.
fn avail_slot(index: u16, size: u16) -> usize {
    usize::from(index % size)
}

/// Slot del anillo used usado por `index`.
fn used_slot(index: u16, size: u16) -> usize {
    usize::from(index % size)
}

const fn align_up(value: usize, alignment: usize) -> usize {
    (value + alignment - 1) & !(alignment - 1)
}

/// Convierte un acceso DMA opcional en un error de corrupción.
fn checked<T>(value: Option<T>) -> KernelResult<T> {
    value.ok_or(KernelError::Corrupted)
}

fn log(message: &str) {
    crate::console::EARLY_CONSOLE.write_str(message);
}

/// Un completion del anillo used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct UsedElement {
    id: u32,
    len: u32,
}

/// Una virtqueue split con su propia ventana DMA.
struct Queue {
    dma: DmaBuffer,
    layout: RingLayout,
    header_size: usize,
    avail_idx: u16,
    last_used: u16,
}

impl Queue {
    fn new(dma: DmaBuffer, layout: RingLayout, header_size: usize) -> Self {
        Self {
            dma,
            layout,
            header_size,
            avail_idx: 0,
            last_used: 0,
        }
    }

    fn write_descriptor(&mut self, index: usize, descriptor: VirtqDesc) -> KernelResult<()> {
        let offset = self.layout.descriptors + index * VIRTQ_DESC_ALIGN;
        checked(self.dma.write_u32(offset, descriptor.addr as u32))?;
        checked(
            self.dma
                .write_u32(offset + 4, (descriptor.addr >> 32) as u32),
        )?;
        checked(self.dma.write_u32(offset + 8, descriptor.len))?;
        checked(self.dma.write_u16(offset + 12, descriptor.flags))?;
        checked(self.dma.write_u16(offset + 14, descriptor.next))?;
        Ok(())
    }

    /// Publica el descriptor 0 en el anillo available.
    fn publish(&mut self, head: u16) -> KernelResult<()> {
        let slot = avail_slot(self.avail_idx, self.layout.size);
        let ring = self.layout.available + AVAIL_RING + slot * 2;
        checked(self.dma.write_u16(ring, head))?;
        self.avail_idx = self.avail_idx.wrapping_add(1);
        checked(
            self.dma
                .write_u16(self.layout.available + AVAIL_IDX, self.avail_idx),
        )?;
        Ok(())
    }

    /// Apunta el descriptor 0 al buffer RX completo y lo publica.
    fn submit_rx(&mut self) -> KernelResult<()> {
        let base = self.dma.phys().get();
        let addr = base + self.layout.data as u64;
        let len = u32::try_from(DATA_BUFFER_BYTES).map_err(|_| KernelError::InvalidArgument)?;
        self.write_descriptor(0, VirtqDesc::new(addr, len, RX_DESC_FLAGS, 0))?;
        self.publish(0)
    }

    /// Escribe cabecera y trama en el buffer TX y publica el descriptor 0.
    fn submit_tx(&mut self, frame: &[u8]) -> KernelResult<()> {
        let len = tx_descriptor_len(frame.len(), self.header_size)
            .ok_or(KernelError::InvalidArgument)?;
        let legacy = NetHeader::ZERO.to_bytes();
        let modern = [0u8; MODERN_HEADER_SIZE];
        let header: &[u8] = if self.header_size == net::VIRTIO_NET_HDR_SIZE {
            &legacy
        } else {
            &modern
        };
        checked(
            self.dma
                .copy_in(self.layout.data, &header[..self.header_size]),
        )?;
        checked(
            self.dma
                .copy_in(self.layout.data + self.header_size, frame),
        )?;
        let base = self.dma.phys().get();
        let addr = base + self.layout.data as u64;
        self.write_descriptor(0, VirtqDesc::new(addr, len, TX_DESC_FLAGS, 0))?;
        self.publish(0)
    }

    /// Devuelve el siguiente completion RX sin rearmar el descriptor.
    fn take_rx(&mut self) -> KernelResult<Option<UsedElement>> {
        let used_idx = self.layout.used + USED_IDX;
        let used = checked(self.dma.read_u16(used_idx))?;
        if used == self.last_used {
            return Ok(None);
        }
        if used != self.last_used.wrapping_add(1) {
            self.last_used = used;
            return Err(KernelError::Corrupted);
        }
        fence(Ordering::SeqCst);
        let slot = used_slot(self.last_used, self.layout.size);
        let element = self.layout.used + USED_RING + slot * USED_ELEM_BYTES;
        let id = checked(self.dma.read_u32(element))?;
        let len = checked(self.dma.read_u32(element + 4))?;
        self.last_used = used;
        Ok(Some(UsedElement { id, len }))
    }

    /// Hace polling del anillo used hasta que el dispositivo completa el TX.
    fn wait_tx(&mut self) -> KernelResult<()> {
        let used_idx = self.layout.used + USED_IDX;
        let mut spins = 0u32;
        loop {
            let used = checked(self.dma.read_u16(used_idx))?;
            if used != self.last_used {
                let completed = self.last_used;
                self.last_used = used;
                if used != completed.wrapping_add(1) {
                    return Err(KernelError::Corrupted);
                }
                fence(Ordering::SeqCst);
                let slot = used_slot(completed, self.layout.size);
                let element = self.layout.used + USED_RING + slot * USED_ELEM_BYTES;
                let id = checked(self.dma.read_u32(element))?;
                if id != 0 {
                    return Err(KernelError::Corrupted);
                }
                return Ok(());
            }
            spins += 1;
            if spins >= MAX_POLL_ITERATIONS {
                return Err(KernelError::Timeout);
            }
            core::hint::spin_loop();
        }
    }
}

enum NetTransport {
    Legacy(LegacyVirtioPci<X86PortIo>),
    Modern {
        transport: Box<ModernVirtioPci<MmioRegion>>,
        rx: Box<SplitQueue>,
        tx: Box<SplitQueue>,
    },
}

impl NetTransport {
    fn notify_rx(&mut self) -> KernelResult<()> {
        match self {
            Self::Legacy(transport) => {
                transport.notify(RX_QUEUE);
                Ok(())
            }
            Self::Modern { transport, rx, .. } => transport.notify(rx),
        }
    }

    fn notify_tx(&mut self) -> KernelResult<()> {
        match self {
            Self::Legacy(transport) => {
                transport.notify(TX_QUEUE);
                Ok(())
            }
            Self::Modern { transport, tx, .. } => transport.notify(tx),
        }
    }

    fn read_isr(&mut self) {
        match self {
            Self::Legacy(transport) => {
                let _ = transport.read_isr();
            }
            Self::Modern { transport, .. } => {
                let _ = transport.read_isr();
            }
        }
    }

    fn fail(&mut self) {
        let value = status::ACKNOWLEDGE | status::DRIVER | status::FAILED;
        match self {
            Self::Legacy(transport) => transport.set_status(value),
            Self::Modern { transport, .. } => {
                let _ = transport.set_status(value);
            }
        }
    }
}

/// Estado mutable del dispositivo serializado por el lock del driver.
struct DeviceState {
    transport: NetTransport,
    rx: Queue,
    tx: Queue,
}

impl DeviceState {
    fn send(&mut self, frame: &[u8]) -> KernelResult<()> {
        self.tx.submit_tx(frame)?;
        fence(Ordering::SeqCst);
        self.transport.notify_tx()?;
        let result = self.tx.wait_tx();
        self.transport.read_isr();
        if result == Err(KernelError::Timeout) {
            self.transport.fail();
        }
        result
    }

    fn recv(&mut self, buf: &mut [u8]) -> KernelResult<Option<usize>> {
        let Some(used) = self.rx.take_rx()? else {
            return Ok(None);
        };
        self.transport.read_isr();
        let result = match frame_len_from_used(used.len, self.rx.header_size) {
            Some(frame_len) if used.id == 0 && frame_len <= buf.len() => {
                let offset = self.rx.layout.data + self.rx.header_size;
                checked(self.rx.dma.copy_out(offset, &mut buf[..frame_len]))
                    .map(|()| Some(frame_len))
            }
            Some(_) if used.id == 0 => Err(KernelError::InvalidArgument),
            _ => Err(KernelError::Corrupted),
        };

        // Rearma antes de volver para que un buffer de usuario corto o un
        // completion malformado nunca detengan la cola de recepción.
        self.rx.submit_rx()?;
        fence(Ordering::SeqCst);
        self.transport.notify_rx()?;
        result
    }
}

/// Dispositivo legacy virtio-net enlazado.
pub struct VirtioNet {
    name: &'static str,
    mac: MacAddr,
    state: SpinLock<DeviceState>,
}

impl NetDevice for VirtioNet {
    fn name(&self) -> &str {
        self.name
    }

    fn mac(&self) -> MacAddr {
        self.mac
    }

    fn mtu(&self) -> usize {
        net::MTU
    }

    fn flags(&self) -> NetdevFlags {
        NetdevFlags::UP | NetdevFlags::BROADCAST | NetdevFlags::RUNNING
    }

    fn send(&self, frame: &[u8]) -> KernelResult<()> {
        self.state.lock().send(frame)
    }

    fn recv(&self, buf: &mut [u8]) -> KernelResult<Option<usize>> {
        self.state.lock().recv(buf)
    }
}

enum NetDeviceKind {
    Legacy,
    Modern,
}

/// Localiza la primera función virtio-net en la jerarquía PCI.
fn find_device() -> KernelResult<(PciAddress, NetDeviceKind)> {
    let device = crate::pci::find_first(|device| {
        device.vendor == net::PCI_VENDOR_ID
            && (device.device == net::PCI_DEVICE_ID_LEGACY
                || device.device == net::PCI_DEVICE_ID_MODERN)
    })?;
    let kind = if device.device == net::PCI_DEVICE_ID_MODERN {
        NetDeviceKind::Modern
    } else {
        NetDeviceKind::Legacy
    };
    Ok((device.address, kind))
}

fn probe_legacy(address: PciAddress) -> KernelResult<VirtioNet> {
    let mut config = LegacyPciConfig;
    let bar = config.read32(address, PCI_BAR0)?;
    if bar & 1 == 0 {
        log("kernel: virtio-net io bar required\n");
        return Err(KernelError::NotSupported);
    }
    let base = bar & !3;
    if base == 0 || base > 0x1_0000 - LEGACY_WINDOW_BYTES {
        log("kernel: virtio-net invalid bar\n");
        return Err(KernelError::NotSupported);
    }

    let command = config.read16(address, PCI_COMMAND)?;
    config.write16(
        address,
        PCI_COMMAND,
        command | PCI_COMMAND_IO | PCI_COMMAND_BUS_MASTER,
    )?;

    let rx_dma = crate::init::with_frames(|frames| DmaBuffer::alloc(frames, DMA_FRAMES))
        .ok_or(KernelError::NoMemory)?;
    let tx_dma = crate::init::with_frames(|frames| DmaBuffer::alloc(frames, DMA_FRAMES))
        .ok_or(KernelError::NoMemory)?;

    let mut transport = LegacyVirtioPci::new(base as u16, X86PortIo);
    transport.set_status(0);
    transport.set_status(status::ACKNOWLEDGE | status::DRIVER);

    let offered = transport.device_features();
    transport.set_driver_features(offered & net::F_MAC);

    let rx_size = match choose_queue_size(transport.queue_max_size(RX_QUEUE)) {
        Some(size) => size,
        None => {
            transport.set_status(0);
            return Err(KernelError::NotSupported);
        }
    };
    let tx_size = match choose_queue_size(transport.queue_max_size(TX_QUEUE)) {
        Some(size) => size,
        None => {
            transport.set_status(0);
            return Err(KernelError::NotSupported);
        }
    };

    let rx_layout = match RingLayout::for_size(rx_size) {
        Some(layout) if layout.end <= rx_dma.len() => layout,
        _ => {
            transport.set_status(0);
            return Err(KernelError::NoMemory);
        }
    };
    let tx_layout = match RingLayout::for_size(tx_size) {
        Some(layout) if layout.end <= tx_dma.len() => layout,
        _ => {
            transport.set_status(0);
            return Err(KernelError::NoMemory);
        }
    };

    transport.set_queue_pfn(RX_QUEUE, (rx_dma.phys().get() >> 12) as u32);
    transport.set_queue_pfn(TX_QUEUE, (tx_dma.phys().get() >> 12) as u32);

    let low = transport.read_device_config_u32(net::MAC_OFFSET);
    let high = transport.read_device_config_u32(net::MAC_OFFSET + 4);
    let mac = mac_from_config(low, high);

    transport.set_status(status::ACKNOWLEDGE | status::DRIVER | status::DRIVER_OK);

    let header_size = net::VIRTIO_NET_HDR_SIZE;
    let mut rx = Queue::new(rx_dma, rx_layout, header_size);
    let tx = Queue::new(tx_dma, tx_layout, header_size);
    if let Err(error) = rx.submit_rx() {
        transport.set_status(0);
        return Err(error);
    }
    fence(Ordering::SeqCst);
    transport.notify(RX_QUEUE);

    Ok(VirtioNet {
        name: "eth0",
        mac,
        state: SpinLock::new(DeviceState {
            transport: NetTransport::Legacy(transport),
            rx,
            tx,
        }),
    })
}

fn probe_modern(address: PciAddress) -> KernelResult<VirtioNet> {
    let mut modern = crate::virtio_modern::open(address)?;
    modern.reset()?;
    modern.set_status(status::ACKNOWLEDGE | status::DRIVER)?;
    let _negotiated = modern.negotiate_features(
        feature::VERSION_1 | u64::from(net::F_MAC),
        true,
    )?;
    if modern.num_queues()? < 2 {
        let _ = modern.reset();
        return Err(KernelError::NotSupported);
    }
    let rx_max = modern.queue_max_size(RX_QUEUE)?;
    let tx_max = modern.queue_max_size(TX_QUEUE)?;
    let rx_size = crate::virtio_modern::pick_queue_size(rx_max, MAX_QUEUE_SIZE)
        .ok_or(KernelError::NotSupported)?;
    let tx_size = crate::virtio_modern::pick_queue_size(tx_max, MAX_QUEUE_SIZE)
        .ok_or(KernelError::NotSupported)?;
    let rx_layout = RingLayout::for_size(rx_size).ok_or(KernelError::NoMemory)?;
    let tx_layout = RingLayout::for_size(tx_size).ok_or(KernelError::NoMemory)?;
    let rx_dma = crate::init::with_frames(|frames| DmaBuffer::alloc(frames, DMA_FRAMES))
        .ok_or(KernelError::NoMemory)?;
    let tx_dma = crate::init::with_frames(|frames| DmaBuffer::alloc(frames, DMA_FRAMES))
        .ok_or(KernelError::NoMemory)?;
    if rx_layout.end > rx_dma.len() || tx_layout.end > tx_dma.len() {
        let _ = modern.reset();
        return Err(KernelError::NoMemory);
    }
    let rx_base = rx_dma.phys().get();
    let tx_base = tx_dma.phys().get();
    let rx_queue = crate::virtio_modern::build_queue(
        RX_QUEUE,
        rx_size,
        rx_base,
        rx_layout.descriptors,
        rx_layout.available,
        rx_layout.used,
    )?;
    let tx_queue = crate::virtio_modern::build_queue(
        TX_QUEUE,
        tx_size,
        tx_base,
        tx_layout.descriptors,
        tx_layout.available,
        tx_layout.used,
    )?;
    let rx_split = modern.setup_queue(&rx_queue)?;
    let tx_split = modern.setup_queue(&tx_queue)?;
    modern.set_status(
        status::ACKNOWLEDGE | status::DRIVER | status::FEATURES_OK | status::DRIVER_OK,
    )?;
    let mut mac_bytes = [0u8; net::MAC_SIZE];
    modern.read_device_config_slice(usize::from(net::MAC_OFFSET), &mut mac_bytes)?;
    let mac = MacAddr::new(mac_bytes);

    let header_size = MODERN_HEADER_SIZE;
    let mut rx = Queue::new(rx_dma, rx_layout, header_size);
    let tx = Queue::new(tx_dma, tx_layout, header_size);
    let mut transport = NetTransport::Modern {
        transport: Box::new(modern),
        rx: Box::new(rx_split),
        tx: Box::new(tx_split),
    };
    if let Err(error) = rx.submit_rx() {
        transport.fail();
        return Err(error);
    }
    fence(Ordering::SeqCst);
    transport.notify_rx()?;

    Ok(VirtioNet {
        name: "eth0",
        mac,
        state: SpinLock::new(DeviceState { transport, rx, tx }),
    })
}

/// Prueba e inicializa un dispositivo virtio-net legacy o moderno.
fn probe() -> KernelResult<VirtioNet> {
    let (address, kind) = find_device()?;
    match kind {
        NetDeviceKind::Legacy => probe_legacy(address),
        NetDeviceKind::Modern => probe_modern(address),
    }
}

/// Inicializa una sola vez el driver legacy virtio-net.
///
/// Devuelve `Ok(None)` cuando no hay dispositivo legacy. Un dispositivo
/// encontrado pero no soportado (transporte moderno, BAR o cola inutilizable)
/// produce un error. Las llamadas repetidas devuelven el dispositivo ya
/// inicializado sin reescanear PCI ni rearmar las colas.
pub fn init() -> KernelResult<Option<Arc<VirtioNet>>> {
    let mut slot = VIRTIO_NET.lock();
    if let Some(device) = slot.as_ref() {
        return Ok(Some(Arc::clone(device)));
    }
    match probe() {
        Ok(device) => {
            let device = Arc::new(device);
            *slot = Some(Arc::clone(&device));
            Ok(Some(device))
        }
        Err(KernelError::NotFound) => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests;
