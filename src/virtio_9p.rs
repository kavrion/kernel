//! Driver legacy virtio-9p 0.9 sobre el transporte PCI de puertos de E/S.
//!
//! El driver busca en el bus PCI 0 el dispositivo legacy `1AF4:1009`, habilita
//! E/S y bus-master, negocia `VIRTIO_9P_MOUNT_TAG`, lee el mount tag de la
//! configuración del dispositivo y publica una única virtqueue split (índice
//! 0) en un buffer DMA contiguo de siete páginas. El anillo se dimensiona con
//! el Queue Size real del dispositivo (QEMU legacy suele anunciar 128) y usa
//! dos descriptores fijos encadenados: el 0 es el request legible por el
//! dispositivo y el 1 la response escribible por el dispositivo.
//!
//! El camino es síncrono y sin interrupciones: [`Virtio9p::request`] escribe el
//! mensaje 9P, publica el descriptor, notifica la cola y hace polling del used
//! ring. El estado mutable está protegido por un `SpinLock`, de modo que solo
//! hay una petición en vuelo. El `msize` queda acotado por el tamaño de los
//! buffers DMA: [`MAX_MSIZE`] bytes (cabecera 9P incluida); el cliente 9P debe
//! negociar un `msize` que no lo supere.
//!
//! El buffer DMA nunca se libera: `kernel-core` todavía no tiene un camino de
//! liberación de frames para `DmaBuffer`, así que sus siete frames quedan
//! reservados durante toda la vida del kernel.
//!
//! El transporte moderno (PCI `0x1049`, virtio 1.0) no está soportado.

use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{Ordering, fence};

use kernel_core::console::Console;
use kernel_core::dma::DmaBuffer;
use kernel_core::mem::PAGE_SIZE;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_drivers::driver::{PortIo, X86PortIo};
use kernel_drivers::pci::{LegacyPciConfig, MAX_DEVICE, PciAddress, PciConfig};
use kernel_drivers::virtio::{
    VIRTQ_AVAIL_ALIGN, VIRTQ_DESC_ALIGN, VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE, VirtqDesc, ninep,
    status,
};
use kernel_drivers::virtio_pci::{LegacyVirtioPci, legacy};
use kernel_fs::NinePChannel;

/// PCI command register offset.
const PCI_COMMAND: u16 = 0x04;
/// PCI command register: I/O space enable.
const PCI_COMMAND_IO: u16 = 1 << 0;
/// PCI command register: bus-master enable.
const PCI_COMMAND_BUS_MASTER: u16 = 1 << 2;
/// BAR0 configuration offset.
const PCI_BAR0: u16 = 0x10;
/// `0xFFFF` is the "no device" vendor ID.
const PCI_NO_VENDOR: u16 = 0xffff;
/// The driver only scans bus 0 (q35 root bus).
const PCI_BUS: u8 = 0;
/// Bytes from the I/O BAR base through the largest mount tag.
const CONFIG_WINDOW_BYTES: u32 =
    legacy::DEVICE_CONFIG as u32 + ninep::CONFIG_TAG as u32 + ninep::MAX_TAG_BYTES as u32;

/// Virtqueue used for the 9P channel.
const QUEUE_INDEX: u16 = 0;
/// Smallest queue size this driver accepts.
const MIN_QUEUE_SIZE: u16 = 8;
/// Largest queue size the seven-page layout can hold.
///
/// Legacy virtio has no queue-size negotiation: the device derives the
/// available and used ring offsets from its own Queue Size register (QEMU's
/// legacy virtio-9p reports 128), so the layout must follow that value.
const MAX_QUEUE_SIZE: u16 = 256;
/// Contiguous DMA frames backing the rings and both message buffers.
const DMA_FRAMES: usize = 7;

/// Maximum 9P message size supported by the transport.
///
/// This is the size of each DMA message buffer and includes the 9P header.
/// Requests and responses above it are rejected with `InvalidArgument`; the
/// client must negotiate an msize no larger than this value.
pub const MAX_MSIZE: usize = 8192;

/// Polling budget for a single request.
const MAX_POLL_ITERATIONS: u32 = 10_000_000;

/// Available-ring `idx` offset from the start of the available ring.
const AVAIL_IDX: usize = 2;
/// Available-ring `ring[]` offset from the start of the available ring.
const AVAIL_RING: usize = 4;
/// Used-ring `idx` offset from the start of the used ring.
const USED_IDX: usize = 2;
/// Used-ring `ring[]` offset from the start of the used ring.
const USED_RING: usize = 4;
/// One used-ring element is `{ id: u32, len: u32 }`.
const USED_ELEM_BYTES: usize = 8;

/// Descriptor 0 (request) is device-readable and chains to descriptor 1.
const DESC_REQUEST_FLAGS: u16 = VIRTQ_DESC_F_NEXT;
/// Descriptor 1 (response) is device-writable and ends the chain.
const DESC_RESPONSE_FLAGS: u16 = VIRTQ_DESC_F_WRITE;

static VIRTIO_9P: SpinLock<Option<Arc<Virtio9p>>> = SpinLock::new(None);

/// A bound legacy virtio-9p device.
pub struct Virtio9p {
    mount_tag: String,
    state: SpinLock<DeviceState>,
}

/// A completion from the used ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct UsedElement {
    id: u32,
    len: u32,
}

/// Mutable device state serialized by the driver lock.
struct DeviceState {
    transport: LegacyVirtioPci<X86PortIo>,
    dma: DmaBuffer,
    layout: RingLayout,
    avail_idx: u16,
    last_used: u16,
}

/// Byte offsets of the rings and message buffers inside the DMA window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RingLayout {
    /// Queue size used for the avail/used ring modulo.
    size: u16,
    /// Descriptor table offset (always zero).
    descriptors: usize,
    /// Available-ring offset.
    available: usize,
    /// Used-ring offset.
    used: usize,
    /// Request buffer offset.
    request: usize,
    /// Response buffer offset.
    response: usize,
    /// One past the last reserved byte.
    end: usize,
}

impl RingLayout {
    /// Build the layout for `size` descriptors, or `None` when it does not fit.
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
        let request = align_up(used + used_bytes, VIRTQ_DESC_ALIGN);
        let response = request + MAX_MSIZE;
        let end = response + MAX_MSIZE;
        if end > DMA_FRAMES * PAGE_SIZE {
            return None;
        }
        Some(Self {
            size,
            descriptors,
            available,
            used,
            request,
            response,
            end,
        })
    }
}

/// A queue size the device and the driver both accept.
const fn valid_queue_size(size: u16) -> bool {
    size >= MIN_QUEUE_SIZE && size <= MAX_QUEUE_SIZE && size.is_power_of_two()
}

/// Validate the device queue size.
///
/// The legacy transport has no queue-size negotiation: the device derives the
/// avail/used offsets from this same value, so a non-power-of-two or oversized
/// maximum cannot be rounded down without corrupting the ring geometry.
const fn choose_queue_size(max_size: u16) -> Option<u16> {
    if valid_queue_size(max_size) {
        Some(max_size)
    } else {
        None
    }
}

/// Reject empty or oversized requests and responses.
fn validate_request(request_len: usize, response_len: usize) -> KernelResult<()> {
    if request_len == 0 || response_len == 0 {
        return Err(KernelError::InvalidArgument);
    }
    if request_len > MAX_MSIZE || response_len > MAX_MSIZE {
        return Err(KernelError::InvalidArgument);
    }
    Ok(())
}

/// Validate a used-ring completion and return the response length.
///
/// The used element must identify the head of the two-descriptor chain (0) and
/// the device must not have written more bytes than the response buffer holds.
fn validate_completion(id: u32, used_len: u32, response_len: usize) -> KernelResult<usize> {
    let used_len = usize::try_from(used_len).map_err(|_| KernelError::Corrupted)?;
    if id != 0 || used_len > response_len || used_len > MAX_MSIZE {
        return Err(KernelError::Corrupted);
    }
    Ok(used_len)
}

/// Parse a length-prefixed mount tag from the legacy device config image.
///
/// The first two bytes are the little-endian tag length; the tag itself must
/// be non-empty, at most [`ninep::MAX_TAG_BYTES`] bytes and valid UTF-8.
fn parse_mount_tag(config: &[u8]) -> KernelResult<&str> {
    let prefix = config.get(..2).ok_or(KernelError::InvalidArgument)?;
    let len = usize::from(u16::from_le_bytes([prefix[0], prefix[1]]));
    if len == 0 || len > ninep::MAX_TAG_BYTES {
        return Err(KernelError::InvalidArgument);
    }
    let tag = config.get(2..2 + len).ok_or(KernelError::InvalidArgument)?;
    core::str::from_utf8(tag).map_err(|_| KernelError::InvalidArgument)
}

/// Read and validate the mount tag from the legacy device config.
fn read_mount_tag(transport: &mut LegacyVirtioPci<X86PortIo>) -> KernelResult<String> {
    let header = transport.read_device_config_u32(ninep::CONFIG_TAG_LEN);
    let tag_len = usize::from((header & 0xffff) as u16);
    if tag_len == 0 || tag_len > ninep::MAX_TAG_BYTES {
        return Err(KernelError::NotSupported);
    }

    let mut config = [0u8; ninep::MAX_TAG_BYTES + 2];
    let length = u16::try_from(tag_len).map_err(|_| KernelError::InvalidArgument)?;
    config[..2].copy_from_slice(&length.to_le_bytes());

    let base = transport.io_base();
    let first = base
        .checked_add(legacy::DEVICE_CONFIG + ninep::CONFIG_TAG)
        .ok_or(KernelError::InvalidArgument)?;
    for index in 0..tag_len {
        let offset = u16::try_from(index).map_err(|_| KernelError::InvalidArgument)?;
        let port = first
            .checked_add(offset)
            .ok_or(KernelError::InvalidArgument)?;
        let slot = config
            .get_mut(ninep::CONFIG_TAG as usize + index)
            .ok_or(KernelError::Corrupted)?;
        *slot = transport.io_mut().inb(port);
    }

    let config_end = ninep::CONFIG_TAG as usize + tag_len;
    let tag = parse_mount_tag(&config[..config_end]).map_err(|_| KernelError::NotSupported)?;
    Ok(String::from(tag))
}

fn align_up(value: usize, alignment: usize) -> usize {
    (value + alignment - 1) & !(alignment - 1)
}

/// Convert an optional DMA access into a corruption error.
fn checked<T>(value: Option<T>) -> KernelResult<T> {
    value.ok_or(KernelError::Corrupted)
}

fn log(message: &str) {
    crate::console::EARLY_CONSOLE.write_str(message);
}

/// Slot in the available ring used by `index`.
fn avail_slot(index: u16, size: u16) -> usize {
    usize::from(index % size)
}

/// Slot in the used ring used by `index`.
fn used_slot(index: u16, size: u16) -> usize {
    usize::from(index % size)
}

impl DeviceState {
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

    /// Publish the two-descriptor request/response chain and notify queue 0.
    fn submit(&mut self, data: &[u8], response_len: usize) -> KernelResult<()> {
        let request_len = u32::try_from(data.len()).map_err(|_| KernelError::InvalidArgument)?;
        let response_len = u32::try_from(response_len).map_err(|_| KernelError::InvalidArgument)?;
        let base = self.dma.phys().get();

        self.write_descriptor(
            0,
            VirtqDesc::new(
                base + self.layout.request as u64,
                request_len,
                DESC_REQUEST_FLAGS,
                1,
            ),
        )?;
        self.write_descriptor(
            1,
            VirtqDesc::new(
                base + self.layout.response as u64,
                response_len,
                DESC_RESPONSE_FLAGS,
                0,
            ),
        )?;
        checked(self.dma.copy_in(self.layout.request, data))?;

        let slot = avail_slot(self.avail_idx, self.layout.size);
        let ring = self.layout.available + AVAIL_RING + slot * 2;
        checked(self.dma.write_u16(ring, 0))?;
        self.avail_idx = self.avail_idx.wrapping_add(1);
        checked(
            self.dma
                .write_u16(self.layout.available + AVAIL_IDX, self.avail_idx),
        )?;
        fence(Ordering::SeqCst);
        self.transport.notify(QUEUE_INDEX);
        Ok(())
    }

    /// Poll the used ring until the device completes the request.
    fn wait(&mut self) -> KernelResult<UsedElement> {
        let used_idx_offset = self.layout.used + USED_IDX;
        let mut spins = 0u32;
        let mut used = checked(self.dma.read_u16(used_idx_offset))?;
        while used == self.last_used {
            spins += 1;
            if spins >= MAX_POLL_ITERATIONS {
                self.transport
                    .set_status(status::ACKNOWLEDGE | status::DRIVER | status::FAILED);
                return Err(KernelError::Timeout);
            }
            core::hint::spin_loop();
            used = checked(self.dma.read_u16(used_idx_offset))?;
        }
        fence(Ordering::SeqCst);

        let completed = self.last_used;
        if used != completed.wrapping_add(1) {
            self.last_used = used;
            return Err(KernelError::Corrupted);
        }
        let slot = used_slot(completed, self.layout.size);
        let element = self.layout.used + USED_RING + slot * USED_ELEM_BYTES;
        let id = checked(self.dma.read_u32(element))?;
        let len = checked(self.dma.read_u32(element + 4))?;
        self.last_used = used;

        // The legacy ISR is read-to-clear; no IRQ is routed, but clearing it
        // keeps the PCI interrupt line deasserted.
        let _ = self.transport.read_isr();
        Ok(UsedElement { id, len })
    }

    fn request(&mut self, request: &[u8], response: &mut [u8]) -> KernelResult<usize> {
        validate_request(request.len(), response.len())?;
        self.submit(request, response.len())?;
        let used = self.wait()?;
        let len = validate_completion(used.id, used.len, response.len())?;
        checked(
            self.dma
                .copy_out(self.layout.response, &mut response[..len]),
        )?;
        Ok(len)
    }
}

impl Virtio9p {
    /// Mount tag advertised by the device configuration.
    pub fn mount_tag(&self) -> &str {
        &self.mount_tag
    }
}

impl NinePChannel for Virtio9p {
    fn request(&self, request: &[u8], response: &mut [u8]) -> KernelResult<usize> {
        self.state.lock().request(request, response)
    }
}

/// Locate the legacy virtio-9p function on bus 0.
fn find_legacy_device(config: &LegacyPciConfig) -> KernelResult<PciAddress> {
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
            if config.vendor_id(address)? != ninep::PCI_VENDOR_ID {
                continue;
            }
            match config.device_id(address)? {
                ninep::PCI_DEVICE_ID_LEGACY => return Ok(address),
                ninep::PCI_DEVICE_ID_MODERN => {
                    log("kernel: virtio-9p modern not supported\n");
                    return Err(KernelError::NotSupported);
                }
                _ => {}
            }
        }
    }
    Err(KernelError::NotFound)
}

/// Probe and initialize a legacy virtio-9p device.
fn probe() -> KernelResult<Virtio9p> {
    let mut config = LegacyPciConfig;
    let address = find_legacy_device(&config)?;

    let bar = config.read32(address, PCI_BAR0)?;
    if bar & 1 == 0 {
        log("kernel: virtio-9p io bar required\n");
        return Err(KernelError::NotSupported);
    }
    let base = bar & !3;
    if base == 0 || base > 0x1_0000 - CONFIG_WINDOW_BYTES {
        log("kernel: virtio-9p invalid bar\n");
        return Err(KernelError::NotSupported);
    }

    let command = config.read16(address, PCI_COMMAND)?;
    config.write16(
        address,
        PCI_COMMAND,
        command | PCI_COMMAND_IO | PCI_COMMAND_BUS_MASTER,
    )?;

    // Allocate before touching the device so a failure leaves it reset.
    let dma = crate::init::with_frames(|frames| DmaBuffer::alloc(frames, DMA_FRAMES))
        .ok_or(KernelError::NoMemory)?;

    let mut transport = LegacyVirtioPci::new(base as u16, X86PortIo);
    transport.set_status(0);
    transport.set_status(status::ACKNOWLEDGE | status::DRIVER);

    // Legacy devices expose a single 32-bit feature page. The mount tag is
    // only valid when the device offers it, so negotiate that bit alone.
    let offered = transport.device_features();
    if offered & ninep::F_MOUNT_TAG == 0 {
        log("kernel: virtio-9p mount tag feature missing\n");
        transport.set_status(0);
        return Err(KernelError::NotSupported);
    }
    transport.set_driver_features(ninep::F_MOUNT_TAG);

    let max_size = transport.queue_max_size(QUEUE_INDEX);
    let size = match choose_queue_size(max_size) {
        Some(size) => size,
        None => {
            transport.set_status(0);
            return Err(KernelError::NotSupported);
        }
    };
    let layout = match RingLayout::for_size(size) {
        Some(layout) if layout.end <= dma.len() => layout,
        _ => {
            transport.set_status(0);
            return Err(KernelError::NoMemory);
        }
    };

    let mount_tag = match read_mount_tag(&mut transport) {
        Ok(tag) => tag,
        Err(_) => {
            transport.set_status(0);
            return Err(KernelError::NotSupported);
        }
    };

    transport.set_queue_pfn(QUEUE_INDEX, (dma.phys().get() >> 12) as u32);
    transport.set_status(status::ACKNOWLEDGE | status::DRIVER | status::DRIVER_OK);

    Ok(Virtio9p {
        mount_tag,
        state: SpinLock::new(DeviceState {
            transport,
            dma,
            layout,
            avail_idx: 0,
            last_used: 0,
        }),
    })
}

/// Inicializa una sola vez el driver legacy virtio-9p.
///
/// Devuelve `Ok(None)` cuando no hay dispositivo legacy. Un dispositivo
/// encontrado pero no soportado (transporte moderno, BAR, cola o mount tag
/// inválidos) produce un error. Las llamadas repetidas devuelven el
/// dispositivo ya inicializado sin reescanear PCI.
pub fn init() -> KernelResult<Option<Arc<Virtio9p>>> {
    let mut slot = VIRTIO_9P.lock();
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
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn prefixed(tag: &[u8]) -> Vec<u8> {
        let mut config = Vec::new();
        config.extend_from_slice(&(tag.len() as u16).to_le_bytes());
        config.extend_from_slice(tag);
        config
    }

    #[test]
    fn ninep_protocol_constants_match_the_legacy_contract() {
        assert_eq!(ninep::PCI_VENDOR_ID, 0x1af4);
        assert_eq!(ninep::PCI_DEVICE_ID_LEGACY, 0x1009);
        assert_eq!(ninep::PCI_DEVICE_ID_MODERN, 0x1049);
        assert_eq!(ninep::PCI_SUBSYSTEM_ID, 9);
        assert_eq!(ninep::F_MOUNT_TAG, 1);
        assert_eq!(MAX_MSIZE, 8192);
    }

    #[test]
    fn ring_layout_is_aligned_and_never_overlaps() {
        for size in [8u16, 16, 32, 64, 128, 256] {
            let layout = RingLayout::for_size(size).unwrap();
            let count = usize::from(size);
            let avail_bytes = 6 + 2 * count;
            let used_bytes = 6 + USED_ELEM_BYTES * count;

            assert_eq!(layout.descriptors, 0);
            assert_eq!(layout.available % VIRTQ_AVAIL_ALIGN, 0);
            assert_eq!(layout.used % PAGE_SIZE, 0);
            assert_eq!(layout.request % VIRTQ_DESC_ALIGN, 0);

            assert!(layout.available >= count * VIRTQ_DESC_ALIGN);
            assert!(layout.used >= layout.available + avail_bytes);
            assert!(layout.request >= layout.used + used_bytes);
            assert_eq!(layout.response, layout.request + MAX_MSIZE);
            assert_eq!(layout.end, layout.response + MAX_MSIZE);
            assert!(layout.end <= DMA_FRAMES * PAGE_SIZE);
        }
    }

    #[test]
    fn ring_layout_matches_the_fixed_offsets() {
        let medium = RingLayout::for_size(128).unwrap();
        assert_eq!(medium.available, 2048);
        assert_eq!(medium.used, 4096);
        assert_eq!(medium.request, 5136);
        assert_eq!(medium.response, 13328);
        assert_eq!(medium.end, 21520);

        let large = RingLayout::for_size(256).unwrap();
        assert_eq!(large.available, 4096);
        assert_eq!(large.used, 8192);
        assert_eq!(large.request, 10256);
        assert_eq!(large.response, 18448);
        assert_eq!(large.end, 26640);
        assert!(large.end <= DMA_FRAMES * PAGE_SIZE);
    }

    #[test]
    fn ring_layout_rejects_invalid_sizes() {
        for size in [0u16, 1, 2, 4, 7, 9, 127, 129, 512, 1024] {
            assert!(RingLayout::for_size(size).is_none(), "size {size}");
        }
    }

    #[test]
    fn queue_size_selection_requires_a_supported_power_of_two() {
        assert_eq!(choose_queue_size(0), None);
        assert_eq!(choose_queue_size(4), None);
        assert_eq!(choose_queue_size(7), None);
        assert_eq!(choose_queue_size(8), Some(8));
        assert_eq!(choose_queue_size(16), Some(16));
        assert_eq!(choose_queue_size(128), Some(128));
        assert_eq!(choose_queue_size(129), None);
        assert_eq!(choose_queue_size(256), Some(256));
        assert_eq!(choose_queue_size(512), None);
    }

    #[test]
    fn request_validation_rejects_empty_and_oversized_messages() {
        assert_eq!(validate_request(0, 1), Err(KernelError::InvalidArgument));
        assert_eq!(validate_request(1, 0), Err(KernelError::InvalidArgument));
        assert_eq!(
            validate_request(MAX_MSIZE + 1, 1),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(
            validate_request(1, MAX_MSIZE + 1),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(validate_request(1, 1), Ok(()));
        assert_eq!(validate_request(MAX_MSIZE, MAX_MSIZE), Ok(()));
    }

    #[test]
    fn completion_validation_checks_id_and_response_capacity() {
        assert_eq!(validate_completion(0, 0, 16), Ok(0));
        assert_eq!(validate_completion(0, 16, 16), Ok(16));
        assert_eq!(validate_completion(0, 17, 16), Err(KernelError::Corrupted));
        assert_eq!(validate_completion(1, 16, 16), Err(KernelError::Corrupted));
        assert_eq!(
            validate_completion(0, (MAX_MSIZE + 1) as u32, MAX_MSIZE),
            Err(KernelError::Corrupted)
        );
    }

    #[test]
    fn descriptor_chain_is_request_then_response() {
        assert_eq!(DESC_REQUEST_FLAGS, VIRTQ_DESC_F_NEXT);
        assert_eq!(DESC_RESPONSE_FLAGS, VIRTQ_DESC_F_WRITE);

        let request = VirtqDesc::new(0x1000, 64, DESC_REQUEST_FLAGS, 1);
        assert!(request.has_next());
        assert!(!request.is_write());

        let response = VirtqDesc::new(0x2000, 4096, DESC_RESPONSE_FLAGS, 0);
        assert!(!response.has_next());
        assert!(response.is_write());
    }

    #[test]
    fn mount_tag_parser_accepts_a_length_prefixed_utf8_tag() {
        let config = prefixed(b"hostshare");
        assert_eq!(parse_mount_tag(&config), Ok("hostshare"));

        let multibyte = prefixed("caf\u{e9}".as_bytes());
        assert_eq!(parse_mount_tag(&multibyte), Ok("caf\u{e9}"));
    }

    #[test]
    fn mount_tag_parser_rejects_missing_empty_oversized_and_invalid_tags() {
        assert_eq!(parse_mount_tag(&[]), Err(KernelError::InvalidArgument));
        assert_eq!(parse_mount_tag(&[1]), Err(KernelError::InvalidArgument));
        assert_eq!(
            parse_mount_tag(&prefixed(b"")),
            Err(KernelError::InvalidArgument)
        );

        let mut oversized = [0u8; 2];
        oversized.copy_from_slice(&((ninep::MAX_TAG_BYTES + 1) as u16).to_le_bytes());
        assert_eq!(
            parse_mount_tag(&oversized),
            Err(KernelError::InvalidArgument)
        );

        let truncated = [10, 0, b'a', b'b', b'c'];
        assert_eq!(
            parse_mount_tag(&truncated),
            Err(KernelError::InvalidArgument)
        );

        let invalid_utf8 = [1, 0, 0xff];
        assert_eq!(
            parse_mount_tag(&invalid_utf8),
            Err(KernelError::InvalidArgument)
        );
    }
}
