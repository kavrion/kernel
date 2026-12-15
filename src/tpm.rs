//! TPM 2.0 CRB integration: MMIO adapter, boot probe/measurement and
//! `/dev/tpm0` raw command device.
//!
//! The hardware-agnostic CRB state machine and TPM2 codecs live in
//! `kernel-drivers::tpm2`; this module adds only the safe transport over the
//! kernel's `MmioRegion` mapper, the boot sequence (GetCapability, PCR_Read,
//! SHA-256 PCR_Extend of a boot artifact into PCR 16) and a bounded
//! `CharDevice` for `/dev/tpm0` (10:224). Every failure is logged and never
//! blocks the boot path; the node is registered only after a successful
//! GetCapability probe.

mod sha256;

use alloc::sync::Arc;
use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_core::KernelError;
use kernel_core::arch::monotonic_nanos;
use kernel_core::console::Console;
use kernel_core::mem::PhysAddr;
use kernel_core::mmio::MmioRegion;
use kernel_core::sync::SpinLock;
use kernel_drivers::Tpm2;
use kernel_drivers::tpm2::commands::{
    TPM_CAP_TPM_PROPERTIES, TPM_PT_MANUFACTURER, TPM_PT_PCR_COUNT, TPM2_HEADER_SIZE,
};
use kernel_drivers::tpm2::crb::CRB_CONTROL_OFFSET;
use kernel_drivers::{
    CrbDriver, MMIO_WINDOW_SIZE, PcrSelection, TpmCapabilityResponse, TpmError, TpmResult,
    TpmTransport, get_capability_command, parse_get_capability_response, parse_pcr_extend_response,
    parse_pcr_read_response, pcr_extend_sha256_command, pcr_read_command,
};
use kernel_fs::DevFs;
use kernel_fs::char::CharDevice;

use crate::console::KernelConsole;
use crate::mmio_mapper::ActivePageTablesMapper;

/// Maximum TPM2 command/response buffer accepted through `/dev/tpm0`.
pub(crate) const TPM_MAX_BUFFER: usize = 4096;
/// Per-command CRB polling deadline in nanoseconds (500 ms).
const TPM_COMMAND_TIMEOUT_NS: u64 = 500_000_000;
/// Application PCR measured at boot (`TPM2_PCR_Extend` SHA-256).
pub(crate) const TPM_BOOT_PCR: u32 = 16;

/// Safe `TpmTransport` over one mapped uncached supervisor MMIO page.
struct MmioTpmTransport {
    region: MmioRegion,
}

impl TpmTransport for MmioTpmTransport {
    fn read32(&self, offset: usize) -> TpmResult<u32> {
        self.region.read_u32(offset).map_err(TpmError::from)
    }

    fn write32(&mut self, offset: usize, value: u32) -> TpmResult<()> {
        self.region.write_u32(offset, value).map_err(TpmError::from)
    }

    fn read_bytes(&self, offset: usize, out: &mut [u8]) -> TpmResult<()> {
        self.region.read_slice(offset, out).map_err(TpmError::from)
    }

    fn write_bytes(&mut self, offset: usize, data: &[u8]) -> TpmResult<()> {
        self.region
            .write_slice(offset, data)
            .map_err(TpmError::from)
    }
}

struct TpmDeviceState<T: TpmTransport> {
    driver: CrbDriver<T>,
    response: [u8; TPM_MAX_BUFFER],
    response_len: usize,
    read_pos: usize,
}

/// Bounded TPM2 command device for `/dev/tpm0` and boot measurements.
struct TpmDevice<T: TpmTransport> {
    state: SpinLock<TpmDeviceState<T>>,
}

impl<T: TpmTransport> TpmDevice<T> {
    fn new(driver: CrbDriver<T>) -> Self {
        Self {
            state: SpinLock::new(TpmDeviceState {
                driver,
                response: [0; TPM_MAX_BUFFER],
                response_len: 0,
                read_pos: 0,
            }),
        }
    }

    /// Execute one command into the shared response buffer and return its
    /// length. The caller holds the state lock via this helper.
    fn execute_locked(state: &mut TpmDeviceState<T>, command: &[u8]) -> TpmResult<usize> {
        let deadline = monotonic_nanos().saturating_add(TPM_COMMAND_TIMEOUT_NS);
        let mut now = || monotonic_nanos();
        state
            .driver
            .execute(command, &mut state.response, deadline, &mut now)
    }

    /// Run one boot-time command and copy the response into `out` without
    /// leaving a pending `/dev/tpm0` read result.
    fn execute_scratch(&self, command: &[u8], out: &mut [u8]) -> TpmResult<usize> {
        if command.len() > TPM_MAX_BUFFER {
            return Err(TpmError::CommandTooLarge);
        }
        let mut state = self.state.lock();
        let n = Self::execute_locked(&mut state, command)?;
        if n > out.len() {
            return Err(TpmError::ResponseBufferTooSmall);
        }
        out[..n].copy_from_slice(&state.response[..n]);
        state.response_len = 0;
        state.read_pos = 0;
        Ok(n)
    }

    /// Run one `/dev/tpm0` write command and keep the response for `read`.
    fn execute_for_read(&self, command: &[u8]) -> TpmResult<usize> {
        let mut state = self.state.lock();
        state.response_len = 0;
        state.read_pos = 0;
        let n = Self::execute_locked(&mut state, command)?;
        state.response_len = n;
        Ok(n)
    }

    fn capabilities(&self) -> TpmResult<TpmCapabilityResponse> {
        let command = get_capability_command(TPM_CAP_TPM_PROPERTIES, TPM_PT_MANUFACTURER, 64);
        let mut response = [0u8; 1024];
        let length = self.execute_scratch(&command, &mut response)?;
        parse_get_capability_response(&response[..length])
    }

    fn pcr_read(&self, pcr: u32) -> TpmResult<Vec<u8>> {
        let mut selection = PcrSelection::sha256();
        selection.set_pcr(pcr)?;
        let command = pcr_read_command(&selection);
        let mut response = [0u8; 512];
        let length = self.execute_scratch(&command, &mut response)?;
        let parsed = parse_pcr_read_response(&response[..length])?;
        Ok(parsed
            .digests
            .into_iter()
            .flat_map(|digest| digest.as_bytes().to_vec())
            .collect())
    }

    fn pcr_extend_sha256(&self, pcr: u32, digest: &[u8; 32]) -> TpmResult<()> {
        let command = pcr_extend_sha256_command(pcr, digest);
        let mut response = [0u8; 64];
        let length = self.execute_scratch(&command, &mut response)?;
        parse_pcr_extend_response(&response[..length])
    }
}

fn tpm_errno(error: TpmError) -> KernelError {
    match error {
        TpmError::InvalidArgument
        | TpmError::MalformedCommand
        | TpmError::CommandTooLarge
        | TpmError::Bounds
        | TpmError::MalformedResponse
        | TpmError::UnexpectedTag
        | TpmError::ResponseSizeInvalid
        | TpmError::ResponseBufferTooSmall => KernelError::Abi(Errno::EINVAL),
        _ => KernelError::Abi(Errno::EIO),
    }
}

impl<T: TpmTransport + Send> CharDevice for TpmDevice<T> {
    fn write(&self, _offset: u64, data: &[u8]) -> kernel_core::KernelResult<usize> {
        if data.len() < TPM2_HEADER_SIZE || data.len() > TPM_MAX_BUFFER {
            return Err(KernelError::Abi(Errno::EINVAL));
        }
        match self.execute_for_read(data) {
            Ok(_) => Ok(data.len()),
            Err(error) => Err(tpm_errno(error)),
        }
    }

    fn read(&self, _offset: u64, buffer: &mut [u8]) -> kernel_core::KernelResult<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let mut state = self.state.lock();
        if state.response_len == 0 || state.read_pos >= state.response_len {
            state.response_len = 0;
            state.read_pos = 0;
            return Err(KernelError::WouldBlock);
        }
        let available = state.response_len - state.read_pos;
        let count = available.min(buffer.len());
        buffer[..count].copy_from_slice(&state.response[state.read_pos..state.read_pos + count]);
        state.read_pos += count;
        if state.read_pos == state.response_len {
            state.response_len = 0;
            state.read_pos = 0;
        }
        Ok(count)
    }
}

fn error_tag(error: TpmError) -> &'static str {
    match error {
        TpmError::InvalidArgument => "invalid",
        TpmError::NotSupported => "unsupported",
        TpmError::Io => "io",
        TpmError::Timeout => "timeout",
        TpmError::Transport(_) => "transport",
        TpmError::MalformedCommand => "malformed-command",
        TpmError::MalformedResponse => "malformed-response",
        TpmError::UnexpectedTag => "unexpected-tag",
        TpmError::ResponseCode(_) => "response-code",
        TpmError::CommandTooLarge => "command-too-large",
        TpmError::ResponseSizeInvalid => "response-size",
        TpmError::ResponseBufferTooSmall => "response-buffer",
        TpmError::Bounds => "bounds",
        TpmError::RegisterInvalid => "register-invalid",
        TpmError::LocalityDenied => "locality-denied",
        TpmError::TpmNotReady => "tpm-not-ready",
        TpmError::DeviceError => "device-error",
    }
}

/// Probe the ACPI CRB TPM, measure a boot artifact and publish `/dev/tpm0`.
///
/// Called once after paging is active. A missing table/start method logs
/// `kernel: tpm2 none`/`error` and returns; every TPM error is non-fatal.
pub(crate) fn init(console: &KernelConsole, tpm2: Option<Tpm2>) {
    let Some(tpm2) = tpm2 else {
        console.write_str("kernel: tpm2 none\n");
        return;
    };
    if !tpm2.is_crb_polling() {
        console.write_str("kernel: tpm2 error start-method=");
        console.write_u64(u64::from(tpm2.start_method));
        console.write_str("\n");
        return;
    }
    let Some(base) = tpm2.control_address.checked_sub(CRB_CONTROL_OFFSET) else {
        console.write_str("kernel: tpm2 error control-address\n");
        return;
    };
    let mut mapper = match ActivePageTablesMapper::new() {
        Ok(mapper) => mapper,
        Err(_) => {
            console.write_str("kernel: tpm2 error mapper\n");
            return;
        }
    };
    let region = match MmioRegion::map(&mut mapper, PhysAddr::new(base), MMIO_WINDOW_SIZE as u64) {
        Ok(region) => region,
        Err(_) => {
            console.write_str("kernel: tpm2 error map\n");
            return;
        }
    };
    let transport = MmioTpmTransport { region };
    let driver = match CrbDriver::new(transport, tpm2.control_address) {
        Ok(driver) => driver,
        Err(error) => {
            console.write_str("kernel: tpm2 error ");
            console.write_str(error_tag(error));
            console.write_str("\n");
            return;
        }
    };
    let device = Arc::new(TpmDevice::new(driver));
    let capabilities = match device.capabilities() {
        Ok(capabilities) => capabilities,
        Err(error) => {
            console.write_str("kernel: tpm2 error getcap ");
            console.write_str(error_tag(error));
            console.write_str("\n");
            return;
        }
    };
    let manufacturer = capabilities.property(TPM_PT_MANUFACTURER).unwrap_or(0);
    let pcr_count = capabilities.property(TPM_PT_PCR_COUNT).unwrap_or(24);
    console.write_str("kernel: tpm2 ready crb=");
    console.write_hex(tpm2.control_address);
    console.write_str(" pcr_count=");
    console.write_u64(u64::from(pcr_count));
    console.write_str(" manufacturer=");
    console.write_hex(u64::from(manufacturer));
    console.write_str("\n");

    let interface: Arc<dyn CharDevice> = device.clone();
    if DevFs::register_tpm_device(interface).is_err() {
        console.write_str("kernel: tpm2 error devfs\n");
    }

    if pcr_count > TPM_BOOT_PCR {
        match device.pcr_read(TPM_BOOT_PCR) {
            Ok(digest) => {
                console.write_str("kernel: tpm2 pcr16 read bytes=");
                console.write_u64(digest.len() as u64);
                console.write_str("\n");
            }
            Err(error) => {
                console.write_str("kernel: tpm2 pcr-read error ");
                console.write_str(error_tag(error));
                console.write_str("\n");
            }
        }
        let artifact = crate::init::initramfs()
            .or_else(crate::init::kernel_image)
            .unwrap_or(crate::KERNEL_RELEASE.as_bytes());
        let digest = sha256::sha256(artifact);
        match device.pcr_extend_sha256(TPM_BOOT_PCR, &digest) {
            Ok(()) => console.write_str("kernel: tpm2 pcr16 extend ok\n"),
            Err(error) => {
                console.write_str("kernel: tpm2 pcr16 extend error ");
                console.write_str(error_tag(error));
                console.write_str("\n");
            }
        }
    } else {
        console.write_str("kernel: tpm2 pcr16 extend skipped pcr_count=");
        console.write_u64(u64::from(pcr_count));
        console.write_str("\n");
    }
}

#[cfg(test)]
mod tests;
