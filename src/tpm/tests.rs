//! Host tests for the TPM CRB device adapter and boot commands.

use alloc::vec;
use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_core::KernelError;
use kernel_drivers::tpm2::commands::{
    TPM_CAP_TPM_PROPERTIES, TPM_CC_GET_CAPABILITY, TPM_CC_PCR_EXTEND, TPM_CC_PCR_READ,
    TPM_CC_STARTUP, TPM_PT_MANUFACTURER, TPM_PT_PCR_COUNT, TPM2_HEADER_SIZE, TPM2_ST_NO_SESSIONS,
    startup_command,
};
use kernel_drivers::tpm2::crb::{
    CRB_CTRL_CMD_HADDR, CRB_CTRL_CMD_LADDR, CRB_CTRL_CMD_SIZE, CRB_CTRL_REQ,
    CRB_CTRL_REQ_CMD_READY, CRB_CTRL_RSP_ADDR_HI, CRB_CTRL_RSP_ADDR_LO, CRB_CTRL_RSP_SIZE,
    CRB_CTRL_START, CRB_CTRL_START_INVOKE, CRB_CTRL_STS, CRB_CTRL_STS_TPM_IDLE,
    CRB_DATA_BUFFER_OFFSET, CRB_LOC_CTRL, CRB_LOC_CTRL_RELINQUISH, CRB_LOC_CTRL_REQUEST_ACCESS,
    CRB_LOC_STATE, CRB_LOC_STATE_TPM_REG_VALID_STS, CRB_LOC_STS, CRB_LOC_STS_GRANTED,
};
use kernel_drivers::{CrbDriver, MMIO_WINDOW_SIZE, TpmResult, TpmTransport};

use super::*;

const BASE: u64 = 0xFED4_0000;
const CONTROL: u64 = BASE + CRB_CONTROL_OFFSET;
const CAPACITY: u32 = (MMIO_WINDOW_SIZE - CRB_DATA_BUFFER_OFFSET) as u32;

struct MockCrb {
    mem: [u8; MMIO_WINDOW_SIZE],
    response: Vec<u8>,
    command: Vec<u8>,
    automatic: bool,
}

fn read_word(mem: &[u8], offset: usize) -> u32 {
    let mut bytes = [0u8; 4];
    bytes.copy_from_slice(&mem[offset..offset + 4]);
    u32::from_le_bytes(bytes)
}

fn write_word(mem: &mut [u8], offset: usize, value: u32) {
    mem[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

impl MockCrb {
    fn new() -> Self {
        let mut mock = Self {
            mem: [0u8; MMIO_WINDOW_SIZE],
            response: Vec::new(),
            command: Vec::new(),
            automatic: false,
        };
        mock.write_reg(CRB_LOC_STATE, CRB_LOC_STATE_TPM_REG_VALID_STS);
        mock.write_reg(CRB_CTRL_STS, CRB_CTRL_STS_TPM_IDLE);
        mock.write_reg(CRB_CTRL_CMD_SIZE, CAPACITY);
        mock.write_reg(CRB_CTRL_RSP_SIZE, CAPACITY);
        let address = BASE + CRB_DATA_BUFFER_OFFSET as u64;
        mock.write_reg(CRB_CTRL_CMD_LADDR, address as u32);
        mock.write_reg(CRB_CTRL_CMD_HADDR, (address >> 32) as u32);
        mock.write_reg(CRB_CTRL_RSP_ADDR_LO, address as u32);
        mock.write_reg(CRB_CTRL_RSP_ADDR_HI, (address >> 32) as u32);
        mock
    }

    fn reg(&self, offset: usize) -> u32 {
        read_word(&self.mem, offset)
    }

    fn write_reg(&mut self, offset: usize, value: u32) {
        write_word(&mut self.mem, offset, value);
    }

    fn startup_response() -> Vec<u8> {
        vec![0x80, 0x01, 0, 0, 0, 10, 0, 0, 0, 0]
    }

    fn capabilities_response() -> Vec<u8> {
        let mut payload = Vec::new();
        payload.push(0);
        payload.extend_from_slice(&TPM_CAP_TPM_PROPERTIES.to_be_bytes());
        payload.extend_from_slice(&2u32.to_be_bytes());
        payload.extend_from_slice(&TPM_PT_MANUFACTURER.to_be_bytes());
        payload.extend_from_slice(&0x4946_5800u32.to_be_bytes());
        payload.extend_from_slice(&TPM_PT_PCR_COUNT.to_be_bytes());
        payload.extend_from_slice(&24u32.to_be_bytes());
        let mut response = Vec::new();
        response.extend_from_slice(&TPM2_ST_NO_SESSIONS.to_be_bytes());
        response.extend_from_slice(&((TPM2_HEADER_SIZE + payload.len()) as u32).to_be_bytes());
        response.extend_from_slice(&0u32.to_be_bytes());
        response.extend_from_slice(&payload);
        response
    }

    fn pcr_read_response() -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&7u32.to_be_bytes());
        payload.extend_from_slice(&1u32.to_be_bytes());
        payload.extend_from_slice(&0x000Bu16.to_be_bytes());
        payload.push(3);
        payload.extend_from_slice(&[0, 0, 1]);
        payload.extend_from_slice(&1u32.to_be_bytes());
        payload.extend_from_slice(&32u16.to_be_bytes());
        payload.extend_from_slice(&[0x22; 32]);
        let mut response = Vec::new();
        response.extend_from_slice(&TPM2_ST_NO_SESSIONS.to_be_bytes());
        response.extend_from_slice(&((TPM2_HEADER_SIZE + payload.len()) as u32).to_be_bytes());
        response.extend_from_slice(&0u32.to_be_bytes());
        response.extend_from_slice(&payload);
        response
    }

    fn pcr_extend_response() -> Vec<u8> {
        vec![
            0x80, 0x02, 0x00, 0x00, 0x00, 0x13, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x01, 0x00, 0x00,
        ]
    }

    fn response_for(&self, command: &[u8]) -> Vec<u8> {
        if !self.automatic {
            return self.response.clone();
        }
        let code = u32::from_be_bytes([command[6], command[7], command[8], command[9]]);
        match code {
            TPM_CC_STARTUP => Self::startup_response(),
            TPM_CC_GET_CAPABILITY => Self::capabilities_response(),
            TPM_CC_PCR_READ => Self::pcr_read_response(),
            TPM_CC_PCR_EXTEND => Self::pcr_extend_response(),
            _ => Self::startup_response(),
        }
    }
}

impl TpmTransport for MockCrb {
    fn read32(&self, offset: usize) -> TpmResult<u32> {
        if !offset.is_multiple_of(4) || offset + 4 > MMIO_WINDOW_SIZE {
            return Err(kernel_drivers::TpmError::Bounds);
        }
        Ok(read_word(&self.mem, offset))
    }

    fn write32(&mut self, offset: usize, value: u32) -> TpmResult<()> {
        if !offset.is_multiple_of(4) || offset + 4 > MMIO_WINDOW_SIZE {
            return Err(kernel_drivers::TpmError::Bounds);
        }
        write_word(&mut self.mem, offset, value);
        match offset {
            CRB_LOC_CTRL => {
                if value & CRB_LOC_CTRL_REQUEST_ACCESS != 0 {
                    let sts = self.reg(CRB_LOC_STS) | CRB_LOC_STS_GRANTED;
                    self.write_reg(CRB_LOC_STS, sts);
                }
                if value & CRB_LOC_CTRL_RELINQUISH != 0 {
                    let sts = self.reg(CRB_LOC_STS) & !CRB_LOC_STS_GRANTED;
                    self.write_reg(CRB_LOC_STS, sts);
                }
            }
            CRB_CTRL_REQ => {
                if value & CRB_CTRL_REQ_CMD_READY != 0 {
                    self.write_reg(CRB_CTRL_REQ, 0);
                    let sts = self.reg(CRB_CTRL_STS) & !CRB_CTRL_STS_TPM_IDLE;
                    self.write_reg(CRB_CTRL_STS, sts);
                }
            }
            CRB_CTRL_START if value & CRB_CTRL_START_INVOKE != 0 => {
                let size = usize::try_from(self.reg(CRB_CTRL_CMD_SIZE)).unwrap_or(0);
                let low = u64::from(self.reg(CRB_CTRL_CMD_LADDR));
                let high = u64::from(self.reg(CRB_CTRL_CMD_HADDR));
                let address = (high << 32) | low;
                let offset =
                    usize::try_from(address.saturating_sub(BASE)).unwrap_or(CRB_DATA_BUFFER_OFFSET);
                let size = size.min(MMIO_WINDOW_SIZE - offset);
                self.command = self.mem[offset..offset + size].to_vec();
                let response = self.response_for(&self.command);
                let low = u64::from(self.reg(CRB_CTRL_RSP_ADDR_LO));
                let high = u64::from(self.reg(CRB_CTRL_RSP_ADDR_HI));
                let address = (high << 32) | low;
                let offset =
                    usize::try_from(address.saturating_sub(BASE)).unwrap_or(CRB_DATA_BUFFER_OFFSET);
                if !response.is_empty() && offset + response.len() <= MMIO_WINDOW_SIZE {
                    self.mem[offset..offset + response.len()].copy_from_slice(&response);
                }
                self.write_reg(CRB_CTRL_START, 0);
            }
            _ => {}
        }
        Ok(())
    }

    fn read_bytes(&self, offset: usize, out: &mut [u8]) -> TpmResult<()> {
        if offset + out.len() > MMIO_WINDOW_SIZE {
            return Err(kernel_drivers::TpmError::Bounds);
        }
        out.copy_from_slice(&self.mem[offset..offset + out.len()]);
        Ok(())
    }

    fn write_bytes(&mut self, offset: usize, data: &[u8]) -> TpmResult<()> {
        if offset + data.len() > MMIO_WINDOW_SIZE {
            return Err(kernel_drivers::TpmError::Bounds);
        }
        self.mem[offset..offset + data.len()].copy_from_slice(data);
        Ok(())
    }
}

fn device(mock: MockCrb) -> TpmDevice<MockCrb> {
    TpmDevice::new(CrbDriver::new(mock, CONTROL).expect("driver"))
}

#[test]
fn tpm_device_raw_write_and_read_roundtrip_and_bounds() {
    let mut mock = MockCrb::new();
    mock.response = MockCrb::startup_response();
    let dev = device(mock);
    let command = startup_command(0);
    assert_eq!(dev.write(0, &command), Ok(command.len()));
    let mut buffer = [0u8; 16];
    assert_eq!(dev.read(0, &mut buffer), Ok(10));
    assert_eq!(&buffer[..10], &MockCrb::startup_response()[..]);
    assert_eq!(
        dev.read(0, &mut buffer).unwrap_err(),
        KernelError::WouldBlock
    );
    assert_eq!(
        dev.write(0, &[0x80, 0x01, 0, 0, 0]),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    assert_eq!(
        dev.write(0, &[0u8; TPM_MAX_BUFFER + 1]),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    // Malformed header (declared size does not match the buffer).
    let mut bad = startup_command(0);
    bad[2] = 0xff;
    assert_eq!(dev.write(0, &bad), Err(KernelError::Abi(Errno::EINVAL)));
}

#[test]
fn tpm_device_boot_commands_parse_capabilities_pcr_read_and_extend() {
    let mut mock = MockCrb::new();
    mock.automatic = true;
    let dev = device(mock);
    let capabilities = dev.capabilities().expect("capabilities");
    assert_eq!(
        capabilities.property(TPM_PT_MANUFACTURER),
        Some(0x4946_5800)
    );
    assert_eq!(capabilities.property(TPM_PT_PCR_COUNT), Some(24));
    let digest = dev.pcr_read(16).expect("pcr read");
    assert_eq!(digest.len(), 32);
    assert_eq!(digest[0], 0x22);
    assert_eq!(dev.pcr_extend_sha256(16, &[0x11; 32]), Ok(()));
}
