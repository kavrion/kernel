//! Early kernel console.

use kernel_core::console::Console;

/// Serial console (COM1) on x86_64 bare metal; no-op on the host.
pub struct SerialConsole;

impl Console for SerialConsole {
    fn write(&self, bytes: &[u8]) {
        #[cfg(target_arch = "x86_64")]
        {
            for &byte in bytes {
                // SAFETY: COM1 is reserved for the kernel console. The port is
                // only written before/while the serial device is initialized.
                unsafe {
                    core::arch::asm!(
                        "out dx, al",
                        in("dx") 0x3f8u16,
                        in("al") byte,
                        options(nomem, nostack, preserves_flags)
                    );
                }
            }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = bytes;
        }
    }
}

/// Global early console.
pub static EARLY_CONSOLE: SerialConsole = SerialConsole;

/// Write an unsigned decimal integer.
pub fn write_u64(mut value: u64) {
    if value == 0 {
        EARLY_CONSOLE.write(b"0");
        return;
    }
    let mut buffer = [0u8; 20];
    let mut index = buffer.len();
    while value > 0 {
        index -= 1;
        buffer[index] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    EARLY_CONSOLE.write(&buffer[index..]);
}

/// Write a 64-bit value as `0x` followed by 16 hex digits.
pub fn write_hex(value: u64) {
    EARLY_CONSOLE.write(b"0x");
    let mut buffer = [0u8; 16];
    for (index, slot) in buffer.iter_mut().enumerate() {
        let nibble = ((value >> ((15 - index) * 4)) & 0xf) as u8;
        *slot = match nibble {
            0..=9 => b'0' + nibble,
            _ => b'a' + (nibble - 10),
        };
    }
    EARLY_CONSOLE.write(&buffer);
}

impl SerialConsole {
    pub fn write_u64(&self, value: u64) {
        write_u64(value);
    }

    pub fn write_hex(&self, value: u64) {
        write_hex(value);
    }
}
