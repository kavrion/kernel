//! Native KNA-1 init path for native-only kernel builds.
//!
//! When the kernel is built without the optional `abi-linux` personality, PID 1
//! is the built-in native init below. It runs in kernel context, reports the
//! KNA-1 contract through the neutral console service and provides a minimal
//! line console (`help`, `version`, `echo`, `info`). Linux userland/systemd is
//! only started by the explicit Arch-compat profile built with `abi-linux`.

use kernel_core::console::Console;
use kernel_services::console::KernelConsole;

#[allow(unused_imports)]
use kavrion_abi::identity::{PRODUCT, RELEASE, VERSION_LINE};
#[allow(unused_imports)]
use kavrion_abi::syscall::{KNA_VERSION_MAJOR, KNA_VERSION_MINOR, KnaVersion, name, nr};

#[cfg(all(target_arch = "x86_64", not(test)))]
const LINE_MAX: usize = 128;

/// Run the built-in native init (KNA-1 default personality).
pub fn run(console: &KernelConsole) -> ! {
    console.write_str("kernel: abi=native\n");
    console.write_str("X (Kavrion): KNA-1 native init\n");
    console.write_str("kna: ");
    console.write_str(PRODUCT);
    console.write_str(" ");
    console.write_str(RELEASE);
    console.write_str(" (KNA ");
    console.write_u64(u64::from(KNA_VERSION_MAJOR));
    console.write_str(".");
    console.write_u64(u64::from(KNA_VERSION_MINOR));
    console.write_str(")\n");
    console.write_str("kna: features=");
    console.write_hex(KnaVersion::CURRENT.features);
    console.write_str("\n");
    console.write_str("kna: type 'help' for commands\n");

    #[cfg(all(target_arch = "x86_64", not(test)))]
    shell(console);

    #[cfg(not(all(target_arch = "x86_64", not(test))))]
    {
        let _ = console;
        loop {
            kernel_core::cpu::halt();
        }
    }
}

#[cfg(all(target_arch = "x86_64", not(test)))]
fn shell(console: &KernelConsole) -> ! {
    let mut line = [0u8; LINE_MAX];
    let mut len = 0usize;
    prompt(console);
    loop {
        let mut byte = [0u8; 1];
        match kernel_services::console_io::console_try_read(&mut byte) {
            kernel_services::console_io::ConsoleReadOutcome::Read(1) => {
                let ch = byte[0];
                match ch {
                    b'\r' | b'\n' => {
                        console.write_str("\r\n");
                        handle_line(console, &line[..len]);
                        len = 0;
                        prompt(console);
                    }
                    0x7f | 0x08 => {
                        if len > 0 {
                            len -= 1;
                            console.write_str("\x08 \x08");
                        }
                    }
                    0x03 => {
                        console.write_str("^C\r\n");
                        len = 0;
                        prompt(console);
                    }
                    0x20..=0x7e if len < LINE_MAX => {
                        line[len] = ch;
                        len += 1;
                        console.write(&[ch]);
                    }
                    _ => {}
                }
            }
            kernel_services::console_io::ConsoleReadOutcome::Signal(_) => {
                len = 0;
                prompt(console);
            }
            _ => core::hint::spin_loop(),
        }
    }
}

#[cfg(all(target_arch = "x86_64", not(test)))]
fn prompt(console: &KernelConsole) {
    console.write_str("kna> ");
}

#[cfg(all(target_arch = "x86_64", not(test)))]
fn handle_line(console: &KernelConsole, line: &[u8]) {
    let Ok(text) = core::str::from_utf8(line) else {
        console.write_str("kna: invalid utf-8\n");
        return;
    };
    let text = text.trim();
    if text.is_empty() {
        return;
    }
    let mut parts = text.split_whitespace();
    let command = parts.next().unwrap_or("");
    match command {
        "help" => {
            console.write_str("kna: commands: help version info echo <text>\n");
        }
        "version" => {
            console.write_str("kna: ");
            console.write_str(VERSION_LINE);
            console.write_str("\n");
        }
        "info" => {
            console.write_str("kna: abi=native kna=");
            console.write_u64(u64::from(KNA_VERSION_MAJOR));
            console.write_str(".");
            console.write_u64(u64::from(KNA_VERSION_MINOR));
            console.write_str(" syscalls=");
            console.write_u64(nr::NEXT);
            console.write_str(" first=");
            console.write_str(name(nr::VERSION).unwrap_or("?"));
            console.write_str("\n");
        }
        "echo" => {
            console.write_str("kna:");
            for word in parts {
                console.write_str(" ");
                console.write_str(word);
            }
            console.write_str("\n");
        }
        other => {
            console.write_str("kna: unknown command: ");
            console.write_str(other);
            console.write_str("\n");
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::abi::{dispatch_for, encode_result, personality};
    use kavrion_abi::ABI_CAP_NATIVE;
    use kavrion_abi::AbiId;
    use kavrion_abi::KvError;
    use kavrion_abi::syscall::nr;

    #[test]
    fn registry_routes_known_personalities() {
        let native = personality(AbiId::NATIVE).expect("native");
        assert_eq!(native.descriptor().id, AbiId::NATIVE);
        assert!(native.descriptor().has_capability(ABI_CAP_NATIVE));
        #[cfg(feature = "abi-linux")]
        {
            let linux = personality(AbiId::LINUX).expect("linux");
            assert_eq!(linux.descriptor().id, AbiId::LINUX);
        }
        #[cfg(not(feature = "abi-linux"))]
        {
            assert!(personality(AbiId::LINUX).is_none());
        }
        assert!(personality(AbiId::UNKNOWN).is_none());
        assert!(personality(AbiId::new(99)).is_none());
    }

    #[test]
    fn unknown_personality_and_reserved_syscalls_return_neutral_errors() {
        assert_eq!(
            dispatch_for(AbiId::UNKNOWN, 0, [0; 6]),
            KvError::NotSupported.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, 9999, [0; 6]),
            KvError::NotSupported.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::VERSION, [0; 6]),
            KvError::Fault.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::TASK_SPAWN, [0; 6]),
            KvError::NotSupported.as_status()
        );
    }

    #[test]
    fn dispatch_validates_before_touching_user_or_state() {
        let max_console_write = 16 * 1024;
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::CONSOLE_WRITE, [0, 1, 1, 0, 0, 0]),
            KvError::InvalidArgument.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::CONSOLE_WRITE, [0, 0, 0, 0, 0, 0]),
            0
        );
        assert_eq!(
            dispatch_for(
                AbiId::NATIVE,
                nr::CONSOLE_WRITE,
                [0, max_console_write + 1, 0, 0, 0, 0]
            ),
            KvError::InvalidArgument.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::CONSOLE_WRITE, [0x1000, 4, 0, 0, 0, 0]),
            KvError::Fault.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::TIME_MONOTONIC, [0, 0, 0, 0, 0, 0]),
            KvError::Fault.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::TIME_MONOTONIC, [0x1000, 1, 0, 0, 0, 0]),
            KvError::InvalidArgument.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::HANDLE_CLOSE, [0, 0, 0, 0, 0, 0]),
            KvError::BadHandle.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::HANDLE_INFO, [1, 0, 0, 0, 0, 0]),
            KvError::Fault.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::CHANNEL_CREATE, [0, 0, 0, 0, 0, 0]),
            KvError::Fault.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::CHANNEL_SEND, [1, 0, 0, 0, 0, 0]),
            KvError::BadHandle.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::EVENT_WAIT, [1, 0, 1, 0, 0, 0]),
            KvError::Fault.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::VM_CREATE, [4096, 0, 0, 0, 0, 0]),
            KvError::Fault.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::VM_CREATE, [0, 0, 0x1000, 0, 0, 0]),
            KvError::InvalidArgument.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::VM_CREATE, [4096, 0x2, 0, 0, 0, 0]),
            KvError::NotSupported.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::VM_CREATE, [4096, 0x100, 0, 0, 0, 0]),
            KvError::InvalidArgument.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::VM_MAP, [0, 0, 4096, 7, 0, 0]),
            KvError::InvalidArgument.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::VM_MAP, [0, 0, 4096, 1, 0x2, 0]),
            KvError::NotSupported.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::VM_MAP, [0, 0, 4096, 1, 0, 0]),
            KvError::BadHandle.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::VM_PROTECT, [0x1000, 4096, 6, 0, 0, 0]),
            KvError::InvalidArgument.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::VM_UNMAP, [0x1001, 4096, 0, 0, 0, 0]),
            KvError::InvalidArgument.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::TIMER_CREATE, [0, 1, 0, 0, 0, 0]),
            KvError::InvalidArgument.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::TIMER_CREATE, [0, 0, 0, 0, 0, 0]),
            KvError::Fault.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::TIMER_SET, [0, 0, 1, 0, 0, 0]),
            KvError::InvalidArgument.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::TIMER_SET, [0, 0, 0, 0, 0, 0]),
            KvError::Fault.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::FS_OPEN, [0, 0, 0o2000000, 0, 0, 0]),
            KvError::InvalidArgument.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::FS_OPEN, [0, 0, 0, 0, 0, 0]),
            KvError::Fault.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::FS_OPEN, [1, 0, 0, 0, 0, 0]),
            KvError::BadHandle.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::FS_READ, [0, 0, 0, 1, 0, 0]),
            KvError::InvalidArgument.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::FS_READ, [0, 0, 0, 0, 0, 0]),
            KvError::BadHandle.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::FS_STAT, [0, 0, 0, 0, 0, 0]),
            KvError::Fault.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::FS_READDIR, [0, 0, 0, 0, 0, 0]),
            KvError::RangeError.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::FS_READDIR, [0, 0, 24, 0, 0, 0]),
            KvError::BadHandle.as_status()
        );
    }

    #[test]
    fn result_encoder_keeps_native_neutral_and_maps_linux_errors() {
        let error = KvError::NotFound;
        assert_eq!(
            encode_result(AbiId::NATIVE, error.as_status()),
            error.as_status()
        );
        assert_eq!(encode_result(AbiId::NATIVE, 42), 42);
        #[cfg(feature = "abi-linux")]
        assert_eq!(encode_result(AbiId::LINUX, error.as_status()), -2);
        #[cfg(not(feature = "abi-linux"))]
        assert_eq!(
            encode_result(AbiId::LINUX, error.as_status()),
            error.as_status()
        );
    }

    #[test]
    fn native_matches_kna_numbers_and_status_range() {
        let native = personality(AbiId::NATIVE).expect("native");
        assert!(native.matches(AbiId::NATIVE));
        assert!(!native.matches(AbiId::LINUX));
        assert_eq!(
            native.error_value(KvError::NotFound),
            KvError::NotFound.as_status()
        );
        assert_eq!(
            dispatch_for(AbiId::NATIVE, nr::TASK_SELF, [0; 6]),
            kernel_services::process::current_pid() as i64
        );
    }
}
