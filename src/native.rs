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
