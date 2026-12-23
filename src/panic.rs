//! Kernel panic handler for bare-metal builds.

use core::panic::PanicInfo;

/// Console sink for `core::fmt` output on the bare-metal panic path.
struct ConsoleWriter;

impl core::fmt::Write for ConsoleWriter {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        use kernel_core::console::Console;
        crate::console::EARLY_CONSOLE.write_str(text);
        Ok(())
    }
}

#[panic_handler]
#[allow(clippy::write_with_newline)]
fn panic(info: &PanicInfo<'_>) -> ! {
    use core::fmt::Write;
    let mut out = ConsoleWriter;
    let _ = write!(out, "kernel: panic: {}", info.message());
    if let Some(location) = info.location() {
        let _ = write!(
            out,
            " at {}:{}:{}",
            location.file(),
            location.line(),
            location.column()
        );
    }
    let _ = out.write_str("\n");
    #[cfg(target_arch = "x86_64")]
    {
        let regs = kernel_core::arch::x86_64::crash::crash_registers();
        let _ = write!(
            out,
            "kernel: panic: cr0={:#018x} cr2={:#018x} cr3={:#018x} cr4={:#018x}\n",
            regs.cr0, regs.cr2, regs.cr3, regs.cr4
        );
        let _ = write!(
            out,
            "kernel: panic: efer={:#018x} rsp={:#018x} rbp={:#018x}\n",
            regs.efer, regs.rsp, regs.rbp
        );
    }
    let _ = out.write_str("kernel: panic: halting CPU\n");
    #[cfg(target_arch = "x86_64")]
    kernel_core::arch::x86_64::crash::halt_forever();
    #[cfg(not(target_arch = "x86_64"))]
    loop {
        kernel_core::cpu::halt();
    }
}
