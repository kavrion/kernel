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
    loop {
        kernel_core::cpu::halt();
    }
}
