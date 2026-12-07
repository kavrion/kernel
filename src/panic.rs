//! Kernel panic handler for bare-metal builds.

use core::panic::PanicInfo;

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    let console = &crate::console::EARLY_CONSOLE;
    use kernel_core::console::Console;
    console.write_str("kernel: panic: ");
    if let Some(message) = info.message().as_str() {
        console.write_str(message);
    }
    console.write_str("\n");
    loop {
        kernel_core::cpu::halt();
    }
}
