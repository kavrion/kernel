//! KMA-M0 demo module at boot.
//!
//! The fixture is embedded in the kernel image so the smoke only needs the
//! normal ESP. Loading happens after paging and AP parking, before the first
//! driver probe. Any loader error is logged and boot continues.

use core::fmt::Write;

use kernel_core::console::Console;
use kernel_core::kma;
use kernel_core::mem::Frame;

/// Committed KMA-M0 demo fixture, regenerated with
/// `repos/kernel-libs/kma/fixtures/regenerate.sh`.
static DEMO: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../kernel-libs/kma/fixtures/demo.kmod"
));

/// Same fixture with one `.text` byte flipped: the Ed25519 check must reject it.
static DEMO_BAD: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../kernel-libs/kma/fixtures/demo-bad.kmod"
));

/// KMA-M2 fixture importing `kma_add` and `kma_kernel_magic`.
static DEMO_IMPORTS: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../kernel-libs/kma/fixtures/demo-imports.kmod"
));

/// Adapter that turns the kernel [`Console`] into a [`core::fmt::Write`] sink.
struct ConsoleWriter<'a, C: Console>(&'a C);

impl<C: Console> Write for ConsoleWriter<'_, C> {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        self.0.write_str(text);
        Ok(())
    }
}

/// Loads, relocates, runs and unloads the embedded demo module.
///
/// The caller must pass the active kernel PML4 and the frame allocator. The
/// loader temporarily reserves PML4 slot 288 and releases it before returning;
/// APs are online in their idle loop but never execute the module. TLB flushes
/// are broadcast to them, and the module's `init`/`exit` run on the BSP.
pub(crate) fn run_demo(console: &impl Console, root: Frame) {
    let mut writer = ConsoleWriter(console);
    match crate::init::with_frames(|frames| kma::run(DEMO, frames, root)) {
        Ok(report) => {
            let _ = writeln!(
                writer,
                "kernel: kma loaded name={} relocs={}",
                report.name(),
                report.relocations
            );
            let _ = writeln!(writer, "kernel: kma init={:#x}", report.init_result);
            let _ = writeln!(writer, "kernel: kma exit=ok");
            let _ = writeln!(writer, "kernel: kma unload ok");
        }
        Err(error) => {
            let _ = writeln!(writer, "kernel: kma error {error}");
        }
    }
    match crate::init::with_frames(|frames| kma::run(DEMO_IMPORTS, frames, root)) {
        Ok(report) => {
            let _ = writeln!(writer, "kernel: kma imports init={:#x}", report.init_result);
            let _ = writeln!(writer, "kernel: kma imports=ok");
        }
        Err(error) => {
            let _ = writeln!(writer, "kernel: kma imports error {error}");
        }
    }
    match crate::init::with_frames(|frames| kma::run(DEMO_BAD, frames, root)) {
        Err(kma::KmaLoadError::BadSignature) => {
            let _ = writeln!(writer, "kernel: kma tampered=rejected");
        }
        Ok(_) => {
            let _ = writeln!(writer, "kernel: kma tampered=accepted");
        }
        Err(error) => {
            let _ = writeln!(writer, "kernel: kma tampered-error {error}");
        }
    }
}
