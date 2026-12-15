//! KMA-M3 boot integration over `kernel_core::kma::KmaManager`.
//!
//! The embedded fixtures are loaded through the persistent lifecycle manager:
//! load + init, acquire/release with the Busy unload rejection, safe unload
//! (runs `exit`, tears down the W^X window and frees frames), the imports
//! fixture against the default export table, and the tampered fixture which
//! must be rejected by signature verification. The stable `kernel: kma ...`
//! lines expected by `kma-smoke.py` are preserved; any failure is logged and
//! never blocks boot.

use core::fmt::Write;

use kernel_core::console::Console;
use kernel_core::frame::BitmapFrameAllocator;
use kernel_core::kma::{
    DEFAULT_KEYRING, KmaLoadError, KmaManager, KmaManagerError, KmaRegistryError, default_exports,
};
use kernel_core::mem::Frame;
use kernel_core::paging::FrameSource;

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

/// Frame-source adapter borrowing the global allocator for one manager call.
struct Frames<'a>(&'a mut BitmapFrameAllocator);

impl FrameSource for Frames<'_> {
    fn alloc_frame(&mut self) -> Option<Frame> {
        self.0.alloc_frame()
    }

    fn free_frame(&mut self, frame: Frame) {
        self.0.free_frame(frame)
    }
}

/// Load, exercise and safely unload the embedded fixtures.
///
/// The caller must pass the active kernel PML4 and the frame allocator. The
/// manager keeps each module in its own 1 GiB PML4-288 slot and releases the
/// shared PDPT when the last module is unloaded.
pub(crate) fn run_demo(console: &impl Console, root: Frame) {
    let mut writer = ConsoleWriter(console);
    let mut manager = KmaManager::new();
    let exports = default_exports();

    let loaded = crate::init::with_frames(|frames| {
        let mut source = Frames(frames);
        manager.load(DEMO, &mut source, root, &DEFAULT_KEYRING, &exports)
    });
    match loaded {
        Ok(report) => {
            let _ = writeln!(
                writer,
                "kernel: kma loaded name={} relocs={}",
                report.name, report.relocations
            );
            let _ = writeln!(writer, "kernel: kma init={:#x}", report.init_result);
            let mut unloaded = false;
            match manager.acquire(&report.name) {
                Ok(handle) => {
                    let busy = crate::init::with_frames(|frames| {
                        let mut source = Frames(frames);
                        manager.unload(&report.name, &mut source, root)
                    });
                    match busy {
                        Err(KmaManagerError::Registry(KmaRegistryError::Busy(_))) => {
                            let _ = writeln!(writer, "kernel: kma busy=ok");
                        }
                        Ok(_) => {
                            let _ = writeln!(writer, "kernel: kma busy=unexpected");
                            let _ = writeln!(writer, "kernel: kma exit=ok");
                            let _ = writeln!(writer, "kernel: kma unload ok");
                            unloaded = true;
                        }
                        Err(error) => {
                            let _ = writeln!(writer, "kernel: kma error busy {error}");
                        }
                    }
                    let _ = manager.release(handle);
                }
                Err(error) => {
                    let _ = writeln!(writer, "kernel: kma error acquire {error}");
                }
            }
            if !unloaded {
                match crate::init::with_frames(|frames| {
                    let mut source = Frames(frames);
                    manager.unload(&report.name, &mut source, root)
                }) {
                    Ok(_) => {
                        let _ = writeln!(writer, "kernel: kma exit=ok");
                        let _ = writeln!(writer, "kernel: kma unload ok");
                    }
                    Err(error) => {
                        let _ = writeln!(writer, "kernel: kma error unload {error}");
                    }
                }
            }
        }
        Err(error) => {
            let _ = writeln!(writer, "kernel: kma error {error}");
        }
    }

    let imports = crate::init::with_frames(|frames| {
        let mut source = Frames(frames);
        manager.load(DEMO_IMPORTS, &mut source, root, &DEFAULT_KEYRING, &exports)
    });
    match imports {
        Ok(report) => {
            let _ = writeln!(writer, "kernel: kma imports init={:#x}", report.init_result);
            match crate::init::with_frames(|frames| {
                let mut source = Frames(frames);
                manager.unload(&report.name, &mut source, root)
            }) {
                Ok(_) => {
                    let _ = writeln!(writer, "kernel: kma imports=ok");
                }
                Err(error) => {
                    let _ = writeln!(writer, "kernel: kma imports error {error}");
                }
            }
        }
        Err(error) => {
            let _ = writeln!(writer, "kernel: kma imports error {error}");
        }
    }

    let tampered = crate::init::with_frames(|frames| {
        let mut source = Frames(frames);
        manager.load(DEMO_BAD, &mut source, root, &DEFAULT_KEYRING, &exports)
    });
    match tampered {
        Err(KmaManagerError::Load(KmaLoadError::BadSignature)) => {
            let _ = writeln!(writer, "kernel: kma tampered=rejected");
        }
        Ok(report) => {
            let _ = writeln!(writer, "kernel: kma tampered=accepted");
            let _ = crate::init::with_frames(|frames| {
                let mut source = Frames(frames);
                manager.unload(&report.name, &mut source, root)
            });
        }
        Err(error) => {
            let _ = writeln!(writer, "kernel: kma tampered-error {error}");
        }
    }
    let _ = writeln!(writer, "kernel: kma stats {}", manager.stats());
}
