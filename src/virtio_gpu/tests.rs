//! Host tests for the virtio-gpu probe helpers.

use super::*;

#[test]
fn native_mode_prefers_an_enabled_scanout() {
    let mut display = DisplayInfo::default();
    assert_eq!(native_mode(&display), (DEFAULT_WIDTH, DEFAULT_HEIGHT));
    display.scanouts[1] = kernel_drivers::virtio_gpu::DisplayOne::new(
        kernel_drivers::virtio_gpu::Rect::new(0, 0, 1280, 720),
        true,
    );
    assert_eq!(native_mode(&display), (1280, 720));
}

#[test]
fn memory_bar_validation_accepts_64_bit_windows() {
    assert_eq!(
        validate_memory_bar(
            Bar::memory(
                kernel_core::mem::PhysAddr::new(0x0000_0001_0000_0000),
                0x4000,
                true
            )
            .unwrap()
        ),
        Ok(0x4000)
    );
    assert_eq!(
        validate_memory_bar(
            Bar::memory(kernel_core::mem::PhysAddr::new(0x8000_0000), 16, false).unwrap()
        ),
        Ok(16)
    );
    assert_eq!(
        validate_memory_bar(Bar::io(0xc000, 0x100).unwrap()),
        Err(KernelError::Corrupted)
    );
    assert_eq!(validate_memory_bar(Bar::None), Err(KernelError::Corrupted));
}
