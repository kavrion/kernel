//! GOP text console mirrored from the serial byte stream (F4.0 preview).
//!
//! The console owns the firmware framebuffer through [`FbMem`] and renders the
//! printable bytes over the whole screen with [`TextGrid`] and [`FbSurface`].
//! The boot framebuffer is cleared to black before the console paints it, so
//! no leftover firmware or test pattern is visible.
//!
//! Mirroring is best effort: [`write`] uses `try_lock` and silently drops the
//! bytes when another CPU (or a panic in the same CPU) already holds the
//! framebuffer. Serial output is the source of truth and is never blocked or
//! reordered by this module.

use kernel_boot::{FramebufferInfo, PixelFormat as BootPixelFormat};
use kernel_core::KernelError;
use kernel_core::console::Console;
use kernel_core::fb::FbMem;
use kernel_core::sync::SpinLock;
use kernel_gfx::font::{GLYPH_HEIGHT, GLYPH_WIDTH};
use kernel_gfx::{
    ConsoleSurface, FbSurface, Framebuffer, MAX_COLS, MAX_ROWS, PixelFormat, TextGrid,
};

/// Maximum cells tracked by the redraw shadow (`MAX_COLS * MAX_ROWS`).
const SHADOW_CELLS: usize = (MAX_COLS * MAX_ROWS) as usize;

/// Bytes per pixel required by the F4.0 console.
const BYTES_PER_PIXEL: u32 = 4;

/// Foreground RGB channels of the text.
const FOREGROUND_RGB: (u8, u8, u8) = (0xe0, 0xe0, 0xe0);
/// Background RGB channels of the band.
const BACKGROUND_RGB: (u8, u8, u8) = (0x00, 0x00, 0x00);
/// Cursor underline RGB channels.
const CURSOR_RGB: (u8, u8, u8) = (0x80, 0x80, 0x80);

/// Live framebuffer console state.
struct State {
    memory: FbMem,
    framebuffer: Framebuffer,
    grid: TextGrid,
    /// Last cell drawn per grid position; used to redraw only changed cells.
    shadow: [u8; SHADOW_CELLS],
    foreground: u32,
    background: u32,
    cursor_foreground: u32,
    cursor: (u32, u32),
    cursor_shown: bool,
}

/// Global console state. `None` keeps the boot serial-only.
static FBCON: SpinLock<Option<State>> = SpinLock::new(None);

/// Firmware framebuffer geometry recorded at boot for the DRM fallback.
#[derive(Clone, Copy, Debug)]
struct BootScanout {
    info: FramebufferInfo,
}

static BOOT_SCANOUT: SpinLock<Option<BootScanout>> = SpinLock::new(None);

/// Selected layout of the text band.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Geometry {
    width: u32,
    height: u32,
    screen_height: u32,
    columns: u32,
    rows: u32,
}

/// Reason a mode cannot be used by the framebuffer console.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ModeError {
    UnsupportedFormat,
    InvalidGeometry,
}

impl ModeError {
    const fn reason(self) -> &'static str {
        match self {
            Self::UnsupportedFormat => "unsupported-format",
            Self::InvalidGeometry => "invalid-geometry",
        }
    }
}

/// Map the boot framebuffer format to the `kernel-gfx` pixel format.
///
/// Only 32-bit RGB/BGR layouts are supported by [`FbSurface`]; masked and
/// unknown layouts return `None`.
pub fn format_from_boot(format: BootPixelFormat) -> Option<PixelFormat> {
    match format {
        BootPixelFormat::Rgb => Some(PixelFormat::Rgb),
        BootPixelFormat::Bgr => Some(PixelFormat::Bgr),
        BootPixelFormat::BitMask | BootPixelFormat::Unknown => None,
    }
}

/// Initialize the framebuffer console and paint the top-third band.
///
/// `format` is the `kernel-gfx` format mapped from the boot hand-off. A
/// non-32bpp/RGB/BGR format, an unusable geometry, a framebuffer already owned
/// by another [`FbMem`], or a text grid that does not fit leave the console
/// disabled and only log `kernel: fbcon off reason=...`.
pub fn init(info: FramebufferInfo, format: PixelFormat) {
    // Record the firmware scanout even if the text console cannot use it, so
    // the simple-framebuffer DRM backend can still drive real UEFI display.
    *BOOT_SCANOUT.lock() = Some(BootScanout { info });
    let mode = match check_mode(format, info.width, info.height, info.stride) {
        Ok(mode) => mode,
        Err(error) => {
            off(error.reason());
            return;
        }
    };

    match setup(info, format, mode) {
        Ok(state) => {
            let mut guard = FBCON.lock();
            *guard = Some(state);
            drop(guard);
            crate::console::set_console_framebuffer_size(
                mode.columns,
                mode.rows,
                mode.width,
                mode.height,
            );

            let console = &crate::console::EARLY_CONSOLE;
            console.write_str("kernel: fbcon ok width=");
            console.write_u64(info.width as u64);
            console.write_str(" height=");
            console.write_u64(info.height as u64);
            console.write_str(" cols=");
            console.write_u64(mode.columns as u64);
            console.write_str(" rows=");
            console.write_u64(mode.rows as u64);
            console.write_str("\n");
        }
        Err(reason) => off(reason),
    }
}

/// Log that the framebuffer console is unavailable.
///
/// The line goes through the composite console, so it is serial-first and the
/// mirror is attempted only when a live state exists.
pub fn off(reason: &'static str) {
    let console = &crate::console::EARLY_CONSOLE;
    console.write_str("kernel: fbcon off reason=");
    console.write_str(reason);
    console.write_str("\n");
}

/// Firmware scanout geometry `(width, height, stride)` when a usable GOP
/// framebuffer was handed over at boot.
pub fn scanout_geometry() -> Option<(u32, u32, u32)> {
    let info = (*BOOT_SCANOUT.lock())?.info;
    if info.width == 0 || info.height == 0 || info.stride < info.width.saturating_mul(4) {
        return None;
    }
    Some((info.width, info.height, info.stride))
}

/// Pack one RGB triple into the target pixel format.
fn pack_target(format: PixelFormat, red: u8, green: u8, blue: u8) -> u32 {
    match format {
        PixelFormat::Rgb => u32::from(red) | (u32::from(green) << 8) | (u32::from(blue) << 16),
        PixelFormat::Bgr => u32::from(blue) | (u32::from(green) << 8) | (u32::from(red) << 16),
        PixelFormat::BitMask | PixelFormat::Unknown => 0,
    }
}

/// Copy a rectangle of an XRGB8888/ARGB8888 scanout buffer into the firmware
/// framebuffer owned by the text console.
///
/// `src` is the dumb-buffer byte slice (`B,G,R,X` per pixel on little-endian
/// x86_64), `src_pitch` its stride in bytes and `src_height` its visible
/// height. The rectangle is clipped to both the source and the screen. Returns
/// `false` when no live firmware framebuffer is available or the source is too
/// small; callers fall back to keeping the memory backend visible only in
/// headless tests.
pub fn blit_rect(
    src: &[u8],
    src_pitch: u32,
    src_height: u32,
    x: u32,
    y: u32,
    width: u32,
    height: u32,
) -> bool {
    let Some(mut guard) = FBCON.try_lock() else {
        return false;
    };
    let Some(state) = guard.as_mut() else {
        return false;
    };
    let target_width = state.framebuffer.width;
    let target_height = state.framebuffer.height;
    let target_stride = state.framebuffer.stride as usize;
    let target_format = state.framebuffer.format;
    if !matches!(target_format, PixelFormat::Rgb | PixelFormat::Bgr) {
        return false;
    }
    if width == 0 || height == 0 || x >= target_width || y >= target_height {
        return true;
    }
    let copy_w = width.min(target_width - x);
    let copy_h = height.min(target_height - y);
    let src_stride = src_pitch as usize;
    let required = (src_stride.saturating_mul(src_height as usize)).max(4);
    if src.len() < required {
        return false;
    }
    let len = state.memory.len();
    let mut written = false;
    let result = state.memory.with_mut(len, |bytes| {
        for row in 0..copy_h as usize {
            let src_row = (y as usize + row) * src_stride + (x as usize) * 4;
            let dst_row = (y as usize + row) * target_stride + (x as usize) * 4;
            if src_row + (copy_w as usize) * 4 > src.len()
                || dst_row + (copy_w as usize) * 4 > bytes.len()
            {
                return;
            }
            for column in 0..copy_w as usize {
                let s = src_row + column * 4;
                let blue = src[s];
                let green = src[s + 1];
                let red = src[s + 2];
                let pixel = pack_target(target_format, red, green, blue).to_le_bytes();
                let d = dst_row + column * 4;
                bytes[d..d + 4].copy_from_slice(&pixel);
            }
        }
        written = true;
    });
    result.is_ok() && written
}

/// Blank the firmware framebuffer to black (DPMS off).
pub fn blank() -> bool {
    let Some(mut guard) = FBCON.try_lock() else {
        return false;
    };
    let Some(state) = guard.as_mut() else {
        return false;
    };
    let len = state.memory.len();
    state.memory.with_mut(len, |bytes| bytes.fill(0)).is_ok()
}

/// Mirror raw console bytes into the framebuffer, best effort.
///
/// The lock is non-blocking: if the framebuffer is busy the bytes are dropped
/// and the serial line remains authoritative. The function allocates nothing,
/// never logs and never calls back into the console.
pub fn write(bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    let Some(mut guard) = FBCON.try_lock() else {
        return;
    };
    let Some(state) = guard.as_mut() else {
        return;
    };
    state.grid.write_bytes(bytes);
    state.render();
}

fn check_mode(
    format: PixelFormat,
    width: u32,
    height: u32,
    stride: u32,
) -> Result<Geometry, ModeError> {
    if !matches!(format, PixelFormat::Rgb | PixelFormat::Bgr) {
        return Err(ModeError::UnsupportedFormat);
    }
    select_geometry(width, height, stride)
}

fn select_geometry(width: u32, height: u32, stride: u32) -> Result<Geometry, ModeError> {
    if width == 0 || height == 0 {
        return Err(ModeError::InvalidGeometry);
    }
    let row_bytes = width
        .checked_mul(BYTES_PER_PIXEL)
        .ok_or(ModeError::InvalidGeometry)?;
    if stride < row_bytes {
        return Err(ModeError::InvalidGeometry);
    }

    let screen_height = height;
    let columns = (width / GLYPH_WIDTH).min(MAX_COLS);
    let rows = (screen_height / GLYPH_HEIGHT).min(MAX_ROWS);
    if screen_height == 0 || columns == 0 || rows == 0 {
        return Err(ModeError::InvalidGeometry);
    }

    Ok(Geometry {
        width,
        height,
        screen_height,
        columns,
        rows,
    })
}

fn fb_error_reason(error: KernelError) -> &'static str {
    match error {
        KernelError::AlreadyExists => "fbmem-claimed",
        KernelError::InvalidArgument => "invalid-geometry",
        _ => "fbmem",
    }
}

fn setup(
    info: FramebufferInfo,
    format: PixelFormat,
    mode: Geometry,
) -> Result<State, &'static str> {
    let memory = FbMem::from_info(info).map_err(fb_error_reason)?;
    let framebuffer = Framebuffer::new(
        mode.width,
        mode.height,
        info.stride,
        BYTES_PER_PIXEL,
        format,
        memory.len(),
    );
    if !framebuffer.is_valid() {
        return Err("invalid-geometry");
    }
    let grid = TextGrid::new(mode.columns, mode.rows).map_err(|_| "grid")?;
    let mut state = State {
        memory,
        framebuffer,
        grid,
        shadow: [b' '; SHADOW_CELLS],
        foreground: format
            .pack_rgb(FOREGROUND_RGB.0, FOREGROUND_RGB.1, FOREGROUND_RGB.2)
            .unwrap_or(0),
        background: format
            .pack_rgb(BACKGROUND_RGB.0, BACKGROUND_RGB.1, BACKGROUND_RGB.2)
            .unwrap_or(0),
        cursor_foreground: format
            .pack_rgb(CURSOR_RGB.0, CURSOR_RGB.1, CURSOR_RGB.2)
            .unwrap_or(0),
        cursor: (0, 0),
        cursor_shown: true,
    };
    state.paint_screen(mode.screen_height)?;
    state.render();
    Ok(state)
}

impl State {
    /// Fill the whole console area with the background colour.
    fn paint_screen(&mut self, screen_height: u32) -> Result<(), &'static str> {
        let len = self.memory.len();
        let framebuffer = &self.framebuffer;
        let width = self.framebuffer.width;
        let background = self.background;
        self.memory
            .with_mut(len, |bytes| {
                let mut surface = FbSurface::new(framebuffer, bytes).map_err(|_| "surface")?;
                surface
                    .fill_rect(0, 0, width, screen_height, background)
                    .map_err(|_| "paint")
            })
            .map_err(|_| "fbmem")?
    }

    /// Redraw changed cells and move the cursor underline.
    fn render(&mut self) {
        let Self {
            memory,
            framebuffer,
            grid,
            shadow,
            foreground,
            background,
            cursor_foreground,
            cursor,
            cursor_shown,
        } = self;
        let columns = grid.columns();
        let rows = grid.rows();
        let position = grid.cursor();
        let visible = grid.cursor_visible();
        let previous = *cursor;
        let was_shown = *cursor_shown;
        let len = memory.len();

        let result = memory.with_mut(len, |bytes| {
            let Ok(mut surface) = FbSurface::new(framebuffer, bytes) else {
                return;
            };
            for row in 0..rows {
                for column in 0..columns {
                    let Some(cell) = grid.cell(column, row) else {
                        continue;
                    };
                    let index = (row * columns + column) as usize;
                    if shadow[index] == cell {
                        continue;
                    }
                    if surface
                        .draw_cell(column, row, cell, *foreground, *background)
                        .is_ok()
                    {
                        shadow[index] = cell;
                    }
                }
            }

            if previous != position || was_shown != visible {
                let (column, row) = if previous != position {
                    previous
                } else {
                    position
                };
                if let Some(cell) = grid.cell(column, row) {
                    let _ = surface.draw_cell(column, row, cell, *foreground, *background);
                }
            }
            if visible {
                let _ = surface.draw_cursor(position.0, position.1, *cursor_foreground);
            }
        });

        if result.is_ok() {
            *cursor = position;
            *cursor_shown = visible;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_only_rgb_and_bgr_boot_formats() {
        assert_eq!(
            format_from_boot(BootPixelFormat::Rgb),
            Some(PixelFormat::Rgb)
        );
        assert_eq!(
            format_from_boot(BootPixelFormat::Bgr),
            Some(PixelFormat::Bgr)
        );
        assert_eq!(format_from_boot(BootPixelFormat::BitMask), None);
        assert_eq!(format_from_boot(BootPixelFormat::Unknown), None);
    }

    #[test]
    fn uses_the_full_screen() {
        let mode = check_mode(PixelFormat::Rgb, 1024, 768, 4096).expect("valid mode");
        assert_eq!(mode.screen_height, 768);
        assert_eq!(mode.columns, 128);
        assert_eq!(mode.rows, 48);
        assert_eq!((mode.width, mode.height), (1024, 768));
    }

    #[test]
    fn clamps_rows_and_columns_to_the_text_grid() {
        let mode = check_mode(PixelFormat::Bgr, 8192, 4000, 32768).expect("valid mode");
        assert_eq!(mode.columns, MAX_COLS);
        assert_eq!(mode.rows, MAX_ROWS);
    }

    #[test]
    fn rejects_formats_the_surface_cannot_draw() {
        for format in [PixelFormat::BitMask, PixelFormat::Unknown] {
            assert_eq!(
                check_mode(format, 1024, 768, 4096).err(),
                Some(ModeError::UnsupportedFormat)
            );
            assert_eq!(ModeError::UnsupportedFormat.reason(), "unsupported-format");
        }
    }

    #[test]
    fn rejects_geometry_without_text_cells() {
        for (width, height, stride) in [
            (0, 768, 4096),
            (1024, 0, 4096),
            (4, 4, 16),
            (1024, 8, 4096),
            (1024, 768, 4095),
        ] {
            assert_eq!(
                check_mode(PixelFormat::Rgb, width, height, stride).err(),
                Some(ModeError::InvalidGeometry),
                "geometry {width}x{height} stride {stride}"
            );
        }
        assert_eq!(ModeError::InvalidGeometry.reason(), "invalid-geometry");
    }

    #[test]
    fn packs_target_pixels_like_the_console_surface() {
        assert_eq!(
            pack_target(PixelFormat::Rgb, 0x12, 0x34, 0x56).to_le_bytes(),
            [0x12, 0x34, 0x56, 0x00]
        );
        assert_eq!(
            pack_target(PixelFormat::Bgr, 0x12, 0x34, 0x56).to_le_bytes(),
            [0x56, 0x34, 0x12, 0x00]
        );
        assert_eq!(pack_target(PixelFormat::BitMask, 1, 2, 3), 0);
    }

    #[test]
    fn blit_rect_without_a_framebuffer_is_a_no_op() {
        assert!(!blit_rect(&[0u8; 16], 16, 1, 0, 0, 1, 1));
        assert!(!blank());
    }

    #[test]
    fn maps_fbmem_failures_to_reasons() {
        assert_eq!(fb_error_reason(KernelError::AlreadyExists), "fbmem-claimed");
        assert_eq!(
            fb_error_reason(KernelError::InvalidArgument),
            "invalid-geometry"
        );
        assert_eq!(fb_error_reason(KernelError::NotSupported), "fbmem");
    }
}
