//! SysV initial stack and auxiliary vector for dynamic and static-PIE images.
//!
//! The frame layout, from `rsp` upwards, is `argc`, argv pointers and NULL,
//! envp pointers and NULL, the auxv pairs (ending in `AT_NULL`), `execfn`,
//! argv/env strings, 16 random bytes and padding. `start` is 16-byte aligned
//! and points at `argc`, which is also the initial `rsp`.
//!
//! `AT_PHDR` and `AT_ENTRY` always describe the main image. `AT_BASE` carries
//! the interpreter load bias for a dynamic executable and zero for a static
//! PIE, which has no interpreter and lets the glibc startup code compute its
//! own relocation bias.

use alloc::string::String;
use alloc::vec::Vec;

use kernel_core::mem::PAGE_SIZE;
use kernel_libs::elf::{ElfError, PHDR_SIZE};

use crate::user::{USER_HIGH_STACK_BOTTOM, USER_HIGH_STACK_TOP};

const PAGE: u64 = PAGE_SIZE as u64;

/// `AT_*` auxiliary vector tags used by the initial stack.
const AT_NULL: u64 = 0;
const AT_PHDR: u64 = 3;
const AT_PHENT: u64 = 4;
const AT_PHNUM: u64 = 5;
const AT_PAGESZ: u64 = 6;
const AT_BASE: u64 = 7;
const AT_FLAGS: u64 = 8;
const AT_ENTRY: u64 = 9;
const AT_UID: u64 = 11;
const AT_EUID: u64 = 12;
const AT_GID: u64 = 13;
const AT_EGID: u64 = 14;
const AT_HWCAP: u64 = 16;
const AT_CLKTCK: u64 = 17;
const AT_SECURE: u64 = 23;
const AT_RANDOM: u64 = 25;
const AT_HWCAP2: u64 = 26;
const AT_EXECFN: u64 = 31;

/// Conservative x86_64 feature bits: FPU, TSC, CMOV, FXSR, SSE and SSE2.
const HWCAP_BASE: u64 = 0x0700_8011;
/// `sysconf(_SC_CLK_TCK)` for the kernel tick.
const CLKTCK: u64 = 100;
/// Number of auxv pairs written, including the trailing `AT_NULL`.
const AUX_PAIRS: u64 = 18;

/// Values the kernel supplies to glibc through the auxiliary vector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AuxvValues {
    pub phdr: u64,
    pub phnum: u64,
    /// Interpreter load bias (`AT_BASE`) for dynamic images, or zero for a
    /// static PIE with no interpreter.
    pub base: u64,
    pub entry: u64,
}

/// A SysV initial stack built for the 8 MiB high stack.
pub(crate) struct HighStack {
    /// Frame contents; `start` is the address of `argc` and the initial `rsp`.
    pub(crate) bytes: Vec<u8>,
    pub(crate) start: u64,
}

/// Build the SysV initial stack for a biased (dynamic or static-PIE) image.
///
/// Layout, from `rsp` upwards: `argc`, argv pointers and NULL, envp pointers
/// and NULL, the auxv pairs (ending in `AT_NULL`), `execfn`, argv/env strings,
/// 16 random bytes and padding. `start` is 16-byte aligned, the total never
/// exceeds [`crate::user::USER_HIGH_STACK_SIZE`], and `AT_RANDOM`/`AT_EXECFN`
/// point inside the same frame.
pub(crate) fn build_stack(
    argv: &[String],
    envp: &[String],
    execfn: &str,
    auxv: &AuxvValues,
    random: &[u8; 16],
) -> Result<HighStack, ElfError> {
    let layout = stack_layout(argv, envp, execfn).ok_or(ElfError::Overflow)?;
    let mut bytes: Vec<u8> = Vec::new();
    bytes
        .try_reserve_exact(layout.total)
        .map_err(|_| ElfError::NoMemory)?;
    bytes.resize(layout.total, 0);

    put_u64(
        &mut bytes,
        0,
        u64::try_from(argv.len()).map_err(|_| ElfError::Overflow)?,
    )?;
    let mut table = 8usize;
    let mut strings = layout.table_len;

    let execfn_offset = strings;
    copy_string(&mut bytes, strings, execfn)?;
    strings = strings
        .checked_add(execfn.len())
        .and_then(|value| value.checked_add(1))
        .ok_or(ElfError::Overflow)?;

    for argument in argv {
        let pointer = layout
            .start
            .checked_add(u64::try_from(strings).map_err(|_| ElfError::Overflow)?)
            .ok_or(ElfError::Overflow)?;
        put_u64(&mut bytes, table, pointer)?;
        table = table.checked_add(8).ok_or(ElfError::Overflow)?;
        copy_string(&mut bytes, strings, argument)?;
        strings = strings
            .checked_add(argument.len())
            .and_then(|value| value.checked_add(1))
            .ok_or(ElfError::Overflow)?;
    }
    put_u64(&mut bytes, table, 0)?;
    table = table.checked_add(8).ok_or(ElfError::Overflow)?;

    for variable in envp {
        let pointer = layout
            .start
            .checked_add(u64::try_from(strings).map_err(|_| ElfError::Overflow)?)
            .ok_or(ElfError::Overflow)?;
        put_u64(&mut bytes, table, pointer)?;
        table = table.checked_add(8).ok_or(ElfError::Overflow)?;
        copy_string(&mut bytes, strings, variable)?;
        strings = strings
            .checked_add(variable.len())
            .and_then(|value| value.checked_add(1))
            .ok_or(ElfError::Overflow)?;
    }
    put_u64(&mut bytes, table, 0)?;
    table = table.checked_add(8).ok_or(ElfError::Overflow)?;

    if strings != layout.random_offset {
        return Err(ElfError::Overflow);
    }
    let random_start = layout.random_offset;
    let random_end = random_start.checked_add(16).ok_or(ElfError::Overflow)?;
    bytes
        .get_mut(random_start..random_end)
        .ok_or(ElfError::Overflow)?
        .copy_from_slice(random);
    let random_pointer = layout
        .start
        .checked_add(u64::try_from(random_start).map_err(|_| ElfError::Overflow)?)
        .ok_or(ElfError::Overflow)?;
    let execfn_pointer = layout
        .start
        .checked_add(u64::try_from(execfn_offset).map_err(|_| ElfError::Overflow)?)
        .ok_or(ElfError::Overflow)?;

    let pairs = [
        (AT_PHDR, auxv.phdr),
        (AT_PHENT, PHDR_SIZE as u64),
        (AT_PHNUM, auxv.phnum),
        (AT_PAGESZ, PAGE),
        (AT_BASE, auxv.base),
        (AT_FLAGS, 0),
        (AT_ENTRY, auxv.entry),
        (AT_UID, 0),
        (AT_EUID, 0),
        (AT_GID, 0),
        (AT_EGID, 0),
        (AT_HWCAP, HWCAP_BASE),
        (AT_HWCAP2, 0),
        (AT_SECURE, 0),
        (AT_RANDOM, random_pointer),
        (AT_EXECFN, execfn_pointer),
        (AT_CLKTCK, CLKTCK),
        (AT_NULL, 0),
    ];
    for (key, value) in pairs {
        put_u64(&mut bytes, table, key)?;
        table = table.checked_add(8).ok_or(ElfError::Overflow)?;
        put_u64(&mut bytes, table, value)?;
        table = table.checked_add(8).ok_or(ElfError::Overflow)?;
    }

    if table != layout.table_len || !layout.start.is_multiple_of(16) {
        return Err(ElfError::Overflow);
    }

    Ok(HighStack {
        bytes,
        start: layout.start,
    })
}

/// Size in bytes of the dynamic initial stack for `argv`, `envp` and `execfn`.
///
/// Returns `None` when the frame does not fit in the 8 MiB high stack.
pub(crate) fn stack_size(argv: &[String], envp: &[String], execfn: &str) -> Option<u64> {
    u64::try_from(stack_layout(argv, envp, execfn)?.total).ok()
}

/// Dynamic stack metadata computed from `argv`, `envp` and `execfn`.
struct StackLayout {
    table_len: usize,
    random_offset: usize,
    total: usize,
    start: u64,
}

/// Compute the 8 MiB stack frame layout, or `None` when it does not fit.
fn stack_layout(argv: &[String], envp: &[String], execfn: &str) -> Option<StackLayout> {
    // argc + argv pointers + NULL + envp pointers + NULL + auxv pairs.
    let table_len = argv
        .len()
        .checked_add(envp.len())?
        .checked_add(2 * AUX_PAIRS as usize)?
        .checked_add(3)?
        .checked_mul(8)?;

    let mut strings = table_len;
    strings = strings.checked_add(execfn.len())?.checked_add(1)?;
    for text in argv.iter().chain(envp.iter()) {
        strings = strings.checked_add(text.len())?.checked_add(1)?;
    }
    let random_offset = strings;
    strings = strings.checked_add(16)?;
    let total = strings.checked_add(15)? & !15;

    let total_u64 = u64::try_from(total).ok()?;
    if total_u64 > USER_HIGH_STACK_TOP - USER_HIGH_STACK_BOTTOM {
        return None;
    }
    let start = USER_HIGH_STACK_TOP.checked_sub(total_u64)?;
    if start < USER_HIGH_STACK_BOTTOM || !start.is_multiple_of(16) {
        return None;
    }
    Some(StackLayout {
        table_len,
        random_offset,
        total,
        start,
    })
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) -> Result<(), ElfError> {
    let end = offset.checked_add(8).ok_or(ElfError::Overflow)?;
    bytes
        .get_mut(offset..end)
        .ok_or(ElfError::Overflow)?
        .copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn copy_string(bytes: &mut [u8], offset: usize, text: &str) -> Result<(), ElfError> {
    let end = offset.checked_add(text.len()).ok_or(ElfError::Overflow)?;
    // The layout reserves one NUL byte after every string.
    if end >= bytes.len() {
        return Err(ElfError::Overflow);
    }
    bytes
        .get_mut(offset..end)
        .ok_or(ElfError::Overflow)?
        .copy_from_slice(text.as_bytes());
    Ok(())
}
