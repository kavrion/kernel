//! Miscellaneous syscalls: `uname`, `prctl`, `getrandom` and friends.

use core::mem::size_of;
use core::sync::atomic::Ordering;

use kernel_abi::Errno;
use kernel_abi::structs::UtsName;

use crate::fd::{EFD_CLOEXEC, EFD_NONBLOCK, EFD_SEMAPHORE, fd_eventfd};

use super::user::{user_cstr, user_slice_mut, write_user_u64};
use super::{
    ARCH_GET_FS, ARCH_GET_GS, ARCH_SET_FS, ARCH_SET_GS, PR_SET_CHILD_SUBREAPER, PR_SET_DUMPABLE,
    PR_SET_NAME, PR_SET_NO_NEW_PRIVS, PR_SET_PDEATHSIG, RANDOM_FALLBACK_SEED, RANDOM_STATE,
    XORSHIFT_MULTIPLIER,
};

/// `uname(buf)`: copy a Linux `struct utsname` into the user buffer.
pub(super) fn sys_uname(ptr: u64) -> i64 {
    let size = size_of::<UtsName>();
    let Some(buffer) = user_slice_mut(ptr, size) else {
        return Errno::EFAULT.as_i64();
    };

    let mut uts = UtsName::default();
    set_uts_field(&mut uts.sysname, "Linux");
    set_uts_field(&mut uts.nodename, "kavrion");
    set_uts_field(&mut uts.release, crate::KERNEL_RELEASE);
    set_uts_field(&mut uts.version, "kavrion");
    set_uts_field(&mut uts.machine, "x86_64");
    set_uts_field(&mut uts.domainname, "(none)");

    let fields = [
        &uts.sysname[..],
        &uts.nodename[..],
        &uts.release[..],
        &uts.version[..],
        &uts.machine[..],
        &uts.domainname[..],
    ];
    let mut offset = 0;
    for field in fields {
        let Some(destination) = buffer.get_mut(offset..offset + field.len()) else {
            return Errno::EFAULT.as_i64();
        };
        destination.copy_from_slice(field);
        offset += field.len();
    }
    0
}

fn set_uts_field(field: &mut [u8; 65], value: &str) {
    let bytes = value.as_bytes();
    let len = bytes.len().min(field.len() - 1);
    if let Some(slice) = field.get_mut(..len) {
        slice.copy_from_slice(&bytes[..len]);
    }
}

/// `memfd_create(name, flags)`: anonymous tmpfs-backed file descriptor.
///
/// The file is private (never linked into a mount) and supports the regular
/// read/write/seek/truncate surface systemd uses for serialization. Accepted
/// flags: `MFD_CLOEXEC`, `MFD_ALLOW_SEALING`, `MFD_NOEXEC_SEAL` and `MFD_EXEC`;
/// huge-page memfds are `EINVAL` because the kernel has no hugetlb backend.
pub(super) fn sys_memfd_create(name_ptr: u64, flags: u64) -> i64 {
    const MFD_CLOEXEC: u64 = 0x0001;
    const MFD_ALLOW_SEALING: u64 = 0x0002;
    const MFD_HUGETLB: u64 = 0x0004;
    const MFD_NOEXEC_SEAL: u64 = 0x0008;
    const MFD_EXEC: u64 = 0x0010;
    const MFD_HUGE_MASK: u64 = 0x3f << 26;
    const MEMFD_NAME_MAX: usize = 249;
    const ALLOWED: u64 = MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL | MFD_EXEC;

    if flags & (MFD_HUGETLB | MFD_HUGE_MASK) != 0 || flags & !ALLOWED != 0 {
        return Errno::EINVAL.as_i64();
    }
    if flags & (MFD_EXEC | MFD_NOEXEC_SEAL) == MFD_EXEC | MFD_NOEXEC_SEAL {
        return Errno::EINVAL.as_i64();
    }
    if let Err(errno) = user_cstr(name_ptr, MEMFD_NAME_MAX) {
        return errno.as_i64();
    }
    let slot = crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0);
    match crate::fd::fd_memfd_alloc(
        slot,
        flags & MFD_CLOEXEC != 0,
        flags & MFD_ALLOW_SEALING != 0,
    ) {
        Ok(fd) => match i64::try_from(fd) {
            Ok(fd) => fd,
            Err(_) => Errno::EOVERFLOW.as_i64(),
        },
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `eventfd(initval)`: `eventfd2` without flags.
pub(super) fn sys_eventfd(initval: u64) -> i64 {
    sys_eventfd2(initval, 0)
}

/// `eventfd2(initval, flags)`: install an eventfd descriptor.
///
/// Only `EFD_SEMAPHORE`, `EFD_NONBLOCK` and `EFD_CLOEXEC` are accepted;
/// unknown bits are `EINVAL`. The descriptor is installed in the lowest free
/// slot of the current process with the requested close-on-exec bit.
pub(super) fn sys_eventfd2(initval: u64, flags: u64) -> i64 {
    if flags & !(EFD_SEMAPHORE | EFD_NONBLOCK | EFD_CLOEXEC) != 0 {
        return Errno::EINVAL.as_i64();
    }
    let slot = crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0);
    match fd_eventfd(slot, initval, flags) {
        Ok(fd) => match i64::try_from(fd) {
            Ok(fd) => fd,
            Err(_) => Errno::EOVERFLOW.as_i64(),
        },
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `prctl(option, ...)`: only a success no-op subset is modelled.
///
/// `PR_SET_NAME` deliberately ignores the name pointer; the other options do
/// not read user memory either.
pub(super) fn sys_prctl(option: u64) -> i64 {
    match option {
        PR_SET_DUMPABLE
        | PR_SET_NAME
        | PR_SET_NO_NEW_PRIVS
        | PR_SET_PDEATHSIG
        | PR_SET_CHILD_SUBREAPER => 0,
        _ => Errno::EINVAL.as_i64(),
    }
}

/// `arch_prctl(code, addr)`: FS base only; GS is rejected.
pub(super) fn sys_arch_prctl(code: u64, addr: u64) -> i64 {
    match code {
        ARCH_SET_FS => match crate::process::set_current_fs_base(addr) {
            Ok(()) => 0,
            Err(error) => error.as_errno().as_i64(),
        },
        ARCH_GET_FS => write_user_u64(addr, crate::process::current_fs_base()),
        ARCH_SET_GS | ARCH_GET_GS => Errno::EINVAL.as_i64(),
        _ => Errno::EINVAL.as_i64(),
    }
}

/// `getrandom(buf, len, flags)`: fill the buffer from a lazily seeded PRNG.
pub(super) fn sys_getrandom(ptr: u64, len: u64, flags: u64) -> i64 {
    // GRND_NONBLOCK=1, GRND_RANDOM=2, GRND_INSECURE=4. The fallback PRNG is
    // always available, so every accepted flag combination can be satisfied.
    if flags & !0x7 != 0 {
        return Errno::EINVAL.as_i64();
    }
    let Ok(len) = usize::try_from(len) else {
        return Errno::EINVAL.as_i64();
    };
    if len == 0 {
        return 0;
    }
    let Some(buffer) = user_slice_mut(ptr, len) else {
        return Errno::EFAULT.as_i64();
    };
    // Prefer the hardware RNG; a missing or failed device falls back to the
    // software generator without changing the syscall contract.
    if crate::virtio_rng::fill_random(buffer).is_ok() {
        return len as i64;
    }
    seed_random(ptr);
    for chunk in buffer.chunks_mut(8) {
        let bytes = next_random().to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    len as i64
}

/// Seed the generator once from TSC, PID and the output pointer.
fn seed_random(hint: u64) {
    let seed = kernel_core::cpu::rdtsc() ^ crate::process::current_pid() ^ hint;
    // xorshift64* must never run with a zero state.
    let seed = if seed == 0 {
        RANDOM_FALLBACK_SEED
    } else {
        seed
    };
    let _ = RANDOM_STATE.compare_exchange(0, seed, Ordering::Relaxed, Ordering::Relaxed);
}

/// One xorshift64* step, returning the multiplied output word.
fn next_random() -> u64 {
    let mut state = RANDOM_STATE.load(Ordering::Relaxed);
    loop {
        let mut next = state;
        next ^= next >> 12;
        next ^= next << 25;
        next ^= next >> 27;
        match RANDOM_STATE.compare_exchange_weak(state, next, Ordering::Relaxed, Ordering::Relaxed)
        {
            Ok(_) => return next.wrapping_mul(XORSHIFT_MULTIPLIER),
            Err(observed) => state = observed,
        }
    }
}

/// Linux reboot(2) magic values.
const LINUX_REBOOT_MAGIC1: u64 = 0xfee1dead;
const LINUX_REBOOT_MAGIC2: u64 = 0x28121969;
const LINUX_REBOOT_MAGIC2A: u64 = 0x05121996;
const LINUX_REBOOT_MAGIC2B: u64 = 0x16041998;
const LINUX_REBOOT_CMD_RESTART: u64 = 0x01234567;
const LINUX_REBOOT_CMD_HALT: u64 = 0xcdef0123;
const LINUX_REBOOT_CMD_POWER_OFF: u64 = 0x4321fedc;

/// `reboot(magic1, magic2, cmd, arg)`: power off, restart or halt.
pub(super) fn sys_reboot(magic1: u64, magic2: u64, cmd: u64, _arg: u64) -> i64 {
    let magic_ok = magic1 == LINUX_REBOOT_MAGIC1
        && matches!(
            magic2,
            LINUX_REBOOT_MAGIC2 | LINUX_REBOOT_MAGIC2A | LINUX_REBOOT_MAGIC2B
        );
    if !magic_ok {
        return Errno::EINVAL.as_i64();
    }
    match cmd {
        LINUX_REBOOT_CMD_POWER_OFF => match crate::acpi::poweroff() {
            Ok(()) => halt_forever(),
            Err(error) => error.as_errno().as_i64(),
        },
        LINUX_REBOOT_CMD_RESTART => match crate::acpi::reset() {
            Ok(()) => halt_forever(),
            Err(error) => error.as_errno().as_i64(),
        },
        LINUX_REBOOT_CMD_HALT => halt_forever(),
        _ => Errno::EINVAL.as_i64(),
    }
}

fn halt_forever() -> ! {
    loop {
        // SAFETY: halting the CPU is always safe in the kernel idle path.
        unsafe { core::arch::asm!("cli", "hlt") };
    }
}
