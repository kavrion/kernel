//! Miscellaneous syscalls: `uname`, `prctl`, `getrandom` and friends.

use core::mem::{offset_of, size_of};
use core::sync::atomic::Ordering;

use kernel_abi::Errno;
use kernel_abi::caps::{CAP_LAST_CAP, CAP_SETPCAP};
use kernel_abi::structs::UtsName;
use kernel_core::mem::PAGE_SIZE;

use crate::fd::{EFD_CLOEXEC, EFD_NONBLOCK, EFD_SEMAPHORE, fd_eventfd};
use crate::process::{
    Credentials, SECBIT_KEEP_CAPS, SECBIT_KEEP_CAPS_LOCKED, SECBIT_NO_CAP_AMBIENT_RAISE,
    SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED, SECBIT_NO_SETUID_FIXUP, SECBIT_NO_SETUID_FIXUP_LOCKED,
    SECBIT_NOROOT, SECBIT_NOROOT_LOCKED, current_credentials, process_snapshot,
    set_current_credentials,
};

use super::user::{user_cstr, user_slice_mut, write_user, write_user_u64};
use super::{
    ARCH_GET_FS, ARCH_GET_GS, ARCH_SET_FS, ARCH_SET_GS, PR_GET_DUMPABLE, PR_GET_NO_NEW_PRIVS,
    PR_SET_CHILD_SUBREAPER, PR_SET_DUMPABLE, PR_SET_NAME, PR_SET_NO_NEW_PRIVS, PR_SET_PDEATHSIG,
    RANDOM_FALLBACK_SEED, RANDOM_STATE, XORSHIFT_MULTIPLIER,
};

/// `uname(buf)`: copy a Linux `struct utsname` into the user buffer.
pub(super) fn sys_uname(ptr: u64) -> i64 {
    let size = size_of::<UtsName>();
    let Some(buffer) = user_slice_mut(ptr, size) else {
        return Errno::EFAULT.as_i64();
    };

    let mut uts = UtsName::default();
    set_uts_field(&mut uts.sysname, kernel_abi::identity::SYSNAME);
    set_uts_bytes(&mut uts.nodename, &crate::process::uts::current_hostname());
    set_uts_field(&mut uts.release, kernel_abi::identity::RELEASE);
    set_uts_field(&mut uts.version, kernel_abi::identity::VERSION);
    set_uts_field(&mut uts.machine, kernel_abi::identity::MACHINE);
    set_uts_bytes(
        &mut uts.domainname,
        &crate::process::uts::current_domainname(),
    );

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
    set_uts_bytes(field, value.as_bytes());
}

fn set_uts_bytes(field: &mut [u8; 65], bytes: &[u8]) {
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

/// `PR_SET_KEEPCAPS`: set or clear the keepcaps flag.
pub(super) const PR_SET_KEEPCAPS: u64 = 8;
/// `PR_GET_KEEPCAPS`: report the keepcaps flag.
pub(super) const PR_GET_KEEPCAPS: u64 = 9;
/// `PR_CAPBSET_READ`: report one bounding-set bit.
pub(super) const PR_CAPBSET_READ: u64 = 23;
/// `PR_CAPBSET_DROP`: clear one bounding-set bit.
pub(super) const PR_CAPBSET_DROP: u64 = 24;
/// `PR_GET_SECUREBITS`: report the securebits mask.
pub(super) const PR_GET_SECUREBITS: u64 = 27;
/// `PR_SET_SECUREBITS`: replace the securebits mask.
pub(super) const PR_SET_SECUREBITS: u64 = 28;
/// `PR_CAP_AMBIENT`: ambient capability subcommands.
pub(super) const PR_CAP_AMBIENT: u64 = 47;
/// `PR_CAP_AMBIENT_IS_SET`: report one ambient bit.
pub(super) const PR_CAP_AMBIENT_IS_SET: u64 = 1;
/// `PR_CAP_AMBIENT_RAISE`: add one ambient bit.
pub(super) const PR_CAP_AMBIENT_RAISE: u64 = 2;
/// `PR_CAP_AMBIENT_LOWER`: remove one ambient bit.
pub(super) const PR_CAP_AMBIENT_LOWER: u64 = 3;
/// `PR_CAP_AMBIENT_CLEAR_ALL`: drop every ambient bit.
pub(super) const PR_CAP_AMBIENT_CLEAR_ALL: u64 = 4;

/// Every `SECBIT_*` bit the model knows.
const SECURE_ALL_BITS: u32 = SECBIT_NOROOT
    | SECBIT_NOROOT_LOCKED
    | SECBIT_NO_SETUID_FIXUP
    | SECBIT_NO_SETUID_FIXUP_LOCKED
    | SECBIT_KEEP_CAPS
    | SECBIT_KEEP_CAPS_LOCKED
    | SECBIT_NO_CAP_AMBIENT_RAISE
    | SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED;
/// Securebits that cannot be cleared once set.
const SECURE_ALL_LOCKS: u32 = SECBIT_NOROOT_LOCKED
    | SECBIT_NO_SETUID_FIXUP_LOCKED
    | SECBIT_KEEP_CAPS_LOCKED
    | SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED;

/// `prctl(option, ...)`: modelled capability/securebits options plus the
/// historical success no-op subset.
///
/// `PR_GET_DUMPABLE` reports the traditional dumpable value `1`: util-linux
/// `agetty` and `login` query it before loading credentials from
/// `$CREDENTIALS_DIRECTORY`, and `-EINVAL` made them take the wrong branch.
/// `PR_SET_DUMPABLE` stays an accepted no-op and does not change the reported
/// value yet.
///
/// The no-op options (`PR_SET_NAME`, `PR_SET_DUMPABLE`, `PR_SET_NO_NEW_PRIVS`,
/// `PR_SET_PDEATHSIG` and `PR_SET_CHILD_SUBREAPER`) never read user memory or
/// the process table. Everything else runs under the caller credentials and is
/// persisted only when the operation changes them.
pub(super) fn sys_prctl(option: u64, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> i64 {
    match option {
        PR_GET_DUMPABLE => 1,
        PR_GET_NO_NEW_PRIVS => i64::from(crate::process::no_new_privs()),
        PR_SET_NO_NEW_PRIVS => {
            if arg2 != 1 || arg3 != 0 || arg4 != 0 || arg5 != 0 {
                return Errno::EINVAL.as_i64();
            }
            match crate::process::set_no_new_privs() {
                Ok(()) => 0,
                Err(error) => error.as_errno().as_i64(),
            }
        }
        PR_SET_PDEATHSIG | PR_SET_DUMPABLE | PR_SET_NAME | PR_SET_CHILD_SUBREAPER => 0,
        PR_GET_KEEPCAPS | PR_GET_SECUREBITS | PR_CAPBSET_READ | PR_SET_KEEPCAPS
        | PR_SET_SECUREBITS | PR_CAPBSET_DROP | PR_CAP_AMBIENT => apply_prctl(option, arg2, arg3),
        _ => Errno::EINVAL.as_i64(),
    }
}

/// Apply one credential-related `prctl` option to the running slot.
fn apply_prctl(option: u64, arg2: u64, arg3: u64) -> i64 {
    let mut creds = match current_credentials() {
        Ok(creds) => creds,
        Err(error) => return error.as_errno().as_i64(),
    };
    match prctl_apply(option, arg2, arg3, &mut creds) {
        Ok((value, false)) => value,
        Ok((value, true)) => match set_current_credentials(creds) {
            Ok(()) => value,
            Err(error) => error.as_errno().as_i64(),
        },
        Err(errno) => errno.as_i64(),
    }
}

/// Apply `option` to an explicit credential value.
///
/// Returns the syscall result and whether `creds` changed. Split out from
/// [`sys_prctl`] so host tests can exercise every option without a live
/// process table and without user-memory access.
pub(super) fn prctl_apply(
    option: u64,
    arg2: u64,
    arg3: u64,
    creds: &mut Credentials,
) -> Result<(i64, bool), Errno> {
    match option {
        PR_GET_KEEPCAPS => Ok((creds.keepcaps as i64, false)),
        PR_GET_SECUREBITS => Ok((i64::from(creds.securebits), false)),
        PR_CAPBSET_READ => Ok((capbset_read(arg2, creds)?, false)),
        PR_CAP_AMBIENT if arg2 == PR_CAP_AMBIENT_IS_SET => {
            Ok((ambient_is_set(arg3, creds)?, false))
        }
        PR_SET_KEEPCAPS => {
            set_keepcaps(arg2, creds)?;
            Ok((0, true))
        }
        PR_SET_SECUREBITS => {
            set_securebits(arg2, creds)?;
            Ok((0, true))
        }
        PR_CAPBSET_DROP => {
            capbset_drop(arg2, creds)?;
            Ok((0, true))
        }
        PR_CAP_AMBIENT => {
            ambient_command(arg2, arg3, creds)?;
            Ok((0, true))
        }
        _ => Err(Errno::EINVAL),
    }
}

/// `PR_SET_KEEPCAPS`: only 0 and 1 are accepted.
fn set_keepcaps(arg: u64, creds: &mut Credentials) -> Result<(), Errno> {
    creds.keepcaps = match arg {
        0 => false,
        1 => true,
        _ => return Err(Errno::EINVAL),
    };
    Ok(())
}

/// `PR_SET_SECUREBITS`: mask the securebits and honor the locked ones.
///
/// The model keeps `keepcaps` as a separate field, so `PR_SET_KEEPCAPS` and the
/// `SECBIT_KEEP_CAPS` bit do not alias each other. A change requires
/// `CAP_SETPCAP` and may add bits but never clear a locked one.
fn set_securebits(bits: u64, creds: &mut Credentials) -> Result<(), Errno> {
    let bits = u32::try_from(bits).map_err(|_| Errno::EINVAL)?;
    if bits & !SECURE_ALL_BITS != 0 {
        return Err(Errno::EINVAL);
    }
    if !creds.has_cap_effective(CAP_SETPCAP) {
        return Err(Errno::EPERM);
    }
    if (creds.securebits & SECURE_ALL_LOCKS) & !bits != 0 {
        return Err(Errno::EPERM);
    }
    creds.securebits = bits;
    Ok(())
}

/// `PR_CAPBSET_READ`: 1 for a known capability still in bounding, otherwise 0.
///
/// Capabilities above `CAP_LAST_CAP` are invalid, which is how systemd (and
/// libcap) discover the last supported capability when
/// `/proc/sys/kernel/cap_last_cap` is unavailable.
fn capbset_read(cap: u64, creds: &Credentials) -> Result<i64, Errno> {
    if cap > u64::from(CAP_LAST_CAP) {
        return Err(Errno::EINVAL);
    }
    let cap = u32::try_from(cap).map_err(|_| Errno::EINVAL)?;
    Ok(creds.caps.has_bounding(cap) as i64)
}

/// `PR_CAPBSET_DROP`: clear a bounding bit, requiring `CAP_SETPCAP`.
fn capbset_drop(cap: u64, creds: &mut Credentials) -> Result<(), Errno> {
    if cap > u64::from(CAP_LAST_CAP) {
        return Err(Errno::EINVAL);
    }
    if !creds.has_cap_effective(CAP_SETPCAP) {
        return Err(Errno::EPERM);
    }
    // `cap <= CAP_LAST_CAP` keeps the shift below 64.
    creds.caps.bounding &= !(1u64 << cap);
    Ok(())
}

/// `PR_CAP_AMBIENT_IS_SET`: 1 when the ambient set has `cap`.
fn ambient_is_set(cap: u64, creds: &Credentials) -> Result<i64, Errno> {
    if cap > u64::from(CAP_LAST_CAP) {
        return Err(Errno::EINVAL);
    }
    let cap = u32::try_from(cap).map_err(|_| Errno::EINVAL)?;
    Ok(creds.caps.has_ambient(cap) as i64)
}

/// `PR_CAP_AMBIENT` mutating subcommands.
///
/// `RAISE` needs the capability in both permitted and inheritable and respects
/// `SECBIT_NO_CAP_AMBIENT_RAISE`; `LOWER` requires the bit to be present;
/// `CLEAR_ALL` requires the capability argument to be zero.
fn ambient_command(subcommand: u64, cap: u64, creds: &mut Credentials) -> Result<(), Errno> {
    match subcommand {
        PR_CAP_AMBIENT_RAISE => {
            if cap > u64::from(CAP_LAST_CAP) {
                return Err(Errno::EINVAL);
            }
            let cap = u32::try_from(cap).map_err(|_| Errno::EINVAL)?;
            if !creds.caps.has_permitted(cap) || !creds.caps.has_inheritable(cap) {
                return Err(Errno::EPERM);
            }
            if creds.has_securebit(SECBIT_NO_CAP_AMBIENT_RAISE) {
                return Err(Errno::EPERM);
            }
            creds.caps.ambient |= 1u64 << cap;
            Ok(())
        }
        PR_CAP_AMBIENT_LOWER => {
            if cap > u64::from(CAP_LAST_CAP) {
                return Err(Errno::EINVAL);
            }
            let cap = u32::try_from(cap).map_err(|_| Errno::EINVAL)?;
            if !creds.caps.has_ambient(cap) {
                return Err(Errno::EINVAL);
            }
            creds.caps.ambient &= !(1u64 << cap);
            Ok(())
        }
        PR_CAP_AMBIENT_CLEAR_ALL => {
            if cap != 0 {
                return Err(Errno::EINVAL);
            }
            creds.caps.ambient = 0;
            Ok(())
        }
        _ => Err(Errno::EINVAL),
    }
}

/// Linux `struct sysinfo` for x86_64 (112 bytes).
///
/// Verified against the host C ABI: `uptime` at 0, `loads` at 8, `totalram`
/// at 32, `freeram` at 40, `sharedram` at 48, `bufferram` at 56, `totalswap`
/// at 64, `freeswap` at 72, `procs` at 80, `totalhigh` at 88, `freehigh` at
/// 96 and `mem_unit` at 104. The last four bytes are padding to the 8-byte
/// alignment; the libc5 `_f` field is empty on 64-bit.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct SysInfo {
    uptime: i64,
    loads: [u64; 3],
    totalram: u64,
    freeram: u64,
    sharedram: u64,
    bufferram: u64,
    totalswap: u64,
    freeswap: u64,
    procs: u16,
    pad: u16,
    totalhigh: u64,
    freehigh: u64,
    mem_unit: u32,
}

/// Size of [`SysInfo`] on x86_64.
const SYSINFO_SIZE: usize = 112;

const _: () = {
    assert!(size_of::<SysInfo>() == SYSINFO_SIZE);
    assert!(offset_of!(SysInfo, uptime) == 0);
    assert!(offset_of!(SysInfo, loads) == 8);
    assert!(offset_of!(SysInfo, totalram) == 32);
    assert!(offset_of!(SysInfo, freeram) == 40);
    assert!(offset_of!(SysInfo, sharedram) == 48);
    assert!(offset_of!(SysInfo, bufferram) == 56);
    assert!(offset_of!(SysInfo, totalswap) == 64);
    assert!(offset_of!(SysInfo, freeswap) == 72);
    assert!(offset_of!(SysInfo, procs) == 80);
    assert!(offset_of!(SysInfo, totalhigh) == 88);
    assert!(offset_of!(SysInfo, freehigh) == 96);
    assert!(offset_of!(SysInfo, mem_unit) == 104);
};

/// `sysinfo(info)`: fill the Linux structure from the available sources.
///
/// Memory values are bytes (`mem_unit == 1`). `totalram` is the managed frame
/// count since boot, `freeram` the current free frames and `sharedram` the
/// page-cache bytes (the closest modelled shared-memory source). There is no
/// swap, high memory or buffer cache accounting, so those fields are zero.
/// Load averages are not tracked either and stay `[0, 0, 0]`; `procs` counts
/// live process slots and `uptime` comes from the calibrated monotonic clock.
pub(super) fn sys_sysinfo(info_ptr: u64) -> i64 {
    write_user(info_ptr, build_sysinfo())
}

/// Snapshot the sources used by [`sys_sysinfo`].
fn build_sysinfo() -> SysInfo {
    let uptime = super::time::monotonic_seconds();

    let (free, allocated, freed) = crate::init::with_frames(|frames| {
        (
            frames.free_frames(),
            frames.allocated_frames(),
            frames.freed_frames(),
        )
    });
    // The allocator does not keep the boot-time free count: free plus net
    // allocations since init is the managed total, like `/proc/meminfo`.
    let managed = free.saturating_add(allocated.saturating_sub(freed));
    let page_bytes = PAGE_SIZE as u64;
    let totalram = u64::try_from(managed)
        .unwrap_or(u64::MAX)
        .saturating_mul(page_bytes);
    let freeram = u64::try_from(free)
        .unwrap_or(u64::MAX)
        .saturating_mul(page_bytes);
    let sharedram = u64::try_from(crate::page_cache::stats().bytes).unwrap_or(u64::MAX);

    let procs = u16::try_from(process_snapshot().iter().flatten().count()).unwrap_or(u16::MAX);

    SysInfo {
        uptime,
        loads: [0; 3],
        totalram,
        freeram,
        sharedram,
        bufferram: 0,
        totalswap: 0,
        freeswap: 0,
        procs,
        pad: 0,
        totalhigh: 0,
        freehigh: 0,
        mem_unit: 1,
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

/// `keyctl` commands used by `pam_keyinit`.
const KEYCTL_GET_KEYRING_ID: u64 = 0;
const KEYCTL_JOIN_SESSION_KEYRING: u64 = 1;
const KEYCTL_REVOKE: u64 = 3;
const KEYCTL_LINK: u64 = 8;

/// `keyctl(cmd, arg2, arg3, arg4, arg5)`: minimal session-keyring stub.
///
/// The kernel has no keyring subsystem. `pam_keyinit` (optional in the Arch
/// login stack) only needs the session-keyring queries and link/revoke calls to
/// succeed so `pam_open_session` can proceed:
///
/// - `KEYCTL_GET_KEYRING_ID` and `KEYCTL_JOIN_SESSION_KEYRING` return success
///   (`0`) without creating a keyring (the keyring name and special ids are
///   not stored).
/// - `KEYCTL_REVOKE` and `KEYCTL_LINK` return success as no-ops.
/// - Every other command returns `-ENOSYS`.
///
/// The arguments are not dereferenced because no key object exists.
pub(super) fn sys_keyctl(cmd: u64, _arg2: u64, _arg3: u64, _arg4: u64, _arg5: u64) -> i64 {
    match cmd {
        KEYCTL_GET_KEYRING_ID | KEYCTL_JOIN_SESSION_KEYRING => 0,
        KEYCTL_REVOKE | KEYCTL_LINK => 0,
        _ => Errno::ENOSYS.as_i64(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use kernel_abi::syscall::nr;
    use kernel_core::arch::x86_64::syscall::USER_LIMIT;
    use kernel_core::task::TaskState;

    use crate::process::test_support;
    use crate::syscall::dispatch;

    #[test]
    fn sysinfo_layout_matches_linux_x86_64() {
        assert_eq!(size_of::<SysInfo>(), SYSINFO_SIZE);
        assert_eq!(offset_of!(SysInfo, uptime), 0);
        assert_eq!(offset_of!(SysInfo, loads), 8);
        assert_eq!(offset_of!(SysInfo, totalram), 32);
        assert_eq!(offset_of!(SysInfo, freeram), 40);
        assert_eq!(offset_of!(SysInfo, sharedram), 48);
        assert_eq!(offset_of!(SysInfo, bufferram), 56);
        assert_eq!(offset_of!(SysInfo, totalswap), 64);
        assert_eq!(offset_of!(SysInfo, freeswap), 72);
        assert_eq!(offset_of!(SysInfo, procs), 80);
        assert_eq!(offset_of!(SysInfo, totalhigh), 88);
        assert_eq!(offset_of!(SysInfo, freehigh), 96);
        assert_eq!(offset_of!(SysInfo, mem_unit), 104);
    }

    #[test]
    fn sysinfo_reports_byte_units_and_zeroed_fallbacks() {
        let info = build_sysinfo();
        assert_eq!(info.mem_unit, 1);
        assert_eq!(info.loads, [0, 0, 0]);
        assert_eq!(info.bufferram, 0);
        assert_eq!(info.totalswap, 0);
        assert_eq!(info.freeswap, 0);
        assert_eq!(info.totalhigh, 0);
        assert_eq!(info.freehigh, 0);
        assert!(info.uptime >= 0);
        assert!(info.totalram >= info.freeram);
    }

    #[test]
    fn sysinfo_counts_live_processes() {
        let _guard = test_support::TABLE_TEST_LOCK.lock();
        test_support::clear();
        assert_eq!(build_sysinfo().procs, 0);
        test_support::install(0, 1, TaskState::Running);
        test_support::install(1, 2, TaskState::Runnable);
        assert_eq!(build_sysinfo().procs, 2);
        test_support::clear();
    }

    #[test]
    fn sysinfo_rejects_missing_and_short_buffers() {
        assert_eq!(
            dispatch(nr::SYSINFO, 0, 0, 0, 0, 0, 0),
            Errno::EFAULT.as_i64()
        );
        assert_eq!(
            dispatch(nr::SYSINFO, USER_LIMIT - 4, 0, 0, 0, 0, 0),
            Errno::EFAULT.as_i64()
        );
        assert_eq!(
            dispatch(nr::SYSINFO, u64::MAX, 0, 0, 0, 0, 0),
            Errno::EFAULT.as_i64()
        );
    }

    #[test]
    fn prctl_get_dumpable_reports_enabled() {
        for args in [(0, 0), (1, 0), (2, 0), (u64::MAX, 0)] {
            assert_eq!(
                dispatch(nr::PRCTL, PR_GET_DUMPABLE, args.0, args.1, 0, 0, 0),
                1
            );
        }
        assert_eq!(dispatch(nr::PRCTL, PR_SET_DUMPABLE, 0, 0, 0, 0, 0), 0);
        assert_eq!(dispatch(nr::PRCTL, PR_GET_DUMPABLE, 0, 0, 0, 0, 0), 1);
        assert_eq!(
            dispatch(nr::PRCTL, 0xdead, 0, 0, 0, 0, 0),
            Errno::EINVAL.as_i64()
        );
    }

    #[test]
    fn keyctl_stub_covers_pam_keyinit_commands() {
        assert_eq!(
            dispatch(nr::KEYCTL, KEYCTL_GET_KEYRING_ID, 0, 0, 0, 0, 0),
            0
        );
        assert_eq!(
            dispatch(nr::KEYCTL, KEYCTL_JOIN_SESSION_KEYRING, 0, 0, 0, 0, 0),
            0
        );
        assert_eq!(dispatch(nr::KEYCTL, KEYCTL_LINK, 0, 0, 0, 0, 0), 0);
        assert_eq!(dispatch(nr::KEYCTL, KEYCTL_REVOKE, 1, 0, 0, 0, 0), 0);
        assert_eq!(
            dispatch(nr::KEYCTL, 99, 0, 0, 0, 0, 0),
            Errno::ENOSYS.as_i64()
        );
    }
}
