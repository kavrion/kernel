//! `capget` and `capset`: per-process Linux capability sets (version 3).
//!
//! Both calls speak the version 3 layout: an eight-byte [`CapUserHeader`]
//! (version and PID) followed by two twelve-byte [`CapUserData`] entries. The
//! first entry carries capabilities 0..=31 and the second one 32..=63, so a
//! two-entry array always covers the 64-bit sets of the process model.
//!
//! `capget` resolves PID 0 and the caller PID to the running slot; any other
//! PID is looked up with [`credentials_of`]. There is no permission mediation
//! yet, so reading another process is allowed (documented simplification).
//! `capset` only writes the caller: a different PID returns `EPERM` after
//! checking that it exists, because cross-process credential writes need the
//! capability-based permission model this kernel does not have.
//!
//! Bits above [`CAP_LAST_CAP`] are not modelled; the version 3 words are
//! truncated to [`CapabilitySets::ALL_KNOWN`] instead of failing. When the
//! caller passes another capability version, both calls write the preferred
//! version 3 back into the user header (keeping the PID field untouched) before
//! returning `EINVAL`, as Linux's `cap_validate_magic` does. `capget` with a
//! null data pointer and version 3 returns success, and `capset` keeps the
//! ambient invariant `ambient ⊆ permitted ∩ inheritable` by clearing stale
//! ambient bits, matching how Linux recomputes ambient state on a credential
//! change.

use kernel_abi::Errno;
use kernel_abi::caps::{
    CAP_LAST_CAP, CAP_SETPCAP, CapUserData, CapUserHeader, LINUX_CAPABILITY_VERSION_3,
};
use kernel_core::KernelResult;

use crate::process::{
    CapabilitySets, Credentials, credentials_of, current_credentials, current_pid,
    set_current_credentials,
};

use super::user::{read_user, write_user};

/// Number of version 3 data entries.
const CAP_DATA_ENTRIES: usize = 2;

/// Resolved capability target of a header PID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Target {
    /// PID 0 or the caller: the running slot.
    Current,
    /// Any other PID, resolved through the process table.
    Other(u64),
}

/// `capget(header, data)`.
pub(super) fn sys_capget(header_ptr: u64, data_ptr: u64) -> i64 {
    let header = match read_user::<CapUserHeader>(header_ptr) {
        Ok(header) => header,
        Err(errno) => return errno.as_i64(),
    };
    if let Err(errno) = validate_header_version(header_ptr, header.version) {
        return errno.as_i64();
    }
    if data_ptr == 0 {
        return 0;
    }
    let data = match capget_data(header) {
        Ok(data) => data,
        Err(errno) => return errno.as_i64(),
    };
    if write_user(header_ptr, header) != 0 {
        return Errno::EFAULT.as_i64();
    }
    write_user(data_ptr, data)
}

/// `capset(header, data)`.
pub(super) fn sys_capset(header_ptr: u64, data_ptr: u64) -> i64 {
    let header = match read_user::<CapUserHeader>(header_ptr) {
        Ok(header) => header,
        Err(errno) => return errno.as_i64(),
    };
    if let Err(errno) = validate_header_version(header_ptr, header.version) {
        return errno.as_i64();
    }
    // Linux validates the magic and the target PID before copying the data.
    if let Err(errno) = capset_target(header) {
        return errno.as_i64();
    }
    let data = match read_user::<[CapUserData; CAP_DATA_ENTRIES]>(data_ptr) {
        Ok(data) => data,
        Err(errno) => return errno.as_i64(),
    };
    match capset_data(data) {
        Ok(()) => 0,
        Err(errno) => errno.as_i64(),
    }
}

/// Copy the capability sets selected by `header` into the version 3 layout.
fn capget_data(header: CapUserHeader) -> Result<[CapUserData; CAP_DATA_ENTRIES], Errno> {
    validate_version(header.version)?;
    let creds = match target_of(header.pid)? {
        Target::Current => kernel_result(current_credentials()),
        Target::Other(pid) => kernel_result(credentials_of(pid)),
    }?;
    Ok(encode(&creds))
}

/// Validate the `capset` header and reject cross-process targets.
fn capset_target(header: CapUserHeader) -> Result<(), Errno> {
    validate_version(header.version)?;
    match target_of(header.pid)? {
        Target::Current => Ok(()),
        Target::Other(pid) => {
            // The target must exist before the permission check, so an unknown
            // PID reports ESRCH and a live one reports the missing model.
            kernel_result(credentials_of(pid))?;
            Err(Errno::EPERM)
        }
    }
}

/// Apply the version 3 data to the caller credentials.
fn capset_data(data: [CapUserData; CAP_DATA_ENTRIES]) -> Result<(), Errno> {
    let old = kernel_result(current_credentials())?;
    let new = apply_capset(data, old)?;
    kernel_result(set_current_credentials(new))
}

/// Check the version field and write back [`LINUX_CAPABILITY_VERSION_3`].
///
/// Linux stores its preferred version in the user header before returning
/// `EINVAL`, keeping `pid` untouched; a failed write is `EFAULT`.
fn validate_header_version(header_ptr: u64, version: u32) -> Result<(), Errno> {
    if version == LINUX_CAPABILITY_VERSION_3 {
        return Ok(());
    }
    if write_user::<u32>(header_ptr, LINUX_CAPABILITY_VERSION_3) != 0 {
        return Err(Errno::EFAULT);
    }
    Err(Errno::EINVAL)
}

/// Check the only supported capability header version without user memory.
fn validate_version(version: u32) -> Result<(), Errno> {
    if version == LINUX_CAPABILITY_VERSION_3 {
        Ok(())
    } else {
        Err(Errno::EINVAL)
    }
}

/// Resolve the header PID without touching the process table.
fn target_of(pid: i32) -> Result<Target, Errno> {
    if pid == 0 {
        return Ok(Target::Current);
    }
    let pid = u64::try_from(pid).map_err(|_| Errno::ESRCH)?;
    if pid == current_pid() {
        Ok(Target::Current)
    } else {
        Ok(Target::Other(pid))
    }
}

/// Split a 64-bit set into the two version 3 words.
const fn split(value: u64) -> (u32, u32) {
    (value as u32, (value >> 32) as u32)
}

/// Join the two version 3 words into a 64-bit set.
const fn join(low: u32, high: u32) -> u64 {
    (low as u64) | ((high as u64) << 32)
}

/// Encode the effective, permitted and inheritable sets into user data.
fn encode(creds: &Credentials) -> [CapUserData; CAP_DATA_ENTRIES] {
    let (effective_low, effective_high) = split(creds.caps.effective);
    let (permitted_low, permitted_high) = split(creds.caps.permitted);
    let (inheritable_low, inheritable_high) = split(creds.caps.inheritable);
    [
        CapUserData {
            effective: effective_low,
            permitted: permitted_low,
            inheritable: inheritable_low,
        },
        CapUserData {
            effective: effective_high,
            permitted: permitted_high,
            inheritable: inheritable_high,
        },
    ]
}

/// Decode two version 3 entries into the three capability sets.
fn decode(data: [CapUserData; CAP_DATA_ENTRIES]) -> (u64, u64, u64) {
    let effective = join(data[0].effective, data[1].effective);
    let permitted = join(data[0].permitted, data[1].permitted);
    let inheritable = join(data[0].inheritable, data[1].inheritable);
    (effective, permitted, inheritable)
}

/// Validate `capset` data against the old credentials.
///
/// The checks follow Linux's `cap_capset`: effective must be a subset of the
/// new permitted set (it may raise bits already in permitted), permitted and
/// inheritable can only shrink or stay inside the old sets, and inheritable
/// stays inside the old inheritable/bounding union (without `CAP_SETPCAP` it
/// also stays inside old inheritable/permitted). The bounding cap is kept from
/// the previous model so the permitted set never escapes it.
fn apply_capset(
    data: [CapUserData; CAP_DATA_ENTRIES],
    old: Credentials,
) -> Result<Credentials, Errno> {
    let (effective, permitted, inheritable) = decode(data);
    let effective = effective & CapabilitySets::ALL_KNOWN;
    let permitted = permitted & CapabilitySets::ALL_KNOWN;
    let inheritable = inheritable & CapabilitySets::ALL_KNOWN;

    if effective & !permitted != 0 {
        return Err(Errno::EPERM);
    }
    if permitted & !old.caps.bounding != 0 || permitted & !old.caps.permitted != 0 {
        return Err(Errno::EPERM);
    }
    if !unrestricted(&old) && inheritable & !(old.caps.inheritable | old.caps.permitted) != 0 {
        return Err(Errno::EPERM);
    }
    if inheritable & !(old.caps.inheritable | old.caps.bounding) != 0 {
        return Err(Errno::EPERM);
    }

    let mut new = old;
    new.caps.effective = effective;
    new.caps.permitted = permitted;
    new.caps.inheritable = inheritable;
    // Keep ambient capabilities tied to both sets they are raised from.
    new.caps.ambient &= permitted & inheritable;
    Ok(new)
}

/// Whether the caller holds `CAP_SETPCAP` (root shortcut included).
fn unrestricted(creds: &Credentials) -> bool {
    creds.has_cap_effective(CAP_SETPCAP)
}

/// Map a kernel result to its errno.
fn kernel_result<T>(result: KernelResult<T>) -> Result<T, Errno> {
    result.map_err(|error| error.as_errno())
}

/// The highest capability accepted by the version 3 words.
const _: () = assert!(CAP_LAST_CAP < 64);

#[cfg(test)]
mod tests {
    use super::*;
    use kernel_abi::caps::CAP_CHOWN;
    use kernel_abi::syscall::nr;

    use crate::syscall::dispatch;

    fn header(version: u32, pid: i32) -> CapUserHeader {
        CapUserHeader { version, pid }
    }

    fn raw_data(effective: u64, permitted: u64, inheritable: u64) -> [CapUserData; 2] {
        let (effective_low, effective_high) = split(effective);
        let (permitted_low, permitted_high) = split(permitted);
        let (inheritable_low, inheritable_high) = split(inheritable);
        [
            CapUserData {
                effective: effective_low,
                permitted: permitted_low,
                inheritable: inheritable_low,
            },
            CapUserData {
                effective: effective_high,
                permitted: permitted_high,
                inheritable: inheritable_high,
            },
        ]
    }

    fn limited_bounding(bit: u32) -> Credentials {
        let mut creds = Credentials::root();
        creds.caps.bounding &= !(1u64 << bit);
        creds
    }

    #[test]
    fn version_three_words_roundtrip_64_bit_sets() {
        let pattern = (1u64 << 0) | (1u64 << 31) | (1u64 << 32) | (1u64 << CAP_LAST_CAP);
        let data = raw_data(pattern, pattern, pattern);
        assert_eq!(decode(data), (pattern, pattern, pattern));

        let mut creds = Credentials::root();
        creds.caps.effective = pattern;
        creds.caps.permitted = pattern;
        creds.caps.inheritable = pattern;
        assert_eq!(decode(encode(&creds)), (pattern, pattern, pattern));
    }

    #[test]
    fn header_version_and_target_rules() {
        assert_eq!(validate_version(LINUX_CAPABILITY_VERSION_3), Ok(()));
        assert_eq!(validate_version(0x2008_0521), Err(Errno::EINVAL));
        assert_eq!(
            validate_header_version(0, LINUX_CAPABILITY_VERSION_3),
            Ok(())
        );
        assert_eq!(validate_header_version(0, 0x2008_0521), Err(Errno::EFAULT));
        assert_eq!(target_of(0), Ok(Target::Current));
        assert_eq!(target_of(1), Ok(Target::Current));
        assert_eq!(target_of(2), Ok(Target::Other(2)));
        assert_eq!(target_of(-1), Err(Errno::ESRCH));
    }

    #[test]
    fn capset_rejects_effective_outside_permitted() {
        let data = raw_data(1u64 << CAP_CHOWN, 0, 0);
        assert_eq!(apply_capset(data, Credentials::root()), Err(Errno::EPERM));
    }

    #[test]
    fn capset_rejects_permitted_outside_bounding() {
        let data = raw_data(1u64 << CAP_CHOWN, 1u64 << CAP_CHOWN, 0);
        assert_eq!(
            apply_capset(data, limited_bounding(CAP_CHOWN)),
            Err(Errno::EPERM)
        );
    }

    #[test]
    fn unprivileged_capset_only_reduces_the_sets() {
        let mut old = Credentials::root();
        old.uid = 1000;
        old.euid = 1000;
        old.caps = CapabilitySets::empty();
        old.caps.bounding = CapabilitySets::ALL_KNOWN;
        old.caps.effective = 1u64 << CAP_CHOWN;
        old.caps.permitted = 1u64 << CAP_CHOWN;
        old.caps.inheritable = 1u64 << CAP_CHOWN;

        let raise = raw_data(
            1u64 << CAP_SETPCAP,
            1u64 << CAP_SETPCAP,
            1u64 << CAP_SETPCAP,
        );
        assert_eq!(apply_capset(raise, old), Err(Errno::EPERM));

        let reduce = raw_data(0, 1u64 << CAP_CHOWN, 0);
        let new = apply_capset(reduce, old).expect("subset reduction");
        assert_eq!(new.caps.effective, 0);
        assert_eq!(new.caps.permitted, 1u64 << CAP_CHOWN);
        assert_eq!(new.caps.inheritable, 0);
    }

    #[test]
    fn capset_roundtrips_and_clears_stale_ambient_bits() {
        let mut old = Credentials::root();
        old.caps.effective = 1u64 << CAP_CHOWN;
        old.caps.permitted = (1u64 << CAP_CHOWN) | (1u64 << CAP_SETPCAP);
        old.caps.inheritable = 1u64 << CAP_CHOWN;
        old.caps.ambient = (1u64 << CAP_CHOWN) | (1u64 << CAP_SETPCAP);

        let new = apply_capset(encode(&old), old).expect("capset roundtrip");
        assert_eq!(new.caps.effective, old.caps.effective);
        assert_eq!(new.caps.permitted, old.caps.permitted);
        assert_eq!(new.caps.inheritable, old.caps.inheritable);
        // CAP_SETPCAP is not inheritable, so its ambient bit must disappear.
        assert_eq!(new.caps.ambient, 1u64 << CAP_CHOWN);
    }

    #[test]
    fn capset_truncates_bits_above_the_last_capability() {
        let high = 1u64 << (CAP_LAST_CAP + 1);
        let data = raw_data(0, high, 0);
        let new = apply_capset(data, Credentials::root()).expect("truncated request");
        assert_eq!(new.caps.permitted, 0);
    }

    #[test]
    fn capget_and_capset_reject_bad_user_pointers() {
        assert_eq!(
            dispatch(nr::CAPGET, 0, 0, 0, 0, 0, 0),
            Errno::EFAULT.as_i64()
        );
        assert_eq!(
            dispatch(nr::CAPGET, u64::MAX, 0, 0, 0, 0, 0),
            Errno::EFAULT.as_i64()
        );
        assert_eq!(
            dispatch(nr::CAPSET, 0, 0, 0, 0, 0, 0),
            Errno::EFAULT.as_i64()
        );
        assert_eq!(
            dispatch(nr::CAPSET, u64::MAX, 0, 0, 0, 0, 0),
            Errno::EFAULT.as_i64()
        );
    }

    #[test]
    fn capget_without_a_process_table_reports_eagain() {
        // Host tests never initialize the global process table, so resolving
        // the current credentials stops at the `WouldBlock` guard.
        assert_eq!(
            capget_data(header(LINUX_CAPABILITY_VERSION_3, 0)),
            Err(Errno::EAGAIN)
        );
    }

    #[test]
    fn capset_raises_effective_from_permitted() {
        let bit = 1u64 << CAP_CHOWN;
        let mut old = Credentials::root();
        old.uid = 1000;
        old.euid = 1000;
        old.caps = CapabilitySets::empty();
        old.caps.bounding = CapabilitySets::ALL_KNOWN;
        old.caps.permitted = bit;

        let new = apply_capset(raw_data(bit, bit, 0), old).expect("raise effective from permitted");
        assert_eq!(new.caps.effective, bit);
        assert_eq!(new.caps.permitted, bit);
        assert_eq!(new.caps.inheritable, 0);
    }

    #[test]
    fn capset_enforces_permitted_and_inheritable_rules() {
        let bit = 1u64 << CAP_CHOWN;
        let other = 1u64 << CAP_SETPCAP;
        let mut old = Credentials::root();
        old.uid = 1000;
        old.euid = 1000;
        old.caps = CapabilitySets::empty();
        old.caps.bounding = CapabilitySets::ALL_KNOWN;
        old.caps.permitted = bit;

        assert_eq!(
            apply_capset(raw_data(other, bit, 0), old),
            Err(Errno::EPERM)
        );
        assert_eq!(
            apply_capset(raw_data(bit, bit | other, 0), old),
            Err(Errno::EPERM)
        );
        assert_eq!(
            apply_capset(raw_data(0, bit, other), old),
            Err(Errno::EPERM)
        );

        let new = apply_capset(raw_data(bit, bit, bit), old).expect("inheritable from permitted");
        assert_eq!(new.caps.inheritable, bit);

        let mut limited = Credentials::root();
        limited.caps.bounding &= !bit;
        assert_eq!(
            apply_capset(raw_data(0, 0, bit), limited),
            Err(Errno::EPERM)
        );

        // With CAP_SETPCAP, inheritable may grow inside the bounding set.
        let mut privileged = Credentials::root();
        privileged.caps = CapabilitySets::empty();
        privileged.caps.bounding = CapabilitySets::ALL_KNOWN;
        privileged.caps.permitted = bit;
        let new = apply_capset(raw_data(0, bit, other), privileged)
            .expect("CAP_SETPCAP inheritable growth");
        assert_eq!(new.caps.inheritable, other);
    }

    #[test]
    fn capget_and_capset_version_writeback_and_null_data() {
        use core::ffi::c_void;
        use core::sync::atomic::{AtomicUsize, Ordering};

        unsafe extern "C" {
            fn mmap(
                addr: *mut c_void,
                len: usize,
                prot: i32,
                flags: i32,
                fd: i32,
                offset: i64,
            ) -> *mut c_void;
        }

        const ADDR: usize = 0x0058_0000;
        const PAGE: usize = 0x1000;
        const PROT_READ: i32 = 1;
        const PROT_WRITE: i32 = 2;
        const MAP_PRIVATE: i32 = 0x02;
        const MAP_FIXED_NOREPLACE: i32 = 0x10_0000;
        const MAP_ANONYMOUS: i32 = 0x20;

        static PAGE_PTR: AtomicUsize = AtomicUsize::new(0);
        let mapped = PAGE_PTR.load(Ordering::Relaxed);
        let page = if mapped != 0 {
            mapped as u64
        } else {
            // SAFETY: test-only anonymous mapping of an unused fixed page
            // inside the low user window; arguments match the Linux mmap ABI.
            let ptr = unsafe {
                mmap(
                    ADDR as *mut c_void,
                    PAGE,
                    PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                    -1,
                    0,
                )
            };
            assert_ne!(ptr as isize, -1, "mmap of the capability test page failed");
            assert_eq!(ptr as usize, ADDR);
            PAGE_PTR.store(ptr as usize, Ordering::Relaxed);
            ptr as u64
        };

        // SAFETY: `ptr` is inside the mapped test page and aligned to header.
        unsafe { (page as *mut CapUserHeader).write_unaligned(header(0, 4321)) };
        assert_eq!(
            dispatch(nr::CAPGET, page, 0, 0, 0, 0, 0),
            Errno::EINVAL.as_i64()
        );
        // SAFETY: same mapped header read back after the syscall writeback.
        let after = unsafe { (page as *const CapUserHeader).read_unaligned() };
        assert_eq!(after.version, LINUX_CAPABILITY_VERSION_3);
        assert_eq!(after.pid, 4321);

        // A non-null data pointer still gets EINVAL from the invalid version.
        let second = page + 64;
        // SAFETY: `second` stays inside the mapped test page.
        unsafe { (second as *mut CapUserHeader).write_unaligned(header(0x2008_0521, 99)) };
        assert_eq!(
            dispatch(nr::CAPGET, second, page + 128, 0, 0, 0, 0),
            Errno::EINVAL.as_i64()
        );
        // SAFETY: same mapped header read back after the syscall writeback.
        let after = unsafe { (second as *const CapUserHeader).read_unaligned() };
        assert_eq!(after.version, LINUX_CAPABILITY_VERSION_3);
        assert_eq!(after.pid, 99);

        // Version 3 with a null data pointer succeeds without touching the
        // process table.
        let third = page + 192;
        // SAFETY: `third` stays inside the mapped test page.
        unsafe {
            (third as *mut CapUserHeader).write_unaligned(header(LINUX_CAPABILITY_VERSION_3, 77))
        };
        assert_eq!(dispatch(nr::CAPGET, third, 0, 0, 0, 0, 0), 0);
        // SAFETY: same mapped header read back after the success.
        let after = unsafe { (third as *const CapUserHeader).read_unaligned() };
        assert_eq!(after.version, LINUX_CAPABILITY_VERSION_3);
        assert_eq!(after.pid, 77);

        // capset shares the same version writeback path.
        let fourth = page + 256;
        // SAFETY: `fourth` stays inside the mapped test page.
        unsafe { (fourth as *mut CapUserHeader).write_unaligned(header(0, 55)) };
        assert_eq!(
            dispatch(nr::CAPSET, fourth, 0, 0, 0, 0, 0),
            Errno::EINVAL.as_i64()
        );
        // SAFETY: same mapped header read back after the syscall writeback.
        let after = unsafe { (fourth as *const CapUserHeader).read_unaligned() };
        assert_eq!(after.version, LINUX_CAPABILITY_VERSION_3);
        assert_eq!(after.pid, 55);
    }
}
