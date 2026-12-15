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
//! truncated to [`CapabilitySets::ALL_KNOWN`] instead of failing. `capget`
//! writes the header back next to the data, and `capset` keeps the ambient
//! invariant `ambient ⊆ permitted ∩ inheritable` by clearing stale ambient
//! bits, matching how Linux recomputes ambient state on a credential change.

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

/// Check the only supported capability header version.
fn validate_version(version: u32) -> Result<(), Errno> {
    if version == LINUX_CAPABILITY_VERSION_3 {
        Ok(())
    } else {
        // Linux writes its preferred version back before returning EINVAL;
        // the writeback is not modelled because the header may be read-only.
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
/// The checks follow the Linux order: effective must be a subset of permitted,
/// permitted must stay inside the bounding set, and a caller without
/// `CAP_SETPCAP` and a non-root effective UID may only reduce the three sets.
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
    if permitted & !old.caps.bounding != 0 {
        return Err(Errno::EPERM);
    }
    if !unrestricted(&old)
        && (effective & !old.caps.effective != 0
            || permitted & !old.caps.permitted != 0
            || inheritable & !old.caps.inheritable != 0)
    {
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

/// Whether the caller may raise sets without a reduction check.
fn unrestricted(creds: &Credentials) -> bool {
    creds.euid == 0 || creds.has_cap_effective(CAP_SETPCAP)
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
}
