//! Identity syscalls: `setuid` family, groups and filesystem IDs.
//!
//! The transition rules live on [`Credentials`](crate::process::Credentials) so
//! they can be tested without the process table; this module only fetches and
//! stores the calling slot's credentials, decodes the Linux `-1` sentinels and
//! copies the supplementary group list through the validated user helpers.
//!
//! The group list is limited to [`MAX_GROUPS`] entries because the credential
//! struct is a fixed-size `Copy` value. A larger `setgroups` request fails with
//! `EINVAL` instead of truncating.

use kernel_abi::Errno;
use kernel_abi::caps::CAP_SETGID;
use kernel_core::{KernelError, KernelResult};

use crate::process::{Credentials, MAX_GROUPS, current_credentials, set_current_credentials};

use super::user::{user_slice, user_slice_mut, write_user};

/// `setuid(uid)`.
pub(super) fn sys_setuid(uid: u64) -> i64 {
    mutate(|creds| creds.apply_setuid(uid as u32))
}

/// `setgid(gid)`.
pub(super) fn sys_setgid(gid: u64) -> i64 {
    mutate(|creds| creds.apply_setgid(gid as u32))
}

/// `setreuid(ruid, euid)`.
pub(super) fn sys_setreuid(ruid: u64, euid: u64) -> i64 {
    mutate(|creds| creds.apply_setreuid(decode_id(ruid), decode_id(euid)))
}

/// `setregid(rgid, egid)`.
pub(super) fn sys_setregid(rgid: u64, egid: u64) -> i64 {
    mutate(|creds| creds.apply_setregid(decode_id(rgid), decode_id(egid)))
}

/// `setresuid(ruid, euid, suid)`.
pub(super) fn sys_setresuid(ruid: u64, euid: u64, suid: u64) -> i64 {
    mutate(|creds| creds.apply_setresuid(decode_id(ruid), decode_id(euid), decode_id(suid)))
}

/// `setresgid(rgid, egid, sgid)`.
pub(super) fn sys_setresgid(rgid: u64, egid: u64, sgid: u64) -> i64 {
    mutate(|creds| creds.apply_setresgid(decode_id(rgid), decode_id(egid), decode_id(sgid)))
}

/// `getresuid(ruid, euid, suid)`.
pub(super) fn sys_getresuid(ruid: u64, euid: u64, suid: u64) -> i64 {
    let creds = match current_credentials() {
        Ok(creds) => creds,
        Err(error) => return error.as_errno().as_i64(),
    };
    match getresuid_in(&creds, ruid, euid, suid) {
        Ok(()) => 0,
        Err(errno) => errno.as_i64(),
    }
}

/// `getresgid(rgid, egid, sgid)`.
pub(super) fn sys_getresgid(rgid: u64, egid: u64, sgid: u64) -> i64 {
    let creds = match current_credentials() {
        Ok(creds) => creds,
        Err(error) => return error.as_errno().as_i64(),
    };
    match getresgid_in(&creds, rgid, egid, sgid) {
        Ok(()) => 0,
        Err(errno) => errno.as_i64(),
    }
}

/// `setgroups(size, list)`.
pub(super) fn sys_setgroups(size: u64, list: u64) -> i64 {
    let mut creds = match current_credentials() {
        Ok(creds) => creds,
        Err(error) => return error.as_errno().as_i64(),
    };
    match setgroups_in(&mut creds, size, list) {
        Ok(()) => match set_current_credentials(creds) {
            Ok(()) => 0,
            Err(error) => error.as_errno().as_i64(),
        },
        Err(errno) => errno.as_i64(),
    }
}

/// `getgroups(size, list)`.
pub(super) fn sys_getgroups(size: u64, list: u64) -> i64 {
    let creds = match current_credentials() {
        Ok(creds) => creds,
        Err(error) => return error.as_errno().as_i64(),
    };
    match getgroups_in(&creds, size, list) {
        Ok(count) => i64::from(count),
        Err(errno) => errno.as_i64(),
    }
}

/// `setfsuid(uid)`: always returns the previous filesystem UID.
pub(super) fn sys_setfsuid(uid: u64) -> i64 {
    let mut creds = match current_credentials() {
        Ok(creds) => creds,
        Err(error) => return error.as_errno().as_i64(),
    };
    let previous = creds.apply_setfsuid(uid as u32);
    match set_current_credentials(creds) {
        Ok(()) => i64::from(previous),
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `setfsgid(gid)`: always returns the previous filesystem GID.
pub(super) fn sys_setfsgid(gid: u64) -> i64 {
    let mut creds = match current_credentials() {
        Ok(creds) => creds,
        Err(error) => return error.as_errno().as_i64(),
    };
    let previous = creds.apply_setfsgid(gid as u32);
    match set_current_credentials(creds) {
        Ok(()) => i64::from(previous),
        Err(error) => error.as_errno().as_i64(),
    }
}

/// Fetch the current credentials, apply a transition and store the result.
fn mutate(apply: impl FnOnce(&mut Credentials) -> KernelResult<()>) -> i64 {
    let mut creds = match current_credentials() {
        Ok(creds) => creds,
        Err(error) => return error.as_errno().as_i64(),
    };
    match apply(&mut creds) {
        Ok(()) => match set_current_credentials(creds) {
            Ok(()) => 0,
            Err(error) => error.as_errno().as_i64(),
        },
        Err(error) => error.as_errno().as_i64(),
    }
}

/// Decode a `setre*` ID argument; `-1` means "leave unchanged".
///
/// Linux takes a 32-bit `uid_t`/`gid_t`, so the upper register bits are
/// discarded: both `0xFFFF_FFFF` and `u64::MAX` decode to `None`.
const fn decode_id(value: u64) -> Option<u32> {
    let id = value as u32;
    if id == u32::MAX { None } else { Some(id) }
}

/// Write three resolved IDs, stopping at the first bad pointer (`EFAULT`).
fn getresuid_in(creds: &Credentials, ruid: u64, euid: u64, suid: u64) -> Result<(), Errno> {
    write_id(ruid, creds.uid)?;
    write_id(euid, creds.euid)?;
    write_id(suid, creds.suid)
}

/// Write the three resolved group IDs, stopping at the first bad pointer.
fn getresgid_in(creds: &Credentials, rgid: u64, egid: u64, sgid: u64) -> Result<(), Errno> {
    write_id(rgid, creds.gid)?;
    write_id(egid, creds.egid)?;
    write_id(sgid, creds.sgid)
}

/// Copy one `u32` into a validated user buffer.
fn write_id(ptr: u64, value: u32) -> Result<(), Errno> {
    if write_user(ptr, value) == 0 {
        Ok(())
    } else {
        Err(Errno::EFAULT)
    }
}

/// Replace the supplementary groups after the `CAP_SETGID` and size checks.
fn setgroups_in(creds: &mut Credentials, size: u64, list: u64) -> Result<(), Errno> {
    if !creds.has_cap_effective(CAP_SETGID) {
        return Err(Errno::EPERM);
    }
    let size = usize::try_from(size).map_err(|_| Errno::EINVAL)?;
    if size > MAX_GROUPS {
        return Err(Errno::EINVAL);
    }
    if size == 0 {
        return creds.set_groups(&[]).map_err(KernelError::as_errno);
    }
    let groups = read_group_list(size, list)?;
    creds
        .set_groups(&groups[..size])
        .map_err(KernelError::as_errno)
}

/// Copy `size` little-endian `u32` groups out of user memory.
fn read_group_list(size: usize, list: u64) -> Result<[u32; MAX_GROUPS], Errno> {
    let bytes = user_slice(list, size * 4).ok_or(Errno::EFAULT)?;
    let mut groups = [0u32; MAX_GROUPS];
    for (index, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        groups[index] = u32::from_le_bytes(*chunk);
    }
    Ok(groups)
}

/// Answer `getgroups`: count when `size == 0`, then validate and copy.
fn getgroups_in(creds: &Credentials, size: u64, list: u64) -> Result<u32, Errno> {
    let count = creds.groups().len();
    if size == 0 {
        return u32::try_from(count).map_err(|_| Errno::EINVAL);
    }
    let size = usize::try_from(size).map_err(|_| Errno::EINVAL)?;
    if size < count {
        return Err(Errno::EINVAL);
    }
    if count == 0 {
        return Ok(0);
    }
    let buffer = user_slice_mut(list, count * 4).ok_or(Errno::EFAULT)?;
    for (index, group) in creds.groups().iter().enumerate() {
        buffer[index * 4..index * 4 + 4].copy_from_slice(&group.to_le_bytes());
    }
    u32::try_from(count).map_err(|_| Errno::EINVAL)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kernel_abi::caps::{CAP_SETUID, CAP_SYS_ADMIN};

    fn nonroot() -> Credentials {
        let mut creds = Credentials::root();
        creds.uid = 1000;
        creds.euid = 1000;
        creds.suid = 1000;
        creds.gid = 1000;
        creds.egid = 1000;
        creds.sgid = 1000;
        creds.fsuid = 1000;
        creds.fsgid = 1000;
        creds.caps = crate::process::CapabilitySets::empty();
        creds
    }

    #[test]
    fn setgroups_requires_cap_setgid() {
        let mut creds = nonroot();
        assert_eq!(setgroups_in(&mut creds, 0, 0), Err(Errno::EPERM));
        assert_eq!(setgroups_in(&mut creds, 1, 0), Err(Errno::EPERM));
        creds.caps.raise_effective(CAP_SETUID);
        creds.caps.raise_effective(CAP_SYS_ADMIN);
        // CAP_SETUID and CAP_SYS_ADMIN do not replace CAP_SETGID.
        assert_eq!(setgroups_in(&mut creds, 0, 0), Err(Errno::EPERM));
    }

    #[test]
    fn setgroups_checks_the_size_and_the_list_pointer() {
        let mut creds = Credentials::root();
        let too_many = MAX_GROUPS as u64 + 1;
        assert_eq!(setgroups_in(&mut creds, too_many, 0), Err(Errno::EINVAL));
        assert_eq!(setgroups_in(&mut creds, 1, 0), Err(Errno::EFAULT));
        assert_eq!(setgroups_in(&mut creds, 0, 0), Ok(()));
        assert_eq!(creds.ngroups, 0);
    }

    #[test]
    fn getgroups_reports_the_count_and_validates_the_buffer() {
        let mut creds = Credentials::root();
        assert_eq!(creds.set_groups(&[10, 20]), Ok(()));
        assert_eq!(getgroups_in(&creds, 0, 0), Ok(2));
        assert_eq!(getgroups_in(&creds, 0, u64::MAX), Ok(2));
        assert_eq!(getgroups_in(&creds, 1, 0), Err(Errno::EINVAL));
        assert_eq!(getgroups_in(&creds, 2, 0), Err(Errno::EFAULT));
        let mut empty = Credentials::root();
        assert_eq!(empty.set_groups(&[]), Ok(()));
        assert_eq!(getgroups_in(&empty, 4, 0), Ok(0));
    }

    #[test]
    fn getresuid_reports_efault_for_bad_pointers() {
        let creds = Credentials::root();
        assert_eq!(getresuid_in(&creds, 0, 0, 0), Err(Errno::EFAULT));
        assert_eq!(getresgid_in(&creds, 0, 0, 0), Err(Errno::EFAULT));
    }

    #[test]
    fn setfsuid_returns_the_previous_id() {
        let mut creds = Credentials::root();
        assert_eq!(creds.apply_setfsuid(1000), 0);
        assert_eq!(creds.fsuid, 1000);
        assert_eq!(creds.apply_setfsuid(1000), 1000);
        // Unknown IDs do not change the filesystem ID.
        assert_eq!(creds.apply_setfsuid(u32::MAX), 1000);
        assert_eq!(creds.fsuid, 1000);
    }

    #[test]
    fn setfsuid_ignores_values_outside_the_allowed_set() {
        let mut creds = nonroot();
        creds.caps.ambient = 1 << CAP_SYS_ADMIN;
        assert_eq!(creds.apply_setfsuid(2000), 1000);
        assert_eq!(creds.fsuid, 1000);
        // Leaving zero clears ambient even when the new ID is allowed.
        creds.fsuid = 0;
        creds.uid = 0;
        creds.caps.ambient = 1 << CAP_SYS_ADMIN;
        assert_eq!(creds.apply_setfsuid(1000), 0);
        assert_eq!(creds.fsuid, 1000);
        assert_eq!(creds.caps.ambient, 0);
    }
}
