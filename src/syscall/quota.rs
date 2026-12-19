//! `quotactl_fd(2)` (Linux x86_64 syscall 443).
//!
//! Linux validates the descriptor and quota type before dispatching to the
//! superblock quota operations; a filesystem without quota support answers
//! `-ENOSYS` (for example tmpfs when quotas are not enabled). Kavrion has no
//! filesystem with quota operations yet, so the handler performs the same
//! pre-checks and returns `-ENOSYS` without touching the user data pointer.
//! `systemd-user-runtime-dir` probes `/tmp`, `/var/tmp` and `/dev/shm` with
//! `Q_GETQUOTA`/`Q_SETQUOTA` and treats `ENOSYS` as "no quota support".

use kernel_abi::Errno;
use kernel_abi::quota::{MAXQUOTAS, SUBCMDMASK};

/// `quotactl_fd(fd, cmd, id, addr)`.
pub(super) fn sys_quotactl_fd(fd: u64, cmd: u64, _id: u64, _addr: u64) -> i64 {
    // The Linux x86_64 signature declares `fd` and `cmd` as `unsigned int`;
    // the syscall wrapper truncates the upper register bits.
    let fd = u64::from(fd as u32);
    let cmd = cmd as u32;
    if !crate::vfs::is_open(fd) {
        return Errno::EBADF.as_i64();
    }
    let quota_type = cmd & SUBCMDMASK;
    if quota_type >= MAXQUOTAS {
        return Errno::EINVAL.as_i64();
    }
    Errno::ENOSYS.as_i64()
}

#[cfg(test)]
mod tests {
    use kernel_abi::Errno;
    use kernel_abi::quota::{PRJQUOTA, Q_GETQUOTA, Q_SETQUOTA, USRQUOTA, qcmd};
    use kernel_abi::syscall::nr;

    use crate::syscall::dispatch;

    fn setup() {
        crate::vfs::init().unwrap();
        crate::vfs::fd_init(0).unwrap();
    }

    #[test]
    fn quotactl_fd_validates_fd_and_quota_type_then_reports_enosys() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();
        // Invalid descriptor.
        assert_eq!(
            dispatch(
                nr::QUOTACTL_FD,
                64,
                qcmd(Q_GETQUOTA, USRQUOTA) as u64,
                1000,
                0,
                0,
                0
            ),
            Errno::EBADF.as_i64()
        );
        // Unknown quota types fail before the filesystem dispatch.
        for quota_type in 3u64..=0xff {
            assert_eq!(
                dispatch(
                    nr::QUOTACTL_FD,
                    0,
                    u64::from(qcmd(Q_GETQUOTA, quota_type as u32)),
                    1000,
                    0,
                    0,
                    0
                ),
                Errno::EINVAL.as_i64(),
                "quota type {quota_type}"
            );
        }
        // A valid descriptor and type reach the "no quota support" answer.
        for (cmd, quota_type) in [
            (Q_GETQUOTA, USRQUOTA),
            (Q_SETQUOTA, USRQUOTA),
            (Q_GETQUOTA, PRJQUOTA),
        ] {
            assert_eq!(
                dispatch(
                    nr::QUOTACTL_FD,
                    0,
                    u64::from(qcmd(cmd, quota_type)),
                    1000,
                    0,
                    0,
                    0
                ),
                Errno::ENOSYS.as_i64()
            );
        }
        // `fd` and `cmd` are unsigned int in the Linux signature.
        assert_eq!(
            dispatch(
                nr::QUOTACTL_FD,
                0x1_0000_0000,
                u64::from(qcmd(Q_GETQUOTA, USRQUOTA)),
                1000,
                0,
                0,
                0
            ),
            Errno::ENOSYS.as_i64()
        );
    }
}
