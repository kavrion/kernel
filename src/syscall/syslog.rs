//! `syslog(2)` syscall family backed by the kernel log ring.
//!
//! Linux's `syslog(2)` multiplexes several control actions over one syscall:
//! OPEN/CLOSE are compatibility no-ops, READ/READ_ALL/READ_CLEAR/SIZE_UNREAD/
//! SIZE_BUFFER read the kernel ring, CLEAR empties it, and CONSOLE_* adjusts
//! the console log level. Reading is allowed for unprivileged callers because
//! the kernel keeps `dmesg_restrict` at its default off; destructive and
//! console actions require `CAP_SYSLOG`.

use kernel_abi::Errno;
use kernel_abi::caps::CAP_SYSLOG;

use super::user::user_slice_mut;

/// Linux `SYSLOG_ACTION_*` selectors.
const ACTION_CLOSE: u64 = 0;
const ACTION_OPEN: u64 = 1;
const ACTION_READ: u64 = 2;
const ACTION_READ_ALL: u64 = 3;
const ACTION_READ_CLEAR: u64 = 4;
const ACTION_CLEAR: u64 = 5;
const ACTION_CONSOLE_OFF: u64 = 6;
const ACTION_CONSOLE_ON: u64 = 7;
const ACTION_CONSOLE_LEVEL: u64 = 8;
const ACTION_SIZE_UNREAD: u64 = 9;
const ACTION_SIZE_BUFFER: u64 = 10;

/// Global read cursor used by `SYSLOG_ACTION_READ` (one record per call).
static READ_CURSOR: kernel_core::sync::SpinLock<u64> = kernel_core::sync::SpinLock::new(0);

/// Whether the caller may perform privileged syslog actions.
fn has_syslog_capability() -> bool {
    crate::process::current_credentials_or_root().has_cap_effective(CAP_SYSLOG)
}

/// Copy `bytes` into a validated user buffer, truncating at `len` if needed.
fn copy_out(ptr: u64, len: u64, bytes: &[u8]) -> i64 {
    let Ok(len) = usize::try_from(len) else {
        return Errno::EINVAL.as_i64();
    };
    if len == 0 {
        return 0;
    }
    let Some(buffer) = user_slice_mut(ptr, len) else {
        return Errno::EFAULT.as_i64();
    };
    let count = bytes.len().min(len);
    buffer[..count].copy_from_slice(&bytes[..count]);
    count as i64
}

/// `syslog(type, bufp, len)`.
pub(super) fn sys_syslog(kind: u64, buf: u64, len: u64) -> i64 {
    match kind {
        ACTION_OPEN | ACTION_CLOSE => 0,
        ACTION_READ_ALL => copy_out(buf, len, &crate::console::klog::text_all()),
        ACTION_READ_CLEAR => {
            if !has_syslog_capability() {
                return Errno::EPERM.as_i64();
            }
            let text = crate::console::klog::text_all();
            let result = copy_out(buf, len, &text);
            if result < 0 {
                return result;
            }
            crate::console::klog::clear();
            result
        }
        ACTION_CLEAR => {
            if !has_syslog_capability() {
                return Errno::EPERM.as_i64();
            }
            crate::console::klog::clear();
            0
        }
        ACTION_CONSOLE_OFF | ACTION_CONSOLE_ON => {
            if !has_syslog_capability() {
                return Errno::EPERM.as_i64();
            }
            0
        }
        ACTION_CONSOLE_LEVEL => {
            if !has_syslog_capability() {
                return Errno::EPERM.as_i64();
            }
            if !(1..=8).contains(&len) {
                return Errno::EINVAL.as_i64();
            }
            0
        }
        ACTION_SIZE_BUFFER => crate::console::klog::buffer_size() as i64,
        ACTION_SIZE_UNREAD => crate::console::klog::text_size() as i64,
        ACTION_READ => {
            let Ok(len) = usize::try_from(len) else {
                return Errno::EINVAL.as_i64();
            };
            if len == 0 {
                return 0;
            }
            let Some(buffer) = user_slice_mut(buf, len) else {
                return Errno::EFAULT.as_i64();
            };
            let mut cursor = READ_CURSOR.lock();
            match crate::console::klog::read_plain(&mut cursor, buffer) {
                Ok(read) => read as i64,
                Err(error) => error.as_errno().as_i64(),
            }
        }
        _ => Errno::EINVAL.as_i64(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscall::dispatch;
    use kernel_abi::syscall::nr;
    use kernel_core::task::TaskState;

    #[test]
    fn syslog_sizes_and_invalid_actions() {
        let _table = crate::process::test_support::TABLE_TEST_LOCK.lock();
        crate::process::test_support::clear();
        crate::process::test_support::install(0, 1, TaskState::Running);
        crate::process::test_support::set_current(0);
        assert_eq!(dispatch(nr::SYSLOG, ACTION_OPEN, 0, 0, 0, 0, 0), 0);
        assert_eq!(dispatch(nr::SYSLOG, ACTION_CLOSE, 0, 0, 0, 0, 0), 0);
        assert!(dispatch(nr::SYSLOG, ACTION_SIZE_BUFFER, 0, 0, 0, 0, 0) > 0);
        assert_eq!(
            dispatch(nr::SYSLOG, 99, 0, 0, 0, 0, 0),
            Errno::EINVAL.as_i64()
        );
        assert_eq!(
            dispatch(nr::SYSLOG, ACTION_CONSOLE_LEVEL, 0, 99, 0, 0, 0),
            Errno::EINVAL.as_i64()
        );
        crate::process::test_support::clear();
    }

    #[test]
    fn syslog_privileged_actions_require_cap_syslog() {
        let _table = crate::process::test_support::TABLE_TEST_LOCK.lock();
        crate::process::test_support::clear();
        crate::process::test_support::install(0, 1, TaskState::Running);
        crate::process::test_support::set_current(0);
        crate::process::test_support::set_credentials(0, crate::process::Credentials::nobody());
        assert_eq!(
            dispatch(nr::SYSLOG, ACTION_CLEAR, 0, 0, 0, 0, 0),
            Errno::EPERM.as_i64()
        );
        assert_eq!(
            dispatch(nr::SYSLOG, ACTION_CONSOLE_LEVEL, 0, 1, 0, 0, 0),
            Errno::EPERM.as_i64()
        );
        assert_eq!(
            dispatch(nr::SYSLOG, ACTION_READ_CLEAR, 0, 0, 0, 0, 0),
            Errno::EPERM.as_i64()
        );
        crate::process::test_support::clear();
    }
}
