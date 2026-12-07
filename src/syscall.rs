//! Syscall dispatcher.
//!
//! The entry stub (arch/x86_64) calls [`dispatch`] with the register values.
//! Returning `-errno` is the kernel's responsibility, not the stub's.

use kernel_abi::Errno;
use kernel_abi::syscall::nr;

/// Dispatch a syscall by number.
///
/// Arguments are passed raw for now; typed decoding happens in the per-syscall
/// implementation once user-pointer validation exists.
pub fn dispatch(number: u64, _a1: u64, _a2: u64, _a3: u64, _a4: u64, _a5: u64, _a6: u64) -> i64 {
    match number {
        nr::GETPID | nr::GETTID => 1,
        nr::GETUID | nr::GETEUID => 0,
        nr::GETGID | nr::GETEGID => 0,
        nr::EXIT | nr::EXIT_GROUP => 0,
        _ => Errno::ENOSYS.as_i64(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_syscalls() {
        assert_eq!(dispatch(nr::GETPID, 0, 0, 0, 0, 0, 0), 1);
        assert_eq!(dispatch(nr::GETUID, 0, 0, 0, 0, 0, 0), 0);
    }

    #[test]
    fn unknown_is_enosys() {
        assert_eq!(dispatch(9999, 0, 0, 0, 0, 0, 0), Errno::ENOSYS.as_i64());
    }
}
