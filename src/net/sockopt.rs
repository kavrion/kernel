//! Stored per-socket options for the `setsockopt(2)`/`getsockopt(2)` ABI.
//!
//! The stack has no per-socket timers and no adjustable queue limits yet, so
//! the values recorded here are hints: `getsockopt` reports exactly what
//! `setsockopt` stored, but `SO_RCVBUF`/`SO_SNDBUF` do not resize a queue and
//! `SO_RCVTIMEO`/`SO_SNDTIMEO` do not shorten a blocking call. The boolean
//! flags and `IP_TOS` follow the usual Linux storage semantics.
//!
//! Unknown level/option pairs return `ENOPROTOOPT`, matching Linux. Options
//! that only exist for one protocol (`TCP_NODELAY` on a UDP socket) are also
//! `ENOPROTOOPT`, while the read-only options (`SO_TYPE`, `SO_ERROR`,
//! `SO_DOMAIN`, `SO_PROTOCOL`) only answer `getsockopt`.

use core::mem::size_of;

use kernel_abi::Errno;
use kernel_abi::structs::Timeval;

/// `SOL_SOCKET` option level.
pub const SOL_SOCKET: u64 = 1;
/// `SO_REUSEADDR`.
pub const SO_REUSEADDR: u64 = 2;
/// `SO_TYPE` (read-only).
pub const SO_TYPE: u64 = 3;
/// `SO_ERROR` (read-only).
pub const SO_ERROR: u64 = 4;
/// `SO_SNDBUF`.
pub const SO_SNDBUF: u64 = 7;
/// `SO_RCVBUF`.
pub const SO_RCVBUF: u64 = 8;
/// `SO_KEEPALIVE`.
pub const SO_KEEPALIVE: u64 = 9;
/// `SO_PASSCRED` (accepted and stored; credential delivery itself is not
/// implemented because `recvmsg` is still unsupported).
pub const SO_PASSCRED: u64 = 16;
/// `SO_RCVTIMEO`.
pub const SO_RCVTIMEO: u64 = 20;
/// `SO_ACCEPTCONN` (read-only).
pub const SO_ACCEPTCONN: u64 = 30;
/// `SO_SNDTIMEO`.
pub const SO_SNDTIMEO: u64 = 21;
/// `SO_PROTOCOL` (read-only).
pub const SO_PROTOCOL: u64 = 38;
/// `SO_DOMAIN` (read-only).
pub const SO_DOMAIN: u64 = 39;
/// `IPPROTO_IP` option level.
pub const IPPROTO_IP: u64 = 0;
/// `IP_TOS`.
pub const IP_TOS: u64 = 1;
/// `IPPROTO_TCP` option level.
const IPPROTO_TCP: u64 = 6;
/// `TCP_NODELAY`.
pub const TCP_NODELAY: u64 = 1;

/// Linux default send/receive buffer size (`net.core.{w,r}mem_default`).
pub const DEFAULT_SOCKET_BUF: i32 = 212_992;
/// Size of an integer socket-option payload.
pub const SOCKOPT_INT_LEN: u32 = size_of::<i32>() as u32;
/// Size of a `struct timeval` socket-option payload.
pub const SOCKOPT_TIMEVAL_LEN: u32 = size_of::<Timeval>() as u32;

/// Largest accepted `tv_usec` value (one second in microseconds).
const USEC_PER_SEC: i64 = 1_000_000;

/// One decoded `getsockopt`/`setsockopt` payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SockOptValue {
    /// Four-byte integer payload.
    Int(i32),
    /// `struct timeval` payload of the timeout options.
    Timeval(Timeval),
}

impl SockOptValue {
    /// Number of user bytes occupied by the option value.
    pub const fn size(self) -> u32 {
        match self {
            Self::Int(_) => SOCKOPT_INT_LEN,
            Self::Timeval(_) => SOCKOPT_TIMEVAL_LEN,
        }
    }
}

/// Values stored by `setsockopt` and reported by `getsockopt`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockOptions {
    reuse_addr: bool,
    keepalive: bool,
    recv_buf: i32,
    send_buf: i32,
    recv_timeout: Timeval,
    send_timeout: Timeval,
    tcp_nodelay: bool,
    passcred: bool,
    tos: i32,
}

impl SockOptions {
    /// Linux-compatible defaults before the socket sets anything.
    pub const fn new() -> Self {
        Self {
            reuse_addr: false,
            keepalive: false,
            recv_buf: DEFAULT_SOCKET_BUF,
            send_buf: DEFAULT_SOCKET_BUF,
            recv_timeout: Timeval {
                tv_sec: 0,
                tv_usec: 0,
            },
            send_timeout: Timeval {
                tv_sec: 0,
                tv_usec: 0,
            },
            tcp_nodelay: false,
            passcred: false,
            tos: 0,
        }
    }

    /// Size expected by `setsockopt` for `(level, optname)`.
    ///
    /// `is_tcp` selects whether the TCP-only options exist for this socket.
    /// The check runs before any user memory is read, so an unsupported option
    /// reports `ENOPROTOOPT` even when the value pointer is invalid.
    pub fn set_len(level: u64, optname: u64, is_tcp: bool) -> Result<u32, Errno> {
        match (level, optname) {
            (SOL_SOCKET, SO_REUSEADDR | SO_KEEPALIVE | SO_RCVBUF | SO_SNDBUF | SO_PASSCRED) => {
                Ok(SOCKOPT_INT_LEN)
            }
            (SOL_SOCKET, SO_RCVTIMEO | SO_SNDTIMEO) => Ok(SOCKOPT_TIMEVAL_LEN),
            (IPPROTO_TCP, TCP_NODELAY) if is_tcp => Ok(SOCKOPT_INT_LEN),
            (IPPROTO_IP, IP_TOS) => Ok(SOCKOPT_INT_LEN),
            _ => Err(Errno::ENOPROTOOPT),
        }
    }

    /// Store one decoded option value.
    pub fn set(
        &mut self,
        level: u64,
        optname: u64,
        value: SockOptValue,
        is_tcp: bool,
    ) -> Result<(), Errno> {
        match (level, optname) {
            (SOL_SOCKET, SO_REUSEADDR) => self.reuse_addr = flag(value)?,
            (SOL_SOCKET, SO_KEEPALIVE) => self.keepalive = flag(value)?,
            (SOL_SOCKET, SO_PASSCRED) => self.passcred = flag(value)?,
            (SOL_SOCKET, SO_RCVBUF) => self.recv_buf = buffer_size(value)?,
            (SOL_SOCKET, SO_SNDBUF) => self.send_buf = buffer_size(value)?,
            (SOL_SOCKET, SO_RCVTIMEO) => self.recv_timeout = timeout(value)?,
            (SOL_SOCKET, SO_SNDTIMEO) => self.send_timeout = timeout(value)?,
            (IPPROTO_TCP, TCP_NODELAY) if is_tcp => self.tcp_nodelay = flag(value)?,
            (IPPROTO_IP, IP_TOS) => self.tos = integer(value)?,
            _ => return Err(Errno::ENOPROTOOPT),
        }
        Ok(())
    }

    /// Answer one stored option value.
    pub fn get(&self, level: u64, optname: u64, is_tcp: bool) -> Result<SockOptValue, Errno> {
        match (level, optname) {
            (SOL_SOCKET, SO_REUSEADDR) => Ok(SockOptValue::Int(i32::from(self.reuse_addr))),
            (SOL_SOCKET, SO_KEEPALIVE) => Ok(SockOptValue::Int(i32::from(self.keepalive))),
            (SOL_SOCKET, SO_PASSCRED) => Ok(SockOptValue::Int(i32::from(self.passcred))),
            (SOL_SOCKET, SO_RCVBUF) => Ok(SockOptValue::Int(self.recv_buf)),
            (SOL_SOCKET, SO_SNDBUF) => Ok(SockOptValue::Int(self.send_buf)),
            (SOL_SOCKET, SO_RCVTIMEO) => Ok(SockOptValue::Timeval(self.recv_timeout)),
            (SOL_SOCKET, SO_SNDTIMEO) => Ok(SockOptValue::Timeval(self.send_timeout)),
            (IPPROTO_TCP, TCP_NODELAY) if is_tcp => {
                Ok(SockOptValue::Int(i32::from(self.tcp_nodelay)))
            }
            (IPPROTO_IP, IP_TOS) => Ok(SockOptValue::Int(self.tos)),
            _ => Err(Errno::ENOPROTOOPT),
        }
    }
}

impl Default for SockOptions {
    fn default() -> Self {
        Self::new()
    }
}

fn integer(value: SockOptValue) -> Result<i32, Errno> {
    match value {
        SockOptValue::Int(value) => Ok(value),
        SockOptValue::Timeval(_) => Err(Errno::EINVAL),
    }
}

fn flag(value: SockOptValue) -> Result<bool, Errno> {
    integer(value).map(|value| value != 0)
}

fn buffer_size(value: SockOptValue) -> Result<i32, Errno> {
    match integer(value)? {
        value if value < 0 => Err(Errno::EINVAL),
        value => Ok(value),
    }
}

fn timeout(value: SockOptValue) -> Result<Timeval, Errno> {
    match value {
        SockOptValue::Timeval(timeout)
            if timeout.tv_sec >= 0 && timeout.tv_usec >= 0 && timeout.tv_usec < USEC_PER_SEC =>
        {
            Ok(timeout)
        }
        _ => Err(Errno::EINVAL),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_the_stored_linux_values() {
        let options = SockOptions::new();
        assert_eq!(
            options.get(SOL_SOCKET, SO_RCVBUF, false),
            Ok(SockOptValue::Int(DEFAULT_SOCKET_BUF))
        );
        assert_eq!(
            options.get(SOL_SOCKET, SO_SNDBUF, true),
            Ok(SockOptValue::Int(DEFAULT_SOCKET_BUF))
        );
        assert_eq!(
            options.get(SOL_SOCKET, SO_KEEPALIVE, false),
            Ok(SockOptValue::Int(0))
        );
        assert_eq!(
            options.get(SOL_SOCKET, SO_RCVTIMEO, false),
            Ok(SockOptValue::Timeval(Timeval {
                tv_sec: 0,
                tv_usec: 0
            }))
        );
        assert_eq!(
            options.get(IPPROTO_TCP, TCP_NODELAY, true),
            Ok(SockOptValue::Int(0))
        );
        assert_eq!(
            options.get(IPPROTO_TCP, TCP_NODELAY, false),
            Err(Errno::ENOPROTOOPT)
        );
        assert_eq!(
            options.get(IPPROTO_IP, IP_TOS, false),
            Ok(SockOptValue::Int(0))
        );
    }

    #[test]
    fn set_and_get_roundtrip() {
        let mut options = SockOptions::new();
        let values = [
            (SOL_SOCKET, SO_REUSEADDR, SockOptValue::Int(1)),
            (SOL_SOCKET, SO_KEEPALIVE, SockOptValue::Int(1)),
            (SOL_SOCKET, SO_RCVBUF, SockOptValue::Int(65_536)),
            (SOL_SOCKET, SO_SNDBUF, SockOptValue::Int(32_768)),
            (IPPROTO_IP, IP_TOS, SockOptValue::Int(0x10)),
            (IPPROTO_TCP, TCP_NODELAY, SockOptValue::Int(1)),
        ];
        for (level, optname, value) in values {
            assert_eq!(options.set(level, optname, value, true), Ok(()));
            assert_eq!(options.get(level, optname, true), Ok(value));
        }

        let timeout = Timeval {
            tv_sec: 2,
            tv_usec: 500_000,
        };
        assert_eq!(
            options.set(
                SOL_SOCKET,
                SO_RCVTIMEO,
                SockOptValue::Timeval(timeout),
                false
            ),
            Ok(())
        );
        assert_eq!(
            options.get(SOL_SOCKET, SO_RCVTIMEO, false),
            Ok(SockOptValue::Timeval(timeout))
        );
    }

    #[test]
    fn unknown_options_and_invalid_values_are_rejected() {
        let mut options = SockOptions::new();
        assert_eq!(
            options.set(6, 99, SockOptValue::Int(1), true),
            Err(Errno::ENOPROTOOPT)
        );
        assert_eq!(
            options.set(1, SO_TYPE, SockOptValue::Int(1), true),
            Err(Errno::ENOPROTOOPT)
        );
        assert_eq!(
            options.set(
                IPPROTO_IP,
                IP_TOS,
                SockOptValue::Timeval(Timeval::default()),
                false
            ),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            options.set(SOL_SOCKET, SO_RCVBUF, SockOptValue::Int(-1), false),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            options.set(
                SOL_SOCKET,
                SO_RCVTIMEO,
                SockOptValue::Timeval(Timeval {
                    tv_sec: 0,
                    tv_usec: USEC_PER_SEC
                }),
                false
            ),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            SockOptions::set_len(IPPROTO_TCP, TCP_NODELAY, false),
            Err(Errno::ENOPROTOOPT)
        );
        assert_eq!(
            SockOptions::set_len(SOL_SOCKET, SO_RCVTIMEO, false),
            Ok(SOCKOPT_TIMEVAL_LEN)
        );
    }
}
