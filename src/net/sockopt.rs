//! Stored per-socket options for the `setsockopt(2)`/`getsockopt(2)` ABI.
//!
//! The stack has no per-socket timers and no adjustable queue limits yet, so
//! most values recorded here are hints: `SO_RCVBUF`/`SO_SNDBUF` follow the
//! Linux doubling and clamping rules on storage/query but do not resize a queue
//! and `SO_RCVTIMEO`/`SO_SNDTIMEO` do not shorten a blocking call. The boolean
//! flags and `IP_TOS` follow the usual Linux storage semantics; `SO_RCVBUF` and
//! `SO_SNDBUF` store the doubled value Linux reports from `getsockopt`.
//!
//! Unknown level/option pairs return `ENOPROTOOPT`, matching Linux. Options
//! that only exist for one protocol (`TCP_NODELAY` on a UDP socket) are also
//! `ENOPROTOOPT`, while the read-only options (`SO_TYPE`, `SO_ERROR`,
//! `SO_DOMAIN`, `SO_PROTOCOL`) only answer `getsockopt`.

use core::mem::size_of;

use kernel_abi::Errno;
use kernel_abi::structs::{Timeval, Ucred};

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
/// `SO_PASSCRED`: request `SCM_CREDENTIALS` on `recvmsg` (honoured by netlink
/// and AF_UNIX).
pub const SO_PASSCRED: u64 = 16;
/// `SO_PEERCRED`: `getsockopt` query returning the `struct ucred` of the
/// connected `AF_UNIX` peer (zero when unknown).
pub const SO_PEERCRED: u64 = 17;
/// `SO_SNDBUFFORCE`: like `SO_SNDBUF` without the unprivileged cap, requires
/// `CAP_NET_ADMIN` in the syscall layer.
pub const SO_SNDBUFFORCE: u64 = 32;
/// `SO_RCVBUFFORCE`: like `SO_RCVBUF` without the unprivileged cap.
pub const SO_RCVBUFFORCE: u64 = 33;
/// `SO_RCVTIMEO`.
pub const SO_RCVTIMEO: u64 = 20;
/// `SO_ATTACH_FILTER` (filter programs are accepted as a no-op here).
pub const SO_ATTACH_FILTER: u64 = 26;
/// `SO_DETACH_FILTER`.
pub const SO_DETACH_FILTER: u64 = 27;
/// `SO_TIMESTAMP_OLD` (x86_64 `SO_TIMESTAMP`): receive-time timeval cmsg.
pub const SO_TIMESTAMP_OLD: u64 = 29;
/// `SO_TIMESTAMPNS_OLD` (x86_64 `SO_TIMESTAMPNS`): receive-time timespec cmsg.
pub const SO_TIMESTAMPNS_OLD: u64 = 35;
/// `SO_TIMESTAMPING_OLD` (x86_64 `SO_TIMESTAMPING`): software timestamp flags.
pub const SO_TIMESTAMPING_OLD: u64 = 37;
/// `SO_TIMESTAMP_NEW`: 64-bit timeval timestamp option.
pub const SO_TIMESTAMP_NEW: u64 = 63;
/// `SO_TIMESTAMPNS_NEW`: 64-bit timespec timestamp option.
pub const SO_TIMESTAMPNS_NEW: u64 = 64;
/// `SO_TIMESTAMPING_NEW`: 64-bit timestamping option.
pub const SO_TIMESTAMPING_NEW: u64 = 65;
/// `SO_PASSPIDFD`: accept `SCM_PIDFD` delivery on `AF_UNIX` (stored as a
/// flag; pidfd cmsg delivery is not emitted yet).
pub const SO_PASSPIDFD: u64 = 76;
/// `SO_PEERGROUPS`: `getsockopt` query returning the supplementary gids of the
/// connected `AF_UNIX` peer as an array of `gid_t`.
pub const SO_PEERGROUPS: u64 = 59;
/// `SO_PASSRIGHTS`: Unix `SCM_RIGHTS` capability switch (stored as a flag).
pub const SO_PASSRIGHTS: u64 = 83;
/// `SO_TIMESTAMP` alias on x86_64 (64-bit `time_t`/`long`).
pub const SO_TIMESTAMP: u64 = SO_TIMESTAMP_OLD;
/// `SO_TIMESTAMPNS` alias on x86_64.
pub const SO_TIMESTAMPNS: u64 = SO_TIMESTAMPNS_OLD;
/// `SO_TIMESTAMPING` alias on x86_64.
pub const SO_TIMESTAMPING: u64 = SO_TIMESTAMPING_OLD;

/// `SOF_TIMESTAMPING_RX_SOFTWARE` (`net_tstamp.h` bit 3).
pub const SOF_TIMESTAMPING_RX_SOFTWARE: u32 = 1 << 3;
/// `SOF_TIMESTAMPING_SOFTWARE` (`net_tstamp.h` bit 4).
pub const SOF_TIMESTAMPING_SOFTWARE: u32 = 1 << 4;
/// Highest defined `SOF_TIMESTAMPING_*` bit (bit 18).
const SOF_TIMESTAMPING_MASK: u32 = (1 << 19) - 1;
const SOF_TIMESTAMPING_OPT_ID: u32 = 1 << 7;
const SOF_TIMESTAMPING_OPT_TSONLY: u32 = 1 << 11;
const SOF_TIMESTAMPING_OPT_STATS: u32 = 1 << 12;
const SOF_TIMESTAMPING_OPT_ID_TCP: u32 = 1 << 16;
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
/// Minimum stored `SO_RCVBUF` (`SOCK_MIN_RCVBUF`).
const SOCK_MIN_RCVBUF: i32 = 2_304;
/// Minimum stored `SO_SNDBUF` (`SOCK_MIN_SNDBUF`).
const SOCK_MIN_SNDBUF: i32 = 4_608;
/// Basic unprivileged input cap for `SO_RCVBUF`/`SO_SNDBUF` (`sysctl_*mem_max`
/// analogue); the stored/get value is twice this input cap, as in Linux.
const MAX_SOCKET_BUF_INPUT: i32 = 4 * 1024 * 1024;
/// Size of an integer socket-option payload.
pub const SOCKOPT_INT_LEN: u32 = size_of::<i32>() as u32;
/// Size of a `struct timeval` socket-option payload.
pub const SOCKOPT_TIMEVAL_LEN: u32 = size_of::<Timeval>() as u32;
/// Size of the Linux `struct so_timestamping` payload returned by
/// `getsockopt(SO_TIMESTAMPING)`.
pub const SOCKOPT_TIMESTAMPING_LEN: u32 = 2 * SOCKOPT_INT_LEN;

/// Largest accepted `tv_usec` value (one second in microseconds).
const USEC_PER_SEC: i64 = 1_000_000;

/// One decoded `getsockopt`/`setsockopt` payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SockOptValue {
    /// Four-byte integer payload.
    Int(i32),
    /// Two-int payload (`struct so_timestamping`).
    Timestamping { flags: i32, bind_phc: i32 },
    /// `struct timeval` payload of the timeout options.
    Timeval(Timeval),
    /// `struct ucred` payload returned by `SO_PEERCRED`.
    Ucred(Ucred),
}

impl SockOptValue {
    /// Number of user bytes occupied by the option value.
    pub const fn size(self) -> u32 {
        match self {
            Self::Int(_) => SOCKOPT_INT_LEN,
            Self::Timestamping { .. } => SOCKOPT_TIMESTAMPING_LEN,
            Self::Timeval(_) => SOCKOPT_TIMEVAL_LEN,
            Self::Ucred(_) => core::mem::size_of::<Ucred>() as u32,
        }
    }
}

/// Receive timestamp configuration for `recvmsg(2)` ancillary data.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TimestampState {
    /// `SOCK_RCVTSTAMP`: emit a receive timestamp cmsg.
    pub enabled: bool,
    /// `SOCK_RCVTSTAMPNS`: emit timespec (`SCM_TIMESTAMPNS`) instead of
    /// timeval (`SCM_TIMESTAMP`).
    pub nanosecond: bool,
    /// `SOCK_TSTAMP_NEW`: use the `_NEW` cmsg types and 64-bit layouts.
    pub new_abi: bool,
    /// `SO_TIMESTAMPING` flags.
    pub timestamping_flags: u32,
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
    passpidfd: bool,
    passrights: bool,
    recv_tstamp: bool,
    recv_tstamp_ns: bool,
    tstamp_new: bool,
    timestamping_flags: u32,
    timestamping_bind_phc: i32,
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
            passpidfd: false,
            passrights: false,
            recv_tstamp: false,
            recv_tstamp_ns: false,
            tstamp_new: false,
            timestamping_flags: 0,
            timestamping_bind_phc: 0,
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
            (
                SOL_SOCKET,
                SO_REUSEADDR | SO_KEEPALIVE | SO_RCVBUF | SO_SNDBUF | SO_RCVBUFFORCE
                | SO_SNDBUFFORCE | SO_PASSCRED | SO_PASSPIDFD | SO_PASSRIGHTS | SO_TIMESTAMP_OLD
                | SO_TIMESTAMP_NEW | SO_TIMESTAMPNS_OLD | SO_TIMESTAMPNS_NEW | SO_TIMESTAMPING_OLD
                | SO_TIMESTAMPING_NEW,
            ) => Ok(SOCKOPT_INT_LEN),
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
            (SOL_SOCKET, SO_PASSPIDFD) => self.passpidfd = flag(value)?,
            (SOL_SOCKET, SO_PASSRIGHTS) => self.passrights = flag(value)?,
            (SOL_SOCKET, SO_TIMESTAMP_OLD) => {
                self.set_receive_timestamp(flag(value)?, false, false)
            }
            (SOL_SOCKET, SO_TIMESTAMP_NEW) => self.set_receive_timestamp(flag(value)?, false, true),
            (SOL_SOCKET, SO_TIMESTAMPNS_OLD) => {
                self.set_receive_timestamp(flag(value)?, true, false)
            }
            (SOL_SOCKET, SO_TIMESTAMPNS_NEW) => {
                self.set_receive_timestamp(flag(value)?, true, true)
            }
            (SOL_SOCKET, SO_TIMESTAMPING_OLD | SO_TIMESTAMPING_NEW) => {
                let SockOptValue::Timestamping { flags, bind_phc } = value else {
                    return Err(Errno::EINVAL);
                };
                let flags = validate_timestamping(flags)?;
                self.timestamping_flags = flags;
                self.timestamping_bind_phc = bind_phc;
                self.tstamp_new = optname == SO_TIMESTAMPING_NEW;
            }
            (SOL_SOCKET, SO_RCVBUF) => {
                self.recv_buf = doubled_buffer(value, false, SOCK_MIN_RCVBUF)?
            }
            (SOL_SOCKET, SO_RCVBUFFORCE) => {
                self.recv_buf = doubled_buffer(value, true, SOCK_MIN_RCVBUF)?
            }
            (SOL_SOCKET, SO_SNDBUF) => {
                self.send_buf = doubled_buffer(value, false, SOCK_MIN_SNDBUF)?
            }
            (SOL_SOCKET, SO_SNDBUFFORCE) => {
                self.send_buf = doubled_buffer(value, true, SOCK_MIN_SNDBUF)?
            }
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
            (SOL_SOCKET, SO_PASSPIDFD) => Ok(SockOptValue::Int(i32::from(self.passpidfd))),
            (SOL_SOCKET, SO_PASSRIGHTS) => Ok(SockOptValue::Int(i32::from(self.passrights))),
            (SOL_SOCKET, SO_TIMESTAMP_OLD) => Ok(SockOptValue::Int(i32::from(
                self.recv_tstamp && !self.tstamp_new && !self.recv_tstamp_ns,
            ))),
            (SOL_SOCKET, SO_TIMESTAMPNS_OLD) => Ok(SockOptValue::Int(i32::from(
                self.recv_tstamp_ns && !self.tstamp_new,
            ))),
            (SOL_SOCKET, SO_TIMESTAMP_NEW) => Ok(SockOptValue::Int(i32::from(
                self.recv_tstamp && self.tstamp_new,
            ))),
            (SOL_SOCKET, SO_TIMESTAMPNS_NEW) => Ok(SockOptValue::Int(i32::from(
                self.recv_tstamp_ns && self.tstamp_new,
            ))),
            (SOL_SOCKET, SO_TIMESTAMPING_OLD) => Ok(SockOptValue::Timestamping {
                flags: self.timestamping_flags as i32,
                bind_phc: self.timestamping_bind_phc,
            }),
            (SOL_SOCKET, SO_TIMESTAMPING_NEW) => {
                if self.tstamp_new {
                    Ok(SockOptValue::Timestamping {
                        flags: self.timestamping_flags as i32,
                        bind_phc: self.timestamping_bind_phc,
                    })
                } else {
                    Ok(SockOptValue::Timestamping {
                        flags: 0,
                        bind_phc: 0,
                    })
                }
            }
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

    /// Whether `SO_PASSCRED` is enabled on this socket.
    pub fn passcred(&self) -> bool {
        self.passcred
    }

    /// Snapshot of the receive timestamp options for `recvmsg(2)`.
    pub fn timestamp_state(&self) -> TimestampState {
        TimestampState {
            enabled: self.recv_tstamp,
            nanosecond: self.recv_tstamp_ns,
            new_abi: self.tstamp_new,
            timestamping_flags: self.timestamping_flags,
        }
    }

    /// Apply one of `SO_TIMESTAMP*` following Linux `sock_set_timestamp`:
    /// disabling clears the receive flags but preserves the ABI selector.
    fn set_receive_timestamp(&mut self, enabled: bool, nanosecond: bool, new_abi: bool) {
        self.recv_tstamp = enabled;
        self.recv_tstamp_ns = enabled && nanosecond;
        if enabled {
            self.tstamp_new = new_abi;
        }
    }
}

fn validate_timestamping(flags: i32) -> Result<u32, Errno> {
    let flags = flags as u32;
    if flags & !SOF_TIMESTAMPING_MASK != 0 {
        return Err(Errno::EINVAL);
    }
    if flags & SOF_TIMESTAMPING_OPT_ID_TCP != 0 && flags & SOF_TIMESTAMPING_OPT_ID == 0 {
        return Err(Errno::EINVAL);
    }
    if flags & SOF_TIMESTAMPING_OPT_STATS != 0 && flags & SOF_TIMESTAMPING_OPT_TSONLY == 0 {
        return Err(Errno::EINVAL);
    }
    Ok(flags)
}

impl Default for SockOptions {
    fn default() -> Self {
        Self::new()
    }
}

fn integer(value: SockOptValue) -> Result<i32, Errno> {
    match value {
        SockOptValue::Int(value) => Ok(value),
        SockOptValue::Timestamping { .. } | SockOptValue::Timeval(_) | SockOptValue::Ucred(_) => {
            Err(Errno::EINVAL)
        }
    }
}

fn flag(value: SockOptValue) -> Result<bool, Errno> {
    integer(value).map(|value| value != 0)
}

fn doubled_buffer(value: SockOptValue, force: bool, minimum: i32) -> Result<i32, Errno> {
    let value = integer(value)?;
    if value < 0 {
        return Err(Errno::EINVAL);
    }
    let input = if force {
        value.min(i32::MAX / 2)
    } else {
        value.min(MAX_SOCKET_BUF_INPUT)
    };
    let doubled = input.saturating_mul(2);
    Ok(doubled.max(minimum))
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
            let expected = match (optname, value) {
                (SO_RCVBUF, SockOptValue::Int(value)) | (SO_SNDBUF, SockOptValue::Int(value)) => {
                    SockOptValue::Int(value * 2)
                }
                _ => value,
            };
            assert_eq!(options.get(level, optname, true), Ok(expected));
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
    #[test]
    fn receive_timestamp_options_roundtrip_old_and_new() {
        let mut options = SockOptions::new();
        assert_eq!(options.timestamp_state(), TimestampState::default());
        assert_eq!(
            options.get(SOL_SOCKET, SO_TIMESTAMP, false),
            Ok(SockOptValue::Int(0))
        );

        options
            .set(SOL_SOCKET, SO_TIMESTAMP_OLD, SockOptValue::Int(1), false)
            .unwrap();
        assert_eq!(
            options.get(SOL_SOCKET, SO_TIMESTAMP_OLD, false),
            Ok(SockOptValue::Int(1))
        );
        assert_eq!(
            options.get(SOL_SOCKET, SO_TIMESTAMP_NEW, false),
            Ok(SockOptValue::Int(0))
        );
        assert_eq!(
            options.get(SOL_SOCKET, SO_TIMESTAMPNS_OLD, false),
            Ok(SockOptValue::Int(0))
        );
        assert_eq!(
            options.timestamp_state(),
            TimestampState {
                enabled: true,
                nanosecond: false,
                new_abi: false,
                timestamping_flags: 0,
            }
        );

        options
            .set(SOL_SOCKET, SO_TIMESTAMPNS_NEW, SockOptValue::Int(1), false)
            .unwrap();
        assert_eq!(
            options.get(SOL_SOCKET, SO_TIMESTAMPNS_NEW, false),
            Ok(SockOptValue::Int(1))
        );
        assert_eq!(
            options.get(SOL_SOCKET, SO_TIMESTAMPNS_OLD, false),
            Ok(SockOptValue::Int(0))
        );
        assert_eq!(
            options.get(SOL_SOCKET, SO_TIMESTAMP_NEW, false),
            Ok(SockOptValue::Int(1))
        );
        assert_eq!(
            options.timestamp_state(),
            TimestampState {
                enabled: true,
                nanosecond: true,
                new_abi: true,
                timestamping_flags: 0,
            }
        );

        // Disabling clears the receive flags but preserves the ABI selector,
        // matching Linux `__sock_set_timestamps`.
        options
            .set(SOL_SOCKET, SO_TIMESTAMP_OLD, SockOptValue::Int(0), false)
            .unwrap();
        assert_eq!(
            options.get(SOL_SOCKET, SO_TIMESTAMP_NEW, false),
            Ok(SockOptValue::Int(0))
        );
        assert_eq!(
            options.get(SOL_SOCKET, SO_TIMESTAMPNS_NEW, false),
            Ok(SockOptValue::Int(0))
        );
        assert!(!options.timestamp_state().enabled);

        options
            .set(SOL_SOCKET, SO_TIMESTAMP_NEW, SockOptValue::Int(1), false)
            .unwrap();
        assert_eq!(
            options.get(SOL_SOCKET, SO_TIMESTAMP_NEW, false),
            Ok(SockOptValue::Int(1))
        );
        assert_eq!(
            options.get(SOL_SOCKET, SO_TIMESTAMP_OLD, false),
            Ok(SockOptValue::Int(0))
        );
        assert!(options.timestamp_state().new_abi);
    }

    #[test]
    fn timestamping_option_validates_flags_and_roundtrips_struct() {
        let mut options = SockOptions::new();
        let flags = (SOF_TIMESTAMPING_RX_SOFTWARE | SOF_TIMESTAMPING_SOFTWARE) as i32;
        options
            .set(
                SOL_SOCKET,
                SO_TIMESTAMPING_OLD,
                SockOptValue::Timestamping { flags, bind_phc: 0 },
                false,
            )
            .unwrap();
        assert_eq!(
            options.get(SOL_SOCKET, SO_TIMESTAMPING_OLD, false),
            Ok(SockOptValue::Timestamping { flags, bind_phc: 0 })
        );
        assert_eq!(
            options.get(SOL_SOCKET, SO_TIMESTAMPING_NEW, false),
            Ok(SockOptValue::Timestamping {
                flags: 0,
                bind_phc: 0,
            }),
            "NEW getter returns flags only when selected through a NEW option"
        );

        options
            .set(
                SOL_SOCKET,
                SO_TIMESTAMPING_NEW,
                SockOptValue::Timestamping { flags, bind_phc: 3 },
                false,
            )
            .unwrap();
        assert_eq!(
            options.get(SOL_SOCKET, SO_TIMESTAMPING_NEW, false),
            Ok(SockOptValue::Timestamping { flags, bind_phc: 3 })
        );
        assert_eq!(options.timestamp_state().timestamping_flags, flags as u32);

        for bad in [
            1 << 19,
            -1,
            (SOF_TIMESTAMPING_OPT_ID_TCP) as i32,
            (SOF_TIMESTAMPING_OPT_STATS) as i32,
        ] {
            assert_eq!(
                options.set(
                    SOL_SOCKET,
                    SO_TIMESTAMPING_OLD,
                    SockOptValue::Timestamping {
                        flags: bad,
                        bind_phc: 0,
                    },
                    false,
                ),
                Err(Errno::EINVAL),
                "flags {bad:#x}"
            );
        }

        let ok_combo = (SOF_TIMESTAMPING_OPT_ID | SOF_TIMESTAMPING_OPT_ID_TCP) as i32;
        assert!(
            options
                .set(
                    SOL_SOCKET,
                    SO_TIMESTAMPING_OLD,
                    SockOptValue::Timestamping {
                        flags: ok_combo,
                        bind_phc: 0,
                    },
                    false,
                )
                .is_ok()
        );
        let ok_stats = (SOF_TIMESTAMPING_OPT_STATS | SOF_TIMESTAMPING_OPT_TSONLY) as i32;
        assert!(
            options
                .set(
                    SOL_SOCKET,
                    SO_TIMESTAMPING_OLD,
                    SockOptValue::Timestamping {
                        flags: ok_stats,
                        bind_phc: 0,
                    },
                    false,
                )
                .is_ok()
        );
    }

    #[test]
    fn passrights_and_timestamp_set_lengths() {
        let mut options = SockOptions::new();
        options
            .set(SOL_SOCKET, SO_PASSRIGHTS, SockOptValue::Int(1), false)
            .unwrap();
        assert_eq!(
            options.get(SOL_SOCKET, SO_PASSRIGHTS, false),
            Ok(SockOptValue::Int(1))
        );
        for option in [
            SO_TIMESTAMP,
            SO_TIMESTAMP_OLD,
            SO_TIMESTAMP_NEW,
            SO_TIMESTAMPNS,
            SO_TIMESTAMPNS_OLD,
            SO_TIMESTAMPNS_NEW,
            SO_TIMESTAMPING_OLD,
            SO_TIMESTAMPING_NEW,
            SO_PASSRIGHTS,
        ] {
            assert_eq!(
                SockOptions::set_len(SOL_SOCKET, option, false),
                Ok(SOCKOPT_INT_LEN),
                "option {option}"
            );
        }
    }
}
