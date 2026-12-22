//! Stored per-socket options for the `setsockopt(2)`/`getsockopt(2)` ABI.
//!
//! Values are recorded with Linux storage semantics and applied by the socket
//! wrappers where the stack can honour them: `SO_SNDBUF`/`SO_RCVBUF` resize the
//! TCP send/receive buffering, `SO_KEEPALIVE` and `TCP_KEEP*` arm keepalive
//! probes, `IP_TOS` selects the IPv4 TOS byte, `SO_BINDTODEVICE` restricts the
//! socket to an interface, and `SO_RCVTIMEO`/`SO_SNDTIMEO` bound blocking and
//! retry loops. `SO_PRIORITY` is stored and reported; the single-interface
//! stack has no qdisc to apply it to.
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
/// `SO_PRIORITY`.
pub const SO_PRIORITY: u64 = 12;
/// `SO_BINDTODEVICE`.
pub const SO_BINDTODEVICE: u64 = 25;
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
/// `IP_RETOPTS` (stored; option data is not delivered yet).
pub const IP_RETOPTS: u64 = 7;
/// `IP_PKTINFO` (stored; ancillary data is not delivered yet).
pub const IP_PKTINFO: u64 = 8;
/// `IP_RECVERR` (accepted so glibc/NetworkManager DNS sockets open; queued
/// asynchronous errors are not delivered yet).
pub const IP_RECVERR: u64 = 11;
/// `IP_RECVTTL` (stored; TTL ancillary data is not delivered yet).
pub const IP_RECVTTL: u64 = 12;
/// `IPPROTO_TCP` option level.
pub const IPPROTO_TCP: u64 = 6;
/// `TCP_NODELAY`.
pub const TCP_NODELAY: u64 = 1;
/// `TCP_KEEPIDLE` (seconds).
pub const TCP_KEEPIDLE: u64 = 4;
/// `TCP_KEEPINTVL` (seconds).
pub const TCP_KEEPINTVL: u64 = 5;
/// `TCP_KEEPCNT`.
pub const TCP_KEEPCNT: u64 = 6;
/// `TCP_USER_TIMEOUT` (milliseconds; stored as a compatibility hint).
pub const TCP_USER_TIMEOUT: u64 = 18;
/// Largest device name stored by `SO_BINDTODEVICE` (`IFNAMSIZ`).
pub const IFNAMSIZ: usize = 16;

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
    /// Interface name stored by `SO_BINDTODEVICE` (bytes without NUL).
    Device([u8; IFNAMSIZ], u8),
}

impl SockOptValue {
    /// Number of user bytes occupied by the option value.
    pub const fn size(self) -> u32 {
        match self {
            Self::Int(_) => SOCKOPT_INT_LEN,
            Self::Timestamping { .. } => SOCKOPT_TIMESTAMPING_LEN,
            Self::Timeval(_) => SOCKOPT_TIMEVAL_LEN,
            Self::Ucred(_) => core::mem::size_of::<Ucred>() as u32,
            Self::Device(_, len) => (len as u32) + 1,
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
    priority: i32,
    keepidle: i32,
    keepintvl: i32,
    keepcnt: i32,
    user_timeout: i32,
    bind_device: [u8; IFNAMSIZ],
    bind_device_len: u8,
    recvttl: bool,
    recverr: bool,
    retopts: bool,
    pktinfo: bool,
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
            priority: 0,
            keepidle: 7200,
            keepintvl: 75,
            keepcnt: 9,
            user_timeout: 0,
            bind_device: [0; IFNAMSIZ],
            bind_device_len: 0,
            recvttl: false,
            recverr: false,
            retopts: false,
            pktinfo: false,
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
                | SO_TIMESTAMPING_NEW | SO_PRIORITY,
            ) => Ok(SOCKOPT_INT_LEN),
            (SOL_SOCKET, SO_RCVTIMEO | SO_SNDTIMEO) => Ok(SOCKOPT_TIMEVAL_LEN),
            (
                IPPROTO_TCP,
                TCP_NODELAY | TCP_KEEPIDLE | TCP_KEEPINTVL | TCP_KEEPCNT | TCP_USER_TIMEOUT,
            ) if is_tcp => Ok(SOCKOPT_INT_LEN),
            (IPPROTO_IP, IP_TOS | IP_RECVERR | IP_RECVTTL | IP_RETOPTS | IP_PKTINFO) => {
                Ok(SOCKOPT_INT_LEN)
            }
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
            (SOL_SOCKET, SO_PRIORITY) => {
                let value = integer(value)?;
                if value < 0 {
                    return Err(Errno::EINVAL);
                }
                self.priority = value;
            }
            (SOL_SOCKET, SO_BINDTODEVICE) => {
                let SockOptValue::Device(bytes, len) = value else {
                    return Err(Errno::EINVAL);
                };
                let len = usize::from(len).min(IFNAMSIZ) as u8;
                self.bind_device.fill(0);
                self.bind_device[..usize::from(len)].copy_from_slice(&bytes[..usize::from(len)]);
                self.bind_device_len = len;
            }
            (IPPROTO_TCP, TCP_NODELAY) if is_tcp => self.tcp_nodelay = flag(value)?,
            (IPPROTO_TCP, TCP_KEEPIDLE | TCP_KEEPINTVL | TCP_KEEPCNT) if is_tcp => {
                let value = integer(value)?;
                if value <= 0 {
                    return Err(Errno::EINVAL);
                }
                match optname {
                    TCP_KEEPIDLE => self.keepidle = value,
                    TCP_KEEPINTVL => self.keepintvl = value,
                    _ => self.keepcnt = value,
                }
            }
            (IPPROTO_TCP, TCP_USER_TIMEOUT) if is_tcp => {
                let value = integer(value)?;
                if value < 0 {
                    return Err(Errno::EINVAL);
                }
                self.user_timeout = value;
            }
            (IPPROTO_IP, IP_TOS) => self.tos = integer(value)?,
            (IPPROTO_IP, IP_RECVTTL) => self.recvttl = flag(value)?,
            (IPPROTO_IP, IP_RECVERR) => self.recverr = flag(value)?,
            (IPPROTO_IP, IP_RETOPTS) => self.retopts = flag(value)?,
            (IPPROTO_IP, IP_PKTINFO) => self.pktinfo = flag(value)?,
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
            (SOL_SOCKET, SO_PRIORITY) => Ok(SockOptValue::Int(self.priority)),
            (SOL_SOCKET, SO_BINDTODEVICE) => {
                Ok(SockOptValue::Device(self.bind_device, self.bind_device_len))
            }
            (IPPROTO_TCP, TCP_NODELAY) if is_tcp => {
                Ok(SockOptValue::Int(i32::from(self.tcp_nodelay)))
            }
            (IPPROTO_TCP, TCP_KEEPIDLE) if is_tcp => Ok(SockOptValue::Int(self.keepidle)),
            (IPPROTO_TCP, TCP_KEEPINTVL) if is_tcp => Ok(SockOptValue::Int(self.keepintvl)),
            (IPPROTO_TCP, TCP_KEEPCNT) if is_tcp => Ok(SockOptValue::Int(self.keepcnt)),
            (IPPROTO_TCP, TCP_USER_TIMEOUT) if is_tcp => Ok(SockOptValue::Int(self.user_timeout)),
            (IPPROTO_IP, IP_TOS) => Ok(SockOptValue::Int(self.tos)),
            (IPPROTO_IP, IP_RECVERR) => Ok(SockOptValue::Int(i32::from(self.recverr))),
            (IPPROTO_IP, IP_RECVTTL) => Ok(SockOptValue::Int(i32::from(self.recvttl))),
            (IPPROTO_IP, IP_RETOPTS) => Ok(SockOptValue::Int(i32::from(self.retopts))),
            (IPPROTO_IP, IP_PKTINFO) => Ok(SockOptValue::Int(i32::from(self.pktinfo))),
            _ => Err(Errno::ENOPROTOOPT),
        }
    }

    /// Whether `SO_PASSCRED` is enabled on this socket.
    pub fn passcred(&self) -> bool {
        self.passcred
    }

    /// Whether TCP keepalive probes are enabled.
    pub fn keepalive(&self) -> bool {
        self.keepalive_value()
    }

    fn keepalive_value(&self) -> bool {
        self.keepalive
    }

    /// Keepalive idle time in milliseconds.
    pub fn keepalive_idle_ms(&self) -> u64 {
        u64::try_from(self.keepidle)
            .unwrap_or(0)
            .saturating_mul(1_000)
    }

    /// Keepalive probe interval in milliseconds.
    pub fn keepalive_interval_ms(&self) -> u64 {
        u64::try_from(self.keepintvl)
            .unwrap_or(0)
            .saturating_mul(1_000)
    }

    /// Keepalive probe count.
    pub fn keepalive_count(&self) -> u32 {
        u32::try_from(self.keepcnt).unwrap_or(1).max(1)
    }

    /// Stored send buffer size in bytes.
    pub fn send_buf(&self) -> usize {
        usize::try_from(self.send_buf).unwrap_or(DEFAULT_SOCKET_BUF as usize)
    }

    /// Stored receive buffer size in bytes.
    pub fn recv_buf(&self) -> usize {
        usize::try_from(self.recv_buf).unwrap_or(DEFAULT_SOCKET_BUF as usize)
    }

    /// Stored IPv4 TOS byte.
    pub fn tos(&self) -> u8 {
        (self.tos & 0xff) as u8
    }

    /// Stored `SO_PRIORITY` value.
    pub fn priority(&self) -> i32 {
        self.priority
    }

    /// Receive timeout in milliseconds (0 = infinite).
    pub fn recv_timeout_ms(&self) -> u64 {
        timeval_ms(self.recv_timeout)
    }

    /// Send timeout in milliseconds (0 = infinite).
    pub fn send_timeout_ms(&self) -> u64 {
        timeval_ms(self.send_timeout)
    }

    /// Whether TCP_NODELAY is set.
    pub fn tcp_nodelay(&self) -> bool {
        self.tcp_nodelay
    }

    /// Interface name from `SO_BINDTODEVICE`, empty when unbound.
    pub fn bind_device(&self) -> &str {
        let len = usize::from(self.bind_device_len).min(IFNAMSIZ);
        core::str::from_utf8(&self.bind_device[..len]).unwrap_or("")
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
        SockOptValue::Timestamping { .. }
        | SockOptValue::Timeval(_)
        | SockOptValue::Ucred(_)
        | SockOptValue::Device(_, _) => Err(Errno::EINVAL),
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

fn timeval_ms(value: Timeval) -> u64 {
    let seconds = u64::try_from(value.tv_sec).unwrap_or(0);
    let micros = u64::try_from(value.tv_usec).unwrap_or(0);
    seconds.saturating_mul(1_000).saturating_add(micros / 1_000)
}

#[cfg(test)]
mod tests;
