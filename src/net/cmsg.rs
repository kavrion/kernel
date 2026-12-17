//! Ancillary-data helpers for `sendmsg(2)` and `recvmsg(2)`.
//!
//! The helpers keep Linux `cmsghdr` alignment, truncation and payload layouts
//! in one place so the syscall layer only deals with user-memory validation
//! and socket state. `SCM_CREDENTIALS`, `SCM_RIGHTS` and the receive timestamp
//! cmsgs (`SCM_TIMESTAMP`, `SCM_TIMESTAMPNS`, `SCM_TIMESTAMPING` and their
//! `_NEW` variants) are parsed or produced here.
//!
//! Layout on x86_64:
//!
//! - `struct cmsghdr`: `size_t cmsg_len` (8), `int cmsg_level` (4),
//!   `int cmsg_type` (4), total 16 bytes.
//! - `struct ucred`: `pid_t pid` (4), `uid_t uid` (4), `gid_t gid` (4),
//!   total 12 bytes.
//! - `struct timeval`/`struct timespec`: two 64-bit fields, 16 bytes.
//! - `CMSG_LEN(12)` is 28 bytes and `CMSG_SPACE(12)` is 32 bytes.

#![cfg_attr(not(test), allow(dead_code))]

use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_abi::structs::Ucred;

/// `SOL_SOCKET` cmsg level as stored in `struct cmsghdr`.
pub const SOL_SOCKET: i32 = 1;
/// `SOL_NETLINK` cmsg level.
pub const SOL_NETLINK: i32 = 270;
/// `NETLINK_PKTINFO` cmsg type (struct nl_pktinfo, one u32 group).
pub const NETLINK_PKTINFO: i32 = 3;
/// `SCM_RIGHTS` cmsg type (file descriptor array, `AF_UNIX` only).
pub const SCM_RIGHTS: i32 = 1;
/// `SCM_CREDENTIALS` cmsg type.
pub const SCM_CREDENTIALS: i32 = 2;
/// `SCM_TIMESTAMP` (old ABI on x86_64) cmsg type.
pub const SCM_TIMESTAMP_OLD: i32 = 29;
/// `SCM_TIMESTAMPNS` (old ABI on x86_64) cmsg type.
pub const SCM_TIMESTAMPNS_OLD: i32 = 35;
/// `SCM_TIMESTAMPING` (old ABI on x86_64) cmsg type.
pub const SCM_TIMESTAMPING_OLD: i32 = 37;
/// `SCM_TIMESTAMP` (new 64-bit ABI) cmsg type.
pub const SCM_TIMESTAMP_NEW: i32 = 63;
/// `SCM_TIMESTAMPNS` (new 64-bit ABI) cmsg type.
pub const SCM_TIMESTAMPNS_NEW: i32 = 64;
/// `SCM_TIMESTAMPING` (new 64-bit ABI) cmsg type.
pub const SCM_TIMESTAMPING_NEW: i32 = 65;
/// Alignment of `struct cmsghdr` payloads on x86_64.
pub const CMSG_ALIGNTO: usize = 8;
/// Size of `struct cmsghdr` on x86_64.
pub const CMSG_HDR_LEN: usize = 16;
/// Size of `struct ucred` on x86_64.
pub const UCRED_LEN: usize = 12;
/// Size of a timestamp payload (`timeval`/`timespec`) on x86_64.
pub const TIMESTAMP_LEN: usize = 16;
/// Size of `struct scm_timestamping`/`scm_timestamping64` on x86_64.
pub const TIMESTAMPING_LEN: usize = 3 * TIMESTAMP_LEN;
/// `CMSG_LEN(sizeof(struct ucred))`.
pub const SCM_CREDENTIALS_LEN: usize = CMSG_HDR_LEN + UCRED_LEN;
/// `CMSG_SPACE(sizeof(struct ucred))`.
pub const SCM_CREDENTIALS_SPACE: usize = CMSG_HDR_LEN + 2 * CMSG_ALIGNTO;
/// Linux `SCM_MAX_FD`: maximum descriptors in one `SCM_RIGHTS` control chain.
pub const SCM_MAX_FD: usize = 253;

/// Round a cmsg length up to `CMSG_ALIGNTO`.
pub const fn cmsg_align(len: usize) -> usize {
    (len + CMSG_ALIGNTO - 1) & !(CMSG_ALIGNTO - 1)
}

fn read_usize_ne(bytes: &[u8]) -> usize {
    let mut raw = [0u8; core::mem::size_of::<usize>()];
    raw.copy_from_slice(bytes);
    usize::from_ne_bytes(raw)
}

fn read_i32_ne(bytes: &[u8]) -> i32 {
    i32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn read_u32_ne(bytes: &[u8]) -> u32 {
    u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn decode_ucred(bytes: &[u8]) -> Ucred {
    Ucred {
        pid: read_i32_ne(&bytes[0..4]),
        uid: read_u32_ne(&bytes[4..8]),
        gid: read_u32_ne(&bytes[8..12]),
    }
}

/// Encode a `struct ucred` payload.
pub fn encode_ucred(creds: Ucred) -> [u8; UCRED_LEN] {
    let mut bytes = [0u8; UCRED_LEN];
    bytes[0..4].copy_from_slice(&creds.pid.to_ne_bytes());
    bytes[4..8].copy_from_slice(&creds.uid.to_ne_bytes());
    bytes[8..12].copy_from_slice(&creds.gid.to_ne_bytes());
    bytes
}

/// Encode a `struct timeval` timestamp payload.
pub fn encode_timeval(tv_sec: i64, tv_usec: i64) -> [u8; TIMESTAMP_LEN] {
    let mut bytes = [0u8; TIMESTAMP_LEN];
    bytes[0..8].copy_from_slice(&tv_sec.to_ne_bytes());
    bytes[8..16].copy_from_slice(&tv_usec.to_ne_bytes());
    bytes
}

/// Encode a `struct timespec` timestamp payload.
pub fn encode_timespec(tv_sec: i64, tv_nsec: i64) -> [u8; TIMESTAMP_LEN] {
    let mut bytes = [0u8; TIMESTAMP_LEN];
    bytes[0..8].copy_from_slice(&tv_sec.to_ne_bytes());
    bytes[8..16].copy_from_slice(&tv_nsec.to_ne_bytes());
    bytes
}

/// Encode `struct scm_timestamping`/`scm_timestamping64` with a software
/// receive timestamp in slot 0 and zeroes in the hardware slots.
pub fn encode_timestamping(tv_sec: i64, tv_nsec: i64) -> [u8; TIMESTAMPING_LEN] {
    let mut bytes = [0u8; TIMESTAMPING_LEN];
    bytes[0..16].copy_from_slice(&encode_timespec(tv_sec, tv_nsec));
    bytes
}

fn write_header(out: &mut [u8], len: usize, level: i32, cmsg_type: i32) {
    out[0..8].copy_from_slice(&len.to_ne_bytes());
    out[8..12].copy_from_slice(&level.to_ne_bytes());
    out[12..16].copy_from_slice(&cmsg_type.to_ne_bytes());
}

/// Incremental `put_cmsg`-style writer over a user control buffer.
///
/// Each [`ControlWriter::put`] follows Linux `put_cmsg`: a buffer smaller
/// than `sizeof(struct cmsghdr)` sets `truncated` and writes nothing; a
/// partial fit writes a truncated header/payload and marks `truncated`; a full
/// fit writes `CMSG_LEN` bytes without marking truncation even when the
/// trailing alignment padding does not fit, and consumes up to `CMSG_SPACE`.
pub struct ControlWriter<'a> {
    control: &'a mut [u8],
    written: usize,
    truncated: bool,
}

impl<'a> ControlWriter<'a> {
    /// Wrap a validated control buffer (may be empty when the caller passed no
    /// buffer; the first cmsg then records `MSG_CTRUNC`).
    pub fn new(control: &'a mut [u8]) -> Self {
        Self {
            control,
            written: 0,
            truncated: false,
        }
    }

    /// Append one cmsg with `level`, `cmsg_type` and payload `data`.
    pub fn put(&mut self, level: i32, cmsg_type: i32, data: &[u8]) {
        let remaining = self.control.len().saturating_sub(self.written);
        if remaining < CMSG_HDR_LEN {
            self.truncated = true;
            return;
        }
        let full_len = CMSG_HDR_LEN + data.len();
        let write_len = if remaining < full_len {
            self.truncated = true;
            remaining
        } else {
            full_len
        };
        let start = self.written;
        write_header(
            &mut self.control[start..start + CMSG_HDR_LEN],
            write_len,
            level,
            cmsg_type,
        );
        let data_len = write_len - CMSG_HDR_LEN;
        if data_len > 0 {
            self.control[start + CMSG_HDR_LEN..start + write_len]
                .copy_from_slice(&data[..data_len]);
        }
        let space = CMSG_HDR_LEN + cmsg_align(data.len());
        let consume = space.min(remaining);
        if consume > write_len {
            self.control[start + write_len..start + consume].fill(0);
        }
        self.written += consume;
    }

    /// Append one `SCM_CREDENTIALS` cmsg.
    pub fn put_credentials(&mut self, creds: Ucred) {
        self.put(SOL_SOCKET, SCM_CREDENTIALS, &encode_ucred(creds));
    }

    /// Append one `SCM_RIGHTS` cmsg carrying native `int` descriptors.
    pub fn put_rights(&mut self, fds: &[i32]) {
        let mut bytes = alloc::vec::Vec::with_capacity(core::mem::size_of_val(fds));
        for fd in fds {
            bytes.extend_from_slice(&fd.to_ne_bytes());
        }
        self.put(SOL_SOCKET, SCM_RIGHTS, &bytes);
    }

    /// Bytes consumed in the control buffer so far.
    pub fn written(&self) -> usize {
        self.written
    }

    /// Bytes still available in the control buffer.
    pub fn remaining(&self) -> usize {
        self.control.len().saturating_sub(self.written)
    }

    /// Mark the control data as truncated (`MSG_CTRUNC`).
    pub fn mark_truncated(&mut self) {
        self.truncated = true;
    }

    /// Whether any cmsg did not fit completely.
    pub fn truncated(&self) -> bool {
        self.truncated
    }
}

/// Parsed control data of `sendmsg(2)`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SendControl {
    /// Explicit `SCM_CREDENTIALS` override, when present.
    pub credentials: Option<Ucred>,
    /// Native `int` descriptors from every `SCM_RIGHTS` cmsg, in order.
    pub rights: Vec<i32>,
}

/// Parse the control buffer passed to `sendmsg(2)`.
///
/// Recognizes `SCM_CREDENTIALS` and `SCM_RIGHTS`. Unknown levels are ignored
/// after structural validation; malformed lengths, empty/non-multiple-of-four
/// `SCM_RIGHTS` payloads, more than [`SCM_MAX_FD`] descriptors and unknown
/// `SOL_SOCKET` types are `EINVAL`.
pub fn parse_send_control_full(control: &[u8]) -> Result<SendControl, Errno> {
    let mut parsed = SendControl::default();
    if control.is_empty() {
        return Ok(parsed);
    }
    if control.len() > i32::MAX as usize {
        return Err(Errno::EINVAL);
    }
    let mut offset = 0usize;
    while offset < control.len() {
        let remaining = control.len() - offset;
        if remaining < CMSG_HDR_LEN {
            return Err(Errno::EINVAL);
        }
        let header = &control[offset..offset + CMSG_HDR_LEN];
        let cmsg_len = read_usize_ne(&header[0..8]);
        let cmsg_level = read_i32_ne(&header[8..12]);
        let cmsg_type = read_i32_ne(&header[12..16]);
        if cmsg_len < CMSG_HDR_LEN || cmsg_len > remaining {
            return Err(Errno::EINVAL);
        }
        match (cmsg_level, cmsg_type) {
            (SOL_SOCKET, SCM_CREDENTIALS) => {
                if cmsg_len != SCM_CREDENTIALS_LEN {
                    return Err(Errno::EINVAL);
                }
                let data = &control[offset + CMSG_HDR_LEN..offset + SCM_CREDENTIALS_LEN];
                parsed.credentials = Some(decode_ucred(data));
            }
            (SOL_SOCKET, SCM_RIGHTS) => {
                let payload_len = cmsg_len - CMSG_HDR_LEN;
                if payload_len == 0 || !payload_len.is_multiple_of(4) {
                    return Err(Errno::EINVAL);
                }
                let count = payload_len / 4;
                if count > SCM_MAX_FD || parsed.rights.len() + count > SCM_MAX_FD {
                    return Err(Errno::EINVAL);
                }
                let payload = &control[offset + CMSG_HDR_LEN..offset + cmsg_len];
                for index in 0..count {
                    parsed
                        .rights
                        .push(read_i32_ne(&payload[index * 4..index * 4 + 4]));
                }
            }
            (SOL_SOCKET, _) => return Err(Errno::EINVAL),
            _ => {}
        }
        let next = offset
            .checked_add(cmsg_align(cmsg_len))
            .ok_or(Errno::EINVAL)?;
        if next > control.len() {
            break;
        }
        offset = next;
    }
    Ok(parsed)
}

/// Parse the control buffer and return only the explicit credentials.
///
/// Kept for callers that do not accept `SCM_RIGHTS`; a buffer carrying rights
/// is `EINVAL` just like an unsupported control message.
pub fn parse_send_control(control: &[u8]) -> Result<Option<Ucred>, Errno> {
    let parsed = parse_send_control_full(control)?;
    if parsed.rights.is_empty() {
        Ok(parsed.credentials)
    } else {
        Err(Errno::EINVAL)
    }
}

/// Encode one `SCM_CREDENTIALS` cmsg into `control`.
///
/// Follows Linux `put_cmsg` truncation: fewer than `sizeof(struct cmsghdr)`
/// bytes produce `(0, true)`; a short buffer between 16 and 27 bytes gets a
/// truncated header and payload with `truncated = true`; 28 bytes or more
/// contain the complete header plus `struct ucred`, with padding zeroed up to
/// `CMSG_SPACE` when present. Returns `(bytes_written, truncated)`.
pub fn write_credentials(control: &mut [u8], creds: Ucred) -> (usize, bool) {
    let mut writer = ControlWriter::new(control);
    writer.put_credentials(creds);
    (writer.written(), writer.truncated())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn credentials() -> Ucred {
        Ucred {
            pid: 4321,
            uid: 1000,
            gid: 1001,
        }
    }

    #[test]
    fn credentials_roundtrip_and_emit_linux_lengths() {
        let mut buffer = [0u8; 64];
        let (written, truncated) = write_credentials(&mut buffer, credentials());
        assert_eq!(written, SCM_CREDENTIALS_SPACE);
        assert_eq!(written, 32);
        assert!(!truncated);
        assert_eq!(read_usize_ne(&buffer[0..8]), 28);
        assert_eq!(read_i32_ne(&buffer[8..12]), 1);
        assert_eq!(read_i32_ne(&buffer[12..16]), 2);
        assert_eq!(&buffer[28..32], &[0u8; 4]);
        assert_eq!(
            parse_send_control(&buffer[..written]),
            Ok(Some(credentials()))
        );
    }

    #[test]
    fn short_control_buffer_is_truncated() {
        let mut too_small = [0u8; 8];
        assert_eq!(write_credentials(&mut too_small, credentials()), (0, true));

        let mut partial = [0u8; 20];
        let (written, truncated) = write_credentials(&mut partial, credentials());
        assert_eq!(written, 20);
        assert!(truncated);
        assert_eq!(read_usize_ne(&partial[0..8]), 20);

        for capacity in 28..32 {
            let mut exact = [0u8; 32];
            let (written, truncated) = write_credentials(&mut exact[..capacity], credentials());
            assert_eq!(written, capacity);
            assert!(!truncated, "CMSG_LEN fits in {capacity} bytes");
            assert_eq!(read_usize_ne(&exact[0..8]), 28);
        }
    }

    #[test]
    fn writer_appends_multiple_cmsgs_with_alignment() {
        let mut buffer = [0u8; 96];
        let mut writer = ControlWriter::new(&mut buffer);
        writer.put_credentials(credentials());
        writer.put(SOL_SOCKET, SCM_TIMESTAMP_OLD, &encode_timeval(10, 20));
        assert_eq!(writer.written(), 64);
        assert!(!writer.truncated());
        assert_eq!(read_usize_ne(&buffer[0..8]), 28);
        assert_eq!(read_usize_ne(&buffer[32..40]), 32);
        assert_eq!(read_i32_ne(&buffer[40..44]), SOL_SOCKET);
        assert_eq!(read_i32_ne(&buffer[44..48]), SCM_TIMESTAMP_OLD);
        assert_eq!(read_i32_ne(&buffer[48..52]), 10);
        assert_eq!(read_i32_ne(&buffer[56..60]), 20);

        let mut small = [0u8; 48];
        let mut writer = ControlWriter::new(&mut small);
        writer.put_credentials(credentials());
        writer.put(SOL_SOCKET, SCM_TIMESTAMPNS_OLD, &encode_timespec(1, 2));
        assert_eq!(writer.written(), 48);
        assert!(writer.truncated());
    }

    #[test]
    fn timestamp_payload_layouts_match_linux() {
        let timeval = encode_timeval(1_700_000_000, 123_456);
        assert_eq!(timeval.len(), 16);
        assert_eq!(&timeval[0..8], &1_700_000_000i64.to_ne_bytes());
        assert_eq!(&timeval[8..16], &123_456i64.to_ne_bytes());

        let timespec = encode_timespec(1_700_000_000, 123_456_789);
        assert_eq!(&timespec[0..8], &1_700_000_000i64.to_ne_bytes());
        assert_eq!(&timespec[8..16], &123_456_789i64.to_ne_bytes());

        let ts = encode_timestamping(5, 6);
        assert_eq!(ts.len(), 48);
        assert_eq!(&ts[0..8], &5i64.to_ne_bytes());
        assert_eq!(&ts[8..16], &6i64.to_ne_bytes());
        assert_eq!(&ts[16..48], &[0u8; 32]);
    }

    #[test]
    fn malformed_send_control_is_einval() {
        assert_eq!(parse_send_control(&[]), Ok(None));
        assert_eq!(parse_send_control(&[0u8; 8]), Err(Errno::EINVAL));

        let mut short_len = [0u8; 32];
        short_len[0..8].copy_from_slice(&8usize.to_ne_bytes());
        assert_eq!(parse_send_control(&short_len), Err(Errno::EINVAL));

        let mut too_long = [0u8; 32];
        too_long[0..8].copy_from_slice(&64usize.to_ne_bytes());
        assert_eq!(parse_send_control(&too_long), Err(Errno::EINVAL));

        let mut wrong_cred_len = [0u8; 32];
        wrong_cred_len[0..8].copy_from_slice(&24usize.to_ne_bytes());
        wrong_cred_len[8..12].copy_from_slice(&SOL_SOCKET.to_ne_bytes());
        wrong_cred_len[12..16].copy_from_slice(&SCM_CREDENTIALS.to_ne_bytes());
        assert_eq!(parse_send_control(&wrong_cred_len), Err(Errno::EINVAL));

        let mut rights = [0u8; 32];
        rights[0..8].copy_from_slice(&16usize.to_ne_bytes());
        rights[8..12].copy_from_slice(&SOL_SOCKET.to_ne_bytes());
        rights[12..16].copy_from_slice(&SCM_RIGHTS.to_ne_bytes());
        assert_eq!(parse_send_control(&rights), Err(Errno::EINVAL));
    }

    #[test]
    fn unknown_level_is_ignored_after_structural_validation() {
        let mut buffer = [0u8; 16];
        buffer[0..8].copy_from_slice(&16usize.to_ne_bytes());
        buffer[8..12].copy_from_slice(&1234i32.to_ne_bytes());
        buffer[12..16].copy_from_slice(&7i32.to_ne_bytes());
        assert_eq!(parse_send_control(&buffer), Ok(None));

        let mut trailing = [0u8; 24];
        trailing[0..8].copy_from_slice(&16usize.to_ne_bytes());
        trailing[8..12].copy_from_slice(&1234i32.to_ne_bytes());
        trailing[12..16].copy_from_slice(&7i32.to_ne_bytes());
        assert_eq!(parse_send_control(&trailing), Err(Errno::EINVAL));
    }
    #[test]
    fn rights_parse_and_writer_layouts_match_linux() {
        let mut buffer = [0u8; 64];
        {
            let mut writer = ControlWriter::new(&mut buffer);
            writer.put_rights(&[7, 9]);
            assert_eq!(writer.written(), 24);
            assert_eq!(writer.remaining(), 40);
            assert!(!writer.truncated());
            writer.mark_truncated();
            assert!(writer.truncated());
        }
        let mut truncated_small = [0u8; 16];
        {
            let mut small = ControlWriter::new(&mut truncated_small);
            small.put_rights(&[7]);
            assert_eq!(small.remaining(), 0);
        }
        assert_eq!(read_usize_ne(&buffer[0..8]), 24);
        assert_eq!(read_i32_ne(&buffer[8..12]), SOL_SOCKET);
        assert_eq!(read_i32_ne(&buffer[12..16]), SCM_RIGHTS);
        assert_eq!(read_i32_ne(&buffer[16..20]), 7);
        assert_eq!(read_i32_ne(&buffer[20..24]), 9);
        let parsed = parse_send_control_full(&buffer[..24]).unwrap();
        assert_eq!(parsed.rights, alloc::vec![7, 9]);
        assert_eq!(parse_send_control(&buffer[..24]), Err(Errno::EINVAL));

        // Empty or unaligned rights payloads are malformed; so is a chain over
        // the Linux SCM_MAX_FD bound.
        let mut empty = [0u8; 16];
        write_header(&mut empty, 16, SOL_SOCKET, SCM_RIGHTS);
        assert_eq!(parse_send_control_full(&empty), Err(Errno::EINVAL));
        let mut unaligned = [0u8; 18];
        write_header(&mut unaligned, 18, SOL_SOCKET, SCM_RIGHTS);
        assert_eq!(parse_send_control_full(&unaligned), Err(Errno::EINVAL));
        let mut many = alloc::vec![0u8; CMSG_HDR_LEN + (SCM_MAX_FD + 1) * 4];
        let many_len = many.len();
        write_header(&mut many, many_len, SOL_SOCKET, SCM_RIGHTS);
        assert_eq!(parse_send_control_full(&many), Err(Errno::EINVAL));
    }
}
