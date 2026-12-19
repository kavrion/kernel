//! Kernel log ring buffer, `/dev/kmsg` and `/proc/kmsg` source.
//!
//! Every line written to the kernel console with a `kernel:` prefix is
//! captured into a fixed ring of records (no allocation in the console write
//! path). Records carry a monotonic boot timestamp and a syslog priority;
//! `/dev/kmsg` exposes the Linux `priority,seq,usec,flags;message` record
//! format consumed by systemd-journald and dmesg, while syslog(2) and
//! `/proc/kmsg` consume the plain text lines.
//!
//! The userland console mirror (`/dev/console`) also goes through the same
//! `KernelConsole`, so the capture state machine ignores lines that do not
//! start with `kernel:` instead of polluting the kernel log with getty and
//! login prompts.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU64, Ordering};

use kernel_abi::Errno;
use kernel_core::arch::monotonic_nanos;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::char::{CHAR_POLLIN, CHAR_POLLOUT, CharDevice};

/// Linux major/minor of `/dev/kmsg`.
pub const KMSG_MAJOR: u32 = 1;
/// Linux minor of `/dev/kmsg`.
pub const KMSG_MINOR: u32 = 11;
/// Record ring capacity. Boot emits roughly 100 lines; 256 keeps headroom for
/// runtime messages while staying small in BSS.
const MAX_RECORDS: usize = 256;
/// Maximum stored message bytes per record (excluding the `kernel:` prefix
/// truncation is handled by the caller).
const MAX_MESSAGE: usize = 256;
/// Prefix accepted as a kernel log line.
const KERNEL_PREFIX: &[u8] = b"kernel:";
/// Default syslog priority for kernel messages (`LOG_INFO`, facility 0).
const DEFAULT_PRIORITY: u16 = 6;

#[derive(Clone, Copy)]
struct Record {
    seq: u64,
    sec: u64,
    usec: u64,
    priority: u16,
    len: u16,
    text: [u8; MAX_MESSAGE],
}

const EMPTY_RECORD: Record = Record {
    seq: 0,
    sec: 0,
    usec: 0,
    priority: DEFAULT_PRIORITY,
    len: 0,
    text: [0; MAX_MESSAGE],
};

struct LogState {
    records: [Record; MAX_RECORDS],
    head: usize,
    count: usize,
    next_seq: u64,
    partial: [u8; MAX_MESSAGE],
    partial_len: usize,
    discard: bool,
}

impl LogState {
    const fn new() -> Self {
        Self {
            records: [EMPTY_RECORD; MAX_RECORDS],
            head: 0,
            count: 0,
            next_seq: 0,
            partial: [0; MAX_MESSAGE],
            partial_len: 0,
            discard: false,
        }
    }
}

static KLOG: SpinLock<LogState> = SpinLock::new(LogState::new());

/// Split a monotonic nanosecond timestamp into Linux kmsg seconds/microseconds.
fn timestamp(now_ns: u64) -> (u64, u64) {
    let sec = now_ns / 1_000_000_000;
    let usec = (now_ns % 1_000_000_000) / 1_000;
    (sec, usec)
}

/// Append one complete record to `state`, overwriting the oldest when full.
fn push_locked(state: &mut LogState, priority: u16, text: &[u8], now_ns: u64) {
    let (sec, usec) = timestamp(now_ns);
    let len = text.len().min(MAX_MESSAGE);
    let mut record = EMPTY_RECORD;
    record.seq = state.next_seq;
    record.sec = sec;
    record.usec = usec;
    record.priority = priority;
    record.len = len as u16;
    record.text[..len].copy_from_slice(&text[..len]);
    state.next_seq = state.next_seq.wrapping_add(1);
    if state.count < MAX_RECORDS {
        let index = (state.head + state.count) % MAX_RECORDS;
        state.records[index] = record;
        state.count += 1;
    } else {
        state.records[state.head] = record;
        state.head = (state.head + 1) % MAX_RECORDS;
    }
}

/// Whether `state` has a record with sequence `cursor` or newer.
fn has_unread_locked(state: &LogState, cursor: u64) -> bool {
    if state.count == 0 {
        return false;
    }
    let oldest_index = state.head;
    let newest_index = (state.head + state.count - 1) % MAX_RECORDS;
    let oldest = state.records[oldest_index].seq;
    let newest = state.records[newest_index].seq;
    let effective = cursor.max(oldest);
    effective <= newest
}

/// Oldest sequence number still present in the ring.
pub fn oldest_seq() -> u64 {
    let state = KLOG.lock();
    if state.count == 0 {
        state.next_seq
    } else {
        state.records[state.head].seq
    }
}

/// Whether a `/dev/kmsg` reader at `cursor` has unread records.
pub fn has_unread(cursor: u64) -> bool {
    let state = KLOG.lock();
    has_unread_locked(&state, cursor)
}

/// Capture console bytes into the kernel log ring.
///
/// Only complete lines beginning with `kernel:` are stored. The userland
/// `/dev/console` mirror shares `KernelConsole`, so lines from getty or
/// systemd are discarded until the next newline.
pub fn capture(bytes: &[u8]) {
    let Some(mut state) = KLOG.try_lock() else {
        return;
    };
    let now_ns = monotonic_nanos();
    let mut pushed = false;
    for &byte in bytes {
        if state.discard {
            if byte == b'\n' {
                state.discard = false;
                state.partial_len = 0;
            }
            continue;
        }
        if state.partial_len == 0 {
            if byte == b'\n' || byte == b'\r' {
                continue;
            }
            if byte == KERNEL_PREFIX[0] {
                state.partial[0] = byte;
                state.partial_len = 1;
            } else {
                state.discard = true;
            }
            continue;
        }
        if byte == b'\n' {
            if state.partial_len >= KERNEL_PREFIX.len()
                && &state.partial[..KERNEL_PREFIX.len()] == KERNEL_PREFIX
            {
                let start = if state.partial_len > KERNEL_PREFIX.len()
                    && state.partial[KERNEL_PREFIX.len()] == b' '
                {
                    KERNEL_PREFIX.len() + 1
                } else {
                    KERNEL_PREFIX.len()
                };
                let len = state.partial_len;
                if start < len {
                    let mut line = [0u8; MAX_MESSAGE];
                    line[..len - start].copy_from_slice(&state.partial[start..len]);
                    push_locked(&mut state, DEFAULT_PRIORITY, &line[..len - start], now_ns);
                    pushed = true;
                }
            }
            state.partial_len = 0;
            continue;
        }
        if byte == b'\r' {
            continue;
        }
        if state.partial_len < KERNEL_PREFIX.len() && byte != KERNEL_PREFIX[state.partial_len] {
            state.partial_len = 0;
            state.discard = true;
            continue;
        }
        if state.partial_len < MAX_MESSAGE {
            let index = state.partial_len;
            state.partial[index] = byte;
            state.partial_len = index + 1;
        } else {
            state.partial_len = 0;
            state.discard = true;
        }
    }
    drop(state);
    if pushed {
        crate::process::wake_poll_waiters();
    }
}

/// Append a user-supplied `/dev/kmsg` line (without the newline).
fn push_user_line(line: &[u8]) {
    let now_ns = monotonic_nanos();
    let (priority, text) = parse_priority(line);
    if text.is_empty() {
        return;
    }
    {
        let mut state = KLOG.lock();
        push_locked(&mut state, priority, text, now_ns);
    }
    crate::process::wake_poll_waiters();
}

/// Parse an optional `<priority>` prefix from a `/dev/kmsg` write payload.
fn parse_priority(line: &[u8]) -> (u16, &[u8]) {
    if line.first() != Some(&b'<') {
        return (DEFAULT_PRIORITY, line);
    }
    let Some(end) = line.iter().position(|&byte| byte == b'>') else {
        return (DEFAULT_PRIORITY, line);
    };
    if end <= 1 || end > 4 {
        return (DEFAULT_PRIORITY, line);
    }
    let mut priority: u16 = 0;
    for &byte in &line[1..end] {
        if !byte.is_ascii_digit() {
            return (DEFAULT_PRIORITY, line);
        }
        priority = priority
            .saturating_mul(10)
            .saturating_add(u16::from(byte - b'0'));
    }
    if priority > 999 {
        return (DEFAULT_PRIORITY, line);
    }
    (priority, &line[end + 1..])
}

/// Read one record in `/dev/kmsg` format for a per-open `cursor`.
pub fn read_record(cursor: &mut u64, out: &mut [u8]) -> KernelResult<usize> {
    if out.is_empty() {
        return Ok(0);
    }
    let record = {
        let state = KLOG.lock();
        if state.count == 0 {
            return Err(KernelError::WouldBlock);
        }
        let oldest = state.records[state.head].seq;
        let newest = state.records[(state.head + state.count - 1) % MAX_RECORDS].seq;
        if *cursor < oldest {
            *cursor = oldest;
        }
        if *cursor > newest {
            return Err(KernelError::WouldBlock);
        }
        let offset = usize::try_from(*cursor - oldest).unwrap_or(0);
        let index = (state.head + offset) % MAX_RECORDS;
        state.records[index]
    };
    let mut formatted = String::new();
    let _ = write!(
        formatted,
        "{},{},{},-;",
        record.priority, record.seq, record.usec
    );
    let text = &record.text[..usize::from(record.len)];
    if let Ok(text) = core::str::from_utf8(text) {
        formatted.push_str(text);
    } else {
        for &byte in text {
            formatted.push(char::from(byte));
        }
    }
    formatted.push('\n');
    let bytes = formatted.as_bytes();
    if out.len() < bytes.len() {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    out[..bytes.len()].copy_from_slice(bytes);
    *cursor = record.seq.wrapping_add(1);
    Ok(bytes.len())
}

/// Whether a record belongs to the kernel syslog facility.
fn is_kernel_priority(priority: u16) -> bool {
    priority < 8
}

/// Length of a plain-text line including the `kernel: ` display prefix.
fn plain_line_len(record: &Record) -> usize {
    usize::from(record.len)
        + if is_kernel_priority(record.priority) {
            KERNEL_PREFIX.len() + 1
        } else {
            0
        }
}

/// Copy a record as a plain text line with the syslog `kernel: ` prefix.
fn copy_plain(record: &Record, out: &mut [u8]) -> usize {
    let text = &record.text[..usize::from(record.len)];
    let mut position = 0;
    if is_kernel_priority(record.priority) {
        out[..KERNEL_PREFIX.len()].copy_from_slice(KERNEL_PREFIX);
        position = KERNEL_PREFIX.len();
        out[position] = b' ';
        position += 1;
    }
    out[position..position + text.len()].copy_from_slice(text);
    position + text.len()
}

/// Read one plain text line for syslog(2) `READ` and `/proc/kmsg`.
pub fn read_plain(cursor: &mut u64, out: &mut [u8]) -> KernelResult<usize> {
    if out.is_empty() {
        return Ok(0);
    }
    let record = {
        let state = KLOG.lock();
        if state.count == 0 {
            return Err(KernelError::WouldBlock);
        }
        let oldest = state.records[state.head].seq;
        let newest = state.records[(state.head + state.count - 1) % MAX_RECORDS].seq;
        if *cursor < oldest {
            *cursor = oldest;
        }
        if *cursor > newest {
            return Err(KernelError::WouldBlock);
        }
        let offset = usize::try_from(*cursor - oldest).unwrap_or(0);
        let index = (state.head + offset) % MAX_RECORDS;
        state.records[index]
    };
    let total = plain_line_len(&record) + 1;
    if out.len() < total {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let written = copy_plain(&record, out);
    out[written] = b'\n';
    *cursor = record.seq.wrapping_add(1);
    Ok(total)
}

/// Plain text of every record currently in the ring, one per line.
pub fn text_all() -> Vec<u8> {
    let state = KLOG.lock();
    let mut output = Vec::new();
    for offset in 0..state.count {
        let index = (state.head + offset) % MAX_RECORDS;
        let record = &state.records[index];
        let mut line = [0u8; MAX_MESSAGE + KERNEL_PREFIX.len() + 2];
        let written = copy_plain(record, &mut line);
        output.extend_from_slice(&line[..written]);
        output.push(b'\n');
    }
    output
}

/// Total bytes of plain text currently stored.
pub fn text_size() -> u64 {
    let state = KLOG.lock();
    let mut total = 0u64;
    for offset in 0..state.count {
        let index = (state.head + offset) % MAX_RECORDS;
        total = total.saturating_add(plain_line_len(&state.records[index]) as u64 + 1);
    }
    total
}

/// Logical size of the kernel log buffer reported by syslog `SIZE_BUFFER`.
pub fn buffer_size() -> u64 {
    (MAX_RECORDS * (MAX_MESSAGE + 1)) as u64
}

/// Drop every stored record; the sequence counter keeps increasing.
pub fn clear() {
    let mut state = KLOG.lock();
    state.records = [EMPTY_RECORD; MAX_RECORDS];
    state.head = 0;
    state.count = 0;
    state.partial_len = 0;
    state.discard = false;
}

/// Clear the ring and sequence counter for host tests.
#[cfg(test)]
pub fn reset_for_tests() {
    let mut state = KLOG.lock();
    state.records = [EMPTY_RECORD; MAX_RECORDS];
    state.head = 0;
    state.count = 0;
    state.next_seq = 0;
    state.partial = [0; MAX_MESSAGE];
    state.partial_len = 0;
    state.discard = false;
}

/// Factory object registered as `/dev/kmsg`.
pub struct KmsgDevice;

impl CharDevice for KmsgDevice {
    fn open(&self) -> KernelResult<Option<Arc<dyn CharDevice>>> {
        Ok(Some(Arc::new(KmsgFile::new())))
    }
}

struct WriteState {
    buffer: [u8; 512],
    len: usize,
    overflow: bool,
}

struct KmsgFile {
    cursor: AtomicU64,
    write: SpinLock<WriteState>,
}

impl KmsgFile {
    fn new() -> Self {
        Self {
            cursor: AtomicU64::new(oldest_seq()),
            write: SpinLock::new(WriteState {
                buffer: [0; 512],
                len: 0,
                overflow: false,
            }),
        }
    }
}

impl CharDevice for KmsgFile {
    fn read(&self, _offset: u64, buffer: &mut [u8]) -> KernelResult<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let mut cursor = self.cursor.load(Ordering::Relaxed);
        match read_record(&mut cursor, buffer) {
            Ok(read) => {
                self.cursor.store(cursor, Ordering::Relaxed);
                Ok(read)
            }
            Err(error) => Err(error),
        }
    }

    fn write(&self, _offset: u64, data: &[u8]) -> KernelResult<usize> {
        let mut state = self.write.lock();
        for &byte in data {
            if state.overflow {
                if byte == b'\n' {
                    state.overflow = false;
                    state.len = 0;
                }
                continue;
            }
            if byte == b'\n' {
                let len = state.len;
                let mut line = [0u8; 512];
                line[..len].copy_from_slice(&state.buffer[..len]);
                state.len = 0;
                drop(state);
                push_user_line(&line[..len]);
                state = self.write.lock();
            } else if byte == b'\r' {
                continue;
            } else if state.len < state.buffer.len() {
                let index = state.len;
                state.buffer[index] = byte;
                state.len = index + 1;
            } else {
                state.overflow = true;
            }
        }
        Ok(data.len())
    }

    fn poll(&self, events: i16) -> i16 {
        let mut revents = 0;
        if events & CHAR_POLLIN != 0 && has_unread(self.cursor.load(Ordering::Relaxed)) {
            revents |= CHAR_POLLIN;
        }
        if events & CHAR_POLLOUT != 0 {
            revents |= CHAR_POLLOUT;
        }
        revents
    }
}

/// New `/dev/kmsg` device object for the devfs registry.
pub fn kmsg_device() -> Arc<dyn CharDevice> {
    Arc::new(KmsgDevice)
}

/// Format helper used by syslog diagnostics in tests.
pub fn format_record(priority: u16, seq: u64, usec: u64, text: &str) -> String {
    format!("{priority},{seq},{usec},-;{text}\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lock() -> kernel_core::sync::SpinLockGuard<'static, ()> {
        static LOCK: SpinLock<()> = SpinLock::new(());
        LOCK.lock()
    }

    #[test]
    fn capture_stores_only_complete_kernel_lines() {
        let _guard = lock();
        reset_for_tests();
        capture(b"kernel: hello");
        assert!(text_all().is_empty());
        capture(b" world\n");
        assert_eq!(text_all(), b"kernel: hello world\n");
        capture(b"getty prompt");
        capture(b"\nkernel: second\n");
        assert_eq!(text_all(), b"kernel: hello world\nkernel: second\n");
        reset_for_tests();
    }

    #[test]
    fn kmsg_records_use_linux_devkmsg_layout_and_cursor() {
        let _guard = lock();
        reset_for_tests();
        capture(b"kernel: boot ok\n");
        let mut cursor = oldest_seq();
        let mut out = [0u8; 128];
        let read = read_record(&mut cursor, &mut out).expect("record");
        let text = core::str::from_utf8(&out[..read]).expect("utf8");
        assert!(text.starts_with("6,0,"), "{text}");
        assert!(text.ends_with(",-;boot ok\n"), "{text}");
        assert_eq!(
            read_record(&mut cursor, &mut out),
            Err(KernelError::WouldBlock)
        );
        reset_for_tests();
    }

    #[test]
    fn kmsg_device_reads_formatted_records_and_accepts_writes() {
        let _guard = lock();
        reset_for_tests();
        capture(b"kernel: boot ok\n");
        let device = KmsgDevice
            .open()
            .expect("open")
            .expect("per-open kmsg object");
        let mut buffer = [0u8; 128];
        let read = device.read(0, &mut buffer).expect("read record");
        let text = core::str::from_utf8(&buffer[..read]).expect("utf8");
        assert!(text.ends_with(",-;boot ok\n"), "{text}");
        assert_eq!(device.read(0, &mut buffer), Err(KernelError::WouldBlock));
        assert_eq!(device.poll(CHAR_POLLIN), 0);
        assert_eq!(device.write(0, b"<14>user: hi\n"), Ok(13));
        assert_eq!(device.poll(CHAR_POLLIN), CHAR_POLLIN);
        let written = device.read(0, &mut buffer).expect("user record");
        let text = core::str::from_utf8(&buffer[..written]).expect("utf8");
        assert!(text.starts_with("14,1,"), "{text}");
        assert!(text.ends_with(",-;user: hi\n"), "{text}");
        reset_for_tests();
    }

    #[test]
    fn priority_prefix_is_parsed_for_user_kmsg_writes() {
        assert_eq!(
            parse_priority(b"<14>ident: hi"),
            (14, b"ident: hi".as_slice())
        );
        assert_eq!(
            parse_priority(b"plain"),
            (DEFAULT_PRIORITY, b"plain".as_slice())
        );
        assert_eq!(
            parse_priority(b"<abc>no"),
            (DEFAULT_PRIORITY, b"<abc>no".as_slice())
        );
    }
}
