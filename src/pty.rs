//! Minimal pseudo-terminal pairs for `/dev/ptmx` and `/dev/pts/N`.
//!
//! A [`PtyPair`] owns two 4 KiB queues: `master -> slave` line-discipline
//! input and `slave -> master` terminal output. The pair also carries its own
//! `termios`, `winsize`, foreground process group and session, so terminals are
//! independent instead of sharing the serial console state.
//!
//! The line discipline implements the subset an interactive shell needs:
//!
//! - `ICANON` buffers bytes until a newline, `VEOF` or a flush.
//! - `ECHO` (and `ECHOE`) copies input back to the master output queue.
//! - `ISIG` consumes `VINTR`, `VQUIT` and `VSUSP` and queues the matching
//!   signal to the pair's process group, falling back to the caller.
//! - Non-canonical mode delivers bytes immediately.
//! - `OPOST|ONLCR` turns output newlines into CRLF for the master side.
//!
//! Pairs are numbered from a small static table. `/dev/ptmx` allocates the next
//! free number and starts locked; `/dev/pts/N` opens the slave only while the
//! pair exists and is unlocked. `TIOCGPTN`/`TIOCSPTLCK` live in the syscall
//! layer; this module exposes the state they need.
//!
//! Empty and full queues report [`KernelError::WouldBlock`]; the syscall layer
//! maps that to a blocking `Pending::PtyRead`/`PtyWrite` operation or `EAGAIN`
//! for non-blocking descriptors. The controlling terminal is stored per
//! session in `process::tty`, so `/dev/tty` resolves to this slave while the
//! pair is attached. The slave enforces background `SIGTTIN`/`SIGTTOU` rules
//! and `TIOCSWINSZ` raises `SIGWINCH` for the foreground group. Writes to a
//! closed peer use `EIO` (Linux PTY semantics); `EPIPE` is reserved for
//! anonymous pipes.

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering};

use kernel_abi::Errno;
use kernel_abi::flags::OpenFlags;
use kernel_abi::structs::{Termios, WinSize};
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use crate::console::{
    DEFAULT_WINSIZE, ECHO, ECHOE, ECHOK, ICANON, ICRNL, ISIG, OPOST, TOSTOP, VMIN, VTIME,
    default_termios,
};

/// Capacity of each PTY queue and of the canonical edit buffer.
pub const PTY_CAPACITY: usize = 4096;
/// Maximum number of live PTY pairs.
pub const PTY_MAX: usize = 256;

/// `OPOST` output newline mapping to CRLF.
const ONLCR: u32 = 0x4;

/// Linux `c_cc` indexes used by the line discipline.
const VINTR: usize = 0;
const VQUIT: usize = 1;
const VERASE: usize = 2;
const VKILL: usize = 3;
const VEOF: usize = 4;
const VSUSP: usize = 10;

/// Paths intercepted by the descriptor layer before the VFS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PtyPath {
    /// `/dev/ptmx`: allocate a new pair and open its master.
    Master,
    /// `/dev/pts/N`: open the slave of pair `N`.
    Slave(u32),
}

/// Classify an absolute path as a PTY node.
///
/// The check is purely syntactic: `/dev/ptmx` and `/dev/pts/<decimal digits>`
/// match, while directories, relative paths, extra components and non-digit
/// suffixes do not. Existence and the lock flag are checked by [`open_slave`].
pub fn classify_path(path: &str) -> Option<PtyPath> {
    if path == "/dev/ptmx" || path == "/dev/pts/ptmx" {
        return Some(PtyPath::Master);
    }
    let number = path.strip_prefix("/dev/pts/")?;
    if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    number.parse::<u32>().ok().map(PtyPath::Slave)
}

/// Express a canonical global path relative to the process's logical root.
///
/// Systemd and its children run after the initramfs `chroot("/mnt")`, so their
/// descriptor-layer paths are canonical global names such as
/// `/mnt/dev/ptmx` and `/mnt/dev/pts/3`. The logical root `/` keeps paths
/// unchanged; paths outside the root return `None`.
pub fn dev_path_in_root<'a>(root: &str, path: &'a str) -> Option<&'a str> {
    if root == "/" {
        return Some(path);
    }
    let rest = path.strip_prefix(root)?;
    rest.starts_with('/').then_some(rest)
}

/// Classify a canonical global path as a PTY node for a process rooted at
/// `root`.
pub fn classify_path_in_root(root: &str, path: &str) -> Option<PtyPath> {
    classify_path(dev_path_in_root(root, path)?)
}

/// Endpoint of a PTY pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PtySide {
    Master,
    Slave,
}

/// Readiness of one endpoint, mapped to `POLL*` bits by the descriptor layer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PtyReady {
    pub readable: bool,
    pub writable: bool,
    pub hangup: bool,
    pub error: bool,
}

/// Default attributes of a pseudo-terminal.
///
/// Starts from the serial defaults and installs the traditional control bytes
/// (the console defaults leave `c_cc` zeroed) plus `ONLCR`.
pub fn default_pty_termios() -> Termios {
    let mut termios = default_termios();
    termios.c_oflag |= ONLCR;
    termios.c_cc[VINTR] = 0x03;
    termios.c_cc[VQUIT] = 0x1c;
    termios.c_cc[VERASE] = 0x7f;
    termios.c_cc[VKILL] = 0x15;
    termios.c_cc[VEOF] = 0x04;
    termios.c_cc[VSUSP] = 0x1a;
    termios.c_cc[VMIN] = 1;
    termios.c_cc[VTIME] = 0;
    termios
}

struct PtyState {
    to_slave: VecDeque<u8>,
    to_master: VecDeque<u8>,
    pending: VecDeque<u8>,
    eof_pending: bool,
    termios: Termios,
    winsize: WinSize,
    pgrp: i32,
    sid: i32,
    locked: bool,
}

impl PtyState {
    fn new() -> Self {
        Self {
            to_slave: VecDeque::with_capacity(PTY_CAPACITY),
            to_master: VecDeque::with_capacity(PTY_CAPACITY),
            pending: VecDeque::with_capacity(PTY_CAPACITY),
            eof_pending: false,
            termios: default_pty_termios(),
            winsize: DEFAULT_WINSIZE,
            pgrp: 0,
            sid: 0,
            locked: true,
        }
    }
}

/// Shared state of one pseudo-terminal.
pub struct PtyPair {
    number: usize,
    state: SpinLock<PtyState>,
    master_ends: AtomicUsize,
    slave_ends: AtomicUsize,
    last_signal: AtomicU64,
    last_signal_pgrp: AtomicI32,
}

impl core::fmt::Debug for PtyPair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PtyPair")
            .field("number", &self.number)
            .finish_non_exhaustive()
    }
}

impl PtyPair {
    pub(crate) fn new(number: usize) -> Self {
        Self {
            number,
            state: SpinLock::new(PtyState::new()),
            master_ends: AtomicUsize::new(0),
            slave_ends: AtomicUsize::new(0),
            last_signal: AtomicU64::new(0),
            last_signal_pgrp: AtomicI32::new(0),
        }
    }

    /// Pair number `N`; the descriptor layer reports `ino = N + 1`.
    pub fn number(&self) -> usize {
        self.number
    }

    pub fn termios(&self) -> Termios {
        self.state.lock().termios
    }

    /// Replace the terminal attributes.
    ///
    /// Leaving canonical mode makes any partially edited line readable instead
    /// of discarding it; `TCSETSF` additionally calls [`Self::flush_input`].
    pub fn set_termios(&self, termios: Termios) {
        let mut state = self.state.lock();
        let was_canonical = state.termios.c_lflag & ICANON != 0;
        state.termios = termios;
        if was_canonical && termios.c_lflag & ICANON == 0 {
            while let Some(byte) = state.pending.pop_front() {
                if state.to_slave.len() >= PTY_CAPACITY {
                    state.pending.push_front(byte);
                    break;
                }
                state.to_slave.push_back(byte);
            }
        }
    }

    /// Drop buffered input, the edit buffer and any pending EOF marker.
    pub fn flush_input(&self) {
        let mut state = self.state.lock();
        state.to_slave.clear();
        state.pending.clear();
        state.eof_pending = false;
    }

    /// Drop buffered output waiting for the master to read it.
    pub fn flush_output(&self) {
        self.state.lock().to_master.clear();
    }

    pub fn winsize(&self) -> WinSize {
        self.state.lock().winsize
    }

    /// Update the window size and report whether it changed.
    pub fn set_winsize(&self, winsize: WinSize) -> bool {
        let mut state = self.state.lock();
        let changed = state.winsize.ws_row != winsize.ws_row
            || state.winsize.ws_col != winsize.ws_col
            || state.winsize.ws_xpixel != winsize.ws_xpixel
            || state.winsize.ws_ypixel != winsize.ws_ypixel;
        state.winsize = winsize;
        changed
    }

    pub fn pgrp(&self) -> i32 {
        self.state.lock().pgrp
    }

    pub fn set_pgrp(&self, pgrp: i32) {
        self.state.lock().pgrp = pgrp;
    }

    pub fn sid(&self) -> i32 {
        self.state.lock().sid
    }

    /// Record this pair as the caller's controlling terminal.
    ///
    /// The kernel has no per-process controlling-terminal pointer yet, so the
    /// pair only stores the foreground group and session. Repeating the call is
    /// a successful update, matching the reduced contract.
    pub fn set_controlling_terminal(&self, pgrp: i32, sid: i32) {
        let mut state = self.state.lock();
        state.pgrp = pgrp;
        state.sid = sid;
    }

    /// Forget the controlling terminal stored by `TIOCSCTTY`.
    pub fn clear_controlling_terminal(&self) {
        let mut state = self.state.lock();
        state.pgrp = 0;
        state.sid = 0;
    }

    pub fn locked(&self) -> bool {
        self.state.lock().locked
    }

    pub fn set_locked(&self, locked: bool) {
        self.state.lock().locked = locked;
    }

    /// Most recent signal generated by `ISIG`; `None` before the first one.
    pub fn last_signal(&self) -> Option<u64> {
        let signal = self.last_signal.load(Ordering::Relaxed);
        (signal != 0).then_some(signal)
    }

    /// Process group targeted by the most recent `ISIG` signal.
    pub fn last_signal_pgrp(&self) -> i32 {
        self.last_signal_pgrp.load(Ordering::Relaxed)
    }

    /// Read up to `buffer.len()` bytes from the master output queue.
    ///
    /// Returns `Ok(0)` at EOF after every slave end is closed and `WouldBlock`
    /// while a slave is still open and no output is buffered.
    pub fn read_master(&self, buffer: &mut [u8]) -> KernelResult<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let mut state = self.state.lock();
        if state.to_master.is_empty() {
            if self.slave_ends.load(Ordering::Acquire) == 0 {
                return Ok(0);
            }
            return Err(KernelError::WouldBlock);
        }
        let count = buffer.len().min(state.to_master.len());
        for (destination, byte) in buffer[..count]
            .iter_mut()
            .zip(state.to_master.drain(..count))
        {
            *destination = byte;
        }
        Ok(count)
    }

    /// Write `data` to the master side of the line discipline.
    ///
    /// The returned count is a short write when the input queue is full. A
    /// closed slave end reports `EIO`, as Linux does for a detached terminal.
    pub fn write_master(&self, data: &[u8]) -> KernelResult<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        if self.slave_ends.load(Ordering::Acquire) == 0 {
            return Err(KernelError::Abi(Errno::EIO));
        }
        let mut written = 0;
        while written < data.len() {
            let (consumed, signal) = {
                let mut state = self.state.lock();
                process_input(&mut state, &data[written..])
            };
            written += consumed;
            if let Some(signal) = signal {
                self.raise_signal(signal);
            }
            if consumed == 0 {
                return if written == 0 {
                    Err(KernelError::WouldBlock)
                } else {
                    Ok(written)
                };
            }
        }
        Ok(written)
    }

    /// Read up to `buffer.len()` bytes from the slave input queue.
    ///
    /// Canonical mode stops at the first newline (or at the buffer end); the
    /// `VEOF` marker yields a zero-length read. A drained queue with every
    /// master end closed reports `EIO`.
    pub fn read_slave(&self, buffer: &mut [u8]) -> KernelResult<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let mut state = self.state.lock();
        if state.to_slave.is_empty() {
            if state.eof_pending {
                state.eof_pending = false;
                return Ok(0);
            }
            if self.master_ends.load(Ordering::Acquire) == 0 {
                return Err(KernelError::Abi(Errno::EIO));
            }
            return Err(KernelError::WouldBlock);
        }
        let canonical = state.termios.c_lflag & ICANON != 0;
        let count = if canonical {
            match state.to_slave.iter().position(|byte| *byte == b'\n') {
                Some(position) => (position + 1).min(buffer.len()),
                None => buffer.len().min(state.to_slave.len()),
            }
        } else {
            buffer.len().min(state.to_slave.len())
        };
        for (destination, byte) in buffer[..count]
            .iter_mut()
            .zip(state.to_slave.drain(..count))
        {
            *destination = byte;
        }
        Ok(count)
    }

    /// Write `data` to the slave output queue.
    ///
    /// Output processing maps `\n` to `\r\n` when `OPOST|ONLCR` is enabled. A
    /// full queue returns a short write; a closed master reports `EIO`.
    pub fn write_slave(&self, data: &[u8]) -> KernelResult<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        if self.master_ends.load(Ordering::Acquire) == 0 {
            return Err(KernelError::Abi(Errno::EIO));
        }
        let mut state = self.state.lock();
        let mut written = 0;
        for byte in data {
            if !queue_output(&mut state, *byte) {
                break;
            }
            written += 1;
        }
        if written == 0 {
            Err(KernelError::WouldBlock)
        } else {
            Ok(written)
        }
    }

    pub fn master_ready(&self) -> PtyReady {
        let state = self.state.lock();
        let slave_open = self.slave_ends.load(Ordering::Acquire) > 0;
        let canonical = state.termios.c_lflag & ICANON != 0;
        let input_full = state.to_slave.len() >= PTY_CAPACITY
            || (canonical && state.pending.len() >= PTY_CAPACITY);
        PtyReady {
            readable: !state.to_master.is_empty() || !slave_open,
            writable: slave_open && !input_full,
            hangup: !slave_open,
            error: !slave_open,
        }
    }

    pub fn slave_ready(&self) -> PtyReady {
        let state = self.state.lock();
        let master_open = self.master_ends.load(Ordering::Acquire) > 0;
        PtyReady {
            readable: !state.to_slave.is_empty() || state.eof_pending || !master_open,
            writable: master_open && state.to_master.len() < PTY_CAPACITY,
            hangup: !master_open,
            error: !master_open,
        }
    }

    fn acquire_end(&self, side: PtySide) {
        match side {
            PtySide::Master => self.master_ends.fetch_add(1, Ordering::AcqRel),
            PtySide::Slave => self.slave_ends.fetch_add(1, Ordering::AcqRel),
        };
    }

    /// Release one end and report whether both sides reached zero.
    fn release_end(&self, side: PtySide) -> bool {
        match side {
            PtySide::Master => self.master_ends.fetch_sub(1, Ordering::AcqRel),
            PtySide::Slave => self.slave_ends.fetch_sub(1, Ordering::AcqRel),
        };
        self.master_ends.load(Ordering::Acquire) == 0
            && self.slave_ends.load(Ordering::Acquire) == 0
    }

    fn raise_signal(&self, signal: u64) {
        let pgrp = self.pgrp();
        self.last_signal.store(signal, Ordering::Relaxed);
        self.last_signal_pgrp.store(pgrp, Ordering::Relaxed);
        if pgrp > 0 && crate::process::send_signal(-i64::from(pgrp), signal).is_ok() {
            return;
        }
        let pid = i64::try_from(crate::process::current_pid()).unwrap_or(1);
        let _ = crate::process::send_signal(pid, signal);
    }
}

/// One open end of a [`PtyPair`].
///
/// The pair keeps per-end access mode and `O_NONBLOCK`; duplicates share the
/// same [`PtyEnd`] because the descriptor object is shared, matching pipes.
pub struct PtyEnd {
    pair: Arc<PtyPair>,
    side: PtySide,
    readable: bool,
    writable: bool,
    nonblock: AtomicBool,
}

impl PtyEnd {
    pub(crate) fn master(pair: Arc<PtyPair>, flags: OpenFlags) -> Self {
        Self::new(pair, PtySide::Master, flags)
    }

    pub(crate) fn slave(pair: Arc<PtyPair>, flags: OpenFlags) -> Self {
        Self::new(pair, PtySide::Slave, flags)
    }

    fn new(pair: Arc<PtyPair>, side: PtySide, flags: OpenFlags) -> Self {
        pair.acquire_end(side);
        let access = flags.bits() & 0o3;
        Self {
            pair,
            side,
            readable: access != OpenFlags::WRONLY.bits(),
            writable: access != OpenFlags::RDONLY.bits(),
            nonblock: AtomicBool::new(flags.contains(OpenFlags::NONBLOCK)),
        }
    }

    pub fn pair(&self) -> &Arc<PtyPair> {
        &self.pair
    }

    pub fn side(&self) -> PtySide {
        self.side
    }

    pub fn is_master(&self) -> bool {
        self.side == PtySide::Master
    }

    pub fn readable(&self) -> bool {
        self.readable
    }

    pub fn writable(&self) -> bool {
        self.writable
    }

    pub fn nonblock(&self) -> bool {
        self.nonblock.load(Ordering::Relaxed)
    }

    pub fn set_nonblock(&self, nonblock: bool) {
        self.nonblock.store(nonblock, Ordering::Relaxed);
    }

    pub fn read(&self, buffer: &mut [u8]) -> KernelResult<usize> {
        if !self.readable {
            return Err(KernelError::Abi(Errno::EBADF));
        }
        self.job_control(false)?;
        match self.side {
            PtySide::Master => self.pair.read_master(buffer),
            PtySide::Slave => self.pair.read_slave(buffer),
        }
    }

    pub fn write(&self, data: &[u8]) -> KernelResult<usize> {
        if !self.writable {
            return Err(KernelError::Abi(Errno::EBADF));
        }
        self.job_control(true)?;
        match self.side {
            PtySide::Master => self.pair.write_master(data),
            PtySide::Slave => self.pair.write_slave(data),
        }
    }

    /// Enforce background-process read/write rules on the slave side.
    ///
    /// SIGTTIN is queued for a background reader; SIGTTOU only when `TOSTOP`
    /// is set. A blocked or ignored signal turns a read into `EIO` and lets a
    /// write proceed, matching Linux's liveness rule.
    fn job_control(&self, write: bool) -> KernelResult<()> {
        if self.side != PtySide::Slave {
            return Ok(());
        }
        let (pgrp, sid, tostop) = {
            let state = self.pair.state.lock();
            (state.pgrp, state.sid, state.termios.c_lflag & TOSTOP != 0)
        };
        if pgrp <= 0 || sid <= 0 {
            return Ok(());
        }
        let current_pgid = i32::try_from(crate::process::current_pgid()).unwrap_or(-1);
        let current_sid = i32::try_from(crate::process::current_sid()).unwrap_or(-1);
        if current_sid != sid || current_pgid == pgrp {
            return Ok(());
        }
        if write && !tostop {
            return Ok(());
        }
        let signal = if write {
            crate::signals::SIGTTOU
        } else {
            crate::signals::SIGTTIN
        };
        if crate::process::signal_blocked_or_ignored(signal) {
            return if write {
                Ok(())
            } else {
                Err(KernelError::Abi(Errno::EIO))
            };
        }
        let _ = crate::process::send_signal(-i64::from(pgrp), signal);
        Err(KernelError::Abi(Errno::EINTR))
    }

    pub fn ready(&self) -> PtyReady {
        match self.side {
            PtySide::Master => self.pair.master_ready(),
            PtySide::Slave => self.pair.slave_ready(),
        }
    }
}

impl Drop for PtyEnd {
    fn drop(&mut self) {
        let both_closed = self.pair.release_end(self.side);
        // Closing an end changes the peer's readiness (EOF/HUP) and can
        // satisfy a poll/epoll watching either side.
        crate::process::wake_pty_waiters(&self.pair);
        if both_closed {
            release_pair(&self.pair);
        }
    }
}

/// Static pair table; numbers are reused once both ends close.
static PTYS: SpinLock<[Option<Arc<PtyPair>>; PTY_MAX]> = SpinLock::new([const { None }; PTY_MAX]);

/// Allocate and lock a new pair for `/dev/ptmx`.
pub fn open_master() -> KernelResult<Arc<PtyPair>> {
    let mut table = PTYS.lock();
    let Some(number) = table.iter().position(Option::is_none) else {
        return Err(KernelError::NoMemory);
    };
    let pair = Arc::new(PtyPair::new(number));
    table[number] = Some(Arc::clone(&pair));
    Ok(pair)
}

/// Look up the slave of pair `number` if it exists and is unlocked.
pub fn open_slave(number: u32) -> KernelResult<Arc<PtyPair>> {
    let pair = {
        let index = usize::try_from(number).map_err(|_| KernelError::NotFound)?;
        PTYS.lock()
            .get(index)
            .and_then(Option::as_ref)
            .cloned()
            .ok_or(KernelError::NotFound)?
    };
    if pair.locked() {
        return Err(KernelError::PermissionDenied);
    }
    Ok(pair)
}

fn release_pair(pair: &Arc<PtyPair>) {
    let number = pair.number();
    let removed = {
        let mut table = PTYS.lock();
        let matches = table
            .get(number)
            .and_then(Option::as_ref)
            .is_some_and(|entry| Arc::ptr_eq(entry, pair));
        if matches { table[number].take() } else { None }
    };
    if removed.is_some()
        && let Ok(slave) = u32::try_from(number)
    {
        kernel_fs::devpts::reset_slave_metadata(slave);
    }
    drop(removed);
}

/// Queue one processed output byte, applying `OPOST|ONLCR`.
fn queue_output(state: &mut PtyState, byte: u8) -> bool {
    let expand =
        byte == b'\n' && state.termios.c_oflag & OPOST != 0 && state.termios.c_oflag & ONLCR != 0;
    let needed = if expand { 2 } else { 1 };
    if state.to_master.len() + needed > PTY_CAPACITY {
        return false;
    }
    if expand {
        state.to_master.push_back(b'\r');
    }
    state.to_master.push_back(byte);
    true
}

fn echo_byte(state: &mut PtyState, byte: u8) {
    if state.termios.c_lflag & ECHO == 0 {
        return;
    }
    let _ = queue_output(state, byte);
}

fn echo_erase(state: &mut PtyState) {
    if state.termios.c_lflag & ECHO == 0 {
        return;
    }
    if state.termios.c_lflag & ECHOE != 0 {
        let _ = queue_output(state, 0x08);
        let _ = queue_output(state, b' ');
        let _ = queue_output(state, 0x08);
    } else {
        let _ = queue_output(state, 0x08);
    }
}

fn echo_kill(state: &mut PtyState) {
    if state.termios.c_lflag & ECHO != 0 && state.termios.c_lflag & ECHOK != 0 {
        let _ = queue_output(state, b'\n');
    }
}

/// Move the canonical edit buffer to the slave queue, optionally adding `\n`.
fn flush_line(state: &mut PtyState, newline: bool) -> bool {
    let extra = usize::from(newline);
    if state.to_slave.len() + state.pending.len() + extra > PTY_CAPACITY {
        return false;
    }
    while let Some(byte) = state.pending.pop_front() {
        state.to_slave.push_back(byte);
    }
    if newline {
        state.to_slave.push_back(b'\n');
    }
    true
}

fn isig_signal(termios: &Termios, byte: u8) -> Option<u64> {
    if byte == 0 {
        return None;
    }
    if byte == termios.c_cc[VINTR] {
        Some(crate::signals::SIGINT)
    } else if byte == termios.c_cc[VQUIT] {
        Some(crate::signals::SIGQUIT)
    } else if byte == termios.c_cc[VSUSP] {
        Some(crate::signals::SIGTSTP)
    } else {
        None
    }
}

/// Process `data` bytes with the current line discipline.
///
/// Returns the bytes consumed and at most one signal to queue after the state
/// lock is released. A zero count means the input queue is full.
fn process_input(state: &mut PtyState, data: &[u8]) -> (usize, Option<u64>) {
    let canonical = state.termios.c_lflag & ICANON != 0;
    for (index, raw) in data.iter().enumerate() {
        let byte = if state.termios.c_iflag & ICRNL != 0 && *raw == b'\r' {
            b'\n'
        } else {
            *raw
        };
        if state.termios.c_lflag & ISIG != 0
            && let Some(signal) = isig_signal(&state.termios, byte)
        {
            if canonical {
                state.pending.clear();
            }
            return (index + 1, Some(signal));
        }
        if !canonical {
            if state.to_slave.len() >= PTY_CAPACITY {
                return (index, None);
            }
            state.to_slave.push_back(byte);
            echo_byte(state, byte);
            continue;
        }
        let eof = state.termios.c_cc[VEOF];
        if eof != 0 && byte == eof {
            if state.pending.is_empty() {
                state.eof_pending = true;
            } else if !flush_line(state, false) {
                return (index, None);
            }
        } else if byte == b'\n' {
            if !flush_line(state, true) {
                return (index, None);
            }
            echo_byte(state, byte);
        } else if state.termios.c_cc[VERASE] != 0 && byte == state.termios.c_cc[VERASE] {
            if state.pending.pop_back().is_some() {
                echo_erase(state);
            }
        } else if state.termios.c_cc[VKILL] != 0 && byte == state.termios.c_cc[VKILL] {
            state.pending.clear();
            echo_kill(state);
        } else {
            if state.pending.len() >= PTY_CAPACITY {
                return (index, None);
            }
            state.pending.push_back(byte);
            echo_byte(state, byte);
        }
    }
    (data.len(), None)
}

/// Clear the global pair table between host tests.
#[cfg(test)]
pub(crate) fn reset_for_test() {
    let removed: alloc::vec::Vec<Arc<PtyPair>> = {
        let mut table = PTYS.lock();
        table.iter_mut().filter_map(Option::take).collect()
    };
    drop(removed);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_relative_paths_are_classified_for_chrooted_processes() {
        assert_eq!(
            classify_path_in_root("/", "/dev/ptmx"),
            Some(PtyPath::Master)
        );
        assert_eq!(
            classify_path_in_root("/", "/dev/pts/ptmx"),
            Some(PtyPath::Master)
        );
        assert_eq!(
            classify_path_in_root("/mnt", "/mnt/dev/ptmx"),
            Some(PtyPath::Master)
        );
        assert_eq!(
            classify_path_in_root("/mnt", "/mnt/dev/pts/ptmx"),
            Some(PtyPath::Master)
        );
        assert_eq!(
            classify_path_in_root("/mnt", "/mnt/dev/pts/0"),
            Some(PtyPath::Slave(0))
        );
        assert_eq!(
            classify_path_in_root("/mnt", "/mnt/dev/pts/12"),
            Some(PtyPath::Slave(12))
        );
        assert_eq!(dev_path_in_root("/mnt", "/mnt/dev/tty"), Some("/dev/tty"));
        assert_eq!(
            dev_path_in_root("/mnt", "/mnt/dev/ttyS0"),
            Some("/dev/ttyS0")
        );

        assert_eq!(classify_path_in_root("/mnt", "/mntx/dev/ptmx"), None);
        assert_eq!(classify_path_in_root("/mnt", "/mnt"), None);
        assert_eq!(classify_path_in_root("/mnt", "/dev/ptmx"), None);
        assert_eq!(classify_path_in_root("/mnt", "/mnt/dev/pts/x"), None);
        assert_eq!(dev_path_in_root("/mnt", "/dev/tty"), None);
    }

    #[test]
    fn flush_input_drops_queued_bytes_and_pending_edit() {
        let pair = Arc::new(PtyPair::new(0));
        let master = PtyEnd::master(Arc::clone(&pair), OpenFlags::RDWR);
        let slave = PtyEnd::slave(Arc::clone(&pair), OpenFlags::RDWR);

        master.write(b"partial").expect("write partial");
        master.write(b"\nline\n").expect("write line");
        // The newline pushes both the partial edit and the complete line.
        pair.flush_input();

        let mut buffer = [0u8; 16];
        assert_eq!(
            slave.read(&mut buffer),
            Err(KernelError::WouldBlock),
            "input queues must be empty"
        );
        // Closing the master reports EIO after the flush instead of EOF/bytes.
        drop(master);
        assert_eq!(slave.read(&mut buffer), Err(KernelError::Abi(Errno::EIO)));
    }

    #[test]
    fn flush_output_drops_master_output_queue() {
        let pair = Arc::new(PtyPair::new(0));
        let master = PtyEnd::master(Arc::clone(&pair), OpenFlags::RDWR);
        let slave = PtyEnd::slave(Arc::clone(&pair), OpenFlags::RDWR);

        slave.write(b"prompt").expect("write slave");
        pair.flush_output();
        assert_eq!(
            master.read(&mut [0u8; 16]),
            Err(KernelError::WouldBlock),
            "master output queue must be empty"
        );
        slave.write(b"ok").expect("write after flush");
        let mut buffer = [0u8; 8];
        assert_eq!(master.read(&mut buffer), Ok(2));
        assert_eq!(&buffer[..2], b"ok");
    }

    #[test]
    fn controlling_terminal_roundtrip_and_clear() {
        let pair = PtyPair::new(0);
        assert_eq!(pair.sid(), 0);
        pair.set_controlling_terminal(5, 7);
        assert_eq!(pair.pgrp(), 5);
        assert_eq!(pair.sid(), 7);
        pair.clear_controlling_terminal();
        assert_eq!(pair.pgrp(), 0);
        assert_eq!(pair.sid(), 0);
    }
}
