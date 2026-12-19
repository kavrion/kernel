//! POSIX signal subset for the unified interrupt-frame scheduler.
//!
//! Signals 1..=64 are queued in a 64-bit pending mask (signal `n` is bit
//! `n - 1`) and delivered when a process is about to return to ring 3. The
//! kernel models `SIG_DFL`, `SIG_IGN` and a user handler with restorer; the
//! per-process action table lives in [`crate::process`].
//!
//! Delivery builds a small frame on the user stack:
//!
//! ```text
//! sig_rsp + 0     restorer (u64)
//! sig_rsp + 8     saved InterruptFrame, memory order (22 * u64)
//! sig_rsp + 184   FRAME_MAGIC
//! sig_rsp + 192   signal mask to restore in rt_sigreturn
//!                 (200 bytes used, 256 bytes reserved)
//! ```
//!
//! The handler is entered with `rsp = sig_rsp`, so its `ret` pops the restorer
//! and musl's restorer issues `rt_sigreturn` (15) with `rsp = sig_rsp + 8`.
//! [`sigreturn`] then rebuilds the interrupted context from that address.
//!
//! `sig_rsp` is chosen as `((user_rsp - 256) & !15) | 8`: it stays 8 mod 16
//! like a function entry, and leaves a gap below the interrupted stack.
//!
//! `SA_ONSTACK` switches the frame to a configured alternate stack, and
//! `SA_SIGINFO` handlers receive minimal Linux `siginfo_t`/`ucontext_t`
//! structures carrying the interrupted general-purpose context (no FP state).
//! Synchronous ring-3 exceptions (#PF, #GP, #UD, #BP, ...) are mapped to the
//! matching POSIX signal by the process exception hook.
//!
//! Limitations: the saved signal mask is restored but the handler's `sa_mask`
//! is not applied, and `ucontext_t` omits the floating-point state.

use core::sync::atomic::{AtomicBool, Ordering};

use kernel_core::arch::x86_64::exceptions::InterruptFrame;
use kernel_core::arch::x86_64::gdt::{USER_CODE_SELECTOR, USER_DATA_SELECTOR};
use kernel_core::arch::x86_64::syscall::{USER_BASE, USER_LIMIT, read_frame, write_frame};
use kernel_core::mem::Frame;
use kernel_core::user_space::{USER_HIGH_BASE, USER_HIGH_LIMIT};

/// Number of modelled signals (1..=64).
pub const SIGNAL_COUNT: usize = 64;
/// Linux x86_64 `SIGHUP`.
pub const SIGHUP: u64 = kernel_abi::signal::SIGHUP as u64;
/// Linux x86_64 `SIGINT` (`Ctrl-C`).
pub const SIGINT: u64 = kernel_abi::signal::SIGINT as u64;
/// Linux x86_64 `SIGQUIT` (`Ctrl-\`).
pub const SIGQUIT: u64 = kernel_abi::signal::SIGQUIT as u64;
/// Linux x86_64 `SIGILL`.
pub const SIGILL: u64 = kernel_abi::signal::SIGILL as u64;
/// Linux x86_64 `SIGTRAP`.
pub const SIGTRAP: u64 = kernel_abi::signal::SIGTRAP as u64;
/// Linux x86_64 `SIGABRT`.
pub const SIGABRT: u64 = kernel_abi::signal::SIGABRT as u64;
/// Linux x86_64 `SIGBUS`.
pub const SIGBUS: u64 = kernel_abi::signal::SIGBUS as u64;
/// Linux x86_64 `SIGFPE`.
pub const SIGFPE: u64 = kernel_abi::signal::SIGFPE as u64;
/// Linux x86_64 `SIGKILL`; it can neither be blocked nor handled.
pub const SIGKILL: u64 = kernel_abi::signal::SIGKILL as u64;
/// Linux x86_64 `SIGUSR1`.
pub const SIGUSR1: u64 = kernel_abi::signal::SIGUSR1 as u64;
/// Linux x86_64 `SIGUSR2`.
pub const SIGUSR2: u64 = kernel_abi::signal::SIGUSR2 as u64;
/// Linux x86_64 `SIGSEGV`.
pub const SIGSEGV: u64 = kernel_abi::signal::SIGSEGV as u64;
/// Linux x86_64 `SIGPIPE`.
pub const SIGPIPE: u64 = kernel_abi::signal::SIGPIPE as u64;
/// Linux x86_64 `SIGTERM`.
pub const SIGTERM: u64 = kernel_abi::signal::SIGTERM as u64;
/// Linux x86_64 `SIGCHLD`.
pub const SIGCHLD: u64 = kernel_abi::signal::SIGCHLD as u64;
/// Linux x86_64 `SIGCONT`.
pub const SIGCONT: u64 = kernel_abi::signal::SIGCONT as u64;
/// Linux x86_64 `SIGSTOP`; parks the thread group until `SIGCONT`.
pub const SIGSTOP: u64 = kernel_abi::signal::SIGSTOP as u64;
/// Linux x86_64 `SIGTSTP`; parks the thread group until `SIGCONT`.
pub const SIGTSTP: u64 = kernel_abi::signal::SIGTSTP as u64;
/// Linux x86_64 `SIGTTIN`; background read stop signal.
pub const SIGTTIN: u64 = kernel_abi::signal::SIGTTIN as u64;
/// Linux x86_64 `SIGTTOU`; background write stop signal with `TOSTOP`.
pub const SIGTTOU: u64 = kernel_abi::signal::SIGTTOU as u64;
/// Linux x86_64 `SIGURG`.
pub const SIGURG: u64 = kernel_abi::signal::SIGURG as u64;
/// Linux x86_64 `SIGXCPU`.
pub const SIGXCPU: u64 = kernel_abi::signal::SIGXCPU as u64;
/// Linux x86_64 `SIGXFSZ`.
pub const SIGXFSZ: u64 = kernel_abi::signal::SIGXFSZ as u64;
/// Linux x86_64 `SIGWINCH`.
pub const SIGWINCH: u64 = kernel_abi::signal::SIGWINCH as u64;
/// Linux x86_64 `SIGSYS`.
pub const SIGSYS: u64 = kernel_abi::signal::SIGSYS as u64;
/// Mask bit of `SIGCHLD` in the 64-bit signal set.
pub const SIGCHLD_BIT: u64 = 1 << 16;
/// Mask bit of `SIGKILL`; it can never stay blocked.
pub const SIGKILL_BIT: u64 = 1 << 8;
/// Mask bit of `SIGSTOP`; it can never stay blocked.
pub const SIGSTOP_BIT: u64 = 1 << 18;
/// Magic stored between the saved frame and the restored mask.
pub const FRAME_MAGIC: u64 = 0x0053_4947_4348_4c44;
/// Default action.
pub const SIG_DFL: u64 = 0;
/// Ignore action.
pub const SIG_IGN: u64 = 1;

/// Disposition of a signal after combining the action with the default table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition {
    /// Drop the signal.
    Ignore,
    /// Run a user handler at `action.handler`.
    Handler,
    /// Kill the process; `core` adds `WCOREDUMP` bit `0x80` to the wait status.
    Terminate { core: bool },
    /// Park the thread group until `SIGCONT`; `SIGKILL` still terminates it.
    Stop,
}

/// Bit of `signal` in the 64-bit pending/blocked mask.
///
/// The caller must pass a signal in `1..=64`.
pub const fn signal_bit(signal: u64) -> u64 {
    1u64 << (signal - 1)
}

/// Whether `signal` is one of the modelled Linux signals.
pub const fn valid_signal(signal: u64) -> bool {
    signal >= 1 && signal <= SIGNAL_COUNT as u64
}

/// Lowest signal present in `mask`, if any.
pub fn lowest_signal(mask: u64) -> Option<u64> {
    (mask != 0).then(|| u64::from(mask.trailing_zeros()) + 1)
}

/// Default disposition of `signal`.
///
/// Terminating signals: `SIGHUP`, `SIGINT`, `SIGQUIT`, `SIGILL`, `SIGTRAP`,
/// `SIGABRT`, `SIGBUS`, `SIGFPE`, `SIGKILL`, `SIGSEGV`, `SIGPIPE`, `SIGTERM`,
/// `SIGXCPU`, `SIGXFSZ`, `SIGSYS` and the real-time range. `SIGQUIT`,
/// `SIGILL`, `SIGTRAP`, `SIGABRT`, `SIGBUS`, `SIGFPE`, `SIGSEGV`, `SIGXCPU`,
/// `SIGXFSZ` and `SIGSYS` dump core.
///
/// Ignored: `SIGCHLD`, `SIGCONT`, `SIGWINCH` and `SIGURG`. The stop family
/// (`SIGSTOP`, `SIGTSTP`, `SIGTTIN`, `SIGTTOU`) parks the thread group until
/// `SIGCONT` or `SIGKILL`.
pub fn default_disposition(signal: u64) -> Disposition {
    match signal {
        SIGQUIT | SIGILL | SIGTRAP | SIGABRT | SIGBUS | SIGFPE | SIGSEGV | SIGXCPU | SIGXFSZ
        | SIGSYS => Disposition::Terminate { core: true },
        SIGSTOP | SIGTSTP | SIGTTIN | SIGTTOU => Disposition::Stop,
        SIGCHLD | SIGCONT | SIGWINCH | SIGURG => Disposition::Ignore,
        _ => Disposition::Terminate { core: false },
    }
}

/// Effective disposition of `signal` for `action`.
///
/// `SIGKILL` always terminates even if a forged action table says otherwise.
pub fn disposition(action: SigAction, signal: u64) -> Disposition {
    if signal == SIGKILL {
        return Disposition::Terminate { core: false };
    }
    if signal == SIGSTOP {
        return Disposition::Stop;
    }
    if action.handler == SIG_IGN {
        Disposition::Ignore
    } else if action.handler > SIG_IGN {
        Disposition::Handler
    } else {
        default_disposition(signal)
    }
}

/// Remove `SIGKILL` and `SIGSTOP` from a blocked mask.
pub const fn sanitize_blocked(mask: u64) -> u64 {
    mask & !(SIGKILL_BIT | SIGSTOP_BIT)
}

/// POSIX wait status for a stopped child.
pub const fn stop_exit_status(signal: u64) -> i32 {
    ((signal & 0xff) as i32) << 8 | 0x7f
}

/// POSIX wait status for a continued child (`WIFCONTINUED`).
pub const fn continued_status() -> i32 {
    0xffff
}

/// POSIX wait status for a process killed by `signal`.
pub const fn signal_exit_status(signal: u64, core: bool) -> i32 {
    let status = (signal & 0x7f) as i32;
    if core { status | 0x80 } else { status }
}

/// POSIX wait status for a normal `exit(code)`.
pub const fn exit_status_from_code(code: i32) -> i32 {
    (code & 0xff) << 8
}

/// Bytes used by one 200-byte restorer/saved-context frame on the user stack.
pub const SIGNAL_FRAME_LEN: usize = 200;
/// Offset of the optional SA_SIGINFO `siginfo_t` after the saved frame.
const SIGINFO_OFFSET: usize = SIGNAL_FRAME_LEN;
/// Linux `siginfo_t` size on x86_64.
const SIGINFO_LEN: usize = 128;
/// Offset of the optional SA_SIGINFO `ucontext_t` after `siginfo_t`.
const UCONTEXT_OFFSET: usize = SIGINFO_OFFSET + SIGINFO_LEN;
/// Bytes of `ucontext_t` up to and including `uc_sigmask` (kernel layout).
const UCONTEXT_LEN: usize = 304;
/// Total bytes reserved for one delivered signal frame.
const SIGNAL_FRAME_TOTAL: usize = UCONTEXT_OFFSET + UCONTEXT_LEN;
/// Bytes reserved below the interrupted user stack pointer for the frame.
pub const SIGNAL_FRAME_RESERVE: usize = 1024;

/// Distance kept between the signal frame and the interrupted `rsp`.
const SIGFRAME_GAP: u64 = SIGNAL_FRAME_RESERVE as u64;
/// Number of `u64` words in one [`InterruptFrame`].
const FRAME_WORDS: usize = 22;
/// Offset of the saved [`InterruptFrame`] inside the signal frame.
const FRAME_OFFSET: usize = 8;
/// Offset of [`FRAME_MAGIC`] inside the signal frame.
const MAGIC_OFFSET: usize = FRAME_OFFSET + FRAME_WORDS * 8;
/// Offset of the restored signal mask inside the signal frame.
const MASK_OFFSET: usize = MAGIC_OFFSET + 8;
/// Offset of [`FRAME_MAGIC`] at `rt_sigreturn` time.
const SIGRETURN_MAGIC_OFFSET: usize = FRAME_WORDS * 8;
/// Offset of the restored mask at `rt_sigreturn` time.
const SIGRETURN_MASK_OFFSET: usize = SIGRETURN_MAGIC_OFFSET + 8;
/// Bytes read by `rt_sigreturn` (saved frame, magic and mask).
const SIGRETURN_LEN: usize = SIGRETURN_MASK_OFFSET + 8;
/// Initial user `RFLAGS`: bit 1 plus IF.
const HANDLER_RFLAGS: u64 = 0x202;
/// `RFLAGS` bits a ring-3 return must not set: IOPL, NT and VM.
const FORBIDDEN_RFLAGS: u64 = 0x3000 | 0x4000 | 0x2_0000;

static MISSING_RESTORER_LOGGED: AtomicBool = AtomicBool::new(false);

/// Kernel view of `struct sigaction` on x86_64.
///
/// `handler`, `flags`, `restorer` and `mask` map to offsets 0, 8, 16 and 24.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SigAction {
    pub handler: u64,
    pub flags: u64,
    pub restorer: u64,
    pub mask: u64,
}

impl SigAction {
    /// `SIG_DFL` with no flags, restorer or mask.
    pub const DEFAULT: Self = Self {
        handler: SIG_DFL,
        flags: 0,
        restorer: 0,
        mask: 0,
    };
}

/// Split an [`InterruptFrame`] into the 22 words of its memory layout.
pub fn frame_to_words(frame: &InterruptFrame) -> [u64; FRAME_WORDS] {
    [
        frame.r15,
        frame.r14,
        frame.r13,
        frame.r12,
        frame.r11,
        frame.r10,
        frame.r9,
        frame.r8,
        frame.rbp,
        frame.rdi,
        frame.rsi,
        frame.rdx,
        frame.rcx,
        frame.rbx,
        frame.rax,
        frame.vector,
        frame.error_code,
        frame.rip,
        frame.cs,
        frame.rflags,
        frame.rsp,
        frame.ss,
    ]
}

/// Rebuild an [`InterruptFrame`] from its 22 memory-layout words.
pub fn frame_from_words(words: &[u64; FRAME_WORDS]) -> InterruptFrame {
    InterruptFrame {
        r15: words[0],
        r14: words[1],
        r13: words[2],
        r12: words[3],
        r11: words[4],
        r10: words[5],
        r9: words[6],
        r8: words[7],
        rbp: words[8],
        rdi: words[9],
        rsi: words[10],
        rdx: words[11],
        rcx: words[12],
        rbx: words[13],
        rax: words[14],
        vector: words[15],
        error_code: words[16],
        rip: words[17],
        cs: words[18],
        rflags: words[19],
        rsp: words[20],
        ss: words[21],
    }
}

/// Deliver `signal` into the saved frame `frame`.
///
/// Returns `false` and leaves the frame untouched when `signal` is not in
/// `1..=64`, when the action is `SIG_DFL`/`SIG_IGN`, when the handler has no
/// restorer, when `blocked` contains the signal bit, when the frame pointer is
/// null, or when the user stack range is not usable. `restore_mask` is stored
/// in the signal frame and becomes the process mask until `rt_sigreturn`.
/// `altstack` is the configured `(base, size)` pair; `SA_ONSTACK` uses it when
/// usable and not already active. `SA_SIGINFO` appends `siginfo_t` and
/// `ucontext_t` and passes their addresses in `rsi`/`rdx`.
pub fn deliver(
    frame: *mut InterruptFrame,
    root: Frame,
    signal: u64,
    action: SigAction,
    blocked: u64,
    restore_mask: u64,
    altstack: Option<(u64, u64)>,
) -> bool {
    if !valid_signal(signal) || action.handler <= SIG_IGN {
        return false;
    }
    if action.restorer == 0 {
        log_missing_restorer();
        return false;
    }
    if blocked & signal_bit(signal) != 0 {
        return false;
    }
    let Some(saved) = read_frame(frame) else {
        return false;
    };
    // SA_ONSTACK: when an alternate stack is configured and the interrupted
    // context is not already running on it, place the signal frame (and the
    // handler's stack) at the top of that stack. Runtimes such as Go require
    // their signal handlers to run on the alternate gsignal stack.
    let altstack = altstack.filter(|(sp, size)| *size >= 2048 && sp.checked_add(*size).is_some());
    let on_altstack = altstack.is_some_and(|(sp, size)| {
        saved.user_rsp() >= sp && saved.user_rsp() < sp.saturating_add(size)
    });
    let altstack_rsp = (action.flags & u64::from(kernel_abi::signal::action::SA_ONSTACK) != 0
        && !on_altstack)
        .then(|| {
            let (sp, size) = altstack?;
            let rsp = signal_stack_pointer(sp.checked_add(size)?)?;
            (rsp >= sp).then_some(rsp)
        })
        .flatten();
    // SA_ONSTACK with no usable alternate stack falls back to the current
    // user stack, matching Linux; failing delivery would drop the signal.
    let sig_rsp = if let Some(rsp) = altstack_rsp {
        rsp
    } else {
        let Some(rsp) = signal_stack_pointer(saved.user_rsp()) else {
            return false;
        };
        rsp
    };
    let siginfo = action.flags & u64::from(kernel_abi::signal::action::SA_SIGINFO) != 0;
    let frame_bytes = if siginfo {
        SIGNAL_FRAME_TOTAL
    } else {
        SIGNAL_FRAME_LEN
    };
    let Some(buffer) = crate::syscall::user_slice_mut_for(root, sig_rsp, frame_bytes) else {
        return false;
    };

    let mut words = [0u64; FRAME_WORDS + 3];
    words[0] = action.restorer;
    words[1..1 + FRAME_WORDS].copy_from_slice(&frame_to_words(&saved));
    words[1 + FRAME_WORDS] = FRAME_MAGIC;
    words[2 + FRAME_WORDS] = restore_mask;
    for (index, word) in words.iter().enumerate() {
        let offset = index * 8;
        buffer[offset..offset + 8].copy_from_slice(&word.to_le_bytes());
    }
    if siginfo {
        write_siginfo(
            &mut buffer[SIGINFO_OFFSET..SIGINFO_OFFSET + SIGINFO_LEN],
            &saved,
            signal,
        );
        write_ucontext(
            &mut buffer[UCONTEXT_OFFSET..UCONTEXT_OFFSET + UCONTEXT_LEN],
            &saved,
            restore_mask,
        );
    }

    write_frame(frame, &handler_frame(action, signal, sig_rsp, siginfo))
}

/// Build the ring-3 handler context for one delivered signal.
///
/// The handler starts at `action.handler` with `rsp = sig_rsp`, the user
/// selectors, `IF` set, `rdi = signal` and every other register zeroed. Its
/// `ret` returns to the restorer stored at `sig_rsp`.
fn handler_frame(action: SigAction, signal: u64, sig_rsp: u64, siginfo: bool) -> InterruptFrame {
    let siginfo_addr = if siginfo {
        sig_rsp.wrapping_add(SIGINFO_OFFSET as u64)
    } else {
        0
    };
    let ucontext_addr = if siginfo {
        sig_rsp.wrapping_add(UCONTEXT_OFFSET as u64)
    } else {
        0
    };
    InterruptFrame {
        r15: 0,
        r14: 0,
        r13: 0,
        r12: 0,
        r11: 0,
        r10: 0,
        r9: 0,
        r8: 0,
        rbp: 0,
        rdi: signal,
        rsi: siginfo_addr,
        rdx: ucontext_addr,
        rcx: 0,
        rbx: 0,
        rax: 0,
        vector: 0,
        error_code: 0,
        rip: action.handler,
        cs: USER_CODE_SELECTOR as u64,
        rflags: HANDLER_RFLAGS,
        rsp: sig_rsp,
        ss: USER_DATA_SELECTOR as u64,
    }
}

/// Write a minimal Linux x86_64 `siginfo_t` for `signal`.
fn write_siginfo(buffer: &mut [u8], saved: &InterruptFrame, signal: u64) {
    buffer.fill(0);
    let put32 = |buf: &mut [u8], off: usize, value: u32| {
        buf[off..off + 4].copy_from_slice(&value.to_le_bytes());
    };
    put32(buffer, 0, signal as u32);
    put32(buffer, 4, 0);
    // Synchronous exceptions (vectors below the timer) carry SI_KERNEL so
    // runtimes distinguish them from user-sent signals (SI_USER).
    let code = if saved.vector < 32 && saved.vector != 0 {
        0x80
    } else {
        0
    };
    put32(buffer, 8, code);
}

/// Write the Linux x86_64 `ucontext_t` prefix Go and libc signal handlers read.
///
/// Offsets follow the kernel `asm/ucontext.h` layout: registers at
/// `uc_mcontext` (offset 40) in `sigcontext_64` order, then the signal mask.
fn write_ucontext(buffer: &mut [u8], saved: &InterruptFrame, mask: u64) {
    buffer.fill(0);
    let put = |buf: &mut [u8], off: usize, value: u64| {
        buf[off..off + 8].copy_from_slice(&value.to_le_bytes());
    };
    // uc_flags/uc_link/uc_stack: stack_t starts at 16, mcontext at 40.
    let context = 40usize;
    put(buffer, context, saved.r8);
    put(buffer, context + 8, saved.r9);
    put(buffer, context + 16, saved.r10);
    put(buffer, context + 24, saved.r11);
    put(buffer, context + 32, saved.r12);
    put(buffer, context + 40, saved.r13);
    put(buffer, context + 48, saved.r14);
    put(buffer, context + 56, saved.r15);
    put(buffer, context + 64, saved.rdi);
    put(buffer, context + 72, saved.rsi);
    put(buffer, context + 80, saved.rbp);
    put(buffer, context + 88, saved.rbx);
    put(buffer, context + 96, saved.rdx);
    put(buffer, context + 104, saved.rax);
    put(buffer, context + 112, saved.rcx);
    put(buffer, context + 120, saved.rsp);
    put(buffer, context + 128, saved.rip);
    put(buffer, context + 136, saved.rflags);
    // cs/gs/fs/ss are 16-bit fields at offset 144..152.
    buffer[context + 144..context + 146].copy_from_slice(&(saved.cs as u16).to_le_bytes());
    buffer[context + 146..context + 148].copy_from_slice(&0u16.to_le_bytes());
    buffer[context + 148..context + 150].copy_from_slice(&0u16.to_le_bytes());
    buffer[context + 150..context + 152].copy_from_slice(&(saved.ss as u16).to_le_bytes());
    put(buffer, context + 152, saved.error_code);
    put(buffer, context + 160, saved.vector);
    put(buffer, context + 168, 0);
    put(buffer, context + 176, 0);
    put(buffer, context + 184, 0); // fpstate
    // uc_sigmask follows the 256-byte sigcontext at offset 296.
    put(buffer, 296, mask);
}

/// Restore the interrupted context from the signal frame the handler returned
/// to.
///
/// Returns the saved `rax` (the result of the interrupted syscall) and the
/// signal mask to restore, or `None` when the current frame is missing, the
/// user stack is out of range, the magic does not match or the saved context is
/// not a canonical ring-3 frame (see [`valid_saved_context`]).
pub fn sigreturn(frame: *mut InterruptFrame) -> Option<(i64, u64)> {
    let current = read_frame(frame)?;
    let user_rsp = current.user_rsp();
    let end = user_rsp.checked_add(SIGRETURN_LEN as u64)?;
    let low = (USER_BASE..=USER_LIMIT).contains(&user_rsp) && end <= USER_LIMIT;
    let high = (USER_HIGH_BASE..=USER_HIGH_LIMIT).contains(&user_rsp) && end <= USER_HIGH_LIMIT;
    if !low && !high {
        return None;
    }
    let buffer = crate::syscall::user_slice(user_rsp, SIGRETURN_LEN)?;

    let mut words = [0u64; FRAME_WORDS + 2];
    for (index, word) in words.iter_mut().enumerate() {
        let offset = index * 8;
        let mut raw = [0u8; 8];
        raw.copy_from_slice(&buffer[offset..offset + 8]);
        *word = u64::from_le_bytes(raw);
    }
    if words[SIGRETURN_MAGIC_OFFSET / 8] != FRAME_MAGIC {
        return None;
    }

    let mut saved_words = [0u64; FRAME_WORDS];
    saved_words.copy_from_slice(&words[..FRAME_WORDS]);
    let saved = frame_from_words(&saved_words);
    // The frame is on the user stack and can be forged. With the unified
    // `iretq` return path the selectors are restored from it, so a malicious
    // `cs`/`ss` could otherwise return to ring 0. Only accept a canonical
    // ring-3 context inside the user window.
    if !valid_saved_context(&saved) {
        return None;
    }
    let mask = words[SIGRETURN_MASK_OFFSET / 8];
    if !write_frame(frame, &saved) {
        return None;
    }
    Some((saved.rax as i64, mask))
}

/// Whether `frame` is a ring-3 context whose RIP/RSP live in the user window.
///
/// This is the scheduler's task-switch guard: `target.user` is copied onto the
/// live interrupt frame and restored with `iretq`, so the selectors must be
/// ring 3 and the window must be the kernel-owned one. The stronger
/// [`valid_saved_context`] check still applies to user-forged signal frames.
pub(crate) fn valid_user_context(frame: &InterruptFrame) -> bool {
    let user_address = |address: u64| {
        (USER_BASE..USER_LIMIT).contains(&address)
            || (USER_HIGH_BASE..USER_HIGH_LIMIT).contains(&address)
    };
    frame.cs & 3 == 3 && frame.ss & 3 == 3 && user_address(frame.rip) && user_address(frame.rsp)
}

/// Whether `frame` is a safe ring-3 context restored by `rt_sigreturn`.
///
/// Requires the exact user selectors, RIP/RSP inside the low or high user
/// window, the reserved RFLAGS bit set and no IOPL/NT/VM bits. This is the
/// guard that keeps a forged signal frame from returning to ring 0 through
/// `iretq`.
fn valid_saved_context(frame: &InterruptFrame) -> bool {
    frame.cs == USER_CODE_SELECTOR as u64
        && frame.ss == USER_DATA_SELECTOR as u64
        && valid_user_context(frame)
        && frame.rflags & 0x2 != 0
        && frame.rflags & FORBIDDEN_RFLAGS == 0
}

/// Compute the 8-mod-16 signal stack pointer for `user_rsp`.
fn signal_stack_pointer(user_rsp: u64) -> Option<u64> {
    let low = (USER_BASE..=USER_LIMIT).contains(&user_rsp);
    let high = (USER_HIGH_BASE..=USER_HIGH_LIMIT).contains(&user_rsp);
    if !low && !high {
        return None;
    }
    let below = user_rsp.checked_sub(SIGFRAME_GAP)?;
    let sig_rsp = (below & !15) | 8;
    let end = sig_rsp.checked_add(SIGNAL_FRAME_LEN as u64)?;
    let floor = if high { USER_HIGH_BASE } else { USER_BASE };
    if sig_rsp < floor || end > user_rsp {
        return None;
    }
    Some(sig_rsp)
}

/// Report a missing musl restorer exactly once.
fn log_missing_restorer() {
    if !MISSING_RESTORER_LOGGED.swap(true, Ordering::Relaxed) {
        #[cfg(all(target_arch = "x86_64", not(test)))]
        {
            use kernel_core::console::Console;

            crate::console::EARLY_CONSOLE.write(b"kernel: signal no restorer\n");
        }
    }
}

// Compile-time layout guarantees for the user-visible frame words.
const _: () = assert!(FRAME_WORDS == 22);
const _: () = assert!(MAGIC_OFFSET == 184);
const _: () = assert!(MASK_OFFSET == 192);
const _: () = assert!(SIGNAL_FRAME_LEN == 200);
const _: () = assert!(SIGNAL_FRAME_RESERVE == 1024);
const _: () = assert!(SIGRETURN_MAGIC_OFFSET == 176);
const _: () = assert!(SIGRETURN_MASK_OFFSET == 184);

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::size_of;

    #[test]
    fn sigaction_layout_matches_the_kernel_abi() {
        assert_eq!(size_of::<SigAction>(), 32);
        let default = SigAction::default();
        assert_eq!(default.handler, SIG_DFL);
        assert_eq!(default.flags, 0);
        assert_eq!(default.restorer, 0);
        assert_eq!(default.mask, 0);
        assert_eq!(SIG_IGN, 1);
    }

    fn zeroed_frame() -> InterruptFrame {
        InterruptFrame::zeroed()
    }

    #[test]
    fn frame_words_follow_the_memory_layout() {
        let frame = InterruptFrame {
            r15: 0,
            r14: 1,
            r13: 2,
            r12: 3,
            r11: 4,
            r10: 5,
            r9: 6,
            r8: 7,
            rbp: 8,
            rdi: 9,
            rsi: 10,
            rdx: 11,
            rcx: 12,
            rbx: 13,
            rax: 14,
            vector: 15,
            error_code: 16,
            rip: 17,
            cs: 18,
            rflags: 19,
            rsp: 20,
            ss: 21,
        };
        let words = frame_to_words(&frame);
        assert_eq!(
            words,
            [
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21,
            ]
        );
        assert_eq!(frame_from_words(&words), frame);
    }

    #[test]
    fn siginfo_and_ucontext_follow_the_linux_x86_64_layout() {
        let mut saved = zeroed_frame();
        saved.r8 = 0x1111;
        saved.r15 = 0x2222;
        saved.rdi = 0x3333;
        saved.rsp = 0x4444;
        saved.rip = 0x5555;
        saved.rflags = 0x202;
        saved.cs = 0x33;
        saved.ss = 0x2b;
        saved.vector = 14;
        saved.error_code = 4;
        let mut info = [0u8; SIGINFO_LEN];
        write_siginfo(&mut info, &saved, SIGSEGV);
        assert_eq!(u32::from_le_bytes(info[0..4].try_into().unwrap()), 11);
        assert_eq!(u32::from_le_bytes(info[8..12].try_into().unwrap()), 0x80);
        let mut uc = [0u8; UCONTEXT_LEN];
        write_ucontext(&mut uc, &saved, 0x1_0000_0000);
        let get = |off: usize| u64::from_le_bytes(uc[off..off + 8].try_into().unwrap());
        assert_eq!(get(40), 0x1111);
        assert_eq!(get(40 + 56), 0x2222);
        assert_eq!(get(40 + 64), 0x3333);
        assert_eq!(get(40 + 120), 0x4444);
        assert_eq!(get(40 + 128), 0x5555);
        assert_eq!(get(40 + 152), 4);
        assert_eq!(get(40 + 160), 14);
        assert_eq!(get(296), 0x1_0000_0000);
        assert_eq!(
            u16::from_le_bytes(uc[40 + 144..40 + 146].try_into().unwrap()),
            0x33
        );
        assert_eq!(
            u16::from_le_bytes(uc[40 + 150..40 + 152].try_into().unwrap()),
            0x2b
        );
    }

    #[test]
    fn signal_frame_layout_is_22_words_plus_restorer_magic_and_mask() {
        assert_eq!(FRAME_WORDS, 22);
        assert_eq!(FRAME_OFFSET, 8);
        assert_eq!(MAGIC_OFFSET, 8 + 22 * 8);
        assert_eq!(MASK_OFFSET, 200 - 8);
        assert_eq!(SIGNAL_FRAME_LEN, 200);
        assert_eq!(SIGNAL_FRAME_RESERVE, 1024);
        assert_eq!(SIGRETURN_MAGIC_OFFSET, 176);
        assert_eq!(SIGRETURN_MASK_OFFSET, 184);
        assert_eq!(SIGRETURN_LEN, 192);
    }

    #[test]
    fn handler_frame_starts_the_signal_handler_in_ring_three() {
        let action = SigAction {
            handler: 0x0040_1000,
            flags: 0,
            restorer: 0x0040_2000,
            mask: 0,
        };
        let sig_rsp = 0x007f_f008;
        let frame = handler_frame(action, SIGCHLD, sig_rsp, false);

        assert_eq!(frame.rip, action.handler);
        assert_eq!(frame.rsp, sig_rsp);
        assert_eq!(frame.cs, USER_CODE_SELECTOR as u64);
        assert_eq!(frame.ss, USER_DATA_SELECTOR as u64);
        assert_eq!(frame.rflags, 0x202);
        assert_eq!(frame.rdi, SIGCHLD);
        assert_eq!(frame.rax, 0);
        assert!(frame.is_user());
        assert_eq!(frame.vector, 0);
        assert_eq!(frame.error_code, 0);
        assert_eq!(frame.rcx, 0);
        assert_eq!(frame.r11, 0);
        assert_eq!(frame.r15, 0);
        assert_eq!(frame.rbp, 0);
        assert_eq!(frame.rsi, 0);
        assert_eq!(frame.rdx, 0);
        assert_eq!(frame.rbx, 0);
        assert_eq!(frame.r8, 0);
        assert_eq!(frame.r9, 0);
        assert_eq!(frame.r10, 0);
        assert_eq!(frame.r12, 0);
        assert_eq!(frame.r13, 0);
        assert_eq!(frame.r14, 0);

        // The handler argument is the delivered signal, not a constant.
        assert_eq!(handler_frame(action, SIGTERM, sig_rsp, false).rdi, SIGTERM);
        assert_eq!(handler_frame(action, 64, sig_rsp, false).rdi, 64);
    }

    #[test]
    fn deliver_rejects_default_ignore_missing_restorer_and_blocked() {
        let mut frame = zeroed_frame();
        frame.rsp = USER_LIMIT - 1024;

        let usable = SigAction {
            handler: 0x0040_1000,
            flags: 0,
            restorer: 0x0040_2000,
            mask: 0,
        };
        assert!(!deliver(
            core::ptr::null_mut(),
            Frame::default(),
            SIGCHLD,
            usable,
            0,
            0,
            None
        ));
        assert!(!deliver(
            &mut frame,
            Frame::default(),
            SIGCHLD,
            SigAction {
                handler: SIG_DFL,
                ..usable
            },
            0,
            0,
            None
        ));
        assert!(!deliver(
            &mut frame,
            Frame::default(),
            SIGCHLD,
            SigAction {
                handler: SIG_IGN,
                ..usable
            },
            0,
            0,
            None
        ));
        assert!(!deliver(
            &mut frame,
            Frame::default(),
            SIGCHLD,
            SigAction {
                restorer: 0,
                ..usable
            },
            0,
            0,
            None
        ));
        assert!(!deliver(
            &mut frame,
            Frame::default(),
            SIGCHLD,
            usable,
            SIGCHLD_BIT,
            0,
            None
        ));
        assert!(!deliver(
            &mut frame,
            Frame::default(),
            SIGTERM,
            usable,
            signal_bit(SIGTERM),
            0,
            None
        ));
        // Out-of-range signals are rejected before touching the frame.
        assert!(!deliver(
            &mut frame,
            Frame::default(),
            0,
            usable,
            0,
            0,
            None
        ));
        assert!(!deliver(
            &mut frame,
            Frame::default(),
            65,
            usable,
            0,
            0,
            None
        ));
    }

    #[test]
    fn default_dispositions_match_the_documented_subset() {
        for signal in [
            SIGHUP, SIGINT, SIGQUIT, SIGILL, SIGABRT, SIGFPE, SIGKILL, SIGSEGV, SIGPIPE, SIGTERM,
        ] {
            assert!(matches!(
                default_disposition(signal),
                Disposition::Terminate { .. }
            ));
        }
        for signal in [SIGCHLD, SIGCONT, SIGWINCH, SIGURG] {
            assert_eq!(default_disposition(signal), Disposition::Ignore);
        }
        for signal in [SIGSTOP, SIGTSTP, SIGTTIN, SIGTTOU] {
            assert_eq!(default_disposition(signal), Disposition::Stop);
        }
        assert_eq!(
            default_disposition(SIGQUIT),
            Disposition::Terminate { core: true }
        );
        assert_eq!(
            default_disposition(SIGSEGV),
            Disposition::Terminate { core: true }
        );
        assert_eq!(
            default_disposition(SIGTERM),
            Disposition::Terminate { core: false }
        );

        let handler = SigAction {
            handler: 0x0040_1000,
            restorer: 0x0040_2000,
            ..SigAction::default()
        };
        assert_eq!(disposition(handler, SIGINT), Disposition::Handler);
        assert_eq!(
            disposition(
                SigAction {
                    handler: SIG_IGN,
                    ..handler
                },
                SIGINT
            ),
            Disposition::Ignore
        );
        assert_eq!(
            disposition(SigAction::default(), SIGWINCH),
            Disposition::Ignore
        );
        // SIGKILL wins even against a forged handler entry and SIGSTOP
        // cannot be caught or ignored.
        assert_eq!(
            disposition(handler, SIGKILL),
            Disposition::Terminate { core: false }
        );
        assert_eq!(disposition(handler, SIGSTOP), Disposition::Stop);
        assert_eq!(
            disposition(
                SigAction {
                    handler: SIG_IGN,
                    ..handler
                },
                SIGSTOP
            ),
            Disposition::Stop
        );
    }

    #[test]
    fn signal_bits_and_wait_status_follow_the_linux_encoding() {
        assert_eq!(signal_bit(SIGINT), 1 << 1);
        assert_eq!(signal_bit(SIGCHLD), SIGCHLD_BIT);
        assert_eq!(signal_bit(SIGKILL), SIGKILL_BIT);
        assert_eq!(signal_bit(64), 1 << 63);
        assert_eq!(lowest_signal(0), None);
        assert_eq!(lowest_signal(SIGCHLD_BIT), Some(SIGCHLD));
        assert_eq!(lowest_signal((1 << 5) | (1 << 9)), Some(6));

        assert_eq!(sanitize_blocked(u64::MAX), !(SIGKILL_BIT | SIGSTOP_BIT));
        assert_eq!(sanitize_blocked(SIGKILL_BIT | SIGSTOP_BIT | 0x2), 0x2);

        assert_eq!(exit_status_from_code(0), 0);
        assert_eq!(exit_status_from_code(7), 7 << 8);
        assert_eq!(exit_status_from_code(-1), 0xff << 8);
        assert_eq!(signal_exit_status(SIGTERM, false), 15);
        assert_eq!(signal_exit_status(SIGKILL, false), 9);
        assert_eq!(signal_exit_status(SIGSEGV, true), 11 | 0x80);
        assert_eq!(signal_exit_status(SIGQUIT, true), 3 | 0x80);
        assert_eq!(stop_exit_status(SIGTSTP), (SIGTSTP as i32) << 8 | 0x7f);
        assert_eq!(continued_status(), 0xffff);
    }

    #[test]
    fn signal_stack_pointer_keeps_the_documented_shape() {
        let rsp = USER_LIMIT - 0x100;
        let sig_rsp = signal_stack_pointer(rsp).expect("stack range");
        assert_eq!(sig_rsp % 16, 8);
        assert_eq!(sig_rsp, ((rsp - SIGNAL_FRAME_RESERVE as u64) & !15) | 8);
        assert!(sig_rsp + SIGNAL_FRAME_LEN as u64 <= rsp);
        assert!(rsp - sig_rsp <= SIGNAL_FRAME_RESERVE as u64);

        assert_eq!(signal_stack_pointer(0), None);
        assert_eq!(signal_stack_pointer(USER_BASE + 64), None);
        assert_eq!(signal_stack_pointer(USER_LIMIT + 1), None);

        let high_rsp = USER_HIGH_LIMIT - 0x100;
        let high_sig = signal_stack_pointer(high_rsp).expect("high stack range");
        assert_eq!(high_sig % 16, 8);
        assert!(high_sig >= USER_HIGH_BASE);
        assert!(high_sig + SIGNAL_FRAME_LEN as u64 <= high_rsp);
    }

    #[test]
    fn high_user_stack_is_a_valid_signal_context() {
        let mut frame = zeroed_frame();
        frame.cs = USER_CODE_SELECTOR as u64;
        frame.ss = USER_DATA_SELECTOR as u64;
        frame.rip = USER_BASE + 0x100;
        frame.rsp = USER_HIGH_LIMIT - 0x100;
        frame.rflags = 0x202;
        assert!(valid_user_context(&frame));
        assert!(valid_saved_context(&frame));
    }

    #[test]
    fn sigreturn_saved_context_must_be_a_canonical_ring_three_frame() {
        let mut frame = zeroed_frame();
        frame.cs = USER_CODE_SELECTOR as u64;
        frame.ss = USER_DATA_SELECTOR as u64;
        frame.rip = USER_BASE + 0x100;
        frame.rsp = USER_LIMIT - 0x100;
        frame.rflags = 0x202;
        assert!(valid_saved_context(&frame));

        let mut bad = frame;
        bad.cs = kernel_core::arch::x86_64::KERNEL_CODE_SELECTOR as u64;
        assert!(!valid_saved_context(&bad));
        let mut bad = frame;
        bad.ss = kernel_core::arch::x86_64::KERNEL_DATA_SELECTOR as u64;
        assert!(!valid_saved_context(&bad));
        let mut bad = frame;
        bad.rip = kernel_core::arch::x86_64::KERNEL_BASE;
        assert!(!valid_saved_context(&bad));
        let mut bad = frame;
        bad.rsp = 0;
        assert!(!valid_saved_context(&bad));
        // IOPL = 3.
        let mut bad = frame;
        bad.rflags = 0x3202;
        assert!(!valid_saved_context(&bad));
        // NT set.
        let mut bad = frame;
        bad.rflags = 0x4202;
        assert!(!valid_saved_context(&bad));
        // VM set.
        let mut bad = frame;
        bad.rflags = 0x2_0202;
        assert!(!valid_saved_context(&bad));
        // Reserved bit 1 clear.
        let mut bad = frame;
        bad.rflags = 0x200;
        assert!(!valid_saved_context(&bad));
    }

    #[test]
    fn scheduler_context_requires_ring_three_and_the_user_window() {
        let mut frame = zeroed_frame();
        frame.cs = USER_CODE_SELECTOR as u64;
        frame.ss = USER_DATA_SELECTOR as u64;
        frame.rip = USER_BASE + 0x100;
        frame.rsp = USER_LIMIT - 0x100;
        assert!(valid_user_context(&frame));

        // RPL 3 but kernel-window pointers.
        let mut bad = frame;
        bad.rip = kernel_core::arch::x86_64::KERNEL_BASE;
        assert!(!valid_user_context(&bad));
        let mut bad = frame;
        bad.rsp = 0;
        assert!(!valid_user_context(&bad));
        let mut bad = frame;
        bad.rip = USER_LIMIT;
        assert!(!valid_user_context(&bad));
        let mut bad = frame;
        bad.rsp = USER_BASE - 1;
        assert!(!valid_user_context(&bad));

        // Either selector at ring 0 is rejected.
        let mut bad = frame;
        bad.cs = kernel_core::arch::x86_64::KERNEL_CODE_SELECTOR as u64;
        assert!(!valid_user_context(&bad));
        let mut bad = frame;
        bad.ss = kernel_core::arch::x86_64::KERNEL_DATA_SELECTOR as u64;
        assert!(!valid_user_context(&bad));

        // The scheduler guard is deliberately weaker than the sigreturn guard:
        // it trusts a kernel-built frame and only checks the ring/window.
        let mut weak = frame;
        weak.rflags = 0;
        assert!(valid_user_context(&weak));
        assert!(!valid_saved_context(&weak));
    }

    #[test]
    fn sigreturn_rejects_a_bad_stack_or_magic() {
        let mut frame = zeroed_frame();
        frame.rsp = 0;
        assert_eq!(sigreturn(&mut frame), None);

        frame.rsp = USER_LIMIT;
        assert_eq!(sigreturn(&mut frame), None);

        frame.rsp = USER_LIMIT - 64;
        assert_eq!(sigreturn(&mut frame), None);

        assert_eq!(sigreturn(core::ptr::null_mut()), None);
    }
}
