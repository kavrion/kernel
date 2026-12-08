//! Per-process FPU state helpers.

use core::sync::atomic::Ordering;

use kernel_core::fpu;
use kernel_core::{KernelError, KernelResult};

use super::table::{INIT_OK, PROCESSES, current_process_mut};

/// Reset the FPU/SSE state of the running process after a successful `execve`.
///
/// The new image must not inherit the x87/SSE registers of the old program.
/// `execve` resets the user scratch first; this installs the canonical default
/// image in the process table so the syscall-exit hook stores the same state.
/// Returns `EAGAIN` before the process table exists.
pub fn reset_fpu_for_exec() -> KernelResult<()> {
    if !INIT_OK.load(Ordering::Acquire) {
        return Err(KernelError::WouldBlock);
    }
    let mut table = PROCESSES.lock();
    let process = current_process_mut(&mut table).ok_or(KernelError::WouldBlock)?;
    process.fpu = fpu::default_state();
    Ok(())
}
