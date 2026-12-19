//! `select` and `pselect6` for terminals, files and descriptors.
//!
//! The legacy fd_set bitmaps are translated to the shared `fd_poll` readiness
//! queries. When no descriptor is ready the caller blocks through
//! [`Pending::Select`](crate::process::Pending), so the scheduler runs other
//! tasks until a descriptor becomes ready, the timeout expires or a signal
//! interrupts the wait. Completion re-evaluates readiness in the target
//! address space before writing the output sets.

use alloc::sync::Arc;
use core::mem::size_of;

use kernel_abi::Errno;
use kernel_abi::structs::{Timespec, Timeval};
use kernel_core::arch::x86_64::timer;
use kernel_core::mem::Frame;

use super::TIMER_TICKS_PER_SEC;
use super::user::{read_user, user_slice, user_slice_mut, user_slice_mut_for};
use crate::fd::{FD_MAX, fd_poll};

/// Bytes in a Linux `fd_set` (1024 descriptors).
const FD_SET_BYTES: usize = 128;
const POLLIN: i16 = 0x0001;
const POLLOUT: i16 = 0x0004;
const POLLNVAL: i16 = 0x0020;

/// Copy one user `fd_set`; a null pointer means an empty set.
fn read_set(ptr: u64) -> Result<[u8; FD_SET_BYTES], Errno> {
    let mut set = [0u8; FD_SET_BYTES];
    if ptr != 0 {
        let bytes = user_slice(ptr, FD_SET_BYTES).ok_or(Errno::EFAULT)?;
        set.copy_from_slice(bytes);
    }
    Ok(set)
}

fn write_set(ptr: u64, set: &[u8; FD_SET_BYTES]) -> Result<(), Errno> {
    if ptr == 0 {
        return Ok(());
    }
    let Some(buffer) = user_slice_mut(ptr, FD_SET_BYTES) else {
        return Err(Errno::EFAULT);
    };
    buffer.copy_from_slice(set);
    Ok(())
}

fn write_set_for(root: Frame, ptr: u64, set: &[u8; FD_SET_BYTES]) -> Result<(), Errno> {
    if ptr == 0 {
        return Ok(());
    }
    let Some(buffer) = user_slice_mut_for(root, ptr, FD_SET_BYTES) else {
        return Err(Errno::EFAULT);
    };
    buffer.copy_from_slice(set);
    Ok(())
}

fn bit(set: &[u8; FD_SET_BYTES], fd: usize) -> bool {
    set[fd / 8] & (1 << (fd % 8)) != 0
}

fn set_bit(set: &mut [u8; FD_SET_BYTES], fd: usize) {
    set[fd / 8] |= 1 << (fd % 8);
}

/// Validate the descriptor numbers and input sets once before blocking.
fn validate_nfds(nfds: u64) -> Result<usize, Errno> {
    match usize::try_from(nfds) {
        Ok(nfds) if nfds <= FD_MAX * 8 => Ok(nfds),
        _ => Err(Errno::EINVAL),
    }
}

/// Evaluate readiness of the saved input sets without writing user memory.
#[allow(clippy::too_many_arguments)]
fn scan_saved(
    slot: usize,
    nfds: u64,
    read_in: &[u8; FD_SET_BYTES],
    write_in: &[u8; FD_SET_BYTES],
    except_in: &[u8; FD_SET_BYTES],
    read_out: &mut [u8; FD_SET_BYTES],
    write_out: &mut [u8; FD_SET_BYTES],
    except_out: &mut [u8; FD_SET_BYTES],
) -> Result<i64, Errno> {
    let nfds = validate_nfds(nfds)?;
    let mut ready = 0i64;
    for fd in 0..nfds {
        let wants_read = bit(read_in, fd);
        let wants_write = bit(write_in, fd);
        let wants_except = bit(except_in, fd);
        if !wants_read && !wants_write && !wants_except {
            continue;
        }
        if fd >= FD_MAX {
            return Err(Errno::EBADF);
        }
        let revents = if wants_read {
            fd_poll(slot, fd as u64, POLLIN)
        } else {
            0
        } | if wants_write {
            fd_poll(slot, fd as u64, POLLOUT)
        } else {
            0
        };
        if revents & POLLNVAL != 0 {
            return Err(Errno::EBADF);
        }
        let mut hit = false;
        if wants_read && revents & POLLIN != 0 {
            set_bit(read_out, fd);
            hit = true;
        }
        if wants_write && revents & POLLOUT != 0 {
            set_bit(write_out, fd);
            hit = true;
        }
        if wants_except {
            // The kernel has no exceptional conditions; keep the bit clear.
        }
        if hit {
            ready += 1;
        }
    }
    let _ = except_out;
    Ok(ready)
}

/// Output bitmaps returned by a readiness scan.
type SelectSets = (
    i64,
    [u8; FD_SET_BYTES],
    [u8; FD_SET_BYTES],
    [u8; FD_SET_BYTES],
);

/// Saved `select` request kept while the caller is blocked.
#[derive(Clone, Debug)]
pub struct SelectState {
    pub(crate) nfds: u64,
    pub(crate) read_in: [u8; FD_SET_BYTES],
    pub(crate) write_in: [u8; FD_SET_BYTES],
    pub(crate) except_in: [u8; FD_SET_BYTES],
    pub(crate) read_ptr: u64,
    pub(crate) write_ptr: u64,
    pub(crate) except_ptr: u64,
    pub(crate) deadline: Option<u64>,
}

impl SelectState {
    /// Scan readiness for `slot` and return the output bitmaps.
    pub(crate) fn scan(&self, slot: usize) -> Result<SelectSets, Errno> {
        let mut read_out = [0u8; FD_SET_BYTES];
        let mut write_out = [0u8; FD_SET_BYTES];
        let mut except_out = [0u8; FD_SET_BYTES];
        let ready = scan_saved(
            slot,
            self.nfds,
            &self.read_in,
            &self.write_in,
            &self.except_in,
            &mut read_out,
            &mut write_out,
            &mut except_out,
        )?;
        Ok((ready, read_out, write_out, except_out))
    }

    /// Write the output sets through the running address space.
    pub(crate) fn write_sets(
        &self,
        read_out: &[u8; FD_SET_BYTES],
        write_out: &[u8; FD_SET_BYTES],
        except_out: &[u8; FD_SET_BYTES],
    ) -> Result<(), Errno> {
        write_set(self.read_ptr, read_out)?;
        write_set(self.write_ptr, write_out)?;
        write_set(self.except_ptr, except_out)?;
        Ok(())
    }

    /// Write the output sets through an explicit address-space root.
    pub(crate) fn write_sets_for(
        &self,
        root: Frame,
        read_out: &[u8; FD_SET_BYTES],
        write_out: &[u8; FD_SET_BYTES],
        except_out: &[u8; FD_SET_BYTES],
    ) -> Result<(), Errno> {
        write_set_for(root, self.read_ptr, read_out)?;
        write_set_for(root, self.write_ptr, write_out)?;
        write_set_for(root, self.except_ptr, except_out)?;
        Ok(())
    }
}

fn deadline_from_nanos(nanos: u128) -> (bool, Option<u64>) {
    if nanos == 0 {
        return (true, None);
    }
    let tick_ns = 1_000_000_000u128 / u128::from(TIMER_TICKS_PER_SEC);
    let ticks = nanos.div_ceil(tick_ns.max(1)).max(1);
    let ticks = u64::try_from(ticks).unwrap_or(u64::MAX);
    (false, Some(timer::ticks().saturating_add(ticks)))
}

/// Decode a `struct timeval` select timeout.
fn select_deadline(ptr: u64) -> Result<(bool, Option<u64>), Errno> {
    if ptr == 0 {
        return Ok((false, None));
    }
    let tv = read_user::<Timeval>(ptr)?;
    if tv.tv_sec < 0 || !(0..1_000_000).contains(&tv.tv_usec) {
        return Err(Errno::EINVAL);
    }
    let nanos = (tv.tv_sec as u128) * 1_000_000_000 + (tv.tv_usec as u128) * 1_000;
    Ok(deadline_from_nanos(nanos))
}

/// Decode a `struct timespec` `pselect6` timeout.
fn pselect_deadline(ptr: u64) -> Result<(bool, Option<u64>), Errno> {
    if ptr == 0 {
        return Ok((false, None));
    }
    let ts = read_user::<Timespec>(ptr)?;
    if ts.tv_sec < 0 || !(0..1_000_000_000).contains(&ts.tv_nsec) {
        return Err(Errno::EINVAL);
    }
    let nanos = (ts.tv_sec as u128) * 1_000_000_000 + ts.tv_nsec as u128;
    Ok(deadline_from_nanos(nanos))
}

fn select_common(
    nfds: u64,
    read: u64,
    write: u64,
    except: u64,
    immediate: bool,
    deadline: Option<u64>,
) -> i64 {
    if let Err(errno) = validate_nfds(nfds) {
        return errno.as_i64();
    }
    let read_in = match read_set(read) {
        Ok(set) => set,
        Err(errno) => return errno.as_i64(),
    };
    let write_in = match read_set(write) {
        Ok(set) => set,
        Err(errno) => return errno.as_i64(),
    };
    let except_in = match read_set(except) {
        Ok(set) => set,
        Err(errno) => return errno.as_i64(),
    };
    let Some(slot) = crate::process::current_resource_slot().or_else(crate::process::current_index)
    else {
        return Errno::EAGAIN.as_i64();
    };
    let state = SelectState {
        nfds,
        read_in,
        write_in,
        except_in,
        read_ptr: read,
        write_ptr: write,
        except_ptr: except,
        deadline,
    };
    // Probe once, drain network/input and probe again before blocking so
    // local responses complete without waiting for a timer tick.
    for pass in 0..2 {
        if pass == 1 {
            crate::net::poll();
            crate::input::poll();
        }
        let (ready, read_out, write_out, except_out) = match state.scan(slot) {
            Ok(value) => value,
            Err(errno) => return errno.as_i64(),
        };
        let expired = deadline.is_some_and(|deadline| timer::ticks() >= deadline);
        if ready != 0 || immediate || expired {
            return match state.write_sets(&read_out, &write_out, &except_out) {
                Ok(()) => ready,
                Err(errno) => errno.as_i64(),
            };
        }
    }
    match crate::process::block_on_select(Arc::new(state)) {
        Ok(()) => 0,
        Err(error) => error.as_errno().as_i64(),
    }
}

/// `select(nfds, readfds, writefds, exceptfds, timeout)`.
pub(super) fn sys_select(nfds: u64, read: u64, write: u64, except: u64, timeout: u64) -> i64 {
    let (immediate, deadline) = match select_deadline(timeout) {
        Ok(value) => value,
        Err(errno) => return errno.as_i64(),
    };
    select_common(nfds, read, write, except, immediate, deadline)
}

/// `pselect6(nfds, readfds, writefds, exceptfds, timeout, sigmask)`.
pub(super) fn sys_pselect6(
    nfds: u64,
    read: u64,
    write: u64,
    except: u64,
    timeout: u64,
    _sigmask: u64,
) -> i64 {
    let _ = size_of::<u64>();
    let (immediate, deadline) = match pselect_deadline(timeout) {
        Ok(value) => value,
        Err(errno) => return errno.as_i64(),
    };
    select_common(nfds, read, write, except, immediate, deadline)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deadline_from_nanos_marks_zero_as_immediate() {
        assert_eq!(deadline_from_nanos(0), (true, None));
        let (immediate, deadline) = deadline_from_nanos(1);
        assert!(!immediate);
        assert!(deadline.is_some());
    }

    #[test]
    fn validate_nfds_rejects_overflow_without_panicking() {
        assert_eq!(validate_nfds(0), Ok(0));
        assert_eq!(validate_nfds(FD_MAX as u64 * 8), Ok(FD_MAX * 8));
        assert_eq!(validate_nfds(FD_MAX as u64 * 8 + 1), Err(Errno::EINVAL));
        assert_eq!(validate_nfds(u64::MAX), Err(Errno::EINVAL));
    }
}
