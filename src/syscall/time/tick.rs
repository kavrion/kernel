//! LAPIC tick calibration and nanosecond-to-tick deadline conversion.
//!
//! The scheduler counts LAPIC IRQs as ticks; QEMU/KVM programs the periodic
//! timer with a fixed initial count whose real period is roughly 1.5 ms, not
//! the historical nominal 10 ms. The calibration halts with interrupts enabled
//! for a fixed number of ticks once per boot and divides the calibrated TSC
//! elapsed time by the observed tick delta.

use core::sync::atomic::{AtomicU64, Ordering};

#[cfg(not(test))]
use kernel_core::arch::monotonic_nanos;
#[cfg(not(test))]
use kernel_core::arch::x86_64::timer;

use crate::syscall::TIMER_TICKS_PER_SEC;

/// Nanoseconds in one second as an unsigned conversion factor.
const NANOS_PER_SEC: u64 = 1_000_000_000;
/// Nanoseconds per nominal LAPIC tick when calibration is unavailable.
const FALLBACK_NANOS_PER_TICK: u64 = NANOS_PER_SEC / TIMER_TICKS_PER_SEC;
/// Calibrated nanoseconds per LAPIC tick, or 0 while not measured.
static NANOS_PER_TICK: AtomicU64 = AtomicU64::new(0);
/// Ticks used by the one-shot LAPIC tick calibration.
#[cfg(not(test))]
const CALIBRATION_TICKS: u64 = 32;

/// Current nanoseconds-per-tick estimate (calibrated or nominal fallback).
pub(crate) fn calibrated_nanos_per_tick() -> u64 {
    let calibrated = NANOS_PER_TICK.load(Ordering::Acquire);
    if calibrated == 0 || calibrated == u64::MAX {
        FALLBACK_NANOS_PER_TICK
    } else {
        calibrated
    }
}

/// Measure the real LAPIC tick period once and cache it.
///
/// The scheduler counts LAPIC IRQs as "ticks"; the historical code assumed
/// 100 Hz, but QEMU/KVM programs the timer with a fixed initial count whose
/// real period is roughly 1.5 ms. Sleeping with the nominal 10 ms assumption
/// returned about six times too early. The calibration halts with interrupts
/// enabled for `CALIBRATION_TICKS` ticks and divides the calibrated TSC
/// elapsed time by the observed tick delta; it must only be called from a
/// syscall context that holds no kernel locks. Host tests keep the fallback.
pub(crate) fn calibrate_nanos_per_tick() -> u64 {
    let current = NANOS_PER_TICK.load(Ordering::Acquire);
    if current != 0 && current != u64::MAX {
        return current;
    }
    #[cfg(test)]
    {
        FALLBACK_NANOS_PER_TICK
    }
    #[cfg(not(test))]
    {
        if NANOS_PER_TICK
            .compare_exchange(0, u64::MAX, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return calibrated_nanos_per_tick();
        }
        let irq_state = kernel_core::irq::disable();
        let start_ticks = timer::ticks();
        let start_ns = monotonic_nanos();
        timer::wait_ticks(CALIBRATION_TICKS);
        let end_ticks = timer::ticks();
        let end_ns = monotonic_nanos();
        kernel_core::irq::restore(irq_state);
        let delta_ticks = end_ticks.saturating_sub(start_ticks);
        let delta_ns = end_ns.saturating_sub(start_ns);
        let ns_per_tick = if delta_ticks > 0 && delta_ns > 0 {
            let raw = delta_ns / delta_ticks;
            // The first tick boundary is at an arbitrary phase inside its
            // period, so the average covers `delta_ticks - 0.5` periods.
            let numerator = raw.saturating_mul(delta_ticks.saturating_mul(2));
            let denominator = delta_ticks.saturating_mul(2).saturating_sub(1);
            numerator
                .checked_div(denominator)
                .unwrap_or(raw)
                .clamp(100_000, NANOS_PER_SEC)
        } else {
            FALLBACK_NANOS_PER_TICK
        };
        NANOS_PER_TICK.store(ns_per_tick, Ordering::Release);
        ns_per_tick
    }
}

/// Translate a monotonic nanosecond deadline to an absolute LAPIC tick.
///
/// `now_ticks` and the result use the scheduler tick counter; the remaining
/// nanoseconds are rounded up with the calibrated tick period (or the nominal
/// fallback before calibration). Shared with the pending deadline scanner for
/// futex/signal timeouts.
pub(crate) fn tick_deadline_for(now_ns: u64, deadline_ns: u64, now_ticks: u64) -> u64 {
    let remaining_ns = deadline_ns.saturating_sub(now_ns);
    if remaining_ns == 0 {
        return now_ticks;
    }
    let ns_per_tick = calibrated_nanos_per_tick().max(1);
    let ticks = u128::from(remaining_ns)
        .div_ceil(u128::from(ns_per_tick))
        .max(1);
    let ticks = u64::try_from(ticks).unwrap_or(u64::MAX);
    now_ticks.saturating_add(ticks)
}
