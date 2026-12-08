//! Fair scheduling policy helpers (CFS-like virtual runtime).
//!
//! The policy is a virtual-runtime fair scheduler without EEVDF deadlines yet.
//! Every task carries a weight derived from its nice value, and each tick it
//! runs it accumulates virtual runtime proportional to
//! `NICE_0_LOAD / weight`. Selection picks the `Runnable` task with the
//! smallest `(vruntime, index)` pair; ties therefore stay stable and the
//! caller decides whether choosing the current task again is worth a switch.
//!
//! The runqueue itself lives in `process`; this module is pure so the formulas
//! and the selection order are unit-tested on the host.

use kernel_core::task::TaskState;

/// Weight of a nice-0 task, matching the Linux `prio_to_weight` scale.
pub const NICE_0_LOAD: u32 = 1024;

/// Linux `prio_to_weight` for nice -20..=19, in nice order.
const PRIO_TO_WEIGHT: [u32; 40] = [
    88761, 71755, 56483, 46273, 36291, // -20 .. -16
    29154, 23254, 18705, 14949, 11916, // -15 .. -11
    9548, 7620, 6100, 4904, 3906, // -10 .. -6
    3121, 2501, 1991, 1586, 1277, // -5 .. -1
    1024, 820, 655, 526, 423, // 0 .. 4
    335, 272, 215, 172, 137, // 5 .. 9
    110, 87, 70, 56, 45, // 10 .. 14
    36, 29, 23, 18, 15, // 15 .. 19
];

/// Scheduling weight of `nice`, clamped to -20..=19.
///
/// Lower nice values get a larger weight, so they accumulate virtual runtime
/// more slowly and receive a larger share of the CPU.
pub fn weight_for_nice(nice: i8) -> u32 {
    let index = nice.clamp(-20, 19) + 20;
    PRIO_TO_WEIGHT[index as usize]
}

/// Virtual runtime charged for `ticks` at `weight`.
///
/// The result saturates at `u64::MAX` and is at least one when `ticks > 0` and
/// `weight > 0`, so a heavy task still ages. A zero weight is treated as one
/// for the division to stay defined; it produces the unweighted delta.
pub fn vruntime_delta(ticks: u64, weight: u32) -> u64 {
    if ticks == 0 {
        return 0;
    }
    let numerator = ticks as u128 * NICE_0_LOAD as u128;
    let delta = numerator / weight.max(1) as u128;
    let delta = delta.min(u64::MAX as u128) as u64;
    if weight > 0 { delta.max(1) } else { delta }
}

/// Add the virtual runtime of `ticks` at `weight` to `vruntime`.
pub fn advance(vruntime: u64, ticks: u64, weight: u32) -> u64 {
    vruntime.saturating_add(vruntime_delta(ticks, weight))
}

/// Pick the `Runnable` entry with the smallest `(vruntime, index)`.
///
/// Only `Runnable` states are eligible, so a caller that wants the current
/// task to compete must mark it `Runnable` first; `Running`, `Blocked`,
/// `Sleeping`, `Zombie` and `Dead` entries are skipped. The current task is
/// included when it is `Runnable`, but `current` does not influence the
/// ordering: ties go to the lowest index and the caller decides whether a win
/// by the current slot should skip the context switch. `vruntimes` is parallel
/// to `states`; entries without a vruntime are ignored, and an empty or
/// all-ineligible input returns `None`.
pub fn pick_next(states: &[TaskState], vruntimes: &[u64], current: usize) -> Option<usize> {
    let _ = current;
    let mut best: Option<(u64, usize)> = None;
    for (index, state) in states.iter().enumerate() {
        if *state != TaskState::Runnable {
            continue;
        }
        let Some(&vruntime) = vruntimes.get(index) else {
            continue;
        };
        let candidate = (vruntime, index);
        if best.is_none_or(|best| candidate < best) {
            best = Some(candidate);
        }
    }
    best.map(|(_, index)| index)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kernel_core::task::TaskState::*;

    #[test]
    fn weight_table_has_the_linux_key_values() {
        assert_eq!(weight_for_nice(-20), 88761);
        assert_eq!(weight_for_nice(-10), 9548);
        assert_eq!(weight_for_nice(-1), 1277);
        assert_eq!(weight_for_nice(0), NICE_0_LOAD);
        assert_eq!(weight_for_nice(1), 820);
        assert_eq!(weight_for_nice(10), 110);
        assert_eq!(weight_for_nice(19), 15);
    }

    #[test]
    fn weight_decreases_with_nice_and_clamps() {
        for nice in -20..19 {
            assert!(
                weight_for_nice(nice) > weight_for_nice(nice + 1),
                "weight must decrease at nice {nice}"
            );
        }
        assert_eq!(weight_for_nice(-128), weight_for_nice(-20));
        assert_eq!(weight_for_nice(127), weight_for_nice(19));
        assert_eq!(weight_for_nice(20), weight_for_nice(19));
    }

    #[test]
    fn delta_scales_inversely_with_weight() {
        assert_eq!(vruntime_delta(10, NICE_0_LOAD), 10);
        assert_eq!(vruntime_delta(10, 2 * NICE_0_LOAD), 5);
        assert_eq!(vruntime_delta(10, NICE_0_LOAD / 2), 20);
        assert_eq!(vruntime_delta(100, weight_for_nice(-20)), 1);
        assert_eq!(vruntime_delta(100, weight_for_nice(19)), 6826);
    }

    #[test]
    fn delta_has_a_floor_and_handles_edge_weights() {
        // A one-tick quantum on an extremely heavy task still ages by one.
        assert_eq!(vruntime_delta(1, u32::MAX), 1);
        assert_eq!(vruntime_delta(0, NICE_0_LOAD), 0);
        assert_eq!(vruntime_delta(0, 0), 0);
        // Weight zero must not divide by zero; it behaves as weight one.
        assert_eq!(vruntime_delta(3, 0), 3 * NICE_0_LOAD as u64);
    }

    #[test]
    fn delta_saturates_instead_of_overflowing() {
        assert_eq!(vruntime_delta(u64::MAX, 1), u64::MAX);
        assert_eq!(vruntime_delta(u64::MAX, NICE_0_LOAD), u64::MAX);
        assert_eq!(
            vruntime_delta(u64::MAX / NICE_0_LOAD as u64, NICE_0_LOAD),
            u64::MAX / NICE_0_LOAD as u64
        );
    }

    #[test]
    fn advance_adds_and_saturates() {
        assert_eq!(advance(0, 1, NICE_0_LOAD), 1);
        assert_eq!(advance(7, 3, NICE_0_LOAD), 10);
        assert_eq!(advance(u64::MAX - 1, 10, NICE_0_LOAD), u64::MAX);
        assert_eq!(advance(u64::MAX, 0, NICE_0_LOAD), u64::MAX);
    }

    #[test]
    fn pick_next_returns_none_without_candidates() {
        assert_eq!(pick_next(&[], &[], 0), None);
        assert_eq!(
            pick_next(&[Blocked, Sleeping, Zombie, Dead], &[0, 0, 0, 0], 0),
            None
        );
        // A parallel array that is too short leaves the state ineligible.
        assert_eq!(pick_next(&[Runnable], &[], 0), None);
    }

    #[test]
    fn pick_next_prefers_the_smallest_vruntime() {
        let states = [Runnable, Runnable, Runnable];
        assert_eq!(pick_next(&states, &[9, 3, 7], 0), Some(1));
        assert_eq!(pick_next(&states, &[9, 3, 1], 2), Some(2));
        // The current task competes only when it is Runnable.
        assert_eq!(pick_next(&[Running, Runnable], &[0, 5], 0), Some(1));
        assert_eq!(
            pick_next(&[Runnable, Blocked, Runnable], &[4, 0, 2], 1),
            Some(2)
        );
    }

    #[test]
    fn pick_next_ties_are_stable_by_index() {
        let states = [Runnable, Runnable, Runnable];
        assert_eq!(pick_next(&states, &[5, 5, 9], 2), Some(0));
        assert_eq!(pick_next(&states, &[9, 5, 5], 2), Some(1));
        assert_eq!(pick_next(&states, &[5, 5, 5], 1), Some(0));
    }

    #[test]
    fn equal_weights_alternate_after_charging_a_tick() {
        let states = [Runnable, Runnable];
        let mut vruntimes = [0, 0];
        let first = pick_next(&states, &vruntimes, 0).unwrap();
        assert_eq!(first, 0);
        vruntimes[first] = advance(vruntimes[first], 1, NICE_0_LOAD);
        assert_eq!(pick_next(&states, &vruntimes, first), Some(1));
        vruntimes[1] = advance(vruntimes[1], 1, NICE_0_LOAD);
        assert_eq!(pick_next(&states, &vruntimes, 1), Some(0));
    }

    #[test]
    fn different_weights_age_at_different_rates() {
        let light = vruntime_delta(10, weight_for_nice(10));
        let heavy = vruntime_delta(10, weight_for_nice(-10));
        assert!(heavy < light);
        assert_eq!(advance(0, 10, weight_for_nice(-10)), heavy);
    }
}
