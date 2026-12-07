//! Round-robin scheduler policy.
//!
//! F1 will replace this with a fair EEVDF-like scheduler. The interface is
//! already the one services use.

use alloc::collections::VecDeque;
use kernel_core::task::{Scheduler, Task};

/// Simple FIFO round-robin runqueue.
#[derive(Default)]
pub struct RoundRobin {
    runqueue: VecDeque<Task>,
    ticks: u64,
}

impl RoundRobin {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.runqueue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.runqueue.is_empty()
    }
}

impl Scheduler for RoundRobin {
    fn enqueue(&mut self, task: Task) {
        self.runqueue.push_back(task);
    }

    fn pick_next(&mut self) -> Option<Task> {
        let task = self.runqueue.pop_front()?;
        self.runqueue.push_back(task);
        Some(task)
    }

    fn tick(&mut self) {
        self.ticks = self.ticks.wrapping_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kernel_core::task::{Context, ThreadId};

    fn task(id: u64) -> Task {
        Task::new(ThreadId(id), Context::default())
    }

    #[test]
    fn round_robin_order() {
        let mut s = RoundRobin::new();
        s.enqueue(task(1));
        s.enqueue(task(2));
        assert_eq!(s.pick_next().unwrap().id, ThreadId(1));
        assert_eq!(s.pick_next().unwrap().id, ThreadId(2));
        assert_eq!(s.pick_next().unwrap().id, ThreadId(1));
    }

    #[test]
    fn tick_advances() {
        let mut s = RoundRobin::new();
        s.tick();
        s.tick();
        assert_eq!(s.ticks, 2);
    }
}
