//! Host tests for the per-slot pending table and wake helpers.

use kernel_core::arch::x86_64::exceptions::InterruptFrame;
use kernel_core::arch::x86_64::timer;
use kernel_core::task::TaskState;

use super::*;
use crate::process::test_support::{self, TABLE_TEST_LOCK};

fn wait(status_ptr: u64, pid: i64) -> Pending {
    Pending::Wait {
        status_ptr,
        pid,
        options: 0,
    }
}

fn clear_all() {
    for slot in 0..MAX_PROCESSES {
        clear_pending(slot);
    }
}

#[test]
fn set_take_has_and_clear_are_per_slot() {
    let _guard = PENDING_TEST_LOCK.lock();
    clear_all();

    assert!(!has_pending(3));
    assert!(set_pending(3, wait(0x1000, 7)));
    assert!(set_pending(4, wait(0, -1)));
    assert!(has_pending(3));
    assert!(has_pending(4));
    assert!(!has_pending(5));

    assert_eq!(take_pending(3), Some(wait(0x1000, 7)));
    assert!(!has_pending(3));
    assert!(has_pending(4));
    assert_eq!(take_pending(3), None);

    clear_pending(4);
    assert!(!has_pending(4));
    clear_all();
}

#[test]
fn invalid_slots_are_rejected_and_ignored() {
    let _guard = PENDING_TEST_LOCK.lock();
    clear_all();

    assert!(!set_pending(MAX_PROCESSES, wait(1, 1)));
    assert_eq!(take_pending(MAX_PROCESSES), None);
    assert!(!has_pending(MAX_PROCESSES));
    clear_pending(MAX_PROCESSES);

    // A stored value is not affected by touching a neighbouring slot.
    assert!(set_pending(MAX_PROCESSES - 1, wait(0, 2)));
    clear_pending(MAX_PROCESSES - 2);
    assert_eq!(take_pending(MAX_PROCESSES - 1), Some(wait(0, 2)));
}

#[test]
fn pipe_pending_keeps_the_end_alive_and_roundtrips() {
    let _guard = PENDING_TEST_LOCK.lock();
    clear_all();

    let (read, _write) = Pipe::create(false);
    assert!(set_pending(
        2,
        Pending::PipeRead {
            end: Arc::clone(&read),
            ptr: 0x0040_1000,
            len: 16,
        }
    ));
    match take_pending(2) {
        Some(Pending::PipeRead { end, ptr, len }) => {
            assert!(Arc::ptr_eq(&end, &read));
            assert_eq!(ptr, 0x0040_1000);
            assert_eq!(len, 16);
        }
        other => panic!("unexpected pending: {other:?}"),
    }
    clear_all();
}

#[test]
fn poll_and_epoll_pending_roundtrip() {
    let _guard = PENDING_TEST_LOCK.lock();
    clear_all();

    let poll = Pending::Poll {
        fds_ptr: 0x0040_2000,
        nfds: 3,
        deadline: Some(99),
    };
    assert!(set_pending(1, poll.clone()));
    assert_eq!(take_pending(1), Some(poll));

    let state = Arc::new(EpollState::new());
    let epoll = Pending::Epoll {
        state: Arc::clone(&state),
        events_ptr: 0x0040_3000,
        maxevents: 4,
        deadline: None,
    };
    assert!(set_pending(2, epoll));
    match take_pending(2) {
        Some(Pending::Epoll {
            state: taken,
            events_ptr,
            maxevents,
            deadline,
        }) => {
            assert!(Arc::ptr_eq(&taken, &state));
            assert_eq!(events_ptr, 0x0040_3000);
            assert_eq!(maxevents, 4);
            assert_eq!(deadline, None);
        }
        other => panic!("unexpected pending: {other:?}"),
    }
    clear_all();
}

#[test]
fn timer_wakes_only_expired_poll_and_epoll_waiters() {
    let _pending_guard = PENDING_TEST_LOCK.lock();
    clear_all();

    let mut table = crate::process::table::ProcessTable::new();
    table.slots[1] = Some(test_support::fake_process(10, TaskState::Blocked));
    table.slots[2] = Some(test_support::fake_process(11, TaskState::Blocked));
    table.slots[3] = Some(test_support::fake_process(12, TaskState::Blocked));
    assert!(set_pending(
        1,
        Pending::Poll {
            fds_ptr: 0x0040_2000,
            nfds: 1,
            deadline: Some(0),
        }
    ));
    assert!(set_pending(
        2,
        Pending::Epoll {
            state: Arc::new(EpollState::new()),
            events_ptr: 0x0040_3000,
            maxevents: 1,
            deadline: None,
        }
    ));
    // Poll with no deadline never expires by timer.
    assert!(set_pending(
        3,
        Pending::Poll {
            fds_ptr: 0x0040_2000,
            nfds: 1,
            deadline: None,
        }
    ));

    wake_expired_io(&mut table);
    let state = |slot: usize| table.slots[slot].as_ref().map(|process| process.state);
    assert_eq!(state(1), Some(TaskState::Runnable));
    assert_eq!(state(2), Some(TaskState::Blocked));
    assert_eq!(state(3), Some(TaskState::Blocked));

    clear_all();
}

#[test]
fn expired_poll_completion_returns_zero_and_epoll_does_too() {
    let _table_guard = TABLE_TEST_LOCK.lock();
    let _pending_guard = PENDING_TEST_LOCK.lock();
    clear_all();
    test_support::clear();
    let now = timer::ticks();

    test_support::install(1, 20, TaskState::Blocked);
    assert!(set_pending(
        1,
        Pending::Poll {
            fds_ptr: 0,
            nfds: 0,
            deadline: Some(now),
        }
    ));
    let mut frame = InterruptFrame::zeroed();
    assert!(test_support::complete(1, &mut frame));
    assert_eq!(frame.rax as i64, 0);
    assert_eq!(test_support::state(1), Some(TaskState::Running));
    assert!(!has_pending(1));

    test_support::install(2, 21, TaskState::Blocked);
    assert!(set_pending(
        2,
        Pending::Epoll {
            state: Arc::new(EpollState::new()),
            events_ptr: 0,
            maxevents: 1,
            deadline: Some(now),
        }
    ));
    let mut frame = InterruptFrame::zeroed();
    assert!(test_support::complete(2, &mut frame));
    assert_eq!(frame.rax as i64, 0);
    assert_eq!(test_support::state(2), Some(TaskState::Running));
    assert!(!has_pending(2));

    clear_all();
    test_support::clear();
}

#[test]
fn unexpired_poll_completion_reblocks_and_restores_the_pending_entry() {
    let _table_guard = TABLE_TEST_LOCK.lock();
    let _pending_guard = PENDING_TEST_LOCK.lock();
    clear_all();
    test_support::clear();

    test_support::install(0, 30, TaskState::Blocked);
    let deadline = timer::ticks().saturating_add(10_000);
    assert!(set_pending(
        0,
        Pending::Poll {
            fds_ptr: 0,
            nfds: 0,
            deadline: Some(deadline),
        }
    ));
    let mut frame = InterruptFrame::zeroed();
    assert!(!test_support::complete(0, &mut frame));
    assert_eq!(test_support::state(0), Some(TaskState::Blocked));
    assert!(has_pending(0));

    clear_all();
    test_support::clear();
}

#[test]
fn pty_activity_wakes_readers_writers_and_pollers() {
    let _table_guard = TABLE_TEST_LOCK.lock();
    let _pending_guard = PENDING_TEST_LOCK.lock();
    clear_all();
    test_support::clear();

    let pair = Arc::new(crate::pty::PtyPair::new(0));
    let other = Arc::new(crate::pty::PtyPair::new(1));
    for slot in 1..=4 {
        test_support::install(slot, 10 + slot as u64, TaskState::Blocked);
    }
    assert!(set_pending(
        1,
        Pending::PtyRead {
            pair: Arc::clone(&pair),
            side: crate::pty::PtySide::Master,
            ptr: 0x0040_1000,
            len: 8,
        }
    ));
    assert!(set_pending(
        2,
        Pending::PtyWrite {
            pair: Arc::clone(&pair),
            side: crate::pty::PtySide::Slave,
            ptr: 0x0040_2000,
            len: 8,
        }
    ));
    assert!(set_pending(
        3,
        Pending::Poll {
            fds_ptr: 0x0040_3000,
            nfds: 1,
            deadline: None,
        }
    ));
    assert!(set_pending(
        4,
        Pending::Epoll {
            state: Arc::new(EpollState::new()),
            events_ptr: 0x0040_4000,
            maxevents: 1,
            deadline: None,
        }
    ));
    test_support::install(5, 20, TaskState::Blocked);
    assert!(set_pending(
        5,
        Pending::PtyRead {
            pair: Arc::clone(&other),
            side: crate::pty::PtySide::Master,
            ptr: 0x0040_5000,
            len: 8,
        }
    ));

    wake_pty_waiters(&pair);

    let state = |slot: usize| test_support::state(slot);
    assert_eq!(state(1), Some(TaskState::Runnable));
    assert_eq!(state(2), Some(TaskState::Runnable));
    assert_eq!(state(3), Some(TaskState::Runnable));
    assert_eq!(state(4), Some(TaskState::Runnable));
    assert_eq!(state(5), Some(TaskState::Blocked));

    clear_all();
    test_support::clear();
}

#[test]
fn closing_a_pty_end_wakes_poll_waiters() {
    let _table_guard = TABLE_TEST_LOCK.lock();
    let _pending_guard = PENDING_TEST_LOCK.lock();
    clear_all();
    test_support::clear();

    test_support::install(1, 10, TaskState::Blocked);
    assert!(set_pending(
        1,
        Pending::Poll {
            fds_ptr: 0x0040_2000,
            nfds: 1,
            deadline: None,
        }
    ));
    let pair = Arc::new(crate::pty::PtyPair::new(0));
    let end = crate::pty::PtyEnd::master(Arc::clone(&pair), kernel_abi::flags::OpenFlags::RDWR);
    drop(end);
    assert_eq!(test_support::state(1), Some(TaskState::Runnable));

    clear_all();
    test_support::clear();
}

#[test]
fn a_pipe_write_wakes_poll_waiters_without_a_matching_end() {
    let _table_guard = TABLE_TEST_LOCK.lock();
    let _pending_guard = PENDING_TEST_LOCK.lock();
    clear_all();
    test_support::clear();

    test_support::install(1, 40, TaskState::Blocked);
    assert!(set_pending(
        1,
        Pending::Poll {
            fds_ptr: 0,
            nfds: 0,
            deadline: None,
        }
    ));
    let (_read, write) = Pipe::create(false);
    assert_eq!(write.write(b"x"), Ok(1));
    assert_eq!(test_support::state(1), Some(TaskState::Runnable));

    clear_all();
    test_support::clear();
}

#[test]
fn deliverable_signal_cancels_poll_and_epoll_with_eintr() {
    let _table_guard = TABLE_TEST_LOCK.lock();
    let _pending_guard = PENDING_TEST_LOCK.lock();
    clear_all();
    test_support::clear();
    let bit = crate::signals::signal_bit(crate::signals::SIGTERM);

    test_support::install(0, 50, TaskState::Blocked);
    test_support::set_sig_pending(0, bit);
    assert!(set_pending(
        0,
        Pending::Poll {
            fds_ptr: 0,
            nfds: 0,
            deadline: None,
        }
    ));
    let mut frame = InterruptFrame::zeroed();
    assert!(test_support::complete(0, &mut frame));
    assert_eq!(frame.rax as i64, kernel_abi::Errno::EINTR.as_i64());
    assert_eq!(test_support::state(0), Some(TaskState::Running));
    assert!(!has_pending(0));

    test_support::install(1, 51, TaskState::Blocked);
    test_support::set_sig_pending(1, bit);
    assert!(set_pending(
        1,
        Pending::Epoll {
            state: Arc::new(EpollState::new()),
            events_ptr: 0,
            maxevents: 1,
            deadline: None,
        }
    ));
    let mut frame = InterruptFrame::zeroed();
    assert!(test_support::complete(1, &mut frame));
    assert_eq!(frame.rax as i64, kernel_abi::Errno::EINTR.as_i64());
    assert_eq!(test_support::state(1), Some(TaskState::Running));
    assert!(!has_pending(1));

    clear_all();
    test_support::clear();
}

#[test]
fn next_io_deadline_picks_the_earliest_blocked_timeout() {
    let _pending_guard = PENDING_TEST_LOCK.lock();
    clear_all();

    let mut table = crate::process::table::ProcessTable::new();
    table.slots[1] = Some(test_support::fake_process(60, TaskState::Blocked));
    table.slots[2] = Some(test_support::fake_process(61, TaskState::Blocked));
    table.slots[3] = Some(test_support::fake_process(62, TaskState::Running));
    assert!(set_pending(
        1,
        Pending::Poll {
            fds_ptr: 0,
            nfds: 0,
            deadline: Some(50),
        }
    ));
    assert!(set_pending(
        2,
        Pending::Epoll {
            state: Arc::new(EpollState::new()),
            events_ptr: 0,
            maxevents: 1,
            deadline: Some(30),
        }
    ));
    // A running process and a deadline-less waiter do not count.
    assert!(set_pending(
        3,
        Pending::Poll {
            fds_ptr: 0,
            nfds: 0,
            deadline: Some(10),
        }
    ));
    table.slots[4] = Some(test_support::fake_process(63, TaskState::Blocked));
    assert!(set_pending(
        4,
        Pending::Poll {
            fds_ptr: 0,
            nfds: 0,
            deadline: None,
        }
    ));

    assert_eq!(next_io_deadline(&table), Some(30));
    clear_all();
}

fn net_socket() -> Arc<crate::net::NetSocket> {
    Arc::new(crate::net::NetSocket::Udp(crate::net::UdpSocket::new()))
}

#[test]
fn net_read_pending_compares_socket_pointer_and_fields() {
    let _guard = PENDING_TEST_LOCK.lock();
    clear_all();

    let socket = net_socket();
    let other = net_socket();
    let pending = Pending::NetRead {
        socket: Arc::clone(&socket),
        ptr: 0x0040_1000,
        len: 32,
        from: Some((0x0040_2000, 0x0040_3000)),
    };
    assert!(set_pending(1, pending.clone()));
    assert_eq!(take_pending(1), Some(pending.clone()));

    let mut different = pending.clone();
    if let Pending::NetRead { from, .. } = &mut different {
        *from = None;
    }
    assert_ne!(pending, different);
    let different = Pending::NetRead {
        socket: other,
        ptr: 0x0040_1000,
        len: 32,
        from: Some((0x0040_2000, 0x0040_3000)),
    };
    assert_ne!(pending, different);
    clear_all();
}

#[test]
fn network_activity_wakes_socket_readers_and_pollers() {
    let _table_guard = TABLE_TEST_LOCK.lock();
    let _pending_guard = PENDING_TEST_LOCK.lock();
    clear_all();
    test_support::clear();

    test_support::install(1, 70, TaskState::Blocked);
    test_support::install(2, 71, TaskState::Blocked);
    test_support::install(3, 72, TaskState::Blocked);
    test_support::install(4, 76, TaskState::Blocked);
    assert!(set_pending(
        1,
        Pending::NetRead {
            socket: net_socket(),
            ptr: 0x0040_1000,
            len: 8,
            from: None,
        }
    ));
    assert!(set_pending(
        2,
        Pending::Poll {
            fds_ptr: 0,
            nfds: 0,
            deadline: None,
        }
    ));
    assert!(set_pending(3, wait(0, -1)));
    assert!(set_pending(
        4,
        Pending::Epoll {
            state: Arc::new(EpollState::new()),
            events_ptr: 0,
            maxevents: 1,
            deadline: None,
        }
    ));

    wake_net_waiters();
    assert_eq!(test_support::state(1), Some(TaskState::Runnable));
    assert_eq!(test_support::state(2), Some(TaskState::Runnable));
    assert_eq!(test_support::state(3), Some(TaskState::Blocked));
    assert_eq!(test_support::state(4), Some(TaskState::Runnable));

    clear_all();
    test_support::clear();
}

#[test]
fn net_read_completion_cancels_with_eintr_before_copying() {
    let _table_guard = TABLE_TEST_LOCK.lock();
    let _pending_guard = PENDING_TEST_LOCK.lock();
    clear_all();
    test_support::clear();
    let bit = crate::signals::signal_bit(crate::signals::SIGTERM);

    test_support::install(0, 73, TaskState::Blocked);
    test_support::set_sig_pending(0, bit);
    assert!(set_pending(
        0,
        Pending::NetRead {
            socket: net_socket(),
            ptr: 0x0040_1000,
            len: 4,
            from: None,
        }
    ));
    let mut frame = InterruptFrame::zeroed();
    assert!(test_support::complete(0, &mut frame));
    assert_eq!(frame.rax as i64, kernel_abi::Errno::EINTR.as_i64());
    assert_eq!(test_support::state(0), Some(TaskState::Running));
    assert!(!has_pending(0));

    clear_all();
    test_support::clear();
}

#[test]
fn net_read_completion_validates_the_user_buffer() {
    let _table_guard = TABLE_TEST_LOCK.lock();
    let _pending_guard = PENDING_TEST_LOCK.lock();
    clear_all();
    test_support::clear();

    test_support::install(1, 74, TaskState::Blocked);
    assert!(set_pending(
        1,
        Pending::NetRead {
            socket: net_socket(),
            ptr: 0,
            len: 4,
            from: Some((0, 0)),
        }
    ));
    let mut frame = InterruptFrame::zeroed();
    assert!(test_support::complete(1, &mut frame));
    assert_eq!(frame.rax as i64, kernel_abi::Errno::EFAULT.as_i64());
    assert_eq!(test_support::state(1), Some(TaskState::Running));
    assert!(!has_pending(1));

    clear_all();
    test_support::clear();
}

#[test]
fn net_read_completion_reports_a_missing_stack() {
    let _table_guard = TABLE_TEST_LOCK.lock();
    let _pending_guard = PENDING_TEST_LOCK.lock();
    clear_all();
    test_support::clear();

    test_support::install(1, 75, TaskState::Blocked);
    assert!(set_pending(
        1,
        Pending::NetRead {
            socket: net_socket(),
            ptr: 0x0040_1000,
            len: 4,
            from: None,
        }
    ));
    let mut frame = InterruptFrame::zeroed();
    assert!(test_support::complete(1, &mut frame));
    assert_eq!(frame.rax as i64, kernel_abi::Errno::ENETDOWN.as_i64());
    assert_eq!(test_support::state(1), Some(TaskState::Running));
    assert!(!has_pending(1));

    clear_all();
    test_support::clear();
}

#[test]
fn lockfree_summary_tracks_occupancy_and_wait_classes() {
    let _guard = PENDING_TEST_LOCK.lock();
    clear_all();
    assert_eq!(pending_total(), 0);
    assert!(!any_poll_waiters());
    assert!(!any_net_waiters());
    assert!(!any_console_waiters());

    assert!(set_pending(5, wait(0, 1)));
    assert_eq!(pending_total(), 1);
    assert!(has_pending_fast(5));
    assert!(!any_poll_waiters());

    // A poll waiter belongs to every readiness class.
    assert!(set_pending(
        6,
        Pending::Poll {
            fds_ptr: 0x0040_1000,
            nfds: 2,
            deadline: None,
        }
    ));
    assert_eq!(pending_total(), 2);
    assert!(any_poll_waiters());
    assert!(any_net_waiters());
    assert!(any_console_waiters());

    // Replacing it with a console read clears poll/net but keeps console.
    assert!(set_pending(
        6,
        Pending::ConsoleRead {
            ptr: 0x0040_2000,
            len: 8,
        }
    ));
    assert_eq!(pending_total(), 2);
    assert!(!any_poll_waiters());
    assert!(!any_net_waiters());
    assert!(any_console_waiters());
    assert!(has_pending_fast(6));

    assert_eq!(take_pending(5), Some(wait(0, 1)));
    assert!(!has_pending_fast(5));
    assert_eq!(pending_total(), 1);
    clear_pending(6);
    assert_eq!(pending_total(), 0);
    assert!(!any_console_waiters());

    resync_summary();
    assert_eq!(pending_total(), 0);
    clear_all();
}
