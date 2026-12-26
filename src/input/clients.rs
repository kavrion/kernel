//! Per-open evdev client queues and device-event broadcast.

use alloc::sync::Arc;

use kernel_core::sync::SpinLock;
use kernel_drivers::virtio_input;
use kernel_gfx::input::{EventQueue, InputEvent, PushOutcome};

use super::EvdevState;
use super::evdev::{self, observe_event_at, public_event, route_console_event};

/// Per-open evdev client queue.
///
/// Linux delivers every device event to every open file description
/// independently, so one reader (for example systemd-logind watching for power
/// keys) never steals events from another.
pub(super) struct ClientQueue {
    pub(super) id: u64,
    pub(super) queue: SpinLock<EventQueue>,
}

/// Broadcast target populated by [`super::Input::drain`] while the device is
/// polled.
pub(super) struct EventBroadcast<'a> {
    pub(super) legacy: &'a mut EventQueue,
    pub(super) clients: &'a [Arc<ClientQueue>],
    pub(super) grab: Option<u64>,
    pub(super) sec: i64,
    pub(super) usec: i64,
}

impl EventBroadcast<'_> {
    pub(super) fn push(&mut self, event: InputEvent) -> PushOutcome {
        if let Some(owner) = self.grab {
            if let Some(client) = self.clients.iter().find(|client| client.id == owner) {
                let mut queue = client.queue.lock();
                queue.set_now(self.sec, self.usec);
                return queue.push_now(event);
            }
            if self.clients.is_empty() {
                self.legacy.set_now(self.sec, self.usec);
                return self.legacy.push_now(event);
            }
            return PushOutcome::Queued;
        }
        if self.clients.is_empty() {
            self.legacy.set_now(self.sec, self.usec);
            return self.legacy.push_now(event);
        }
        let mut queued = false;
        for client in self.clients {
            let mut queue = client.queue.lock();
            queue.set_now(self.sec, self.usec);
            if matches!(queue.push_now(event), PushOutcome::Queued) {
                queued = true;
            }
        }
        if queued {
            PushOutcome::Queued
        } else {
            PushOutcome::Dropped
        }
    }
}

/// [`kernel_drivers::xhci::HostEventSink`] adapter feeding the client queues
/// and state.
pub(super) struct XhciQueueSink<'a, 'b> {
    pub(super) broadcast: &'a mut EventBroadcast<'b>,
    pub(super) state: &'a mut EvdevState,
    pub(super) abs_info: &'a mut [evdev::InputAbsInfo; evdev::ABS_CNT],
    pub(super) now_ns: u64,
    pub(super) route_console: bool,
}

impl kernel_drivers::xhci::HostEventSink for XhciQueueSink<'_, '_> {
    fn push_event(&mut self, type_: u16, code: u16, value: i32) -> bool {
        let wire = virtio_input::VirtioInputEvent { type_, code, value };
        observe_event_at(&wire, self.state, self.abs_info, self.now_ns);
        if self.route_console
            && let Some(sequence) = route_console_event(&wire, self.state)
        {
            let _ = crate::console::push_keyboard_bytes(sequence.as_bytes());
        }
        let input = public_event(wire);
        match self.broadcast.push(input) {
            PushOutcome::Queued => true,
            PushOutcome::Dropped => {
                self.state.dropped = self.state.dropped.saturating_add(1);
                false
            }
        }
    }
}

/// [`virtio_input::EventSink`] adapter feeding the client queues and state.
pub(super) struct QueueSink<'a, 'b> {
    pub(super) broadcast: &'a mut EventBroadcast<'b>,
    pub(super) state: &'a mut EvdevState,
    pub(super) abs_info: &'a mut [evdev::InputAbsInfo; evdev::ABS_CNT],
    pub(super) now_ns: u64,
    pub(super) route_console: bool,
}

impl virtio_input::EventSink for QueueSink<'_, '_> {
    fn push_event(&mut self, event: virtio_input::VirtioInputEvent) -> bool {
        observe_event_at(&event, self.state, self.abs_info, self.now_ns);
        if self.route_console
            && let Some(sequence) = route_console_event(&event, self.state)
        {
            let _ = crate::console::push_keyboard_bytes(sequence.as_bytes());
        }
        let input = public_event(event);
        match self.broadcast.push(input) {
            PushOutcome::Queued => true,
            PushOutcome::Dropped => {
                self.state.dropped = self.state.dropped.saturating_add(1);
                false
            }
        }
    }
}
