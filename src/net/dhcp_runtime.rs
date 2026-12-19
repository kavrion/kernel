//! Runtime DHCP renewal and rebinding (RFC 2131 T1/T2/lease timers).
//!
//! The boot probe in [`super::boot_dhcp`] keeps the pure lease application
//! helpers; this module keeps the long-lived client state after boot. It
//! derives renewal timers from the lease (or options 58/59), sends unicast
//! renewal REQUESTs at T1, broadcasts rebinding REQUESTs at T2, restarts
//! discovery when a NAK or the lease expiry arrives, and applies every new
//! lease to the active `NetConfig` (IP, mask, gateway and DNS).
//!
//! `service` is called from [`super::poll`] while the stack lock is held; it
//! drains UDP port 68, feeds replies to the pure [`DhcpRuntime`] state
//! machine and translates the returned actions into stack sends and config
//! updates. The pure state machine is host-tested below.

use alloc::vec::Vec;

use kernel_core::sync::SpinLock;
use kernel_net::{DhcpClient, DhcpEvent, DhcpLease, DhcpTimers, Ipv4Addr, NetConfig};

use super::Nic;
use super::boot_dhcp::{apply_lease, transaction_id};
use kernel_net::NetStack;

/// Renewal REQUEST retransmission interval in milliseconds.
const RENEW_RETRY_MS: u64 = 2_000;
/// Discovery/REQUEST retry interval while selecting or requesting, in ms.
const DISCOVER_RETRY_MS: u64 = 2_000;
/// Boot/DHCP client port.
const DHCP_CLIENT_PORT: u16 = kernel_net::dhcp::DHCP_CLIENT_PORT;
/// Boot/DHCP server port.
const DHCP_SERVER_PORT: u16 = kernel_net::dhcp::DHCP_SERVER_PORT;
/// Reply buffer size (header, options and lease fields fit easily).
const DHCP_BUFFER_LEN: usize = 1024;

/// Pure action requested by the DHCP runtime state machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DhcpAction {
    /// Send `payload` from port 68 to port 67 at `dst`.
    Send { payload: Vec<u8>, dst: Ipv4Addr },
    /// A new lease must be applied to the active interface configuration.
    Apply(NetConfig),
}

/// Client lifecycle phase tracked at runtime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Bound,
    Renewing,
    Rebinding,
    Selecting,
    Requesting,
}

/// Pure DHCP renewal/rebinding state machine.
pub(crate) struct DhcpRuntime {
    mac: kernel_net::MacAddr,
    client: DhcpClient,
    lease: DhcpLease,
    current: NetConfig,
    timers: Option<DhcpTimers>,
    acquired_ms: u64,
    renew_deadline_ms: u64,
    rebind_deadline_ms: u64,
    expiry_deadline_ms: u64,
    last_sent_ms: u64,
    phase: Phase,
    payload: Vec<u8>,
    dst: Ipv4Addr,
}

impl DhcpRuntime {
    /// Create a bound runtime from the boot lease.
    pub(crate) fn new(
        client: DhcpClient,
        lease: DhcpLease,
        current: NetConfig,
        mac: kernel_net::MacAddr,
        now_ms: u64,
    ) -> Self {
        let timers = client.timers();
        let (renew, rebind, expiry) = deadlines(now_ms, timers);
        Self {
            mac,
            client,
            lease,
            current,
            timers,
            acquired_ms: now_ms,
            renew_deadline_ms: renew,
            rebind_deadline_ms: rebind,
            expiry_deadline_ms: expiry,
            last_sent_ms: 0,
            phase: Phase::Bound,
            payload: Vec::new(),
            dst: Ipv4Addr::BROADCAST,
        }
    }

    fn next_xid(&self, now_ms: u64) -> u32 {
        let now = now_ms.wrapping_add(u64::from(self.phase as u8).wrapping_mul(0x9e37));
        let xid = transaction_id(self.mac, now);
        if xid == 0 { 1 } else { xid }
    }

    fn refresh_deadlines(&mut self, now_ms: u64) {
        self.timers = self.client.timers();
        let (renew, rebind, expiry) = deadlines(now_ms, self.timers);
        self.acquired_ms = now_ms;
        self.renew_deadline_ms = renew;
        self.rebind_deadline_ms = rebind;
        self.expiry_deadline_ms = expiry;
    }

    fn send_discover(&mut self, now_ms: u64) -> Option<DhcpAction> {
        let xid = self.next_xid(now_ms);
        let Ok(payload) = self.client.start(xid) else {
            return None;
        };
        self.phase = Phase::Selecting;
        self.payload = payload.clone();
        self.dst = Ipv4Addr::BROADCAST;
        self.last_sent_ms = now_ms;
        Some(DhcpAction::Send {
            payload,
            dst: self.dst,
        })
    }

    /// Advance timers and return actions to perform at `now_ms`.
    pub(crate) fn poll(&mut self, now_ms: u64) -> Vec<DhcpAction> {
        let mut actions = Vec::new();
        match self.phase {
            Phase::Bound => {
                if self.timers.is_some() && now_ms >= self.renew_deadline_ms {
                    let xid = self.next_xid(now_ms);
                    if let Ok(payload) = self.client.renew(xid) {
                        self.phase = Phase::Renewing;
                        self.payload = payload.clone();
                        self.dst = self
                            .lease
                            .server_id
                            .or(Some(self.current.gateway))
                            .unwrap_or(Ipv4Addr::BROADCAST);
                        self.last_sent_ms = now_ms;
                        actions.push(DhcpAction::Send {
                            payload,
                            dst: self.dst,
                        });
                    }
                }
            }
            Phase::Renewing => {
                if now_ms >= self.rebind_deadline_ms {
                    let xid = self.next_xid(now_ms);
                    if let Ok(payload) = self.client.rebind(xid) {
                        self.phase = Phase::Rebinding;
                        self.payload = payload.clone();
                        self.dst = Ipv4Addr::BROADCAST;
                        self.last_sent_ms = now_ms;
                        actions.push(DhcpAction::Send {
                            payload,
                            dst: self.dst,
                        });
                    }
                } else if now_ms >= self.last_sent_ms.saturating_add(RENEW_RETRY_MS) {
                    self.last_sent_ms = now_ms;
                    actions.push(DhcpAction::Send {
                        payload: self.payload.clone(),
                        dst: self.dst,
                    });
                }
            }
            Phase::Rebinding => {
                if now_ms >= self.expiry_deadline_ms {
                    if let Some(action) = self.send_discover(now_ms) {
                        actions.push(action);
                    }
                } else if now_ms >= self.last_sent_ms.saturating_add(RENEW_RETRY_MS) {
                    self.last_sent_ms = now_ms;
                    actions.push(DhcpAction::Send {
                        payload: self.payload.clone(),
                        dst: self.dst,
                    });
                }
            }
            Phase::Selecting | Phase::Requesting => {
                if now_ms >= self.last_sent_ms.saturating_add(DISCOVER_RETRY_MS) {
                    self.last_sent_ms = now_ms;
                    actions.push(DhcpAction::Send {
                        payload: self.payload.clone(),
                        dst: self.dst,
                    });
                }
            }
        }
        actions
    }

    /// Feed one UDP payload received on port 68 from the DHCP server.
    pub(crate) fn on_reply(&mut self, payload: &[u8], now_ms: u64) -> Vec<DhcpAction> {
        let mut actions = Vec::new();
        let event = match self.client.on_packet(payload) {
            Ok(event) => event,
            Err(_) => return actions,
        };
        match event {
            DhcpEvent::Offer => {
                if self.phase == Phase::Selecting
                    && let Ok(request) = self.client.request()
                {
                    self.phase = Phase::Requesting;
                    self.payload = request.clone();
                    self.dst = Ipv4Addr::BROADCAST;
                    self.last_sent_ms = now_ms;
                    actions.push(DhcpAction::Send {
                        payload: request,
                        dst: self.dst,
                    });
                }
            }
            DhcpEvent::Ack => {
                if let Some(lease) = self.client.lease() {
                    self.lease = lease;
                    self.refresh_deadlines(now_ms);
                    let next = apply_lease(self.current, lease);
                    self.phase = Phase::Bound;
                    self.last_sent_ms = 0;
                    if next != self.current {
                        self.current = next;
                        actions.push(DhcpAction::Apply(next));
                    }
                }
            }
            DhcpEvent::Nak => {
                if let Some(action) = self.send_discover(now_ms) {
                    actions.push(action);
                }
            }
            DhcpEvent::Ignored => {}
        }
        actions
    }

    #[cfg(test)]
    fn phase(&self) -> Phase {
        self.phase
    }
}

fn deadlines(now_ms: u64, timers: Option<DhcpTimers>) -> (u64, u64, u64) {
    let Some(timers) = timers else {
        return (u64::MAX, u64::MAX, u64::MAX);
    };
    (
        now_ms.saturating_add(u64::from(timers.t1_secs).saturating_mul(1_000)),
        now_ms.saturating_add(u64::from(timers.t2_secs).saturating_mul(1_000)),
        now_ms.saturating_add(u64::from(timers.lease_secs).saturating_mul(1_000)),
    )
}

/// Global runtime installed after a successful boot DHCP probe.
static RUNTIME: SpinLock<Option<DhcpRuntime>> = SpinLock::new(None);

/// Install the renewal tracker after the boot probe bound a lease.
pub(crate) fn install(
    client: DhcpClient,
    lease: DhcpLease,
    current: NetConfig,
    mac: kernel_net::MacAddr,
    now_ms: u64,
) {
    *RUNTIME.lock() = Some(DhcpRuntime::new(client, lease, current, mac, now_ms));
}

/// Drain DHCP replies and drive renewal/rebinding against the live stack.
///
/// Returns `true` when any send, receive or lease application happened. A
/// changed configuration is also written to `config_update` so the caller can
/// refresh the boot snapshot and netlink inventory outside the stack lock.
pub(crate) fn service(
    stack: &mut NetStack<Nic>,
    now_ms: u64,
    config_update: &mut Option<NetConfig>,
) -> bool {
    let mut activity = false;
    let mut actions = Vec::new();
    {
        let mut slot = RUNTIME.lock();
        let Some(runtime) = slot.as_mut() else {
            return false;
        };
        let mut buffer = [0u8; DHCP_BUFFER_LEN];
        loop {
            match stack.udp_recv(DHCP_CLIENT_PORT, &mut buffer) {
                Ok(Some((_src, src_port, len))) if src_port == DHCP_SERVER_PORT => {
                    activity = true;
                    actions.extend(runtime.on_reply(&buffer[..len], now_ms));
                }
                Ok(Some(_)) => {
                    // Ignore replies from another port.
                }
                Ok(None) | Err(_) => break,
            }
        }
        actions.extend(runtime.poll(now_ms));
    }
    for action in actions {
        match action {
            DhcpAction::Send { payload, dst } => {
                if stack
                    .udp_send(DHCP_CLIENT_PORT, dst, DHCP_SERVER_PORT, &payload)
                    .is_ok()
                {
                    activity = true;
                }
            }
            DhcpAction::Apply(config) => {
                stack.set_config(config);
                *config_update = Some(config);
                activity = true;
            }
        }
    }
    activity
}

#[cfg(test)]
mod tests {
    use super::*;
    use kernel_net::dhcp::{DHCP_BOOTREPLY, DhcpHeader, DhcpMessage, DhcpMessageType, DhcpOptions};
    use kernel_net::{DhcpClientState, MacAddr};

    const MAC: MacAddr = MacAddr::new([0x02, 0, 0, 0, 0, 0x42]);
    const SERVER: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
    const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);

    fn config() -> NetConfig {
        NetConfig {
            ip: CLIENT,
            prefix_len: 24,
            gateway: SERVER,
            dns: Some(Ipv4Addr::new(10, 0, 2, 3)),
        }
    }

    fn lease(secs: u32) -> DhcpLease {
        DhcpLease {
            ip: CLIENT,
            subnet_mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
            router: Some(SERVER),
            dns: Some(Ipv4Addr::new(10, 0, 2, 3)),
            lease_time: Some(secs),
            server_id: Some(SERVER),
        }
    }

    fn bound_client(xid: u32, lease_secs: u32) -> DhcpClient {
        let mut client = DhcpClient::new(MAC);
        client.start(xid).unwrap();
        let offer = message(DhcpMessageType::Offer, xid, CLIENT, lease_secs, None);
        client.on_packet(&offer).unwrap();
        client.request().unwrap();
        let ack = message(DhcpMessageType::Ack, xid, CLIENT, lease_secs, None);
        client.on_packet(&ack).unwrap();
        assert_eq!(client.state(), DhcpClientState::Bound);
        client
    }

    fn message(
        kind: DhcpMessageType,
        xid: u32,
        yiaddr: Ipv4Addr,
        lease_secs: u32,
        dns: Option<Ipv4Addr>,
    ) -> Vec<u8> {
        let mut header = DhcpHeader {
            op: DHCP_BOOTREPLY,
            htype: 1,
            hlen: 6,
            xid,
            yiaddr,
            ..DhcpHeader::default()
        };
        header.chaddr[..6].copy_from_slice(&MAC.octets());
        let options = DhcpOptions {
            message_type: Some(kind),
            server_id: Some(SERVER),
            subnet_mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
            router: Some(SERVER),
            dns: dns.or(Some(Ipv4Addr::new(10, 0, 2, 3))),
            lease_time: Some(lease_secs),
            ..DhcpOptions::default()
        };
        let message = DhcpMessage { header, options };
        message.encode().unwrap()
    }

    #[test]
    fn renews_at_t1_and_rebinds_at_t2_then_rediscovers_on_expiry() {
        let mut runtime = DhcpRuntime::new(bound_client(1, 100), lease(100), config(), MAC, 0);
        // T1 = 50 s.
        assert!(runtime.poll(49_999).is_empty());
        let actions = runtime.poll(50_000);
        assert_eq!(actions.len(), 1);
        match &actions[0] {
            DhcpAction::Send { payload, dst } => {
                assert_eq!(*dst, SERVER);
                let parsed = DhcpMessage::parse(payload).unwrap();
                assert_eq!(parsed.header.ciaddr, CLIENT);
                assert_eq!(parsed.options.message_type, Some(DhcpMessageType::Request));
            }
            other => panic!("unexpected action {other:?}"),
        }
        assert_eq!(runtime.phase(), Phase::Renewing);
        // Retransmission interval.
        assert!(runtime.poll(51_999).is_empty());
        assert_eq!(runtime.poll(52_000).len(), 1);
        // T2 = 87.5 s -> rebind broadcast.
        let actions = runtime.poll(87_500);
        assert_eq!(actions.len(), 1);
        match &actions[0] {
            DhcpAction::Send { payload, dst } => {
                assert_eq!(*dst, Ipv4Addr::BROADCAST);
                let parsed = DhcpMessage::parse(payload).unwrap();
                assert_ne!(parsed.header.flags & 0x8000, 0);
            }
            other => panic!("unexpected action {other:?}"),
        }
        assert_eq!(runtime.phase(), Phase::Rebinding);
        // Lease expiry -> fresh DISCOVER.
        let actions = runtime.poll(100_000);
        assert_eq!(actions.len(), 1);
        match &actions[0] {
            DhcpAction::Send { payload, dst } => {
                assert_eq!(*dst, Ipv4Addr::BROADCAST);
                let parsed = DhcpMessage::parse(payload).unwrap();
                assert_eq!(parsed.options.message_type, Some(DhcpMessageType::Discover));
            }
            other => panic!("unexpected action {other:?}"),
        }
        assert_eq!(runtime.phase(), Phase::Selecting);
    }

    #[test]
    fn renewal_ack_applies_new_dns_and_resets_timers() {
        let mut runtime = DhcpRuntime::new(bound_client(7, 100), lease(100), config(), MAC, 0);
        let actions = runtime.poll(50_000);
        let xid = match &actions[0] {
            DhcpAction::Send { payload, .. } => DhcpMessage::parse(payload).unwrap().header.xid,
            _ => panic!("expected send"),
        };
        let mut ack = message(
            DhcpMessageType::Ack,
            xid,
            CLIENT,
            200,
            Some(Ipv4Addr::new(10, 0, 2, 9)),
        );
        // Renewal ACK echoes ciaddr and may leave yiaddr unspecified; patch
        // the header fields by rebuilding the message.
        let mut parsed = DhcpMessage::parse(&ack).unwrap();
        parsed.header.ciaddr = CLIENT;
        parsed.header.yiaddr = Ipv4Addr::ANY;
        ack = parsed.encode().unwrap();
        let actions = runtime.on_reply(&ack, 60_000);
        assert_eq!(actions.len(), 1);
        match &actions[0] {
            DhcpAction::Apply(config) => {
                assert_eq!(config.dns, Some(Ipv4Addr::new(10, 0, 2, 9)));
                assert_eq!(config.ip, CLIENT);
            }
            other => panic!("expected apply, got {other:?}"),
        }
        assert_eq!(runtime.phase(), Phase::Bound);
        // New T1 timer is now 100 s after the renewal at t=60 s.
        assert!(runtime.poll(159_999).is_empty());
        assert_eq!(runtime.poll(160_000).len(), 1);
    }

    #[test]
    fn renewal_nak_restarts_discovery() {
        let mut runtime = DhcpRuntime::new(bound_client(3, 100), lease(100), config(), MAC, 0);
        let actions = runtime.poll(50_000);
        let xid = match &actions[0] {
            DhcpAction::Send { payload, .. } => DhcpMessage::parse(payload).unwrap().header.xid,
            _ => panic!("expected send"),
        };
        let nak = {
            let mut header = DhcpHeader {
                op: DHCP_BOOTREPLY,
                htype: 1,
                hlen: 6,
                xid,
                ..DhcpHeader::default()
            };
            header.chaddr[..6].copy_from_slice(&MAC.octets());
            let msg = DhcpMessage {
                header,
                options: DhcpOptions {
                    message_type: Some(DhcpMessageType::Nak),
                    server_id: Some(SERVER),
                    ..DhcpOptions::default()
                },
            };
            msg.encode().unwrap()
        };
        let actions = runtime.on_reply(&nak, 51_000);
        assert_eq!(actions.len(), 1);
        assert_eq!(runtime.phase(), Phase::Selecting);
        match &actions[0] {
            DhcpAction::Send { payload, .. } => {
                assert_eq!(
                    DhcpMessage::parse(payload).unwrap().options.message_type,
                    Some(DhcpMessageType::Discover)
                );
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}
