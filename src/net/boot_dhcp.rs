//! Synchronous boot DHCP probe and configuration decision.
//!
//! The probe runs inside [`super::init`], after the NIC is selected
//! (virtio-net or e1000e) and before the stack is published to userland. It sends DISCOVER
//! from UDP port 68 to the broadcast address `255.255.255.255:67` through the
//! real stack (with no IP configured), drains the NIC in a bounded loop,
//! completes REQUEST/ACK with [`DhcpClient`](kernel_net::DhcpClient) and
//! returns the [`DhcpLease`].
//!
//! If no ACK arrives within the budget (timer ticks, or a maximum poll count
//! when the timer is missing or frozen), the caller keeps the static QEMU
//! user-mode configuration as fallback. The module also holds the pure helpers
//! (lease application, fallback decision and `resolv.conf` rendering) so they
//! can be tested on the host.

use alloc::format;
use alloc::string::String;

use kernel_core::KernelResult;
use kernel_core::arch::monotonic_nanos;
use kernel_net::{
    DhcpClient, DhcpEvent, DhcpLease, Ipv4Addr, MacAddr, NetConfig, NetDevice, NetStack,
};

/// Wall-clock probe window; bridges with STP take a few seconds to start
/// forwarding guest frames.
const PROBE_NANOS: u64 = 7_000_000_000;
/// Interval between DHCP retransmissions.
const RETRY_NANOS: u64 = 500_000_000;
/// Hard poll budget used when the monotonic clock does not advance.
const PROBE_POLL_BUDGET: u32 = 12_000_000;
/// Polls between retransmissions when the monotonic clock does not advance.
const RETRY_POLLS: u32 = 500_000;
/// Buffer for one DHCP datagram; the BOOTP header and options fit.
const DHCP_BUFFER_LEN: usize = 1024;
/// Kavrion transaction id salt mixed with the clock.
const XID_SALT: u32 = 0x4b56_0001;

/// Source of the active boot network configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BootSource {
    /// The configuration came from a DHCP ACK.
    Dhcp,
    /// The probe failed and the static QEMU configuration is kept.
    StaticFallback,
}

/// Effective interface configuration and how it was obtained.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BootNetwork {
    pub config: NetConfig,
    pub source: BootSource,
}

impl BootNetwork {
    /// Build the boot configuration from the probe result: an applied lease or
    /// the intact static fallback.
    pub(crate) fn decide(lease: Option<DhcpLease>, fallback: NetConfig) -> Self {
        match lease {
            Some(lease) => Self {
                config: apply_lease(fallback, lease),
                source: BootSource::Dhcp,
            },
            None => Self {
                config: fallback,
                source: BootSource::StaticFallback,
            },
        }
    }

    /// Boot log line, following the `kernel: ...` style.
    pub(crate) fn log_line(&self) -> String {
        match self.source {
            BootSource::Dhcp => {
                let dns = self
                    .config
                    .dns
                    .map_or_else(|| String::from("none"), |dns| format!("{dns}"));
                format!(
                    "kernel: dhcp lease ip={} gw={} dns={}\n",
                    self.config.ip, self.config.gateway, dns
                )
            }
            BootSource::StaticFallback => String::from("kernel: dhcp fallback static\n"),
        }
    }

    /// Contents of `/etc/resolv.conf`, or `None` when there is no DNS.
    pub(crate) fn resolv_conf(&self) -> Option<String> {
        self.config.dns.map(|dns| format!("nameserver {dns}\n"))
    }
}

/// Apply the lease over the fallback, keeping static prefix, gateway and DNS
/// when the ACK omits those options or carries a non-contiguous mask.
pub(crate) fn apply_lease(fallback: NetConfig, lease: DhcpLease) -> NetConfig {
    NetConfig {
        ip: lease.ip,
        prefix_len: lease
            .subnet_mask
            .and_then(prefix_from_mask)
            .unwrap_or(fallback.prefix_len),
        gateway: lease.router.unwrap_or(fallback.gateway),
        dns: lease.dns.or(fallback.dns),
    }
}

/// Prefix length of a contiguous mask, or `None` when it is not contiguous.
pub(crate) fn prefix_from_mask(mask: Ipv4Addr) -> Option<u8> {
    let bits = mask.to_u32();
    let prefix = bits.leading_ones();
    let expected = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
    if bits == expected {
        Some(prefix as u8)
    } else {
        None
    }
}

/// Bounded DHCP probe over the temporary boot stack.
///
/// Returns the bound client and lease from the ACK, or `None` when the probe
/// cannot emit the message, receives a NAK or exhausts the window. The caller
/// decides the fallback and installs the client into the runtime renewal
/// tracker.
pub(crate) fn probe<D: NetDevice>(
    stack: &mut NetStack<D>,
    mac: MacAddr,
) -> Option<(DhcpClient, DhcpLease)> {
    if stack.udp_bind(DHCP_CLIENT_PORT).is_err() {
        return None;
    }
    let mut client = DhcpClient::new(mac);
    let mut payload = client.start(transaction_id(mac, monotonic_nanos())).ok()?;
    if send(stack, &payload).is_err() {
        return None;
    }

    let started = monotonic_nanos();
    let mut sent_at_time = started;
    let mut sent_at_poll = 0u32;
    let mut polls = 0u32;
    let mut buffer = [0u8; DHCP_BUFFER_LEN];

    loop {
        polls = polls.saturating_add(1);
        stack.poll();
        while let Ok(Some((_src, _src_port, len))) = stack.udp_recv(DHCP_CLIENT_PORT, &mut buffer) {
            match client.on_packet(&buffer[..len]) {
                Ok(DhcpEvent::Offer) => match client.request() {
                    Ok(request) => {
                        if send(stack, &request).is_err() {
                            return None;
                        }
                        payload = request;
                        sent_at_time = monotonic_nanos();
                        sent_at_poll = polls;
                    }
                    Err(_) => return None,
                },
                Ok(DhcpEvent::Ack) => {
                    let lease = client.lease()?;
                    return Some((client, lease));
                }
                Ok(DhcpEvent::Nak) => {
                    // A NAK restarts the transaction with a fresh xid.
                    payload = client.start(transaction_id(mac, monotonic_nanos())).ok()?;
                    if send(stack, &payload).is_err() {
                        return None;
                    }
                    sent_at_time = monotonic_nanos();
                    sent_at_poll = polls;
                }
                Ok(DhcpEvent::Ignored) | Err(_) => {}
            }
        }

        let now = monotonic_nanos();
        let elapsed = now.saturating_sub(started);
        if elapsed >= PROBE_NANOS || (elapsed == 0 && polls >= PROBE_POLL_BUDGET) {
            return None;
        }
        if now.saturating_sub(sent_at_time) >= RETRY_NANOS
            || (elapsed == 0 && polls.wrapping_sub(sent_at_poll) >= RETRY_POLLS)
        {
            if send(stack, &payload).is_err() {
                return None;
            }
            sent_at_time = now;
            sent_at_poll = polls;
        }
        core::hint::spin_loop();
    }
}

/// Transaction xid derived from the MAC and the clock, without extra state.
pub(crate) fn transaction_id(mac: MacAddr, now: u64) -> u32 {
    let mut mac_part = 0u32;
    for byte in mac.octets() {
        mac_part = mac_part.rotate_left(5) ^ u32::from(byte);
    }
    mac_part ^ (now as u32).rotate_left(16) ^ XID_SALT
}

/// Send one DHCP message from port 68 to the server broadcast address.
fn send<D: NetDevice>(stack: &mut NetStack<D>, payload: &[u8]) -> KernelResult<()> {
    stack.udp_send(
        DHCP_CLIENT_PORT,
        Ipv4Addr::BROADCAST,
        DHCP_SERVER_PORT,
        payload,
    )
}

/// BOOTP/DHCP client port.
const DHCP_CLIENT_PORT: u16 = kernel_net::dhcp::DHCP_CLIENT_PORT;
/// BOOTP/DHCP server port.
const DHCP_SERVER_PORT: u16 = kernel_net::dhcp::DHCP_SERVER_PORT;

#[cfg(test)]
mod tests {
    use super::*;

    fn fallback() -> NetConfig {
        NetConfig {
            ip: Ipv4Addr::new(10, 0, 2, 15),
            prefix_len: 24,
            gateway: Ipv4Addr::new(10, 0, 2, 2),
            dns: Some(Ipv4Addr::new(10, 0, 2, 3)),
        }
    }

    fn lease() -> DhcpLease {
        DhcpLease {
            ip: Ipv4Addr::new(192, 168, 1, 50),
            subnet_mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
            router: Some(Ipv4Addr::new(192, 168, 1, 1)),
            dns: Some(Ipv4Addr::new(192, 168, 1, 53)),
            lease_time: Some(3600),
            server_id: Some(Ipv4Addr::new(192, 168, 1, 1)),
        }
    }

    #[test]
    fn lease_updates_address_mask_gateway_and_dns() {
        let boot = BootNetwork::decide(Some(lease()), fallback());
        assert_eq!(boot.source, BootSource::Dhcp);
        assert_eq!(boot.config.ip, Ipv4Addr::new(192, 168, 1, 50));
        assert_eq!(boot.config.prefix_len, 24);
        assert_eq!(boot.config.gateway, Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(boot.config.dns, Some(Ipv4Addr::new(192, 168, 1, 53)));
        assert_eq!(
            boot.log_line(),
            "kernel: dhcp lease ip=192.168.1.50 gw=192.168.1.1 dns=192.168.1.53\n"
        );
    }

    #[test]
    fn lease_can_use_a_longer_prefix() {
        let mut lease = lease();
        lease.subnet_mask = Some(Ipv4Addr::new(255, 255, 255, 252));
        let boot = BootNetwork::decide(Some(lease), fallback());
        assert_eq!(boot.config.prefix_len, 30);
    }

    #[test]
    fn missing_lease_options_keep_static_router_and_dns() {
        let mut lease = lease();
        lease.subnet_mask = None;
        lease.router = None;
        lease.dns = None;
        let boot = BootNetwork::decide(Some(lease), fallback());
        assert_eq!(boot.config.prefix_len, 24);
        assert_eq!(boot.config.gateway, fallback().gateway);
        assert_eq!(boot.config.dns, fallback().dns);
        assert_eq!(
            boot.log_line(),
            "kernel: dhcp lease ip=192.168.1.50 gw=10.0.2.2 dns=10.0.2.3\n"
        );
    }

    #[test]
    fn non_contiguous_mask_keeps_fallback_prefix() {
        let mut lease = lease();
        lease.subnet_mask = Some(Ipv4Addr::new(255, 0, 255, 0));
        let boot = BootNetwork::decide(Some(lease), fallback());
        assert_eq!(boot.config.prefix_len, 24);
    }

    #[test]
    fn prefix_from_mask_accepts_contiguous_masks() {
        assert_eq!(prefix_from_mask(Ipv4Addr::new(0, 0, 0, 0)), Some(0));
        assert_eq!(prefix_from_mask(Ipv4Addr::new(255, 0, 0, 0)), Some(8));
        assert_eq!(prefix_from_mask(Ipv4Addr::new(255, 255, 0, 0)), Some(16));
        assert_eq!(prefix_from_mask(Ipv4Addr::new(255, 255, 255, 0)), Some(24));
        assert_eq!(
            prefix_from_mask(Ipv4Addr::new(255, 255, 255, 252)),
            Some(30)
        );
        assert_eq!(
            prefix_from_mask(Ipv4Addr::new(255, 255, 255, 255)),
            Some(32)
        );
        assert_eq!(prefix_from_mask(Ipv4Addr::new(255, 0, 255, 0)), None);
        assert_eq!(prefix_from_mask(Ipv4Addr::new(0, 255, 0, 0)), None);
    }

    #[test]
    fn failed_probe_keeps_the_static_fallback() {
        let boot = BootNetwork::decide(None, fallback());
        assert_eq!(boot.source, BootSource::StaticFallback);
        assert_eq!(boot.config, fallback());
        assert_eq!(boot.log_line(), "kernel: dhcp fallback static\n");
        assert_eq!(
            boot.resolv_conf(),
            Some(String::from("nameserver 10.0.2.3\n"))
        );
    }

    #[test]
    fn resolv_conf_renders_the_active_dns() {
        let boot = BootNetwork::decide(Some(lease()), fallback());
        assert_eq!(
            boot.resolv_conf(),
            Some(String::from("nameserver 192.168.1.53\n"))
        );
        let mut no_dns = fallback();
        no_dns.dns = None;
        let boot = BootNetwork::decide(None, no_dns);
        assert_eq!(boot.resolv_conf(), None);
    }

    #[test]
    fn transaction_id_changes_with_the_clock_and_mac() {
        let mac = MacAddr::new([0x02, 0, 0x5e, 0x10, 0, 1]);
        let other = MacAddr::new([0x02, 0, 0x5e, 0x10, 0, 2]);
        assert_ne!(transaction_id(mac, 0), transaction_id(mac, 1));
        assert_ne!(transaction_id(mac, 7), transaction_id(other, 7));
    }
}
