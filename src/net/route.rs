//! Dynamic `NETLINK_ROUTE` inventory provider backed by the active NIC.
//!
//! The provider reports the loopback interface and, when the network stack is
//! up, the active Ethernet interface with its MAC address, MTU, flags and
//! configured IPv4 address. Link/address mutations remain `EOPNOTSUPP` except
//! for the loopback overlay handled by `kernel-net`; hotplug broadcasts are
//! emitted when the stack is published at boot.

use alloc::string::String;
use alloc::sync::Arc;

use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_net::addr::{Ipv4Addr, MacAddr};
use kernel_net::netdev::NetDevice;
use kernel_net::netlink::{
    IF_OPER_DOWN, IF_OPER_UP, IFF_UP, RT_SCOPE_LINK, RT_SCOPE_UNIVERSE, RT_TABLE_MAIN, RTN_UNICAST,
    RTPROT_BOOT, RouteAddr, RouteEntry, RouteIp, RouteLink, RouteNeighbor, RouteProvider,
    RouteSnapshot, set_route_provider,
};

use super::{STACK, active_config};

/// Inventory provider installed in `kernel-net`'s route state.
pub(crate) struct KernelRouteProvider;

/// One active interface snapshot copied out from the stack lock.
#[derive(Clone)]
struct InterfaceInfo {
    name: String,
    mac: MacAddr,
    mtu: u32,
    flags: u32,
    ip: Ipv4Addr,
    prefix_len: u8,
    gateway: Ipv4Addr,
}

fn build_snapshot(interface: Option<InterfaceInfo>) -> RouteSnapshot {
    let mut snapshot = RouteSnapshot::loopback();
    if let Some(info) = interface {
        let mut link = RouteLink::ethernet(2, &info.name, info.mac);
        link.mtu = info.mtu;
        link.flags = info.flags;
        link.operstate = if info.flags & IFF_UP != 0 {
            IF_OPER_UP
        } else {
            IF_OPER_DOWN
        };
        snapshot.links.push(link);
        if info.ip != Ipv4Addr::ANY {
            let mut addr = RouteAddr::ipv4(2, info.ip, info.prefix_len);
            addr.label = String::from(&info.name);
            snapshot.addrs.push(addr);
            let prefix = u32::from(info.prefix_len.min(32));
            let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
            let network = Ipv4Addr::from_u32(info.ip.to_u32() & mask);
            snapshot.routes.push(RouteEntry {
                family: kernel_net::netlink::AF_INET,
                destination: RouteIp::V4(network),
                prefix_len: info.prefix_len.min(32),
                tos: 0,
                table: RT_TABLE_MAIN,
                protocol: RTPROT_BOOT,
                scope: RT_SCOPE_LINK,
                route_type: RTN_UNICAST,
                flags: 0,
                ifindex: 2,
                gateway: None,
                priority: 0,
                prefsrc: Some(RouteIp::V4(info.ip)),
            });
            if info.gateway != Ipv4Addr::ANY {
                snapshot.routes.push(RouteEntry {
                    family: kernel_net::netlink::AF_INET,
                    destination: RouteIp::V4(Ipv4Addr::ANY),
                    prefix_len: 0,
                    tos: 0,
                    table: RT_TABLE_MAIN,
                    protocol: RTPROT_BOOT,
                    scope: RT_SCOPE_UNIVERSE,
                    route_type: RTN_UNICAST,
                    flags: 0,
                    ifindex: 2,
                    gateway: Some(RouteIp::V4(info.gateway)),
                    priority: 0,
                    prefsrc: None,
                });
            }
        }
    }
    snapshot
}

fn current_interface() -> Option<InterfaceInfo> {
    let guard = STACK.lock();
    let stack = guard.as_ref()?;
    let device = stack.device();
    let config = active_config();
    Some(InterfaceInfo {
        name: String::from(device.name()),
        mac: device.mac(),
        mtu: u32::try_from(device.mtu()).unwrap_or(1500),
        flags: device.flags().bits(),
        ip: config.ip,
        prefix_len: config.prefix_len,
        gateway: config.gateway,
    })
}

fn current_neighbors() -> alloc::vec::Vec<RouteNeighbor> {
    let guard = STACK.lock();
    let Some(stack) = guard.as_ref() else {
        return alloc::vec::Vec::new();
    };
    stack
        .arp_cache()
        .entries()
        .iter()
        .map(|entry| RouteNeighbor::ipv4(2, entry.ip, entry.mac))
        .collect()
}

impl RouteProvider for KernelRouteProvider {
    fn snapshot(&self) -> RouteSnapshot {
        let mut snapshot = build_snapshot(current_interface());
        snapshot.neighbors = current_neighbors();
        snapshot
    }

    fn set_link_flags(&self, ifindex: u32, _flags: u32) -> KernelResult<()> {
        if ifindex == kernel_net::netlink::DEFAULT_LOOPBACK_IFINDEX {
            return Err(KernelError::Abi(kernel_abi::Errno::EOPNOTSUPP));
        }
        if self.snapshot().link(ifindex).is_none() {
            return Err(KernelError::Abi(kernel_abi::Errno::ENODEV));
        }
        Ok(())
    }

    fn add_addr(&self, addr: &RouteAddr) -> KernelResult<()> {
        let snapshot = self.snapshot();
        if snapshot.link(addr.ifindex).is_none() {
            return Err(KernelError::Abi(kernel_abi::Errno::ENODEV));
        }
        Ok(())
    }

    fn del_addr(&self, addr: &RouteAddr) -> KernelResult<()> {
        let snapshot = self.snapshot();
        if snapshot.link(addr.ifindex).is_none() {
            return Err(KernelError::Abi(kernel_abi::Errno::ENODEV));
        }
        Ok(())
    }

    fn add_route(&self, route: &RouteEntry) -> KernelResult<()> {
        if route.ifindex != 0 && self.snapshot().link(route.ifindex).is_none() {
            return Err(KernelError::Abi(kernel_abi::Errno::ENODEV));
        }
        Ok(())
    }

    fn del_route(&self, _route: &RouteEntry) -> KernelResult<()> {
        Ok(())
    }

    fn add_neighbor(&self, neighbor: &RouteNeighbor) -> KernelResult<()> {
        if self.snapshot().link(neighbor.ifindex).is_none() {
            return Err(KernelError::Abi(kernel_abi::Errno::ENODEV));
        }
        Ok(())
    }

    fn del_neighbor(&self, _neighbor: &RouteNeighbor) -> KernelResult<()> {
        Ok(())
    }
}

static PROVIDER: SpinLock<Option<Arc<KernelRouteProvider>>> = SpinLock::new(None);

/// Install the kernel route provider exactly once.
pub(crate) fn install_provider() {
    let mut slot = PROVIDER.lock();
    if slot.is_some() {
        return;
    }
    let provider = Arc::new(KernelRouteProvider);
    *slot = Some(Arc::clone(&provider));
    drop(slot);
    set_route_provider(provider);
}

/// Publish link/address `add` notifications for the current inventory.
pub(crate) fn broadcast_inventory() {
    let snapshot = build_snapshot(current_interface());
    for link in &snapshot.links {
        kernel_net::broadcast_route_link(link, true);
    }
    for addr in &snapshot.addrs {
        kernel_net::broadcast_route_addr(addr, true);
    }
    for route in &snapshot.routes {
        kernel_net::broadcast_route_entry(route, true);
    }
    crate::process::wake_net_waiters();
}

/// Build a deterministic snapshot for host tests without a live NIC.
#[cfg(test)]
pub(crate) fn test_snapshot(
    interface: Option<(String, [u8; 6], u32, u32, Ipv4Addr, u8)>,
) -> RouteSnapshot {
    build_snapshot(
        interface.map(|(name, mac, mtu, flags, ip, prefix_len)| InterfaceInfo {
            name,
            mac: MacAddr::new(mac),
            mtu,
            flags,
            ip,
            prefix_len,
            gateway: Ipv4Addr::new(10, 0, 2, 2),
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_without_interface_is_loopback_only() {
        let snapshot = build_snapshot(None);
        assert_eq!(snapshot.links.len(), 1);
        assert_eq!(snapshot.links[0].name, "lo");
        assert_eq!(snapshot.addrs.len(), 2);
        assert_eq!(snapshot.routes.len(), 2);
    }

    #[test]
    fn snapshot_with_interface_reports_link_and_address() {
        let snapshot = test_snapshot(Some((
            String::from("eth0"),
            [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
            1500,
            IFF_UP | 0x2 | 0x1000,
            Ipv4Addr::new(10, 0, 2, 15),
            24,
        )));
        assert_eq!(snapshot.links.len(), 2);
        let eth = &snapshot.links[1];
        assert_eq!(eth.ifindex, 2);
        assert_eq!(eth.name, "eth0");
        assert_eq!(eth.mtu, 1500);
        assert_eq!(eth.operstate, IF_OPER_UP);
        let addr = snapshot
            .addrs
            .iter()
            .find(|addr| addr.ifindex == 2)
            .expect("interface address");
        assert_eq!(
            addr.address,
            kernel_net::netlink::RouteIp::V4(Ipv4Addr::new(10, 0, 2, 15))
        );
        assert_eq!(addr.prefix_len, 24);
        assert_eq!(addr.label, "eth0");
        assert_eq!(snapshot.routes.len(), 4);
        let connected = snapshot
            .routes
            .iter()
            .find(|route| route.prefix_len == 24)
            .expect("connected route");
        assert_eq!(
            connected.destination,
            RouteIp::V4(Ipv4Addr::new(10, 0, 2, 0))
        );
        assert_eq!(connected.ifindex, 2);
        assert_eq!(connected.protocol, RTPROT_BOOT);
        let default = snapshot
            .routes
            .iter()
            .find(|route| route.prefix_len == 0)
            .expect("default route");
        assert_eq!(
            default.gateway,
            Some(RouteIp::V4(Ipv4Addr::new(10, 0, 2, 2)))
        );
        assert_eq!(default.ifindex, 2);
    }
}
