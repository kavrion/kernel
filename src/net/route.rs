//! Dynamic `NETLINK_ROUTE` inventory provider backed by the active NIC.
//!
//! The provider reports the loopback interface and, when the network stack is
//! up, the active Ethernet interface with its MAC address, MTU, flags and
//! configured IPv4 address. Mutations (`ip link`, `ip addr`, `ip route`,
//! `ip neigh`) update a mutable overlay, apply reachable changes to the live
//! [`NetStack`](kernel_net::NetStack) configuration/FIB/ARP cache and trigger
//! the corresponding rtnetlink broadcasts.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_net::addr::{Ipv4Addr, MacAddr};
use kernel_net::netdev::NetDevice;
use kernel_net::netlink::{
    AF_INET, AF_INET6, IF_OPER_DOWN, IF_OPER_UP, IFF_RUNNING, IFF_UP, RT_SCOPE_LINK,
    RT_SCOPE_UNIVERSE, RT_TABLE_MAIN, RTN_UNICAST, RTPROT_KERNEL, RouteAddr, RouteEntry, RouteIp,
    RouteLink, RouteNeighbor, RouteProvider, RouteSnapshot, set_route_provider,
};

use super::{STACK, active_config, set_active_config};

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
    dns: Option<Ipv4Addr>,
}

/// Mutable overlay created on the first rtnetlink mutation.
#[derive(Clone, Default)]
struct RouteOverlay {
    initialized: bool,
    flags: u32,
    addrs: Vec<RouteAddr>,
    routes: Vec<RouteEntry>,
    neighbors: Vec<RouteNeighbor>,
}

static OVERLAY: SpinLock<RouteOverlay> = SpinLock::new(RouteOverlay {
    initialized: false,
    flags: 0,
    addrs: Vec::new(),
    routes: Vec::new(),
    neighbors: Vec::new(),
});

fn prefix_mask(prefix_len: u8) -> u32 {
    let prefix = u32::from(prefix_len.min(32));
    u32::MAX.checked_shl(32 - prefix).unwrap_or(0)
}

fn ipv4_network(ip: Ipv4Addr, prefix_len: u8) -> Ipv4Addr {
    Ipv4Addr::from_u32(ip.to_u32() & prefix_mask(prefix_len))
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
            let network = ipv4_network(info.ip, info.prefix_len);
            snapshot.routes.push(RouteEntry {
                family: AF_INET,
                destination: RouteIp::V4(network),
                prefix_len: info.prefix_len.min(32),
                tos: 0,
                table: RT_TABLE_MAIN,
                protocol: RTPROT_KERNEL,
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
                    family: AF_INET,
                    destination: RouteIp::V4(Ipv4Addr::ANY),
                    prefix_len: 0,
                    tos: 0,
                    table: RT_TABLE_MAIN,
                    protocol: RTPROT_KERNEL,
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
        dns: config.dns,
    })
}

fn route_key_matches(left: &RouteEntry, right: &RouteEntry) -> bool {
    left.family == right.family
        && left.table == right.table
        && left.destination == right.destination
        && left.prefix_len == right.prefix_len
        && left.tos == right.tos
        && left.priority == right.priority
        && left.route_type == right.route_type
}

fn route_delete_matches(entry: &RouteEntry, wanted: &RouteEntry) -> bool {
    route_key_matches(entry, wanted)
        && (wanted.ifindex == 0 || entry.ifindex == wanted.ifindex)
        && wanted
            .gateway
            .is_none_or(|gateway| entry.gateway == Some(gateway))
}

fn neighbor_matches(entry: &RouteNeighbor, wanted: &RouteNeighbor) -> bool {
    entry.family == wanted.family
        && entry.ifindex == wanted.ifindex
        && entry.destination == wanted.destination
}

fn ensure_overlay(overlay: &mut RouteOverlay, info: &InterfaceInfo) {
    if overlay.initialized {
        return;
    }
    let base = build_snapshot(Some(info.clone()));
    overlay.flags = base
        .links
        .iter()
        .find(|link| link.ifindex == 2)
        .map_or(info.flags, |link| link.flags);
    overlay.addrs = base.addrs.into_iter().filter(|a| a.ifindex == 2).collect();
    overlay.routes = base.routes.into_iter().filter(|r| r.ifindex == 2).collect();
    overlay.neighbors.clear();
    overlay.initialized = true;
}

fn config_from_overlay(overlay: &RouteOverlay, info: &InterfaceInfo) -> kernel_net::NetConfig {
    let primary = overlay.addrs.iter().find_map(|addr| match addr.address {
        RouteIp::V4(ip) if ip != Ipv4Addr::ANY => Some((ip, addr.prefix_len)),
        _ => None,
    });
    let gateway = overlay
        .routes
        .iter()
        .find_map(|route| {
            if route.family == AF_INET
                && route.destination_is_default()
                && route.ifindex == 2
                && let Some(RouteIp::V4(gateway)) = route.gateway
            {
                Some(gateway)
            } else {
                None
            }
        })
        .unwrap_or(Ipv4Addr::ANY);
    kernel_net::NetConfig {
        ip: primary.map_or(Ipv4Addr::ANY, |(ip, _)| ip),
        prefix_len: primary.map_or(0, |(_, prefix)| prefix.min(32)),
        gateway: if primary.is_some() {
            gateway
        } else {
            Ipv4Addr::ANY
        },
        dns: info.dns,
    }
}

fn apply_stack_link(flags: u32) {
    if let Some(stack) = STACK.lock().as_mut() {
        stack.set_link_up(flags & IFF_UP != 0);
    }
}

fn connected_route(addr: &RouteAddr) -> Option<RouteEntry> {
    match addr.address {
        RouteIp::V4(ip) => {
            let prefix = addr.prefix_len.min(32);
            Some(RouteEntry {
                family: AF_INET,
                destination: RouteIp::V4(ipv4_network(ip, prefix)),
                prefix_len: prefix,
                tos: 0,
                table: RT_TABLE_MAIN,
                protocol: RTPROT_KERNEL,
                scope: RT_SCOPE_LINK,
                route_type: RTN_UNICAST,
                flags: 0,
                ifindex: addr.ifindex,
                gateway: None,
                priority: 0,
                prefsrc: Some(RouteIp::V4(ip)),
            })
        }
        RouteIp::V6(address) => {
            let prefix = addr.prefix_len.min(128);
            let mut network = [0u8; 16];
            network.copy_from_slice(&address);
            let full = usize::from(prefix / 8);
            let partial = !prefix.is_multiple_of(8);
            if partial && full < 16 {
                let mask = 0xffu8 << (8 - (prefix % 8));
                network[full] &= mask;
            }
            for byte in network.iter_mut().skip(full + usize::from(partial)) {
                *byte = 0;
            }
            Some(RouteEntry {
                family: AF_INET6,
                destination: RouteIp::V6(network),
                prefix_len: prefix,
                tos: 0,
                table: RT_TABLE_MAIN,
                protocol: RTPROT_KERNEL,
                scope: RT_SCOPE_LINK,
                route_type: RTN_UNICAST,
                flags: 0,
                ifindex: addr.ifindex,
                gateway: None,
                priority: 0,
                prefsrc: Some(RouteIp::V6(address)),
            })
        }
    }
}

fn merged_neighbors(overlay_neighbors: &[RouteNeighbor]) -> Vec<RouteNeighbor> {
    let mut neighbors: Vec<RouteNeighbor> = overlay_neighbors.to_vec();
    let guard = STACK.lock();
    if let Some(stack) = guard.as_ref() {
        for entry in stack.arp_cache().entries() {
            let candidate = RouteNeighbor::ipv4(2, entry.ip, entry.mac);
            if !neighbors
                .iter()
                .any(|existing| neighbor_matches(existing, &candidate))
            {
                neighbors.push(candidate);
            }
        }
    }
    neighbors
}

fn effective_snapshot() -> RouteSnapshot {
    let interface = current_interface();
    let overlay = OVERLAY.lock().clone();
    let mut snapshot = if overlay.initialized {
        let mut snapshot = RouteSnapshot::loopback();
        if let Some(info) = interface.clone() {
            let mut link = RouteLink::ethernet(2, &info.name, info.mac);
            link.mtu = info.mtu;
            link.flags = overlay.flags;
            link.operstate = if overlay.flags & IFF_UP != 0 {
                IF_OPER_UP
            } else {
                IF_OPER_DOWN
            };
            snapshot.links.push(link);
            snapshot.addrs.extend(overlay.addrs.iter().cloned());
            for route in &overlay.routes {
                // Keep loopback routes from the base snapshot and append the
                // interface overlay routes.
                snapshot.routes.push(route.clone());
            }
        }
        snapshot
    } else {
        build_snapshot(interface)
    };
    snapshot.neighbors = merged_neighbors(&overlay.neighbors);
    snapshot
}

impl RouteProvider for KernelRouteProvider {
    fn snapshot(&self) -> RouteSnapshot {
        effective_snapshot()
    }

    fn set_link_flags(&self, ifindex: u32, flags: u32) -> KernelResult<()> {
        if ifindex == kernel_net::netlink::DEFAULT_LOOPBACK_IFINDEX {
            return Err(KernelError::Abi(kernel_abi::Errno::EOPNOTSUPP));
        }
        let Some(info) = current_interface() else {
            return Err(KernelError::Abi(kernel_abi::Errno::ENODEV));
        };
        if ifindex != 2 {
            return Err(KernelError::Abi(kernel_abi::Errno::ENODEV));
        }
        let mut overlay = OVERLAY.lock();
        ensure_overlay(&mut overlay, &info);
        let mut flags = flags & !IFF_RUNNING;
        if flags & IFF_UP != 0 {
            flags |= IFF_RUNNING;
        }
        overlay.flags = flags;
        drop(overlay);
        apply_stack_link(flags);
        Ok(())
    }

    fn add_addr(&self, addr: &RouteAddr) -> KernelResult<()> {
        let Some(info) = current_interface() else {
            return Err(KernelError::Abi(kernel_abi::Errno::ENODEV));
        };
        if addr.ifindex != 2 {
            return Err(KernelError::Abi(kernel_abi::Errno::ENODEV));
        }
        if addr.prefix_len > addr.address.prefix_limit() {
            return Err(KernelError::Abi(kernel_abi::Errno::EINVAL));
        }
        if let RouteIp::V4(ip) = addr.address
            && (ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast())
        {
            return Err(KernelError::Abi(kernel_abi::Errno::EINVAL));
        }
        let mut addr = addr.clone();
        if addr.label.is_empty() {
            addr.label = String::from(&info.name);
        }
        if let RouteIp::V4(ip) = addr.address
            && addr.broadcast.is_none()
            && addr.prefix_len < 31
        {
            let mask = prefix_mask(addr.prefix_len);
            addr.broadcast = Some(Ipv4Addr::from_u32(ip.to_u32() | !mask));
        }
        let mut overlay = OVERLAY.lock();
        ensure_overlay(&mut overlay, &info);
        match overlay
            .addrs
            .iter_mut()
            .find(|entry| entry.ifindex == 2 && entry.address == addr.address)
        {
            Some(entry) => *entry = addr.clone(),
            None => overlay.addrs.push(addr.clone()),
        }
        if let Some(route) = connected_route(&addr) {
            match overlay
                .routes
                .iter_mut()
                .find(|entry| route_key_matches(entry, &route))
            {
                Some(entry) => *entry = route,
                None => overlay.routes.push(route),
            }
        }
        let config = config_from_overlay(&overlay, &info);
        drop(overlay);
        set_active_config(config);
        Ok(())
    }

    fn del_addr(&self, addr: &RouteAddr) -> KernelResult<()> {
        let Some(info) = current_interface() else {
            return Err(KernelError::Abi(kernel_abi::Errno::ENODEV));
        };
        if addr.ifindex != 2 {
            return Err(KernelError::Abi(kernel_abi::Errno::ENODEV));
        }
        let mut overlay = OVERLAY.lock();
        ensure_overlay(&mut overlay, &info);
        let before = overlay.addrs.len();
        let removed = overlay
            .addrs
            .iter()
            .find(|entry| entry.ifindex == 2 && entry.address == addr.address)
            .cloned();
        overlay
            .addrs
            .retain(|entry| !(entry.ifindex == 2 && entry.address == addr.address));
        if overlay.addrs.len() == before {
            return Err(KernelError::Abi(kernel_abi::Errno::EADDRNOTAVAIL));
        }
        if let Some(removed) = removed {
            overlay.routes.retain(|route| {
                !(route.ifindex == 2
                    && route.prefix_len == removed.prefix_len
                    && route.destination.family() == removed.address.family()
                    && match (route.destination, removed.address) {
                        (RouteIp::V4(network), RouteIp::V4(ip)) => {
                            network == ipv4_network(ip, removed.prefix_len)
                        }
                        (RouteIp::V6(_), RouteIp::V6(_)) => route.prefsrc == Some(removed.address),
                        _ => false,
                    })
            });
        }
        let config = config_from_overlay(&overlay, &info);
        drop(overlay);
        set_active_config(config);
        Ok(())
    }

    fn add_route(&self, route: &RouteEntry) -> KernelResult<()> {
        let Some(info) = current_interface() else {
            return Err(KernelError::Abi(kernel_abi::Errno::ENODEV));
        };
        if route.family != route.destination.family()
            || route.prefix_len > route.destination.prefix_limit()
        {
            return Err(KernelError::Abi(kernel_abi::Errno::EINVAL));
        }
        if let Some(gateway) = route.gateway
            && gateway.family() != route.family
        {
            return Err(KernelError::Abi(kernel_abi::Errno::EINVAL));
        }
        if route.ifindex != 0 && route.ifindex != 1 && route.ifindex != 2 {
            return Err(KernelError::Abi(kernel_abi::Errno::ENODEV));
        }
        let mut route = route.clone();
        if route.table == 0 {
            route.table = RT_TABLE_MAIN;
        }
        let mut overlay = OVERLAY.lock();
        ensure_overlay(&mut overlay, &info);
        match overlay
            .routes
            .iter_mut()
            .find(|entry| route_key_matches(entry, &route))
        {
            Some(entry) => *entry = route.clone(),
            None => overlay.routes.push(route.clone()),
        }
        let config = config_from_overlay(&overlay, &info);
        let changed = config != active_config();
        drop(overlay);
        if changed {
            set_active_config(config);
        }
        Ok(())
    }

    fn del_route(&self, route: &RouteEntry) -> KernelResult<()> {
        let Some(info) = current_interface() else {
            return Err(KernelError::Abi(kernel_abi::Errno::ENODEV));
        };
        let mut wanted = route.clone();
        if wanted.table == 0 {
            wanted.table = RT_TABLE_MAIN;
        }
        let mut overlay = OVERLAY.lock();
        ensure_overlay(&mut overlay, &info);
        let before = overlay.routes.len();
        let mut removed_default = None;
        overlay.routes.retain(|entry| {
            if route_delete_matches(entry, &wanted) {
                if entry.family == AF_INET && entry.destination_is_default() {
                    removed_default = Some(entry.clone());
                }
                false
            } else {
                true
            }
        });
        if overlay.routes.len() == before {
            return Err(KernelError::Abi(kernel_abi::Errno::ESRCH));
        }
        let config = config_from_overlay(&overlay, &info);
        let changed = config != active_config()
            || (removed_default.is_some() && info.gateway != Ipv4Addr::ANY);
        drop(overlay);
        if changed {
            set_active_config(config);
        }
        Ok(())
    }

    fn add_neighbor(&self, neighbor: &RouteNeighbor) -> KernelResult<()> {
        if neighbor.family != neighbor.destination.family() || neighbor.ifindex != 2 {
            return Err(KernelError::Abi(kernel_abi::Errno::EINVAL));
        }
        let Some(info) = current_interface() else {
            return Err(KernelError::Abi(kernel_abi::Errno::ENODEV));
        };
        if let RouteIp::V4(ip) = neighbor.destination
            && neighbor.link_address != MacAddr::ZERO
            && let Some(stack) = STACK.lock().as_mut()
        {
            stack.arp_insert(ip, neighbor.link_address)?;
        }
        let mut overlay = OVERLAY.lock();
        ensure_overlay(&mut overlay, &info);
        match overlay
            .neighbors
            .iter_mut()
            .find(|entry| neighbor_matches(entry, neighbor))
        {
            Some(entry) => *entry = neighbor.clone(),
            None => overlay.neighbors.push(neighbor.clone()),
        }
        Ok(())
    }

    fn del_neighbor(&self, neighbor: &RouteNeighbor) -> KernelResult<()> {
        let Some(info) = current_interface() else {
            return Err(KernelError::Abi(kernel_abi::Errno::ENODEV));
        };
        let mut overlay = OVERLAY.lock();
        ensure_overlay(&mut overlay, &info);
        let before = overlay.neighbors.len();
        overlay
            .neighbors
            .retain(|entry| !neighbor_matches(entry, neighbor));
        let overlay_removed = overlay.neighbors.len() != before;
        drop(overlay);
        let mut arp_removed = false;
        if let RouteIp::V4(ip) = neighbor.destination
            && let Some(stack) = STACK.lock().as_mut()
        {
            arp_removed = stack.arp_remove(ip);
        }
        if overlay_removed || arp_removed {
            Ok(())
        } else {
            Err(KernelError::Abi(kernel_abi::Errno::ENOENT))
        }
    }
}

static PROVIDER: SpinLock<Option<Arc<KernelRouteProvider>>> = SpinLock::new(None);

/// Install the kernel route provider exactly once.
pub(crate) fn install_provider() {
    let mut slot = PROVIDER.lock();
    if slot.is_some() {
        return;
    }
    *OVERLAY.lock() = RouteOverlay::default();
    let provider = Arc::new(KernelRouteProvider);
    *slot = Some(Arc::clone(&provider));
    drop(slot);
    set_route_provider(provider);
}

/// Publish link/address/route add notifications for the current inventory.
pub(crate) fn broadcast_inventory() {
    let snapshot = KernelRouteProvider.snapshot();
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

/// Reset runtime mutations (used by host tests).
#[cfg(test)]
pub(crate) fn reset_overlay_for_tests() {
    *OVERLAY.lock() = RouteOverlay::default();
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
            dns: None,
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlay_helpers_build_connected_and_default_routes() {
        reset_overlay_for_tests();
        assert_eq!(prefix_mask(24), 0xffff_ff00);
        assert_eq!(
            ipv4_network(Ipv4Addr::new(10, 0, 2, 15), 24),
            Ipv4Addr::new(10, 0, 2, 0)
        );
        let info = InterfaceInfo {
            name: String::from("eth0"),
            mac: MacAddr::new([0x52, 0x54, 0, 0x12, 0x34, 0x56]),
            mtu: 1500,
            flags: IFF_UP | IFF_RUNNING,
            ip: Ipv4Addr::new(10, 0, 2, 15),
            prefix_len: 24,
            gateway: Ipv4Addr::new(10, 0, 2, 2),
            dns: Some(Ipv4Addr::new(10, 0, 2, 3)),
        };
        let mut overlay = RouteOverlay::default();
        ensure_overlay(&mut overlay, &info);
        assert!(overlay.initialized);
        assert_eq!(overlay.addrs.len(), 1);
        let addr = RouteAddr::ipv4(2, Ipv4Addr::new(192, 168, 4, 10), 24);
        let connected = connected_route(&addr).expect("connected route");
        assert_eq!(connected.prefix_len, 24);
        assert_eq!(
            connected.destination,
            RouteIp::V4(Ipv4Addr::new(192, 168, 4, 0))
        );
        overlay.addrs.push(addr);
        let config = config_from_overlay(&overlay, &info);
        assert_eq!(config.ip, Ipv4Addr::new(10, 0, 2, 15));
        assert_eq!(config.gateway, Ipv4Addr::new(10, 0, 2, 2));
        assert_eq!(config.dns, Some(Ipv4Addr::new(10, 0, 2, 3)));
        // Without a live stack the effective snapshot is loopback-only.
        assert_eq!(effective_snapshot().links.len(), 1);
        reset_overlay_for_tests();
    }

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
        assert_eq!(connected.protocol, RTPROT_KERNEL);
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
