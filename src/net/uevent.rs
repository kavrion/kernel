//! Inventory replay for `NETLINK_KOBJECT_UEVENT`.
//!
//! There is no hotplug notification path yet, so binding a uevent socket to
//! the kernel group 1 replays the current device inventory as `add` events.
//! This is a laboratory model agreed with the sysfs work: udev/systemd receive
//! a coherent view of the devices that already exist at bind time instead of a
//! silent socket. Group 2 (the udev broadcast group) gets no kernel snapshot:
//! it only receives processed udev messages sent by userspace.
//!
//! Convention shared with sysfs (`/devices/virtual/...`):
//!
//! | Device | DEVPATH |
//! |---|---|
//! | block | `/devices/virtual/block/<name>` |
//! | input | `/devices/virtual/input/<node>` |
//! | tty | `/devices/virtual/tty/<name>` |
//! | net | `/devices/virtual/net/<interface>` |
//!
//! Every message is a raw uevent payload (no `nlmsghdr`):
//! `action@devpath\0ACTION=add\0DEVPATH=...\0SUBSYSTEM=...\0...\0`. The
//! sequence number is global and monotonic for the whole kernel lifetime.
//! Messages are pushed into the binding socket only; the constructor never
//! blocks or probes hardware, it reads the devtmpfs registries and the active
//! interface name.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use kernel_fs::devfs;
use kernel_fs::sysfs::{NetDeviceInfo, Uevent, set_net_devices_hook, set_uevent_hook};
use kernel_net::netlink::{NetlinkSocket as RawNetlinkSocket, broadcast_uevent};

/// Next `SEQNUM` handed to a uevent message.
static NEXT_SEQNUM: AtomicU32 = AtomicU32::new(1);

fn next_seqnum() -> u32 {
    NEXT_SEQNUM.fetch_add(1, Ordering::Relaxed)
}

/// Fixed terminal nodes published by devtmpfs.
///
/// `ptmx` is included because udev needs its `add` event to create
/// `/dev/ptmx`; `tty`, `tty0`, `tty1`, `ttyS0` and `console` cover the serial
/// and virtual consoles exposed by this kernel. `tty0` is the active virtual
/// console whose sysfs `active` attribute systemd-logind opens.
const TTY_NODES: [&str; 6] = ["console", "ptmx", "tty", "tty0", "tty1", "ttyS0"];

/// Devices replayed when a socket binds the uevent kernel group.
#[derive(Debug, Default, PartialEq, Eq)]
struct Inventory {
    /// `(name, major, minor)` of registered block devices.
    blocks: Vec<(String, u32, u32)>,
    /// `(name, major, minor)` of dynamic character devices.
    chars: Vec<(String, u32, u32)>,
    /// `(name, major, minor)` of the fixed terminal nodes.
    ttys: Vec<(String, u32, u32)>,
    /// Network interfaces and their kernel ifindex values.
    net: Vec<(String, u32)>,
}

/// Read the live registries without blocking or touching hardware.
fn live_inventory() -> Inventory {
    let mut inventory = Inventory::default();
    for name in devfs::block_device_names() {
        if let Some((major, minor)) = devfs::block_device_numbers(&name) {
            inventory.blocks.push((name, major, minor));
        }
    }
    for (name, major, minor) in devfs::char_device_numbers() {
        // Fixed nodes are replayed through `TTY_NODES`; only dynamic entries
        // (`input/event0`, `dri/card0`, ...) belong to the char inventory.
        if devfs::fixed_device_numbers(&name).is_none() {
            inventory.chars.push((name, major, minor));
        }
    }
    for name in TTY_NODES {
        if let Some((major, minor)) = devfs::fixed_device_numbers(name) {
            inventory.ttys.push((String::from(name), major, minor));
        }
    }
    inventory.net.push((String::from("lo"), 1));
    if let Some(interface) = super::interface_name() {
        inventory.net.push((interface, 2));
    }
    inventory
}

/// Append a `KEY=value` property with its NUL terminator.
fn push_property(message: &mut Vec<u8>, key: &str, value: &str) {
    message.extend_from_slice(key.as_bytes());
    message.push(b'=');
    message.extend_from_slice(value.as_bytes());
    message.push(0);
}

/// Encode one uevent payload.
///
/// The first token is `action@devpath`, followed by the `ACTION`, `DEVPATH`
/// and `SUBSYSTEM` properties, the caller extras and `SEQNUM`. Each property
/// is NUL-terminated; an extra empty property makes `sd-device` reject the
/// whole message, so no additional NUL follows `SEQNUM`.
fn format_uevent(
    action: &str,
    devpath: &str,
    subsystem: &str,
    seqnum: u32,
    extras: &[(&str, &str)],
) -> Vec<u8> {
    let mut message = Vec::with_capacity(128);
    message.extend_from_slice(action.as_bytes());
    message.push(b'@');
    message.extend_from_slice(devpath.as_bytes());
    message.push(0);
    push_property(&mut message, "ACTION", action);
    push_property(&mut message, "DEVPATH", devpath);
    push_property(&mut message, "SUBSYSTEM", subsystem);
    for (key, value) in extras {
        push_property(&mut message, key, value);
    }
    push_property(&mut message, "SEQNUM", &seqnum.to_string());
    message
}

/// Heuristic `disk`/`partition` classification for device names.
///
/// Handles the lab names: `vda`/`vda1`, `sda1`, `nvme0n1`/`nvme0n1p1`,
/// `mmcblk0`/`mmcblk0p1` and `loop0` (always a whole disk). Names without a
/// trailing partition number are disks.
fn is_partition_name(name: &str) -> bool {
    let digits_start = name.trim_end_matches(|c: char| c.is_ascii_digit()).len();
    if digits_start == 0 || digits_start == name.len() {
        return false;
    }
    let stem = &name[..digits_start];
    // `nvme0n1p1` and `mmcblk0p1` use an explicit `p` separator.
    if let Some(prefix) = stem.strip_suffix('p')
        && prefix
            .as_bytes()
            .last()
            .is_some_and(|byte| byte.is_ascii_digit())
    {
        return true;
    }
    if name.starts_with("loop") || name.starts_with("nvme") || name.starts_with("mmcblk") {
        return false;
    }
    // `vda1`/`sda1`: two trailing letters before the partition number.
    let mut chars = stem.chars().rev();
    matches!(
        (chars.next(), chars.next()),
        (Some(last), Some(previous))
            if last.is_ascii_alphabetic() && previous.is_ascii_alphabetic()
    )
}

/// Build every snapshot message for `inventory`.
fn snapshot_messages(inventory: &Inventory) -> Vec<Vec<u8>> {
    let mut messages = Vec::new();
    for (name, major, minor) in &inventory.blocks {
        let devpath = format!("/devices/virtual/block/{name}");
        let major = major.to_string();
        let minor = minor.to_string();
        let devtype = if is_partition_name(name) {
            "partition"
        } else {
            "disk"
        };
        let extras = [
            ("DEVNAME", name.as_str()),
            ("MAJOR", major.as_str()),
            ("MINOR", minor.as_str()),
            ("DEVTYPE", devtype),
        ];
        messages.push(format_uevent(
            "add",
            &devpath,
            "block",
            next_seqnum(),
            &extras,
        ));
    }
    // Parent input device shared by the evdev nodes; logind/libseat use it to
    // authorize TakeDevice for the child event nodes.
    messages.push(format_uevent(
        "add",
        "/devices/virtual/input",
        "input",
        next_seqnum(),
        &[],
    ));
    for (name, major, minor) in &inventory.chars {
        let (subsystem, devpath, devtype) = match name.strip_prefix("input/") {
            Some(leaf) => ("input", format!("/devices/virtual/input/{leaf}"), None),
            None => match name.strip_prefix("dri/") {
                Some(leaf) => (
                    "drm",
                    format!("/devices/virtual/drm/{leaf}"),
                    Some("drm_minor"),
                ),
                None => ("char", format!("/devices/virtual/{name}"), None),
            },
        };
        let major = major.to_string();
        let minor = minor.to_string();
        let mut extras = alloc::vec![
            ("DEVNAME", name.as_str()),
            ("MAJOR", major.as_str()),
            ("MINOR", minor.as_str()),
        ];
        if let Some(devtype) = devtype {
            extras.push(("DEVTYPE", devtype));
        }
        messages.push(format_uevent(
            "add",
            &devpath,
            subsystem,
            next_seqnum(),
            &extras,
        ));
    }
    for (name, major, minor) in &inventory.ttys {
        let devpath = format!("/devices/virtual/tty/{name}");
        let major = major.to_string();
        let minor = minor.to_string();
        let extras = [
            ("DEVNAME", name.as_str()),
            ("MAJOR", major.as_str()),
            ("MINOR", minor.as_str()),
        ];
        messages.push(format_uevent(
            "add",
            &devpath,
            "tty",
            next_seqnum(),
            &extras,
        ));
    }
    for (interface, ifindex) in &inventory.net {
        let devpath = format!("/devices/virtual/net/{interface}");
        let ifindex = ifindex.to_string();
        let extras = [
            ("INTERFACE", interface.as_str()),
            ("IFINDEX", ifindex.as_str()),
        ];
        messages.push(format_uevent(
            "add",
            &devpath,
            "net",
            next_seqnum(),
            &extras,
        ));
    }
    messages
}

/// Queue the current inventory snapshot on `socket`.
///
/// Called by the descriptor wrapper after a successful bind to
/// `NETLINK_KOBJECT_UEVENT` whose mask includes the kernel group 1. Each event
/// is queued with source port 0, source group 1 and zero credentials. A full
/// queue drops the remaining messages and counts them in the socket overflow
/// counter.
pub fn push_snapshot(socket: &RawNetlinkSocket) {
    for message in snapshot_messages(&live_inventory()) {
        let _ = socket.push_event(message);
    }
}

/// Format one validated sysfs synthetic uevent as a raw `NETLINK_KOBJECT_UEVENT`
/// payload (no `nlmsghdr`; each property is NUL-terminated).
fn format_sysfs_uevent(event: &Uevent<'_>) -> Vec<u8> {
    let action = event.action.as_str();
    let mut message = Vec::with_capacity(160);
    message.extend_from_slice(action.as_bytes());
    message.push(b'@');
    message.extend_from_slice(event.devpath.as_bytes());
    message.push(0);
    push_property(&mut message, "ACTION", action);
    push_property(&mut message, "DEVPATH", event.devpath);
    push_property(&mut message, "SUBSYSTEM", event.subsystem);
    if let (Some(major), Some(minor)) = (event.major, event.minor) {
        push_property(&mut message, "MAJOR", &major.to_string());
        push_property(&mut message, "MINOR", &minor.to_string());
    }
    if let Some(ifindex) = event.ifindex {
        push_property(&mut message, "IFINDEX", &ifindex.to_string());
    }
    if !event.devname.is_empty() {
        if event.subsystem == "net" {
            push_property(&mut message, "INTERFACE", event.devname);
        } else {
            push_property(&mut message, "DEVNAME", event.devname);
        }
    }
    if let Some(uuid) = event.uuid {
        push_property(&mut message, "SYNTH_UUID", uuid);
    }
    push_property(&mut message, "SEQNUM", &next_seqnum().to_string());
    message
}

/// Kernel-fs hook installed by [`init`]: re-emit synthetic sysfs writes on
/// `NETLINK_KOBJECT_UEVENT` group 1.
fn on_sysfs_uevent(event: &Uevent<'_>) {
    let message = format_sysfs_uevent(event);
    if broadcast_uevent(&message) > 0 {
        crate::process::wake_net_waiters();
    }
}

/// Format a MAC address as lowercase colon-separated octets.
fn format_address(address: kernel_net::addr::MacAddr) -> String {
    let octets = address.octets();
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        octets[0], octets[1], octets[2], octets[3], octets[4], octets[5]
    )
}

/// Linux `operstate` attribute text for an `IF_OPER_*` value.
fn operstate_name(state: u8) -> &'static str {
    match state {
        kernel_net::netlink::IF_OPER_NOTPRESENT => "notpresent",
        kernel_net::netlink::IF_OPER_DOWN => "down",
        kernel_net::netlink::IF_OPER_LOWERLAYERDOWN => "lowerlayerdown",
        kernel_net::netlink::IF_OPER_TESTING => "testing",
        kernel_net::netlink::IF_OPER_DORMANT => "dormant",
        kernel_net::netlink::IF_OPER_UP => "up",
        kernel_net::netlink::IF_OPER_UNKNOWN => "unknown",
        _ => "unknown",
    }
}

/// Live network-interface inventory served to `/sys/class/net/<iface>`.
///
/// Reads the `NETLINK_ROUTE` snapshot provider, so the sysfs attributes agree
/// with `ip link` and udev's `net_id` builtin without duplicating stack state
/// in `kernel-fs`.
fn sysfs_net_devices() -> Vec<NetDeviceInfo> {
    let snapshot = kernel_net::netlink::route_snapshot();
    snapshot
        .links
        .into_iter()
        .map(|link| {
            let address = format_address(link.address);
            let arp_type = u32::from(link.link_type);
            let mut info = NetDeviceInfo::new(&link.name, link.ifindex, arp_type, address.as_str());
            info.iflink = link.ifindex;
            info.addr_len = 6;
            info.flags = link.flags;
            info.mtu = link.mtu;
            info.operstate = String::from(operstate_name(link.operstate));
            info.carrier = u8::from(
                link.flags & kernel_net::netlink::IFF_RUNNING != 0
                    || link.operstate == kernel_net::netlink::IF_OPER_UP,
            );
            if link.link_type != kernel_net::netlink::ARPHRD_LOOPBACK {
                info.speed = Some(10_000);
            }
            info
        })
        .collect()
}

/// Install the sysfs uevent hook.
///
/// Idempotent: called when `net::init` runs and lazily when the first
/// `NETLINK_KOBJECT_UEVENT` socket is created, so host tests and runtime both
/// observe synthetic `/sys/.../uevent` writes.
pub(crate) fn init() {
    set_uevent_hook(on_sysfs_uevent);
    set_net_devices_hook(sysfs_net_devices);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inventory() -> Inventory {
        Inventory {
            blocks: alloc::vec![
                (String::from("vda"), 253, 0),
                (String::from("vda1"), 253, 1),
                (String::from("nvme0n1"), 253, 2),
            ],
            chars: alloc::vec![(String::from("input/event0"), 13, 64)],
            ttys: alloc::vec![(String::from("ttyS0"), 4, 64)],
            net: alloc::vec![(String::from("eth0"), 2), (String::from("lo"), 1)],
        }
    }

    fn find<'a>(messages: &'a [Vec<u8>], needle: &str) -> &'a Vec<u8> {
        messages
            .iter()
            .find(|message| {
                message
                    .windows(needle.len())
                    .any(|window| window == needle.as_bytes())
            })
            .unwrap_or_else(|| panic!("missing {needle}"))
    }

    fn first_token(message: &[u8]) -> &[u8] {
        let end = message.iter().position(|byte| *byte == 0).unwrap();
        &message[..end]
    }

    fn property<'a>(message: &'a [u8], key: &str) -> &'a [u8] {
        let prefix = alloc::format!("{key}=");
        for field in message.split(|byte| *byte == 0) {
            if let Some(value) = field.strip_prefix(prefix.as_bytes()) {
                return value;
            }
        }
        panic!("missing property {key}");
    }

    #[test]
    fn uevent_formatter_encodes_lab_devices() {
        let messages = snapshot_messages(&inventory());
        assert_eq!(messages.len(), 8);

        let input_parent = find(&messages, "DEVPATH=/devices/virtual/input\0");
        assert_eq!(property(input_parent, "SUBSYSTEM"), b"input");

        let disk = find(&messages, "DEVPATH=/devices/virtual/block/vda\0");
        assert_eq!(first_token(disk), b"add@/devices/virtual/block/vda");
        assert_eq!(property(disk, "ACTION"), b"add");
        assert_eq!(property(disk, "SUBSYSTEM"), b"block");
        assert_eq!(property(disk, "DEVNAME"), b"vda");
        assert_eq!(property(disk, "MAJOR"), b"253");
        assert_eq!(property(disk, "MINOR"), b"0");
        assert_eq!(property(disk, "DEVTYPE"), b"disk");

        let partition = find(&messages, "DEVPATH=/devices/virtual/block/vda1\0");
        assert_eq!(property(partition, "DEVTYPE"), b"partition");

        let namespace = find(&messages, "DEVPATH=/devices/virtual/block/nvme0n1\0");
        assert_eq!(property(namespace, "DEVTYPE"), b"disk");

        let event = find(&messages, "DEVPATH=/devices/virtual/input/event0\0");
        assert_eq!(property(event, "SUBSYSTEM"), b"input");
        assert_eq!(property(event, "DEVNAME"), b"input/event0");
        assert_eq!(property(event, "MAJOR"), b"13");
        assert_eq!(property(event, "MINOR"), b"64");

        let tty = find(&messages, "DEVPATH=/devices/virtual/tty/ttyS0\0");
        assert_eq!(property(tty, "SUBSYSTEM"), b"tty");
        assert_eq!(property(tty, "MAJOR"), b"4");
        assert_eq!(property(tty, "MINOR"), b"64");

        let net = find(&messages, "DEVPATH=/devices/virtual/net/eth0\0");
        assert_eq!(property(net, "SUBSYSTEM"), b"net");
        assert_eq!(property(net, "INTERFACE"), b"eth0");
        assert_eq!(property(net, "IFINDEX"), b"2");

        let loopback = find(&messages, "DEVPATH=/devices/virtual/net/lo\0");
        assert_eq!(property(loopback, "INTERFACE"), b"lo");
        assert_eq!(property(loopback, "IFINDEX"), b"1");
    }

    #[test]
    fn uevent_messages_end_in_nul_and_use_monotonic_seqnums() {
        let messages = snapshot_messages(&inventory());
        let mut previous = 0;
        for message in &messages {
            assert_eq!(message.last(), Some(&0));
            assert_ne!(message[message.len() - 2], 0);
            let seqnum = property(message, "SEQNUM");
            let seqnum = core::str::from_utf8(seqnum)
                .unwrap()
                .parse::<u32>()
                .unwrap();
            assert!(seqnum > previous, "SEQNUM must be monotonic");
            previous = seqnum;
        }
    }

    #[test]
    fn uevent_live_snapshot_contains_tty_s0() {
        let messages = snapshot_messages(&live_inventory());
        let tty = find(&messages, "DEVPATH=/devices/virtual/tty/ttyS0\0");
        assert_eq!(property(tty, "DEVNAME"), b"ttyS0");
    }

    #[test]
    fn uevent_live_snapshot_replays_tty0() {
        let messages = snapshot_messages(&live_inventory());
        let tty = find(&messages, "DEVPATH=/devices/virtual/tty/tty0\0");
        assert_eq!(first_token(tty), b"add@/devices/virtual/tty/tty0");
        assert_eq!(property(tty, "SUBSYSTEM"), b"tty");
        assert_eq!(property(tty, "DEVNAME"), b"tty0");
        assert_eq!(property(tty, "MAJOR"), b"4");
        assert_eq!(property(tty, "MINOR"), b"0");
    }

    #[test]
    fn partition_names_match_linux_conventions() {
        assert!(!is_partition_name("vda"));
        assert!(is_partition_name("vda1"));
        assert!(is_partition_name("sda12"));
        assert!(!is_partition_name("nvme0n1"));
        assert!(is_partition_name("nvme0n1p1"));
        assert!(!is_partition_name("mmcblk0"));
        assert!(is_partition_name("mmcblk0p2"));
        assert!(!is_partition_name("loop0"));
    }
    #[test]
    fn sysfs_uevent_formats_linux_payload() {
        let event = Uevent {
            action: kernel_fs::sysfs::UeventAction::Change,
            devpath: "/devices/virtual/tty/ttyS0",
            subsystem: "tty",
            devname: "ttyS0",
            major: Some(4),
            minor: Some(64),
            ifindex: None,
            uuid: Some("01234567-89ab-cdef-0123-456789abcdef"),
        };
        let message = format_sysfs_uevent(&event);
        assert_eq!(first_token(&message), b"change@/devices/virtual/tty/ttyS0");
        assert_eq!(property(&message, "ACTION"), b"change");
        assert_eq!(property(&message, "DEVPATH"), b"/devices/virtual/tty/ttyS0");
        assert_eq!(property(&message, "SUBSYSTEM"), b"tty");
        assert_eq!(property(&message, "MAJOR"), b"4");
        assert_eq!(property(&message, "MINOR"), b"64");
        assert_eq!(property(&message, "DEVNAME"), b"ttyS0");
        assert_eq!(
            property(&message, "SYNTH_UUID"),
            b"01234567-89ab-cdef-0123-456789abcdef"
        );
        assert!(!property(&message, "SEQNUM").is_empty());
        assert_ne!(message[message.len() - 2], 0);
        assert_eq!(message.last(), Some(&0));

        let net = Uevent {
            action: kernel_fs::sysfs::UeventAction::Add,
            devpath: "/devices/virtual/net/eth0",
            subsystem: "net",
            devname: "eth0",
            major: None,
            minor: None,
            ifindex: Some(2),
            uuid: None,
        };
        let message = format_sysfs_uevent(&net);
        assert_eq!(property(&message, "INTERFACE"), b"eth0");
        assert_eq!(property(&message, "IFINDEX"), b"2");
        assert!(message.windows(7).all(|window| window != b"DEVNAME"));
    }

    #[test]
    fn sysfs_uevent_write_broadcasts_to_kernel_group() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        use kernel_fs::MountFlags;
        use kernel_fs::sysfs::SysFs;
        use kernel_fs::vfs::FileSystem;
        use kernel_net::netlink::{
            KOBJECT_UEVENT_KERNEL_GROUP, NetlinkProtocol, NetlinkSocketType,
        };

        init();
        let socket = RawNetlinkSocket::new(NetlinkProtocol::KobjectUevent, NetlinkSocketType::Raw);
        socket.bind(0, KOBJECT_UEVENT_KERNEL_GROUP).unwrap();
        let root = SysFs::new()
            .mount("sysfs", MountFlags::empty())
            .expect("sysfs mount");
        let mut node = root;
        for component in ["devices", "virtual", "tty", "ttyS0", "uevent"] {
            node = node.lookup(component).expect("sysfs lookup");
        }
        let uuid = "01234567-89ab-cdef-0123-456789abcdef";
        let write = alloc::format!("change {uuid}\n");
        assert_eq!(node.write(0, write.as_bytes()).unwrap(), write.len());

        let mut buffer = [0u8; 512];
        let received = socket.recv_message(&mut buffer).unwrap();
        let message = &buffer[..received.len];
        assert_eq!(first_token(message), b"change@/devices/virtual/tty/ttyS0");
        assert_eq!(property(message, "ACTION"), b"change");
        assert_eq!(property(message, "SUBSYSTEM"), b"tty");
        assert_eq!(property(message, "DEVNAME"), b"ttyS0");
        assert_eq!(property(message, "SYNTH_UUID"), uuid.as_bytes());
        assert_eq!(received.source_pid, 0);
        assert_eq!(received.source_groups, KOBJECT_UEVENT_KERNEL_GROUP);
    }

    #[test]
    fn input_event1_replays_canonical_sysfs_devpath() {
        let mut inventory = inventory();
        inventory.chars.push((String::from("input/event1"), 13, 65));
        let messages = snapshot_messages(&inventory);
        let event = find(&messages, "DEVPATH=/devices/virtual/input/event1\0");
        assert_eq!(first_token(event), b"add@/devices/virtual/input/event1");
        assert_eq!(property(event, "SUBSYSTEM"), b"input");
        assert_eq!(property(event, "DEVNAME"), b"input/event1");
        assert_eq!(property(event, "MAJOR"), b"13");
        assert_eq!(property(event, "MINOR"), b"65");
    }
}
