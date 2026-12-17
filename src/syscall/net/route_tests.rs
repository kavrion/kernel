//! Host integration tests for the rtnetlink syscall surface.

use kernel_abi::Errno;
use kernel_abi::syscall::nr;
use kernel_net::netlink::{
    self, GENL_HDRLEN, GENL_ID_CTRL, IFLA_IFNAME, NETLINK_GENERIC, NETLINK_ROUTE, NLMSG_DONE,
    NLMSG_ERROR, NLMSG_HDRLEN, RTM_DELROUTE, RTM_GETLINK, RTM_GETROUTE, RTM_NEWADDR, RTM_NEWLINK,
    RTM_NEWROUTE, RTNLGRP_IPV4_IFADDR, RTNLGRP_IPV4_ROUTE, align,
};

use crate::fd::{POLLIN, fd_close, fd_close_all, fd_poll};
use crate::net::SOL_SOCKET;
use crate::syscall::dispatch;
use crate::syscall::net::{
    AF_NETLINK, MSG_DONTWAIT, MSG_PEEK, MSG_TRUNC, SOCK_CLOEXEC, SOCK_DGRAM, SOCK_NONBLOCK,
    SOCK_RAW,
};

use super::tests::scratch;

const SOCKADDR: usize = 0;
const ADDRLEN: usize = 16;
const DATA: usize = 32;
const MSGHDR: usize = 256;
const MSG_NAME: usize = 384;
const MSG_IOV: usize = 448;
const MSG_CONTROL: usize = 512;
const PAYLOAD: usize = 1024;
const SOL_NETLINK: u64 = 270;
const NETLINK_PKTINFO: u64 = 3;
const NETLINK_NO_ENOBUFS: u64 = 5;
const NETLINK_EXT_ACK: u64 = 11;
const NETLINK_GET_STRICT_CHK: u64 = 12;

fn setup() {
    crate::vfs::init().unwrap();
    crate::vfs::fd_init(0).unwrap();
}

fn cleanup() {
    fd_close_all(0);
    crate::vfs::fd_init(0).unwrap();
}

fn new_netlink(protocol: u32, kind: u64) -> u64 {
    let fd = dispatch(
        nr::SOCKET,
        u64::from(AF_NETLINK),
        kind,
        u64::from(protocol),
        0,
        0,
        0,
    );
    assert!(fd >= 0, "AF_NETLINK protocol {protocol}: {fd}");
    fd as u64
}

fn put_sockaddr_nl(offset: usize, pid: u32, groups: u32) -> (u64, u32) {
    let page = scratch::user_page();
    let bytes = netlink::encode_sockaddr_nl(pid, groups);
    scratch::write_bytes(page + offset as u64, &bytes);
    (page + offset as u64, bytes.len() as u32)
}

fn bind_netlink(fd: u64, pid: u32, groups: u32) {
    let (addr, len) = put_sockaddr_nl(SOCKADDR, pid, groups);
    assert_eq!(dispatch(nr::BIND, fd, addr, u64::from(len), 0, 0, 0), 0);
}

fn push_msg(out: &mut alloc::vec::Vec<u8>, msg_type: u16, flags: u16, seq: u32, payload: &[u8]) {
    let length = NLMSG_HDRLEN + payload.len();
    out.extend_from_slice(&(length as u32).to_le_bytes());
    out.extend_from_slice(&msg_type.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(payload);
    let aligned = align(length);
    if aligned > length {
        out.resize(out.len() + (aligned - length), 0);
    }
}

fn push_attr(out: &mut alloc::vec::Vec<u8>, attr_type: u16, payload: &[u8]) {
    let length = (4 + payload.len()) as u16;
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(&attr_type.to_le_bytes());
    out.extend_from_slice(payload);
    let aligned = align(usize::from(length));
    if aligned > usize::from(length) {
        out.resize(out.len() + (aligned - usize::from(length)), 0);
    }
}

fn send_to_kernel(fd: u64, bytes: &[u8]) -> i64 {
    let page = scratch::user_page();
    scratch::write_bytes(page + DATA as u64, bytes);
    dispatch(
        nr::SENDTO,
        fd,
        page + DATA as u64,
        bytes.len() as u64,
        0,
        0,
        0,
    )
}

fn put_msghdr(page: u64, name_len: u32, buffer_len: u64, control_len: u64) {
    scratch::write_bytes(page + MSGHDR as u64, &[0u8; 56]);
    scratch::write_u64(page + MSGHDR as u64, page + MSG_NAME as u64);
    scratch::write_u32(page + MSGHDR as u64 + 8, name_len);
    scratch::write_u64(page + MSGHDR as u64 + 16, page + MSG_IOV as u64);
    scratch::write_u64(page + MSGHDR as u64 + 24, 1);
    scratch::write_u64(page + MSGHDR as u64 + 32, page + MSG_CONTROL as u64);
    scratch::write_u64(page + MSGHDR as u64 + 40, control_len);
    scratch::write_u64(page + MSG_IOV as u64, page + PAYLOAD as u64);
    scratch::write_u64(page + MSG_IOV as u64 + 8, buffer_len);
}

fn recvmsg(fd: u64, flags: u64, buffer_len: u64, control_len: u64) -> i64 {
    let page = scratch::user_page();
    put_msghdr(page, 12, buffer_len, control_len);
    dispatch(nr::RECVMSG, fd, page + MSGHDR as u64, flags, 0, 0, 0)
}

fn read_payload(page: u64, len: usize) -> alloc::vec::Vec<u8> {
    let mut bytes = alloc::vec![0u8; len];
    scratch::read_bytes(page + PAYLOAD as u64, &mut bytes);
    bytes
}

fn parse_messages(datagram: &[u8]) -> alloc::vec::Vec<(u16, u16, u32, alloc::vec::Vec<u8>)> {
    let mut out = alloc::vec::Vec::new();
    let mut offset = 0usize;
    while offset + NLMSG_HDRLEN <= datagram.len() {
        let len = u32::from_le_bytes([
            datagram[offset],
            datagram[offset + 1],
            datagram[offset + 2],
            datagram[offset + 3],
        ]) as usize;
        let msg_type = u16::from_le_bytes([datagram[offset + 4], datagram[offset + 5]]);
        let flags = u16::from_le_bytes([datagram[offset + 6], datagram[offset + 7]]);
        let seq = u32::from_le_bytes([
            datagram[offset + 8],
            datagram[offset + 9],
            datagram[offset + 10],
            datagram[offset + 11],
        ]);
        assert!(len >= NLMSG_HDRLEN && offset + len <= datagram.len());
        out.push((
            msg_type,
            flags,
            seq,
            datagram[offset + NLMSG_HDRLEN..offset + len].to_vec(),
        ));
        offset += align(len);
    }
    out
}

fn setsockopt_int(fd: u64, level: u64, optname: u64, value: i32) -> i64 {
    let page = scratch::user_page();
    scratch::write_i32(page + DATA as u64, value);
    dispatch(nr::SETSOCKOPT, fd, level, optname, page + DATA as u64, 4, 0)
}

fn getsockopt_int(fd: u64, level: u64, optname: u64) -> (i64, i32, u32) {
    let page = scratch::user_page();
    scratch::write_u32(page + ADDRLEN as u64, 4);
    let result = dispatch(
        nr::GETSOCKOPT,
        fd,
        level,
        optname,
        page + DATA as u64,
        page + ADDRLEN as u64,
        0,
    );
    (
        result,
        scratch::read_i32(page + DATA as u64),
        scratch::read_u32(page + ADDRLEN as u64),
    )
}

#[test]
fn netlink_generic_controller_socket_smoke() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    let fd = new_netlink(NETLINK_GENERIC, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC);
    bind_netlink(fd, 0, 0);
    assert_eq!(setsockopt_int(fd, SOL_NETLINK, 1, 16), 0);

    let mut body = alloc::vec![0u8; GENL_HDRLEN];
    body[0] = 3;
    body[1] = 1;
    let mut request = alloc::vec::Vec::new();
    push_msg(&mut request, GENL_ID_CTRL, 0x1 | 0x300 | 0x4, 77, &body);
    assert_eq!(send_to_kernel(fd, &request), request.len() as i64);
    assert_eq!(fd_poll(0, fd, POLLIN), POLLIN);
    let page = scratch::user_page();
    let received = recvmsg(fd, 0, 256, 0);
    assert!(received > 0, "recvmsg: {received}");
    let datagram = read_payload(page, received as usize);
    let messages = parse_messages(&datagram);
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].0, NLMSG_DONE);
    assert_eq!(messages[0].2, 77);
    fd_close(0, fd).unwrap();
    cleanup();
}

#[test]
fn netlink_route_dump_ack_peek_and_credentials() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    let fd = new_netlink(NETLINK_ROUTE, SOCK_DGRAM | SOCK_NONBLOCK);
    bind_netlink(fd, 0, 0);
    let page = scratch::user_page();
    scratch::write_i32(page + DATA as u64, 1);
    assert_eq!(
        dispatch(
            nr::SETSOCKOPT,
            fd,
            SOL_SOCKET,
            crate::net::SO_PASSCRED,
            page + DATA as u64,
            4,
            0,
        ),
        0
    );

    // Multipart dump with ACK: data + NLMSG_DONE, no trailing ACK.
    let ifi = [0u8; 16];
    let mut request = alloc::vec::Vec::new();
    push_msg(&mut request, RTM_GETLINK, 0x1 | 0x300 | 0x4, 11, &ifi);
    assert_eq!(send_to_kernel(fd, &request), request.len() as i64);
    assert_eq!(fd_poll(0, fd, POLLIN), POLLIN);

    // MSG_PEEK|MSG_TRUNC returns the full datagram length without consuming.
    let peek_len = recvmsg(fd, MSG_PEEK | u64::from(MSG_TRUNC), 16, 128);
    assert!(peek_len > 16, "peek len {peek_len}");
    assert_eq!(fd_poll(0, fd, POLLIN), POLLIN);
    let received = recvmsg(fd, 0, 2048, 128);
    assert_eq!(received, peek_len);
    let datagram = read_payload(page, received as usize);
    let messages = parse_messages(&datagram);
    assert!(messages.iter().any(|m| m.0 == RTM_NEWLINK));
    assert_eq!(messages.last().unwrap().0, NLMSG_DONE);
    assert!(messages.iter().all(|m| m.0 != NLMSG_ERROR));
    // Kernel credentials 0/0/0 with SO_PASSCRED.
    assert_eq!(
        scratch::read_i32(page + MSG_CONTROL as u64 + 8),
        SOL_SOCKET as i32
    );
    assert_eq!(scratch::read_i32(page + MSG_CONTROL as u64 + 12), 2);
    assert_eq!(scratch::read_i32(page + MSG_CONTROL as u64 + 16), 0);
    assert_eq!(scratch::read_u32(page + MSG_CONTROL as u64 + 20), 0);
    assert_eq!(scratch::read_u32(page + MSG_CONTROL as u64 + 24), 0);

    // Single query with ACK returns the link reply followed by NLMSG_ERROR(0).
    let mut single = alloc::vec::Vec::new();
    let mut body = [0u8; 16];
    body[4..8].copy_from_slice(&1u32.to_le_bytes());
    push_msg(&mut single, RTM_GETLINK, 0x1 | 0x4, 12, &body);
    assert_eq!(send_to_kernel(fd, &single), single.len() as i64);
    let received = recvmsg(fd, 0, 2048, 0);
    assert!(received > 0);
    let datagram = read_payload(page, received as usize);
    let messages = parse_messages(&datagram);
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0].0, RTM_NEWLINK);
    assert_eq!(messages[1].0, NLMSG_ERROR);

    // Socket options roundtrip.
    for opt in [
        NETLINK_NO_ENOBUFS,
        NETLINK_EXT_ACK,
        NETLINK_GET_STRICT_CHK,
        NETLINK_PKTINFO,
    ] {
        assert_eq!(setsockopt_int(fd, SOL_NETLINK, opt, 1), 0);
        let (result, value, len) = getsockopt_int(fd, SOL_NETLINK, opt);
        assert_eq!((result, value, len), (0, 1, 4));
    }
    assert_eq!(
        setsockopt_int(fd, SOL_NETLINK, 99, 1),
        Errno::ENOPROTOOPT.as_i64()
    );
    fd_close(0, fd).unwrap();
    cleanup();
}

#[test]
fn netlink_route_mutations_broadcast_and_wake_poll() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    let subscriber = new_netlink(NETLINK_ROUTE, SOCK_RAW | SOCK_NONBLOCK);
    bind_netlink(subscriber, 0, 1 << (RTNLGRP_IPV4_IFADDR - 1));
    assert_eq!(
        setsockopt_int(subscriber, SOL_NETLINK, NETLINK_PKTINFO, 1),
        0
    );
    let requester = new_netlink(NETLINK_ROUTE, SOCK_DGRAM | SOCK_NONBLOCK);
    bind_netlink(requester, 0, 0);

    let mut addr = alloc::vec::Vec::new();
    let mut ifa = [0u8; 8];
    ifa[0] = 2;
    ifa[1] = 32;
    ifa[3] = 254;
    ifa[4..8].copy_from_slice(&1u32.to_le_bytes());
    addr.extend_from_slice(&ifa);
    push_attr(&mut addr, 2, &[127, 0, 0, 9]);
    let mut request = alloc::vec::Vec::new();
    push_msg(&mut request, RTM_NEWADDR, 0x1 | 0x4, 21, &addr);
    assert_eq!(send_to_kernel(requester, &request), request.len() as i64);
    assert_eq!(fd_poll(0, subscriber, POLLIN), POLLIN);

    let page = scratch::user_page();
    let received = recvmsg(subscriber, 0, 2048, 128);
    assert!(received > 0);
    let datagram = read_payload(page, received as usize);
    let messages = parse_messages(&datagram);
    assert_eq!(messages[0].0, RTM_NEWADDR);
    assert_eq!(messages[0].2, 0);
    assert_eq!(
        scratch::read_u32(page + MSG_NAME as u64 + 8),
        1 << (RTNLGRP_IPV4_IFADDR - 1)
    );
    // PKTINFO cmsg carries the destination group mask.
    assert_eq!(
        scratch::read_i32(page + MSG_CONTROL as u64 + 8),
        SOL_NETLINK as i32
    );
    assert_eq!(
        scratch::read_i32(page + MSG_CONTROL as u64 + 12),
        NETLINK_PKTINFO as i32
    );
    assert_eq!(
        scratch::read_u32(page + MSG_CONTROL as u64 + 16),
        1 << (RTNLGRP_IPV4_IFADDR - 1)
    );

    // Drain the RTM_NEWADDR ACK queued on the requester.
    let addr_ack = recvmsg(requester, 0, 2048, 0);
    assert!(addr_ack > 0);
    assert_eq!(
        parse_messages(&read_payload(page, addr_ack as usize))[0].0,
        NLMSG_ERROR
    );

    // Add and delete a route through the syscall layer; requester gets ACKs.
    let _ = setsockopt_int(subscriber, SOL_NETLINK, NETLINK_PKTINFO, 0);
    let subscriber = {
        fd_close(0, subscriber).unwrap();
        let fd = new_netlink(NETLINK_ROUTE, SOCK_RAW | SOCK_NONBLOCK);
        bind_netlink(fd, 0, 1 << (RTNLGRP_IPV4_ROUTE - 1));
        fd
    };
    let mut route = alloc::vec::Vec::new();
    let mut rtm = [0u8; 12];
    rtm[0] = 2;
    rtm[1] = 24;
    rtm[4] = 254;
    rtm[5] = 4;
    rtm[6] = 253;
    rtm[7] = 1;
    route.extend_from_slice(&rtm);
    push_attr(&mut route, 1, &[192, 0, 2, 0]);
    push_attr(&mut route, 4, &1u32.to_le_bytes());
    let mut add = alloc::vec::Vec::new();
    push_msg(
        &mut add,
        RTM_NEWROUTE,
        0x1 | 0x4 | 0x400 | 0x200,
        22,
        &route,
    );
    assert_eq!(send_to_kernel(requester, &add), add.len() as i64);
    let ack = recvmsg(requester, 0, 2048, 0);
    assert!(ack > 0);
    let ack_messages = parse_messages(&read_payload(page, ack as usize));
    assert_eq!(ack_messages[0].0, NLMSG_ERROR);
    if ack_messages[0].0 == NLMSG_ERROR {
        let code = i32::from_le_bytes([
            ack_messages[0].3[0],
            ack_messages[0].3[1],
            ack_messages[0].3[2],
            ack_messages[0].3[3],
        ]);
        assert_eq!(code, 0, "route add ACK error");
    }
    assert_eq!(fd_poll(0, subscriber, POLLIN), POLLIN);
    let event = recvmsg(subscriber, 0, 2048, 0);
    assert!(event > 0);
    let event_messages = parse_messages(&read_payload(page, event as usize));
    assert_eq!(event_messages[0].0, RTM_NEWROUTE);

    let mut dump = alloc::vec::Vec::new();
    let mut rtm_filter = [0u8; 12];
    rtm_filter[0] = 2;
    rtm_filter[5] = 4;
    dump.extend_from_slice(&rtm_filter);
    let mut get = alloc::vec::Vec::new();
    push_msg(&mut get, RTM_GETROUTE, 0x1 | 0x300, 23, &dump);
    assert_eq!(send_to_kernel(requester, &get), get.len() as i64);
    let got = recvmsg(requester, 0, 2048, 0);
    assert!(got > 0);
    let got_messages = parse_messages(&read_payload(page, got as usize));
    assert_eq!(
        got_messages[0].0,
        RTM_NEWROUTE,
        "dump messages types {:?} payload {:02x?}",
        got_messages
            .iter()
            .map(|m| m.0)
            .collect::<alloc::vec::Vec<_>>(),
        got_messages[0].3
    );
    assert_eq!(got_messages.last().unwrap().0, NLMSG_DONE);

    let mut del = alloc::vec::Vec::new();
    push_msg(&mut del, RTM_DELROUTE, 0x1 | 0x4, 24, &route);
    assert_eq!(send_to_kernel(requester, &del), del.len() as i64);
    let ack = recvmsg(requester, 0, 2048, 0);
    assert!(ack > 0);
    assert_eq!(
        parse_messages(&read_payload(page, ack as usize))[0].0,
        NLMSG_ERROR
    );
    let event = recvmsg(subscriber, 0, 2048, 0);
    assert!(event > 0);
    assert_eq!(
        parse_messages(&read_payload(page, event as usize))[0].0,
        RTM_DELROUTE
    );
    let _ = MSG_DONTWAIT;
    let _ = IFLA_IFNAME;
    fd_close(0, subscriber).unwrap();
    fd_close(0, requester).unwrap();
    cleanup();
}
