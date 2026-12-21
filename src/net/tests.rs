use super::*;

#[test]
fn poll_without_a_stack_reports_no_activity() {
    assert!(!poll());
}

#[test]
fn next_hop_uses_the_gateway_only_off_link() {
    assert_eq!(next_hop(NET_IP), NET_IP);
    assert_eq!(
        next_hop(Ipv4Addr::new(10, 0, 2, 2)),
        Ipv4Addr::new(10, 0, 2, 2)
    );
    assert_eq!(
        next_hop(Ipv4Addr::new(10, 0, 2, 255)),
        Ipv4Addr::new(10, 0, 2, 255)
    );
    assert_eq!(next_hop(Ipv4Addr::new(10, 0, 3, 1)), NET_GATEWAY);
    assert_eq!(next_hop(Ipv4Addr::BROADCAST), Ipv4Addr::BROADCAST);
}

#[test]
fn socket_without_stack_addresses_and_readiness() {
    let socket = UdpSocket::new();
    assert_eq!(socket.local_addr(), None);
    assert_eq!(socket.peer_addr(), None);
    assert!(!socket.readable());
    assert!(!socket.writable());
    assert_eq!(
        socket.send(b"x").unwrap_err(),
        KernelError::Abi(Errno::EDESTADDRREQ)
    );
    assert_eq!(
        socket.recv(&mut [0u8; 1]).unwrap_err(),
        KernelError::Abi(Errno::ENETDOWN)
    );
    assert_eq!(
        socket.bind(Ipv4Addr::new(192, 0, 2, 1), 0).unwrap_err(),
        KernelError::Abi(Errno::EADDRNOTAVAIL)
    );
    assert_eq!(
        socket.bind(Ipv4Addr::ANY, 0).unwrap_err(),
        KernelError::Abi(Errno::ENETDOWN)
    );
}

#[test]
fn tcp_socket_without_stack_reports_enetdown_and_no_peer() {
    let socket = TcpSocket::new();
    assert_eq!(socket.local_addr(), None);
    assert_eq!(socket.peer_addr(), None);
    assert!(!socket.readable());
    assert!(!socket.writable());
    assert_eq!(
        socket
            .connect((Ipv4Addr::new(10, 0, 2, 2), 45_679))
            .unwrap_err(),
        KernelError::Abi(Errno::ENETDOWN)
    );
    assert_eq!(
        socket.send(b"ping").unwrap_err(),
        KernelError::Abi(Errno::ENETDOWN)
    );
    assert_eq!(
        socket.read(&mut [0u8; 1]).unwrap_err(),
        KernelError::Abi(Errno::ENETDOWN)
    );
    assert_eq!(socket.shutdown(0), Ok(()));
    assert_eq!(
        socket.bind(Ipv4Addr::new(192, 0, 2, 1), 0).unwrap_err(),
        KernelError::Abi(Errno::EADDRNOTAVAIL)
    );
    assert_eq!(
        socket.bind(Ipv4Addr::ANY, 0).unwrap_err(),
        KernelError::Abi(Errno::ENETDOWN)
    );
}
