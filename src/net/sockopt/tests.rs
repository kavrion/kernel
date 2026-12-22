use super::*;

#[test]
fn defaults_match_the_stored_linux_values() {
    let options = SockOptions::new();
    assert_eq!(
        options.get(SOL_SOCKET, SO_RCVBUF, false),
        Ok(SockOptValue::Int(DEFAULT_SOCKET_BUF))
    );
    assert_eq!(
        options.get(SOL_SOCKET, SO_SNDBUF, true),
        Ok(SockOptValue::Int(DEFAULT_SOCKET_BUF))
    );
    assert_eq!(
        options.get(SOL_SOCKET, SO_KEEPALIVE, false),
        Ok(SockOptValue::Int(0))
    );
    assert_eq!(
        options.get(SOL_SOCKET, SO_RCVTIMEO, false),
        Ok(SockOptValue::Timeval(Timeval {
            tv_sec: 0,
            tv_usec: 0
        }))
    );
    assert_eq!(
        options.get(IPPROTO_TCP, TCP_NODELAY, true),
        Ok(SockOptValue::Int(0))
    );
    assert_eq!(
        options.get(IPPROTO_TCP, TCP_NODELAY, false),
        Err(Errno::ENOPROTOOPT)
    );
    assert_eq!(
        options.get(IPPROTO_IP, IP_TOS, false),
        Ok(SockOptValue::Int(0))
    );
}

#[test]
fn set_and_get_roundtrip() {
    let mut options = SockOptions::new();
    let values = [
        (SOL_SOCKET, SO_REUSEADDR, SockOptValue::Int(1)),
        (SOL_SOCKET, SO_KEEPALIVE, SockOptValue::Int(1)),
        (SOL_SOCKET, SO_RCVBUF, SockOptValue::Int(65_536)),
        (SOL_SOCKET, SO_SNDBUF, SockOptValue::Int(32_768)),
        (IPPROTO_IP, IP_TOS, SockOptValue::Int(0x10)),
        (IPPROTO_TCP, TCP_NODELAY, SockOptValue::Int(1)),
    ];
    for (level, optname, value) in values {
        assert_eq!(options.set(level, optname, value, true), Ok(()));
        let expected = match (optname, value) {
            (SO_RCVBUF, SockOptValue::Int(value)) | (SO_SNDBUF, SockOptValue::Int(value)) => {
                SockOptValue::Int(value * 2)
            }
            _ => value,
        };
        assert_eq!(options.get(level, optname, true), Ok(expected));
    }

    let timeout = Timeval {
        tv_sec: 2,
        tv_usec: 500_000,
    };
    assert_eq!(
        options.set(
            SOL_SOCKET,
            SO_RCVTIMEO,
            SockOptValue::Timeval(timeout),
            false
        ),
        Ok(())
    );
    assert_eq!(
        options.get(SOL_SOCKET, SO_RCVTIMEO, false),
        Ok(SockOptValue::Timeval(timeout))
    );
}

#[test]
fn unknown_options_and_invalid_values_are_rejected() {
    let mut options = SockOptions::new();
    assert_eq!(
        options.set(6, 99, SockOptValue::Int(1), true),
        Err(Errno::ENOPROTOOPT)
    );
    assert_eq!(
        options.set(1, SO_TYPE, SockOptValue::Int(1), true),
        Err(Errno::ENOPROTOOPT)
    );
    assert_eq!(
        options.set(
            IPPROTO_IP,
            IP_TOS,
            SockOptValue::Timeval(Timeval::default()),
            false
        ),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        options.set(SOL_SOCKET, SO_RCVBUF, SockOptValue::Int(-1), false),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        options.set(
            SOL_SOCKET,
            SO_RCVTIMEO,
            SockOptValue::Timeval(Timeval {
                tv_sec: 0,
                tv_usec: USEC_PER_SEC
            }),
            false
        ),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        SockOptions::set_len(IPPROTO_TCP, TCP_NODELAY, false),
        Err(Errno::ENOPROTOOPT)
    );
    assert_eq!(
        SockOptions::set_len(SOL_SOCKET, SO_RCVTIMEO, false),
        Ok(SOCKOPT_TIMEVAL_LEN)
    );
}
#[test]
fn receive_timestamp_options_roundtrip_old_and_new() {
    let mut options = SockOptions::new();
    assert_eq!(options.timestamp_state(), TimestampState::default());
    assert_eq!(
        options.get(SOL_SOCKET, SO_TIMESTAMP, false),
        Ok(SockOptValue::Int(0))
    );

    options
        .set(SOL_SOCKET, SO_TIMESTAMP_OLD, SockOptValue::Int(1), false)
        .unwrap();
    assert_eq!(
        options.get(SOL_SOCKET, SO_TIMESTAMP_OLD, false),
        Ok(SockOptValue::Int(1))
    );
    assert_eq!(
        options.get(SOL_SOCKET, SO_TIMESTAMP_NEW, false),
        Ok(SockOptValue::Int(0))
    );
    assert_eq!(
        options.get(SOL_SOCKET, SO_TIMESTAMPNS_OLD, false),
        Ok(SockOptValue::Int(0))
    );
    assert_eq!(
        options.timestamp_state(),
        TimestampState {
            enabled: true,
            nanosecond: false,
            new_abi: false,
            timestamping_flags: 0,
        }
    );

    options
        .set(SOL_SOCKET, SO_TIMESTAMPNS_NEW, SockOptValue::Int(1), false)
        .unwrap();
    assert_eq!(
        options.get(SOL_SOCKET, SO_TIMESTAMPNS_NEW, false),
        Ok(SockOptValue::Int(1))
    );
    assert_eq!(
        options.get(SOL_SOCKET, SO_TIMESTAMPNS_OLD, false),
        Ok(SockOptValue::Int(0))
    );
    assert_eq!(
        options.get(SOL_SOCKET, SO_TIMESTAMP_NEW, false),
        Ok(SockOptValue::Int(1))
    );
    assert_eq!(
        options.timestamp_state(),
        TimestampState {
            enabled: true,
            nanosecond: true,
            new_abi: true,
            timestamping_flags: 0,
        }
    );

    // Disabling clears the receive flags but preserves the ABI selector,
    // matching Linux `__sock_set_timestamps`.
    options
        .set(SOL_SOCKET, SO_TIMESTAMP_OLD, SockOptValue::Int(0), false)
        .unwrap();
    assert_eq!(
        options.get(SOL_SOCKET, SO_TIMESTAMP_NEW, false),
        Ok(SockOptValue::Int(0))
    );
    assert_eq!(
        options.get(SOL_SOCKET, SO_TIMESTAMPNS_NEW, false),
        Ok(SockOptValue::Int(0))
    );
    assert!(!options.timestamp_state().enabled);

    options
        .set(SOL_SOCKET, SO_TIMESTAMP_NEW, SockOptValue::Int(1), false)
        .unwrap();
    assert_eq!(
        options.get(SOL_SOCKET, SO_TIMESTAMP_NEW, false),
        Ok(SockOptValue::Int(1))
    );
    assert_eq!(
        options.get(SOL_SOCKET, SO_TIMESTAMP_OLD, false),
        Ok(SockOptValue::Int(0))
    );
    assert!(options.timestamp_state().new_abi);
}

#[test]
fn timestamping_option_validates_flags_and_roundtrips_struct() {
    let mut options = SockOptions::new();
    let flags = (SOF_TIMESTAMPING_RX_SOFTWARE | SOF_TIMESTAMPING_SOFTWARE) as i32;
    options
        .set(
            SOL_SOCKET,
            SO_TIMESTAMPING_OLD,
            SockOptValue::Timestamping { flags, bind_phc: 0 },
            false,
        )
        .unwrap();
    assert_eq!(
        options.get(SOL_SOCKET, SO_TIMESTAMPING_OLD, false),
        Ok(SockOptValue::Timestamping { flags, bind_phc: 0 })
    );
    assert_eq!(
        options.get(SOL_SOCKET, SO_TIMESTAMPING_NEW, false),
        Ok(SockOptValue::Timestamping {
            flags: 0,
            bind_phc: 0,
        }),
        "NEW getter returns flags only when selected through a NEW option"
    );

    options
        .set(
            SOL_SOCKET,
            SO_TIMESTAMPING_NEW,
            SockOptValue::Timestamping { flags, bind_phc: 3 },
            false,
        )
        .unwrap();
    assert_eq!(
        options.get(SOL_SOCKET, SO_TIMESTAMPING_NEW, false),
        Ok(SockOptValue::Timestamping { flags, bind_phc: 3 })
    );
    assert_eq!(options.timestamp_state().timestamping_flags, flags as u32);

    for bad in [
        1 << 19,
        -1,
        (SOF_TIMESTAMPING_OPT_ID_TCP) as i32,
        (SOF_TIMESTAMPING_OPT_STATS) as i32,
    ] {
        assert_eq!(
            options.set(
                SOL_SOCKET,
                SO_TIMESTAMPING_OLD,
                SockOptValue::Timestamping {
                    flags: bad,
                    bind_phc: 0,
                },
                false,
            ),
            Err(Errno::EINVAL),
            "flags {bad:#x}"
        );
    }

    let ok_combo = (SOF_TIMESTAMPING_OPT_ID | SOF_TIMESTAMPING_OPT_ID_TCP) as i32;
    assert!(
        options
            .set(
                SOL_SOCKET,
                SO_TIMESTAMPING_OLD,
                SockOptValue::Timestamping {
                    flags: ok_combo,
                    bind_phc: 0,
                },
                false,
            )
            .is_ok()
    );
    let ok_stats = (SOF_TIMESTAMPING_OPT_STATS | SOF_TIMESTAMPING_OPT_TSONLY) as i32;
    assert!(
        options
            .set(
                SOL_SOCKET,
                SO_TIMESTAMPING_OLD,
                SockOptValue::Timestamping {
                    flags: ok_stats,
                    bind_phc: 0,
                },
                false,
            )
            .is_ok()
    );
}

#[test]
fn new_socket_options_store_and_apply_limits() {
    let mut options = SockOptions::new();
    assert_eq!(
        options.set(SOL_SOCKET, SO_PRIORITY, SockOptValue::Int(6), true),
        Ok(())
    );
    assert_eq!(options.priority(), 6);
    assert_eq!(
        options.get(SOL_SOCKET, SO_PRIORITY, true),
        Ok(SockOptValue::Int(6))
    );
    let mut device = [0u8; IFNAMSIZ];
    device[..2].copy_from_slice(b"lo");
    assert_eq!(
        options.set(
            SOL_SOCKET,
            SO_BINDTODEVICE,
            SockOptValue::Device(device, 2),
            true,
        ),
        Ok(())
    );
    assert_eq!(options.bind_device(), "lo");
    assert_eq!(
        options.get(SOL_SOCKET, SO_BINDTODEVICE, true),
        Ok(SockOptValue::Device(device, 2))
    );
    for (option, value) in [(TCP_KEEPIDLE, 60), (TCP_KEEPINTVL, 10), (TCP_KEEPCNT, 4)] {
        assert_eq!(
            options.set(IPPROTO_TCP, option, SockOptValue::Int(value), true),
            Ok(())
        );
    }
    assert_eq!(options.keepalive_idle_ms(), 60_000);
    assert_eq!(options.keepalive_interval_ms(), 10_000);
    assert_eq!(options.keepalive_count(), 4);
    assert_eq!(
        options.set(IPPROTO_TCP, TCP_KEEPIDLE, SockOptValue::Int(0), true),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        options.set(IPPROTO_IP, IP_RECVTTL, SockOptValue::Int(1), false),
        Ok(())
    );
    assert_eq!(
        options.get(IPPROTO_IP, IP_RECVTTL, false),
        Ok(SockOptValue::Int(1))
    );
    let timeout = Timeval {
        tv_sec: 1,
        tv_usec: 500_000,
    };
    options
        .set(
            SOL_SOCKET,
            SO_RCVTIMEO,
            SockOptValue::Timeval(timeout),
            false,
        )
        .unwrap();
    assert_eq!(options.recv_timeout_ms(), 1_500);
    assert_eq!(
        options.set(SOL_SOCKET, SO_PRIORITY, SockOptValue::Int(-1), true),
        Err(Errno::EINVAL)
    );
}

#[test]
fn passrights_and_timestamp_set_lengths() {
    let mut options = SockOptions::new();
    options
        .set(SOL_SOCKET, SO_PASSRIGHTS, SockOptValue::Int(1), false)
        .unwrap();
    assert_eq!(
        options.get(SOL_SOCKET, SO_PASSRIGHTS, false),
        Ok(SockOptValue::Int(1))
    );
    for option in [
        SO_TIMESTAMP,
        SO_TIMESTAMP_OLD,
        SO_TIMESTAMP_NEW,
        SO_TIMESTAMPNS,
        SO_TIMESTAMPNS_OLD,
        SO_TIMESTAMPNS_NEW,
        SO_TIMESTAMPING_OLD,
        SO_TIMESTAMPING_NEW,
        SO_PASSRIGHTS,
    ] {
        assert_eq!(
            SockOptions::set_len(SOL_SOCKET, option, false),
            Ok(SOCKOPT_INT_LEN),
            "option {option}"
        );
    }
}
