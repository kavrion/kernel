use super::*;
use kernel_core::KernelError;
use kernel_core::sync::SpinLock;

static TEST_LOCK: SpinLock<()> = SpinLock::new(());

#[test]
fn comm_table_roundtrips_and_rejects_nul() {
    let _guard = TEST_LOCK.lock();
    assert_eq!(BACKEND.comm(31337), None);
    assert_eq!(BACKEND.set_comm(31337, b"worker"), Some(Ok(())));
    assert_eq!(BACKEND.comm(31337), Some(b"worker".to_vec()));
    assert_eq!(
        BACKEND.set_comm(31337, b"abc\0def"),
        Some(Err(KernelError::InvalidArgument))
    );
    assert_eq!(BACKEND.comm(31337), Some(b"worker".to_vec()));
}

#[test]
fn proc_stat_cpuinfo_and_net_surfaces_are_well_formed() {
    let stat = String::from_utf8(proc_stat_text()).expect("utf8 stat");
    assert!(stat.starts_with("cpu  "));
    assert!(stat.contains("\ncpu0 "));
    assert!(stat.contains("\nbtime "));
    assert!(stat.contains("\nprocesses "));
    let cpuinfo = String::from_utf8(cpuinfo_text()).expect("utf8 cpuinfo");
    assert!(cpuinfo.contains("processor\t: 0"));
    assert!(cpuinfo.contains("model name\t:"));

    let dev = String::from_utf8(proc_net_text("dev").unwrap()).expect("utf8 dev");
    assert!(dev.contains("lo:"));
    let route = String::from_utf8(proc_net_text("route").unwrap()).expect("utf8 route");
    assert!(route.starts_with("Iface\tDestination"));
    let arp = String::from_utf8(proc_net_text("arp").unwrap()).expect("utf8 arp");
    assert!(arp.starts_with("IP address"));
    assert!(proc_net_text("tcp").is_some());
    assert!(proc_net_text("protocols").is_some());
    assert!(proc_net_text("missing").is_none());
}

#[test]
fn auxv_and_default_smaps_helpers_are_consistent() {
    let auxv = BACKEND.auxv(1);
    assert_eq!(auxv.len(), 48);
    assert_eq!(u64::from_le_bytes(auxv[0..8].try_into().unwrap()), 6);
    assert!(!BACKEND.io(1).is_empty());
    assert_eq!(BACKEND.environ(1).len(), 0);
}
