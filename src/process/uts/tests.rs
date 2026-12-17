//! Host tests for the per-slot UTS namespace table.

use kernel_abi::Errno;
use kernel_core::task::TaskState;

use crate::process::test_support::{self, TABLE_TEST_LOCK};
use crate::process::{CapabilitySets, Credentials};

use super::*;

static UTS_TEST_LOCK: SpinLock<()> = SpinLock::new(());

fn install_root(slot: usize, pid: u64) {
    test_support::install(slot, pid, TaskState::Running);
    test_support::set_credentials(slot, Credentials::root());
}

fn nonroot() -> Credentials {
    let mut creds = Credentials::root();
    creds.uid = 1000;
    creds.euid = 1000;
    creds.suid = 1000;
    creds.gid = 1000;
    creds.egid = 1000;
    creds.sgid = 1000;
    creds.fsuid = 1000;
    creds.fsgid = 1000;
    creds.caps = CapabilitySets::empty();
    creds
}

#[test]
fn defaults_and_name_roundtrip_are_validated() {
    let _vfs = crate::vfs::TEST_LOCK.lock();
    let _guard = UTS_TEST_LOCK.lock();
    let _table = TABLE_TEST_LOCK.lock();
    test_support::clear();
    reset_namespaces();
    install_root(0, 10);
    test_support::set_current(0);

    assert_eq!(current_hostname(), b"kavrion");
    assert_eq!(current_domainname(), b"(none)");
    assert!(set_current_hostname(b"node-1").is_ok());
    assert!(set_current_domainname(b"example.test").is_ok());
    assert_eq!(current_hostname(), b"node-1");
    assert_eq!(current_domainname(), b"example.test");

    let too_long = [b'x'; UTS_NAME_MAX + 1];
    assert_eq!(
        set_current_hostname(&too_long),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        set_current_domainname(&too_long),
        Err(KernelError::InvalidArgument)
    );
    let max_name = [b'y'; UTS_NAME_MAX];
    assert!(set_current_hostname(&max_name).is_ok());
    assert_eq!(current_hostname(), max_name);

    test_support::clear();
    reset_namespaces();
}

#[test]
fn unshare_isolates_slots_and_inherit_shares_cells() {
    let _vfs = crate::vfs::TEST_LOCK.lock();
    let _guard = UTS_TEST_LOCK.lock();
    let _table = TABLE_TEST_LOCK.lock();
    test_support::clear();
    reset_namespaces();
    install_root(0, 10);
    install_root(1, 11);
    test_support::set_current(0);

    assert!(set_current_hostname(b"initial").is_ok());
    assert_eq!(namespace_id_for_slot(0), Some(INITIAL_UTS_NAMESPACE_ID));
    assert!(unshare_current().is_ok());
    let private_id = namespace_id_for_slot(0).expect("slot 0 id");
    assert_ne!(private_id, INITIAL_UTS_NAMESPACE_ID);
    assert!(set_current_hostname(b"private").is_ok());
    assert!(set_current_domainname(b"private.test").is_ok());

    // Slot 1 still shares the initial namespace.
    test_support::set_current(1);
    assert_eq!(current_hostname(), b"initial");
    assert_eq!(current_domainname(), b"(none)");
    assert_eq!(namespace_id_for_slot(1), Some(INITIAL_UTS_NAMESPACE_ID));

    // A forked child inherits the same cell until it unshares.
    test_support::install_child(2, 12, 11, TaskState::Runnable);
    inherit(1, 2);
    test_support::set_current(2);
    assert_eq!(current_hostname(), b"initial");
    assert!(set_current_hostname(b"from-child").is_ok());
    test_support::set_current(1);
    assert_eq!(current_hostname(), b"from-child");
    assert_eq!(namespace_id_for_slot(2), Some(INITIAL_UTS_NAMESPACE_ID));
    test_support::set_current(2);
    assert!(unshare_current().is_ok());
    assert!(set_current_hostname(b"isolated-child").is_ok());
    test_support::set_current(1);
    assert_eq!(current_hostname(), b"from-child");

    // CLONE_NEWUTS child gets a fresh cell with copied names.
    test_support::install_child(3, 13, 11, TaskState::Runnable);
    inherit_isolated(1, 3);
    test_support::set_current(3);
    assert_eq!(current_hostname(), b"from-child");
    let child_id = namespace_id_for_slot(3).expect("child id");
    assert_ne!(child_id, INITIAL_UTS_NAMESPACE_ID);
    assert!(set_current_hostname(b"new-uts").is_ok());
    test_support::set_current(1);
    assert_eq!(current_hostname(), b"from-child");

    // setns installs a private clone of the referenced namespace.
    test_support::set_current(0);
    let reference = reference_for_slot(1);
    assert!(setns_current(&reference).is_ok());
    assert_eq!(current_hostname(), b"from-child");
    let switched_id = namespace_id_for_slot(0).expect("switched id");
    assert_ne!(switched_id, private_id);
    assert!(set_current_hostname(b"after-setns").is_ok());
    test_support::set_current(1);
    assert_eq!(current_hostname(), b"from-child");

    forget(3);
    assert_eq!(namespace_id_for_slot(3), Some(INITIAL_UTS_NAMESPACE_ID));
    test_support::clear();
    reset_namespaces();
}

#[test]
fn namespace_operations_require_sys_admin() {
    let _vfs = crate::vfs::TEST_LOCK.lock();
    let _guard = UTS_TEST_LOCK.lock();
    let _table = TABLE_TEST_LOCK.lock();
    test_support::clear();
    reset_namespaces();
    install_root(0, 10);
    test_support::set_credentials(0, nonroot());
    test_support::set_current(0);

    assert_eq!(
        set_current_hostname(b"denied"),
        Err(KernelError::Abi(Errno::EPERM))
    );
    assert_eq!(
        set_current_domainname(b"denied"),
        Err(KernelError::Abi(Errno::EPERM))
    );
    assert_eq!(unshare_current(), Err(KernelError::Abi(Errno::EPERM)));
    let reference = current_reference();
    assert_eq!(
        setns_current(&reference),
        Err(KernelError::Abi(Errno::EPERM))
    );
    assert_eq!(current_hostname(), b"kavrion");

    test_support::clear();
    reset_namespaces();
}
