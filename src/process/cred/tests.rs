//! Host tests for the credential model.
//!
//! The helpers under test operate on an explicit [`ProcessTable`], so these
//! tests do not need the global `PROCESSES` lock or a booted address space.

use super::{
    CapabilitySets, Credentials, MAX_GROUPS, SECBIT_KEEP_CAPS, SECBIT_NO_SETUID_FIXUP,
    SECBIT_NOROOT, credentials_in, credentials_of_in, fallback_credentials, set_credentials_in,
    set_credentials_of_in,
};
use crate::process::fork::child_credentials;
use crate::process::table::{Process, ProcessTable};
use crate::process::test_support;
use kernel_abi::Errno;
use kernel_abi::caps::{CAP_CHOWN, CAP_KILL, CAP_LAST_CAP, CAP_SETGID, CAP_SETUID, CAP_SYS_ADMIN};
use kernel_core::KernelError;
use kernel_core::task::TaskState;

fn slot(pid: u64) -> Process {
    test_support::fake_process(pid, TaskState::Running)
}

#[test]
fn root_credentials_are_privileged() {
    let creds = Credentials::root();
    assert_eq!((creds.uid, creds.euid, creds.suid), (0, 0, 0));
    assert_eq!((creds.gid, creds.egid, creds.sgid), (0, 0, 0));
    assert_eq!((creds.fsuid, creds.fsgid), (0, 0));
    assert!(creds.groups().is_empty());
    assert_eq!(creds.ngroups, 0);
    assert_eq!(creds.caps.effective, CapabilitySets::ALL_KNOWN);
    assert_eq!(creds.caps.permitted, CapabilitySets::ALL_KNOWN);
    assert_eq!(creds.caps.bounding, CapabilitySets::ALL_KNOWN);
    assert_eq!(creds.caps.inheritable, 0);
    assert_eq!(creds.caps.ambient, 0);
    assert!(!creds.keepcaps);
    assert_eq!(creds.securebits, 0);
}

#[test]
fn all_known_covers_every_abi_capability() {
    assert_eq!(CapabilitySets::ALL_KNOWN, (1u64 << 41) - 1);
    assert_eq!(CapabilitySets::ALL_KNOWN, (1u64 << (CAP_LAST_CAP + 1)) - 1);

    let creds = Credentials::root();
    assert!(creds.caps.has_effective(CAP_LAST_CAP));
    assert!(creds.caps.has_bounding(CAP_CHOWN));
    assert!(!creds.caps.has_effective(CAP_LAST_CAP + 1));
    assert!(!creds.caps.has_permitted(CAP_LAST_CAP + 1));
}

#[test]
fn root_shortcut_grants_effective_and_permitted_until_noroot() {
    let mut creds = Credentials::root();
    creds.caps = CapabilitySets::empty();
    assert!(creds.has_cap_effective(CAP_SYS_ADMIN));
    assert!(creds.has_cap_permitted(CAP_SYS_ADMIN));

    creds.securebits = SECBIT_NOROOT;
    assert!(!creds.has_cap_effective(CAP_SYS_ADMIN));
    assert!(!creds.has_cap_permitted(CAP_SYS_ADMIN));

    creds.caps.raise_effective(CAP_SYS_ADMIN);
    assert!(creds.has_cap_effective(CAP_SYS_ADMIN));
    assert!(!creds.has_cap_permitted(CAP_SYS_ADMIN));
}

#[test]
fn non_root_only_sees_its_sets() {
    let mut creds = Credentials::root();
    creds.uid = 1000;
    creds.euid = 1000;
    creds.caps = CapabilitySets::empty();
    creds.caps.raise_permitted(CAP_CHOWN);
    creds.caps.raise_effective(CAP_CHOWN);

    assert!(creds.has_cap_effective(CAP_CHOWN));
    assert!(creds.has_cap_permitted(CAP_CHOWN));
    assert!(!creds.has_cap_effective(CAP_SYS_ADMIN));
    assert!(!creds.has_cap_permitted(CAP_SYS_ADMIN));
    assert!(!creds.has_cap_effective(CAP_LAST_CAP + 1));
}

#[test]
fn capability_bit_helpers_ignore_unknown_numbers() {
    let mut caps = CapabilitySets::empty();
    assert!(!caps.has_effective(CAP_CHOWN));
    caps.raise_effective(CAP_CHOWN);
    assert!(caps.has_effective(CAP_CHOWN));
    assert_eq!(caps.effective, 1 << CAP_CHOWN);

    caps.drop_effective(CAP_CHOWN);
    assert!(!caps.has_effective(CAP_CHOWN));

    caps.raise_effective(CAP_LAST_CAP + 1);
    assert_eq!(caps.effective, 0);
}

#[test]
fn supplementary_groups_are_bounded() {
    let mut creds = Credentials::root();
    assert!(creds.groups().is_empty());

    assert_eq!(creds.set_groups(&[10, 20, 30]), Ok(()));
    assert_eq!(creds.ngroups, 3);
    assert_eq!(creds.groups(), &[10, 20, 30]);

    let oversized = [7u32; MAX_GROUPS + 1];
    assert_eq!(
        creds.set_groups(&oversized),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    // A rejected list leaves the previous value untouched.
    assert_eq!(creds.groups(), &[10, 20, 30]);
}

#[test]
fn a_new_slot_starts_as_root() {
    let process = slot(1);
    assert_eq!(process.cred, Credentials::root());
}

#[test]
fn fork_inherits_the_caller_credentials() {
    let mut parent = slot(2);
    parent.cred.uid = 1000;
    parent.cred.euid = 1000;
    parent.cred.caps = CapabilitySets::empty();
    assert_eq!(child_credentials(&parent), parent.cred);
}

#[test]
fn current_credentials_follow_the_current_slot() {
    let mut table = ProcessTable::new();
    table.slots[0] = Some(slot(1));
    let mut rootless = Credentials::root();
    rootless.uid = 1000;
    rootless.euid = 1000;
    rootless.caps = CapabilitySets::empty();
    table.slots[1] = Some(slot(2));
    if let Some(process) = table.slots[1].as_mut() {
        process.cred = rootless;
    }
    table.current = 1;

    assert_eq!(credentials_in(&table), Ok(rootless));
    assert_eq!(credentials_of_in(&table, 1), Ok(Credentials::root()));
    assert_eq!(credentials_of_in(&table, 2), Ok(rootless));
}

#[test]
fn updating_the_current_slot_leaves_other_processes_untouched() {
    let mut table = ProcessTable::new();
    table.slots[0] = Some(slot(1));
    table.slots[1] = Some(slot(2));
    table.current = 0;

    let mut creds = Credentials::root();
    creds.uid = 1000;
    creds.euid = 1000;
    creds.gid = 1000;
    creds.egid = 1000;
    creds.fsuid = 1000;
    creds.fsgid = 1000;
    creds.caps = CapabilitySets::empty();
    assert_eq!(set_credentials_in(&mut table, creds), Ok(()));

    assert_eq!(credentials_in(&table), Ok(creds));
    assert_eq!(credentials_of_in(&table, 2), Ok(Credentials::root()));
}

#[test]
fn setting_credentials_by_pid_updates_only_that_slot() {
    let mut table = ProcessTable::new();
    table.slots[0] = Some(slot(1));
    table.slots[1] = Some(slot(2));
    table.current = 0;

    let mut creds = Credentials::root();
    creds.uid = 1000;
    creds.euid = 1000;
    assert_eq!(set_credentials_of_in(&mut table, 2, creds), Ok(()));

    assert_eq!(credentials_of_in(&table, 1), Ok(Credentials::root()));
    assert_eq!(credentials_of_in(&table, 2), Ok(creds));
}

#[test]
fn unknown_pid_reports_esrch() {
    let mut table = ProcessTable::new();
    table.slots[0] = Some(slot(1));
    table.current = 0;

    assert_eq!(
        credentials_of_in(&table, 99),
        Err(KernelError::Abi(Errno::ESRCH))
    );
    assert_eq!(
        set_credentials_of_in(&mut table, 99, Credentials::root()),
        Err(KernelError::Abi(Errno::ESRCH))
    );
}

#[test]
fn oversized_group_count_is_rejected() {
    let mut table = ProcessTable::new();
    table.slots[0] = Some(slot(1));
    table.current = 0;

    let mut creds = Credentials::root();
    creds.ngroups = (MAX_GROUPS + 1) as u8;
    assert_eq!(
        set_credentials_in(&mut table, creds),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    assert_eq!(
        set_credentials_of_in(&mut table, 1, creds),
        Err(KernelError::Abi(Errno::EINVAL))
    );
    assert_eq!(credentials_in(&table), Ok(Credentials::root()));
}

fn unprivileged() -> Credentials {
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
fn privileged_setuid_moves_real_effective_and_saved() {
    let mut creds = Credentials::root();
    assert_eq!(creds.apply_setuid(1000), Ok(()));
    assert_eq!(
        (creds.uid, creds.euid, creds.suid, creds.fsuid),
        (1000, 1000, 1000, 1000)
    );
    assert_eq!(
        (creds.gid, creds.egid, creds.sgid, creds.fsgid),
        (0, 0, 0, 0)
    );
}

#[test]
fn unprivileged_setuid_only_matches_current_ids() {
    let mut creds = unprivileged();
    assert_eq!(creds.apply_setuid(1000), Ok(()));
    assert_eq!(
        creds.apply_setuid(2000),
        Err(KernelError::Abi(Errno::EPERM))
    );
    assert_eq!((creds.uid, creds.euid, creds.suid), (1000, 1000, 1000));

    // Only the effective ID changes, the real and saved IDs stay put.
    let mut creds = unprivileged();
    creds.suid = 2000;
    assert_eq!(creds.apply_setuid(2000), Ok(()));
    assert_eq!((creds.uid, creds.euid, creds.suid), (1000, 2000, 2000));
}

#[test]
fn setreuid_uses_sentinels_and_updates_the_saved_id() {
    let mut creds = Credentials::root();
    assert_eq!(creds.apply_setreuid(Some(100), Some(200)), Ok(()));
    assert_eq!((creds.uid, creds.euid, creds.suid), (100, 200, 200));
    assert_eq!(creds.fsuid, 200);

    // The `-1` effective sentinel keeps the effective ID and lets a real-ID
    // change refresh the saved ID from it.
    let mut creds = unprivileged();
    creds.suid = 0;
    assert_eq!(creds.apply_setreuid(Some(1000), None), Ok(()));
    assert_eq!((creds.uid, creds.euid, creds.suid), (1000, 1000, 1000));
}

#[test]
fn setresuid_sentinel_leaves_ids_untouched() {
    let mut creds = Credentials::root();
    assert_eq!(creds.apply_setresuid(None, Some(1000), None), Ok(()));
    assert_eq!((creds.uid, creds.euid, creds.suid), (0, 1000, 0));
    assert_eq!(creds.fsuid, 1000);

    let mut creds = Credentials::root();
    assert_eq!(creds.apply_setresgid(None, Some(1000), Some(2000)), Ok(()));
    assert_eq!((creds.gid, creds.egid, creds.sgid), (0, 1000, 2000));
    assert_eq!(creds.fsgid, 1000);
}

#[test]
fn setresuid_rejects_unprivileged_foreign_ids_without_partial_updates() {
    let mut creds = unprivileged();
    assert_eq!(
        creds.apply_setresuid(Some(2000), None, None),
        Err(KernelError::Abi(Errno::EPERM))
    );
    assert_eq!(
        creds.apply_setresgid(None, Some(2000), None),
        Err(KernelError::Abi(Errno::EPERM))
    );
    assert_eq!(creds, unprivileged());

    // A request inside the current {real, effective, saved} set is accepted.
    assert_eq!(creds.apply_setresuid(Some(1000), None, None), Ok(()));
    assert_eq!(creds.apply_setresgid(Some(1000), None, None), Ok(()));
}

#[test]
fn setregid_updates_the_saved_group_and_filesystem_id() {
    let mut creds = Credentials::root();
    assert_eq!(creds.apply_setregid(Some(100), Some(200)), Ok(()));
    assert_eq!((creds.gid, creds.egid, creds.sgid), (100, 200, 200));
    assert_eq!(creds.fsgid, 200);
}

#[test]
fn setuid_away_from_root_drops_permitted_and_effective() {
    let mut creds = Credentials::root();
    creds.caps.ambient = 1 << CAP_CHOWN;
    assert_eq!(creds.apply_setuid(1000), Ok(()));
    assert_eq!(creds.caps.permitted, 0);
    assert_eq!(creds.caps.effective, 0);
    assert_eq!(creds.caps.ambient, 0);
}

#[test]
fn keepcaps_preserves_permitted_but_clears_effective() {
    let mut creds = Credentials::root();
    creds.keepcaps = true;
    assert_eq!(creds.apply_setuid(1000), Ok(()));
    assert_eq!(creds.caps.permitted, CapabilitySets::ALL_KNOWN);
    assert_eq!(creds.caps.effective, 0);

    let mut creds = Credentials::root();
    creds.securebits = SECBIT_KEEP_CAPS;
    assert_eq!(creds.apply_setuid(1000), Ok(()));
    assert_eq!(creds.caps.permitted, CapabilitySets::ALL_KNOWN);
    assert_eq!(creds.caps.effective, 0);
}

#[test]
fn no_setuid_fixup_preserves_every_capability_set() {
    let mut creds = Credentials::root();
    creds.securebits = SECBIT_NO_SETUID_FIXUP;
    creds.caps.ambient = 1 << CAP_CHOWN;
    assert_eq!(creds.apply_setuid(1000), Ok(()));
    assert_eq!(creds.caps.permitted, CapabilitySets::ALL_KNOWN);
    assert_eq!(creds.caps.effective, CapabilitySets::ALL_KNOWN);
    assert_eq!(creds.caps.ambient, 1 << CAP_CHOWN);
}

#[test]
fn returning_to_root_promotes_permitted_into_effective() {
    let mut creds = unprivileged();
    creds.caps.permitted = (1 << CAP_CHOWN) | (1 << CAP_SETUID);
    creds.caps.effective = 1 << CAP_SETUID;
    assert_eq!(creds.apply_setresuid(None, Some(0), None), Ok(()));
    assert_eq!(creds.euid, 0);
    assert_eq!(creds.fsuid, 0);
    assert_eq!(creds.caps.effective, creds.caps.permitted);
}

#[test]
fn ambient_is_cleared_when_euid_or_fsuid_leave_root() {
    let mut creds = Credentials::root();
    creds.caps.ambient = 1 << CAP_CHOWN;
    assert_eq!(creds.apply_setresuid(None, Some(1000), None), Ok(()));
    assert_eq!(creds.caps.ambient, 0);

    let mut creds = Credentials::root();
    creds.caps.ambient = 1 << CAP_CHOWN;
    assert_eq!(creds.apply_setfsuid(1000), 0);
    assert_eq!(creds.fsuid, 1000);
    assert_eq!(creds.caps.ambient, 0);
}

#[test]
fn setfsuid_returns_the_previous_id_and_respects_the_allowed_set() {
    let mut creds = Credentials::root();
    assert_eq!(creds.apply_setfsuid(1000), 0);
    assert_eq!(creds.fsuid, 1000);
    assert_eq!(creds.apply_setfsuid(1000), 1000);

    let mut creds = unprivileged();
    creds.suid = 0;
    assert_eq!(creds.apply_setfsuid(2000), 1000);
    assert_eq!(creds.fsuid, 1000);
    assert_eq!(creds.apply_setfsuid(2000), 1000);
    // The saved ID and the sentinel both allow the change.
    assert_eq!(creds.apply_setfsuid(0), 1000);
    assert_eq!(creds.fsuid, 0);
    assert_eq!(creds.apply_setfsuid(u32::MAX), 0);
    assert_eq!(creds.fsuid, 0);
}

#[test]
fn after_exec_keeps_root_functional() {
    let mut creds = Credentials::root();
    creds.caps.ambient = 1 << CAP_CHOWN;
    creds.caps.inheritable = 1 << CAP_SYS_ADMIN;
    creds.securebits = SECBIT_KEEP_CAPS;
    creds.keepcaps = true;
    creds.after_exec();

    assert_eq!(creds.caps.ambient, 1 << CAP_CHOWN);
    assert_eq!(creds.caps.inheritable, 1 << CAP_SYS_ADMIN);
    assert_eq!(creds.caps.permitted, CapabilitySets::ALL_KNOWN);
    assert_eq!(creds.caps.effective, CapabilitySets::ALL_KNOWN);
    assert_eq!(creds.caps.bounding, CapabilitySets::ALL_KNOWN);
    assert!(!creds.has_securebit(SECBIT_KEEP_CAPS));
    assert!(!creds.keepcaps);
}

#[test]
fn after_exec_collapses_capabilities_to_ambient() {
    let mut creds = unprivileged();
    creds.caps.ambient = 1 << CAP_CHOWN;
    creds.caps.inheritable = 1 << CAP_SYS_ADMIN;
    creds.after_exec();

    assert_eq!(creds.caps.ambient, 1 << CAP_CHOWN);
    assert_eq!(creds.caps.permitted, 1 << CAP_CHOWN);
    assert_eq!(creds.caps.effective, 1 << CAP_CHOWN);
    assert_eq!(creds.caps.inheritable, 1 << CAP_SYS_ADMIN);
    assert_eq!(creds.caps.bounding, 0);
}

#[test]
fn after_exec_honours_noroot() {
    let mut creds = Credentials::root();
    creds.securebits = SECBIT_NOROOT;
    creds.after_exec();
    assert_eq!(creds.euid, 0);
    assert_eq!(creds.caps.permitted, 0);
    assert_eq!(creds.caps.effective, 0);
}

#[test]
fn gid_changes_do_not_touch_capabilities() {
    let mut creds = Credentials::root();
    creds.caps.effective = 1 << CAP_SETGID;
    creds.caps.permitted = 1 << CAP_SETGID;
    assert_eq!(creds.apply_setgid(1000), Ok(()));
    assert_eq!(creds.caps.effective, 1 << CAP_SETGID);
    assert_eq!(creds.caps.permitted, 1 << CAP_SETGID);
}

#[test]
fn failed_credential_lookup_falls_back_to_nobody() {
    let mut table = ProcessTable::new();
    assert_eq!(fallback_credentials(&table), Credentials::root());
    table.slots[0] = Some(slot(1));
    table.current = 1;
    let fallback = fallback_credentials(&table);
    assert_eq!(fallback, Credentials::nobody());
    assert_ne!(fallback.euid, 0);
    assert!(!fallback.has_cap_effective(CAP_SYS_ADMIN));
    assert!(!fallback.has_cap_effective(CAP_KILL));
}

#[test]
fn kill_permission_checks_uid_and_cap_kill() {
    let _guard = test_support::TABLE_TEST_LOCK.lock();
    test_support::clear();
    test_support::install(0, 100, TaskState::Running);
    test_support::install_child(1, 200, 100, TaskState::Runnable);
    test_support::set_current(0);

    let mut sender = Credentials::nobody();
    sender.uid = 1000;
    sender.euid = 1000;
    sender.suid = 1000;
    let mut target = Credentials::root();
    target.uid = 2000;
    target.euid = 2000;
    target.suid = 2000;
    target.caps = CapabilitySets::empty();
    test_support::set_credentials(0, sender);
    test_support::set_credentials(1, target);

    assert_eq!(
        test_support::send_signal_raw(200, 15),
        Err(KernelError::Abi(Errno::EPERM))
    );
    assert_eq!(test_support::sig_pending(1), 0);

    let mut privileged = sender;
    privileged.caps.effective = 1 << CAP_KILL;
    privileged.caps.permitted = 1 << CAP_KILL;
    test_support::set_credentials(0, privileged);
    assert_eq!(test_support::send_signal_raw(200, 15), Ok(()));
    assert_eq!(test_support::sig_pending(1), 1 << (15 - 1));

    test_support::set_sig_pending(1, 0);
    let mut owner = Credentials::root();
    owner.uid = 2000;
    owner.euid = 2000;
    owner.suid = 2000;
    owner.caps = CapabilitySets::empty();
    test_support::set_credentials(0, owner);
    assert_eq!(test_support::send_signal_raw(200, 15), Ok(()));
    assert_eq!(test_support::sig_pending(1), 1 << (15 - 1));

    test_support::clear();
}
