//! Host tests for `security.capability` parsing and exec capability rules.

use kernel_abi::Errno;
use kernel_abi::caps::{
    CAP_CHOWN, CAP_KILL, CAP_LAST_CAP, CAP_MAC_OVERRIDE, CAP_NET_ADMIN, CAP_SYS_ADMIN,
};
use kernel_core::KernelError;

use super::*;
use crate::process::cred::{CapabilitySets, Credentials, SECBIT_NOROOT};

fn bit(cap: u32) -> u64 {
    1u64 << cap
}

fn v1(effective: bool, permitted: u32, inheritable: u32) -> [u8; 12] {
    let mut out = [0u8; 12];
    let magic = 0x0100_0000u32 | u32::from(effective);
    out[..4].copy_from_slice(&magic.to_le_bytes());
    out[4..8].copy_from_slice(&permitted.to_le_bytes());
    out[8..12].copy_from_slice(&inheritable.to_le_bytes());
    out
}

fn v2(
    effective: bool,
    permitted: u64,
    inheritable: u64,
    revision: u8,
    rootid: u32,
) -> alloc::vec::Vec<u8> {
    let len = if revision == 3 { 24 } else { 20 };
    let mut out = alloc::vec![0u8; len];
    let magic = (u32::from(revision) << 24) | u32::from(effective);
    out[..4].copy_from_slice(&magic.to_le_bytes());
    out[4..8].copy_from_slice(&(permitted as u32).to_le_bytes());
    out[8..12].copy_from_slice(&(inheritable as u32).to_le_bytes());
    out[12..16].copy_from_slice(&((permitted >> 32) as u32).to_le_bytes());
    out[16..20].copy_from_slice(&((inheritable >> 32) as u32).to_le_bytes());
    if len == 24 {
        out[20..24].copy_from_slice(&rootid.to_le_bytes());
    }
    out
}

fn unprivileged(uid: u32, gid: u32) -> Credentials {
    let mut creds = Credentials::root();
    creds.uid = uid;
    creds.euid = uid;
    creds.suid = uid;
    creds.gid = gid;
    creds.egid = gid;
    creds.sgid = gid;
    creds.fsuid = uid;
    creds.fsgid = gid;
    creds.caps = CapabilitySets::empty();
    creds.caps.bounding = CapabilitySets::ALL_KNOWN;
    creds
}

fn image(caps: Option<FileCapability>, _effective: bool, setuid: bool, uid: u32) -> ExecImage {
    ExecImage {
        file_caps: caps,
        setuid,
        setgid: false,
        uid,
        gid: 0,
        nosuid: false,
    }
}

fn file_cap(permitted: u64, inheritable: u64, effective: bool) -> FileCapability {
    FileCapability {
        permitted,
        inheritable,
        effective,
        revision: 2,
        rootid: 0,
    }
}

#[test]
fn parse_accepts_v1_v2_and_v3() {
    let parsed = FileCapability::parse(&v1(true, 0x3, 0x4)).unwrap();
    assert_eq!(parsed.permitted, 0x3);
    assert_eq!(parsed.inheritable, 0x4);
    assert!(parsed.effective);
    assert_eq!(parsed.revision, 1);
    assert_eq!(parsed.rootid, 0);

    let permitted = bit(CAP_CHOWN) | bit(CAP_MAC_OVERRIDE);
    let inheritable = bit(CAP_KILL) | bit(CAP_MAC_OVERRIDE);
    let bytes = v2(false, permitted, inheritable, 2, 0);
    assert_eq!(bytes.len(), 20);
    let parsed = FileCapability::parse(&bytes).unwrap();
    assert_eq!(parsed.permitted, permitted);
    assert_eq!(parsed.inheritable, inheritable);
    assert!(!parsed.effective);
    assert_eq!(parsed.revision, 2);
    assert_eq!(parsed.rootid, 0);

    let bytes = v2(true, permitted, inheritable, 3, 0);
    assert_eq!(bytes.len(), 24);
    let parsed = FileCapability::parse(&bytes).unwrap();
    assert_eq!(parsed.revision, 3);
    assert_eq!(parsed.rootid, 0);
    assert_eq!(parsed.permitted, permitted);
    assert!(parsed.applies_in_initial_namespace());

    let foreign = FileCapability::parse(&v2(true, permitted, 0, 3, 1000)).unwrap();
    assert_eq!(foreign.rootid, 1000);
    assert!(!foreign.applies_in_initial_namespace());

    // Revision 2 encoding round-trips.
    let original = file_cap(permitted, inheritable, true);
    let encoded = original.encode_v2();
    let decoded = FileCapability::parse(&encoded).unwrap();
    assert_eq!(decoded, original);
}

#[test]
fn parse_rejects_malformed_capabilities() {
    // Wrong sizes and truncated values.
    for bytes in [
        alloc::vec![],
        alloc::vec![0u8; 4],
        alloc::vec![0u8; 11],
        v2(true, 0, 0, 2, 0)[..12].to_vec(),
        {
            let mut short = v2(true, 0, 0, 3, 0);
            short.truncate(20);
            short
        },
    ] {
        assert_eq!(
            FileCapability::parse(&bytes).err(),
            Some(KernelError::Abi(Errno::EINVAL)),
            "len {}",
            bytes.len()
        );
    }
    // Unknown revisions.
    for revision in [0u8, 4, 0xff] {
        let bytes = v2(false, 0, 0, revision, 0);
        assert_eq!(
            FileCapability::parse(&bytes).err(),
            Some(KernelError::Abi(Errno::EINVAL)),
            "revision {revision}"
        );
    }
    // Unknown flags bits.
    let mut bad_flags = v1(false, 0, 0);
    bad_flags[..4].copy_from_slice(&0x0100_0002u32.to_le_bytes());
    assert_eq!(
        FileCapability::parse(&bad_flags).err(),
        Some(KernelError::Abi(Errno::EINVAL))
    );
    // Bits above CAP_LAST_CAP.
    let high = 1u64 << (CAP_LAST_CAP + 1);
    let bytes = v2(false, high, 0, 2, 0);
    assert_eq!(
        FileCapability::parse(&bytes).err(),
        Some(KernelError::Abi(Errno::EINVAL))
    );
    let bytes = v2(false, 0, high, 2, 0);
    assert_eq!(
        FileCapability::parse(&bytes).err(),
        Some(KernelError::Abi(Errno::EINVAL))
    );
}

#[test]
fn exec_applies_permitted_effective_inheritable_and_bounding() {
    let mut old = unprivileged(1000, 1000);
    old.caps.inheritable = bit(CAP_CHOWN);
    old.caps.bounding = CapabilitySets::ALL_KNOWN & !bit(CAP_NET_ADMIN);
    let caps = file_cap(
        bit(CAP_SYS_ADMIN) | bit(CAP_NET_ADMIN),
        bit(CAP_CHOWN) | bit(CAP_KILL),
        true,
    );
    let mut creds = old;
    apply_exec_credentials(&mut creds, &image(Some(caps), true, false, 0), false);
    let expected = bit(CAP_CHOWN) | bit(CAP_SYS_ADMIN);
    assert_eq!(creds.caps.permitted, expected);
    assert_eq!(creds.caps.effective, expected);
    assert_eq!(creds.caps.inheritable, bit(CAP_CHOWN));
    assert_eq!(creds.caps.ambient, 0);
    assert_eq!(creds.euid, 1000);
}

#[test]
fn exec_without_effective_flag_drops_effective_to_ambient() {
    let mut old = unprivileged(1000, 1000);
    old.caps.permitted = bit(CAP_CHOWN);
    old.caps.effective = bit(CAP_CHOWN);
    let caps = file_cap(bit(CAP_SYS_ADMIN), 0, false);
    let mut creds = old;
    apply_exec_credentials(&mut creds, &image(Some(caps), false, false, 0), false);
    assert_eq!(creds.caps.permitted, bit(CAP_SYS_ADMIN));
    assert_eq!(creds.caps.effective, 0);
    assert_eq!(creds.caps.ambient, 0);
}

#[test]
fn root_exec_ignores_file_caps_but_honours_effective_flag() {
    let old = Credentials::root();
    let caps = file_cap(bit(CAP_SYS_ADMIN), 0, false);
    let mut creds = old;
    apply_exec_credentials(&mut creds, &image(Some(caps), false, false, 0), false);
    assert_eq!(creds.caps.permitted, CapabilitySets::ALL_KNOWN);
    assert_eq!(creds.caps.effective, CapabilitySets::ALL_KNOWN);

    let mut creds = old;
    creds.euid = 1000;
    creds.uid = 1000;
    creds.fsuid = 1000;
    apply_exec_credentials(&mut creds, &image(Some(caps), false, false, 0), false);
    assert_eq!(creds.caps.permitted, bit(CAP_SYS_ADMIN));
    assert_eq!(creds.caps.effective, 0);
}

#[test]
fn exec_clears_ambient_when_privileged_file_cap_applies() {
    let mut old = unprivileged(1000, 1000);
    old.caps.inheritable = bit(CAP_CHOWN);
    old.caps.permitted = bit(CAP_CHOWN);
    old.caps.effective = bit(CAP_CHOWN);
    old.caps.ambient = bit(CAP_CHOWN);
    let caps = file_cap(bit(CAP_SYS_ADMIN), 0, true);
    let mut creds = old;
    apply_exec_credentials(&mut creds, &image(Some(caps), true, false, 0), false);
    assert_eq!(creds.caps.ambient, 0);
    assert_eq!(creds.caps.permitted, bit(CAP_SYS_ADMIN));
    assert_eq!(creds.caps.effective, bit(CAP_SYS_ADMIN));
}

#[test]
fn no_new_privs_suppresses_file_caps_and_setuid() {
    let mut old = unprivileged(1000, 1000);
    old.caps.inheritable = bit(CAP_CHOWN);
    old.caps.permitted = bit(CAP_CHOWN);
    old.caps.effective = bit(CAP_CHOWN);
    old.caps.ambient = bit(CAP_CHOWN);
    let caps = file_cap(bit(CAP_SYS_ADMIN), bit(CAP_CHOWN), true);
    let mut creds = old;
    let img = ExecImage {
        file_caps: Some(caps),
        setuid: true,
        setgid: false,
        uid: 0,
        gid: 0,
        nosuid: false,
    };
    apply_exec_credentials(&mut creds, &img, true);
    assert_eq!(creds.euid, 1000);
    assert_eq!(creds.caps.ambient, bit(CAP_CHOWN));
    assert_eq!(creds.caps.permitted, bit(CAP_CHOWN));
    assert_eq!(creds.caps.effective, bit(CAP_CHOWN));
    assert!(!creds.caps.has_permitted(CAP_SYS_ADMIN));
}

#[test]
fn bounding_set_masks_file_permitted_caps() {
    let mut old = unprivileged(1000, 1000);
    old.caps.bounding = CapabilitySets::ALL_KNOWN & !bit(CAP_SYS_ADMIN);
    let caps = file_cap(bit(CAP_SYS_ADMIN) | bit(CAP_KILL), 0, true);
    let mut creds = old;
    apply_exec_credentials(&mut creds, &image(Some(caps), true, false, 0), false);
    assert_eq!(creds.caps.permitted, bit(CAP_KILL));
    assert_eq!(creds.caps.effective, bit(CAP_KILL));
}

#[test]
fn setuid_ignores_file_caps_and_root_setuid_grants_bounding() {
    let old = unprivileged(1000, 1000);
    let caps = file_cap(bit(CAP_SYS_ADMIN), 0, true);
    let mut creds = old;
    apply_exec_credentials(&mut creds, &image(Some(caps), true, true, 2000), false);
    assert_eq!(creds.euid, 2000);
    assert_eq!(creds.fsuid, 2000);
    assert_eq!(creds.caps.permitted, 0);
    assert_eq!(creds.caps.effective, 0);

    // A setuid-root binary becomes root and gets the bounding set as caps.
    let mut creds = old;
    apply_exec_credentials(&mut creds, &image(None, false, true, 0), false);
    assert_eq!(creds.euid, 0);
    assert_eq!(creds.caps.permitted, CapabilitySets::ALL_KNOWN);
    assert_eq!(creds.caps.effective, CapabilitySets::ALL_KNOWN);

    // SECBIT_NOROOT still disables the root shortcut.
    let mut old = unprivileged(1000, 1000);
    old.securebits = SECBIT_NOROOT;
    let mut creds = old;
    apply_exec_credentials(&mut creds, &image(None, false, true, 0), false);
    assert_eq!(creds.euid, 0);
    assert_eq!(creds.caps.permitted, 0);
}

#[test]
fn nosuid_and_foreign_rootid_suppress_privilege_gain() {
    let old = unprivileged(1000, 1000);
    let caps = file_cap(bit(CAP_SYS_ADMIN), 0, true);
    let mut creds = old;
    let img = ExecImage {
        file_caps: Some(caps),
        setuid: false,
        setgid: false,
        uid: 0,
        gid: 0,
        nosuid: true,
    };
    apply_exec_credentials(&mut creds, &img, false);
    assert_eq!(creds.caps.permitted, 0);

    let foreign = FileCapability {
        permitted: bit(CAP_SYS_ADMIN),
        inheritable: 0,
        effective: true,
        revision: 3,
        rootid: 1000,
    };
    let mut creds = old;
    apply_exec_credentials(&mut creds, &image(Some(foreign), true, false, 0), false);
    assert_eq!(creds.caps.permitted, 0);

    // Suppressed setuid does not change IDs.
    let mut creds = old;
    apply_exec_credentials(&mut creds, &img, false);
    assert_eq!(creds.euid, 1000);
    let _ = (CAP_LAST_CAP, CAP_NET_ADMIN);
}
