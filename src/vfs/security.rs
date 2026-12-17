//! Kernel-level `security.capability` storage and namespace magic entries.
//!
//! The tmpfs driver in `kernel-fs` intentionally accepts only `user.*` xattrs,
//! so `security.capability` values set through the xattr syscalls are kept in a
//! small kernel side table keyed by inode identity. Exec reads both the inode
//! xattr and this table. Namespace magic entries provide the
//! `/proc/self/ns/mnt` and `/proc/<pid>/ns/mnt` descriptors used by `setns`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_abi::types::Ino;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::vfs::Inode;

use crate::process::uts::UtsNamespaceRef;
use crate::vfs::namespace::NamespaceRef;
use crate::vfs::path::identity_for_inode;
use crate::vfs::permissions;
use crate::vfs::state::Metadata;

/// Name of the file capability extended attribute.
pub(crate) const SECURITY_CAPABILITY: &str = "security.capability";
/// Maximum number of inodes with stored file capabilities.
const CAPABILITY_SLOTS: usize = 64;

#[derive(Clone, Copy)]
struct CapabilityEntry {
    key: (u64, u64),
    len: usize,
    value: [u8; 24],
}

impl CapabilityEntry {
    const EMPTY: Self = Self {
        key: (0, 0),
        len: 0,
        value: [0; 24],
    };
}

static CAPABILITIES: SpinLock<[CapabilityEntry; CAPABILITY_SLOTS]> =
    SpinLock::new([CapabilityEntry::EMPTY; CAPABILITY_SLOTS]);

fn capability_key(inode: &dyn Inode, path: Option<&str>) -> (u64, u64) {
    identity_for_inode(inode, path).key
}

/// Read a stored `security.capability` value for `inode`.
pub(crate) fn stored_capability(inode: &dyn Inode, path: Option<&str>) -> Option<Vec<u8>> {
    let key = capability_key(inode, path);
    let entries = CAPABILITIES.lock();
    entries
        .iter()
        .find(|entry| entry.len != 0 && entry.key == key)
        .map(|entry| entry.value[..entry.len].to_vec())
}

/// Store a `security.capability` value for `inode`.
///
/// Callers must already hold `CAP_SETFCAP`; this helper validates the length
/// and flags stored by `syscall::xattr`.
pub(crate) fn store_capability(
    inode: &dyn Inode,
    path: Option<&str>,
    value: &[u8],
    flags: u32,
) -> KernelResult<()> {
    if value.len() > 24 {
        return Err(KernelError::Abi(Errno::E2BIG));
    }
    let key = capability_key(inode, path);
    let mut entries = CAPABILITIES.lock();
    let existing = entries
        .iter()
        .position(|entry| entry.len != 0 && entry.key == key);
    if existing.is_some() && flags & kernel_abi::flags::xattr::CREATE != 0 {
        return Err(KernelError::AlreadyExists);
    }
    if existing.is_none() && flags & kernel_abi::flags::xattr::REPLACE != 0 {
        return Err(KernelError::Abi(Errno::ENODATA));
    }
    let mut entry = CapabilityEntry {
        key,
        len: value.len(),
        value: [0; 24],
    };
    entry.value[..value.len()].copy_from_slice(value);
    if let Some(index) = existing {
        entries[index] = entry;
        return Ok(());
    }
    if let Some(slot) = entries.iter_mut().find(|entry| entry.len == 0) {
        *slot = entry;
        return Ok(());
    }
    // Replace the oldest/highest slot deterministically: file capabilities are
    // rare and bounded; the table is keyed so eviction only loses a cap.
    entries[CAPABILITY_SLOTS - 1] = entry;
    Ok(())
}

/// Remove the stored `security.capability` value for `inode`.
pub(crate) fn remove_capability(inode: &dyn Inode, path: Option<&str>) -> KernelResult<()> {
    let key = capability_key(inode, path);
    let mut entries = CAPABILITIES.lock();
    let Some(index) = entries
        .iter()
        .position(|entry| entry.len != 0 && entry.key == key)
    else {
        return Err(KernelError::Abi(Errno::ENODATA));
    };
    entries[index] = CapabilityEntry::EMPTY;
    Ok(())
}

/// Append `security.capability` to a `listxattr` result when present.
pub(crate) fn extend_xattr_list(inode: &dyn Inode, path: Option<&str>, names: &mut Vec<String>) {
    if stored_capability(inode, path).is_some()
        && !names.iter().any(|name| name == SECURITY_CAPABILITY)
    {
        names.push(String::from(SECURITY_CAPABILITY));
    }
}

/// Read the xattr value from an inode or the kernel side table.
pub(crate) fn read_capability_inode(inode: &dyn Inode, path: Option<&str>) -> Option<Vec<u8>> {
    if let Ok(value) = inode.get_xattr(SECURITY_CAPABILITY) {
        return Some(value.to_vec());
    }
    stored_capability(inode, path)
}

/// Unified namespace descriptor target: mount or UTS namespace.
#[derive(Clone)]
pub(crate) enum NamespaceTarget {
    Mount(NamespaceRef),
    Uts(UtsNamespaceRef),
}

impl NamespaceTarget {
    pub(crate) fn id(&self) -> u64 {
        match self {
            Self::Mount(reference) => reference.id(),
            Self::Uts(reference) => reference.id(),
        }
    }

    fn kind_name(&self) -> &'static str {
        match self {
            Self::Mount(_) => "mnt",
            Self::Uts(_) => "uts",
        }
    }
}

/// Target decoded from a `/proc/.../ns/<kind>` magic path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NamespaceMagic {
    Current,
    Pid(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NamespaceKind {
    Mount,
    Uts,
}

fn parse_proc_ns(path: &str) -> Option<(NamespaceMagic, NamespaceKind)> {
    let position = path.rfind("/proc/")?;
    let rest = &path[position + 6..];
    let mut parts = rest.split('/');
    let pid = parts.next()?;
    if parts.next()? != "ns" {
        return None;
    }
    let kind = match parts.next()? {
        "mnt" => NamespaceKind::Mount,
        "uts" => NamespaceKind::Uts,
        _ => return None,
    };
    if parts.next().is_some() {
        return None;
    }
    let magic = if pid == "self" || pid == "thread-self" {
        NamespaceMagic::Current
    } else {
        let pid = pid.parse::<u64>().ok()?;
        if pid == 0 {
            return None;
        }
        NamespaceMagic::Pid(pid)
    };
    Some((magic, kind))
}

/// Resolve a `/proc/.../ns/{mnt,uts}` magic path to a namespace reference.
pub(crate) fn namespace_magic_ref(path: &str) -> Option<KernelResult<NamespaceTarget>> {
    let (magic, kind) = parse_proc_ns(path)?;
    Some(match magic {
        NamespaceMagic::Current => Ok(match kind {
            NamespaceKind::Mount => NamespaceTarget::Mount(crate::vfs::current_reference()),
            NamespaceKind::Uts => NamespaceTarget::Uts(crate::process::uts::current_reference()),
        }),
        NamespaceMagic::Pid(pid) => {
            let Some(info) = crate::process::process_info(pid) else {
                return Some(Err(KernelError::NotFound));
            };
            Ok(match kind {
                NamespaceKind::Mount => {
                    NamespaceTarget::Mount(crate::vfs::reference_for_slot(info.slot))
                }
                NamespaceKind::Uts => {
                    NamespaceTarget::Uts(crate::process::uts::reference_for_slot(info.slot))
                }
            })
        }
    })
}

/// Metadata reported for `/proc/.../ns/{mnt,uts}` magic entries.
pub(crate) fn namespace_magic_meta(path: &str) -> Option<KernelResult<Metadata>> {
    let reference = namespace_magic_ref(path)?;
    Some(reference.map(|reference| {
        let target = format!("{}:[{}]", reference.kind_name(), reference.id());
        Metadata {
            dev: u64::MAX,
            ino: reference.id(),
            mode: kernel_fs::vfs::S_IFLNK | 0o777,
            size: target.len() as u64,
            nlink: 1,
            ..Metadata::default()
        }
    }))
}

/// Target string returned by `readlink` for `/proc/.../ns/{mnt,uts}`.
pub(crate) fn namespace_magic_link(path: &str) -> Option<KernelResult<Vec<u8>>> {
    let reference = namespace_magic_ref(path)?;
    Some(
        reference.map(|reference| {
            format!("{}:[{}]", reference.kind_name(), reference.id()).into_bytes()
        }),
    )
}

/// Require `CAP_SETFCAP` before changing `security.capability`.
pub(crate) fn require_setfcap() -> KernelResult<()> {
    permissions::require_cap(kernel_abi::caps::CAP_SETFCAP)
}

/// Marker used by tests that need an inode number.
#[allow(dead_code)]
fn _ino_marker(_: Ino) {}
