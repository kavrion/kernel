//! Linux file capabilities (`security.capability`) and exec transformation.
//!
//! `vfs_cap_data` is little-endian. Revision 1 carries 32-bit capability sets
//! (12 bytes), revision 2 carries 64-bit sets (20 bytes) and revision 3 adds
//! the user-namespace `rootid` (24 bytes). Only the `VFS_CAP_FLAGS_EFFECTIVE`
//! flag is defined; malformed sizes, revisions, flags or capability bits above
//! [`CAP_LAST_CAP`] are rejected.

use kernel_abi::Errno;
use kernel_core::{KernelError, KernelResult};

use super::cred::{CapabilitySets, Credentials, SECBIT_KEEP_CAPS, SECBIT_NOROOT};
use super::seccomp::no_new_privs as process_no_new_privs;

/// `VFS_CAP_REVISION_MASK`.
const VFS_CAP_REVISION_MASK: u32 = 0xFF00_0000;
/// `VFS_CAP_REVISION_SHIFT`.
const VFS_CAP_REVISION_SHIFT: u32 = 24;
/// `VFS_CAP_FLAGS_EFFECTIVE`.
const VFS_CAP_FLAGS_EFFECTIVE: u32 = 0x0000_0001;
/// `VFS_CAP_FLAGS_MASK`.
const VFS_CAP_FLAGS_MASK: u32 = !VFS_CAP_REVISION_MASK;
/// Known capability bits.
const KNOWN_CAPS: u64 = CapabilitySets::ALL_KNOWN;

/// Parsed `security.capability` extended attribute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileCapability {
    pub permitted: u64,
    pub inheritable: u64,
    pub effective: bool,
    pub revision: u8,
    pub rootid: u32,
}

fn read_u32(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

fn write_u32(out: &mut [u8], offset: usize, value: u32) {
    out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

impl FileCapability {
    /// Parse a `security.capability` value.
    pub fn parse(data: &[u8]) -> KernelResult<Self> {
        if data.len() < 12 {
            return Err(KernelError::Abi(Errno::EINVAL));
        }
        let magic = read_u32(data, 0);
        let revision = (magic >> VFS_CAP_REVISION_SHIFT) as u8;
        let flags = magic & VFS_CAP_FLAGS_MASK;
        if flags & !VFS_CAP_FLAGS_EFFECTIVE != 0 {
            return Err(KernelError::Abi(Errno::EINVAL));
        }
        let effective = flags & VFS_CAP_FLAGS_EFFECTIVE != 0;
        let (permitted, inheritable, rootid) = match revision {
            1 => {
                if data.len() != 12 {
                    return Err(KernelError::Abi(Errno::EINVAL));
                }
                (
                    u64::from(read_u32(data, 4)),
                    u64::from(read_u32(data, 8)),
                    0,
                )
            }
            2 => {
                if data.len() != 20 {
                    return Err(KernelError::Abi(Errno::EINVAL));
                }
                (
                    u64::from(read_u32(data, 4)) | (u64::from(read_u32(data, 12)) << 32),
                    u64::from(read_u32(data, 8)) | (u64::from(read_u32(data, 16)) << 32),
                    0,
                )
            }
            3 => {
                if data.len() != 24 {
                    return Err(KernelError::Abi(Errno::EINVAL));
                }
                (
                    u64::from(read_u32(data, 4)) | (u64::from(read_u32(data, 12)) << 32),
                    u64::from(read_u32(data, 8)) | (u64::from(read_u32(data, 16)) << 32),
                    read_u32(data, 20),
                )
            }
            _ => return Err(KernelError::Abi(Errno::EINVAL)),
        };
        if permitted & !KNOWN_CAPS != 0 || inheritable & !KNOWN_CAPS != 0 {
            return Err(KernelError::Abi(Errno::EINVAL));
        }
        Ok(Self {
            permitted,
            inheritable,
            effective,
            revision,
            rootid,
        })
    }

    /// Encode this capability in the revision-2 (20-byte) wire format.
    pub fn encode_v2(&self) -> [u8; 20] {
        let mut out = [0u8; 20];
        let magic = (2u32 << VFS_CAP_REVISION_SHIFT)
            | if self.effective {
                VFS_CAP_FLAGS_EFFECTIVE
            } else {
                0
            };
        write_u32(&mut out, 0, magic);
        write_u32(&mut out, 4, self.permitted as u32);
        write_u32(&mut out, 8, self.inheritable as u32);
        write_u32(&mut out, 12, (self.permitted >> 32) as u32);
        write_u32(&mut out, 16, (self.inheritable >> 32) as u32);
        out
    }

    /// Whether this capability applies in the initial user namespace.
    pub fn applies_in_initial_namespace(&self) -> bool {
        self.revision != 3 || self.rootid == 0
    }
}

/// Metadata of the executable image used for the `execve` credential update.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExecImage {
    pub file_caps: Option<FileCapability>,
    pub setuid: bool,
    pub setgid: bool,
    pub uid: u32,
    pub gid: u32,
    pub nosuid: bool,
}

/// Apply Linux exec credential rules (setuid/setgid + file capabilities).
///
/// `no_new_privs` and `MS_NOSUID` suppress setuid/setgid and file
/// capabilities. A setuid/setgid transition ignores file capabilities.
/// File capabilities compute:
///
/// ```text
/// P'(ambient)   = (file has capabilities) ? 0 : P(ambient)
/// P'(permitted) = (P(inheritable) & F(inheritable))
///               | (F(permitted) & P(bounding)) | P'(ambient)
/// P'(effective) = F(effective) ? P'(permitted) : P'(ambient)
/// ```
///
/// A privileged process (real or effective UID 0 without `SECBIT_NOROOT`)
/// ignores the file capability sets and keeps `bounding | inheritable |
/// ambient` in permitted; effective follows `euid == 0` or the file effective
/// bit. Ambient is cleared when a non-empty file capability applies or on a
/// setuid/setgid transition.
pub fn apply_exec_credentials(creds: &mut Credentials, image: &ExecImage, no_new_privs: bool) {
    let old = *creds;
    let suppressed = no_new_privs || image.nosuid;
    let mut ambient = old.caps.ambient;
    let mut setid_changed = false;
    let mut applied_caps: Option<FileCapability> = None;

    if !suppressed {
        if image.setuid && image.uid != creds.euid {
            creds.euid = image.uid;
            creds.fsuid = image.uid;
            creds.suid = image.uid;
            setid_changed = true;
        }
        if image.setgid && image.gid != creds.egid {
            creds.egid = image.gid;
            creds.fsgid = image.gid;
            creds.sgid = image.gid;
            setid_changed = true;
        }
        if !(image.setuid || image.setgid)
            && let Some(caps) = image.file_caps
            && (caps.permitted != 0 || caps.inheritable != 0)
            && caps.applies_in_initial_namespace()
        {
            applied_caps = Some(caps);
        }
    }

    if !suppressed && (image.setuid || image.setgid) {
        ambient = 0;
    }
    if applied_caps.is_some() {
        // A privileged file with capabilities always cancels ambient.
        ambient = 0;
    }
    if setid_changed && (old.euid == 0 && creds.euid != 0 || old.uid == 0 && creds.uid != 0) {
        ambient = 0;
    }
    if setid_changed && (old.fsuid == 0 && creds.fsuid != 0) {
        ambient = 0;
    }

    let root_privileged = (creds.uid == 0 || creds.euid == 0) && !old.has_securebit(SECBIT_NOROOT);
    let file_effective = image
        .file_caps
        .filter(|_| applied_caps.is_some())
        .is_some_and(|caps| caps.effective);
    let (permitted, effective) = if let Some(caps) = applied_caps {
        if root_privileged {
            let permitted = (old.caps.bounding | old.caps.inheritable | ambient) & KNOWN_CAPS;
            let effective = if creds.euid == 0 || file_effective {
                permitted
            } else {
                ambient & KNOWN_CAPS
            };
            (permitted, effective)
        } else {
            let base =
                (old.caps.inheritable & caps.inheritable) | (caps.permitted & old.caps.bounding);
            let permitted = (base | ambient) & KNOWN_CAPS;
            let effective = if caps.effective {
                permitted
            } else {
                ambient & KNOWN_CAPS
            };
            (permitted, effective)
        }
    } else if root_privileged {
        let permitted = (old.caps.bounding | old.caps.inheritable | ambient) & KNOWN_CAPS;
        let effective = if creds.euid == 0 {
            permitted
        } else {
            ambient & KNOWN_CAPS
        };
        (permitted, effective)
    } else {
        (ambient & KNOWN_CAPS, ambient & KNOWN_CAPS)
    };

    creds.caps.permitted = permitted;
    creds.caps.effective = effective;
    creds.caps.inheritable = old.caps.inheritable & KNOWN_CAPS;
    creds.caps.ambient = ambient & KNOWN_CAPS;
    creds.securebits &= !SECBIT_KEEP_CAPS;
    creds.keepcaps = false;
}

/// Apply exec credentials using the live `no_new_privs` flag of the caller.
pub fn apply_exec_credentials_current(creds: &mut Credentials, image: &ExecImage) {
    apply_exec_credentials(creds, image, process_no_new_privs());
}

#[cfg(test)]
mod tests;
