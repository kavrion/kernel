//! Namespace descriptors (`/proc/.../ns/mnt`) for `setns(2)`.

use kernel_abi::Errno;
use kernel_core::{KernelError, KernelResult};

use crate::vfs::NamespaceRef;

use super::table::{FdObject, fd_object};

/// `CLONE_NEWNS`: the only namespace type accepted by `setns(2)`.
pub const CLONE_NEWNS: u32 = 0x0002_0000;

/// A mount namespace descriptor opened from `/proc/.../ns/mnt`.
pub struct NamespaceFd {
    reference: NamespaceRef,
}

impl NamespaceFd {
    pub(crate) fn new(reference: NamespaceRef) -> Self {
        Self { reference }
    }

    pub(crate) fn reference(&self) -> &NamespaceRef {
        &self.reference
    }

    /// Namespace id reported by `fstat`/`readlink`.
    pub fn id(&self) -> u64 {
        self.reference.id()
    }
}

/// `setns(fd, nstype)` for mount namespace descriptors.
///
/// `nstype` must be `0` (any supported type) or `CLONE_NEWNS`; other namespace
/// types are rejected with `EINVAL` because user/pid/net/uts/ipc/cgroup
/// namespaces are not modelled. A descriptor that is not a namespace fd (or is
/// closed) is rejected rather than silently accepted.
pub fn fd_setns(slot: usize, fd: u64, nstype: u32) -> KernelResult<()> {
    if nstype != 0 && nstype != CLONE_NEWNS {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let object = fd_object(slot, fd)?;
    let reference = {
        let entry = object.lock();
        match &*entry {
            FdObject::Namespace(namespace) => namespace.reference().clone(),
            _ => return Err(KernelError::Abi(Errno::EINVAL)),
        }
    };
    crate::vfs::setns_current(&reference)
}
