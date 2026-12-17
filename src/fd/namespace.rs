//! Namespace descriptors (`/proc/.../ns/{mnt,uts}`) for `setns(2)`.

use kernel_abi::Errno;
use kernel_core::{KernelError, KernelResult};

use crate::vfs::NamespaceTarget;

use super::table::{FdObject, fd_object};

/// `CLONE_NEWNS`: mount namespace type accepted by `setns(2)`.
pub const CLONE_NEWNS: u32 = 0x0002_0000;
/// `CLONE_NEWUTS`: UTS namespace type accepted by `setns(2)`.
pub const CLONE_NEWUTS: u32 = 0x0400_0000;

/// A namespace descriptor opened from `/proc/.../ns/{mnt,uts}`.
pub struct NamespaceFd {
    target: NamespaceTarget,
}

impl NamespaceFd {
    pub(crate) fn new(target: NamespaceTarget) -> Self {
        Self { target }
    }

    pub(crate) fn target(&self) -> NamespaceTarget {
        self.target.clone()
    }

    /// Namespace id reported by `fstat`/`readlink`.
    pub fn id(&self) -> u64 {
        self.target.id()
    }

    fn accepts(&self, nstype: u32) -> bool {
        matches!(
            (&self.target, nstype),
            (_, 0)
                | (NamespaceTarget::Mount(_), CLONE_NEWNS)
                | (NamespaceTarget::Uts(_), CLONE_NEWUTS)
        )
    }
}

/// `setns(fd, nstype)` for mount and UTS namespace descriptors.
///
/// `nstype` must be `0` (any supported type), `CLONE_NEWNS` for a mount
/// descriptor or `CLONE_NEWUTS` for a UTS descriptor; mismatched types and
/// other namespace types return `EINVAL`. A descriptor that is not a
/// namespace fd (or is closed) is rejected rather than silently accepted.
pub fn fd_setns(slot: usize, fd: u64, nstype: u32) -> KernelResult<()> {
    if !matches!(nstype, 0 | CLONE_NEWNS | CLONE_NEWUTS) {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let object = fd_object(slot, fd)?;
    let target = {
        let entry = object.lock();
        match &*entry {
            FdObject::Namespace(namespace) if namespace.accepts(nstype) => namespace.target(),
            _ => return Err(KernelError::Abi(Errno::EINVAL)),
        }
    };
    match target {
        NamespaceTarget::Mount(reference) => crate::vfs::setns_current(&reference),
        NamespaceTarget::Uts(reference) => crate::process::uts::setns_current(&reference),
    }
}
