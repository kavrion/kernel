//! Per-process UTS namespaces (`CLONE_NEWUTS`).
//!
//! Like the mount namespace table in [`crate::vfs::namespace`], each process
//! slot has an optional private namespace cell. Slots without a cell share the
//! initial UTS namespace, so PID 1 and early boot keep the historical hostname
//! and domain name. `unshare(CLONE_NEWUTS)` clones the current names into a new
//! cell with a fresh id; `fork`/`clone` inherit the same cell (Linux shares the
//! namespace until one side unshares) and `execve` preserves it. `setns(2)`
//! joins a clone of the referenced namespace, matching the mount model.
//!
//! `sethostname(2)` and `setdomainname(2)` require `CAP_SYS_ADMIN` in the
//! initial user namespace (there are no user namespaces yet). The `/proc`
//! backend reads and writes the calling slot's namespace through the methods
//! exported here.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use crate::process::MAX_PROCESSES;
use crate::vfs::permissions;

/// Stable id of the initial UTS namespace.
pub(crate) const INITIAL_UTS_NAMESPACE_ID: u64 = 1;
/// Maximum UTS name length (`__NEW_UTS_LEN`).
pub(crate) const UTS_NAME_MAX: usize = 64;
const DEFAULT_HOSTNAME: &[u8] = b"kavrion";
const DEFAULT_DOMAINNAME: &[u8] = b"(none)";

static NEXT_UTS_NAMESPACE_ID: AtomicU64 = AtomicU64::new(2);

/// Hostname and domain name stored in one UTS namespace.
#[derive(Clone, Copy)]
pub(crate) struct UtsNames {
    hostname: [u8; UTS_NAME_MAX + 1],
    hostname_len: usize,
    domainname: [u8; UTS_NAME_MAX + 1],
    domainname_len: usize,
}

impl UtsNames {
    const fn new() -> Self {
        let mut hostname = [0u8; UTS_NAME_MAX + 1];
        let mut domainname = [0u8; UTS_NAME_MAX + 1];
        let mut index = 0;
        while index < DEFAULT_HOSTNAME.len() {
            hostname[index] = DEFAULT_HOSTNAME[index];
            index += 1;
        }
        index = 0;
        while index < DEFAULT_DOMAINNAME.len() {
            domainname[index] = DEFAULT_DOMAINNAME[index];
            index += 1;
        }
        Self {
            hostname,
            hostname_len: DEFAULT_HOSTNAME.len(),
            domainname,
            domainname_len: DEFAULT_DOMAINNAME.len(),
        }
    }

    fn hostname(&self) -> &[u8] {
        &self.hostname[..self.hostname_len]
    }

    fn domainname(&self) -> &[u8] {
        &self.domainname[..self.domainname_len]
    }

    fn set_hostname(&mut self, bytes: &[u8]) -> KernelResult<()> {
        if bytes.len() > UTS_NAME_MAX {
            return Err(KernelError::InvalidArgument);
        }
        self.hostname = [0; UTS_NAME_MAX + 1];
        self.hostname[..bytes.len()].copy_from_slice(bytes);
        self.hostname_len = bytes.len();
        Ok(())
    }

    fn set_domainname(&mut self, bytes: &[u8]) -> KernelResult<()> {
        if bytes.len() > UTS_NAME_MAX {
            return Err(KernelError::InvalidArgument);
        }
        self.domainname = [0; UTS_NAME_MAX + 1];
        self.domainname[..bytes.len()].copy_from_slice(bytes);
        self.domainname_len = bytes.len();
        Ok(())
    }
}

pub(crate) struct UtsCell {
    id: u64,
    names: UtsNames,
}

impl UtsCell {
    const fn new(id: u64, names: UtsNames) -> Self {
        Self { id, names }
    }
}

static INITIAL_UTS: SpinLock<UtsCell> =
    SpinLock::new(UtsCell::new(INITIAL_UTS_NAMESPACE_ID, UtsNames::new()));

/// Per-process private UTS cells; `None` shares the initial namespace.
static UTS_NAMESPACES: SpinLock<[Option<Arc<SpinLock<UtsCell>>>; MAX_PROCESSES]> =
    SpinLock::new([const { None }; MAX_PROCESSES]);

/// Reference to a UTS namespace for namespace file descriptors.
#[derive(Clone)]
pub(crate) enum UtsNamespaceRef {
    Initial,
    Private(Arc<SpinLock<UtsCell>>),
}

impl UtsNamespaceRef {
    pub(crate) fn id(&self) -> u64 {
        match self {
            Self::Initial => INITIAL_UTS_NAMESPACE_ID,
            Self::Private(cell) => cell.lock().id,
        }
    }

    fn names(&self) -> UtsNames {
        match self {
            Self::Initial => INITIAL_UTS.lock().names,
            Self::Private(cell) => cell.lock().names,
        }
    }
}

fn next_namespace_id() -> u64 {
    NEXT_UTS_NAMESPACE_ID.fetch_add(1, Ordering::Relaxed)
}

fn current_slot() -> usize {
    crate::process::current_slot_lenient()
}

fn cell_for_slot(slot: usize) -> Option<Arc<SpinLock<UtsCell>>> {
    UTS_NAMESPACES
        .lock()
        .get(slot)
        .and_then(|entry| entry.as_ref())
        .cloned()
}

fn current_cell() -> Option<Arc<SpinLock<UtsCell>>> {
    cell_for_slot(current_slot())
}

fn install_current_cell(cell: Arc<SpinLock<UtsCell>>) -> KernelResult<()> {
    let slot = current_slot();
    let mut namespaces = UTS_NAMESPACES.lock();
    let entry = namespaces
        .get_mut(slot)
        .ok_or(KernelError::InvalidArgument)?;
    *entry = Some(cell);
    Ok(())
}

fn current_names() -> UtsNames {
    match current_cell() {
        Some(cell) => cell.lock().names,
        None => INITIAL_UTS.lock().names,
    }
}

/// Hostname of the calling process's UTS namespace.
pub(crate) fn current_hostname() -> Vec<u8> {
    current_names().hostname().to_vec()
}

/// Domain name of the calling process's UTS namespace.
pub(crate) fn current_domainname() -> Vec<u8> {
    current_names().domainname().to_vec()
}

/// `sethostname(2)` body: require `CAP_SYS_ADMIN` and update the current
/// namespace. Lengths above [`UTS_NAME_MAX`] are `EINVAL`.
pub(crate) fn set_current_hostname(bytes: &[u8]) -> KernelResult<()> {
    permissions::require_sys_admin()?;
    if bytes.len() > UTS_NAME_MAX {
        return Err(KernelError::InvalidArgument);
    }
    if let Some(cell) = current_cell() {
        cell.lock().names.set_hostname(bytes)
    } else {
        INITIAL_UTS.lock().names.set_hostname(bytes)
    }
}

/// `setdomainname(2)` body.
pub(crate) fn set_current_domainname(bytes: &[u8]) -> KernelResult<()> {
    permissions::require_sys_admin()?;
    if bytes.len() > UTS_NAME_MAX {
        return Err(KernelError::InvalidArgument);
    }
    if let Some(cell) = current_cell() {
        cell.lock().names.set_domainname(bytes)
    } else {
        INITIAL_UTS.lock().names.set_domainname(bytes)
    }
}

/// `unshare(CLONE_NEWUTS)`: clone the caller's names into a private cell.
pub(crate) fn unshare_current() -> KernelResult<()> {
    permissions::require_sys_admin()?;
    let names = current_names();
    let cell = Arc::new(SpinLock::new(UtsCell::new(next_namespace_id(), names)));
    install_current_cell(cell)
}

/// Inherit the parent's UTS cell for `fork`/`clone` (shared until unshared).
pub(crate) fn inherit(parent_slot: usize, child_slot: usize) {
    if child_slot >= MAX_PROCESSES {
        return;
    }
    let parent = UTS_NAMESPACES
        .lock()
        .get(parent_slot)
        .and_then(|entry| entry.clone());
    if let Some(entry) = UTS_NAMESPACES.lock().get_mut(child_slot) {
        *entry = parent;
    }
}

/// Create a fresh UTS namespace for a child cloned with `CLONE_NEWUTS`.
pub(crate) fn inherit_isolated(parent_slot: usize, child_slot: usize) {
    if child_slot >= MAX_PROCESSES {
        return;
    }
    let parent_cell = UTS_NAMESPACES
        .lock()
        .get(parent_slot)
        .and_then(|entry| entry.clone());
    let names = match parent_cell {
        Some(cell) => cell.lock().names,
        None => INITIAL_UTS.lock().names,
    };
    let cell = Arc::new(SpinLock::new(UtsCell::new(next_namespace_id(), names)));
    if let Some(entry) = UTS_NAMESPACES.lock().get_mut(child_slot) {
        *entry = Some(cell);
    }
}

/// Drop a slot's UTS namespace reference when the slot is freed.
pub(crate) fn forget(slot: usize) {
    if slot >= MAX_PROCESSES {
        return;
    }
    if let Some(entry) = UTS_NAMESPACES.lock().get_mut(slot) {
        *entry = None;
    }
}

/// Namespace reference for a process slot.
pub(crate) fn reference_for_slot(slot: usize) -> UtsNamespaceRef {
    match cell_for_slot(slot) {
        Some(cell) => UtsNamespaceRef::Private(cell),
        None => UtsNamespaceRef::Initial,
    }
}

/// Namespace reference of the calling slot.
pub(crate) fn current_reference() -> UtsNamespaceRef {
    reference_for_slot(current_slot())
}

/// `setns(2)` for UTS namespace descriptors: install a private clone of the
/// referenced namespace.
pub(crate) fn setns_current(reference: &UtsNamespaceRef) -> KernelResult<()> {
    permissions::require_sys_admin()?;
    let names = reference.names();
    let cell = Arc::new(SpinLock::new(UtsCell::new(next_namespace_id(), names)));
    install_current_cell(cell)
}

/// UTS namespace id used by `slot`, if the slot exists (host tests).
#[cfg(test)]
pub(crate) fn namespace_id_for_slot(slot: usize) -> Option<u64> {
    if slot >= MAX_PROCESSES {
        return None;
    }
    Some(match cell_for_slot(slot) {
        Some(cell) => cell.lock().id,
        None => INITIAL_UTS_NAMESPACE_ID,
    })
}

/// Reset every UTS namespace and the initial names (host test cleanup).
#[cfg(test)]
pub(crate) fn reset_namespaces() {
    let mut namespaces = UTS_NAMESPACES.lock();
    for entry in namespaces.iter_mut() {
        *entry = None;
    }
    drop(namespaces);
    *INITIAL_UTS.lock() = UtsCell::new(INITIAL_UTS_NAMESPACE_ID, UtsNames::new());
    NEXT_UTS_NAMESPACE_ID.store(2, Ordering::Relaxed);
}

#[cfg(test)]
mod tests;
