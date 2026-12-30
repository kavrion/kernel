//! ABI personality registry and syscall routing.
//!
//! Every task carries an [`AbiId`](kavrion_abi::AbiId). Kavrion Native ABI 1
//! (KNA-1) is the default personality and is always compiled. The optional
//! Linux personality lives in the external `abi-linux` crate and is linked
//! only when the kernel `abi-linux` feature is enabled (Arch-compat profile);
//! a native-only build contains no Linux ABI code or symbols.
//!
//! The registry is a static table of adapters (no allocation, no locks).
//! Routing is a single load plus match on the task's personality.
//!
//! # Native KNA-1 dispatcher
//!
//! Implemented calls are `VERSION`, `EXIT`, `YIELD`, `TASK_SELF`,
//! `HANDLE_CLOSE`, `HANDLE_DUP`, `HANDLE_INFO`, `TIME_MONOTONIC`,
//! `TIME_REALTIME`, `CONSOLE_WRITE`, `CHANNEL_CREATE`, `CHANNEL_SEND`,
//! `CHANNEL_RECV`, `EVENT_WAIT`, `VM_CREATE`, `VM_MAP`, `VM_UNMAP`,
//! `VM_PROTECT`, `FS_OPEN`, `FS_READ`, `FS_WRITE`, `FS_STAT`, `FS_READDIR`,
//! `TIMER_CREATE` and `TIMER_SET`. `TASK_SPAWN` stays reserved with
//! [`KvError::NotSupported`] because a safe native spawn requires a validated
//! native executable image and handle bootstrap that are not in the neutral
//! service layer yet; it never falls back to Linux numbering.
//!
//! Handles are process-scoped, generation-checked and rights-attenuated in a
//! fixed table. Channels are bounded fixed-size message queues; timers share
//! bounded state across dup aliases and expire during `EVENT_WAIT`. VM
//! mappings use the neutral memory services with strict W^X and exact mapping
//! ownership; FS handles reference internal descriptors that are never exposed
//! as KNA handles and are closed on `HANDLE_CLOSE`/`EXIT`. User pointers are
//! always validated through `kernel_services::user_mem`.

use core::mem::size_of;

use abi_native::NativePersonality;
use kavrion_abi::flags::OpenFlags;
use kavrion_abi::ipc::{ChannelFlags, ChannelLimits, EventMask, EventRecord, TimerSpec};
use kavrion_abi::ipc_hub::{ClosedTarget, IpcHub, MAX_HANDLES, MAX_MESSAGE_BYTES};
use kavrion_abi::memory::{MAX_VM_OBJECT_SIZE, VM_PAGE_SIZE, VmMapFlags, VmProtection};
use kavrion_abi::syscall::{FS_IO_MAX, FS_PATH_MAX, KnaVersion, nr};
use kavrion_abi::types::{CLOCK_MONOTONIC, CLOCK_REALTIME, Timespec, seek};
use kavrion_abi::{
    AbiId, AbiPersonality, FileKind, FileMetadata, FsDirEntry, Handle, HandleInfo, KvError,
    KvResult, Mode, Rights,
};
use kernel_core::console::Console;
use kernel_core::sync::SpinLock;
use kernel_services::fs::FileType;

#[cfg(feature = "abi-linux")]
use abi_linux::LinuxPersonality;

/// Native KNA-1 personality bound to the kernel dispatcher.
pub const NATIVE_PERSONALITY: NativePersonality = NativePersonality::new(native_dispatch);

/// Optional Linux compatibility personality bound to the `abi-linux` adapter.
#[cfg(feature = "abi-linux")]
pub const LINUX_PERSONALITY: LinuxPersonality =
    LinuxPersonality::new(abi_linux::dispatch::dispatch);

/// Look up the registered personality for `id`.
pub fn personality(id: AbiId) -> Option<&'static dyn AbiPersonality> {
    match id {
        AbiId::NATIVE => Some(&NATIVE_PERSONALITY),
        #[cfg(feature = "abi-linux")]
        AbiId::LINUX => Some(&LINUX_PERSONALITY),
        _ => None,
    }
}

/// Dispatch a syscall for an explicit personality.
///
/// Unknown personalities and unknown syscalls return a KNA-1 neutral status
/// code; Linux errors are only produced by the Linux adapter when compiled.
pub fn dispatch_for(id: AbiId, number: u64, args: [u64; 6]) -> i64 {
    let Some(adapter) = personality(id) else {
        return KvError::NotSupported.as_status();
    };
    if !adapter.matches(id) {
        return KvError::NotSupported.as_status();
    }
    adapter.dispatch(number, args)
}

/// Encode a neutral blocked-syscall result for `abi_id`.
///
/// Neutral negative statuses are mapped to the Linux negative `errno` only for
/// the Linux personality compiled into the kernel; every other personality and
/// every success value keeps the neutral value unchanged.
pub fn encode_result(abi_id: AbiId, neutral: i64) -> i64 {
    #[cfg(feature = "abi-linux")]
    {
        if abi_id == AbiId::LINUX
            && neutral < 0
            && let Some(error) = KvError::from_status(neutral)
        {
            return LinuxPersonality::error_value(error);
        }
    }
    #[cfg(not(feature = "abi-linux"))]
    let _ = abi_id;
    neutral
}

/// Syscall entry used by the kernel hardware entry: route by the current
/// task's personality.
pub fn dispatch_current(number: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64) -> i64 {
    match kernel_services::process::current_abi_id() {
        AbiId::NATIVE => native_dispatch(number, a1, a2, a3, a4, a5, a6),
        #[cfg(feature = "abi-linux")]
        AbiId::LINUX => abi_linux::dispatch::dispatch(number, a1, a2, a3, a4, a5, a6),
        _ => KvError::NotSupported.as_status(),
    }
}

/// Native KNA-1 dispatcher.
fn native_dispatch(number: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64) -> i64 {
    match number {
        nr::VERSION => status(sys_version(a1)),
        nr::TASK_SELF => kernel_services::process::current_pid() as i64,
        nr::YIELD => {
            kernel_services::process::yield_current();
            0
        }
        nr::EXIT => {
            release_owner_fds(current_owner());
            kernel_services::process::exit(a1 as i32);
            0
        }
        nr::CONSOLE_WRITE => status(sys_console_write(a1, a2, a3)),
        nr::TIME_MONOTONIC => status(sys_time(a1, a2, CLOCK_MONOTONIC)),
        nr::TIME_REALTIME => status(sys_time(a1, a2, CLOCK_REALTIME)),
        nr::HANDLE_CLOSE => status(sys_handle_close(a1)),
        nr::HANDLE_DUP => status(sys_handle_dup(a1, a2, a3)),
        nr::HANDLE_INFO => status(sys_handle_info(a1, a2)),
        nr::CHANNEL_CREATE => status(sys_channel_create(a1, a2, a3)),
        nr::CHANNEL_SEND => status(sys_channel_send(a1, a2, a3, a4)),
        nr::CHANNEL_RECV => status(sys_channel_recv(a1, a2, a3, a4)),
        nr::EVENT_WAIT => status(sys_event_wait(a1, a2, a3, a4)),
        nr::VM_CREATE => status(sys_vm_create(a1, a2, a3)),
        nr::VM_MAP => status(sys_vm_map(a1, a2, a3, a4, a5, a6)),
        nr::VM_UNMAP => status(sys_vm_unmap(a1, a2)),
        nr::VM_PROTECT => status(sys_vm_protect(a1, a2, a3)),
        nr::FS_OPEN => status(sys_fs_open(a1, a2, a3, a4, a5)),
        nr::FS_READ => status(sys_fs_read(a1, a2, a3, a4)),
        nr::FS_WRITE => status(sys_fs_write(a1, a2, a3, a4)),
        nr::FS_STAT => status(sys_fs_stat(a1, a2, a3)),
        nr::FS_READDIR => status(sys_fs_readdir(a1, a2, a3, a4)),
        nr::TIMER_CREATE => status(sys_timer_create(a1, a2, a3)),
        nr::TIMER_SET => status(sys_timer_set(a1, a2, a3)),
        nr::TASK_SPAWN => KvError::NotSupported.as_status(),
        _ => KvError::NotSupported.as_status(),
    }
}

fn status(result: KvResult<u64>) -> i64 {
    match result {
        Ok(value) => value as i64,
        Err(error) => error.as_status(),
    }
}

/// Maximum bytes copied by one `CONSOLE_WRITE` call.
const MAX_CONSOLE_WRITE: usize = 16 * 1024;
/// Largest `FS_READDIR` record: fixed header plus `FS_NAME_MAX` name bytes.
const MAX_FS_RECORD: usize = size_of::<FsDirEntry>() + kavrion_abi::types::FS_NAME_MAX;

static IPC: SpinLock<IpcHub> = SpinLock::new(IpcHub::new());

fn sys_version(out_ptr: u64) -> KvResult<u64> {
    if out_ptr == 0 {
        return Err(KvError::Fault);
    }
    kernel_services::user_mem::write_user(out_ptr, KnaVersion::CURRENT)?;
    Ok(0)
}

fn sys_console_write(ptr: u64, len: u64, flags: u64) -> KvResult<u64> {
    if flags != 0 {
        return Err(KvError::InvalidArgument);
    }
    if len == 0 {
        return Ok(0);
    }
    if len > MAX_CONSOLE_WRITE as u64 {
        return Err(KvError::InvalidArgument);
    }
    let len = usize::try_from(len).map_err(|_| KvError::InvalidArgument)?;
    let bytes = kernel_services::user_mem::user_slice(ptr, len).ok_or(KvError::Fault)?;
    kernel_services::console::EARLY_CONSOLE.write(&bytes);
    Ok(len as u64)
}

fn sys_time(out_ptr: u64, flags: u64, clockid: i32) -> KvResult<u64> {
    if flags != 0 || out_ptr == 0 {
        return Err(if flags != 0 {
            KvError::InvalidArgument
        } else {
            KvError::Fault
        });
    }
    let timespec: Timespec = kernel_services::timer::nominal_timespec(clockid)?;
    kernel_services::user_mem::write_user(out_ptr, timespec)?;
    Ok(0)
}

fn current_owner() -> u64 {
    kernel_services::process::current_pid()
}

fn validate_channel_flags(flags: ChannelFlags) -> KvResult<()> {
    if flags.bits() & !ChannelFlags::ALL.bits() != 0 {
        Err(KvError::InvalidArgument)
    } else {
        Ok(())
    }
}

fn release_target(target: ClosedTarget) {
    if let ClosedTarget::Fd { slot, fd } = target {
        let _ = kernel_services::vfs::fd_close(usize::from(slot), u64::from(fd));
    }
}

fn release_owner_fds(owner: u64) {
    let mut released = [ClosedTarget::None; MAX_HANDLES];
    let count = IPC.lock().release_owner_targets(owner, &mut released);
    for target in &released[..count] {
        release_target(*target);
    }
}

fn sys_handle_close(handle_raw: u64) -> KvResult<u64> {
    let target = IPC
        .lock()
        .close_detailed(current_owner(), Handle::from_raw(handle_raw))?;
    release_target(target);
    Ok(0)
}

fn sys_handle_dup(handle_raw: u64, rights_raw: u64, out_ptr: u64) -> KvResult<u64> {
    if !kernel_services::user_mem::validate_user_write(out_ptr, size_of::<Handle>()) {
        return Err(KvError::Fault);
    }
    let owner = current_owner();
    let new_handle = IPC
        .lock()
        .dup(owner, Handle::from_raw(handle_raw), Rights(rights_raw))?;
    kernel_services::user_mem::write_user(out_ptr, new_handle)?;
    Ok(0)
}

fn sys_handle_info(handle_raw: u64, out_ptr: u64) -> KvResult<u64> {
    if !kernel_services::user_mem::validate_user_write(out_ptr, size_of::<HandleInfo>()) {
        return Err(KvError::Fault);
    }
    let owner = current_owner();
    let info = IPC.lock().info(owner, Handle::from_raw(handle_raw))?;
    kernel_services::user_mem::write_user(out_ptr, info)?;
    Ok(0)
}

fn sys_channel_create(out_ptr: u64, limits_ptr: u64, flags: u64) -> KvResult<u64> {
    if flags != 0 {
        return Err(KvError::InvalidArgument);
    }
    if !kernel_services::user_mem::validate_user_write(out_ptr, 2 * size_of::<Handle>()) {
        return Err(KvError::Fault);
    }
    let limits = if limits_ptr == 0 {
        IpcHub::default_channel_limits()
    } else {
        kernel_services::user_mem::read_user::<ChannelLimits>(limits_ptr)?
    };
    let owner = current_owner();
    let (first, second) = IPC.lock().create_channel(owner, limits)?;
    let mut out = kernel_services::user_mem::user_slice_mut(out_ptr, 2 * size_of::<Handle>())
        .ok_or(KvError::Fault)?;
    out[..8].copy_from_slice(&first.raw().to_le_bytes());
    out[8..16].copy_from_slice(&second.raw().to_le_bytes());
    out.commit()?;
    Ok(0)
}

fn sys_channel_send(handle_raw: u64, ptr: u64, len: u64, flags_raw: u64) -> KvResult<u64> {
    let flags = ChannelFlags(flags_raw as u32);
    if flags_raw > u64::from(u32::MAX) {
        return Err(KvError::InvalidArgument);
    }
    validate_channel_flags(flags)?;
    if len > MAX_MESSAGE_BYTES as u64 {
        return Err(KvError::MessageTooLong);
    }
    let len = usize::try_from(len).map_err(|_| KvError::InvalidArgument)?;
    let mut payload = [0u8; MAX_MESSAGE_BYTES];
    if len > 0 {
        let bytes = kernel_services::user_mem::user_slice(ptr, len).ok_or(KvError::Fault)?;
        payload[..len].copy_from_slice(&bytes);
    }
    let owner = current_owner();
    IPC.lock()
        .send(owner, Handle::from_raw(handle_raw), &payload[..len], flags)
        .map(|()| 0)
}

fn sys_channel_recv(handle_raw: u64, ptr: u64, capacity: u64, flags_raw: u64) -> KvResult<u64> {
    if flags_raw > u64::from(u32::MAX) {
        return Err(KvError::InvalidArgument);
    }
    let flags = ChannelFlags(flags_raw as u32);
    validate_channel_flags(flags)?;
    let capacity = usize::try_from(capacity).map_err(|_| KvError::InvalidArgument)?;
    let probe_len = capacity.min(MAX_MESSAGE_BYTES);
    if probe_len > 0 && !kernel_services::user_mem::validate_user_write(ptr, probe_len) {
        return Err(KvError::Fault);
    }
    let owner = current_owner();
    let message = IPC
        .lock()
        .recv(owner, Handle::from_raw(handle_raw), capacity, flags)?;
    let len = message.len();
    if len > 0 {
        let mut out = kernel_services::user_mem::user_slice_mut(ptr, len).ok_or(KvError::Fault)?;
        out[..len].copy_from_slice(message.bytes());
        out.commit()?;
    }
    Ok(len as u64)
}

fn sys_event_wait(
    handle_raw: u64,
    mask_raw: u64,
    deadline_raw: u64,
    out_ptr: u64,
) -> KvResult<u64> {
    if !kernel_services::user_mem::validate_user_write(out_ptr, size_of::<EventRecord>()) {
        return Err(KvError::Fault);
    }
    let mask = EventMask(mask_raw);
    if mask.bits() == 0 || mask.bits() & !EventMask::ALL.bits() != 0 {
        return Err(KvError::InvalidArgument);
    }
    let handle = Handle::from_raw(handle_raw);
    let owner = current_owner();
    loop {
        let now = kernel_core::arch::monotonic_nanos();
        let ready = IPC.lock().ready_events_at(owner, handle, mask, now)?;
        if let Some(record) = ready {
            kernel_services::user_mem::write_user(out_ptr, record)?;
            return Ok(0);
        }
        if deadline_raw == 1 || (deadline_raw > 1 && now >= deadline_raw) {
            return Err(KvError::Timeout);
        }
        kernel_services::process::yield_current();
    }
}

fn vm_protection(raw: u64) -> KvResult<VmProtection> {
    let raw = u32::try_from(raw).map_err(|_| KvError::InvalidArgument)?;
    VmProtection(raw).validate()
}

fn vm_map_flags(raw: u64) -> KvResult<VmMapFlags> {
    let raw = u32::try_from(raw).map_err(|_| KvError::InvalidArgument)?;
    VmMapFlags(raw).validate()
}

fn neutral_protection(protection: VmProtection) -> kernel_services::process::Protection {
    let mut neutral = kernel_services::process::Protection::NONE;
    if protection.contains(VmProtection::READ) {
        neutral = neutral.union(kernel_services::process::Protection::READ);
    }
    if protection.contains(VmProtection::WRITE) {
        neutral = neutral.union(kernel_services::process::Protection::WRITE);
    }
    if protection.contains(VmProtection::EXEC) {
        neutral = neutral.union(kernel_services::process::Protection::EXEC);
    }
    neutral
}

fn neutral_map_flags(flags: VmMapFlags, fixed: bool) -> kernel_services::process::MapFlags {
    kernel_services::process::MapFlags {
        anonymous: true,
        shared: false,
        private: true,
        fixed,
        lazy: flags.contains(VmMapFlags::LAZY),
    }
}

fn sys_vm_create(size: u64, flags_raw: u64, out_ptr: u64) -> KvResult<u64> {
    let flags = vm_map_flags(flags_raw)?;
    if flags.bits() & !VmMapFlags::CREATE_ALLOWED.bits() != 0 {
        return Err(KvError::NotSupported);
    }
    if size == 0 || !size.is_multiple_of(VM_PAGE_SIZE) || size > MAX_VM_OBJECT_SIZE {
        return Err(KvError::InvalidArgument);
    }
    if !kernel_services::user_mem::validate_user_write(out_ptr, size_of::<Handle>()) {
        return Err(KvError::Fault);
    }
    let owner = current_owner();
    let handle = IPC.lock().create_vm(owner, size, flags)?;
    kernel_services::user_mem::write_user(out_ptr, handle)?;
    Ok(0)
}

fn sys_vm_map(
    handle_raw: u64,
    address: u64,
    length: u64,
    prot_raw: u64,
    flags_raw: u64,
    out_mapping_ptr: u64,
) -> KvResult<u64> {
    let protection = vm_protection(prot_raw)?;
    let flags = vm_map_flags(flags_raw)?;
    let owner = current_owner();
    let request = IPC.lock().plan_vm_map(
        owner,
        Handle::from_raw(handle_raw),
        address,
        length,
        protection,
        flags,
    )?;
    if out_mapping_ptr != 0
        && !kernel_services::user_mem::validate_user_write(out_mapping_ptr, size_of::<Handle>())
    {
        return Err(KvError::Fault);
    }
    let mapped = kernel_services::process::mmap(
        request.address,
        request.length,
        neutral_protection(request.protection),
        neutral_map_flags(request.flags, request.fixed()),
        -1,
        0,
    )?;
    let mapping_handle =
        match IPC
            .lock()
            .commit_vm_mapping(owner, request, mapped, out_mapping_ptr != 0)
        {
            Ok(handle) => handle,
            Err(error) => {
                let _ = kernel_services::process::munmap(mapped, request.length);
                return Err(error);
            }
        };
    if let Some(handle) = mapping_handle
        && let Err(error) = kernel_services::user_mem::write_user(out_mapping_ptr, handle)
    {
        let _ = kernel_services::process::munmap(mapped, request.length);
        let _ = IPC.lock().finish_vm_unmap(owner, mapped, request.length);
        let _ = IPC.lock().close(owner, handle);
        return Err(error);
    }
    Ok(mapped)
}

fn sys_vm_unmap(address: u64, length: u64) -> KvResult<u64> {
    let owner = current_owner();
    IPC.lock().validate_vm_unmap(owner, address, length)?;
    kernel_services::process::munmap(address, length)?;
    IPC.lock().finish_vm_unmap(owner, address, length)?;
    Ok(0)
}

fn sys_vm_protect(address: u64, length: u64, prot_raw: u64) -> KvResult<u64> {
    let protection = vm_protection(prot_raw)?;
    let owner = current_owner();
    IPC.lock()
        .validate_vm_protect(owner, address, length, protection)?;
    kernel_services::process::mprotect(address, length, neutral_protection(protection))?;
    IPC.lock()
        .finish_vm_protect(owner, address, length, protection)?;
    Ok(0)
}

fn sys_timer_create(out_ptr: u64, flags: u64, reserved: u64) -> KvResult<u64> {
    if flags != 0 || reserved != 0 {
        return Err(KvError::InvalidArgument);
    }
    if !kernel_services::user_mem::validate_user_write(out_ptr, size_of::<Handle>()) {
        return Err(KvError::Fault);
    }
    let handle = IPC.lock().create_timer(current_owner())?;
    kernel_services::user_mem::write_user(out_ptr, handle)?;
    Ok(0)
}

fn sys_timer_set(handle_raw: u64, spec_ptr: u64, reserved: u64) -> KvResult<u64> {
    if reserved != 0 {
        return Err(KvError::InvalidArgument);
    }
    let spec = kernel_services::user_mem::read_user::<TimerSpec>(spec_ptr)?;
    let now = kernel_core::arch::monotonic_nanos();
    IPC.lock()
        .timer_set(current_owner(), Handle::from_raw(handle_raw), spec, now)?;
    Ok(0)
}

fn fs_slot() -> usize {
    kernel_services::process::current_resource_slot()
        .or_else(kernel_services::process::current_index)
        .unwrap_or(0)
}

fn file_kind(kind: FileType) -> FileKind {
    match kind {
        FileType::File => FileKind::File,
        FileType::Dir => FileKind::Directory,
        FileType::Symlink => FileKind::Symlink,
        FileType::CharDevice => FileKind::CharDevice,
        FileType::BlockDevice => FileKind::BlockDevice,
        FileType::Fifo => FileKind::Fifo,
        FileType::Socket => FileKind::Socket,
        FileType::Unknown => FileKind::Unknown,
    }
}

fn file_metadata(meta: kernel_services::vfs::Metadata) -> FileMetadata {
    FileMetadata {
        dev: meta.dev,
        rdev: meta.rdev,
        ino: meta.ino,
        size: meta.size,
        blocks: meta.blocks,
        mode: meta.mode & 0o7777,
        uid: meta.uid,
        gid: meta.gid,
        nlink: meta.nlink,
        kind: file_kind(FileType::from_mode(Mode::new(meta.mode))),
        version: kavrion_abi::types::FILE_METADATA_VERSION,
        reserved: 0,
        atime: meta.atime,
        mtime: meta.mtime,
        ctime: meta.ctime,
    }
}

fn sys_fs_open(
    dir_raw: u64,
    path_ptr: u64,
    flags_raw: u64,
    mode_raw: u64,
    out_ptr: u64,
) -> KvResult<u64> {
    if flags_raw > u64::from(u32::MAX) || mode_raw > 0o7777 {
        return Err(KvError::InvalidArgument);
    }
    let flags = kavrion_abi::syscall::validate_open_flags(OpenFlags(flags_raw as u32))?;
    let owner = current_owner();
    let root = kernel_services::process::current_fs_root();
    let dir = Handle::from_raw(dir_raw);
    let base = if dir.is_null() {
        alloc::string::String::from(root.as_str())
    } else {
        let target = IPC.lock().fs_handle(owner, dir)?;
        if !target.directory {
            return Err(KvError::NotADirectory);
        }
        if !target.rights.contains(Rights::READ) {
            return Err(KvError::PermissionDenied);
        }
        kernel_services::fd::fd_dir_path(usize::from(target.slot), u64::from(target.fd))?
            .ok_or(KvError::InvalidArgument)?
    };
    if !kernel_services::user_mem::validate_user_write(out_ptr, size_of::<Handle>()) {
        return Err(KvError::Fault);
    }
    let path = kernel_services::user_mem::user_cstr(path_ptr, FS_PATH_MAX)?;
    if path.is_empty() {
        return Err(KvError::InvalidArgument);
    }
    let follow = !flags.contains(OpenFlags::NOFOLLOW);
    let resolved = kernel_services::vfs::resolve_root_path(root.as_str(), &base, &path, follow)?;
    if flags.contains(OpenFlags::NOFOLLOW)
        && let Ok(meta) = kernel_services::vfs::lstat_path(&resolved)
        && FileType::from_mode(Mode::new(meta.mode)) == FileType::Symlink
    {
        return Err(KvError::SymlinkLoop);
    }
    let slot = fs_slot();
    let fd = kernel_services::vfs::fd_open(slot, &resolved, flags, Mode::new(mode_raw as u32))?;
    let file_type = match kernel_services::vfs::fd_inode(slot, fd) {
        Ok(inode) => inode.file_type(),
        Err(error) => {
            let _ = kernel_services::vfs::fd_close(slot, fd);
            return Err(error);
        }
    };
    let directory = match file_type {
        FileType::File => false,
        FileType::Dir => true,
        _ => {
            let _ = kernel_services::vfs::fd_close(slot, fd);
            return Err(KvError::NotSupported);
        }
    };
    let access = flags.bits() & 0o3;
    let mut rights = Rights::NONE;
    if directory {
        if access != 0 {
            let _ = kernel_services::vfs::fd_close(slot, fd);
            return Err(KvError::IsADirectory);
        }
        rights = Rights::READ;
    } else {
        if access != 1 {
            rights |= Rights::READ;
        }
        if access != 0 {
            rights |= Rights::WRITE;
        }
    }
    let handle = match IPC
        .lock()
        .create_fd_handle(owner, slot as u16, fd as u16, directory, rights)
    {
        Ok(handle) => handle,
        Err(error) => {
            let _ = kernel_services::vfs::fd_close(slot, fd);
            return Err(error);
        }
    };
    kernel_services::user_mem::write_user(out_ptr, handle)?;
    Ok(0)
}

fn sys_fs_read(handle_raw: u64, ptr: u64, len: u64, flags_raw: u64) -> KvResult<u64> {
    if flags_raw != 0 {
        return Err(KvError::InvalidArgument);
    }
    let target = IPC
        .lock()
        .fs_handle(current_owner(), Handle::from_raw(handle_raw))?;
    if target.directory {
        return Err(KvError::IsADirectory);
    }
    if !target.rights.contains(Rights::READ) {
        return Err(KvError::PermissionDenied);
    }
    if len > FS_IO_MAX as u64 {
        return Err(KvError::InvalidArgument);
    }
    let len = usize::try_from(len).map_err(|_| KvError::InvalidArgument)?;
    if len == 0 {
        return Ok(0);
    }
    let mut buffer = kernel_services::user_mem::user_slice_mut(ptr, len).ok_or(KvError::Fault)?;
    let read = kernel_services::vfs::fd_read(
        usize::from(target.slot),
        u64::from(target.fd),
        buffer.as_mut_slice(),
    )?;
    buffer.commit()?;
    Ok(read as u64)
}

fn sys_fs_write(handle_raw: u64, ptr: u64, len: u64, flags_raw: u64) -> KvResult<u64> {
    if flags_raw != 0 {
        return Err(KvError::InvalidArgument);
    }
    let target = IPC
        .lock()
        .fs_handle(current_owner(), Handle::from_raw(handle_raw))?;
    if target.directory {
        return Err(KvError::IsADirectory);
    }
    if !target.rights.contains(Rights::WRITE) {
        return Err(KvError::PermissionDenied);
    }
    if len > FS_IO_MAX as u64 {
        return Err(KvError::InvalidArgument);
    }
    let len = usize::try_from(len).map_err(|_| KvError::InvalidArgument)?;
    if len == 0 {
        return Ok(0);
    }
    let data = kernel_services::user_mem::user_slice(ptr, len).ok_or(KvError::Fault)?;
    let written = kernel_services::vfs::fd_write(
        usize::from(target.slot),
        u64::from(target.fd),
        data.as_slice(),
    )?;
    Ok(written as u64)
}

fn sys_fs_stat(handle_raw: u64, out_ptr: u64, flags_raw: u64) -> KvResult<u64> {
    if flags_raw != 0 {
        return Err(KvError::InvalidArgument);
    }
    if !kernel_services::user_mem::validate_user_write(out_ptr, size_of::<FileMetadata>()) {
        return Err(KvError::Fault);
    }
    let target = IPC
        .lock()
        .fs_handle(current_owner(), Handle::from_raw(handle_raw))?;
    if !(target.rights.contains(Rights::READ) || target.rights.contains(Rights::WRITE)) {
        return Err(KvError::PermissionDenied);
    }
    let meta = kernel_services::vfs::fd_stat(usize::from(target.slot), u64::from(target.fd))?;
    kernel_services::user_mem::write_user(out_ptr, file_metadata(meta))?;
    Ok(0)
}

fn sys_fs_readdir(handle_raw: u64, out_ptr: u64, capacity: u64, flags_raw: u64) -> KvResult<u64> {
    if flags_raw != 0 {
        return Err(KvError::InvalidArgument);
    }
    let capacity = usize::try_from(capacity).map_err(|_| KvError::InvalidArgument)?;
    if capacity < size_of::<FsDirEntry>() {
        return Err(KvError::RangeError);
    }
    let target = IPC
        .lock()
        .fs_handle(current_owner(), Handle::from_raw(handle_raw))?;
    if !target.directory {
        return Err(KvError::NotADirectory);
    }
    if !target.rights.contains(Rights::READ) {
        return Err(KvError::PermissionDenied);
    }
    let slot = usize::from(target.slot);
    let fd = u64::from(target.fd);
    let entries = kernel_services::vfs::fd_inode(slot, fd)?.readdir_cached()?;
    let offset = kernel_services::vfs::fd_lseek(slot, fd, 0, seek::CUR)?;
    let index = usize::try_from(offset).map_err(|_| KvError::Overflow)?;
    if index >= entries.len() {
        return Ok(0);
    }
    let entry = &entries[index];
    let name = entry.name.as_bytes();
    if name.len() > kavrion_abi::types::FS_NAME_MAX {
        return Err(KvError::NameTooLong);
    }
    let total = size_of::<FsDirEntry>() + name.len();
    if total > capacity {
        return Err(KvError::RangeError);
    }
    let next = u64::try_from(index + 1).map_err(|_| KvError::Overflow)?;
    let header = FsDirEntry::new(
        entry.ino.get(),
        next,
        file_kind(entry.file_type),
        name.len() as u16,
    );
    let mut record = [0u8; MAX_FS_RECORD];
    let header_len = header.encode(&mut record)?;
    record[header_len..total].copy_from_slice(name);
    let mut out =
        kernel_services::user_mem::user_slice_mut(out_ptr, total).ok_or(KvError::Fault)?;
    out.copy_from_slice(&record[..total]);
    out.commit()?;
    kernel_services::vfs::fd_lseek(
        slot,
        fd,
        i64::try_from(next).map_err(|_| KvError::Overflow)?,
        seek::SET,
    )?;
    Ok(total as u64)
}
