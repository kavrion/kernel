//! Loop block devices backed by regular VFS files.
//!
//! Exposes `/dev/loop-control` and `/dev/loopN` so the live initramfs can
//! attach `airootfs.sfs` inside the ISO9660 medium to a loop device and mount
//! SquashFS through the generic block layer. Bindings are read-only; writes
//! fail with `EROFS`.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::sync::Arc;

use kernel_abi::Errno;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::block::{BlockDevice, SECTOR_SIZE};
use kernel_fs::char::{CHAR_POLLIN, CHAR_POLLOUT, CharDevice};
use kernel_fs::devfs;
use kernel_fs::vfs::{FileType, InodeRef};

const LOOP_CONTROL_MAJOR: u32 = 10;
const LOOP_CONTROL_MINOR: u32 = 237;
const LOOP_SET_FD: u32 = 0x4c00;
const LOOP_CLR_FD: u32 = 0x4c01;
const LOOP_SET_STATUS: u32 = 0x4c02;
const LOOP_GET_STATUS: u32 = 0x4c03;
const LOOP_SET_STATUS64: u32 = 0x4c04;
const LOOP_GET_STATUS64: u32 = 0x4c05;
const LOOP_CHANGE_FD: u32 = 0x4c06;
const LOOP_SET_CAPACITY: u32 = 0x4c07;
const LOOP_SET_DIRECT_IO: u32 = 0x4c08;
const LOOP_SET_BLOCK_SIZE: u32 = 0x4c09;
const LOOP_CONFIGURE: u32 = 0x4c0a;
const LOOP_CTL_ADD: u32 = 0x4c80;
const LOOP_CTL_REMOVE: u32 = 0x4c81;
const LOOP_CTL_GET_FREE: u32 = 0x4c82;

const LOOP_INFO64_SIZE: usize = 232;
const LOOP_INFO_SIZE: usize = 120;
const LOOP_FLAGS_READ_ONLY: u32 = 1;
const MAX_PREALLOCATED_LOOPS: u32 = 8;

#[derive(Clone)]
struct LoopBinding {
    inode: InodeRef,
    offset: u64,
    size: u64,
}

struct LoopState {
    index: u32,
    binding: SpinLock<Option<LoopBinding>>,
}

struct LoopBlockDevice {
    state: Arc<LoopState>,
}

fn current_slot() -> usize {
    crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0)
}

fn binding_size(inode: &InodeRef, offset: u64, sizelimit: u64) -> u64 {
    let total = inode.size();
    let available = total.saturating_sub(offset);
    let limited = if sizelimit == 0 {
        available
    } else {
        core::cmp::min(available, sizelimit)
    };
    limited / SECTOR_SIZE * SECTOR_SIZE
}

impl BlockDevice for LoopBlockDevice {
    fn block_size(&self) -> u32 {
        SECTOR_SIZE as u32
    }

    fn read_blocks(&self, first: u64, buf: &mut [u8]) -> KernelResult<()> {
        if buf.is_empty() || !buf.len().is_multiple_of(SECTOR_SIZE as usize) {
            return Err(KernelError::InvalidArgument);
        }
        let binding = {
            let guard = self.state.binding.lock();
            guard.clone().ok_or(KernelError::Abi(Errno::ENXIO))?
        };
        let relative = first
            .checked_mul(SECTOR_SIZE)
            .ok_or(KernelError::InvalidArgument)?;
        let end = relative
            .checked_add(buf.len() as u64)
            .ok_or(KernelError::InvalidArgument)?;
        if end > binding.size {
            return Err(KernelError::InvalidArgument);
        }
        let offset = binding
            .offset
            .checked_add(relative)
            .ok_or(KernelError::InvalidArgument)?;
        let read = binding.inode.read(offset, buf)?;
        if read != buf.len() {
            return Err(KernelError::Io);
        }
        Ok(())
    }

    fn is_writable(&self) -> bool {
        false
    }

    fn ioctl(&self, request: u32, arg: u64) -> KernelResult<i64> {
        match request {
            LOOP_SET_FD => {
                let fd = arg;
                let inode = crate::fd::fd_inode(current_slot(), fd)?;
                if inode.file_type() != FileType::File {
                    return Err(KernelError::Abi(Errno::EINVAL));
                }
                let mut guard = self.state.binding.lock();
                if guard.is_some() {
                    return Err(KernelError::Abi(Errno::EBUSY));
                }
                let size = binding_size(&inode, 0, 0);
                *guard = Some(LoopBinding {
                    inode,
                    offset: 0,
                    size,
                });
                Ok(0)
            }
            LOOP_CLR_FD => {
                let mut guard = self.state.binding.lock();
                if guard.take().is_none() {
                    return Err(KernelError::Abi(Errno::ENXIO));
                }
                Ok(0)
            }
            LOOP_SET_STATUS64 | LOOP_SET_STATUS => {
                let size = if request == LOOP_SET_STATUS64 {
                    LOOP_INFO64_SIZE
                } else {
                    LOOP_INFO_SIZE
                };
                let user = crate::syscall::user::user_slice(arg, size)
                    .ok_or(KernelError::Abi(Errno::EFAULT))?;
                let (offset, sizelimit) = if request == LOOP_SET_STATUS64 {
                    let mut word = [0u8; 8];
                    word.copy_from_slice(&user[24..32]);
                    let offset = u64::from_le_bytes(word);
                    word.copy_from_slice(&user[32..40]);
                    (offset, u64::from_le_bytes(word))
                } else {
                    let mut word = [0u8; 4];
                    word.copy_from_slice(&user[20..24]);
                    let offset = u32::try_from(i32::from_le_bytes(word)).unwrap_or(0) as u64;
                    word.copy_from_slice(&user[24..28]);
                    let limit = u32::try_from(i32::from_le_bytes(word)).unwrap_or(0) as u64;
                    (offset, limit)
                };
                let mut guard = self.state.binding.lock();
                let binding = guard.as_mut().ok_or(KernelError::Abi(Errno::ENXIO))?;
                let inode = Arc::clone(&binding.inode);
                binding.offset = offset;
                binding.size = binding_size(&inode, offset, sizelimit);
                Ok(0)
            }
            LOOP_GET_STATUS64 | LOOP_GET_STATUS => {
                let binding = self.state.binding.lock();
                if binding.is_none() {
                    return Err(KernelError::Abi(Errno::ENXIO));
                }
                drop(binding);
                let size = if request == LOOP_GET_STATUS64 {
                    LOOP_INFO64_SIZE
                } else {
                    LOOP_INFO_SIZE
                };
                let target = crate::syscall::user::user_slice_mut(arg, size)
                    .ok_or(KernelError::Abi(Errno::EFAULT))?;
                target.fill(0);
                if request == LOOP_GET_STATUS64 {
                    target[40..44].copy_from_slice(&self.state.index.to_le_bytes());
                    target[52..56].copy_from_slice(&LOOP_FLAGS_READ_ONLY.to_le_bytes());
                } else {
                    target[0..4].copy_from_slice(&self.state.index.to_le_bytes());
                }
                Ok(0)
            }
            LOOP_SET_CAPACITY => {
                let mut guard = self.state.binding.lock();
                let binding = guard.as_mut().ok_or(KernelError::Abi(Errno::ENXIO))?;
                let inode = Arc::clone(&binding.inode);
                binding.size = binding_size(&inode, binding.offset, 0);
                Ok(0)
            }
            LOOP_SET_BLOCK_SIZE => {
                if arg == 0 || arg == SECTOR_SIZE {
                    Ok(0)
                } else {
                    Err(KernelError::Abi(Errno::EINVAL))
                }
            }
            LOOP_SET_DIRECT_IO => {
                if arg == 0 {
                    Ok(0)
                } else {
                    Err(KernelError::Abi(Errno::EINVAL))
                }
            }
            LOOP_CHANGE_FD | LOOP_CONFIGURE => Err(KernelError::NotSupported),
            _ => Err(KernelError::Abi(Errno::ENOTTY)),
        }
    }
}

struct LoopControl;

static LOOPS: SpinLock<BTreeMap<u32, Arc<LoopState>>> = SpinLock::new(BTreeMap::new());

fn ensure_loop_locked(
    loops: &mut BTreeMap<u32, Arc<LoopState>>,
    index: u32,
) -> (Arc<LoopState>, bool) {
    if let Some(state) = loops.get(&index) {
        return (Arc::clone(state), false);
    }
    let state = Arc::new(LoopState {
        index,
        binding: SpinLock::new(None),
    });
    loops.insert(index, Arc::clone(&state));
    (state, true)
}

fn register_loop_node(state: &Arc<LoopState>) -> KernelResult<()> {
    let name = format!("loop{}", state.index);
    let device: Arc<dyn BlockDevice> = Arc::new(LoopBlockDevice {
        state: Arc::clone(state),
    });
    match devfs::register_block_device(&name, device, 0, true) {
        Ok(()) | Err(KernelError::AlreadyExists) => Ok(()),
        Err(error) => Err(error),
    }
}

impl CharDevice for LoopControl {
    fn poll(&self, events: i16) -> i16 {
        events & (CHAR_POLLIN | CHAR_POLLOUT)
    }

    fn ioctl(&self, request: u32, arg: u64) -> KernelResult<i64> {
        match request {
            LOOP_CTL_GET_FREE => {
                let (state, created) = {
                    let mut loops = LOOPS.lock();
                    let mut chosen = None;
                    for state in loops.values() {
                        if state.binding.lock().is_none() {
                            chosen = Some((Arc::clone(state), false));
                            break;
                        }
                    }
                    match chosen {
                        Some(result) => result,
                        None => {
                            let index = loops
                                .keys()
                                .next_back()
                                .map_or(0, |last| last.saturating_add(1));
                            if index >= 1024 {
                                return Err(KernelError::Abi(Errno::ENOSPC));
                            }
                            ensure_loop_locked(&mut loops, index)
                        }
                    }
                };
                if created {
                    register_loop_node(&state)?;
                }
                Ok(i64::from(state.index))
            }
            LOOP_CTL_ADD => {
                let Ok(index) = u32::try_from(arg) else {
                    return Err(KernelError::Abi(Errno::EINVAL));
                };
                if index >= 1024 {
                    return Err(KernelError::Abi(Errno::EINVAL));
                }
                let (state, created) = {
                    let mut loops = LOOPS.lock();
                    ensure_loop_locked(&mut loops, index)
                };
                if created {
                    register_loop_node(&state)?;
                }
                Ok(i64::from(state.index))
            }
            LOOP_CTL_REMOVE => {
                let Ok(index) = u32::try_from(arg) else {
                    return Err(KernelError::Abi(Errno::EINVAL));
                };
                let state = {
                    let mut loops = LOOPS.lock();
                    match loops.get(&index) {
                        Some(state) => {
                            if state.binding.lock().is_some() {
                                return Err(KernelError::Abi(Errno::EBUSY));
                            }
                            loops.remove(&index)
                        }
                        None => None,
                    }
                };
                if state.is_some() {
                    let _ = devfs::unregister_block_device(&format!("loop{index}"));
                }
                Ok(0)
            }
            _ => Err(KernelError::Abi(Errno::ENOTTY)),
        }
    }
}

/// Register `/dev/loop-control` and pre-create `/dev/loop0..7`.
pub fn init() -> KernelResult<()> {
    let control: Arc<dyn CharDevice> = Arc::new(LoopControl);
    match devfs::register_char_device(
        "loop-control",
        LOOP_CONTROL_MAJOR,
        LOOP_CONTROL_MINOR,
        control,
    ) {
        Ok(()) | Err(KernelError::AlreadyExists) => {}
        Err(error) => return Err(error),
    }
    for index in 0..MAX_PREALLOCATED_LOOPS {
        let (state, created) = {
            let mut loops = LOOPS.lock();
            ensure_loop_locked(&mut loops, index)
        };
        if created {
            register_loop_node(&state)?;
        }
    }
    Ok(())
}

/// Attach the file behind `fd` to `index` (in-process helper used by tests).
#[allow(dead_code)]
pub fn attach_file(index: u32, fd: u64) -> KernelResult<()> {
    let state = {
        let loops = LOOPS.lock();
        loops
            .get(&index)
            .cloned()
            .ok_or(KernelError::Abi(Errno::ENXIO))?
    };
    let inode = crate::fd::fd_inode(current_slot(), fd)?;
    if inode.file_type() != FileType::File {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let size = binding_size(&inode, 0, 0);
    let mut guard = state.binding.lock();
    if guard.is_some() {
        return Err(KernelError::Abi(Errno::EBUSY));
    }
    *guard = Some(LoopBinding {
        inode,
        offset: 0,
        size,
    });
    Ok(())
}
