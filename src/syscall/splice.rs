//! `splice(275)`: move bytes between descriptors through a pipe.
//!
//! Linux requires at least one of the descriptors to be a pipe. This kernel
//! supports `pipe -> regular file`, `regular file -> pipe` and `pipe -> pipe`
//! in 4 KiB kernel chunks; two regular files return `EINVAL`. Explicit offsets
//! (`off_in`/`off_out`) are only valid for regular files (`ESPIPE` for pipes)
//! and are updated by the settled byte count together with the descriptor
//! positions. File positions never advance on a failed transfer.
//!
//! `SPLICE_F_MOVE`, `SPLICE_F_GIFT` and `SPLICE_F_MORE` are accepted as
//! semantic hints; the copy is always performed through the kernel buffer.
//! `SPLICE_F_NONBLOCK` forces `EAGAIN` instead of sleeping. Because the
//! pending table has no splice variant yet, a blocking pipe that cannot make
//! progress also reports `EAGAIN` instead of parking the caller.

use alloc::sync::Arc;

use kernel_abi::Errno;
use kernel_abi::types::seek;
use kernel_fs::vfs::FileType;

use crate::fd::PipeReadEnd;

/// Accepted `splice` flags (`SPLICE_F_MOVE | NONBLOCK | MORE | GIFT`).
pub(super) const SPLICE_F_MOVE: u64 = 0x1;
pub(super) const SPLICE_F_NONBLOCK: u64 = 0x2;
pub(super) const SPLICE_F_MORE: u64 = 0x4;
pub(super) const SPLICE_F_GIFT: u64 = 0x8;
const SPLICE_FLAGS: u64 = SPLICE_F_MOVE | SPLICE_F_NONBLOCK | SPLICE_F_MORE | SPLICE_F_GIFT;
/// Kernel staging buffer size per chunk.
const SPLICE_CHUNK: usize = 4096;

/// Classified source descriptor.
enum InputKind {
    Pipe(Arc<PipeReadEnd>),
    File,
}

/// Classified destination descriptor.
enum OutputKind {
    Pipe,
    File,
}

/// Result of one transfer, including updated explicit offsets.
pub(super) struct SpliceOutcome {
    pub total: u64,
    pub in_offset: Option<u64>,
    pub out_offset: Option<u64>,
}

fn active_slot() -> usize {
    crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0)
}

/// Classify an input descriptor as a pipe read end or a regular file.
fn classify_input(slot: usize, fd: u64) -> Result<InputKind, Errno> {
    if let Some(end) = crate::fd::fd_pipe_read(slot, fd) {
        return Ok(InputKind::Pipe(end));
    }
    if crate::fd::fd_pipe_write(slot, fd).is_some() {
        return Err(Errno::EBADF);
    }
    let inode = crate::fd::fd_inode(slot, fd).map_err(|error| error.as_errno())?;
    if inode.file_type() != FileType::File {
        return Err(Errno::EINVAL);
    }
    let flags = crate::fd::fd_status_flags(slot, fd).map_err(|error| error.as_errno())?;
    if flags & 0o3 == 0o1 {
        return Err(Errno::EBADF);
    }
    Ok(InputKind::File)
}

/// Classify an output descriptor as a pipe write end or a regular file.
fn classify_output(slot: usize, fd: u64) -> Result<OutputKind, Errno> {
    if crate::fd::fd_pipe_write(slot, fd).is_some() {
        return Ok(OutputKind::Pipe);
    }
    if crate::fd::fd_pipe_read(slot, fd).is_some() {
        return Err(Errno::EBADF);
    }
    let inode = crate::fd::fd_inode(slot, fd).map_err(|error| error.as_errno())?;
    if inode.file_type() != FileType::File {
        return Err(Errno::EINVAL);
    }
    let flags = crate::fd::fd_status_flags(slot, fd).map_err(|error| error.as_errno())?;
    if flags & 0o3 == 0o0 {
        return Err(Errno::EBADF);
    }
    Ok(OutputKind::File)
}

/// Read an optional `loff_t *` argument and validate it for later writing.
fn read_offset_pointer(ptr: u64) -> Result<Option<u64>, Errno> {
    if ptr == 0 {
        return Ok(None);
    }
    if super::user::user_slice_mut(ptr, 8).is_none() {
        return Err(Errno::EFAULT);
    }
    let value = super::user::read_user::<i64>(ptr)?;
    if value < 0 {
        return Err(Errno::EINVAL);
    }
    Ok(Some(value as u64))
}

fn write_offset_pointer(ptr: u64, value: u64) -> Result<(), Errno> {
    let Some(buffer) = super::user::user_slice_mut(ptr, 8) else {
        return Err(Errno::EFAULT);
    };
    let value = i64::try_from(value).map_err(|_| Errno::EOVERFLOW)?;
    buffer.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn file_position(slot: usize, fd: u64) -> Result<u64, Errno> {
    crate::fd::fd_lseek(slot, fd, 0, seek::CUR).map_err(|error| error.as_errno())
}

fn seek_position(slot: usize, fd: u64, position: u64) -> Result<(), Errno> {
    let position = i64::try_from(position).map_err(|_| Errno::EOVERFLOW)?;
    crate::fd::fd_lseek(slot, fd, position, seek::SET)
        .map(|_| ())
        .map_err(|error| error.as_errno())
}

fn advance(position: u64, bytes: usize) -> Result<u64, Errno> {
    let bytes = u64::try_from(bytes).map_err(|_| Errno::EOVERFLOW)?;
    position.checked_add(bytes).ok_or(Errno::EOVERFLOW)
}

/// Transfer up to `len` bytes between classified descriptors.
#[allow(clippy::too_many_arguments)]
fn splice_transfer(
    slot: usize,
    input: InputKind,
    fd_in: u64,
    in_offset: Option<u64>,
    output: OutputKind,
    fd_out: u64,
    out_offset: Option<u64>,
    len: u64,
    flags: u64,
) -> Result<SpliceOutcome, Errno> {
    let input_is_pipe = matches!(input, InputKind::Pipe(_));
    let output_is_pipe = matches!(output, OutputKind::Pipe);
    if !input_is_pipe && !output_is_pipe {
        return Err(Errno::EINVAL);
    }
    if input_is_pipe && in_offset.is_some() {
        return Err(Errno::ESPIPE);
    }
    if output_is_pipe && out_offset.is_some() {
        return Err(Errno::ESPIPE);
    }
    if len == 0 {
        return Ok(SpliceOutcome {
            total: 0,
            in_offset,
            out_offset,
        });
    }
    let _force_nonblock = flags & SPLICE_F_NONBLOCK != 0;

    let mut in_pos = match &input {
        InputKind::File => match in_offset {
            Some(offset) => offset,
            None => file_position(slot, fd_in)?,
        },
        InputKind::Pipe(_) => 0,
    };
    let mut out_pos = match &output {
        OutputKind::File => match out_offset {
            Some(offset) => offset,
            None => file_position(slot, fd_out)?,
        },
        OutputKind::Pipe => 0,
    };

    let mut buffer = [0u8; SPLICE_CHUNK];
    let mut total = 0u64;
    while total < len {
        let remaining = len - total;
        let want = usize::try_from(remaining.min(SPLICE_CHUNK as u64)).unwrap_or(SPLICE_CHUNK);
        let read = match &input {
            InputKind::Pipe(end) => match end.read(&mut buffer[..want]) {
                Ok(0) => break,
                Ok(read) => read,
                Err(kernel_core::KernelError::WouldBlock) => {
                    if total > 0 {
                        break;
                    }
                    return Err(Errno::EAGAIN);
                }
                Err(error) => {
                    if total > 0 {
                        break;
                    }
                    return Err(error.as_errno());
                }
            },
            InputKind::File => {
                match crate::fd::fd_pread(slot, fd_in, &mut buffer[..want], in_pos) {
                    Ok(0) => break,
                    Ok(read) => read,
                    Err(error) => {
                        if total > 0 {
                            break;
                        }
                        return Err(error.as_errno());
                    }
                }
            }
        };

        let written = match &output {
            OutputKind::Pipe => match crate::fd::fd_write(slot, fd_out, &buffer[..read]) {
                Ok(0) => break,
                Ok(written) => written.min(read),
                Err(error) => {
                    if total > 0 {
                        break;
                    }
                    return Err(error.as_errno());
                }
            },
            OutputKind::File => {
                let mut written = 0usize;
                let mut failure = None;
                while written < read {
                    match crate::fd::fd_pwrite(slot, fd_out, &buffer[written..read], out_pos) {
                        Ok(0) => break,
                        Ok(count) => {
                            written += count;
                            out_pos = advance(out_pos, count)?;
                        }
                        Err(error) => {
                            failure = Some(error.as_errno());
                            break;
                        }
                    }
                }
                if written == 0
                    && total == 0
                    && let Some(errno) = failure
                {
                    return Err(errno);
                }
                written
            }
        };

        if written > 0 {
            if matches!(input, InputKind::File) {
                in_pos = advance(in_pos, written)?;
            }
            total += written as u64;
        }
        // A short write (full pipe or file error) ends the call with the
        // settled byte count instead of sleeping.
        if written < read {
            break;
        }
        if written == 0 {
            break;
        }
    }

    if total > 0 {
        if matches!(input, InputKind::File) && in_offset.is_none() {
            seek_position(slot, fd_in, in_pos)?;
        }
        if matches!(output, OutputKind::File) && out_offset.is_none() {
            seek_position(slot, fd_out, out_pos)?;
        }
    }
    Ok(SpliceOutcome {
        total,
        in_offset: if matches!(input, InputKind::File) {
            in_offset.map(|_| in_pos)
        } else {
            None
        },
        out_offset: if matches!(output, OutputKind::File) {
            out_offset.map(|_| out_pos)
        } else {
            None
        },
    })
}

/// `splice` body over an explicit slot; split from the user-pointer wrapper so
/// host tests can exercise offsets without mapping a scratch page.
fn splice_syscall(
    slot: usize,
    fd_in: u64,
    off_in_ptr: u64,
    fd_out: u64,
    off_out_ptr: u64,
    len: u64,
    flags: u64,
) -> Result<u64, Errno> {
    if flags & !SPLICE_FLAGS != 0 {
        return Err(Errno::EINVAL);
    }
    let input = classify_input(slot, fd_in)?;
    let output = classify_output(slot, fd_out)?;
    let input_is_pipe = matches!(input, InputKind::Pipe(_));
    let output_is_pipe = matches!(output, OutputKind::Pipe);
    if !input_is_pipe && !output_is_pipe {
        return Err(Errno::EINVAL);
    }
    let in_offset = if input_is_pipe {
        if off_in_ptr != 0 {
            return Err(Errno::ESPIPE);
        }
        None
    } else {
        read_offset_pointer(off_in_ptr)?
    };
    let out_offset = if output_is_pipe {
        if off_out_ptr != 0 {
            return Err(Errno::ESPIPE);
        }
        None
    } else {
        read_offset_pointer(off_out_ptr)?
    };
    let outcome = splice_transfer(
        slot, input, fd_in, in_offset, output, fd_out, out_offset, len, flags,
    )?;
    if outcome.total > 0 {
        if off_in_ptr != 0
            && let Some(position) = outcome.in_offset
        {
            write_offset_pointer(off_in_ptr, position)?;
        }
        if off_out_ptr != 0
            && let Some(position) = outcome.out_offset
        {
            write_offset_pointer(off_out_ptr, position)?;
        }
    }
    Ok(outcome.total)
}

/// `splice(fd_in, off_in, fd_out, off_out, len, flags)`.
pub(super) fn sys_splice(
    fd_in: u64,
    off_in: u64,
    fd_out: u64,
    off_out: u64,
    len: u64,
    flags: u64,
) -> i64 {
    match splice_syscall(active_slot(), fd_in, off_in, fd_out, off_out, len, flags) {
        Ok(total) => match i64::try_from(total) {
            Ok(total) => total,
            Err(_) => Errno::EOVERFLOW.as_i64(),
        },
        Err(errno) => errno.as_i64(),
    }
}

/// Classify and transfer with explicit offsets for host tests.
#[cfg(test)]
pub(super) fn splice_with_offsets(
    slot: usize,
    fd_in: u64,
    in_offset: Option<u64>,
    fd_out: u64,
    out_offset: Option<u64>,
    len: u64,
    flags: u64,
) -> Result<SpliceOutcome, Errno> {
    if flags & !SPLICE_FLAGS != 0 {
        return Err(Errno::EINVAL);
    }
    let input = classify_input(slot, fd_in)?;
    let output = classify_output(slot, fd_out)?;
    splice_transfer(
        slot, input, fd_in, in_offset, output, fd_out, out_offset, len, flags,
    )
}
