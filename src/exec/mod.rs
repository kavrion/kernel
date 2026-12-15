//! `execve`: replace the current process image from the VFS or initramfs.
//!
//! The syscall layer resolves the executable path against the per-process
//! logical root and cwd before calling [`execve`]. Regular, non-empty VFS
//! files are used directly; the empty initramfs placeholders in the tmpfs fall
//! back to the read-only cpio archive, preserving the early-boot applet links.
//! The `PT_INTERP` path is resolved a second time inside the current root, so
//! a dynamic binary executed after `chroot /mnt` maps
//! `/mnt/lib64/ld-linux-x86-64.so.2`.
//!
//! Static PIE images (`ET_DYN` without `PT_INTERP`) use the same bias-aware
//! loader as dynamic mains: the image is placed at a page-aligned load bias,
//! every `PT_LOAD` is mapped W^X, the full auxiliary vector is built with
//! `AT_PHDR`/`AT_ENTRY` describing the main image and `AT_BASE = 0`, and
//! execution enters `bias + e_entry` so the glibc static-PIE startup can
//! self-relocate. `ET_EXEC` images without an interpreter keep the legacy
//! fixed low-window loader; `ET_DYN` images with `PT_INTERP` keep the dynamic
//! interpreter path.
//!
//! The new address space is cloned from the running one, its user window is
//! cleared and the ELF image plus the SysV initial stack are loaded into the
//! clone. Only then is the process root updated and CR3 switched, so a failed
//! `execve` leaves the old image untouched.
//!
//! There is no frame release path yet: the cloned root, its page tables and
//! any frames allocated by a failed load leak. That is documented and accepted
//! for this milestone.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_abi::flags::OpenFlags;
use kernel_abi::types::Mode;
use kernel_core::arch::x86_64::syscall::{current_frame, reset_frame_for_exec};
use kernel_core::paging::{IdentityPageMemory, PageTableBuilder};
use kernel_core::{KernelError, KernelResult};
use kernel_fs::vfs::{File, FileType};
use kernel_libs::cpio::CpioArchive;
use kernel_libs::elf::{ET_DYN, Elf64Header};

use crate::dynamic::{self, AuxvValues, InterpPlan, MainPlan};
use crate::process::{ExecImage, FileCapability};
use crate::user::{self, LoadedUser};

/// Maximum number of initramfs symlinks followed by one `execve`.
const MAX_EXEC_SYMLINKS: usize = 8;
/// Upper bound for a VFS executable read into the kernel heap.
const MAX_EXECUTABLE_BYTES: u64 = 64 * 1024 * 1024;

/// Execute `path` with `argv` and `envp`, replacing the current image.
///
/// `path` arrives from `sys_execve` already resolved inside the current
/// logical root: an absolute canonical (or lexical, at `/`) global path.
/// Regular non-empty VFS files are preferred; a missing, empty or non-regular
/// entry falls back to the boot initramfs by its root-relative name, so the
/// empty tmpfs placeholders that mirror the cpio applets keep working.
/// `ENOENT` is returned for a missing entry, `EACCES`/`ENOEXEC` for a
/// non-regular entry, `E2BIG` when the initial stack does not fit, and
/// `ENOEXEC` when the ELF cannot be loaded. All error paths keep the old
/// address space active.
pub fn execve(path: &str, argv: &[String], envp: &[String]) -> KernelResult<()> {
    execve_with_meta(path, argv, envp).map(|_| ())
}

/// Like [`execve`] but returns the executable's credential metadata for the
/// post-exec capabilities/setuid update.
pub fn execve_with_meta(path: &str, argv: &[String], envp: &[String]) -> KernelResult<ExecImage> {
    let frame = current_frame().ok_or(KernelError::InvalidArgument)?;
    let old_root = crate::process::current_root().ok_or(KernelError::InvalidArgument)?;
    let fs_root = crate::process::current_fs_root();

    // Inside a chroot the VFS rootfs is authoritative. At the boot root the
    // initramfs archive is authoritative: its `/usr`, `/lib` and `/lib64`
    // mounts contain the same files, and the cpio loader is the established
    // path for every early fixture.
    let vfs_image = if fs_root.as_str() != "/" {
        read_vfs_executable(path).ok()
    } else {
        None
    };
    let cpio_image: Option<&[u8]> = if vfs_image.is_none() {
        let initramfs = crate::init::initramfs().ok_or(KernelError::NotFound)?;
        let archive = CpioArchive::parse(initramfs).map_err(|_| KernelError::Corrupted)?;
        let logical = crate::vfs::root_relative_global(fs_root.as_str(), path)?;
        let name = normalize_path(&logical).ok_or(KernelError::NotFound)?;
        Some(resolve_executable(&archive, name)?)
    } else {
        None
    };
    let vfs_selected = vfs_image.as_deref().is_some_and(|data| !data.is_empty());
    let credential_source = if vfs_selected {
        load_exec_image(path)?
    } else {
        ExecImage::default()
    };
    let data = select_executable_image(vfs_image.as_deref(), cpio_image)?;

    let header = Elf64Header::parse(data).map_err(|_| enoexec())?;
    let interpreter_path = dynamic::interpreter_path(&header, data).ok_or_else(enoexec)?;

    // The interpreter image and the biased stack are prepared before cloning
    // the address space, so every size/format error leaves the old image
    // untouched and no VFS or heap allocation runs while frames are locked.
    let interpreter = match interpreter_path {
        Some(path) => Some(load_interpreter(&path)?),
        None => None,
    };
    let main_plan = if needs_bias_loader(&header, interpreter.is_some()) {
        Some(dynamic::plan_main(&header, data).ok_or_else(enoexec)?)
    } else {
        None
    };
    let high_stack = match main_plan.as_ref() {
        Some(plan) => {
            let auxv = auxv_for(plan, interpreter.as_ref().map(|(_, plan)| plan));
            // Validate the size before allocating the stack buffer.
            dynamic::stack_size(argv, envp, path).ok_or(KernelError::Abi(Errno::E2BIG))?;
            let random = dynamic::random_bytes();
            Some(
                dynamic::build_stack(argv, envp, path, &auxv, &random)
                    .ok_or(KernelError::Abi(Errno::E2BIG))?,
            )
        }
        None => None,
    };

    // Report an oversized static argv/envp before cloning the address space.
    if high_stack.is_none() {
        match user::initial_stack_size(argv, envp) {
            Some(size) if size <= user::USER_STACK_SIZE => {}
            _ => return Err(KernelError::Abi(Errno::E2BIG)),
        }
    }

    let new_root = crate::init::clone_address_space(old_root)?;

    let loaded = match crate::init::with_frames(|frames| -> KernelResult<Option<LoadedUser>> {
        let mut frames = frames;
        kernel_core::user_space::clear_user_space(&mut IdentityPageMemory, &mut frames, new_root)?;
        let mut builder = PageTableBuilder::with_root(IdentityPageMemory, frames, new_root)?;
        let loaded = match (&main_plan, &high_stack) {
            (Some(main), Some(stack)) => {
                let interp = interpreter
                    .as_ref()
                    .map(|(image, plan)| (image.as_slice(), plan));
                dynamic::load(&mut builder, data, main, interp, stack)
            }
            _ => user::load_elf(&mut builder, data, argv, envp),
        };
        Ok(loaded)
    }) {
        Ok(Some(loaded)) => loaded,
        Ok(None) => {
            crate::init::destroy_address_space(new_root);
            return Err(KernelError::Abi(Errno::ENOEXEC));
        }
        Err(error) => {
            crate::init::destroy_address_space(new_root);
            return Err(error);
        }
    };

    // From here on the new image is committed. A failure to switch would leave
    // the process table and CR3 out of sync, so the call never returns an
    // error after this point.
    if crate::process::set_current_root(new_root).is_err() {
        halt();
    }
    if kernel_core::cpu::switch_address_space(new_root).is_err() {
        halt();
    }
    // The old address space is no longer reachable from CR3; its user leaves
    // and private tables can be released now. Kernel mappings are shared.
    crate::init::destroy_address_space(old_root);
    if let Some(slot) = crate::process::current_index() {
        crate::process::reset_slot(slot);
        // ld.so and the static-PIE glibc startup apply RELRO with mprotect;
        // register the loader-created high VMAs (large main, interpreter,
        // stack).
        if let Some(main) = main_plan.as_ref() {
            let interp = interpreter
                .as_ref()
                .map(|(image, plan)| (image.as_slice(), plan));
            dynamic::register_vmas(slot, data, main, interp);
        }
    }
    // The new image starts with the loader break, an empty anonymous mmap
    // region at the stack bottom and no TLS. None of these may leak from the
    // previous image.
    if crate::process::set_current_brk(loaded.brk).is_err() {
        halt();
    }
    if crate::process::set_current_mmap_base(user::USER_STACK_BOTTOM).is_err() {
        halt();
    }
    if crate::process::set_current_fs_base(0).is_err() {
        halt();
    }
    // The image does not inherit the blocked or pending masks. Captured
    // handlers go back to SIG_DFL while SIG_IGN is preserved, matching Linux;
    // the cwd and the umask are process state and survive exec.
    if crate::process::reset_signals_for_exec().is_err() {
        halt();
    }
    // Refresh the bounded `/proc/<pid>/cmdline` and `/proc/<pid>/exe` entry
    // only after the new image is committed.
    crate::proc_backend::set_current_cmdline(argv);
    crate::proc_backend::set_current_exe(path);
    // The new image starts with a clean x87/SSE state. Resetting the scratch
    // also makes the syscall-exit hook store the default instead of the old
    // image's registers.
    kernel_core::fpu::reset_scratch();
    if crate::process::reset_fpu_for_exec().is_err() {
        halt();
    }
    // close-on-exec descriptors do not survive a successful exec; the rest of
    // the table (console, inherited redirections) is preserved.
    if let Some(slot) = crate::process::current_index() {
        crate::vfs::fd_close_cloexec(slot);
    }
    if !reset_frame_for_exec(frame, loaded.entry, loaded.stack_top) {
        halt();
    }
    Ok(credential_source)
}

/// Collect capability and setuid/setgid metadata of the VFS executable.
pub(crate) fn load_exec_image(path: &str) -> KernelResult<ExecImage> {
    let inode = crate::vfs::inode_at(path)?;
    let mode = inode.mode().get();
    let file_caps = match crate::vfs::read_capability_inode(inode.as_ref(), Some(path)) {
        Some(bytes) => Some(FileCapability::parse(&bytes)?),
        None => None,
    };
    Ok(ExecImage {
        file_caps,
        setuid: mode & 0o4000 != 0,
        setgid: mode & 0o2000 != 0,
        uid: inode.uid(),
        gid: inode.gid(),
        nosuid: crate::vfs::mount_nosuid_for_path(path),
    })
}

/// Whether `elf` needs the bias-aware loader instead of the fixed low loader.
///
/// `ET_EXEC` without an interpreter keeps the legacy `user::load_elf` path.
/// Every `ET_DYN` image (dynamic PIE with `PT_INTERP` or static PIE without
/// it) and any image carrying an interpreter uses `dynamic` so the load bias,
/// W^X segment permissions and full auxv are applied.
fn needs_bias_loader(header: &Elf64Header, has_interpreter: bool) -> bool {
    has_interpreter || header.e_type == ET_DYN
}

/// Build the auxiliary-vector values for a biased main image.
///
/// `AT_PHDR` and `AT_ENTRY` always describe the main image at its final load
/// bias. `AT_BASE` is the interpreter bias for a dynamic executable and zero
/// for a static PIE (no interpreter); glibc static-PIE startup uses the main
/// `AT_PHDR`/`AT_ENTRY` and computes its own relocation bias.
fn auxv_for(plan: &MainPlan, interpreter: Option<&InterpPlan>) -> AuxvValues {
    AuxvValues {
        phdr: plan.phdr,
        phnum: plan.phnum,
        base: interpreter.map_or(0, |interp| interp.bias),
        entry: plan.entry,
    }
}

/// Look up `name` in the initramfs, following symlinks before returning data.
///
/// A symlink payload is a path relative to the link directory, or absolute
/// when it starts with `/`. Every target is lexically normalized against `/`,
/// so `..` components can never escape the initramfs root. A missing entry is
/// `ENOENT`, a directory is `EACCES`, another file type is `ENOEXEC`, a
/// non-UTF-8 link payload is `EINVAL` and more than [`MAX_EXEC_SYMLINKS`]
/// traversals are `ELOOP`.
fn resolve_executable<'a>(archive: &CpioArchive<'a>, name: &str) -> KernelResult<&'a [u8]> {
    let mut name = String::from(name);
    let mut hops = 0;
    loop {
        let entry = archive.find(&name).ok_or(KernelError::NotFound)?;
        if entry.is_symlink() {
            if hops == MAX_EXEC_SYMLINKS {
                return Err(KernelError::Abi(Errno::ELOOP));
            }
            hops += 1;
            let target =
                core::str::from_utf8(entry.data).map_err(|_| KernelError::Abi(Errno::EINVAL))?;
            name = resolve_symlink_target(&name, target)?;
            continue;
        }
        if entry.is_dir() {
            return Err(KernelError::PermissionDenied);
        }
        if !entry.is_file() {
            return Err(KernelError::Abi(Errno::ENOEXEC));
        }
        return Ok(entry.data);
    }
}

/// Build the next initramfs lookup name for one symlink.
///
/// `name` is the link's cpio name without a leading `/` and `target` its
/// payload. Relative targets are joined with the link directory and the result
/// is normalized as an absolute path, clamped at the initramfs root; the
/// leading `/` is then removed for the cpio lookup. Empty or invalid targets
/// are `ENOENT`, while an over-deep result keeps `ELOOP`.
fn resolve_symlink_target(name: &str, target: &str) -> KernelResult<String> {
    if target.is_empty() {
        return Err(KernelError::NotFound);
    }
    let joined = if target.starts_with('/') {
        String::from(target)
    } else if let Some((parent, _)) = name.rsplit_once('/') {
        if parent.is_empty() {
            format!("/{target}")
        } else {
            format!("/{parent}/{target}")
        }
    } else {
        format!("/{target}")
    };
    let normalized = kernel_fs::path::normalize(&joined).map_err(|error| match error {
        KernelError::InvalidArgument => KernelError::NotFound,
        other => other,
    })?;
    let stripped = normalized.trim_start_matches('/');
    if stripped.is_empty() {
        return Err(KernelError::NotFound);
    }
    Ok(String::from(stripped))
}

/// Strip leading `/` characters and reject an empty path.
fn normalize_path(path: &str) -> Option<&str> {
    let normalized = path.trim_start_matches('/');
    if normalized.is_empty() {
        None
    } else {
        Some(normalized)
    }
}

/// Map every malformed-image or interpreter error to `ENOEXEC`.
fn enoexec() -> KernelError {
    KernelError::Abi(Errno::ENOEXEC)
}

/// Read the interpreter through the VFS and validate its dynamic placement.
///
/// `path` is the absolute path stored in `PT_INTERP` (for example
/// `/lib64/ld-linux-x86-64.so.2`). It is resolved inside the current logical
/// root with the process cwd, so after `chroot /mnt` the loader is read from
/// `/mnt/lib64/ld-linux-x86-64.so.2`. The whole file is copied into a kernel
/// buffer before the address space is cloned or any frame is mapped, as
/// required by the dynamic loader path.
fn load_interpreter(path: &str) -> KernelResult<(Vec<u8>, InterpPlan)> {
    let root = crate::process::current_fs_root();
    let cwd = crate::process::current_cwd();
    load_interpreter_in_root(root.as_str(), cwd.as_str(), path)
}

/// Root-parameterized [`load_interpreter`] used by host tests.
fn load_interpreter_in_root(
    root: &str,
    cwd: &str,
    path: &str,
) -> KernelResult<(Vec<u8>, InterpPlan)> {
    let global = crate::vfs::resolve_root_path(root, cwd, path, true)?;
    let image = read_interpreter(&global)?;
    let header = Elf64Header::parse(&image).map_err(|_| enoexec())?;
    let plan = dynamic::plan_interp(&header, &image).ok_or_else(enoexec)?;
    Ok((image, plan))
}

/// Select the image to load: a non-empty VFS file wins, otherwise cpio.
///
/// The VFS reader already rejects empty placeholders, so the `Some(&[])` arm
/// only guards direct callers and documents the precedence used by
/// [`execve`].
fn select_executable_image<'a>(
    vfs: Option<&'a [u8]>,
    cpio: Option<&'a [u8]>,
) -> KernelResult<&'a [u8]> {
    if let Some(data) = vfs.filter(|data| !data.is_empty()) {
        return Ok(data);
    }
    cpio.filter(|data| !data.is_empty())
        .ok_or(KernelError::NotFound)
}

/// Read the regular executable selected by `sys_execve` from the VFS.
///
/// The path is already resolved inside the current root. Missing, empty and
/// non-regular entries are errors so [`execve`] can fall back to the cpio
/// archive; the empty initramfs placeholders rely on that fallback.
fn read_vfs_executable(path: &str) -> KernelResult<Vec<u8>> {
    read_regular_file(path, MAX_EXECUTABLE_BYTES)
}

/// Read a complete regular file into a heap buffer.
///
/// The size comes from the inode and the read loop requires a full file, so a
/// truncated or device-backed entry is rejected instead of loading partial
/// bytes.
fn read_regular_file(path: &str, max_bytes: u64) -> KernelResult<Vec<u8>> {
    let mut file = crate::vfs::open_file(path, OpenFlags::RDONLY, Mode::new(0))?;
    if file.inode_ref().file_type() != FileType::File {
        return Err(enoexec());
    }
    let size = usize::try_from(file.inode_ref().size()).map_err(|_| enoexec())?;
    let size_u64 = u64::try_from(size).map_err(|_| enoexec())?;
    if size == 0 || size_u64 > max_bytes {
        return Err(enoexec());
    }

    let mut image = alloc::vec![0u8; size];
    let mut filled = 0;
    while filled < size {
        let count = file.read(&mut image[filled..])?;
        if count == 0 {
            return Err(enoexec());
        }
        filled += count;
    }
    Ok(image)
}

/// Read a complete regular interpreter into a heap buffer.
fn read_interpreter(path: &str) -> KernelResult<Vec<u8>> {
    read_regular_file(path, dynamic::MAX_INTERP_BYTES)
}

fn halt() -> ! {
    loop {
        kernel_core::cpu::halt();
    }
}

#[cfg(test)]
mod loader_tests;
#[cfg(all(test, target_os = "linux", target_arch = "x86_64", not(miri)))]
mod mapping_tests;
#[cfg(test)]
mod test_support;
#[cfg(test)]
mod tests;
