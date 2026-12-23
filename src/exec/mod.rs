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
use kernel_abi::types::{Mode, Off, seek};
use kernel_core::arch::x86_64::syscall::{current_frame, reset_frame_for_exec};
use kernel_core::paging::{IdentityPageMemory, PageTableBuilder};
use kernel_core::{KernelError, KernelResult};
use kernel_fs::mount::{MountFlags, covering_mount};
use kernel_fs::vfs::{File, FileType};
use kernel_libs::cpio::CpioArchive;
use kernel_libs::elf::{EHDR_SIZE, ET_DYN, Elf64Header, ElfError, PHDR_SIZE, ProgramHeader};

use crate::dynamic::{self, AuxvValues, InterpPlan, MainPlan};
use crate::process::{ExecImage, FileCapability};
use crate::user::{self, LoadedUser};

/// Maximum number of initramfs symlinks followed by one `execve`.
const MAX_EXEC_SYMLINKS: usize = 8;
/// Upper bound for a VFS executable read into the kernel heap.
///
/// Matches the 256 MiB high main-image window; larger files only need their
/// loadable ELF prefix up to this bound (debug sections after the segments
/// are never read).
const MAX_EXECUTABLE_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum nesting of `#!` script interpreters, matching Linux binfmt_script.
const MAX_SCRIPT_DEPTH: u8 = 4;
/// Maximum shebang line bytes considered (Linux BINPRM_BUF_SIZE is 256).
const MAX_SHEBANG_BYTES: usize = 256;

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

/// Mount flags covering `path` in the calling mount namespace.
fn mount_flags_for_path(path: &str) -> MountFlags {
    let mounts = crate::vfs::mount_table();
    covering_mount(&mounts, path)
        .map(|mount| mount.flags())
        .unwrap_or_default()
}

/// Like [`execve`] but returns the executable's credential metadata for the
/// post-exec capabilities/setuid update.
pub fn execve_with_meta(path: &str, argv: &[String], envp: &[String]) -> KernelResult<ExecImage> {
    execve_with_meta_depth(path, argv, envp, 0)
}

fn execve_with_meta_depth(
    path: &str,
    argv: &[String],
    envp: &[String],
    depth: u8,
) -> KernelResult<ExecImage> {
    let frame = current_frame().ok_or(KernelError::InvalidArgument)?;
    let old_root = crate::process::current_root().ok_or(KernelError::InvalidArgument)?;
    let fs_root = crate::process::current_fs_root();
    if mount_flags_for_path(path).contains(MountFlags::NOEXEC) {
        return Err(KernelError::PermissionDenied);
    }

    // Inside a chroot the VFS rootfs is authoritative. At the boot root the
    // initramfs archive is authoritative: its `/usr`, `/lib` and `/lib64`
    // mounts contain the same files, and the cpio loader is the established
    // path for every early fixture.
    let vfs_image = if fs_root.as_str() != "/" {
        match read_vfs_executable(path) {
            Ok(image) => Some(image),
            Err(KernelError::NoMemory) => return Err(KernelError::NoMemory),
            Err(_) => None,
        }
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
    let data = select_executable_image(vfs_image.as_deref(), cpio_image)?;
    if data.starts_with(b"#!") {
        if depth >= MAX_SCRIPT_DEPTH {
            return Err(KernelError::Abi(Errno::ELOOP));
        }
        let (interpreter_global, new_argv) = script_invocation(data, path, fs_root.as_str(), argv)?;
        return execve_with_meta_depth(&interpreter_global, &new_argv, envp, depth + 1);
    }
    let credential_source = if vfs_selected {
        load_exec_image(path)?
    } else {
        ExecImage::default()
    };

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
            let _legacy_random = dynamic::random_bytes as fn() -> [u8; 16];
            let random = crate::crypto::random::at_random();
            Some(
                dynamic::build_stack(argv, envp, path, &auxv, &random)
                    .map_err(|error| map_elf_error(error, Errno::E2BIG))?,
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

    // Serialize the address-space replacement with sibling faults and mm
    // mutations; the fault handler and mmap/mprotect/munmap take the same
    // lock. Release it before resetting descriptors/signals below.
    let mem_guard = crate::process::MEM_LOCK.lock();
    let new_root = match crate::init::clone_address_space(old_root) {
        Ok(root) => root,
        Err(error) => {
            return Err(error);
        }
    };

    let loaded = match crate::init::with_frames(|frames| -> KernelResult<LoadedUser> {
        let mut frames = frames;
        kernel_core::user_space::clear_user_space(&mut IdentityPageMemory, &mut frames, new_root)?;
        let mut builder = PageTableBuilder::with_root(IdentityPageMemory, frames, new_root)?;
        match (&main_plan, &high_stack) {
            (Some(main), Some(stack)) => {
                let interp = interpreter
                    .as_ref()
                    .map(|(image, plan)| (image.as_slice(), plan));
                dynamic::load(&mut builder, data, main, interp, stack)
                    .map_err(|error| map_elf_error(error, Errno::ENOEXEC))
            }
            _ => user::load_elf(&mut builder, data, argv, envp)
                .map_err(|error| map_elf_error(error, Errno::ENOEXEC)),
        }
    }) {
        Ok(loaded) => loaded,
        Err(error) => {
            crate::init::destroy_address_space(new_root);
            return Err(error);
        }
    };

    // Linux terminates sibling threads on exec and lets a non-leader caller
    // take the group-leader slot and its shared resources. Do this before the
    // old address space is detached so no slot keeps a stale root.
    if let Err(error) = crate::process::prepare_exec_threads() {
        crate::init::destroy_address_space(new_root);
        return Err(error);
    }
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
    drop(mem_guard);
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

/// Parse a `#!` script header and build the interpreter invocation.
///
/// Returns the interpreter's global VFS path and the Linux argv layout:
/// `[interpreter, optional_arg?, script, original argv[1..]...]`.
fn script_invocation(
    data: &[u8],
    script_global: &str,
    fs_root: &str,
    argv: &[String],
) -> KernelResult<(String, Vec<String>)> {
    if data.len() < 2 || &data[..2] != b"#!" {
        return Err(enoexec());
    }
    let scan = &data[2..data.len().min(2 + MAX_SHEBANG_BYTES)];
    let line_len = scan
        .iter()
        .position(|&byte| byte == b'\n')
        .unwrap_or(scan.len());
    let mut line = &scan[..line_len];
    if let Some(stripped) = line.strip_suffix(b"\r") {
        line = stripped;
    }
    let mut index = 0usize;
    while index < line.len() && matches!(line[index], b' ' | b'\t') {
        index += 1;
    }
    let start = index;
    while index < line.len() && !matches!(line[index], b' ' | b'\t') {
        index += 1;
    }
    if index == start || line[start] != b'/' {
        return Err(enoexec());
    }
    let interpreter = ascii_field(&line[start..index])?;
    let interpreter_name = ascii_field(&line[start..index])?;
    while index < line.len() && matches!(line[index], b' ' | b'\t') {
        index += 1;
    }
    let optional = (index < line.len())
        .then(|| ascii_field(&line[index..]))
        .transpose()?;
    let interpreter_global = if fs_root == "/" {
        interpreter
    } else {
        let mut global = String::new();
        global
            .try_reserve_exact(fs_root.len() + interpreter.len())
            .map_err(|_| KernelError::NoMemory)?;
        global.push_str(fs_root.trim_end_matches('/'));
        global.push_str(&interpreter);
        global
    };
    let script_logical = crate::vfs::root_relative_global(fs_root, script_global)?;
    let extra = usize::from(optional.is_some()) + 1 + argv.len().saturating_sub(1);
    let mut new_argv = Vec::new();
    new_argv
        .try_reserve_exact(1 + extra)
        .map_err(|_| KernelError::NoMemory)?;
    new_argv.push(interpreter_name);
    if let Some(optional) = optional {
        new_argv.push(optional);
    }
    new_argv.push(script_logical);
    for arg in argv.iter().skip(1) {
        let mut copied = String::new();
        copied
            .try_reserve_exact(arg.len())
            .map_err(|_| KernelError::NoMemory)?;
        copied.push_str(arg);
        new_argv.push(copied);
    }
    Ok((interpreter_global, new_argv))
}

fn ascii_field(bytes: &[u8]) -> KernelResult<String> {
    let text = core::str::from_utf8(bytes).map_err(|_| enoexec())?;
    let mut out = String::new();
    out.try_reserve_exact(text.len())
        .map_err(|_| KernelError::NoMemory)?;
    out.push_str(text);
    Ok(out)
}

/// Map every malformed-image or interpreter error to `ENOEXEC`.
fn enoexec() -> KernelError {
    KernelError::Abi(Errno::ENOEXEC)
}

/// Keep allocation failures as `ENOMEM` and collapse image errors to `fallback`.
fn map_elf_error(error: ElfError, fallback: Errno) -> KernelError {
    match error {
        ElfError::NoMemory => KernelError::NoMemory,
        _ => KernelError::Abi(fallback),
    }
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
    if mount_flags_for_path(&global).contains(MountFlags::NOEXEC) {
        return Err(KernelError::PermissionDenied);
    }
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
    read_executable_with_limit(path, MAX_EXECUTABLE_BYTES)
}

/// Read an executable honouring `max_bytes` for the loaded ELF image.
///
/// Files up to `max_bytes` are read whole. Larger files (for example a binary
/// shipped with unstripped `.debug_*` sections after the loadable segments)
/// are read only up to the highest ELF program-header file range, as long as
/// that loaded prefix fits the limit. The loader never reads section headers
/// or debug data, so skipping the tail keeps userland binaries with debug
/// information executable without inflating the kernel heap or rejecting them.
fn read_executable_with_limit(path: &str, max_bytes: u64) -> KernelResult<Vec<u8>> {
    let mut file = crate::vfs::open_file(path, OpenFlags::RDONLY, Mode::new(0))?;
    if file.inode_ref().file_type() != FileType::File {
        return Err(enoexec());
    }
    let full_size = file.inode_ref().size();
    if full_size == 0 {
        return Err(enoexec());
    }
    if full_size <= max_bytes {
        let size = usize::try_from(full_size).map_err(|_| enoexec())?;
        return read_exact_at(&mut file, 0, size);
    }
    read_elf_prefix(&mut file, full_size, max_bytes)
}

/// Read `len` bytes from `offset`, failing with `ENOEXEC` on a short file.
fn read_exact_at(
    file: &mut kernel_fs::vfs::InodeFile,
    offset: u64,
    len: usize,
) -> KernelResult<Vec<u8>> {
    let offset = i64::try_from(offset).map_err(|_| KernelError::Abi(Errno::EOVERFLOW))?;
    file.seek(Off::new(offset), seek::SET)?;
    let mut image: Vec<u8> = Vec::new();
    image
        .try_reserve_exact(len)
        .map_err(|_| KernelError::NoMemory)?;
    image.resize(len, 0);
    let mut filled = 0;
    while filled < len {
        let count = file.read(&mut image[filled..])?;
        if count == 0 {
            return Err(enoexec());
        }
        filled += count;
    }
    Ok(image)
}

/// Read the ELF header, program headers and the highest segment file range.
///
/// Rejects truncated or malformed images with `ENOEXEC` and keeps the
/// `max_bytes` bound on the prefix that will actually be loaded.
fn read_elf_prefix(
    file: &mut kernel_fs::vfs::InodeFile,
    file_size: u64,
    max_bytes: u64,
) -> KernelResult<Vec<u8>> {
    let mut raw_header = [0u8; EHDR_SIZE];
    let offset = i64::try_from(0u64).map_err(|_| KernelError::Abi(Errno::EOVERFLOW))?;
    file.seek(Off::new(offset), seek::SET)?;
    let mut filled = 0;
    while filled < EHDR_SIZE {
        let count = file.read(&mut raw_header[filled..])?;
        if count == 0 {
            return Err(enoexec());
        }
        filled += count;
    }
    let header = Elf64Header::parse(&raw_header).map_err(|_| enoexec())?;
    header.validate().map_err(|_| enoexec())?;
    let count = usize::from(header.e_phnum);
    let table_size = u64::from(header.e_phnum)
        .checked_mul(PHDR_SIZE as u64)
        .ok_or_else(enoexec)?;
    let table_end = header.e_phoff.checked_add(table_size).ok_or_else(enoexec)?;
    if table_end > file_size || table_end > max_bytes {
        return Err(enoexec());
    }
    let table_size = usize::try_from(table_size).map_err(|_| enoexec())?;
    let table = read_exact_at(file, header.e_phoff, table_size)?;
    let mut needed = table_end.max(EHDR_SIZE as u64);
    for index in 0..count {
        let at = index.checked_mul(PHDR_SIZE).ok_or_else(enoexec)?;
        let segment = ProgramHeader::parse_at(&table, at).map_err(|_| enoexec())?;
        if segment.p_filesz == 0 {
            continue;
        }
        let end = segment
            .p_offset
            .checked_add(segment.p_filesz)
            .ok_or_else(enoexec)?;
        if end > file_size || end > max_bytes {
            return Err(enoexec());
        }
        needed = needed.max(end);
    }
    let needed = usize::try_from(needed).map_err(|_| enoexec())?;
    read_exact_at(file, 0, needed)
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
    let size = file.inode_ref().size();
    if size == 0 || size > max_bytes {
        return Err(enoexec());
    }
    let size = usize::try_from(size).map_err(|_| enoexec())?;
    read_exact_at(&mut file, 0, size)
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
