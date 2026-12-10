//! `execve`: replace the current process image from the initramfs.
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
use kernel_libs::elf::Elf64Header;

use crate::dynamic::{self, AuxvValues, InterpPlan};
use crate::user::{self, LoadedUser};

/// Maximum number of initramfs symlinks followed by one `execve`.
const MAX_EXEC_SYMLINKS: usize = 8;

/// Execute `path` with `argv` and `envp`, replacing the current image.
///
/// `path` is resolved in the boot initramfs after stripping a leading `/`.
/// Symlinks stored in the cpio are followed before the ELF is read, so applet
/// links such as `bin/ls -> busybox` work. Returns `ENOENT` for a missing
/// entry, `EACCES`/`ENOEXEC` for a non-regular entry, `ELOOP` when more than
/// [`MAX_EXEC_SYMLINKS`] links are traversed, `E2BIG` when the initial stack
/// does not fit, and `ENOEXEC` when the ELF cannot be loaded. All error paths
/// keep the old address space active.
pub fn execve(path: &str, argv: &[String], envp: &[String]) -> KernelResult<()> {
    let frame = current_frame().ok_or(KernelError::InvalidArgument)?;
    let old_root = crate::process::current_root().ok_or(KernelError::InvalidArgument)?;

    let bytes = crate::init::initramfs().ok_or(KernelError::NotFound)?;
    let archive = CpioArchive::parse(bytes).map_err(|_| KernelError::Corrupted)?;

    let name = normalize_path(path).ok_or(KernelError::NotFound)?;
    let data = resolve_executable(&archive, name)?;
    let header = Elf64Header::parse(data).map_err(|_| enoexec())?;
    let interpreter = dynamic::interpreter_path(&header, data).ok_or_else(enoexec)?;

    // The interpreter image and the dynamic stack are prepared before cloning
    // the address space, so every size/format error leaves the old image
    // untouched and no VFS or heap allocation runs while frames are locked.
    let interpreter = match interpreter {
        Some(path) => Some(load_interpreter(&path)?),
        None => None,
    };
    let main_plan = if interpreter.is_some() {
        Some(dynamic::plan_main(&header, data).ok_or_else(enoexec)?)
    } else {
        None
    };
    let high_stack = match (&main_plan, &interpreter) {
        (Some(plan), Some((_, interp_plan))) => {
            let auxv = AuxvValues {
                phdr: plan.phdr,
                phnum: plan.phnum,
                base: interp_plan.bias,
                entry: plan.entry,
            };
            // Validate the size before allocating the stack buffer.
            dynamic::stack_size(argv, envp, path).ok_or(KernelError::Abi(Errno::E2BIG))?;
            let random = dynamic::random_bytes();
            Some(
                dynamic::build_stack(argv, envp, path, &auxv, &random)
                    .ok_or(KernelError::Abi(Errno::E2BIG))?,
            )
        }
        _ => None,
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
        let loaded = match (&main_plan, &interpreter, &high_stack) {
            (Some(main), Some((image, interp_plan)), Some(stack)) => dynamic::load(
                &mut builder,
                data,
                main,
                Some((image.as_slice(), interp_plan)),
                stack,
            ),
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
        // ld.so mprotects the main and interpreter RELRO ranges; register the
        // loader-created high VMAs.
        if let (Some(main), Some((image, plan))) = (main_plan.as_ref(), interpreter.as_ref()) {
            dynamic::register_vmas(slot, data, main, image, plan);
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
    Ok(())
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
/// The whole file is copied into a kernel buffer before the address space is
/// cloned or any frame is mapped, as required by the dynamic loader path.
fn load_interpreter(path: &str) -> KernelResult<(Vec<u8>, InterpPlan)> {
    let image = read_interpreter(path)?;
    let header = Elf64Header::parse(&image).map_err(|_| enoexec())?;
    let plan = dynamic::plan_interp(&header, &image).ok_or_else(enoexec)?;
    Ok((image, plan))
}

/// Read a complete regular file into a heap buffer.
///
/// The size comes from the inode and the read loop requires a full file, so a
/// truncated or device-backed entry is rejected instead of loading partial
/// bytes.
fn read_interpreter(path: &str) -> KernelResult<Vec<u8>> {
    let mut file = crate::vfs::open_file(path, OpenFlags::RDONLY, Mode::new(0))?;
    if file.inode_ref().file_type() != FileType::File {
        return Err(enoexec());
    }
    let size = usize::try_from(file.inode_ref().size()).map_err(|_| enoexec())?;
    let size_u64 = u64::try_from(size).map_err(|_| enoexec())?;
    if size == 0 || size_u64 > dynamic::MAX_INTERP_BYTES {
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

fn halt() -> ! {
    loop {
        kernel_core::cpu::halt();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kernel_libs::cpio::{CpioBuilder, DEFAULT_FILE_MODE, DEFAULT_SYMLINK_MODE};

    fn parse_archive(bytes: &[u8]) -> CpioArchive<'_> {
        CpioArchive::parse(bytes).expect("synthetic cpio")
    }

    #[test]
    fn normalize_path_strips_leading_slashes() {
        assert_eq!(normalize_path("/bin/echo"), Some("bin/echo"));
        assert_eq!(normalize_path("bin/echo"), Some("bin/echo"));
        assert_eq!(normalize_path("///bin/echo"), Some("bin/echo"));
        assert_eq!(normalize_path("/"), None);
        assert_eq!(normalize_path(""), None);
    }

    #[test]
    fn execve_requires_an_active_syscall_frame() {
        assert_eq!(
            execve("/bin/echo", &[], &[]),
            Err(KernelError::InvalidArgument)
        );
    }

    #[test]
    fn symlink_targets_are_normalized_against_the_link_directory() {
        assert_eq!(
            resolve_symlink_target("bin/ls", "busybox").unwrap(),
            "bin/busybox"
        );
        assert_eq!(
            resolve_symlink_target("bin/ls", "/bin/busybox").unwrap(),
            "bin/busybox"
        );
        assert_eq!(
            resolve_symlink_target("bin/ls", "./busybox").unwrap(),
            "bin/busybox"
        );
        assert_eq!(
            resolve_symlink_target("bin/ls", "../bin/busybox").unwrap(),
            "bin/busybox"
        );
        // `..` clamps at the initramfs root instead of escaping it.
        assert_eq!(resolve_symlink_target("ls", "../../x").unwrap(), "x");
        assert_eq!(
            resolve_symlink_target("bin/ls", "../../../../bin/busybox").unwrap(),
            "bin/busybox"
        );
        assert_eq!(
            resolve_symlink_target("bin/ls", "").unwrap_err(),
            KernelError::NotFound
        );
        assert_eq!(
            resolve_symlink_target("bin/ls", "/").unwrap_err(),
            KernelError::NotFound
        );
        assert_eq!(
            resolve_symlink_target("bin/ls", "/a\0b").unwrap_err(),
            KernelError::NotFound
        );
    }

    #[test]
    fn resolve_executable_follows_links_and_rejects_special_entries() {
        let mut builder = CpioBuilder::new();
        builder
            .add_file("bin/busybox", DEFAULT_FILE_MODE, b"ELF")
            .expect("busybox");
        builder.add_symlink("bin/ls", "busybox").expect("ls link");
        builder
            .add_symlink("bin/sh", "/bin/busybox")
            .expect("sh link");
        builder.add_dir("bin/empty").expect("dir");
        builder
            .add_file("bin/fifo", 0o010644, b"")
            .expect("non-file");
        let bytes = builder.finish();
        let archive = parse_archive(&bytes);

        assert_eq!(resolve_executable(&archive, "bin/ls").unwrap(), b"ELF");
        assert_eq!(resolve_executable(&archive, "bin/sh").unwrap(), b"ELF");
        assert_eq!(
            resolve_executable(&archive, "bin/empty").unwrap_err(),
            KernelError::PermissionDenied
        );
        assert_eq!(
            resolve_executable(&archive, "bin/fifo").unwrap_err(),
            KernelError::Abi(Errno::ENOEXEC)
        );
        assert_eq!(
            resolve_executable(&archive, "bin/missing").unwrap_err(),
            KernelError::NotFound
        );
    }

    #[test]
    fn resolve_executable_limits_symlink_chains() {
        let mut builder = CpioBuilder::new();
        for index in 0..8 {
            builder
                .add_symlink(&format!("ok/{index}"), &format!("{}", index + 1))
                .expect("ok link");
        }
        builder
            .add_file("ok/8", DEFAULT_FILE_MODE, b"ELF")
            .expect("chain end");
        for index in 0..9 {
            builder
                .add_symlink(&format!("loop/{index}"), &format!("{}", index + 1))
                .expect("loop link");
        }
        builder
            .add_file("loop/9", DEFAULT_FILE_MODE, b"ELF")
            .expect("loop end");
        builder.add_symlink("cycle/a", "b").expect("cycle a");
        builder.add_symlink("cycle/b", "a").expect("cycle b");
        builder
            .add_file("bad", DEFAULT_SYMLINK_MODE, &[0xff])
            .expect("non-utf8 symlink");
        let bytes = builder.finish();
        let archive = parse_archive(&bytes);

        // Eight hops are allowed, nine are ELOOP.
        assert_eq!(resolve_executable(&archive, "ok/0").unwrap(), b"ELF");
        assert_eq!(
            resolve_executable(&archive, "loop/0").unwrap_err(),
            KernelError::Abi(Errno::ELOOP)
        );
        assert_eq!(
            resolve_executable(&archive, "cycle/a").unwrap_err(),
            KernelError::Abi(Errno::ELOOP)
        );
        assert_eq!(
            resolve_executable(&archive, "bad").unwrap_err(),
            KernelError::Abi(Errno::EINVAL)
        );
    }

    // Pure dynamic-loader layout tests. They exercise the decisions taken by
    // `crate::dynamic` before any frame is mapped, so they run on the host.

    use alloc::collections::BTreeMap;
    use alloc::vec;
    use kernel_core::arch::x86_64::syscall::USER_BASE;
    use kernel_core::user_space::USER_HIGH_BASE;
    use kernel_fs::path::MAX_PATH_LEN;
    use kernel_libs::elf::{
        EHDR_SIZE, EI_CLASS, EI_DATA, EI_VERSION, ELF_MAGIC, ELFCLASS64, ELFDATA2LSB, ET_DYN,
        ET_EXEC, EV_CURRENT, PF_R, PF_W, PF_X, PHDR_SIZE, PT_GNU_STACK, PT_INTERP, PT_LOAD,
    };

    use crate::dynamic::{self, AuxvValues};
    use crate::user::{
        USER_HIGH_INTERP_LIMIT, USER_HIGH_MAIN_BASE, USER_HIGH_MAIN_LIMIT, USER_HIGH_MMAP_FLOOR,
        USER_HIGH_STACK_BOTTOM, USER_HIGH_STACK_SIZE, USER_HIGH_STACK_TOP, USER_STACK_BOTTOM,
    };

    const AT_NULL: u64 = 0;
    const AT_PHDR: u64 = 3;
    const AT_PHENT: u64 = 4;
    const AT_PHNUM: u64 = 5;
    const AT_PAGESZ: u64 = 6;
    const AT_BASE: u64 = 7;
    const AT_ENTRY: u64 = 9;
    const AT_HWCAP: u64 = 16;
    const AT_CLKTCK: u64 = 17;
    const AT_SECURE: u64 = 23;
    const AT_RANDOM: u64 = 25;
    const AT_EXECFN: u64 = 31;
    const HWCAP_BASE: u64 = 0x0700_8011;

    fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn read_u64(bytes: &[u8], offset: usize) -> u64 {
        let mut raw = [0u8; 8];
        raw.copy_from_slice(&bytes[offset..offset + 8]);
        u64::from_le_bytes(raw)
    }

    struct Segment {
        kind: u32,
        flags: u32,
        offset: u64,
        vaddr: u64,
        filesz: u64,
        memsz: u64,
    }

    fn segment(kind: u32, flags: u32, offset: u64, vaddr: u64, size: u64) -> Segment {
        Segment {
            kind,
            flags,
            offset,
            vaddr,
            filesz: size,
            memsz: size,
        }
    }

    fn build_image(e_type: u16, entry: u64, segments: &[Segment], len: usize) -> Vec<u8> {
        let table_end = EHDR_SIZE + segments.len() * PHDR_SIZE;
        let mut bytes = vec![0u8; len.max(table_end)];

        bytes[..4].copy_from_slice(&ELF_MAGIC);
        bytes[EI_CLASS] = ELFCLASS64;
        bytes[EI_DATA] = ELFDATA2LSB;
        bytes[EI_VERSION] = EV_CURRENT as u8;
        put_u16(&mut bytes, 16, e_type);
        put_u16(&mut bytes, 18, 62);
        put_u32(&mut bytes, 20, EV_CURRENT);
        put_u64(&mut bytes, 24, entry);
        put_u64(&mut bytes, 32, EHDR_SIZE as u64);
        put_u16(&mut bytes, 52, EHDR_SIZE as u16);
        put_u16(&mut bytes, 54, PHDR_SIZE as u16);
        put_u16(&mut bytes, 56, segments.len() as u16);

        for (index, phase) in segments.iter().enumerate() {
            let at = EHDR_SIZE + index * PHDR_SIZE;
            put_u32(&mut bytes, at, phase.kind);
            put_u32(&mut bytes, at + 4, phase.flags);
            put_u64(&mut bytes, at + 8, phase.offset);
            put_u64(&mut bytes, at + 16, phase.vaddr);
            put_u64(&mut bytes, at + 24, phase.vaddr);
            put_u64(&mut bytes, at + 32, phase.filesz);
            put_u64(&mut bytes, at + 40, phase.memsz);
            put_u64(&mut bytes, at + 48, 0x1000);
        }
        bytes
    }

    fn image_with_interp(path: &[u8]) -> Vec<u8> {
        let path_offset = EHDR_SIZE + 2 * PHDR_SIZE;
        let mut bytes = build_image(
            ET_DYN,
            0,
            &[
                segment(PT_LOAD, PF_R | PF_X, 0, 0, 0x200),
                segment(PT_INTERP, PF_R, path_offset as u64, 0, path.len() as u64),
            ],
            path_offset + path.len(),
        );
        bytes[path_offset..path_offset + path.len()].copy_from_slice(path);
        bytes
    }

    fn auxv() -> AuxvValues {
        AuxvValues {
            phdr: 0x0040_0040,
            phnum: 4,
            base: USER_HIGH_BASE,
            entry: 0x0040_0100,
        }
    }

    #[test]
    fn et_dyn_is_biased_to_user_base() {
        let image = build_image(
            ET_DYN,
            0x2000,
            &[segment(PT_LOAD, PF_R | PF_X, 0, 0x2000, 0x100)],
            0x1000,
        );
        let header = Elf64Header::parse(&image).expect("header");
        let plan = dynamic::plan_main(&header, &image).expect("plan");

        assert_eq!(plan.bias, USER_BASE - 0x2000);
        assert_eq!(plan.entry, USER_BASE);
        assert_eq!(plan.brk, USER_BASE + 0x1000);
        assert_eq!(plan.phdr, USER_BASE + EHDR_SIZE as u64);
        assert_eq!(plan.phnum, 1);
        assert!(!plan.high);
        assert_eq!(dynamic::interpreter_path(&header, &image), Some(None));
    }

    #[test]
    fn et_dyn_prefers_the_low_window_when_it_fits() {
        let size = 2 * 1024 * 1024;
        let image = build_image(
            ET_DYN,
            0x1000,
            &[Segment {
                kind: PT_LOAD,
                flags: PF_R | PF_X,
                offset: 0,
                vaddr: 0,
                filesz: 0x1000,
                memsz: size,
            }],
            0x1000,
        );
        let header = Elf64Header::parse(&image).expect("header");
        let plan = dynamic::plan_main(&header, &image).expect("low plan");

        assert!(!plan.high);
        assert_eq!(plan.bias, USER_BASE);
        assert_eq!(plan.entry, USER_BASE + 0x1000);
        assert_eq!(plan.brk, USER_BASE + size);
        assert_eq!(plan.phdr, USER_BASE + EHDR_SIZE as u64);
    }

    #[test]
    fn large_et_dyn_is_biased_to_the_high_main_window() {
        // 6 MiB does not fit in the 4 MiB low window but fits the 16 MiB high
        // main window; the break must stay at USER_BASE for malloc/brk.
        let image = build_image(
            ET_DYN,
            0x2000,
            &[Segment {
                kind: PT_LOAD,
                flags: PF_R | PF_X,
                offset: 0,
                vaddr: 0,
                filesz: 0x1000,
                memsz: 6 * 1024 * 1024,
            }],
            0x1000,
        );
        let header = Elf64Header::parse(&image).expect("header");
        let plan = dynamic::plan_main(&header, &image).expect("high plan");

        assert!(plan.high);
        assert_eq!(plan.bias, USER_HIGH_MAIN_BASE);
        assert_eq!(plan.entry, USER_HIGH_MAIN_BASE + 0x2000);
        assert!(plan.entry >= USER_HIGH_MAIN_BASE);
        assert!(plan.entry < USER_HIGH_MAIN_LIMIT);
        assert_eq!(plan.brk, USER_BASE);
        assert_eq!(plan.phdr, USER_HIGH_MAIN_BASE + EHDR_SIZE as u64);
        assert_eq!(plan.phnum, 1);
        assert_eq!(USER_HIGH_MMAP_FLOOR - USER_HIGH_MAIN_BASE, 16 * 1024 * 1024);
        assert_eq!(USER_HIGH_MMAP_FLOOR, USER_HIGH_MAIN_LIMIT);
    }

    #[test]
    fn high_main_window_is_enforced() {
        let window = USER_HIGH_MAIN_LIMIT - USER_HIGH_MAIN_BASE;
        let fits = build_image(
            ET_DYN,
            0x1000,
            &[Segment {
                kind: PT_LOAD,
                flags: PF_R | PF_X,
                offset: 0,
                vaddr: 0,
                filesz: 0x1000,
                memsz: window,
            }],
            0x1000,
        );
        let header = Elf64Header::parse(&fits).expect("header");
        let plan = dynamic::plan_main(&header, &fits).expect("window edge");
        assert!(plan.high);
        assert_eq!(plan.brk, USER_BASE);

        let too_big = build_image(
            ET_DYN,
            0x1000,
            &[Segment {
                kind: PT_LOAD,
                flags: PF_R | PF_X,
                offset: 0,
                vaddr: 0,
                filesz: 0x1000,
                memsz: window + 0x1000,
            }],
            0x1000,
        );
        let header = Elf64Header::parse(&too_big).expect("header");
        assert!(dynamic::plan_main(&header, &too_big).is_none());
    }

    #[test]
    fn et_exec_bias_is_zero_and_the_window_is_enforced() {
        let image = build_image(
            ET_EXEC,
            USER_BASE,
            &[segment(PT_LOAD, PF_R | PF_X, 0, USER_BASE, 0x100)],
            0x1000,
        );
        let header = Elf64Header::parse(&image).expect("header");
        let plan = dynamic::plan_main(&header, &image).expect("plan");
        assert_eq!(plan.bias, 0);
        assert_eq!(plan.entry, USER_BASE);
        assert!(!plan.high);

        for start in [USER_BASE - 0x1000, USER_STACK_BOTTOM] {
            let image = build_image(
                ET_EXEC,
                start,
                &[segment(PT_LOAD, PF_R | PF_X, 0, start, 0x100)],
                0x1000,
            );
            let header = Elf64Header::parse(&image).expect("header");
            assert!(dynamic::plan_main(&header, &image).is_none());
        }
    }

    #[test]
    fn interpreter_path_is_absolute_nul_terminated_and_bounded() {
        let valid = b"/lib64/ld-linux-x86-64.so.2\0";
        let image = image_with_interp(valid);
        let header = Elf64Header::parse(&image).expect("header");
        assert_eq!(
            dynamic::interpreter_path(&header, &image),
            Some(Some(String::from("/lib64/ld-linux-x86-64.so.2")))
        );

        let mut interior = valid.to_vec();
        interior[3] = 0;
        let image = image_with_interp(&interior);
        let header = Elf64Header::parse(&image).expect("header");
        assert_eq!(dynamic::interpreter_path(&header, &image), None);

        let image = image_with_interp(&valid[..valid.len() - 1]);
        let header = Elf64Header::parse(&image).expect("header");
        assert_eq!(dynamic::interpreter_path(&header, &image), None);

        let mut too_long = vec![b'a'; MAX_PATH_LEN + 1];
        too_long[0] = b'/';
        too_long.push(0);
        let image = image_with_interp(&too_long);
        let header = Elf64Header::parse(&image).expect("header");
        assert_eq!(dynamic::interpreter_path(&header, &image), None);
    }

    #[test]
    fn at_phdr_requires_a_readable_covering_segment_and_wx_is_rejected() {
        let execute_only = build_image(
            ET_EXEC,
            USER_BASE,
            &[segment(PT_LOAD, PF_X, 0, USER_BASE, 0x200)],
            0x1000,
        );
        let header = Elf64Header::parse(&execute_only).expect("header");
        assert!(dynamic::plan_main(&header, &execute_only).is_none());

        let rwx = build_image(
            ET_EXEC,
            USER_BASE,
            &[segment(PT_LOAD, PF_R | PF_W | PF_X, 0, USER_BASE, 0x100)],
            0x1000,
        );
        let header = Elf64Header::parse(&rwx).expect("header");
        assert!(dynamic::plan_main(&header, &rwx).is_none());

        let executable_stack = build_image(
            ET_EXEC,
            USER_BASE,
            &[
                segment(PT_LOAD, PF_R | PF_X, 0, USER_BASE, 0x100),
                segment(PT_GNU_STACK, PF_R | PF_W | PF_X, 0, 0, 0),
            ],
            0x1000,
        );
        let header = Elf64Header::parse(&executable_stack).expect("header");
        assert!(dynamic::plan_main(&header, &executable_stack).is_none());
    }

    #[test]
    fn interpreter_plan_enforces_type_floor_and_no_nested_interp() {
        let image = build_image(
            ET_DYN,
            0,
            &[segment(PT_LOAD, PF_R | PF_X, 0, 0, 0x1000)],
            0x1000,
        );
        let header = Elf64Header::parse(&image).expect("header");
        let plan = dynamic::plan_interp(&header, &image).expect("plan");
        assert_eq!(plan.bias, USER_HIGH_BASE);
        assert_eq!(plan.entry, USER_HIGH_BASE);
        assert_eq!(
            dynamic::MAX_INTERP_BYTES,
            USER_HIGH_INTERP_LIMIT - USER_HIGH_BASE
        );

        let too_big = build_image(
            ET_DYN,
            0,
            &[Segment {
                kind: PT_LOAD,
                flags: PF_R | PF_X,
                offset: 0,
                vaddr: 0,
                filesz: 0x100,
                memsz: dynamic::MAX_INTERP_BYTES + 1,
            }],
            0x1000,
        );
        let header = Elf64Header::parse(&too_big).expect("header");
        assert!(dynamic::plan_interp(&header, &too_big).is_none());

        let exec = build_image(
            ET_EXEC,
            0,
            &[segment(PT_LOAD, PF_R | PF_X, 0, 0, 0x1000)],
            0x1000,
        );
        let header = Elf64Header::parse(&exec).expect("header");
        assert!(dynamic::plan_interp(&header, &exec).is_none());

        let path_offset = EHDR_SIZE + 2 * PHDR_SIZE;
        let mut nested = build_image(
            ET_DYN,
            0,
            &[
                segment(PT_LOAD, PF_R | PF_X, 0, 0, 0x200),
                segment(PT_INTERP, PF_R, path_offset as u64, 0, 3),
            ],
            0x1000,
        );
        nested[path_offset..path_offset + 3].copy_from_slice(b"/x\0");
        let header = Elf64Header::parse(&nested).expect("header");
        assert!(dynamic::plan_interp(&header, &nested).is_none());
    }

    #[test]
    fn dynamic_stack_is_aligned_and_carries_the_full_auxv() {
        let argv = [String::from("hello-dyn"), String::from("argument")];
        let envp = [String::from("PATH=/bin"), String::from("X=1")];
        let execfn = "/usr/bin/hello-dyn";
        let random = [0x5au8; 16];
        let stack = dynamic::build_stack(&argv, &envp, execfn, &auxv(), &random).expect("stack");

        assert!(stack.start.is_multiple_of(16));
        assert_eq!(stack.start + stack.bytes.len() as u64, USER_HIGH_STACK_TOP);
        assert!(stack.start >= USER_HIGH_STACK_BOTTOM);

        let bytes = &stack.bytes;
        let read_string = |pointer: u64| {
            let offset = (pointer - stack.start) as usize;
            let nul = offset
                + bytes[offset..]
                    .iter()
                    .position(|byte| *byte == 0)
                    .expect("NUL");
            &bytes[offset..nul]
        };

        assert_eq!(read_u64(bytes, 0), 2);
        let mut cursor = 8;
        for expected in &argv {
            assert_eq!(read_string(read_u64(bytes, cursor)), expected.as_bytes());
            cursor += 8;
        }
        assert_eq!(read_u64(bytes, cursor), 0);
        cursor += 8;
        for expected in &envp {
            assert_eq!(read_string(read_u64(bytes, cursor)), expected.as_bytes());
            cursor += 8;
        }
        assert_eq!(read_u64(bytes, cursor), 0);
        cursor += 8;

        let mut seen = BTreeMap::new();
        while cursor < bytes.len() {
            let key = read_u64(bytes, cursor);
            let value = read_u64(bytes, cursor + 8);
            cursor += 16;
            if key == AT_NULL {
                break;
            }
            seen.insert(key, value);
        }
        assert_eq!(seen.get(&AT_PHDR), Some(&0x0040_0040));
        assert_eq!(seen.get(&AT_PHENT), Some(&(PHDR_SIZE as u64)));
        assert_eq!(seen.get(&AT_PHNUM), Some(&4));
        assert_eq!(seen.get(&AT_PAGESZ), Some(&4096));
        assert_eq!(seen.get(&AT_BASE), Some(&USER_HIGH_BASE));
        assert_eq!(seen.get(&AT_ENTRY), Some(&0x0040_0100));
        assert_eq!(seen.get(&AT_HWCAP), Some(&HWCAP_BASE));
        assert_eq!(seen.get(&AT_CLKTCK), Some(&100));
        assert_eq!(seen.get(&AT_SECURE), Some(&0));

        let random_pointer = *seen.get(&AT_RANDOM).expect("AT_RANDOM");
        let random_offset = (random_pointer - stack.start) as usize;
        assert_eq!(&bytes[random_offset..random_offset + 16], &random);
        let execfn_pointer = *seen.get(&AT_EXECFN).expect("AT_EXECFN");
        assert_eq!(read_string(execfn_pointer), execfn.as_bytes());
    }

    #[test]
    fn dynamic_stack_rejects_more_than_eight_mebibytes() {
        let too_big = [String::from("x").repeat(USER_HIGH_STACK_SIZE as usize)];
        assert!(dynamic::stack_size(&too_big, &[], "/bin/big").is_none());
        assert!(dynamic::build_stack(&too_big, &[], "/bin/big", &auxv(), &[0u8; 16]).is_none());
    }
}
