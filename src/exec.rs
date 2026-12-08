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

use kernel_abi::Errno;
use kernel_core::arch::x86_64::syscall::{current_frame, reset_frame_for_exec};
use kernel_core::paging::{IdentityPageMemory, PageTableBuilder};
use kernel_core::{KernelError, KernelResult};
use kernel_libs::cpio::CpioArchive;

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

    // Report an oversized argv/envp before cloning the address space.
    match user::initial_stack_size(argv, envp) {
        Some(size) if size <= user::USER_STACK_SIZE => {}
        _ => return Err(KernelError::Abi(Errno::E2BIG)),
    }

    let new_root = crate::init::clone_address_space(old_root)?;

    let loaded = match crate::init::with_frames(|frames| -> KernelResult<Option<LoadedUser>> {
        let mut frames = frames;
        kernel_core::user_space::clear_user_space(&mut IdentityPageMemory, &mut frames, new_root)?;
        let mut builder = PageTableBuilder::with_root(IdentityPageMemory, frames, new_root)?;
        Ok(user::load_elf(&mut builder, data, argv, envp))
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
}
