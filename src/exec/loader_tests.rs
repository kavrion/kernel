//! Host tests for loader planning, ELF layout and the dynamic/static-PIE stack.

use super::test_support::{RX_OFFSET, Segment, build_image, read_u64, segment, static_pie_image};
use super::*;
use crate::dynamic::{self, AuxvValues};
use crate::user::{
    USER_HIGH_INTERP_LIMIT, USER_HIGH_MAIN_BASE, USER_HIGH_MAIN_LIMIT, USER_HIGH_MMAP_FLOOR,
    USER_HIGH_STACK_BOTTOM, USER_HIGH_STACK_SIZE, USER_HIGH_STACK_TOP, USER_STACK_BOTTOM,
};
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use kernel_core::arch::x86_64::syscall::USER_BASE;
use kernel_core::user_space::USER_HIGH_BASE;
use kernel_fs::path::MAX_PATH_LEN;
use kernel_libs::elf::{
    EHDR_SIZE, ET_DYN, ET_EXEC, PF_R, PF_W, PF_X, PHDR_SIZE, PT_GNU_STACK, PT_INTERP, PT_LOAD,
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

fn image_with_interp(path: &[u8]) -> Vec<u8> {
    let path_offset = EHDR_SIZE + 2 * PHDR_SIZE;
    let mut bytes = build_image(
        ET_DYN,
        0,
        &[
            segment(PT_LOAD, PF_R | PF_X, 0, 0, 0x200),
            segment(PT_INTERP, PF_R, path_offset as u64, 0, path.len() as u64),
        ],
        0x1000.max(path_offset + path.len()),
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

/// Parse only the auxv pairs out of a built high stack.
fn parsed_auxv(stack: &dynamic::HighStack) -> BTreeMap<u64, u64> {
    let bytes = &stack.bytes;
    let argc = usize::try_from(read_u64(bytes, 0)).expect("argc");
    let mut cursor = 8 + (argc + 1) * 8;
    loop {
        let pointer = read_u64(bytes, cursor);
        cursor += 8;
        if pointer == 0 {
            break;
        }
    }
    let mut seen = BTreeMap::new();
    while cursor + 16 <= bytes.len() {
        let key = read_u64(bytes, cursor);
        let value = read_u64(bytes, cursor + 8);
        cursor += 16;
        if key == AT_NULL {
            break;
        }
        seen.insert(key, value);
    }
    seen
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
    // 6 MiB does not fit in the 4 MiB PIE low window but fits the 256 MiB high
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
    assert_eq!(
        USER_HIGH_MMAP_FLOOR - USER_HIGH_MAIN_BASE,
        256 * 1024 * 1024
    );
    assert_eq!(USER_HIGH_MMAP_FLOOR, USER_HIGH_MAIN_LIMIT);
}

#[test]
fn large_fixed_exec_fits_the_extended_low_window() {
    // GCC's cc1 is a ~54 MiB fixed-address ET_EXEC with PT_INTERP; it must be
    // planned at its linked low addresses instead of being rejected as ENOEXEC.
    const IMAGE_BYTES: u64 = 54 * 1024 * 1024;
    let image = build_image(
        ET_EXEC,
        USER_BASE + 0x1000,
        &[Segment {
            kind: PT_LOAD,
            flags: PF_R | PF_X,
            offset: 0,
            vaddr: USER_BASE,
            filesz: 0x1000,
            memsz: IMAGE_BYTES,
        }],
        0x1000,
    );
    let header = Elf64Header::parse(&image).expect("header");
    let plan = dynamic::plan_main(&header, &image).expect("large ET_EXEC plan");

    assert!(!plan.high);
    assert_eq!(plan.bias, 0);
    assert_eq!(plan.entry, USER_BASE + 0x1000);
    assert_eq!(
        plan.brk,
        crate::user::page_align_up(USER_BASE + IMAGE_BYTES).expect("aligned break")
    );
    assert!(plan.brk <= USER_STACK_BOTTOM);
}

#[test]
fn large_et_dyn_bss_fits_the_high_main_window() {
    const BSS_BYTES: u64 = 64 * 1024 * 1024 + 0x1000;
    let image = build_image(
        ET_DYN,
        0x1000,
        &[Segment {
            kind: PT_LOAD,
            flags: PF_R | PF_W,
            offset: 0,
            vaddr: 0,
            filesz: 0x1000,
            memsz: BSS_BYTES,
        }],
        0x1000,
    );
    let header = Elf64Header::parse(&image).expect("header");
    let plan = dynamic::plan_main(&header, &image).expect("64 MiB PIE plan");

    assert!(plan.high);
    assert_eq!(plan.bias, USER_HIGH_MAIN_BASE);
    assert_eq!(plan.entry, USER_HIGH_MAIN_BASE + 0x1000);
    assert_eq!(plan.brk, USER_BASE);
    assert!(plan.bias + BSS_BYTES <= USER_HIGH_MAIN_LIMIT);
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
    assert!(dynamic::build_stack(&too_big, &[], "/bin/big", &auxv(), &[0u8; 16]).is_err());
}

// Static PIE (`ET_DYN` without `PT_INTERP`) support.

#[test]
fn bias_loader_selection_covers_static_exec_dynamic_and_static_pie() {
    let exec = build_image(
        ET_EXEC,
        USER_BASE,
        &[segment(PT_LOAD, PF_R | PF_X, 0, USER_BASE, 0x100)],
        0x1000,
    );
    let exec_header = Elf64Header::parse(&exec).expect("header");
    assert!(!needs_bias_loader(&exec_header, false));
    assert!(needs_bias_loader(&exec_header, true));

    let pie = static_pie_image();
    let pie_header = Elf64Header::parse(&pie).expect("header");
    assert_eq!(dynamic::interpreter_path(&pie_header, &pie), Some(None));
    assert!(needs_bias_loader(&pie_header, false));
}

#[test]
fn static_pie_plan_uses_bias_entry_and_main_phdr() {
    let image = static_pie_image();
    let header = Elf64Header::parse(&image).expect("header");
    assert_eq!(dynamic::interpreter_path(&header, &image), Some(None));
    let plan = dynamic::plan_main(&header, &image).expect("static pie plan");

    assert_eq!(plan.bias, USER_BASE);
    assert_eq!(plan.entry, USER_BASE + RX_OFFSET as u64);
    assert_eq!(plan.brk, USER_BASE + 0x5000);
    assert_eq!(plan.phdr, USER_BASE + EHDR_SIZE as u64);
    assert_eq!(plan.phnum, 6);
    assert!(!plan.high);

    let values = auxv_for(&plan, None);
    assert_eq!(values.phdr, plan.phdr);
    assert_eq!(values.phnum, 6);
    assert_eq!(values.base, 0);
    assert_eq!(values.entry, plan.entry);
}

#[test]
fn static_pie_stack_carries_self_relocation_auxv() {
    let image = static_pie_image();
    let header = Elf64Header::parse(&image).expect("header");
    let plan = dynamic::plan_main(&header, &image).expect("static pie plan");
    let values = auxv_for(&plan, None);
    let argv = [String::from("ldconfig")];
    let envp = [String::from("PATH=/usr/bin")];
    let execfn = "/usr/bin/ldconfig";
    let random = [0x5au8; 16];
    let stack = dynamic::build_stack(&argv, &envp, execfn, &values, &random).expect("stack");

    assert!(stack.start.is_multiple_of(16));
    assert_eq!(stack.start + stack.bytes.len() as u64, USER_HIGH_STACK_TOP);
    assert!(stack.start >= USER_HIGH_STACK_BOTTOM);

    let seen = parsed_auxv(&stack);
    assert_eq!(seen.get(&AT_PHDR), Some(&plan.phdr));
    assert_eq!(seen.get(&AT_PHENT), Some(&(PHDR_SIZE as u64)));
    assert_eq!(seen.get(&AT_PHNUM), Some(&plan.phnum));
    assert_eq!(seen.get(&AT_PAGESZ), Some(&4096));
    assert_eq!(seen.get(&AT_BASE), Some(&0));
    assert_eq!(seen.get(&AT_ENTRY), Some(&plan.entry));
    assert_eq!(seen.get(&AT_HWCAP), Some(&HWCAP_BASE));
    assert_eq!(seen.get(&AT_CLKTCK), Some(&100));
    assert_eq!(seen.get(&AT_SECURE), Some(&0));

    let stack_end = stack.start + stack.bytes.len() as u64;
    let random_pointer = *seen.get(&AT_RANDOM).expect("AT_RANDOM");
    assert!((stack.start..stack_end).contains(&random_pointer));
    let offset = (random_pointer - stack.start) as usize;
    assert_eq!(&stack.bytes[offset..offset + 16], &random);

    let execfn_pointer = *seen.get(&AT_EXECFN).expect("AT_EXECFN");
    assert!((stack.start..stack_end).contains(&execfn_pointer));
    let offset = (execfn_pointer - stack.start) as usize;
    let nul = offset
        + stack.bytes[offset..]
            .iter()
            .position(|byte| *byte == 0)
            .expect("NUL");
    assert_eq!(&stack.bytes[offset..nul], execfn.as_bytes());
}

#[test]
fn large_static_pie_uses_high_window_with_zero_base() {
    let image = build_image(
        ET_DYN,
        0x1000,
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
    assert_eq!(dynamic::interpreter_path(&header, &image), Some(None));
    let plan = dynamic::plan_main(&header, &image).expect("high static pie plan");

    assert!(plan.high);
    assert_eq!(plan.bias, USER_HIGH_MAIN_BASE);
    assert_eq!(plan.entry, USER_HIGH_MAIN_BASE + 0x1000);
    assert_eq!(plan.brk, USER_BASE);
    let values = auxv_for(&plan, None);
    assert_eq!(values.base, 0);
    assert_eq!(values.entry, plan.entry);
    assert_eq!(values.phdr, plan.phdr);
}

#[test]
fn dynamic_main_auxv_keeps_interpreter_base() {
    let path = b"/lib64/ld-linux-x86-64.so.2\0";
    let image = image_with_interp(path);
    let header = Elf64Header::parse(&image).expect("header");
    let plan = dynamic::plan_main(&header, &image).expect("dynamic main plan");
    let interp = InterpPlan {
        bias: USER_HIGH_BASE,
        entry: USER_HIGH_BASE,
    };
    let values = auxv_for(&plan, Some(&interp));
    assert_eq!(values.base, USER_HIGH_BASE);
    assert_eq!(values.phdr, plan.phdr);
    assert_eq!(values.entry, plan.entry);
    assert_eq!(values.phnum, plan.phnum);
}
