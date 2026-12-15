//! Shared synthetic ELF builders for the `exec` host tests.

use alloc::vec;
use alloc::vec::Vec;

use kernel_libs::elf::{
    EHDR_SIZE, EI_CLASS, EI_DATA, EI_VERSION, ELF_MAGIC, ELFCLASS64, ELFDATA2LSB, ET_DYN,
    EV_CURRENT, PF_R, PF_W, PF_X, PHDR_SIZE, PT_GNU_STACK, PT_LOAD,
};

/// `PT_GNU_RELRO` is not part of the minimal parser constants but appears in
/// real glibc static-PIE fixtures such as `/usr/bin/ldconfig`.
const PT_GNU_RELRO: u32 = 0x6474_e552;

/// First file-backed byte pattern of the synthetic static-PIE RX segment.
pub(crate) const RX_OFFSET: usize = 0x1000;
/// 16-byte marker copied into the synthetic RX segment.
pub(crate) const RX_MARKER: [u8; 16] = *b"static-pie-rx!!!";
/// File offset of the synthetic static-PIE RW segment.
pub(crate) const RW_OFFSET: usize = 0x2f20;
/// Virtual address of the synthetic static-PIE RW segment (`vaddr - offset`
/// is one page, like the real `/usr/bin/ldconfig` fixture).
pub(crate) const RW_VADDR: usize = 0x3f20;
/// Offset inside the mapped RW page where the segment data starts.
pub(crate) const RW_PAGE_OFFSET: usize = 0xf20;
/// 16-byte marker copied into the synthetic RW segment.
pub(crate) const RW_MARKER: [u8; 16] = *b"static-pie-rw!!!";

pub(crate) fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

pub(crate) fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

pub(crate) fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

pub(crate) fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&bytes[offset..offset + 8]);
    u64::from_le_bytes(raw)
}

pub(crate) struct Segment {
    pub kind: u32,
    pub flags: u32,
    pub offset: u64,
    pub vaddr: u64,
    pub filesz: u64,
    pub memsz: u64,
}

pub(crate) fn segment(kind: u32, flags: u32, offset: u64, vaddr: u64, size: u64) -> Segment {
    Segment {
        kind,
        flags,
        offset,
        vaddr,
        filesz: size,
        memsz: size,
    }
}

pub(crate) fn build_image(e_type: u16, entry: u64, segments: &[Segment], len: usize) -> Vec<u8> {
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

/// Build a synthetic `ET_DYN` static PIE without `PT_INTERP`.
///
/// It mirrors the layout class of `/usr/bin/ldconfig`: a readable first
/// `PT_LOAD` covering the ELF header and program-header table, separate RX and
/// RO load segments, an RW load with a `.bss` tail, `PT_GNU_RELRO` over the
/// start of the writable segment and a non-executable `PT_GNU_STACK`. The
/// entry point is the start of the RX segment at `0x1000`.
pub(crate) fn static_pie_image() -> Vec<u8> {
    let mut bytes = build_image(
        ET_DYN,
        RX_OFFSET as u64,
        &[
            segment(PT_LOAD, PF_R, 0, 0, 0x400),
            segment(
                PT_LOAD,
                PF_R | PF_X,
                RX_OFFSET as u64,
                RX_OFFSET as u64,
                0x200,
            ),
            segment(PT_LOAD, PF_R, 0x2000, 0x2000, 0x100),
            Segment {
                kind: PT_LOAD,
                flags: PF_R | PF_W,
                offset: RW_OFFSET as u64,
                vaddr: RW_VADDR as u64,
                filesz: 0x100,
                memsz: 0x300,
            },
            segment(PT_GNU_RELRO, PF_R, RW_OFFSET as u64, RW_VADDR as u64, 0x80),
            segment(PT_GNU_STACK, PF_R | PF_W, 0, 0, 0),
        ],
        0x4000,
    );
    bytes[RX_OFFSET..RX_OFFSET + RX_MARKER.len()].copy_from_slice(&RX_MARKER);
    bytes[RW_OFFSET..RW_OFFSET + RW_MARKER.len()].copy_from_slice(&RW_MARKER);
    bytes
}
