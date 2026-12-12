//! Early ACPI inventory and MADT discovery.
//!
//! [`probe`] is the single entry point used by [`crate::init::kernel_main`].
//! It reads the RSDP from the identity-mapped ACPI window and walks the
//! XSDT/RSDT with the historical manual loop, which supplies the local APIC
//! base and the enabled processors for [`crate::smp::park`], and then with
//! [`kernel_drivers::acpi::AcpiTables`], which owns the FACP/DSDT/SSDT
//! inventory and the DMAR (VT-d) view.
//!
//! Limits: only the address and validated length of FACP, DSDT and SSDT are
//! retained; their payloads are AML and this kernel has no AML interpreter.
//! The DMAR parser exposes DRHD/RMRR/ATSR structures, but the IOMMU is not
//! programmed: there are no context tables, second-level page tables, fault
//! queues, IOTLB invalidation, interrupt remapping or device passthrough.
//! Every parse failure is logged as `kernel: acpi error ...` /
//! `kernel: iommu error ...` and boot continues.

use kernel_core::KernelError;
use kernel_core::console::Console;
use kernel_drivers::acpi::{
    self as driver, AcpiTables, Fadt, Madt, MadtEntry, Mcfg, Rsdp, TableHeader,
};

use crate::console::KernelConsole;
use crate::smp::AcpiInfo;

/// Upper bound applied to any ACPI table image read through [`read_table`].
const MAX_ACPI_TABLE: usize = driver::MAX_ACPI_TABLE_SIZE;

/// Discover the platform ACPI tables and return the MADT information needed by
/// the timer and AP parking.
///
/// A missing RSDP, a malformed root table or a bad table leaves the result as
/// `None`; the caller keeps the documented UP/no-timer fallback. The inventory
/// and DMAR lines are emitted independently so a bad DMAR never hides the MADT.
pub(crate) fn probe(rsdp_addr: u64) -> Option<AcpiInfo> {
    let console = &crate::console::EARLY_CONSOLE;
    let Some((rsdp_bytes, rsdp)) = read_rsdp(rsdp_addr, console) else {
        console.write_str("kernel: iommu dmar none\n");
        return None;
    };

    console.write_str("kernel: acpi rsdp=");
    console.write_hex(rsdp_addr);
    console.write_str("\n");

    let (info, dmar_seen) = scan_tables(&rsdp, console);
    inventory(rsdp_bytes, dmar_seen, console);
    info
}

/// Read and validate the RSDP image at `rsdp_addr`.
fn read_rsdp(rsdp_addr: u64, console: &KernelConsole) -> Option<(&'static [u8], Rsdp)> {
    // SAFETY: the RSDP address comes from the UEFI configuration table and the
    // first 20 bytes are the ACPI 1.0 structure.
    let Some(first) = (unsafe { phys_slice(rsdp_addr, driver::RSDP_V1_SIZE) }) else {
        console.write_str("kernel: acpi invalid\n");
        return None;
    };
    let length = if first[15] >= 2 {
        driver::RSDP_V2_SIZE
    } else {
        driver::RSDP_V1_SIZE
    };
    // SAFETY: same firmware-owned ACPI region; `length` is 20 or 36.
    let Some(bytes) = (unsafe { phys_slice(rsdp_addr, length) }) else {
        console.write_str("kernel: acpi invalid\n");
        return None;
    };
    let Ok(rsdp) = Rsdp::parse(bytes) else {
        console.write_str("kernel: acpi rsdp error\n");
        return None;
    };
    Some((bytes, rsdp))
}

/// Walk the XSDT/RSDT exactly as the pre-inventory boot path did.
///
/// MADT, MCFG and FACP keep their historical log lines and semantics so the
/// timer, SMP parking and boot-smoke contract do not change. `dmar_seen`
/// reports whether a DMAR entry was present without parsing it; the inventory
/// pass below owns the actual [`kernel_drivers::acpi::Dmar`] parse.
fn scan_tables(rsdp: &Rsdp, console: &KernelConsole) -> (Option<AcpiInfo>, bool) {
    let (root_addr, entry_size) = match (rsdp.xsdt_address, rsdp.rsdt_address) {
        (Some(xsdt), _) => (xsdt, 8),
        (None, Some(rsdt)) => (rsdt as u64, 4),
        _ => {
            console.write_str("kernel: acpi no root table\n");
            return (None, false);
        }
    };

    let Some((root, header)) = read_table(root_addr) else {
        console.write_str("kernel: acpi root error\n");
        return (None, false);
    };
    if !header.has_signature(&driver::XSDT_SIGNATURE)
        && !header.has_signature(&driver::RSDT_SIGNATURE)
    {
        console.write_str("kernel: acpi root signature\n");
        return (None, false);
    }

    let Some(entries_len) = (header.length as usize).checked_sub(driver::TABLE_HEADER_SIZE) else {
        console.write_str("kernel: acpi root error\n");
        return (None, false);
    };
    let Some(entries) =
        root.get(driver::TABLE_HEADER_SIZE..driver::TABLE_HEADER_SIZE + entries_len)
    else {
        console.write_str("kernel: acpi root error\n");
        return (None, false);
    };

    let mut acpi_info = None;
    let mut dmar_seen = false;
    for chunk in entries.chunks_exact(entry_size) {
        let table_addr = if entry_size == 8 {
            u64::from_le_bytes([
                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
            ])
        } else {
            u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) as u64
        };
        let Some((table, table_header)) = read_table(table_addr) else {
            continue;
        };
        match &table_header.signature {
            b"APIC" => match Madt::parse(table) {
                Ok(madt) => {
                    let mut info = AcpiInfo::new(madt.local_apic_address());
                    let mut entries = 0usize;
                    for entry in madt.entries() {
                        entries += 1;
                        match entry {
                            MadtEntry::LocalApic { apic_id, flags, .. } if flags & 1 != 0 => {
                                info.push(u32::from(apic_id));
                            }
                            MadtEntry::X2Apic { apic_id, flags, .. } if flags & 1 != 0 => {
                                info.push(apic_id);
                            }
                            _ => {}
                        }
                    }
                    console.write_str("kernel: acpi madt cpus=");
                    console.write_u64(info.count as u64);
                    console.write_str(" entries=");
                    console.write_u64(entries as u64);
                    console.write_str("\n");
                    acpi_info = Some(info);
                }
                Err(_) => console.write_str("kernel: acpi madt error\n"),
            },
            b"MCFG" => match Mcfg::parse(table) {
                Ok(mcfg) => {
                    console.write_str("kernel: acpi mcfg entries=");
                    console.write_u64(mcfg.entry_count() as u64);
                    console.write_str("\n");
                }
                Err(_) => console.write_str("kernel: acpi mcfg error\n"),
            },
            b"FACP" => match Fadt::parse(table) {
                Ok(_) => console.write_str("kernel: acpi fadt ok\n"),
                Err(_) => console.write_str("kernel: acpi fadt error\n"),
            },
            b"DMAR" => dmar_seen = true,
            _ => {}
        }
    }
    (acpi_info, dmar_seen)
}

/// Run the shared [`AcpiTables`] discovery and log the inventory/DMAR lines.
///
/// The reader closure reuses [`read_table`], so the kernel validates exactly
/// the same table images (length bound and checksum) for discovery that it
/// uses for the MADT scan.
fn inventory(rsdp_bytes: &'static [u8], dmar_seen: bool, console: &KernelConsole) {
    match AcpiTables::parse(rsdp_bytes, |address| {
        read_table(address).map(|(table, _)| table)
    }) {
        Ok(tables) => {
            console.write_str("kernel: acpi tables=");
            console.write_u64(tables.table_count() as u64);
            console.write_str(" dsdt=");
            console.write_str(if tables.dsdt.is_some() { "yes" } else { "no" });
            console.write_str(" ssdt=");
            console.write_u64(tables.ssdt.len() as u64);
            console.write_str("\n");
            match tables.dmar {
                Some(dmar) => {
                    console.write_str("kernel: iommu dmar units=");
                    console.write_u64(dmar.drhd_count() as u64);
                    console.write_str("\n");
                }
                None => console.write_str("kernel: iommu dmar none\n"),
            }
        }
        Err(error) => {
            console.write_str("kernel: acpi error tables ");
            console.write_str(error_tag(error));
            console.write_str("\n");
            if dmar_seen {
                console.write_str("kernel: iommu error dmar\n");
            } else {
                console.write_str("kernel: iommu dmar none\n");
            }
        }
    }
}

/// Stable short tag for a discovery failure; the serial line stays one token.
const fn error_tag(error: KernelError) -> &'static str {
    match error {
        KernelError::NoMemory => "no-memory",
        KernelError::InvalidArgument => "invalid",
        KernelError::NotSupported => "unsupported",
        KernelError::Fault => "fault",
        KernelError::Busy => "busy",
        KernelError::Io => "io",
        KernelError::Corrupted => "corrupted",
        KernelError::PermissionDenied => "denied",
        KernelError::NotFound => "not-found",
        KernelError::AlreadyExists => "exists",
        KernelError::WouldBlock => "would-block",
        KernelError::Interrupted => "interrupted",
        KernelError::Timeout => "timeout",
        KernelError::Abi(_) => "abi",
    }
}

/// Read and checksum-validate the ACPI table at `addr`.
fn read_table(addr: u64) -> Option<(&'static [u8], TableHeader)> {
    // SAFETY: ACPI table addresses are firmware-reserved and identity-mapped.
    let header_bytes = unsafe { phys_slice(addr, driver::TABLE_HEADER_SIZE) }?;
    let header = TableHeader::decode(header_bytes).ok()?;
    let length = header.length as usize;
    if !(driver::TABLE_HEADER_SIZE..=MAX_ACPI_TABLE).contains(&length) {
        return None;
    }
    // SAFETY: same firmware-owned table; the length was read from its header
    // and bounded by MAX_ACPI_TABLE.
    let table = unsafe { phys_slice(addr, length) }?;
    if !driver::checksum_ok(table) {
        return None;
    }
    Some((table, header))
}

/// Borrow a firmware-owned, identity-mapped physical range.
///
/// # Safety
/// `addr..addr+len` must be firmware-reserved, identity-mapped memory that
/// stays valid for the whole kernel lifetime.
pub(crate) unsafe fn phys_slice(addr: u64, len: usize) -> Option<&'static [u8]> {
    if addr == 0 || len == 0 || addr > u64::MAX - len as u64 {
        return None;
    }
    Some(unsafe { core::slice::from_raw_parts(addr as *const u8, len) })
}
