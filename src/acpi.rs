//! Early ACPI inventory and MADT discovery.
//!
//! [`probe`] is the single entry point used by [`crate::init::kernel_main`].
//! It reads the RSDP from the identity-mapped ACPI window and walks the
//! XSDT/RSDT with the historical manual loop, which supplies the local APIC
//! base and the enabled processors for [`crate::smp::park`], and then with
//! [`kernel_drivers::acpi::AcpiTables`], which owns the FACP/DSDT/SSDT
//! inventory and the DMAR (VT-d) view.
//!
//! The DSDT/SSDT payloads are scanned with the minimal AML namespace in
//! `kernel-drivers` to obtain `\_S5` and other named objects. The DMAR parser
//! exposes the DRHD register bases used by [`crate::iommu`]; every parse
//! failure is logged as `kernel: acpi error ...` / `kernel: iommu error ...`
//! and boot continues.

use kernel_core::arch::x86_64::port::{outb, outw};
use kernel_core::console::Console;
use kernel_core::mem::PhysAddr;
use kernel_core::mmio::MmioRegion;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_drivers::acpi::aml::AmlMachine;
use kernel_drivers::acpi::{
    self as driver, AcpiTables, DmarUnit, Fadt, GenericAddress, Madt, MadtEntry, Mcfg, McfgEntry,
    Rsdp, TableHeader, Tpm2,
};
use kernel_drivers::pci::{EcamConfig, EcamRegion, LegacyPciConfig, PciAddress, PciConfig};

use crate::mmio_mapper::ActivePageTablesMapper;

use crate::console::KernelConsole;
use crate::smp::AcpiInfo;

/// Maximum DRHD units retained for IOMMU programming.
pub(crate) const MAX_DMAR_UNITS: usize = 4;
/// Maximum SSDTs scanned by the AML namespace builder.
const MAX_AML_SSDT: usize = 8;
/// Maximum MCFG allocation entries retained for ECAM bring-up.
const MAX_MCFG_ENTRIES: usize = 4;
/// Maximum number of consecutive buses mapped from one ECAM region.
///
/// The kernel MMIO virtual window is 64 MiB; mapping 16 buses (16 MiB) leaves
/// room for BAR windows while covering the buses firmware usually populates.
const MAX_ECAM_BUSES: u8 = 16;

/// Platform data extracted from the ACPI tables during [`probe`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct PlatformInfo {
    pub dmar_bases: [u64; MAX_DMAR_UNITS],
    pub dmar_count: usize,
    pub s5_sleep_type: Option<u8>,
    pub pm1a_control: u32,
    pub pm1b_control: u32,
    pub reset_register: Option<GenericAddress>,
    pub reset_value: u8,
    pub tpm2: Option<Tpm2>,
}

static PLATFORM: SpinLock<Option<PlatformInfo>> = SpinLock::new(None);

/// MCFG allocation entries captured during the root table scan.
#[derive(Clone, Copy)]
struct McfgState {
    entries: [Option<McfgEntry>; MAX_MCFG_ENTRIES],
    count: usize,
}

static MCFG_STATE: SpinLock<McfgState> = SpinLock::new(McfgState {
    entries: [None; MAX_MCFG_ENTRIES],
    count: 0,
});

/// Return the platform data captured during ACPI discovery.
pub(crate) fn platform() -> Option<PlatformInfo> {
    *PLATFORM.lock()
}

/// Power the machine off through the FADT PM1 control blocks and `\_S5`.
pub(crate) fn poweroff() -> KernelResult<()> {
    let platform = platform().ok_or(KernelError::NotFound)?;
    let sleep_type = platform.s5_sleep_type.ok_or(KernelError::NotSupported)?;
    if platform.pm1a_control == 0 && platform.pm1b_control == 0 {
        return Err(KernelError::NotSupported);
    }
    crate::console::EARLY_CONSOLE.write_str("kernel: acpi poweroff\n");
    let value = (u16::from(sleep_type) << 10) | (1 << 13);
    if platform.pm1a_control != 0 {
        outw(platform.pm1a_control as u16, value);
    }
    if platform.pm1b_control != 0 {
        outw(platform.pm1b_control as u16, value);
    }
    Ok(())
}

/// Reset the machine through the FADT reset register or the keyboard
/// controller.
pub(crate) fn reset() -> KernelResult<()> {
    let platform = platform().ok_or(KernelError::NotFound)?;
    crate::console::EARLY_CONSOLE.write_str("kernel: acpi reset\n");
    if let Some(register) = platform.reset_register
        && register.address_space == 1
        && register.address <= u64::from(u16::MAX)
    {
        outb(register.address as u16, platform.reset_value);
        return Ok(());
    }
    outb(0x64, 0xfe);
    Ok(())
}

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
        console.write_str("kernel: acpi tpm2 none\n");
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
                    let mut state = MCFG_STATE.lock();
                    state.count = 0;
                    for entry in mcfg.entries().take(MAX_MCFG_ENTRIES) {
                        let index = state.count;
                        state.entries[index] = Some(entry);
                        state.count = index + 1;
                    }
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

/// Extract the FADT power fields, the `\_S5` sleep type and the DRHD bases.
fn build_platform(tables: &AcpiTables<'_>, console: &KernelConsole) -> PlatformInfo {
    let fadt = tables
        .fadt
        .and_then(|reference| read_table(reference.address))
        .and_then(|(bytes, _)| Fadt::parse(bytes).ok());
    let dsdt = tables
        .dsdt
        .and_then(|reference| read_table(reference.address))
        .map(|(bytes, _)| bytes);
    let mut ssdts: [&[u8]; MAX_AML_SSDT] = [&[]; MAX_AML_SSDT];
    let mut ssdt_count = 0;
    for reference in tables.ssdt.iter().take(MAX_AML_SSDT) {
        if let Some((bytes, _)) = read_table(reference.address) {
            ssdts[ssdt_count] = bytes;
            ssdt_count += 1;
        }
    }
    let machine = dsdt.map(|dsdt| AmlMachine::parse_lenient(dsdt, &ssdts[..ssdt_count]));
    let s5_sleep_type = machine
        .as_ref()
        .and_then(|machine| machine.s5_sleep_type().ok());
    console.write_str("kernel: acpi aml objects=");
    console.write_u64(machine.as_ref().map_or(0, AmlMachine::len) as u64);
    console.write_str(" s5=");
    console.write_str(if s5_sleep_type.is_some() { "yes" } else { "no" });
    console.write_str("\n");

    let mut dmar_bases = [0u64; MAX_DMAR_UNITS];
    let mut dmar_count = 0;
    if let Some(dmar) = tables.dmar {
        for unit in dmar.units() {
            if let DmarUnit::Drhd(drhd) = unit
                && dmar_count < MAX_DMAR_UNITS
            {
                dmar_bases[dmar_count] = drhd.register_base;
                dmar_count += 1;
            }
        }
    }

    let (pm1a_control, pm1b_control, reset_register, reset_value) = match fadt {
        Some(fadt) => {
            let reset = if fadt.reset_register.is_empty() {
                None
            } else {
                Some(fadt.reset_register)
            };
            (
                fadt.pm1a_control,
                fadt.pm1b_control,
                reset,
                fadt.reset_value,
            )
        }
        None => (0, 0, None, 0),
    };
    PlatformInfo {
        dmar_bases,
        dmar_count,
        s5_sleep_type,
        pm1a_control,
        pm1b_control,
        reset_register,
        reset_value,
        tpm2: tables.tpm2(),
    }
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
            match tables.tpm2() {
                Some(tpm2) => {
                    console.write_str("kernel: ");
                    console.write_str(&tpm2.summary_line());
                    console.write_str("\n");
                }
                None => console.write_str("kernel: acpi tpm2 none\n"),
            }
            let platform = build_platform(&tables, console);
            *PLATFORM.lock() = Some(platform);
        }
        Err(error) => {
            console.write_str("kernel: acpi error tables ");
            console.write_str(error_tag(error));
            console.write_str("\n");
            console.write_str("kernel: acpi tpm2 error\n");
            if dmar_seen {
                console.write_str("kernel: iommu error dmar\n");
            } else {
                console.write_str("kernel: iommu dmar none\n");
            }
        }
    }
}

/// Stable short tag for a discovery failure; the serial line stays one token.
pub(crate) const fn error_tag(error: KernelError) -> &'static str {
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

/// Lazy PCI configuration-space transport: ECAM when MCFG is usable, legacy
/// `0xCF8/0xCFC` otherwise. Extended offsets are only reached through ECAM.
pub(crate) enum PciAccess {
    Legacy(LegacyPciConfig),
    Ecam(EcamConfig<MmioRegion>),
}

impl PciConfig for PciAccess {
    fn read8(&self, address: PciAddress, offset: u16) -> KernelResult<u8> {
        match self {
            Self::Legacy(config) => config.read8(address, offset),
            Self::Ecam(config) if config.region().contains(0, address.bus()) => {
                config.read8(address, offset)
            }
            Self::Ecam(_) => LegacyPciConfig.read8(address, offset),
        }
    }

    fn read16(&self, address: PciAddress, offset: u16) -> KernelResult<u16> {
        match self {
            Self::Legacy(config) => config.read16(address, offset),
            Self::Ecam(config) if config.region().contains(0, address.bus()) => {
                config.read16(address, offset)
            }
            Self::Ecam(_) => LegacyPciConfig.read16(address, offset),
        }
    }

    fn read32(&self, address: PciAddress, offset: u16) -> KernelResult<u32> {
        match self {
            Self::Legacy(config) => config.read32(address, offset),
            Self::Ecam(config) if config.region().contains(0, address.bus()) => {
                config.read32(address, offset)
            }
            Self::Ecam(_) => LegacyPciConfig.read32(address, offset),
        }
    }

    fn write8(&mut self, address: PciAddress, offset: u16, value: u8) -> KernelResult<()> {
        match self {
            Self::Legacy(config) => config.write8(address, offset, value),
            Self::Ecam(config) if config.region().contains(0, address.bus()) => {
                config.write8(address, offset, value)
            }
            Self::Ecam(_) => LegacyPciConfig.write8(address, offset, value),
        }
    }

    fn write16(&mut self, address: PciAddress, offset: u16, value: u16) -> KernelResult<()> {
        match self {
            Self::Legacy(config) => config.write16(address, offset, value),
            Self::Ecam(config) if config.region().contains(0, address.bus()) => {
                config.write16(address, offset, value)
            }
            Self::Ecam(_) => LegacyPciConfig.write16(address, offset, value),
        }
    }

    fn write32(&mut self, address: PciAddress, offset: u16, value: u32) -> KernelResult<()> {
        match self {
            Self::Legacy(config) => config.write32(address, offset, value),
            Self::Ecam(config) if config.region().contains(0, address.bus()) => {
                config.write32(address, offset, value)
            }
            Self::Ecam(_) => LegacyPciConfig.write32(address, offset, value),
        }
    }
}

static PCI_ACCESS: SpinLock<Option<PciAccess>> = SpinLock::new(None);

/// Borrow the process-wide PCI configuration transport, mapping ECAM on first
/// use (after the final page tables are active). Driver probes run
/// sequentially during boot, so the lock serializes access without contention.
pub(crate) fn with_pci_config<R>(f: impl FnOnce(&mut PciAccess) -> R) -> R {
    let mut slot = PCI_ACCESS.lock();
    if slot.is_none() {
        *slot = Some(open_pci_access());
    }
    match slot.as_mut() {
        Some(access) => f(access),
        None => {
            let mut legacy = PciAccess::Legacy(LegacyPciConfig);
            f(&mut legacy)
        }
    }
}

fn open_pci_access() -> PciAccess {
    let state = *MCFG_STATE.lock();
    for entry in state.entries.iter().take(state.count).flatten() {
        if entry.segment != 0 || entry.base_address == 0 {
            continue;
        }
        let bus_end = entry
            .bus_start
            .saturating_add(MAX_ECAM_BUSES - 1)
            .min(entry.bus_end);
        let Ok(region) = EcamRegion::new(
            PhysAddr::new(entry.base_address),
            entry.segment,
            entry.bus_start,
            bus_end,
        ) else {
            continue;
        };
        let Ok(mut mapper) = ActivePageTablesMapper::new() else {
            continue;
        };
        let Ok(window) = MmioRegion::map(&mut mapper, region.base, region.len()) else {
            continue;
        };
        let Ok(config) = EcamConfig::new(region, window) else {
            continue;
        };
        let console = &crate::console::EARLY_CONSOLE;
        console.write_str("kernel: pci ecam base=");
        console.write_hex(region.base.get());
        console.write_str(" buses=");
        console.write_u64(region.bus_count());
        console.write_str("\n");
        return PciAccess::Ecam(config);
    }
    PciAccess::Legacy(LegacyPciConfig)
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
