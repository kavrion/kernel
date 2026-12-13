//! Application-processor parking (F5 gate, ADR-0021).
//!
//! The kernel remains uniprocessor for scheduling, but firmware starts every
//! CPU in the machine. Once `ExitBootServices` returns, those APs keep the
//! firmware page tables and can corrupt kernel memory as soon as they run.
//! This module parks them with `INIT`-`SIPI`-`SIPI` and a real-mode trampoline
//! from `kernel-core`, then leaves them in `cli; hlt`.
//!
//! Parking runs after the kernel page tables are active and before the first
//! driver probe. Each AP gets a private low page and stack; it loads the shared
//! GDT/IDT, increments the atomic counter and halts. The BSP never wakes an AP
//! and no AP takes locks or allocates after parking.
//!
//! The APs load a cloned copy of the boot address space. The clone is never
//! installed in the BSP and never destroyed, so destroying PID 1's root on
//! `exec` cannot leave a parked AP pointing at freed page tables.

use kernel_boot::MemoryRegion;
use kernel_core::arch::x86_64::apic::LocalApic;
use kernel_core::arch::x86_64::smp::{self, LowTrampolinePages, MAX_APS};
use kernel_core::arch::x86_64::{ipi, percpu};
use kernel_core::console::Console;
use kernel_core::mem::{Frame, PAGE_SIZE};
use kernel_core::sync::SpinLock;

use crate::console::KernelConsole;

/// Maximum CPUs described by the MADT copy kept for parking (BSP included).
pub const MAX_CPUS: usize = MAX_APS;

/// MADT information needed after the page tables are active.
#[derive(Clone, Copy)]
pub struct AcpiInfo {
    /// Local APIC MMIO base from the MADT.
    pub apic_base: u32,
    /// Processor IDs enabled by firmware, in MADT order.
    pub ids: [u32; MAX_APS],
    /// Number of valid entries in [`Self::ids`].
    pub count: usize,
}

impl AcpiInfo {
    pub const fn new(apic_base: u32) -> Self {
        Self {
            apic_base,
            ids: [0; MAX_APS],
            count: 0,
        }
    }

    /// Record one enabled processor, ignoring duplicates and overflow.
    pub fn push(&mut self, id: u32) {
        if self.count == MAX_APS || self.ids[..self.count].contains(&id) {
            return;
        }
        self.ids[self.count] = id;
        self.count += 1;
    }
}

/// Address space used by parked APs, kept alive for the kernel lifetime.
static AP_ROOT: SpinLock<Option<Frame>> = SpinLock::new(None);

/// Park every AP listed in `info` except the boot processor.
pub fn park(info: &AcpiInfo, regions: &[MemoryRegion], boot_root: Frame, console: &KernelConsole) {
    if info.apic_base == 0 {
        console.write_str("kernel: ap error apic\n");
        console.write_str("kernel: ap parked=0\n");
        return;
    }

    let bsp_id = LocalApic::new(u64::from(info.apic_base)).id();
    if bsp_id > u8::MAX as u32 || !info.ids[..info.count].contains(&bsp_id) {
        // A bad LAPIC ID read could make the BSP send INIT to itself. Refuse to
        // park instead of taking down the only running CPU.
        console.write_str("kernel: ap error bsp\n");
        console.write_str("kernel: ap parked=0\n");
        return;
    }
    percpu::register_bsp(bsp_id);
    let (targets, count) = smp::filter_ap_ids(&info.ids[..info.count], bsp_id);
    if count == 0 {
        console.write_str("kernel: ap parked=0\n");
        console.write_str("kernel: ap online=0\n");
        return;
    }

    // Clone the boot root so the APs keep a stable PML4 after PID 1 execs. The
    // clone owns fresh user page tables; its kernel mappings are shared and
    // survive when the old root is destroyed. It is intentionally never freed.
    let ap_root_frame = match crate::init::clone_address_space(boot_root) {
        Ok(root) if root.start().get() <= u64::from(u32::MAX) => {
            *AP_ROOT.lock() = Some(root);
            root
        }
        Ok(_) => {
            console.write_str("kernel: ap root=high\n");
            boot_root
        }
        Err(_) => {
            console.write_str("kernel: ap root=boot\n");
            boot_root
        }
    };
    let ap_root = ap_root_frame.start().get();
    if ap_root == 0 || !ap_root.is_multiple_of(PAGE_SIZE as u64) || ap_root > u64::from(u32::MAX) {
        console.write_str("kernel: ap error cr3\n");
        console.write_str("kernel: ap parked=0\n");
        return;
    }

    let pages = LowTrampolinePages::from_map(regions, count);
    if pages.count() == 0 {
        console.write_str("kernel: ap error no-low-page\n");
        console.write_str("kernel: ap parked=0\n");
        return;
    }
    if let Some(page) = pages.page(0) {
        console.write_str("kernel: ap page=");
        console.write_hex(page.base());
        console.write_str("\n");
    }

    let entry = smp::ap_entry as *const () as usize as u64;
    let limit = count.min(pages.count());
    let mut installed = [false; MAX_APS];
    for (index, &target) in targets.iter().enumerate().take(limit) {
        let (Some(page), Some(stack)) = (pages.page(index), smp::ap_stack(index)) else {
            break;
        };
        if smp::install(page, ap_root, stack, entry).is_err() {
            log_failure(console, "install", target);
            continue;
        }
        installed[index] = true;
    }

    // The boot identity map marks the low 2 MiB as writable and NX. Split that
    // window in the AP root and make every installed trampoline page RX, after
    // all pages have been written by the boot processor.
    for index in 0..limit {
        let Some(page) = pages.page(index) else {
            break;
        };
        let mapped = crate::init::with_frames(|frames| {
            smp::make_low_page_executable(frames, ap_root_frame, page)
        });
        if mapped.is_err() {
            console.write_str("kernel: ap error low-map\n");
            console.write_str("kernel: ap parked=0\n");
            return;
        }
    }

    let initial = smp::parked_count();
    for (index, &target) in targets.iter().enumerate().take(limit) {
        if !installed[index] {
            continue;
        }
        let Some(page) = pages.page(index) else {
            break;
        };

        let before = smp::parked_count();
        if smp::start_ap(u64::from(info.apic_base), target, page.vector()).is_err() {
            log_failure(console, "send", target);
            continue;
        }

        // Give this AP up to 100 ms to reach `ap_entry`. A late AP still parks
        // safely on its own page and stack; the final count catches it.
        if smp::wait_parked(before + 1, 100) <= before {
            log_failure(console, "timeout", target);
        }
    }

    let final_count = smp::wait_parked(initial + count, 200);
    let parked = final_count.saturating_sub(initial);
    console.write_str("kernel: ap parked=");
    console.write_u64(parked as u64);
    console.write_str("\n");
    if parked != count {
        console.write_str("kernel: ap expected=");
        console.write_u64(count as u64);
        console.write_str("\n");
    }
    let online = percpu::online_aps();
    console.write_str("kernel: ap online=");
    console.write_u64(online as u64);
    console.write_str("\n");
    if online > 0 {
        let ipi_ok = ipi::ipi_self_test();
        console.write_str("kernel: ap ipi ");
        console.write_str(if ipi_ok { "ok\n" } else { "fail\n" });
        let tlb_ok = ipi::tlb_self_test();
        console.write_str("kernel: tlb shootdown ");
        console.write_str(if tlb_ok { "ok\n" } else { "fail\n" });
    }
}

fn log_failure(console: &KernelConsole, kind: &str, apic_id: u32) {
    console.write_str("kernel: ap ");
    console.write_str(kind);
    console.write_str(" id=");
    console.write_u64(u64::from(apic_id));
    console.write_str("\n");
}
