# kernel

Composition root del kernel: init, scheduler, despacho de syscalls, consola y
stub UEFI.

## Módulos

| Módulo | Responsabilidad |
|---|---|
| `init` | `kernel_main(BootInfo)`: valida el handoff, imprime `kernel: boot ok` y duerme |
| `sched` | `RoundRobin` (F1; después EEVDF-like) |
| `syscall` | `dispatch(nr, args) -> i64`; `-ENOSYS` por defecto |
| `console` | consola serie COM1 en bare metal/UEFI |
| `panic` | `#[panic_handler]` solo en `target_os = "none"` |
| `src/bin/uefi.rs` | stub UEFI: ExitBootServices + BootInfo + handoff |

## Dependencias

`kernel-abi`, `kernel-boot`, `kernel-core`, `kernel-fs`, `kernel-net`,
`kernel-drivers`, `kernel-gfx`. Es el único crate que compone servicios.
Dependencia opcional `uefi = "=0.42.0"` **solo** para el stub, vendorizada.

## Estado

**F0.2b**: el stub compila como PE32+ y arranca en OVMF. Serial:

```text
kernel-uefi: start
kernel-uefi: boot services exited
kernel-uefi: handoff
kernel: boot ok
kernel: arch ok
kernel: framebuffer 1280x800 stride=5120 format=2
kernel: memory free_mib=1995 frames=510772
kernel: paging root=0x0000000000100000 pages=39
kernel: acpi fadt ok
kernel: acpi madt cpus=2 entries=9
kernel: acpi mcfg entries=1
kernel: paging activating
kernel: paging active
```

`kernel_main` valida el `BootInfo`, carga GDT/TSS/IDT, dibuja el framebuffer,
inicializa el frame allocator, construye page tables con permisos por sección
PE (`.text` RX, `.data/.bss` RW), stack/framebuffer RW, direct map, parsea
FADT/MADT/MCFG y **activa CR3**. Sigue en identidad baja; higher-half real y
SMP son F0.2c.

## Build y test

```bash
source scripts/env.sh

# Host (lib + tests)
cargo test -p kernel

# Kernel bare-metal (librería)
cargo build -p kernel --target x86_64-unknown-none --release

# Stub UEFI + imagen + QEMU
cargo xtask uefi
cargo xtask image
cargo xtask run
```

El boot smoke está en `../kernel-tests/qemu/boot-smoke.sh ../../esp`.

## License

GPL-3.0-or-later. Copyright (C) 2026 xscriptor <x@xscriptor.com>. See `LICENSE`.

## Workspace

This repository is part of the Kavrion kernel workspace. Cross-repo crates use
sibling path dependencies (`../kernel-*`); check out the full workspace to build.
