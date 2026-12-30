# 01 — Arranque y ABI

Propósito, flujo de arranque y contrato de syscalls Linux x86_64 del crate
`kernel`.

> **Ubicación tras el split y la extracción de semántica Linux residual
> (2026-12-29):** el código físico de los módulos de servicio citados aquí
> (`acpi`, `iommu`, `kma`, `virtio_blk`, `virtio_rng`, `virtio_net`,
> `virtio_9p`, `net`, `console`, `process`, `vfs`, `fd`, etc.) vive en
> `repos/services/src/` (`kernel-services`, 773 tests) y se reexporta desde
> `kernel`; el dispatcher Linux (`src/dispatch/`, más de 130 archivos `.rs`),
> `src/seccomp/`, `src/signal_frame.rs`, `src/security_uapi/`,
> `src/linux_views/` (`proc`, `sysfs`, `cgroup2`, `devfs`, `devpts`, `kmsg`,
> `uapi`) y `src/user_runtime/` viven en `repos/abi-linux` (880 tests = 50
> contrato + 820 adaptador) tras la feature `kernel-adapter` y solo se enlazan
> en `kernel` con `--features abi-linux` (perfil Arch-compat), donde `init.rs`
> llama a `linux_entry::install()`, `install_kernel_hooks()` (incluye
> `io::install_device_policy()` y hooks de red/exec/FS/VFS) y
> `linux_views::install()`. El build por defecto es native-only: `init.rs`
> ejecuta `src/native.rs` (init nativo KNA-1 en contexto kernel) e instala
> `SyscallEntryLayout::NEUTRAL` y `WriteExecutePolicy::Strict`; `AllowUser`
> solo lo instala `abi-linux/src/linux_entry.rs`. El dispatcher
> nativo KNA-1 está en `repos/kernel/src/abi.rs` (VERSION/EXIT/YIELD/TASK_SELF/
> CONSOLE_WRITE/TIME_*/HANDLE_*/CHANNEL_*/EVENT_WAIT/VM_*/FS_*/TIMER_*; solo
> `TASK_SPAWN` reservado `NotSupported`) y usa la cache `CURRENT_ABI`.

## Subpáginas

| Subpágina | Contenido |
|---|---|
| [`01-arranque-y-abi/01-arranque-uefi-acpi-kma.md`](01-arranque-y-abi/01-arranque-uefi-acpi-kma.md) | Arranque: propósito, UEFI, ACPI y KMA: «Propósito», «Flujo de arranque (objetivo)», «Stub UEFI, initramfs y KBI», «Inventario ACPI y DMAR (F5)», «KMA-M0..M3 en el arranque» |
| [`01-arranque-y-abi/02-entrada-y-syscalls.md`](01-arranque-y-abi/02-entrada-y-syscalls.md) | Entrada y syscalls: «Entrada de syscalls», «Tabla de syscalls», «Reglas de dispatch» |
| [`01-arranque-y-abi/03-io-terminal-metadatos-tiempo.md`](01-arranque-y-abi/03-io-terminal-metadatos-tiempo.md) | I/O, terminal, metadatos y tiempo: «I/O vectorizado y fcntl», «ioctl, termios y terminal», «Metadatos VFS y `struct stat`», «Relojes y tiempo monótono» |

## Cómo leer

1. Empieza por [`01-arranque-uefi-acpi-kma.md`](01-arranque-y-abi/01-arranque-uefi-acpi-kma.md) para el arranque, el stub UEFI/KBI, ACPI/DMAR y KMA.
2. Sigue con [`02-entrada-y-syscalls.md`](01-arranque-y-abi/02-entrada-y-syscalls.md) para la entrada nativa, la tabla de syscalls Linux y las reglas de dispatch.
3. Consulta [`03-io-terminal-metadatos-tiempo.md`](01-arranque-y-abi/03-io-terminal-metadatos-tiempo.md) para I/O vectorizado, `fcntl`, `ioctl`/`termios`, `stat`/`statx` y relojes.

El resumen de composición y features está en [`../03-arquitectura.md`](../03-arquitectura.md) y [`../estructura.md`](../estructura.md); el índice técnico completo, en [`../tecnica.md`](../tecnica.md).
