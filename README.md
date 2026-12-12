# kernel

Composition root del kernel: init, scheduler, despacho de syscalls, consola y
stub UEFI. Compone `kernel-abi`, `kernel-boot`, `kernel-core`, `kernel-fs`,
`kernel-net`, `kernel-drivers`, `kernel-gfx` y `kernel-libs`; el detalle de cada
módulo y de sus dependencias está en [docs/03-arquitectura.md](docs/03-arquitectura.md).

Este README es un índice. La documentación completa vive en [`docs/`](docs/README.md):
las páginas 01-12 conservan el contenido técnico que antes ocupaba este archivo,
y [`docs/tecnica/`](docs/tecnica/) mantiene el detalle canónico por dominio.

**Estado:** F0 completo; F1 funcionalmente cerrado; F2 y F2.1 cerrados; F3.1-a/b/c,
F3.2 (red virtual), F3.2-a/b, F3.3-a/b/c y F3.4 cerrados; F4.1 en curso; gates
F5 de NVMe real (`/dev/nvme0n1`, ext4 RW, `nvme-smoke`), de teclado xHCI
(`/dev/input/event0` como fallback de virtio-input, `xhci-input-smoke`), de
red e1000e (`NetStack<Nic>`, fallback sin virtio-net, `e1000e-smoke`) y de
inventario ACPI/DMAR (`AcpiTables` + `Dmar`, `iommu-smoke` con y sin
`-device intel-iommu`, sin programar el IOMMU) integrados sobre QEMU.

## Documentación

| Página | Contenido |
|---|---|
| [01 — Propósito y alcance](docs/01-proposito-y-alcance.md) | Qué es el crate, alcance del workspace y enlaces de entrada. |
| [02 — Estado y hitos](docs/02-estado-y-hitos.md) | Estado por fases, log serie y cierre de F1/F2/F2.1/F3. |
| [03 — Arquitectura](docs/03-arquitectura.md) | Tabla de módulos y dependencias del crate. |
| [04 — Arranque y ABI](docs/04-arranque-y-abi.md) | `kernel_main`, KMA-M0, entrada de syscalls y tabla de syscalls. |
| [05 — VFS, descriptores y terminal](docs/05-vfs-descriptores-y-terminal.md) | Metadatos, cwd, relojes, tmpfs, fds, heap, I/O vectorizado e `ioctl`. |
| [06 — Procesos, scheduler y señales](docs/06-procesos-scheduler-y-senales.md) | Tabla de procesos, scheduler CFS-like, señales, `wait4` y TLS. |
| [07 — Memoria y ejecución](docs/07-memoria-y-ejecucion.md) | `execve`, stack SysV, `brk`, `mmap`, VMAs y page cache. |
| [08 — Drivers y red](docs/08-drivers-y-red.md) | ACPI/DMAR, virtio-blk, NVMe, ext4 RO/RW, 9p RW, virtio-rng, virtio-net y e1000e. |
| [09 — Consola y userland](docs/09-consola-y-userland.md) | Consola de framebuffer y fixture busybox. |
| [10 — Build y testing](docs/10-build-y-testing.md) | Comandos de build, KBI y smokes de QEMU. |
| [11 — Deuda y límites](docs/11-deuda-y-limites.md) | Limitaciones actuales del kernel. |
| [12 — Licencia y referencias](docs/12-licencia-y-referencias.md) | Enlaces de documentación y licencia. |
| [docs/README.md](docs/README.md) | Índice maestro de la documentación. |
| [docs/tecnica.md](docs/tecnica.md) | Índice técnico por dominio. |
| [docs/estructura.md](docs/estructura.md) | Árbol de `src/`, responsabilidades y reglas del repo. |

Licencia: GPL-3.0-or-later o comercial Kavrion - X - Xscriptor; véanse `LICENSE`, `LICENSE-GPL-3.0` y `COMMERCIAL.md`.
