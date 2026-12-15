# kernel

Composition root del kernel: init, scheduler, despacho de syscalls, consola y
stub UEFI. Compone `kernel-abi`, `kernel-boot`, `kernel-core`, `kernel-fs`,
`kernel-net`, `kernel-drivers`, `kernel-gfx` y `kernel-libs`; el detalle de cada
módulo y de sus dependencias está en [docs/03-arquitectura.md](docs/03-arquitectura.md).

Este README es un índice. La documentación completa vive en [`docs/`](docs/README.md):
las páginas 01-12 conservan el contenido técnico que antes ocupaba este archivo,
y [`docs/tecnica/`](docs/tecnica/) mantiene el detalle canónico por dominio.

**F6a (rootfs Arch):** `chroot` + `execve` desde VFS ya ejecutan binarios
dinámicos del rootfs Arch; `systemctl --version` y `systemd` arrancan como PID1.
El smoke es `kernel-tests/qemu/f6-rootfs-smoke.py` (virtio/NVMe, `cache/f6/`).
systemd monta los sistemas de archivos, lanza generadores, `systemd-executor`
(que executa `/proc/self/fd/9`), journald y udev; **alcanza Multi-User System**
y **serial-getty@ttyS0 inicia sesión**: udev crea `/dev/ttyS0`, `agetty
--autologin root` muestra el prompt y da shell root en `/dev/ttyS0`. El smoke
completo debe ejecutarse con la imagen **release** (`cargo xtask image
--release`): en debug el kernel es ~3x mas lento y el arranque no cabe en el
timeout del laboratorio. Usa KVM; el arranque contenedor tarda ~42 s de pared y
el modo `F6_SYSTEMD_NOCONTAINER=1` con login ~60 s. Quedan como deuda
namespaces/seccomp/mount_setattr para el sandbox real, dbus-broker y otros
servicios no bloqueantes, notificaciones de cgroup.events, inotify real sin
shim y KMA-M3/hardware/CI.

**Estado:** F0-F4.3 cerrados; F5 software cerrado en VM: NVMe real, xHCI,
e1000e con MSI-X e IRQ, remapping VT-d real (`iommu remap ok`, DMA traducido
con `nvme-smoke.py` e `IOMMU_DEV=1`), AML mínimo con `\_S5` y poweroff ACPI,
APs online con IPIs y TLB shootdown, y KMA-M1 con firma Ed25519, keyring,
revocación y digest canónico. Hardware físico, interrupt remapping, scheduler
SMP por CPU y KMA-M2/M3 siguen pendientes.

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
