# kernel

Composition root del kernel: init, scheduler, despacho de syscalls, consola y
stub UEFI. Compone `kernel-abi`, `kernel-boot`, `kernel-core`, `kernel-fs`,
`kernel-net`, `kernel-drivers`, `kernel-gfx` y `kernel-libs`; el detalle de cada
módulo y de sus dependencias está en [docs/03-arquitectura.md](docs/03-arquitectura.md).

Este README es un índice. La documentación completa vive en [`docs/`](docs/README.md):
las páginas 01-12 conservan el contenido técnico que antes ocupaba este archivo,
y [`docs/tecnica/`](docs/tecnica/) mantiene el detalle canónico por dominio.

**F6 y oleada de red/arranque/integración:** `chroot` + `execve` desde VFS ya
ejecutan binarios dinámicos del rootfs Arch; `systemd` arranca como PID 1,
monta los sistemas de archivos, lanza generadores, `systemd-executor`, journald
y udev, y **alcanza Multi-User System** en QEMU/OVMF (KVM, imagen release:
~28 s de pared, identidad Kavrion `0.1.0-kavrion`, validación post-instalación
superada, sin crash GLib y solo `kernel: enosys 467` benigno; `polkit.service`
falla en el perfil `core` mínimo por falta de `polkitd`, limitación conocida;
imagen `cache/live-test/install-target.qcow2` y log
`cache/live-test/final4-serial.log`). El instalador habilita `getty@tty1`, el
login de x/kavrion usa `zsh`, genera `/etc/udev/hwdb.bin` y enmascara
`systemd-hwdb-update.service`, y el branding Kavrion queda en
`os-release`/`issue`/systemd. La oleada de red/arranque añade netlink `ROUTE`
con provider de la NIC activa (dumps, ACK/DONE con `nlmsg_pid` del emisor,
mutaciones, grupos, opciones y `NETLINK_GENERIC`), `lo`/`eth0` en sysfs con
`IFINDEX` en `/sys/class/net/*/uevent` y en el snapshot `KOBJECT_UEVENT`,
tolerancia al padding de ceros de iproute2, sockets ICMP `SOCK_DGRAM`/`SOCK_RAW`
(`ping -c 1` verificado con usuario `x` y root) y `SO_PEERGROUPS` en `AF_UNIX`
(dbús sin fallback NSS), además de la corrección del slot de
recursos (`resource_slot_for`) en el completion de `poll`/`epoll` en hilos.
El initramfs copia `/etc/resolv.conf` al root y el `argv` de `init.c` termina
en NULL (el defecto anterior daba `execve rc=-14`). Detalle en
[`docs/02-estado-y-hitos.md`](docs/02-estado-y-hitos.md) y deuda en
[`docs/11-deuda-y-limites.md`](docs/11-deuda-y-limites.md).

**Estado:** F0-F4.3 cerrados; F5 software cerrado en VM (NVMe real, xHCI,
e1000e con MSI-X e IRQ, remapping VT-d real con interrupt remapping y dominios
por BDF, AML mínimo con `\_S5` y poweroff ACPI, APs online con IPIs y TLB
shootdown, y KMA-M0..M3 con firma Ed25519, keyring, revocación, imports y
`KmaManager` integrado en el arranque); F6, sandbox real
(namespaces de montaje/UTS, `open_tree`/`mount_setattr`, seccomp, file
capabilities), cgroup2/inotify/netlink `ROUTE`, TPM 2.0 CRB, Secure Boot/TPM
y Mesa/Wayland de laboratorio cerrados. Cierre 2026-12-17 de los pendientes
obligatorios del propietario: (1) identidad Kavrion en `uname`/`hostnamectl`
(`0.1.0-kavrion`, `#1 Kavrion 0.1.0`) con sysname `Linux` por compatibilidad
(systemd mantiene el aviso benigno `old-kernel` por el número 0.1.0); (2)
arranque reducido de ~41 s a ~28 s de pared (~25 s de usuarios, ~0.25 s de
kernel) con la caché de directorios ext4; (3) `xinstall` completo con
validación post-instalación y autoinstalación `cidata` (E2E `core` superada).
Siguen pendientes hardware físico, scheduler SMP por CPU, aislamiento DMA
estricto, ISO9660/SquashFS/dispositivos loop para una live Kavrion completa (la
ISO live actual usa el kernel de compatibilidad Arch enmascarado con `quiet`;
el sistema instalado arranca con Kavrion) y CI local/remota.

## Documentación

| Página | Contenido |
|---|---|
| [01 — Propósito y alcance](docs/01-proposito-y-alcance.md) | Qué es el crate, alcance del workspace y enlaces de entrada. |
| [02 — Estado y hitos](docs/02-estado-y-hitos.md) | Estado por fases, log serie y cierre de F1/F2/F2.1/F3. |
| [03 — Arquitectura](docs/03-arquitectura.md) | Tabla de módulos y dependencias del crate. |
| [04 — Arranque y ABI](docs/04-arranque-y-abi.md) | `kernel_main`, KMA-M0..M3, entrada de syscalls y tabla de syscalls. |
| [05 — VFS, descriptores y terminal](docs/05-vfs-descriptores-y-terminal.md) | Metadatos, cwd, relojes, tmpfs, fds, heap, I/O vectorizado e `ioctl`. |
| [06 — Procesos, scheduler y señales](docs/06-procesos-scheduler-y-senales.md) | Tabla de procesos, scheduler CFS-like, señales, `wait4` y TLS. |
| [07 — Memoria y ejecución](docs/07-memoria-y-ejecucion.md) | `execve`, stack SysV, `brk`, `mmap`, VMAs y page cache. |
| [08 — Drivers y red](docs/08-drivers-y-red.md) | ACPI/DMAR, virtio-blk, NVMe, ext4 RO/RW, 9p RW, virtio-rng, virtio-net/e1000e, pila IPv4 y netlink `ROUTE`/uevents. |
| [09 — Consola y userland](docs/09-consola-y-userland.md) | Consola de framebuffer y fixture busybox. |
| [10 — Build y testing](docs/10-build-y-testing.md) | Comandos de build, KBI y smokes de QEMU. |
| [11 — Deuda y límites](docs/11-deuda-y-limites.md) | Limitaciones actuales del kernel. |
| [12 — Licencia y referencias](docs/12-licencia-y-referencias.md) | Enlaces de documentación y licencia. |
| [docs/README.md](docs/README.md) | Índice maestro de la documentación. |
| [docs/tecnica.md](docs/tecnica.md) | Índice técnico por dominio. |
| [docs/estructura.md](docs/estructura.md) | Árbol de `src/`, responsabilidades y reglas del repo. |

Licencia: GPL-3.0-or-later o comercial Kavrion - X - Xscriptor; véanse `LICENSE`, `LICENSE-GPL-3.0` y `COMMERCIAL.md`.
