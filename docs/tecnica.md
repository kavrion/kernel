# kernel — documentación técnica

Índice de la documentación técnica del crate `kernel`. El detalle vive en
[`tecnica/`](tecnica/), dividido por dominio; este archivo solo orienta la
lectura y enlaza cada bloque. El mapa de código está en
[`estructura.md`](estructura.md) y el resumen rápido en [`04-arranque-y-abi.md`](04-arranque-y-abi.md).

**Ubicación tras el refactor ABI y la extracción de semántica Linux residual
(2026-12-29):** el código físico de los módulos de servicio citados en estas
páginas (`process`, `fd`, `vfs`, `net`, `drm`, `input`, `console`,
`page_cache`, `exec`, `dynamic`, `user`, `kma`, `acpi`, `iommu`, `smp`, `tpm`,
etc.) vive en `repos/services/src/` (`kernel-services`, 703 tests) y se
reexporta desde `kernel`; el contrato neutral está en `repos/abi`
(`kavrion-abi`, 33 tests), la personalidad nativa en `repos/abi-native` (3
tests) y el contrato Linux más el dispatcher (`dispatch/`, más de 130 archivos
`.rs`), `seccomp/`, `signal_frame.rs`, `security_uapi/`, `linux_views/` y
`user_runtime/` en `repos/abi-linux` (811 tests = 50 contrato + 761 adaptador,
50 standalone). El dispatcher nativo KNA-1 está en `repos/kernel/src/abi.rs`
(implementa VERSION/EXIT/YIELD/TASK_SELF/CONSOLE_WRITE/TIME_*/HANDLE_*/
CHANNEL_*/EVENT_WAIT/VM_*/FS_*/TIMER_*; solo `TASK_SPAWN` queda `NotSupported`)
y el init nativo en `repos/kernel/src/native.rs`. `repos/user` (`kernel-user`,
22 tests) es userland nativo KNA-1 sobre `kavrion-abi`; el runtime Linux está en
`abi_linux::user_runtime`. El build por defecto de `kernel` es native-only
(`default = ["abi-native"]`, sin `abi-linux`); las páginas que describen
syscalls Linux y `/proc`/`/sys` aplican al perfil Arch-compat
(`--features abi-linux`). Los servicios exponen hooks/APIs neutrales y cache
`CURRENT_ABI`; red/netlink/rtnetlink, DRM/input/master-auth, proceso/exec/ELF64/
CFS/nice/cred, señales/file caps, VFS/montajes/vistas, consola/termios/keymap,
FD (`getdents`, seals, eventfd, namespaces, direcciones pendientes),
poll/select, SysV IPC y klog se traducen en `abi-linux`; `core::policy` usa
`Strict` por defecto y `AllowUser` solo lo instala `abi-linux`. Los smokes y
conteos corresponden a cortes históricos; la validación vigente está en
[`10-build-y-testing.md`](10-build-y-testing.md) y
[`tecnica/08-proximos-pasos.md`](tecnica/08-proximos-pasos.md) resume la deuda.

## Archivos

| Archivo | Contenido | Cuándo usarlo |
|---|---|---|
| [`tecnica/01-arranque-y-abi.md`](tecnica/01-arranque-y-abi.md) | Índice + 3 subpáginas en `tecnica/01-arranque-y-abi/` (arranque/UEFI/ACPI/KMA, entrada y syscalls, I/O/terminal/metadatos/tiempo). Propósito, arranque UEFI/initramfs/ring 3 (copia de `resolv.conf` y `argv` con NULL en `init.c`), inventario ACPI/DMAR/TPM2, KMA-M0..M3, entrada nativa, tabla y semántica de syscalls (`*at` con `dirfd`, `mknod`/FIFOs, xattrs, `flock`, `fsync`/`fdatasync`, `futimens`, `getrandom` con flags, `getrusage`(98), `openat2` con `RESOLVE_*`, eventfd, sockets 41-55 con timestamps/credenciales/`SCM_RIGHTS` cross-slot compartido/netlink con ACK/DONE, `nlmsg_pid`, padding y opciones de buffer), `fsopen` de `tmpfs`/`proc`/`sysfs`, mutaciones locales, `ioctl`/`termios2`, consola canónica, `Metadata`/`stat`/`statx` y relojes | Arranque, ACPI/DMAR, ABI, flags, errores o relojes |
| [`tecnica/02-procesos-scheduler-senales.md`](tecnica/02-procesos-scheduler-senales.md) | Índice + 4 subpáginas en `tecnica/02-procesos-scheduler-senales/` (tabla/scheduler/FPU, fork/cwd/señales/credenciales, execve/TLS/stack, exit/wait/namespaces/límites). Tabla de procesos, scheduler y preempción, niveles/pesos neutrales + hook CFS Linux en `abi-linux`, FPU, `fork`/`clone`/hilos, `resource_slot_for` y completion de `poll`/`epoll` en hilos, cwd, señales y stop/continue, grupos y sesiones, namespaces UTS, `execve`/ELF64, TLS, stack SysV y `exit`/`wait4` | Procesos, planificación, señales o `execve` |
| [`tecnica/03-memoria-y-page-cache.md`](tecnica/03-memoria-y-page-cache.md) | Ventanas de usuario (ventana baja de 1 GiB, región alta de 4 GiB, intérprete, main `ET_DYN` alto de 256 MiB, mmap y pila), `brk`, `mmap`/VMAs (65536 con fusión de adyacentes compatibles) con lock de colocación e inserción, `munmap`/`mprotect`, `mremap` (grow/shrink/move/`MREMAP_FIXED`/`DONTUNMAP`), `PROT_NONE`, page cache compartida de 40960 páginas (160 MiB, slabs alineados con pool de ranuras y reclaim, presupuesto dinámico por RAM) con LRU O(log n) y read-ahead de 1 MiB, pins y PTEs `SHARED`, bypass de lecturas `>= 128 KiB`, loader dinámico/ET_EXEC grande y static PIE (`ET_DYN` sin `PT_INTERP`) con errores `ENOMEM` | Memoria de usuario, mapeos, `mremap`, static PIE o page cache |
| [`tecnica/04-ipc-terminal-proc.md`](tecnica/04-ipc-terminal-proc.md) | `poll`/`ppoll`/`epoll` (`EPOLLET` por registro, `EPOLLONESHOT`, slot de recursos del líder con `resource_slot_for`), `PollState`, readiness de eventfd, `Pending::NetRead`, wake de red, futex privado, pipes (`splice` limitado, sin `tee`), PTY y job control, consola canónica y `/dev/tty0`, `/dev/tty`, `/proc` dinámico (incluidos `/proc/<pid>/ns/{mnt,uts}` y paths mágicos) y límites de IPC/terminal | Espera, red, IPC, terminal o `/proc` |
| [`tecnica/05-vfs-y-descriptores.md`](tecnica/05-vfs-y-descriptores.md) | Índice + 5 subpáginas en `tecnica/05-vfs-y-descriptores/` (VFS/montajes/nodos, mutaciones/dirfd/xattrs/flock, eventfd/timerfd/locks, descriptores/sockets/FIFOs, límites/deuda/F6). VFS, montajes (ext4 por fuente, 9p RW en `/host`, `fsopen` de `tmpfs`/`proc`/`sysfs` y overlay persistente `/persist`), nodos de bloque en `/dev`, nodos de carácter dinámicos y `/dev/dri/card0`/`renderD128`, alias `/dev/tty0`/`tty1`/`ttyS0`, inotify por identidad `(fs_key, ino)`, metadatos/`Metadata`, enlaces y mutaciones locales, `fchdir`, `dirfd` real, `openat2` con `RESOLVE_*` best-effort, paths mágicos de namespaces, FIFOs y capa de descriptores (`O_RDWR` con `PipeDual`), `FdObject::Socket`/`Eventfd`, `fd_install_shared`/`fd_dup_from` para compartir el mismo `FdObject` entre slots, xattrs, `flock` (clave por inodo, también nodos de carácter y FIFOs), overlay escribible (hard links, rename de ficheros y xattrs), tabla de descriptores, read-through con bypass `>= 128 KiB`, `fstat`/`getdents`, límites y deuda de modularización | VFS, nodos de bloque, montajes, enlaces, metadatos, inotify, FIFOs, sockets, eventfd, xattrs, locks o descriptores |
| [`tecnica/06-virtio.md`](tecnica/06-virtio.md) | Índice del bloque virtio con subpáginas por driver: virtio-blk, virtio-rng, virtio-9p y virtio-net legacy, más virtio-gpu/DRM moderno; colas, peticiones, API, registro `vda`/`vdaN`, integración con ext4/9p/VFS, pila de red y límites | Drivers virtio, block layer, 9p o red |
| [`tecnica/07-testing-y-panic.md`](tecnica/07-testing-y-panic.md) | Índice + 2 subpáginas en `tecnica/07-testing-y-panic/` (panic y tests de host; smokes, matriz y criterios). Panic handler, tests de host, smokes QEMU (`fbcon`, `net`, `tcp`, `9p` RW, `partition`, `nvme`, `mknod`, `fsat`, `xattrflock`, overlay, `xpm` local, `xpm-net` y `persist`), matriz y criterios de aceptación | Añadir tests o validar un cambio |
| [`tecnica/08-proximos-pasos.md`](tecnica/08-proximos-pasos.md) | Hoja de ruta por dominio tras la oleada de red/arranque/integración: estado de F3-F6, sandbox, TPM/KMA, validación local, límites vigentes y cierre de pendientes del propietario (identidad Kavrion y tiempo de arranque cerrados el 2026-12-17; `xinstall` cerrado con validación post-instalación y confirmado en la ISO online final del 2026-12-20; live Kavrion real con ISO9660/SquashFS/loop/overlay y KBI UEFI cerrado y validado en libvirt con la ISO reproducible final69/final70), más virtio-fs, journal de ext4 RW, AUR real, deuda de red, hardware/SMP/DMA, release firmado y CI local | Planificar el siguiente bloque |
| [`tecnica/09-nvme.md`](tecnica/09-nvme.md) | F5: contrato del controlador NVMe (PCI/BAR0, admin/I/O queues, Identify, PRP, polling, read/write/flush), integración `/dev/nvme0n1`, montaje ext4 RW, límites y comandos de validación | Trabajar en NVMe o depurar `nvme-smoke.py` |
| [`tecnica/10-xhci-input.md`](tecnica/10-xhci-input.md) | F5: fallback xHCI del nodo evdev (clase PCI `0c:03:30`, BAR0, reset, command/event rings, ERST, DCBAA/scratchpads, slots, contextos, puertos, teclado boot HID), logs, límites y smokes | Trabajar en xHCI, teclado USB o depurar `xhci-input-smoke.py` |
| [`tecnica/11-input-evdev.md`](tecnica/11-input-evdev.md) | Nodo `/dev/input/event0`: probe virtio-input/xHCI, `InputFile` por open, ioctls `EVIOC*` soportados (`GNAME`/`PHYS`/`UNIQ`, `PROP`, `GBIT` por tipo, `GKEY`/`GLED`/`GSW`/`GSND`, `GABS`/`SABS`, grab/ungrab, `SCLOCKID`), forwarding EV_REL/ABS/SW/MSC/LED/SND, reenvío de eventos y límites | Trabajar en evdev, ioctls de entrada o depurar `input-smoke.py`/`xhci-input-smoke.py` |

## Orden de lectura

1. [`01-arranque-y-abi.md`](tecnica/01-arranque-y-abi.md): cómo arranca y qué
   contrato expone.
2. [`02-procesos-scheduler-senales.md`](tecnica/02-procesos-scheduler-senales.md):
   cómo se ejecuta y se comunica un proceso.
3. [`03-memoria-y-page-cache.md`](tecnica/03-memoria-y-page-cache.md) y
   [`04-ipc-terminal-proc.md`](tecnica/04-ipc-terminal-proc.md): memoria,
   espera, IPC y terminal.
4. [`05-vfs-y-descriptores.md`](tecnica/05-vfs-y-descriptores.md): ficheros,
   montajes y descriptores.
5. [`06-virtio.md`](tecnica/06-virtio.md): índice de drivers, block layer y
   red (subpáginas `01-blk`, `02-rng`, `03-9p`, `04-net` y `05-gpu`).
6. [`07-testing-y-panic.md`](tecnica/07-testing-y-panic.md): verificación.
7. [`08-proximos-pasos.md`](tecnica/08-proximos-pasos.md): deuda y hoja de
   ruta.
8. [`09-nvme.md`](tecnica/09-nvme.md): NVMe real sobre QEMU.
9. [`10-xhci-input.md`](tecnica/10-xhci-input.md): xHCI real y teclado USB
   sobre QEMU.
10. [`11-input-evdev.md`](tecnica/11-input-evdev.md): superficie evdev
    (`/dev/input/event0`) y sus límites.

## Mantenimiento

Los archivos de `tecnica/` se dividen por dominio cuando superan unas 400-600
líneas; no añadas secciones nuevas al índice. Cuando un dominio se parte, el
archivo original queda como índice y el detalle pasa a un subdirectorio con una
subpágina por tema (ver `01-arranque-y-abi/`, `02-procesos-scheduler-senales/`,
`05-vfs-y-descriptores/`, `06-virtio/` y `07-testing-y-panic/`; fuera de
`tecnica/`, `../11-deuda-y-limites.md` sigue el mismo patrón). Al cambiar un
mecanismo, actualiza su archivo o subpágina de dominio y, si el cambio afecta
al ABI, la tabla de [`../README.md`](../README.md). Al crear o mover módulos,
actualiza [`estructura.md`](estructura.md).
