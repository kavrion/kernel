# kernel — documentación técnica

Índice de la documentación técnica del crate `kernel`. El detalle vive en
[`tecnica/`](tecnica/), dividido por dominio; este archivo solo orienta la
lectura y enlaza cada bloque. El mapa de código está en
[`estructura.md`](estructura.md) y el resumen rápido en [`04-arranque-y-abi.md`](04-arranque-y-abi.md).

## Archivos

| Archivo | Contenido | Cuándo usarlo |
|---|---|---|
| [`tecnica/01-arranque-y-abi.md`](tecnica/01-arranque-y-abi.md) | Propósito, arranque UEFI/initramfs/ring 3, inventario ACPI/DMAR, KMA-M0, entrada nativa, tabla y semántica de syscalls (`*at` con `dirfd`, `mknod`/FIFOs, xattrs, `flock`, `fsync`/`fdatasync`, `futimens`, `getrandom` con flags, eventfd, sockets 41-55 con timestamps/credenciales/`SCM_RIGHTS` cross-slot compartido/netlink y opciones de buffer), mutaciones locales, `ioctl`/`termios2`, `Metadata`/`stat`/`statx` y relojes | Arranque, ACPI/DMAR, ABI, flags, errores o relojes |
| [`tecnica/02-procesos-scheduler-senales.md`](tecnica/02-procesos-scheduler-senales.md) | Tabla de procesos, scheduler y preempción, CFS-like, FPU, `fork`/`clone`/hilos, cwd, señales y stop/continue, grupos y sesiones, `execve`, TLS, stack SysV y `exit`/`wait4` | Procesos, planificación, señales o `execve` |
| [`tecnica/03-memoria-y-page-cache.md`](tecnica/03-memoria-y-page-cache.md) | Ventanas de usuario (región alta de 256 MiB, intérprete, main `ET_DYN` alto, mmap y pila), `brk`, `mmap`/VMAs (256) con lock de colocación e inserción, `munmap`/`mprotect`, `mremap` (grow/shrink/move/`MREMAP_FIXED`/`DONTUNMAP`), `PROT_NONE`, page cache compartida de 4096 páginas (16 MiB) con LRU O(log n), pins y PTEs `SHARED`, bypass de lecturas `>= 128 KiB`, loader dinámico y static PIE (`ET_DYN` sin `PT_INTERP`) | Memoria de usuario, mapeos, `mremap`, static PIE o page cache |
| [`tecnica/04-ipc-terminal-proc.md`](tecnica/04-ipc-terminal-proc.md) | `poll`/`ppoll`/`epoll` (`EPOLLET` por registro, `EPOLLONESHOT`), `PollState`, readiness de eventfd, `Pending::NetRead`, wake de red, futex privado, pipes (`splice` limitado, sin `tee`), PTY y job control, `/dev/tty`, `/proc` dinámico y límites de IPC/terminal | Espera, red, IPC, terminal o `/proc` |
| [`tecnica/05-vfs-y-descriptores.md`](tecnica/05-vfs-y-descriptores.md) | VFS, montajes (ext4 por fuente, 9p RW en `/host` y overlay persistente `/persist`), nodos de bloque en `/dev`, nodos de carácter dinámicos y `/dev/dri/card0`/`renderD128`, inotify por identidad `(fs_key, ino)`, metadatos/`Metadata`, enlaces y mutaciones locales, `fchdir`, `dirfd` real, FIFOs y capa de descriptores (`O_RDWR` con `PipeDual`), `FdObject::Socket`/`Eventfd`, `fd_dup_from` para compartir el mismo `FdObject` entre slots, xattrs, `flock` (clave por inodo, también nodos de carácter y FIFOs), overlay escribible (hard links, rename de ficheros y xattrs), tabla de descriptores, read-through con bypass `>= 128 KiB`, `fstat`/`getdents`, límites y deuda de modularización | VFS, nodos de bloque, montajes, enlaces, metadatos, inotify, FIFOs, sockets, eventfd, xattrs, locks o descriptores |
| [`tecnica/06-virtio.md`](tecnica/06-virtio.md) | Índice del bloque virtio con subpáginas por driver: virtio-blk, virtio-rng, virtio-9p y virtio-net legacy, más virtio-gpu/DRM moderno; colas, peticiones, API, registro `vda`/`vdaN`, integración con ext4/9p/VFS, pila de red y límites | Drivers virtio, block layer, 9p o red |
| [`tecnica/07-testing-y-panic.md`](tecnica/07-testing-y-panic.md) | Panic handler, tests de host, smokes QEMU (`fbcon`, `net`, `tcp`, `9p` RW, `partition`, `nvme`, `mknod`, `fsat`, `xattrflock`, overlay, `xpm` local, `xpm-net` y `persist`), matriz y criterios de aceptación | Añadir tests o validar un cambio |
| [`tecnica/08-proximos-pasos.md`](tecnica/08-proximos-pasos.md) | Hoja de ruta por dominio tras F2.1, estado de F3 y cierre de F3.1-a/b/c, F3.2 (red virtual), F3.2-a (sync/búsqueda HTTP de xpm), F3.3-a/b/c y F3.4 (xpm local y `/persist`); siguiente ext4 RW, virtio-fs, descarga/instalación HTTP de paquetes, TLS/GPG, `xpm-aur` y deuda de red/servidor TCP | Planificar el siguiente bloque |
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
subpágina por tema (ver `06-virtio/`). Al cambiar un mecanismo, actualiza su
archivo de dominio y, si el cambio afecta al ABI, la tabla de
[`../README.md`](../README.md). Al crear o mover módulos, actualiza
[`estructura.md`](estructura.md).
