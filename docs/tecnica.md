# kernel — documentación técnica

Índice de la documentación técnica del crate `kernel`. El detalle vive en
[`tecnica/`](tecnica/), dividido por dominio; este archivo solo orienta la
lectura y enlaza cada bloque. El mapa de código está en
[`estructura.md`](estructura.md) y el resumen rápido en [`../README.md`](../README.md).

## Archivos

| Archivo | Contenido | Cuándo usarlo |
|---|---|---|
| [`tecnica/01-arranque-y-abi.md`](tecnica/01-arranque-y-abi.md) | Propósito, arranque UEFI/initramfs/ring 3, KMA-M0, entrada nativa, tabla y semántica de syscalls (`*at` con `dirfd`, `mknod`/FIFOs, xattrs, `flock`, `fsync`/`fdatasync`, `futimens`, `getrandom` con flags, eventfd, sockets 41-53 y `getsockopt`), mutaciones locales, `ioctl`/`termios2`, `Metadata`/`stat`/`statx` y relojes | Arranque, ABI, flags, errores o relojes |
| [`tecnica/02-procesos-scheduler-senales.md`](tecnica/02-procesos-scheduler-senales.md) | Tabla de procesos, scheduler y preempción, CFS-like, FPU, `fork`/`clone`/hilos, cwd, señales y stop/continue, grupos y sesiones, `execve`, TLS, stack SysV y `exit`/`wait4` | Procesos, planificación, señales o `execve` |
| [`tecnica/03-memoria-y-page-cache.md`](tecnica/03-memoria-y-page-cache.md) | Ventanas de usuario (región alta de 256 MiB, intérprete, main `ET_DYN` alto, mmap y pila), `brk`, `mmap`/VMAs (256) con lock de colocación e inserción, `munmap`/`mprotect`, `PROT_NONE`, page cache compartida con pins y PTEs `SHARED`, loader dinámico | Memoria de usuario, mapeos o page cache |
| [`tecnica/04-ipc-terminal-proc.md`](tecnica/04-ipc-terminal-proc.md) | `poll`/`ppoll`/`epoll`, readiness de eventfd, `Pending::NetRead`, wake de red, futex privado, pipes, PTY y job control, `/dev/tty`, `/proc` dinámico y límites de IPC/terminal | Espera, red, IPC, terminal o `/proc` |
| [`tecnica/05-vfs-y-descriptores.md`](tecnica/05-vfs-y-descriptores.md) | VFS, montajes (ext4 por fuente, 9p RW en `/host` y overlay persistente `/persist`), nodos de bloque en `/dev`, metadatos/`Metadata`, enlaces y mutaciones locales, `dirfd` real, FIFOs y capa de descriptores, `FdObject::Socket`/`Eventfd`, xattrs, `flock`, overlay escribible (hard links, rename de ficheros y xattrs), tabla de descriptores, `fstat`/`getdents`, límites y deuda de modularización | VFS, nodos de bloque, montajes, enlaces, metadatos, FIFOs, sockets, eventfd, xattrs, locks o descriptores |
| [`tecnica/06-virtio.md`](tecnica/06-virtio.md) | virtio-blk, virtio-rng, virtio-net y virtio-9p legacy, colas, peticiones, API, registro `vda`/`vdaN`, integración con ext4/9p/VFS, pila de red y límites | Drivers virtio, block layer, 9p o red |
| [`tecnica/07-testing-y-panic.md`](tecnica/07-testing-y-panic.md) | Panic handler, tests de host (498/1393), smokes QEMU (`fbcon`, `net`, `tcp`, `9p` RW, `partition`, `mknod`, `fsat`, `xattrflock`, overlay, `xpm` local, `xpm-net` y `persist`), matriz y criterios de aceptación | Añadir tests o validar un cambio |
| [`tecnica/08-proximos-pasos.md`](tecnica/08-proximos-pasos.md) | Hoja de ruta por dominio tras F2.1, estado de F3 y cierre de F3.1-a/b/c, F3.2 (red virtual), F3.2-a (sync/búsqueda HTTP de xpm), F3.3-a/b/c y F3.4 (xpm local y `/persist`); siguiente ext4 RW, virtio-fs, descarga/instalación HTTP de paquetes, TLS/GPG, `xpm-aur` y deuda de red/servidor TCP | Planificar el siguiente bloque |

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
5. [`06-virtio.md`](tecnica/06-virtio.md): drivers, block layer y red.
6. [`07-testing-y-panic.md`](tecnica/07-testing-y-panic.md): verificación.
7. [`08-proximos-pasos.md`](tecnica/08-proximos-pasos.md): deuda y hoja de
   ruta.

## Mantenimiento

Los archivos de `tecnica/` se dividen por dominio cuando superan unas 400-600
líneas; no añadas secciones nuevas al índice. Al cambiar un mecanismo,
actualiza su archivo de dominio y, si el cambio afecta al ABI, la tabla de
[`../README.md`](../README.md). Al crear o mover módulos, actualiza
[`estructura.md`](estructura.md).
