# kernel — documentación técnica

Índice de la documentación técnica del crate `kernel`. El detalle vive en
[`tecnica/`](tecnica/), dividido por dominio; este archivo solo orienta la
lectura y enlaza cada bloque. El mapa de código está en
[`estructura.md`](estructura.md) y el resumen rápido en [`../README.md`](../README.md).

## Archivos

| Archivo | Contenido | Cuándo usarlo |
|---|---|---|
| [`tecnica/01-arranque-y-abi.md`](tecnica/01-arranque-y-abi.md) | Propósito, arranque UEFI/initramfs/ring 3, entrada nativa, tabla y semántica de syscalls (`*at` con `dirfd`, `mknod`/FIFOs, xattrs, `flock`, sockets 41-53), mutaciones locales, `ioctl`/`termios2`, `Metadata`/`stat`/`statx` y relojes | Arranque, ABI, flags, errores o relojes |
| [`tecnica/02-procesos-scheduler-senales.md`](tecnica/02-procesos-scheduler-senales.md) | Tabla de procesos, scheduler y preempción, CFS-like, FPU, `fork`/`clone`/hilos, cwd, señales y stop/continue, grupos y sesiones, `execve`, TLS, stack SysV y `exit`/`wait4` | Procesos, planificación, señales o `execve` |
| [`tecnica/03-memoria-y-page-cache.md`](tecnica/03-memoria-y-page-cache.md) | Ventanas de usuario, `brk`, `mmap`/VMAs, `munmap`/`mprotect`, `PROT_NONE`, page cache compartida con pins y PTEs `SHARED`, loader dinámico | Memoria de usuario, mapeos o page cache |
| [`tecnica/04-ipc-terminal-proc.md`](tecnica/04-ipc-terminal-proc.md) | `poll`/`ppoll`/`epoll`, `Pending::NetRead`, wake de red, futex privado, pipes, PTY y job control, `/dev/tty`, `/proc` dinámico y límites de IPC/terminal | Espera, red, IPC, terminal o `/proc` |
| [`tecnica/05-vfs-y-descriptores.md`](tecnica/05-vfs-y-descriptores.md) | VFS, montajes, metadatos/`Metadata`, enlaces y mutaciones locales, `dirfd` real, FIFOs y capa de descriptores, `FdObject::Socket`, xattrs, `flock`, overlay escribible (hard links, rename de ficheros y xattrs), tabla de descriptores, `fstat`/`getdents`, límites y deuda de modularización | VFS, enlaces, metadatos, FIFOs, sockets, xattrs, locks o descriptores |
| [`tecnica/06-virtio.md`](tecnica/06-virtio.md) | virtio-blk, virtio-rng y virtio-net legacy, colas, peticiones, API, integración con ext4/VFS, pila de red y límites | Drivers virtio, block layer o red |
| [`tecnica/07-testing-y-panic.md`](tecnica/07-testing-y-panic.md) | Panic handler, tests de host, smokes QEMU (`net`, `tcp`, `mknod`, `fsat`, `xattrflock`, overlay), matriz y criterios de aceptación | Añadir tests o validar un cambio |
| [`tecnica/08-proximos-pasos.md`](tecnica/08-proximos-pasos.md) | Hoja de ruta por dominio tras F2.1, estado de F3 y cierre de F3.1-a/b/c y F3.2-a/b/c; siguiente F3.3 (9p/virtio-fs, block device nodes, ext4 RW y `xpm`) | Planificar el siguiente bloque |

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
