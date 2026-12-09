# 08 — Próximos pasos

Hoja de ruta técnica pendiente tras F2.1 y el estado actual de F3. Agrupa las
tareas por dominio; los límites vigentes están en los archivos 01 a 07.

## Syscalls y userland

1. F3.1-a cubre `mkdir`/`mkdirat`/`rmdir`, `symlink`/`link`/`rename`,
   `readlink`, `chmod`/`chown`/`utimensat` y los metadatos de `stat`/`statx`.
   F3.1-b añade `dirfd` real en las variantes `*at`, xattrs `user.*` en tmpfs
   (188-199) y `flock` advisory con bloqueo real. F3.1-c cierra
   `mknod`/`mknodat` (133/259) y los FIFOs con nombre: tmpfs crea ficheros
   regulares vacíos y FIFOs, el VFS aplica el guard `RDONLY` y `fd/fifo.rs`
   comparte un `Pipe` por inodo con `O_RDONLY`/`O_WRONLY` y `O_NONBLOCK`.
   Overlay añade hard links con copy-up, rename de ficheros con whiteouts y
   xattrs; el rename de directorios sigue en `-EXDEV`.
2. Quedan `fchdir` (81), `statfs` (137), `faccessat2` (439), `openat2` (437) y
   `fchmodat2` (452); los locks POSIX de `fcntl` (`F_SETLK`/`F_SETLKW`/
   `F_GETLK`); `O_RDWR` de FIFO y `mknod` de char/block/socket; el rename de
   directorios en overlay, la unificación de los alias lower no copiados y el
   workdir transaccional. El `dirfd` actual guarda la ruta absoluta al abrir;
   un rename de directorio o un cambio de montaje puede dejarla obsoleta, y no
   hay resolución por dentry.
3. `fcntl` completo (locks, flags) y pipes avanzados (`splice`/`tee`,
   `F_SETPIPE_SZ`); la tabla por proceso, los pipes básicos, los FIFOs con
   nombre y `flock` ya están.
4. Resolución de symlinks en el path walk (`MAX_SYMLINKS`), permisos POSIX
   reales, aplicación del `umask`, `siginfo`/`sigaltstack` y señales síncronas
   de hardware. En overlay faltan ACLs/opaque dirs/redirect, rename de
   directorios y workdir transaccional; symlink, copy-up de datos/metadatos/
   xattrs, hard links y rename de ficheros ya están.
5. `copy_from_user`/`copy_to_user` con tratamiento de fallos de página.
6. Inicialización ordenada de servicios (initcalls).

## Memoria y page cache

- Contabilidad del heap: arena fija de 64 MiB con free-list (sin crecimiento
  ni compactación de fragmentos).
- Page cache: sin writeback, sin páginas sucias y sin `MAP_SHARED` escribible;
  la compartición se limita a inodos inmutables con `cache_sharable`.

## IPC, futex y terminal

- Futex compartido, `REQUEUE`/`WAKE_OP`/timeouts y procesamiento de la robust
  list en `exit`.
- `epoll` avanzado (`EPOLLET`, `EPOLLONESHOT`, `eventfd`, anidamiento),
  `rseq`/`pselect` completos y calibración del tick para timeouts reales.
- El bloqueo de `wait4`, pipes, PTY, futex privado, `poll`/`epoll` y `flock` ya
  está implementado; `flock` usa `Pending::Flock` y libera el owner al cerrar
  el último duplicado.

## Scheduler

- EEVDF real (deadline y slice objetivo) sobre el mismo `vruntime`.
- Syscall `nice`/`setpriority` y pesos por proceso.
- Runqueue por CPU, balanceo SMP e IPI de reschedule.
- Tickless y medición del tiempo real de CPU (no 1 tick = 1 unidad).
- Quantum configurable; el bloqueo de `wait4`, pipes, PTY y futex privado ya
  usa `Pending`.
- Scheduler fair y SMP como cierre de la línea de planificación.

## Virtio, block layer y F3

1. F3.1-a (metadatos y enlaces locales), F3.1-b (`dirfd` real, xattrs y
   `flock`) y F3.1-c (`mknod`/FIFOs y overlay con hard links, rename de
   ficheros y xattrs) están cerrados. El siguiente bloque es F3.2 red; para F3
   quedan además 9p/virtio-fs, ext4 RW con journal replay, nodos de block
   device en el VFS y la integración `xpm`/`xpm-aur`. En block layer faltan
   IRQ/MSI-X, transporte moderno, writeback/flush y liberación de los frames
   DMA; la page cache compartida ya cubre mmap RO/RX y `MAP_SHARED` RO.
2. El overlay actual soporta whiteouts, copy-up de datos/metadatos/xattrs,
   symlink, hard links, rename de ficheros y `chmod`/`chown`/`utimensat`; no
   tiene ACLs, opaque dirs, redirect, rename de directorios ni workdir
   transaccional.
3. Los drivers virtio siguen limitados al transporte legacy 0.9, polling, una
   petición en vuelo y DMA sin liberación (ver `06-virtio.md`).
