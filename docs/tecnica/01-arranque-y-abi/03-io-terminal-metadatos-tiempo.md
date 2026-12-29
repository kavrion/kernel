# I/O, terminal, metadatos y tiempo

[← Índice](../01-arranque-y-abi.md) · [Anterior: Entrada y syscalls](02-entrada-y-syscalls.md)

## I/O vectorizado y fcntl

`readv` (19) y `writev` (20) usan el `struct iovec` de Linux x86_64:

```text
offset 0: iov_base u64
offset 8: iov_len  u64
tamaño:   16 bytes
```

Procedimiento común:

1. `iovcnt > 1024` devuelve `-EINVAL`; `iovcnt == 0` devuelve 0 antes de validar
   el descriptor.
2. `fd` se resuelve en la tabla del proceso actual con `fd_access`: un fd
   cerrado o con la dirección incorrecta (leer un 1/2 sin redirigir, escribir
   un 0) devuelve `-EBADF`; el objeto decide si es consola o fichero, de modo
   que `dup2` cambia el destino sin tocar el número de fd.
3. Cada `iovec` se lee con `read_user_u64` (dos lecturas de 8 bytes), con
   `index * 16` y `array + offset` comprobados; un puntero nulo, fuera de
   `USER_BASE..USER_LIMIT` o que cruza `USER_LIMIT` devuelve `-EFAULT`.
4. Se validan todos los buffers no vacíos antes de transferir (`user_slice` o
   `user_slice_mut`, que también comprueban `base + len`). Un `iov_len == 0` se
   salta sin tocar `iov_base`.
5. Si el descriptor es un socket, `writev` reúne los iovecs en un solo mensaje
   (`collect_*`) y `readv` lee un mensaje y lo esparce por los iovecs; así un
   datagrama de `uid`/`gid`/nombre de unidad de systemd no se divide en tres
   datagramas. Para el resto de descriptores se recorren en orden acumulando
   con `checked_add`; si una escritura o lectura devuelve menos que `len`, el
   bucle corta y se devuelve el total. En `readv`, un 0 en la primera lectura
   es el único caso que devuelve 0.

`fcntl` (72) mantiene el bit close-on-exec de cada descriptor. `flock` (73) es
una llamada aparte con su propia tabla por open-file-description (incluye
inodos no regulares de devtmpfs como `/dev/console` y FIFOs con nombre); los locks
POSIX de `fcntl` (`F_SETLK`/`F_SETLKW`/`F_GETLK`) validan el descriptor y el
`struct flock` de 32 bytes (`l_type`/`l_whence`) y `F_GETLK` informa `F_UNLCK`,
sin conflictos entre procesos todavía; así libc utmp/wtmp y `lckpwdf` no fallan
con `-EINVAL`.
`F_GETFL`/`F_SETFL` actualizan `O_NONBLOCK` en pipes (incluido el extremo dual
`O_RDWR` de un FIFO, que lo aplica a ambas direcciones), PTY, eventfd,
sockets de red, consola (`FdObject::Console`) y ficheros regulares
(`FileObject`); el flag vive en la descripción abierta y se comparte por
`dup`/`fork`, y `FIONBIO` (0x5421) usa el mismo camino. Un `read` no bloqueante
sobre pipe/consola sin datos devuelve `-EAGAIN`.

| cmd | valor | resultado |
|---|---|---|
| `F_DUPFD` | 0 | duplica en el menor fd >= `arg` |
| `F_GETFD` | 1 | 0 o `FD_CLOEXEC` (1) |
| `F_SETFD` | 2 | fija `FD_CLOEXEC` con `arg & 1`; resto de bits ignorados |
| `F_GETFL` | 3 | flags de estado; `O_NONBLOCK` en pipes/PTY/eventfd/sockets/consola/ficheros; `-EBADF` si no |
| `F_SETFL` | 4 | fija `O_NONBLOCK` en pipes/PTY/eventfd/sockets/consola/ficheros; `-EBADF` si no |
| `F_DUPFD_CLOEXEC` | 1030 | como `F_DUPFD`, con CLOEXEC en el nuevo fd |
| `F_GETLK` | 5 | lee y valida `struct flock`; escribe `l_type = F_UNLCK` (sin conflictos) |
| `F_SETLK` / `F_SETLKW` | 6 / 7 | leen y validan `struct flock`; devuelven 0 sin bloquear ni crear locks |
| `F_OFD_GETLK` | 36 | como `F_GETLK` para locks OFD; escribe `F_UNLCK` |
| `F_OFD_SETLK` / `F_OFD_SETLKW` | 37 / 38 | leen y validan `struct flock`; devuelven 0 (sin tabla de conflictos OFD todavía) |
| otro | | `-EINVAL` |

`arg` se usa como `min` en `F_DUPFD*` y como máscara en `F_SETFD`; en los
locks POSIX es un puntero a `struct flock` de 32 bytes que se valida con los
helpers de usuario. No hay conflictos POSIX reales, leases ni flags avanzados;
`flock` (73) tiene una tabla aparte y se documenta en
`05-vfs-y-descriptores.md`.
La mecánica de `poll`/`ppoll`/`epoll` y sus deadlines se detalla en
`04-ipc-terminal-proc.md`.

## ioctl, termios y terminal

`ioctl` (16) atiende los descriptores de consola, los nodos devtmpfs
`console`/`tty` clasificados con `Inode::is_terminal()` y los PTY. El modelo
neutral de terminal (`TerminalConfig`, `WindowSize`, `ControlChar(s)`) vive
en `repos/services/src/console/terminal.rs`; la traducción `termios`/`termios2`
e ioctls Linux está en `repos/abi-linux/src/dispatch/io/console.rs`. El estado
de la consola es global (`crate::console`); cada `PtyPair` guarda su propio
`Termios`, `WinSize`, pgrp y sesión. Un fd de fichero normal devuelve `-ENOTTY` y uno cerrado `-EBADF`.

`TIOCGWINSZ` (0x5413) escribe 8 bytes del `WinSize` real (24x80 por defecto) y
`TIOCSWINSZ` (0x5414) lo reemplaza; si algún campo cambia, se encola `SIGWINCH`
al pgrp de primer plano (`pgrp > 0`):

```text
ws_row u16=24  ws_col u16=80  ws_xpixel u16=0  ws_ypixel u16=0
```

`TCGETS` (0x5401) escribe el `struct termios` x86_64 de 60 bytes vigente:

```text
offset 0   c_iflag  u32  = 0x100 (ICRNL)
offset 4   c_oflag  u32  = 0x1   (OPOST)
offset 8   c_cflag  u32  = 0
offset 12  c_lflag  u32  = 0x803b (ISIG|ICANON|ECHO|ECHOE|ECHOK|IEXTEN)
offset 16  c_line   u8   = 0
offset 17  c_cc     [u8;32] con VMIN=1, VTIME=0 y el resto 0
offset 52  c_ispeed u32  = 0x0f (B38400)
offset 56  c_ospeed u32  = 0x0f (B38400)
```

`TCSETS`/`TCSETSW`/`TCSETSF` (0x5402/0x5403/0x5404) validan 60 bytes y
reemplazan el estado. `TCGETS2`/`TCSETS2`/`TCSETSW2`/`TCSETSF2`
(0x802c542a/0x402c542b/0x402c542c/0x402c542d) usan `termios2`, el ABI de 44
bytes que esperan glibc y bash:

```text
offset 0   c_iflag u32   offset 4   c_oflag u32
offset 8   c_cflag u32   offset 12  c_lflag u32
offset 16  c_line  u8    offset 17  c_cc[19]
offset 36  c_ispeed u32  offset 40  c_ospeed u32
```

`TCSETSF`/`TCSETSF2` vacían además la entrada. `TCFLSH` (0x540B) acepta los
selectores `TCIFLUSH`/`TCOFLUSH`/`TCIOFLUSH` (0/1/2): en consola es no-op y en
PTY vacía la cola de entrada, la de salida o ambas; otro valor `-EINVAL`.
`TIOCGPGRP` (0x540F) escribe el pgrp de primer plano como `i32` y `TIOCSPGRP`
(0x5410) lo fija (`pgrp > 0`); en un PTY con sesión asignada se exige que el
llamador pertenezca a esa sesión y que el pgrp exista en ella, o `-EPERM`.
`TIOCGSID` (0x5429) devuelve el `sid` del terminal (`-ENOTTY` si no tiene
sesión) en consola y PTY. `TIOCSCTTY` (0x540E) exige que el llamador sea líder
de sesión o `arg == 1` con `CAP_SYS_ADMIN`; asigna el par (o la consola) como
terminal de control y con otro `sid` ya asignado solo se acepta `arg == 1`.
`TIOCNOTTY` (0x5422) lo retira (en consola limpia `pgrp`/`sid` si el llamador
es líder de la sesión dueña; en el resto es no-op). `TIOCVHANGUP` (0x5437) es
no-op aceptado para `TTYVHangup=` de systemd. `TIOCGPTN`/`TIOCSPTLCK` operan
sobre el maestro. `/dev/tty` se resuelve en `fd_open` contra la tabla `CTTY` de
`repos/services/src/process/tty.rs` (indexada por el slot del líder de sesión) y cae al nodo
de consola si la sesión no tiene PTY; `setsid` limpia la entrada.

La consola aplica la disciplina canónica de terminal (`ICANON`/`ECHO`/`ECHOE`/
`ECHOK`/`ICRNL`/`ISIG`, `VMIN=1`, `VTIME=0`): la lectura edita la línea en el
kernel, hace eco, consume `VINTR`/`VQUIT`/`VSUSP` y, si no hay bytes listos,
duerme con `Pending::ConsoleRead` mientras el sondeo UART la despierta. Los
nodos de devtmpfs `console`, `tty`, `tty0` (`4:0`), `tty1` (`4:1`) y `ttyS0`
(`4:64`) comparten callbacks y estado de termios, de modo que `getty@tty1`
puede abrir su alias.

La semántica de `ISIG`, las reglas de fondo del esclavo y el job control PTY
se detallan en `04-ipc-terminal-proc.md`.

## Metadatos VFS y `struct stat`

`abi-linux` define `Stat` con el layout Linux x86_64 exacto (144 bytes,
alineación 8), con `Timespec` reexportado del contrato neutral:

```text
0   st_dev u64       8   st_ino u64       16  st_nlink u64
24  st_mode u32      28  st_uid u32       32  st_gid u32
36  __pad0 u32       40  st_rdev u64      48  st_size i64
56  st_blksize i64   64  st_blocks i64    72  st_atim Timespec
88  st_mtim Timespec 104 st_ctim Timespec 120 __unused [i64; 3]
```

`vfs::Metadata` es el subconjunto portable
`{ dev, rdev, ino, mode, size, uid, gid, nlink, atime, mtime, ctime }` que
produce `kernel-fs`; `dev`/`rdev` usan `kernel_fs::vfs::device_number`
(`(major << 32) | minor`). `stat_path(path)`:

1. rechaza el path vacío con `InvalidArgument` (`-EINVAL`);
2. resuelve la ruta con `kernel_fs::path::resolve_at("/", path)` para las
   llamadas directas y tests; el dispatcher ya entrega rutas absolutas
   resueltas contra el cwd del proceso;
3. resuelve el path absoluto con el `Vfs` global y devuelve `metadata_for`:
   `ino/mode/size`, uid/gid/nlink y los tres timestamps del `Inode` (el modo
   incluye los bits `S_IF*`).

tmpfs implementa los getters con `FileMeta` y devuelve valores reales; overlay
los delega en upper o lower; cpio, ext4, devfs y procfs heredan los defaults del
trait (`uid = gid = 0`, `nlink = 1`, timestamps `{0,0}`). `stat_fd(fd)` no toma
el lock del VFS:
resuelve el fd en la tabla del proceso actual; consola/PTY devuelven
`S_IFCHR | 0o620` con la metadata sintética, pipe/epoll `S_IFIFO | 0o600`, y un
fichero lee `metadata_for(&**file.inode())`. Un fd cerrado o fuera de rango
devuelve `-EBADF`. `access_path_mode` resuelve el path con las credenciales del
proceso y aplica DAC POSIX (R/W/X, root/capabilities). La vista de `fstat` por
tipo de descriptor se completa en `05-vfs-y-descriptores.md`.

`newfstatat` y `faccessat` comparten `metadata_at(dirfd, path, flags)`.
Además, `stat`/`lstat`, `readlink`, `access` y `access_path_mode` reconocen los paths
mágicos `/proc/{self,<pid>}/ns/{mnt,uts}` antes del path walk normal (incluido
`AT_FDCWD`), con metadata de symlink y target `mnt:[id]`/`uts:[id]`;
`AT_FDCWD` cubre cualquier ruta, un `dirfd` de directorio real resuelve la ruta
relativa contra su ruta absoluta y una ruta absoluta ignora el descriptor. Un
fd cerrado devuelve `-EBADF` y uno que no es directorio `-ENOTDIR`; un
`FileObject` interno sin ruta cae en `-EINVAL`. Con el path vacío, `newfstatat`
exige `AT_EMPTY_PATH` (0x1000) y hace `stat_fd(dirfd)`; sin el flag devuelve
`-ENOENT`. `faccessat` no tiene flags, así que el path vacío también es
`-ENOENT`. El path walk sí resuelve symlinks (`MAX_SYMLINKS = 40`): `stat`
sigue el enlace final, `lstat`/`AT_SYMLINK_NOFOLLOW` no, y `statx` reporta el
inodo del enlace solo con `AT_SYMLINK_NOFOLLOW`. La ruta del descriptor se copia al abrir y puede quedar obsoleta tras un
rename de directorio o un cambio de montaje.

`stat_to_abi(meta)` construye el `Stat`: `st_ino`, `st_mode` (tipo incluido),
`st_size`, `st_nlink`/`st_uid`/`st_gid` y `st_atim`/`st_mtim`/`st_ctim` desde
`Metadata`, `st_blksize = 4096`, `st_blocks = (size + 511) / 512`,
`st_dev`/`st_rdev` traducidos desde `Metadata::dev`/`rdev` con
`encode_linux_dev` (`abi-linux/src/dispatch/fs/meta.rs`) y `__unused` a cero.
`statx_to_abi` aplica el mismo criterio a `stx_nlink`, `stx_uid`, `stx_gid` y
los tres `stx_*time`. La
escritura usa `user_slice_mut(size_of::<Stat>())` y
`core::ptr::write_unaligned`, porque el buffer de usuario solo garantiza
alineación a byte.

## Relojes y tiempo monótono

Las syscalls de tiempo leen `kernel_core::arch::monotonic_nanos()`: el TSC
calibrado una vez contra el PIT canal 2 durante `timer::init` (API de
`kernel_core::arch::init_clock`/`monotonic_duration`), legible con `IF=0`. Si la
calibración falla cae al fallback de `timer::ticks()` con
`TIMER_TICKS_PER_SEC = 100` (nominal, no medida). El reloj calibrado no se
congela en syscalls ni en ventanas con interrupciones enmascaradas.

- `CLOCK_REALTIME` (0) y `CLOCK_REALTIME_COARSE` (5) suman al reloj monótono el
  epoch Unix instalado en el arranque desde el CMOS RTC
  (`kernel_core::time::set_realtime_epoch`) con precisión de nanosegundos; si
  el RTC falta o es inválido queda el epoch de respaldo `1_767_225_600`
  (2026-01-01T00:00:00Z);
- `CLOCK_MONOTONIC` (1), `MONOTONIC_RAW` (4), `MONOTONIC_COARSE` (6),
  `BOOTTIME` (7), `PROCESS_CPUTIME_ID` (2) y `THREAD_CPUTIME_ID` (3) parten de
  0; los dos últimos son una aproximación con el mismo reloj global, no tiempo
  de CPU real;
- `clock_getres` informa del periodo del TSC calibrado (normalmente 1 ns), de
  un tick nominal (10 ms) en el fallback y de 1 ms para los `*_COARSE`;
- `gettimeofday` y `time` derivan del mismo reloj REALTIME;
- `nanosleep`/`clock_nanosleep` validan clockid, flags (`0` o `TIMER_ABSTIME`)
  y `timespec` (`tv_sec >= 0`, `0 <= tv_nsec < 1e9`), bloquean con un deadline
  monótono sobre `Pending::Poll` con `nfds=0` y devuelven 0 al vencer o `-EINTR`
  con el restante escrito en `remain` (los relativos) al volver del handler.
- `timer_create`/`timer_settime`/`timer_gettime`/`timer_getoverrun`/
  `timer_delete` implementan timers POSIX en una tabla fija por tgid; su
  vencimiento se procesa en `take_expired_timers` (hook de timer y de salida)
  y `next_alarm_deadline` incluye el deadline más cercano para el idle.

Los `timerfd`, `ITIMER_REAL`/`alarm`, `sysinfo` y `/proc/uptime` usan el mismo
reloj monótono calibrado. Los timeouts de `poll`/`epoll`, el quantum del
scheduler y el contador `timer::ticks()` siguen en ticks nominales del LAPIC:
`timerfd::next_tick_deadline` y `next_alarm_deadline` convierten el restante en
nanosegundos a ticks solo en esa frontera de despertar. El tiempo real por
tick LAPIC se mide una vez con 32 ticks contra el TSC; antes, los 100 Hz
nominales hacían que `nanosleep`/`poll` despertaran ~6 veces antes en KVM.
`nanosleep` y `clock_nanosleep` duermen con esa misma infraestructura de
deadlines sin busy-wait.
