# 05 — VFS, descriptores y terminal

> Tras el split (2026-12-28), el código físico de `vfs`, `fd`, `process`, `pty`,
> `console` y `page_cache` vive en `repos/services/src/` (`kernel-services`,
> reexportado por `kernel`); el dispatcher Linux de estas llamadas está en
> `repos/abi-linux/src/dispatch/`. El build por defecto de `kernel` es
> native-only.

El detalle canónico del VFS y de los descriptores está en
[tecnica/05-vfs-y-descriptores.md](tecnica/05-vfs-y-descriptores.md); el de la
terminal, `poll`/`epoll` e IPC, en
[tecnica/04-ipc-terminal-proc.md](tecnica/04-ipc-terminal-proc.md); el contrato
`stat`/`statx` y `ioctl`, en
[tecnica/01-arranque-y-abi.md](tecnica/01-arranque-y-abi.md).

## Metadatos, cwd y relojes

`abi-linux` define `struct stat` con el layout Linux x86_64 exacto (144 bytes,
alineación 8), con `Timespec` reexportado del contrato neutral:

```text
offset  campo       tipo          offset  campo       tipo
0       st_dev      u64           8       st_ino      u64
16      st_nlink    u64           24      st_mode     u32
28      st_uid      u32           32      st_gid      u32
36      __pad0      u32           40      st_rdev     u64
48      st_size     i64           56      st_blksize  i64
64      st_blocks   i64           72      st_atim     Timespec
88      st_mtim     Timespec      104     st_ctim     Timespec
120     __unused    [i64; 3]
```

`vfs::Metadata` es el subconjunto portable que produce `kernel-fs`:
`{ dev, rdev, ino, mode, size, uid, gid, nlink, atime, mtime, ctime }`.
`kernel_fs::vfs::device_number`/`device_parts` empaquetan `(major << 32) |
minor` y el perfil Linux convierte a `st_dev`/`st_rdev` con `encode_linux_dev`
en `abi-linux/src/dispatch/fs/meta.rs`. `metadata_for`
consulta los getters del `Inode`; tmpfs guarda los valores reales con
timestamps de reloj de pared (`realtime_epoch` + uptime) actualizados en
creación, `write`, `truncate`, `set_times` y mutaciones de directorio/enlaces, y
overlay delega en upper o lower, mientras que cpio, ext4, devfs y procfs heredan
los defaults del trait (`uid = gid = 0`, `nlink = 1`, timestamps a cero).

`stat_to_abi` rellena `st_ino` y `st_mode` desde el inodo (el modo incluye los
bits de tipo `S_IF*`), `st_nlink`/`st_uid`/`st_gid` y los tres timestamps desde
`Metadata`, `st_blksize = 4096` y `st_blocks = (size + 511) / 512`.
`st_dev` se decodifica desde `Metadata::dev` con `device_parts` (major/minor
neutros) y `st_rdev` desde `Metadata::rdev` para nodos de dispositivo, ambos
con `encode_linux_dev` de `abi-linux/src/dispatch/fs/meta.rs` (`makedev` Linux).
`statx_to_abi` aplica el mismo criterio a `stx_nlink`, `stx_uid`,
`stx_gid`, `stx_atime`, `stx_mtime` y `stx_ctime`; `fstat` sobre consola, PTY,
pipe y epoll mantiene la metadata sintética con esos defaults.

`statx` añade la identidad del montaje: cada `MountPoint` recibe un `id`
monotónico al montarse (nunca 0 y nunca reutilizado) y
`kernel_fs::mount::covering_mount` elige el target más largo que cubre la ruta.
Si el `mask` pide `STATX_MNT_ID` (0x1000) o `STATX_MNT_ID_UNIQUE` (0x4000),
`stx_mnt_id` lleva ese ID y el bit correspondiente se añade a `stx_mask`; ambos
bits comparten valor porque no hay reciclado. El primer campo de
`/proc/self/mountinfo` publica exactamente ese mismo `MountPoint::id()` y el
segundo el ID del montaje visible que lo cubre. `STATX_ATTR_MOUNT_ROOT` se marca
cuando la ruta es el target del montaje, también para `AT_EMPTY_PATH` si el
file descriptor conserva la ruta. Un `dirfd` sintético (pipe, socket, pidfd) no
tiene ruta montada propia: como este kernel no modela `anon_inodefs`, `statx`
usa el montaje raíz como sustituto para que un `STATX_MNT_ID` solicitado siga
siendo distinto de cero.

Cada proceso guarda su cwd en un `Cwd` inline de 256 bytes (`CWD_MAX`), sin
allocación: PID 1 arranca en `/`, `fork` lo copia y `execve` lo conserva, como
Linux. `chdir` resuelve la ruta contra el cwd con
`kernel_fs::path::resolve_at`, normaliza `.`/`..` sin escapar de `/`, exige que
`vfs::stat_path` la vea como directorio (`S_IFMT == S_IFDIR`) y la guarda;
`getcwd` escribe el cwd absoluto más NUL, devuelve la longitud incluido el NUL y falla con
`-ERANGE` si `size < len+1` o `-EFAULT` si el buffer no es válido. `fchdir`
(81) está implementado: exige un descriptor de directorio (`EBADF`/`ENOTDIR`/
`EINVAL`), valida que la ruta caiga dentro del `chroot` (`ENOENT` fuera) y fija
el cwd con la ruta global canónica.

Las rutas de usuario sin `dirfd` pasan por `resolve_user_path`:
`stat`/`lstat`/`access`, `unlink`/`mkdir`/`rmdir`, `chmod`/`chown`, `execve` y
las variantes sin `*at`. `open`/`openat` y las variantes `*at` usan
`resolve_dirfd`: `AT_FDCWD` resuelve contra el cwd, un descriptor de directorio
real resuelve la ruta relativa contra su ruta absoluta guardada y una ruta
absoluta ignora el descriptor aunque sea inválido. Un fd cerrado devuelve
`-EBADF`, un descriptor que no es directorio `-ENOTDIR` y un `FileObject`
interno sin ruta `-EINVAL`. `stat_path` mantiene además su resolución interna
contra `/` para llamadas directas y tests. El path vacío solo se resuelve con
`AT_EMPTY_PATH` (`0x1000`) sobre el propio `dirfd`.

La ruta del `FileObject` se captura al abrir: si el directorio se renombra o se
mueve el montaje después, la resolución relativa puede quedar obsoleta. Es la
limitación conocida del `dirfd` actual; `openat2` acepta `open_how` v0 con la
máscara `RESOLVE_*` 0x3f delegada al path walker (contención/`NO_SYMLINKS`
best-effort) y no hay resolución por `dentry`. El path walk de `kernel-fs` sigue
symlinks (`MAX_SYMLINKS = 40`, `ELOOP`) y tiene variantes `nofollow`;
`stat`/`open` resuelven el enlace final, `lstat`/`readlink`/`O_NOFOLLOW` no, y
`execve` usa el mismo walk del VFS. `statfs`/`fstatfs` (137/138) ya existen y
sirven magics sintéticos coherentes con el tipo de filesystem. Los paths
mágicos `/proc/{self,<pid>}/ns/{mnt,uts}` se resuelven antes del walk en
`stat`/`lstat`, `readlink` y `access`/`faccessat` (`mnt:[id]`/`uts:[id]`) y
`open` devuelve un descriptor de namespace para `setns`.

Los relojes visibles usan el reloj monótono calibrado de `kernel-core`
(`monotonic_nanos`, TSC calibrado contra el PIT; fallback a ticks nominales si
falla la calibración). `CLOCK_REALTIME` suma el epoch del CMOS RTC instalado al
arrancar (`set_realtime_epoch`), con respaldo `1767225600`
(2026-01-01T00:00:00Z); los monótonos parten de 0. `clock_getres` informa del
periodo del TSC (1 ns típico), de un tick nominal en el fallback o de 1 ms para
los `*_COARSE`. `nanosleep`/`clock_nanosleep` validan los argumentos y duermen
con un deadline monótono sobre `Pending::Poll` vacío (sin busy-wait).

`kernel_main` monta un tmpfs en `/` con contenido de demostración:

| Ruta | Tipo | Modo | Contenido |
|---|---|---|---|
| `/` | directorio | 0o755 | raíz del tmpfs |
| `/hello.txt` | fichero | 0o644 | `hello from tmpfs\n` |
| `/motd` | fichero | 0o644 | `welcome to kavrion\n` |
| `/etc`, `/tmp`, `/bin` | directorio | 0o755 | `/bin` expone metadatos ejecutables vacíos de los applets; el ELF real se carga del initramfs |
| `/usr`, `/lib`, `/lib64` | cpio | 0o755 | initramfs read-only (`CpioFs`); con `cache/rootfs` incluye `hello-dyn`, `ld-linux` y `libc` |
| `/dev` | devtmpfs | 0o755 | `null`, `zero`, `full`, `random`, `urandom`, `console`, `tty`, `tty0`, `tty1`, `ttyS0`, `ptmx`, `pts/`, `shm`; `ttyS0`/`tty0`/`tty1` son alias de consola (`4:64`, `4:0`, `4:1`) con los mismos callbacks |
| `/proc` | directorio | 0o555 | target de montaje; el `procfs`/vistas Linux se adjuntan con `mount` o `linux_views::install()` |
| `/overlay` | overlay | 0o755 | demo read/write: lower tmpfs con `hello.txt` y `dir/a`, upper y work tmpfs; los logs son `kernel: overlay ok` o `kernel: overlay error` |

El catálogo de nodos Linux de host de `/dev` que usa el árbol de test vive
solo en `repos/services/src/vfs/state/test_support.rs` (bajo
`cfg(test)`/`test-support`); en producción el catálogo neutral de `kernel-fs`
queda vacío y el perfil Linux instala el suyo desde
`abi-linux/src/linux_views/devfs/`. Las vistas `/proc`, `/sys`, cgroup2,
`/dev`, `/dev/pts` y `/dev/kmsg` se implementan en `abi-linux/src/linux_views/`
y se instalan con `linux_views::install()`.

`mkdir`/`mkdirat`, `mknod`/`mknodat` y la creación por `open(O_CREAT)`/`creat`
aplican el `umask` en el adaptador Linux (`abi-linux/src/dispatch/fs/mod.rs`;
solo bits rwx; tipo y setuid/setgid/sticky se conservan, y `chmod` no se ve
afectado). El servicio neutral arranca con `DEFAULT_UMASK = 0` y el perfil
Linux instala `0o022` con `set_default_umask`; el modo del inodo socket lo fija
el hook neutral `vfs::set_socket_node_mode_hook` implementado en
`abi-linux/src/dispatch/fs/mount.rs`.
`mkdir("/")` responde `-EEXIST` para que `mkdir -p /` de busybox funcione. tmpfs guarda
uid/gid/nlink/timestamps, crea ficheros regulares y FIFOs con `mknod`, crea
symlinks y hard links, renombra con `take_child`/`put_child`, aplica
`chmod`/`chown`/`utimensat` y guarda xattrs `user.*`. Overlay añade symlinks,
hard links, rename de ficheros y xattrs con copy-up de datos, metadatos y
xattrs sobre su upper; el rename de directorios devuelve `EXDEV`. Ext4 sigue
read-only y no implementa las operaciones nuevas. Las mutaciones de ruta nuevas
comprueban `MountFlags::RDONLY` y devuelven `-EROFS`; `unlink`/`rmdir` siguen
delegando en el driver. El `flock` es independiente del filesystem y usa una
clave estable por inodo: `cache_id` cuando existe, `filesystem_id + ino` en 9P
y un dominio sintético por montaje para devtmpfs, procfs, sysfs y overlay.

Cada proceso tiene su propia tabla de `FD_MAX = 4096` descriptores; los hilos
usan la tabla del líder del grupo (`current_resource_slot`), igual que sus VMAs
y su root. El completion de `poll`/`epoll` en hilos usa
`resource_slot_for(table, slot)` (`process/table.rs`, también en
`process/pending/{complete.rs,deadline.rs}`) para consultar los fds del líder y
no el slot del hilo, lo que elimina falsos `POLLNVAL` y el crash
GLib/NetworkManager:

| Rango | Uso |
|---|---|
| 0..=2 | consola inicial (0 lectura, 1/2 escritura), cerrables y duplicables |
| 3..=4095 | primer hueco libre para `open`/`dup`; el menor fd libre, incluidos 0..=2 |
| >= 4096 | inválido (`-EBADF`) |

`FdSlot` guarda un `Arc<SpinLock<FdObject>>`, el bit close-on-exec y un token
`u32` de vida del slot (`next_slot_token`/`fd_slot_token`); `fd_copy` conserva
los tokens heredados y `epoll` usa ese token para descartar intereses de un fd
cerrado cuyo número se reutilizó. `FdObject` es `Console { read, write }`, `File(FileObject)`,
`CharDevice(CharObject)`, `PipeRead(Arc<PipeReadEnd>)`,
`PipeWrite(Arc<PipeWriteEnd>)`, `PipeDual(Arc<PipeDualEnd>)`,
`PtyMaster`/`PtySlave(PtyEnd)`, `Epoll(Arc<EpollState>)`,
`Eventfd(Arc<Eventfd>)`, `Inotify(Arc<Inotify>)`, `Signalfd(Arc<Signalfd>)`, `Timerfd(Arc<Timerfd>)`,
`Socket(Arc<NetSocket>)`, `FsContext(FsContext)`, `Mount(MountFd)` o
`Namespace(NamespaceFd)`. `FileObject` envuelve el `File` con su ruta absoluta (para
`fd_dir_path`), su clave de inodo y su owner de `flock`; `CharObject` y los
extremos de FIFO también guardan su owner, de modo que `dup`/`fork` comparten
ruta, offset y lock; `fd_dup_from` instala el mismo `FdObject` compartido en
otro slot para `SCM_RIGHTS` cross-slot (sockets, pipes y ficheros conservan
opciones, `accept`/`listen`, cursor y flags). El pipe usa un buffer de 4 KiB y
extremos con contadores, `EpollState` guarda la lista de intereses compartida
por los duplicados, `Eventfd` conserva el contador y los flags neutrales
`EventfdFlags` (`semaphore`/`nonblock`/`cloexec`, traducidos desde `EFD_*` en
`abi-linux/src/dispatch/misc.rs`) a través de `dup`/`fork`, el pidfd comparte su
identidad por `dup`/`fork` y `NetSocket` (UDP o TCP)
conserva puerto y peer; su `Drop` libera el puerto cuando cae el último
duplicado. `fork` clona los Arcs (padre e hijo comparten ficheros y offsets, no
la tabla) y `exec` cierra solo los CLOEXEC. Un `read` de socket sin datos duerme
con `Pending::NetRead`; el drenaje de la NIC (`net::poll`) despierta a los
waiters con `wake_net_waiters`. Un eventfd (284/290) es un contador `u64` de
8 bytes: `read` lo drena o consume 1 con `EFD_SEMAPHORE`, `write` lo incrementa
y desbordar `u64::MAX - 1` devuelve `-EAGAIN`; un contador cero bloquea con
`Pending::EventfdRead` salvo `EFD_NONBLOCK`, y `poll`/`epoll` informan
`POLLIN`/`POLLOUT` según el contador. El descriptor de `/proc/self/mountinfo`
se acepta en `epoll_ctl` y solo marca `POLLIN` cuando avanza la generación de
montajes (`vfs::mount_generation`), para el monitor de libmount; sus IDs de
montaje son `MountPoint::id()` y coinciden con `statx(STX_MNT_ID)`.
`dup`, `dup2` y `dup3` comparten el objeto y son la base de las redirecciones
de ash (`echo hi > /tmp/x`, `echo x > /dev/null`). La tabla no se mantiene
bloqueada durante la I/O bloqueante: se clona el Arc y se suelta el lock. La
tabla de `flock` vive en `fd/flock.rs` y se indexa por la clave estable del
inodo (`cache_id`, `filesystem_id + ino` o dominio de montaje sintético); el
owner se libera en el `Drop` del último objeto de descriptor (`FileObject` o
`FdObject`).

El heap es una arena estática de 1 GiB gestionada por `libs/free-list-alloc`
(lista libre ordenada, first-fit, split y coalescing; `alloc`/`dealloc` reales).
Debe caber el initramfs completo (~1.2 MiB), las pilas de kernel asignadas
perezosamente y liberadas al cosechar (128 KiB por slot vivo, hasta 256 MiB con
2048 slots), las tablas de descriptores del heap (8 KiB por slot con tabla) y
las estructuras del VFS; los bloques liberados se reutilizan.

## I/O vectorizado y terminal

`readv`/`writev` reciben un array de `struct iovec` x86_64 de 16 bytes
(`{ base: u64, len: u64 }`). Se valida `iovcnt <= 1024` (`-EINVAL`) y cada
iovec se lee con `read_user_u64`, de modo que un array fuera de la ventana o un
`base + len` que cruza `USER_LIMIT` devuelve `-EFAULT` sin desbordar. Los
buffers se validan todos antes de transferir. En sockets, `writev` reúne los
iovecs en un único mensaje (datagram/seqpacket) o en el prefijo que cabe
(stream), y `readv` lee un mensaje y lo esparce entre los iovecs; así systemd
recibe en un solo datagrama `uid`, `gid` y el nombre de unidad. En el resto de
descriptores se recorren en orden acumulando el total; una transferencia corta
corta el bucle y `readv` devuelve 0 solo si la primera lectura es 0.

El objeto del fd decide la dirección: la consola 0 es legible, 1/2
escribibles y un fichero admite ambos según `open`. Un fd redirigido con
`dup2` cambia de objeto, así que `readv`/`writev` respetan la redirección sin
mirar el número de fd.

`fcntl` mantiene el bit `FD_CLOEXEC` (`F_GETFD`/`F_SETFD`), duplica con
`F_DUPFD`/`F_DUPFD_CLOEXEC` desde `arg` y consulta o fija `O_NONBLOCK` en
pipes/PTY/eventfd/sockets/consola/ficheros (`FIONBIO` comparte el mismo camino);
un fd cerrado devuelve `-EBADF` y el resto `-EINVAL`. Los locks
POSIX (`F_SETLK`/`F_SETLKW`/`F_GETLK`) ya se validan: el descriptor debe estar
abierto, `struct flock` (32 bytes) se copia y valida (`l_type`/`l_whence`) y
`F_GETLK` devuelve `F_UNLCK`; no hay tabla de conflictos entre procesos todavía,
pero libc utmp/wtmp y `lckpwdf` dejan de recibir `-EINVAL`. `flock` (73) es
una llamada aparte con su propia tabla.

`ioctl` atiende los descriptores de consola (aunque 1/2 se hayan redirigido a
un fichero, el objeto manda), los nodos devtmpfs `console`/`tty`/`tty0`/`tty1`/
`ttyS0` (clasificados con `Inode::is_terminal()`) y los PTY; el estado neutral
de terminal (`TerminalConfig`, `WindowSize`, `ControlChar(s)`) vive en
`services/src/console/terminal.rs` y la traducción `termios`/`termios2`/ioctls
Linux en `abi-linux/src/dispatch/io/console.rs`. El estado de la consola es global y usa la disciplina
canónica (`ICANON`/`ECHO`/`ICRNL`/`ISIG`, con edición de línea y
`Pending::ConsoleRead` al no haber bytes); cada par PTY tiene su propio `termios`,
`winsize`, pgrp y sesión. `TIOCGWINSZ`/`TIOCSWINSZ` leen o fijan el `winsize`
(24x80 por defecto) y un cambio real emite `SIGWINCH` al pgrp de primer plano.
`TCGETS`/`TCSETS`/`TCSETSW`/`TCSETSF` usan el `termios` x86_64 de 60 bytes;
`TCGETS2`/`TCSETS2`/`TCSETSW2`/`TCSETSF2` usan el `termios2` de 44 bytes
(`c_cc[19]`), y `TCSETSF*` vacía la entrada. `TCFLSH` (0x540B) acepta los
selectores 0/1/2 (`TCIFLUSH`/`TCOFLUSH`/`TCIOFLUSH`): en consola es no-op y en
PTY vacía la cola de entrada, la de salida o ambas. `TIOCGPGRP`/`TIOCSPGRP`
leen o fijan el pgrp; en un PTY se exige que el llamador pertenezca a la sesión
y que el pgrp exista en ella. `TIOCSCTTY`/`TIOCNOTTY` instalan o retiran el
terminal de control de la sesión y `setsid` lo limpia; en consola el estado
global guarda `pgrp` y `sid` (`TIOCGSID` los consulta) y `TIOCSCTTY` exige
líder de sesión o `arg == 1` con `CAP_SYS_ADMIN`; `TIOCVHANGUP` (0x5437) es un
no-op aceptado para `TTYVHangup=` de systemd. `/dev/tty` se resuelve por la
tabla de terminal de control (`repos/services/src/process/tty.rs`) y cae al nodo de consola si
no hay PTY. En el esclavo, una lectura de fondo genera `SIGTTIN` y una escritura
`SIGTTOU` solo con `TOSTOP`; con la señal bloqueada o ignorada la lectura
devuelve `-EIO` y la escritura continúa. Un fd de fichero normal devuelve
`-ENOTTY`; uno cerrado `-EBADF`.
