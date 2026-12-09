# kernel — documentación técnica

## 1. Propósito

Ser el punto de composición: inicializa el core, conecta los servicios y expone
la entrada de syscalls. Compone `kernel-fs` (VFS + tmpfs), `kernel-net` y
`kernel-drivers`; no implementa el filesystem ni la red. Como excepción
histórica, este crate mantiene los drivers legacy virtio-blk y virtio-rng que
necesita el arranque, además de la consola serie. El estado del VFS del kernel
(raíz montada y tabla de descriptores) vive en el módulo `vfs`; la tabla de
procesos, `fork`/`exit`/
`wait4` bloqueante sobre una tabla `Pending` por slot, el subconjunto POSIX de
señales y el scheduler fair tipo CFS por
`vruntime` con preempción por timer viven en los módulos `process`/`signals`;
las fórmulas y la selección puras están en `sched`. La readiness de descriptores
y la familia `epoll` básica viven en `fd/poll.rs`/`fd/epoll.rs`, con el ABI y el
bloqueo en `syscall/poll.rs` y `process/pending*`.

## 2. Flujo de arranque (objetivo)

```
loader → kernel_main(BootInfo)
  → validate()
  → arch::early_init()
  → arch::init_syscall() + handler
  → console
  → mm (frames, page tables, heap)
  → irq/timers
  → vfs::init() (tmpfs raíz + contenido demo + targets /proc y /mnt + demo overlay /overlay)
  → virtio_blk::init() (I/O BAR legacy + self-test de sector 0, tras CR3)
  → vfs::mount_ext4() (ext4 read-only en /mnt si hay imagen válida)
  → virtio_rng::init() (I/O BAR legacy, alimenta getrandom)
  → process::init(root, syscall_stack_top) (PID 1 + exit hook)
  → enter ring 3 (/init)
  → idle
```

Hoy `kernel_main` valida el `BootInfo`, imprime `kernel: boot ok`, inicializa
GDT/TSS/IDT y la entrada de syscalls, dibuja un patrón de bandas en el
framebuffer GOP, inicializa el frame allocator bitmap, parsea FADT/MADT/MCFG,
construye las page tables, monta el tmpfs y la demo overlay, activa CR3,
inicializa virtio-blk, intenta montar su imagen ext4 read-only en `/mnt`,
inicializa virtio-rng (si existen), crea PID 1 y entra en ring 3. El
stub UEFI
(`src/bin/uefi.rs`, feature `uefi`) produce el `BootInfo` a partir del mapa de
memoria, GOP y RSDP de UEFI, y llama `ExitBootServices`.

## 3. Syscalls

La entrada nativa `syscall` con retorno por `iretq` está activa en
`kernel-core`: `init_syscall` prepara el área GS, la pila estática de kernel y,
en bare metal, programa `EFER.SCE`, `STAR`, `LSTAR` y `FMASK`. El stub construye
un `InterruptFrame` canónico de 22 palabras y comparte el camino de retorno con
las excepciones/IRQ, de modo que `rcx` y `r11` quedan como registros reales
(prerrequisito de la preempción por timer). `set_syscall_handler` registra
el dispatcher del crate `kernel`. El gate `int 0x80` se conserva como puente de
compatibilidad (registros i386), llama al mismo handler y también retorna por
`iretq`.

`dispatch(nr, a1..a6)` recibe los registros crudos y devuelve un `i64` (valor o
`-errno`). Implementado ahora:

| Syscall | Comportamiento |
|---|---|
| `read` (0) | usa `fd_read` sobre el objeto del fd: consola si tiene `read` (bloquea hasta el primer byte y drena), fichero VFS con su offset o extremo de lectura de pipe; en un pipe vacío con writers bloquea con `Pending::PipeRead` (o `-EAGAIN` con `O_NONBLOCK`), sin writers devuelve 0 (EOF); `len == 0` devuelve 0; fd cerrado o no legible `-EBADF` |
| `write` (1) | usa `fd_write`: consola si tiene `write`, fichero VFS con su offset o extremo de escritura de pipe; un pipe lleno bloquea con `Pending::PipeWrite` (o `-EAGAIN` con `O_NONBLOCK`), sin readers devuelve `-EPIPE` y encola `SIGPIPE`; admite escritura parcial; fd cerrado o no escribible `-EBADF` |
| `pipe` (22), `pipe2` (293) | crea un pipe anónimo de 4 KiB; instala read end y write end en los dos fds libres más bajos; `pipe2` acepta solo `O_CLOEXEC` (0o2000000) y `O_NONBLOCK` (0o4000), otro flag `-EINVAL`; valida el buffer de dos `i32` LE (`-EFAULT`) antes de instalar y devuelve 0 |
| `dup` (32) | duplica `old` en el menor fd libre (incluidos 0..=2 si están cerrados); comparte objeto y offset (o extremo de pipe); `-EBADF`/`-EMFILE` |
| `dup2` (33) | si `old == new` y es válido devuelve `new`; si no, cierra `new` e instala el objeto de `old`; `-EBADF` |
| `dup3` (292) | como `dup2` pero solo admite `O_CLOEXEC`; `old == new` o flags extra `-EINVAL`; si `new` está fuera de rango `-EBADF` |
| `ioctl` (16) | consola y nodos devtmpfs `console`/`tty` abiertos: `TIOCGWINSZ` escribe el `WinSize` real, `TCGETS` los 60 bytes del `Termios` global, `TCSETS`/`TCSETSW`/`TCSETSF` validan y aplican 60 bytes, `TIOCGPGRP`/`TIOCSPGRP` leen o fijan el pgrp de consola (`i32`) y `TIOCNOTTY` es no-op; fd de fichero `-ENOTTY`, cerrado `-EBADF`, puntero inválido `-EFAULT` |
| `readv` (19) | `iovcnt <= 1024`; exige un fd legible (`fd_access`) y valida cada `iovec` y buffer antes de transferir; usa `fd_read` por iovec; corta en lectura corta y devuelve el total (0 solo si la primera es 0); sobre un pipe vacío no duerme: devuelve `-EAGAIN` |
| `writev` (20) | `iovcnt <= 1024`; exige un fd escribible y valida cada `iovec` y buffer antes de transferir; usa `fd_write` por iovec; corta en escritura corta y devuelve el total; sobre un pipe lleno no duerme: devuelve `-EAGAIN`; `-EINVAL`/`-EFAULT`/`-EBADF` |
| `open` (2) | `open(path, flags, mode)`; equivale a `openat(AT_FDCWD, ...)` |
| `close` (3) | cierra cualquier fd abierto, incluidos 0..=2; un fd ya cerrado o fuera de `0..FD_MAX` devuelve `-EBADF` |
| `unlink` (87) | resuelve la ruta contra el cwd y llama a `vfs::unlink`; ext4 devuelve `-EROFS`; en overlay, borrar una entrada lower crea el whiteout `.wh.<name>` en upper; `-ENOENT`/`-EISDIR`/`-EFAULT` |
| `unlinkat` (263) | `(dirfd, path, flags)`: `AT_FDCWD` o ruta absoluta; `AT_REMOVEDIR` (0x200) llama a `rmdir`, el resto a `unlink`; flags desconocidos o ruta relativa con `dirfd` real `-EINVAL`; `-EFAULT`/`-ENOENT`/`-ENOTEMPTY` |
| `stat` (4), `lstat` (6) | resuelven la ruta contra el cwd (helper del dispatcher) y escriben `struct stat` (144 bytes); ruta vacía `-EINVAL`, inexistente `-ENOENT`, buffer inválido `-EFAULT` |
| `fstat` (5) | consola: caracter ficticio `S_IFCHR\|0o620` con ino `fd+1` y tamaño 0; pipe: FIFO `S_IFIFO\|0o600` con ino `fd+1` y tamaño 0; fichero: `inode().ino()/mode()/size()`; fd cerrado `-EBADF` |
| `access` (21) | `vfs::access_path` sobre la ruta resuelta contra el cwd: 0 si existe; `mode` se ignora (sin permisos reales) |
| `newfstatat` (262) | `(dirfd, path, buf, flags)`: `AT_FDCWD` resuelve contra el cwd y una ruta absoluta se acepta con cualquier `dirfd`; path vacío + `AT_EMPTY_PATH` (0x1000) -> `stat_fd(dirfd)`; ruta relativa con `dirfd` real `-EINVAL`; escribe `struct stat` |
| `faccessat` (269) | `(dirfd, path, mode)` con la misma resolución que `newfstatat`, sin buffer; sin flags, path vacío `-ENOENT` |
| `getcwd` (79) | copia cwd absoluto + NUL; `size < len+1` `-ERANGE`, buffer inválido `-EFAULT`; devuelve el puntero `buf` |
| `chdir` (80) | resuelve contra cwd, exige `S_IFMT == S_IFDIR` con `vfs::stat_path` y guarda el cwd normalizado; `-ENOTDIR`/`-ENOENT`/`-EFAULT`/`-ENAMETOOLONG` |
| `fchdir` (81) | `-ENOSYS` por ahora |
| `lseek` (8) | `lseek(fd, offset i64, whence)`; `SET`/`CUR`/`END`; fichero VFS; consola y pipes `-ESPIPE`; posición negativa `-EINVAL` |
| `sendfile` (40) | `in_fd` y `out_fd` deben estar abiertos; copia en trozos de 4 KiB con `fd_read`/`fd_write` (consola o fichero según el objeto); `count` limitado a 1 MiB; si `offset != NULL` lee en esa posición, restaura el cursor del descriptor y escribe la nueva posición en `*offset` (i64 LE); si es nulo usa y avanza el cursor; `-EBADF`/`-EFAULT`/`-EINVAL`; tras transferencia parcial devuelve el total |
| `mount` (165) | `(source, target, fstype, flags, data)`: `source` nulo -> `""`, `data` ignorado; copia strings con `user_cstr`; `vfs::mount` exige `target` absoluto y directorio existente; drivers `proc` (fuerza `RDONLY`), `tmpfs`, `devtmpfs` y `sysfs`; otro `-ENODEV`; mapea `MS_RDONLY`(1)/`MS_NOSUID`(2)/`MS_NODEV`(4)/`MS_NOEXEC`(8); target ya montado `-EEXIST` |
| `umount2` (166) | `(target, flags)`: `vfs::umount`; flags ignorados; `/` `-EBUSY`, target sin montaje `-ENOENT` |
| `mmap` (9) | anónimo privado o fichero en la región alta (`0x10_0000_0000..+64 MiB`); `MAP_FIXED` solo ahí; anónimo exige `MAP_PRIVATE|MAP_ANONYMOUS`; fichero admite `MAP_PRIVATE` RO/RX/RW y `MAP_SHARED` RO, rechaza `MAP_SHARED` escribible; crece hacia abajo con guard page; usa page cache y VMA; `len == 0`/offset mal alineado `-EINVAL`, sin hueco/frames `-ENOMEM` |
| `mprotect` (10) | valida VMA y PTEs en la región alta, rechaza W^X, materializa `PROT_NONE` si hace falta y divide VMAs; el rango bajo sigue siendo no-op |
| `munmap` (11) | desmapea la región alta, libera frames y recorta/dividide VMAs; el rango bajo sigue siendo no-op |
| `brk` (12) | `0` devuelve el break actual; crece con páginas zeroed RW\|USER\|NX; sin hueco devuelve el break actual sin error; decrecer solo actualiza el puntero |
| `getdents` (78) | empaqueta `struct linux_dirent` (cabecera 18 bytes, nombre NUL, relleno a 8) desde el mismo offset del `File` que `getdents64`; 0 al final; `-ENOTDIR` sobre ficheros |
| `getdents64` (217) | empaqueta `struct linux_dirent64` desde el offset del `File`; 0 al final; `-ENOTDIR` sobre ficheros |
| `statx` (332) | misma resolución que `newfstatat`; escribe 256 bytes con `STATX_BASIC_STATS` (`stx_mask=0x7ff`), `stx_blksize=4096`, `stx_nlink=1`, modo/ino/tamaño/bloques reales, uid/gid 0, timestamps y device 0, `stx_mnt_id=0`; `AT_SYMLINK_NOFOLLOW` y `mask` ignorados; buffer inválido `-EFAULT` |
| `fcntl` (72) | `F_GETFD`/`F_SETFD` modelan `FD_CLOEXEC`; `F_DUPFD`/`F_DUPFD_CLOEXEC` duplican desde `arg`; `F_GETFL`/`F_SETFL` consultan y fijan `O_NONBLOCK` en pipes (consola/ficheros conservan el no-op); fd cerrado `-EBADF`; resto `-EINVAL` |
| `poll` (7) | `nfds <= 1024`; valida el array de `pollfd` de 8 bytes (`-EFAULT`); `fd_poll` informa de consola en la dirección permitida, ficheros en `POLLIN`/`POLLOUT`, pipes según datos/espacio/EOF/peer cerrado (`POLLIN`/`POLLOUT`/`POLLHUP`/`POLLERR`), fd cerrado `POLLNVAL` y negativo ignorado; `timeout` en ms redondeado a ticks (`0` sondeo, negativo infinito); si no hay nadie listo duerme con `Pending::Poll`; `-EINVAL`/`-EFAULT`/`-EINTR` |
| `ppoll` (271) | como `poll` con timeout `timespec` (nulo = infinito; `tv_sec < 0` o `tv_nsec` fuera de `0..1e9` `-EINVAL`); la máscara de señales se ignora y una señal entregable cancela con `-EINTR` |
| `epoll_create1` (291) | crea un fd `FdObject::Epoll` con `EpollState` compartido por `dup`/`fork`; solo acepta `EPOLL_CLOEXEC` (0o2000000); otro flag `-EINVAL`; devuelve el fd |
| `epoll_ctl` (233) | `ADD` (1)/`DEL` (2)/`MOD` (3) sobre la lista `(fd, events, data)`; lee `struct epoll_event` packed de 12 bytes (`events: u32`, `data: u64`); fd no epoll `-EINVAL`, fd cerrado `-EBADF`, duplicado `-EEXIST`, ausente `-ENOENT`, operación desconocida `-EINVAL`; no permite observar el propio epfd |
| `epoll_wait` (232), `epoll_pwait` (281) | `maxevents` 1..=1024; `epoll_collect` recoge intereses listos y descarta fds cerrados; escribe eventos packed y devuelve el número; si no hay ninguno duerme con `Pending::Epoll`; timeout en ms o `timespec` (en `pwait`), `sigmask` ignorada; `-EINVAL`/`-EFAULT`/`-EINTR` |
| `clock_gettime` (228) | soporta REALTIME(0), MONOTONIC(1), PROCESS/THREAD_CPUTIME(2/3), MONOTONIC_RAW(4), COARSE(5/6) y BOOTTIME(7); escribe `Timespec`; clockid desconocido `-EINVAL`, puntero inválido `-EFAULT` |
| `clock_getres` (229) | escribe `{0, 1_000_000}` (1 ms nominal) para los clockid soportados; desconocido `-EINVAL` |
| `gettimeofday` (96) | escribe `Timeval` con el reloj REALTIME nominal; el timezone no se lee |
| `time` (201) | devuelve los segundos REALTIME y escribe `i64` si `tloc != NULL`; puntero inválido `-EFAULT` |
| `nanosleep` (35), `clock_nanosleep` (230) | validan clockid/flags/timespec y devuelven 0; no duermen todavía |
| `openat` (257) | solo `dirfd == AT_FDCWD` (-100); rutas absolutas o relativas al cwd; otra cosa `-EINVAL` |
| `getpid` (39), `gettid` (186) | PID del proceso actual |
| `getppid` (110) | PPID del proceso actual (0 para PID 1) |
| `getuid` (102), `geteuid` (107), `getgid` (104), `getegid` (108) | 0 |
| `umask` (95) | guarda `mask as u32` en el proceso (inicial `0o022`) y devuelve la anterior; `-EAGAIN` sin tabla |
| `rt_sigaction` (13) | `sig` 1..=64 y `sigsetsize == 8`; lee el `struct sigaction` kernel de 32 bytes (`handler`@0, `flags`@8, `restorer`@16, `mask`@24), guarda la acción por proceso/slot y escribe la anterior en `oldact`; `SIGKILL`/`SIGSTOP` no capturables (`-EINVAL` si `handler > SIG_IGN`); `-EFAULT`/`-EAGAIN` |
| `rt_sigprocmask` (14) | `how` 0=BLOCK/1=UNBLOCK/2=SETMASK, `sigsetsize == 8`; lee `set` u64, aplica sobre `sig_blocked` (limpia el bit de `SIGKILL`) y escribe `oldset`; `-EINVAL`/`-EFAULT`/`-EAGAIN` |
| `rt_sigpending` (127) | escribe `pending & !blocked` (máscara u64); puntero inválido `-EFAULT` |
| `rt_sigsuspend` (130) | `sigsetsize == 8`; lee `mask` (o 0 si es nulo), guarda la anterior e instala la nueva; con cualquier señal entregable pendiente devuelve 0 sin dormir; si no, deja el proceso `Blocked` y devuelve 0 (el hook guarda el frame y cambia); `-EINVAL`/`-EFAULT` |
| `rt_sigreturn` (15) | restaura el frame y la máscara guardados por `signals::deliver` para cualquier señal; exige el magic en `user_rsp+176`; devuelve el `rax` salvado o `-EFAULT` |
| `kill` (62) | `sig == 0`: existencia por PID o pgrp (`pid > 0`, `pid == 0` = pgrp actual, `pid < 0` = `-pid`); `1..=64`: pending y despierta un `Blocked` que no bloquee la señal; `-ESRCH`/`-EINVAL` |
| `tgkill` (234) | sin hilos reales: `tgid == tid` debe ser un PID existente; mismo pending que `kill`; `-ESRCH`/`-EINVAL` |
| `getpgrp` (111) | `pgid` del proceso actual |
| `getpgid` (121) | `pgid` de `pid` (0 = actual); PID desconocido `-ESRCH` |
| `setpgid` (109) | mueve el actual o un hijo directo dentro de la misma sesión; `pgid == 0` usa el PID objetivo; líder de grupo o grupo inexistente `-EPERM`; PID desconocido `-ESRCH`; simplificación: no se comprueba si el hijo hizo `execve` |
| `setsid` (112) | crea sesión con `pgid = sid = pid`; si ya es líder (`pgid == pid`) `-EPERM` |
| `getsid` (124) | `sid` de `pid` (0 = actual); PID desconocido `-ESRCH` |
| `vfork` (58) | igual que `fork`; el hijo ejecuta enseguida |
| `clone` (56) | `CLONE_VM`/`CLONE_VFORK` sin `CLONE_THREAD` -> `fork`; resto `-ENOSYS`; ignora `child_stack`/`ptid`/`ctid`/`tls` |
| `uname` (63) | copia 390 bytes de `struct utsname`: `Linux`, `kavrion`, release del crate, versión `kavrion`, `x86_64`, dominio `(none)`; puntero inválido `-EFAULT` |
| `prctl` (157) | `PR_SET_NAME` (15), `PR_SET_DUMPABLE` (4) y `PR_SET_NO_NEW_PRIVS` (38) devuelven 0 sin leer el puntero; cualquier otra opción `-EINVAL` |
| `arch_prctl` (158) | `ARCH_SET_FS` (0x1002) actualiza `fs_base` y el MSR; `ARCH_GET_FS` (0x1003) escribe el valor como `u64` LE; `ARCH_SET_GS`/`ARCH_GET_GS` y códigos desconocidos `-EINVAL`; puntero de salida inválido `-EFAULT` |
| `set_tid_address` (218) | PID actual, sin leer el puntero |
| `set_robust_list` (273) | valida `len == 24` (`-EINVAL`), `head == 0` o dentro de la ventana de usuario (`-EFAULT`) y guarda `head`/`len` en el proceso; no recorre la lista al salir |
| `get_robust_list` (274) | `(pid, head_ptr, len_ptr)`: solo `pid == 0` o el PID actual (`-ESRCH` para otro); valida ambos punteros de salida antes de escribir y devuelve los dos `u64` LE guardados (`-EFAULT`/`-EAGAIN`) |
| `futex` (202) | `(uaddr, op, val, timeout, uaddr2, val3)`: solo `FUTEX_WAIT` (0) y `FUTEX_WAKE` (1), con `FUTEX_PRIVATE_FLAG` (0x80) opcional. `WAIT` lee el `u32` de `uaddr` (`-EFAULT`); si no vale `val`, `-EAGAIN`; si vale, bloquea con `Pending::Futex` y devuelve 0 al despertar. `WAKE` no lee `uaddr`: despierta hasta `val` waiters `Blocked` de la clave `(slot, uaddr)` (`val == 0` no despierta), los marca `Runnable` y devuelve la cuenta. `timeout != 0`, `REQUEUE`/`CMP_REQUEUE`/`WAKE_OP`/`FD`/`WAIT_BITSET`/`WAKE_BITSET` y cualquier otra opción son `-ENOSYS`; `uaddr2`/`val3` se ignoran; no hay futex compartido entre procesos |
| `getrandom` (318) | `flags != 0` `-EINVAL`, `len == 0` 0, buffer inválido `-EFAULT`; intenta `virtio_rng::fill_random` y, si no hay dispositivo o falla, rellena con xorshift64*; devuelve `len` |
| `fork` (57) | clona la ventana de usuario y la pila de kernel; 0 en el hijo, PID en el padre |
| `execve` (59) | `(path, argv, envp)`: busca el programa en el initramfs, reemplaza la imagen y reinicia el frame; ver sección 4 |
| `wait4` (61) | `(pid, status, options, rusage)`: `pid > 0` exacto, `pid == -1` cualquiera, `pid == 0` el pgrp del llamador y `pid < -1` el grupo `-pid`; cosecha un zombie y copia el wait status POSIX crudo (exit `(code & 0xff) << 8`, señal `sig`/`sig\|0x80`), con hijos vivos y `WNOHANG` devuelve 0, sin `WNOHANG` bloquea con `Pending::Wait` y devuelve 0 (el hook completa con el PID y el estado), `-ECHILD` sin hijos, `-EFAULT` con puntero de estado inválido; `rusage` se ignora |
| `sched_yield` (24) | `process::yield_current()` carga un quantum (`advance(vruntime, 1, weight)`) y devuelve 0; el hook de salida elige al mínimo |
| `exit` (60), `exit_group` (231) | marca el proceso zombie; PID 1 escribe `kernel: userland exit status=<status>` una vez |
| resto | `-ENOSYS`; log único `kernel: enosys <nr>` (bitset 0..=511) |

Reglas:

- `-ENOSYS` para no implementado; nunca éxito falso. El dispatcher registra
  `kernel: enosys <nr>\n` una sola vez por número mediante un bitset estático
  de 8 `AtomicU64` (0..=511); los números mayores se registran sin deduplicar.
  El retorno sigue siendo `-ENOSYS`.
- Los punteros de usuario se validan contra la unión de la ventana baja
  (`0x0040_0000..0x0080_0000`) y la región alta
  (`0x10_0000_0000..+64 MiB`), sin overflow en `ptr + len`, con puntero no nulo
  y page walk por PTE (`USER` presente y escritura si aplica). Huecos
  supervisores, huge pages y cruces entre regiones devuelven `-EFAULT`.
- Las cadenas de usuario (`user_cstr`) se copian con límite explícito: se exige
  NUL dentro de la ventana, se rechaza un cruce de `USER_LIMIT` (`-EFAULT`) y
  una cadena sin NUL en el límite (`-ENAMETOOLONG`). UTF-8 inválido devuelve
  `-EINVAL`. Las rutas usan `MAX_PATH_LEN` (4096) y los argumentos de `execve`
  4096 bytes por cadena.
- `user_string_array` lee un array de punteros `u64` terminado en NULL; un
  puntero nulo es un array vacío y más de 32 entradas devuelve `-E2BIG`.
- `getrandom` prefiere el dispositivo virtio-rng (sección 8); sin él mantiene
  un estado xorshift64* estático (`AtomicU64`) sembrado una vez con
  `rdtsc() ^ current_pid() ^ puntero` y una semilla de reserva no nula. Ninguno
  de los dos caminos usa `RDRAND`; el fallback es un generador de relleno, no
  un CSPRNG.
- `uname` escribe campo a campo (`[u8; 65]` por nombre) en el buffer de
  usuario, sin copiar la representación interna del struct. `arch_prctl` sólo
  implementa FS; GS no está soportado y devuelve `-EINVAL`.
- `open` sin `CREAT` sobre una ruta inexistente devuelve `-ENOENT`;
  `CREAT|EXCL` sobre una existente devuelve `-EEXIST`; `TRUNC` solo trunca si
  el modo de acceso permite escritura. `KernelError::as_errno()` produce el
  valor final.
- `fork`/`wait4`/`exit` operan sobre la tabla de procesos y el hook de salida
  de la entrada nativa. `int 0x80` no ejecuta ese hook, así que no planifica.
- `wait4` bloquea de verdad: con hijos vivos y sin `WNOHANG` el proceso pasa a
  `Blocked`, guarda `Pending::Wait { status_ptr, pid, options }` y devuelve 0;
  el hook de planificación termina la syscall cuando el hijo sale. Un despertar
  espurio vuelve a `Blocked` y reselecciona, y una señal entregable la cancela
  con `-EINTR` (sin `SA_RESTART`).
- Las copias de usuario validan la PTE antes de tocar memoria; una página de
  fault de ring 3 se convierte en `SIGSEGV` (handler o terminación) y una de
  ring 0 sigue siendo un `halt` de diagnóstico.
- `brk` sigue en la ventana baja y no devuelve error al crecer: si no cabe
  responde con el break anterior. `mmap` anónimo privado vive en la región alta
  y está descrito en la sección de memoria de usuario.

### I/O vectorizado, `fcntl` y terminal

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
5. Se recorren en orden acumulando con `checked_add`; si una escritura o
   lectura devuelve menos que `len`, el bucle corta y se devuelve el total. En
   `readv`, un 0 en la primera lectura es el único caso que devuelve 0.

`fcntl` (72) mantiene el bit close-on-exec de cada descriptor:

| cmd | valor | resultado |
|---|---|---|
| `F_DUPFD` | 0 | duplica en el menor fd >= `arg` |
| `F_GETFD` | 1 | 0 o `FD_CLOEXEC` (1) |
| `F_SETFD` | 2 | fija `FD_CLOEXEC` con `arg & 1`; resto de bits ignorados |
| `F_GETFL` | 3 | 0 si el fd está abierto; `-EBADF` si no |
| `F_SETFL` | 4 | 0 si el fd está abierto; `-EBADF` si no |
| `F_DUPFD_CLOEXEC` | 1030 | como `F_DUPFD`, con CLOEXEC en el nuevo fd |
| otro | | `-EINVAL` |

`arg` se usa como `min` en `F_DUPFD*` y como máscara en `F_SETFD`; el puntero
no se lee. No hay locks (`F_SETLK`/`F_SETLKW`), leases ni flags avanzados.

`poll` (7), `ppoll` (271) y la familia `epoll` básica comparten `fd_poll`. El
array de `poll` es una secuencia de `struct pollfd` x86_64 de 8 bytes (`fd:
i32`, `events: i16`, `revents: i16`); `nfds > 1024` devuelve `-EINVAL` y un
array fuera de la ventana `-EFAULT`.

Readiness por objeto:

| Objeto | `revents` |
|---|---|
| consola | `POLLIN` si el fd tiene `read`, `POLLOUT` si tiene `write` |
| fichero/directorio/dispositivo de carácter | los bits `POLLIN`/`POLLOUT` solicitados: nunca bloquean |
| pipe de lectura | `POLLIN` si hay datos o EOF (sin writers) y `POLLHUP` si no quedan writers |
| pipe de escritura | `POLLOUT` si hay espacio y readers, `POLLERR`/`POLLHUP` si no quedan readers |
| fd cerrado | `POLLNVAL` |
| fd negativo | se ignora (`revents = 0`) |
| epoll anidado | no reporta readiness propia |

`POLLERR`/`POLLHUP` se reportan aunque no se pidieran. Un `poll`/`ppoll` sin
descriptores listos valida el deadline y bloquea el proceso con
`Pending::Poll`; `ppoll` ignora la máscara de señales. Un `epoll_create1` crea
un `FdObject::Epoll` con una lista de intereses `(fd, events, data)`; `dup` y
`fork` comparten el `Arc<EpollState>`, y `epoll_ctl` aplica `ADD`/`DEL`/`MOD`
con los errores `EBADF`/`EEXIST`/`ENOENT`/`EINVAL`. `epoll_wait`/`epoll_pwait`
recogen hasta `maxevents` (1..=1024), descartan los fds cerrados y escriben
`struct epoll_event` packed de 12 bytes; si no hay eventos duermen con
`Pending::Epoll`.

Los deadlines se expresan en ticks absolutos del LAPIC: `timeout` positivo se
redondea hacia arriba a ticks (`TIMER_TICKS_PER_SEC = 100`), `0` solo sondea y
un valor negativo espera indefinidamente. `process::pending::next_io_deadline`
permite al hook de salida mantener la CPU en `hlt` con interrupciones hasta el
primer vencimiento cuando no hay otra tarea `Runnable`, y
`wake_expired_io` despierta a los waiters al llegar el tick. En la finalización,
la readiness tiene prioridad sobre el deadline vencido: si llegaron datos
mientras se planificaba, se devuelven; si no, el deadline vencido devuelve 0 y
un wake espurio vuelve a `Blocked`. Cualquier señal entregable, incluidas las
que llegan mientras el proceso duerme en `poll`/`epoll`, cancela con `-EINTR`
antes de ejecutar el handler.

Límites de esta entrega: no hay `poll` con `POLLPRI`, ni `epoll_create` (213),
`EPOLLET`, `EPOLLONESHOT`, `EPOLLEXCLUSIVE`, `eventfd` ni anidamiento de epoll;
`ppoll`/`epoll_pwait` ignoran la máscara de señales. El timeout depende del tick
sin calibrar, así que puede vencer hasta un tick tarde.

`ioctl` (16) atiende los descriptores de consola y los nodos devtmpfs
`console`/`tty` abiertos (incluidos sus `dup`, que es como ash usa
`/dev/tty`); un fd de fichero normal devuelve `-ENOTTY` y uno cerrado
`-EBADF`. El estado es global (`crate::console`): un `Termios`, un `WinSize` y
el pgrp de primer plano, compartidos por todos los terminales.
`TIOCGWINSZ` (0x5413) escribe 8 bytes del `WinSize` real (24x80 por defecto):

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
reemplazan el estado global. `TIOCGPGRP` (0x540F) escribe el pgrp de consola
como `i32` y `TIOCSPGRP` (0x5410) lo fija (`pgrp > 0`). `TIOCNOTTY` (0x5422)
es un no-op. Cualquier otra petición devuelve `-ENOTTY`. Esto basta para que
`isatty` sea coherente y para que ash active job control. Con `ISIG`
habilitado, `0x03`/`0x1c`/`0x1a` se consumen y generan
`SIGINT`/`SIGQUIT`/`SIGTSTP` para el pgrp de consola; `read` devuelve `-EINTR`
y el hook de salida entrega la señal. `SIGTSTP` se ignora (sin stop/resume).

### Metadatos VFS y `struct stat`

`kernel-abi` define `Stat` con el layout Linux x86_64 exacto (144 bytes,
alineación 8):

```text
0   st_dev u64       8   st_ino u64       16  st_nlink u64
24  st_mode u32      28  st_uid u32       32  st_gid u32
36  __pad0 u32       40  st_rdev u64      48  st_size i64
56  st_blksize i64   64  st_blocks i64    72  st_atim Timespec
88  st_mtim Timespec 104 st_ctim Timespec 120 __unused [i64; 3]
```

`vfs::Metadata` es el subconjunto portable `{ ino, mode, size }` que produce
`kernel-fs`. `stat_path(path)`:

1. rechaza el path vacío con `InvalidArgument` (`-EINVAL`);
2. resuelve la ruta con `kernel_fs::path::resolve_at("/", path)` para las
   llamadas directas y tests; el dispatcher ya entrega rutas absolutas
   resueltas contra el cwd del proceso;
3. resuelve el path absoluto con el `Vfs` global y devuelve
   `ino/mode/size` del `Inode` (el modo incluye los bits `S_IF*`).

`stat_fd(fd)` no toma el lock del VFS: resuelve el fd en la tabla del proceso
actual, la consola devuelve un caracter ficticio `S_IFCHR | 0o620` con ino
`fd + 1` y tamaño 0, y un fichero lee `inode().ino()/mode()/size()`. Un fd
cerrado o fuera de rango devuelve `-EBADF`. `access_path` es `stat_path` sin
usar el resultado; no hay comprobación de permisos.

`newfstatat` y `faccessat` comparten `metadata_at(dirfd, path, flags)`:
`AT_FDCWD` cubre cualquier ruta y una ruta absoluta se acepta con cualquier
`dirfd`; una ruta relativa con un `dirfd` real devuelve `-EINVAL` (no hay
resolución contra descriptores de directorio todavía). Con el path vacío,
`newfstatat` exige `AT_EMPTY_PATH` (0x1000) y hace `stat_fd(dirfd)`; sin el
flag devuelve `-ENOENT`. `faccessat` no tiene flags, así que el path vacío
también es `-ENOENT`.

`stat_to_abi(meta)` construye el `Stat`: `st_ino`, `st_mode` (tipo incluido),
`st_nlink = 1`, `st_uid = st_gid = 0`, `st_size`, `st_blksize = 4096`,
`st_blocks = (size + 511) / 512`, `st_dev`/`st_rdev = 0` y los tres timestamps
y `__unused` a cero. La escritura usa `user_slice_mut(size_of::<Stat>())` y
`core::ptr::write_unaligned`, porque el buffer de usuario solo garantiza
alineación a byte.

### Relojes nominales

El LAPIC no está calibrado. Las syscalls de reloj usan
`kernel_core::arch::x86_64::timer::ticks()` con la constante documentada
`TIMER_TICKS_PER_SEC = 100` (nominal, no medida):

- `CLOCK_REALTIME` (0) y `CLOCK_REALTIME_COARSE` (5) suman el epoch fijo
  `REALTIME_EPOCH = 1_767_225_600` (2026-01-01T00:00:00Z);
- `CLOCK_MONOTONIC` (1), `MONOTONIC_RAW` (4), `MONOTONIC_COARSE` (6),
  `BOOTTIME` (7), `PROCESS_CPUTIME_ID` (2) y `THREAD_CPUTIME_ID` (3) parten de
  0; los dos últimos son una aproximación con el mismo tick global, no tiempo
  de CPU real;
- `clock_getres` responde `{0, 1_000_000}` (1 ms nominal) para todos ellos;
- `gettimeofday` y `time` derivan del mismo reloj REALTIME;
- `nanosleep`/`clock_nanosleep` validan clockid, flags (`0` o `TIMER_ABSTIME`)
  y `timespec` (`tv_sec >= 0`, `0 <= tv_nsec < 1e9`) pero no bloquean.

Los valores son plausibles y monótonos mientras el contador avance, pero no
sirven para medir tiempo real ni para deadlines.

## 4. Procesos y scheduler con preempción por timer

`process` es la capa de procesos del crate `kernel`:

```text
MAX_PROCESSES = 8
KERNEL_STACK_SIZE = 64 KiB
CWD_MAX = 256
PROCESSES: SpinLock<ProcessTable>
  slots: [Option<Process>; 8]
  current: usize
  next_pid: u64
Process { pid, ppid, state, root: Frame, kstack_top, user: InterruptFrame,
          fs_base: u64, fpu: FpuState, vruntime: u64, weight: u32,
          brk: u64, mmap_base: u64, cwd: Cwd,
          sig_blocked: u64, sig_pending: u64,
          in_sigsuspend: bool, sigsuspend_old_mask: u64,
          umask: u32, exit_status: i32 }
SIG_ACTIONS: SpinLock<[[SigAction; 64]; 8]>   // por slot y señal-1
Cwd { bytes: [u8; CWD_MAX], len: usize }   // absoluto, sin NUL, Copy
```

- PID 1 se crea en `process::init(root, bootstrap_stack, brk)` con el root de
  arranque y el break del loader; `mmap_base` arranca en `USER_STACK_BOTTOM`,
  `vruntime` en 0 y `weight` en `NICE_0_LOAD`. `process` reserva una vez
  `STACK_TOPS`, con 8 pilas de 64 KiB alineadas a 16 bytes en el heap; PID 1 y
  los hijos usan esas pilas. La pila estática de 16 KiB de `kernel-core` queda
  solo como respaldo de `bootstrap_stack`: `clone_address_space` es demasiado
  profundo para ella y desbordaba el área GS adyacente. Las pilas se filtran
  (no hay liberación) porque no existe un camino de release de stacks todavía.
- `init` es idempotente (`Once`), no crea nada sin root, pila o `brk` válidos
  (`USER_BASE..=USER_STACK_BOTTOM`) y registra `on_syscall_exit` con
  `set_syscall_exit_hook` y `on_timer` con `set_timer_hook`; después deja
  `TSS.RSP0` y `GS:8` apuntando a la pila de PID 1.
- `current_pid()`/`current_ppid()` devuelven 1/0 como fallback antes de
  inicializar.
- `current_root()` devuelve el `Frame` raíz del slot actual (o `None` antes de
  `init`) y `set_current_root(root)` valida que sea no nulo y esté alineado a
  4 KiB antes de actualizarlo. `execve` los usa para reemplazar el root.
- `current_fs_base()` devuelve el `fs_base` del slot actual (0 antes de
  `init`) y `set_current_fs_base(base)` actualiza el slot y programa
  `IA32_FS_BASE`; antes de `init` devuelve `WouldBlock` (`-EAGAIN`). El hook de
  cambio de tarea escribe el MSR del destino sin pasar por el setter (ya tiene
  la tabla bloqueada).
- `current_brk()`/`set_current_brk(brk)` y
  `current_mmap_base()`/`set_current_mmap_base(base)` consultan o actualizan el
  slot actual. Antes de `init` los getters devuelven `USER_BASE` y
  `USER_STACK_BOTTOM`; los setters devuelven `WouldBlock`. `set_current_brk`
  acepta cualquier valor dentro de `USER_BASE..=USER_STACK_BOTTOM` (el break es
  byte-granular) y `set_current_mmap_base` exige además alineación a 4 KiB.
- `current_cwd()` devuelve un `Cwd` copiado del slot (o `/` antes de `init`) y
  `set_current_cwd(path)` valida ruta absoluta, ausencia de NUL y tamaño
  `<= CWD_MAX`; antes de `init` devuelve `WouldBlock`. `Cwd::as_str()` no
  reserva memoria y `Cwd::set()` copia el `&str` en el array inline.
- `current_sig_blocked()`/`set_current_sig_blocked(mask)` leen y escriben la
  máscara de 64 bits (el setter limpia `SIGKILL`); `current_sig_pending()`
  devuelve `pending & !blocked`; `signal_mask_after(current, set, how)`
  implementa BLOCK/UNBLOCK/SETMASK como función pura. `signal_action(sig)` y
  `set_signal_action(sig, action)` acceden a la tabla global del slot actual y
  rechazan handlers para `SIGKILL`/`SIGSTOP`. `reset_signals_for_exec()` pone
  la máscara y el pending a 0 y resetea handlers capturados a `SIG_DFL`
  conservando `SIG_IGN`; `fork` copia las acciones y deja el pending del hijo a
  0; `exit` limpia la tabla del slot.
- `current_umask()`/`set_current_umask(mask)` devuelven o reemplazan el
  `umask`; el valor inicial de PID 1 y el fallback antes de `init` es
  `DEFAULT_UMASK = 0o022`. `set_current_umask` devuelve la máscara anterior.
- `pid_exists(pid)` responde a `kill(pid, 0)`: `pid > 0` busca el PID,
  `pid == 0` el pgrp del actual y `pid < 0` el grupo `-pid`; `send_signal`
  implementa `kill` (pending y wake de `Blocked`) y `send_console_signal`
  entrega al pgrp de consola con fallback al proceso actual. `tgkill` exige
  `tgid == tid` porque no hay hilos.

### Planificación

Hay dos puntos de planificación y ambos usan la misma tabla y el mismo
contexto, que vive **por valor** en `Process::user` (un `InterruptFrame` de
22 u64), no en punteros a pilas de frames hijas:

- `on_syscall_exit(frame)` corre al final de cada syscall nativa.
- `on_timer(frame)` corre en la IRQ 32 después del EOI, solo cuando el frame
  interrumpido es de ring 3 (`cs & 3 == 3`). Así una tarea que nunca hace
  syscalls también se desaloja.

`on_syscall_exit`:

1. `read_frame(frame)` copia el contexto actual. Si el proceso está `Running`,
   pasa a `Runnable` y guarda `process.user`; si está `Blocked` (recién salido
   de `rt_sigsuspend`) también lo guarda, sin cambiar el estado. En ambos casos
   `fpu::save_scratch_to(&mut process.fpu)` persiste el estado x87/SSE que la
   entrada guardó en el scratch.
2. `next_runnable(table)` construye los arrays de estado y `vruntime` y llama
   a `sched::pick_next`: el `Runnable` con menor `(vruntime, índice)`, con el
   actual incluido si quedó `Runnable`. La salida de syscall **no** carga
   `vruntime`, así que el coste de las syscalls no se mide. Es una función
   pura de `sched` y testeable.
3. Si el elegido es el actual, lo vuelve a marcar `Running`. Si tiene una
   operación en `Pending`, llama a `complete_pending` antes de entregar
   señales: `wait4` cosecha/escribe/cancela. Un despertar espurio deja el
   proceso `Blocked` y obliga a repetir el paso 2 sin devolver su frame.
4. Si es otro, `activate_target` lo marca `Running`, actualiza `current`, copia
   `target.user` sobre el frame vivo con `write_frame`, escribe CR3 con
   `kernel_core::cpu::switch_address_space(root)`, programa `IA32_FS_BASE` con
   `kernel_core::cpu::write_fs_base(target.fs_base)` y ajusta `TSS.RSP0` y
   `GS:8` a su pila. Con CR3 ya activo, `complete_pending` termina o cancela la
   operación pendiente (la escritura del wait status usa la memoria del padre).
   Después entrega las señales pendientes en el frame ya copiado, restaura
   `target.fpu` desde la tabla y lo devuelve (nunca nulo).
5. `deliver_pending` limpia acciones ignoradas, construye el frame del handler
   o mata al destino (`Zombie`, wait status crudo, `SIGCHLD` al padre). Tras
   una muerte, el hook vuelve al paso 2 y elige otro proceso; lo mismo ocurre
   cuando `complete_pending` devuelve `PendingOutcome::Blocked`. Si no queda
   ninguno, suelta el lock, cierra los fds de los muertos y queda en `hlt`.

`on_timer` aplica la misma política mediante `timer_select`:

1. Ignora punteros nulos, frames de kernel y la llamada antes de `init`.
2. Con la tabla bloqueada, si el proceso actual existe y está `Running`, primero
   carga un tick de `vruntime` (`sched::advance(vruntime, 1, weight)`), después
   guarda `process.user` y su `fpu` desde el scratch, y lo pasa a `Runnable`;
   si no está `Running` pero sigue vivo (`Blocked`), el estado FPU también se
   guarda y no se carga `vruntime`; un frame de ring 3 solo puede pertenecer al
   slot en ejecución.
3. `next_runnable` elige el `Runnable` con menor `(vruntime, índice)`. Sin
   candidato o con `next == current`, restaura `Running` y, si el destino tiene
   `Pending`, ejecuta `complete_pending`; un despertar espurio pasa a `Blocked`
   y entra en el bucle de reselección. Si sigue `Ready`, entrega las señales
   pendientes en el frame vivo; un handler o un pending ignorado devuelve el
   frame, y una muerte entra en el bucle de reselección.
4. Antes de cambiar, `signals::valid_user_context` exige selectores ring 3 y
   RIP/RSP dentro de `USER_BASE..USER_LIMIT`. Si el destino no es válido, no se
   cambia de tarea y el actual sigue `Running`.
5. Con destino válido `activate_target` copia `target.user` sobre el frame vivo
   (con `vector = 32`), cambia CR3, `IA32_FS_BASE`, `TSS.RSP0` y `GS:8`. Con
   CR3 activo ejecuta `complete_pending` si el destino tiene una operación;
   un `Blocked` reselecciona, un `Ready` sigue a la entrega de señales. Después
   restaura `target.fpu` desde la tabla y devuelve el frame. Si la señal mata
   al destino, vuelve a elegir otro `Runnable` (o `hlt` si no queda ninguno).
   Cada cambio incrementa un contador `AtomicU64`; las primeras 8 preempciones
   se registran como `kernel: preempt <n> from=<pid> to=<pid>`.
   `process::preemptions()` expone el total.

El frame copiado vive en la pila de kernel de la tarea actual; el stub lo
restaura con `iretq`. La pila de kernel propia del destino (`kstack_top`) se
programa en `TSS.RSP0`/`GS:8` para su **próxima** entrada al kernel (IRQ o
syscall). Al cambiar CR3, el kernel sigue visible porque `clone_user_window`
comparte todas las entradas fuera de la ventana de usuario. El quantum usa
`TIMER_INITIAL_COUNT = 100_000` con divide-by-16; no está calibrado y solo
busca que el tick sea corto en QEMU/TCG.

### Fórmulas CFS-like

`sched` es puro y no toca la tabla de procesos:

```text
NICE_0_LOAD = 1024
PRIO_TO_WEIGHT[-20..=19] = tabla Linux prio_to_weight (1024 en nice 0)
weight_for_nice(nice) = PRIO_TO_WEIGHT[clamp(nice, -20, 19) + 20]

vruntime_delta(ticks, weight) =
    min((ticks * NICE_0_LOAD) / max(weight, 1), u64::MAX)
    y, si ticks > 0 y weight > 0, como mínimo 1
advance(vruntime, ticks, weight) =
    vruntime.saturating_add(vruntime_delta(ticks, weight))

pick_next(states, vruntimes, current) =
    argmin sobre los índices Runnable de (vruntime, índice)
```

`vruntime_delta` usa `u128` para no desbordar antes de saturar y trata
`weight == 0` como 1 para que la división siempre esté definida. `pick_next`
no aplica preferencia por `current`: el empate va al índice menor y el hook
decide si `next == current` evita el cambio de contexto. `fork` ejecuta
`child_scheduling`: el hijo hereda `weight` y `vruntime` del padre; como el
padre suele tener un índice menor, gana el empate y no se cambia de tarea al
crear al hijo. El primer tick del timer que interrumpa al hijo lo adelanta un
quantum y devuelve la CPU al padre. Los smokes `spin` y `fpu` siguen usando
`wait4(WNOHANG)` + `sched_yield` para alternar explícitamente; ash y los
comandos externos usan `wait4` bloqueante con `Pending`. `sched_yield` también
carga un quantum (`process::yield_current`), de modo que un padre con el mismo
`vruntime` que su hijo le cede el turno explícitamente.

Limitaciones de esta versión: no hay EEVDF (sin deadline, slice objetivo ni
`min_vruntime` global), no hay syscall `nice` (todos los pesos son
`NICE_0_LOAD`), el tiempo de CPU no se mide con precisión (1 tick = 1 unidad y
las syscalls no cargan), el quantum es fijo (un tick del LAPIC), no hay
runqueue por CPU ni balanceo SMP, y la inanición solo está acotada por
`vruntime`, no por una garantía de latencia.

### FPU/SSE por tarea

Cada `Process` guarda un `FpuState` de 512 bytes (`#[repr(C, align(16))]`, la
imagen arquitectónica de `FXSAVE`). No hay XSAVE/AVX: `kernel-core::fpu::init()`
se ejecuta dentro de `arch::init()` (después de GDT/IDT), limpia `CR0.EM`/`TS`,
activa `CR0.MP`, activa `CR4.OSFXSR` y `CR4.OSXMMEXCPT` y limpia
`CR4.OSXSAVE`, de modo que una instrucción AVX provoca `#UD` en vez de perder
las mitades altas de YMM.

El estado se guarda en la **entrada** y se restaura en la **salida**:

- el stub `syscall` ejecuta `FXSAVE [rip + fpu_user_scratch]` tras cambiar a la
  pila de kernel y antes de cualquier código Rust;
- `isr_common` guarda en `fpu_user_scratch` si el `CS` interrumpido es ring 3 o
  en `fpu_kernel_scratch` si es ring 0, antes de `exception_dispatch`;
- al volver, `isr_common` restaura el scratch de kernel para un frame ring 0 y
  el de usuario para `int 0x80` ring 3 (vector 128); para el timer ring 3
  (vector 32) no hace `FXRSTOR` porque el hook ya restauró la tarea destino;
- `on_syscall_exit` y `on_timer` hacen `fpu::save_scratch_to(&mut current.fpu)`
  antes de elegir destino (solo `Running`/`Blocked`) y `fpu::restore(&target.fpu)`
  al final, después de CR3/TSS/FS/GS y de `deliver_pending`, también cuando
  `next == current`; el kernel pudo usar SSE entre la entrada y la salida.

`fork` copia el estado vivo del padre (`fpu::scratch_state()`, ya guardado por
la entrada) al hijo; `execve` hace `fpu::reset_scratch()` y deja el
`process.fpu` en `default_state()`, así que la imagen nueva no hereda x87/XMM.
En el timer, el frame destino se marca con `vector = 32` antes de entregar
señales: si el destino se guardó por última vez en una syscall, su vector sería
128 y `isr_common` pisaría con el scratch del proceso interrumpido el estado que
el hook acaba de restaurar. El `vector` no lo consume `iretq`.

El kernel conserva su propio SSE porque una IRQ en ring 0 usa el scratch de
kernel y lo restaura al salir. Los hooks restauran desde la tabla de procesos
(no desde un `FpuState` local) para no añadir 512 bytes a la pila de kernel;
del mismo modo, `fork` copia solo los campos pequeños del padre.

### fork

1. `current_frame()` obtiene el frame de la syscall en curso y
   `read_frame(frame)` lo copia.
2. `child_context(&parent)` conserva RIP/RFLAGS/RSP/GPR (incluidos `rcx` y
   `r11` reales) y pone `rax = 0`.
3. Con la tabla bloqueada se copian solo los campos pequeños del `Process`
   actual (`root`, `pid`, `fs_base`, `brk`, `mmap_base`, `cwd`, `sig_blocked`,
   `umask`) y se busca un slot libre (nunca el 0, reservado a PID 1). Sin
   slot: `EAGAIN`. No se copia el `Process` entero para no añadir su
   `FpuState` de 512 bytes a la pila de kernel.
4. `init::clone_address_space(root)` bloquea `FRAME_ALLOCATOR` y llama
   `user_space::clone_user_space`: copia la ventana baja y la región alta a
   frames nuevos, comparte las hojas supervisoras y el kernel, y libera todo lo
   asignado si falla. Después copia la tabla de VMAs del padre al slot hijo.
5. Se elige la pila de kernel del hijo (`kernel_stack_top`) y se publica el hijo
   `Runnable` con un PID nuevo, el contexto copiado y los mismos `fs_base`,
   `cwd`, `sig_blocked` y `umask` del padre. El `fpu` del hijo se escribe
   directamente en la tabla desde `fpu::scratch_state()` (el estado vivo que
   guardó la entrada), no desde el campo `parent.fpu`, que puede estar
   desactualizado. El padre recibe el PID; el hijo continúa tras el `syscall`
   con 0.

Los recursos se reservan antes de ocupar el slot, así que un fallo no deja
procesos a medias. Sin frames o pila se devuelve `ENOMEM`; los errores del
clonador se propagan como `-errno`. Ya no existe `fork_frame` ni copia del
frame a la pila hija.

### cwd por proceso

`Cwd` es un array inline de `CWD_MAX = 256` bytes más `len`, `Copy` y sin
allocación. `Cwd::root()` construye `/` en tiempo de compilación, `set()` exige
ruta absoluta, sin NUL y de longitud `<= CWD_MAX` (`ENAMETOOLONG` si no cabe) y
`as_str()` devuelve la vista UTF-8 (o `/` si la invariante se rompiera).

- PID 1 arranca en `/`; `fork` copia el cwd y `execve` lo conserva.
- El dispatcher resuelve toda ruta de usuario con `resolve_path`, que llama a
  `kernel_fs::path::resolve_at(cwd, path)`. Aplica a `open`/`openat` (solo
  `AT_FDCWD`), `stat`/`lstat`/`access`, `newfstatat`/`faccessat` y `execve`.
  Las rutas relativas se normalizan (`//`, `.`, `..`) sin escapar de `/`.
- `chdir` resuelve contra el cwd, comprueba con `vfs::stat_path` que el modo
  tenga `S_IFMT == S_IFDIR` y guarda la ruta normalizada; `ENOTDIR`, `ENOENT`,
  `EFAULT` y `ENAMETOOLONG` se propagan.
- `getcwd` exige `size >= len + 1` (`ERANGE`), valida el buffer (`EFAULT`) y
  escribe el cwd y un NUL; devuelve el puntero `buf` como Linux.
- `fchdir` (81) sigue devolviendo `-ENOSYS`.

### señales, umask y grupos

Se modelan las señales 1..=64 con pending de 64 bits (señal `n` = bit `n-1`)
y una tabla global de acciones por slot y `sig-1`
(`SIG_ACTIONS: SpinLock<[[SigAction; 64]; 8]>`). `Process::sig_blocked` se
hereda con `fork`; el hijo empieza con `sig_pending = 0`. `execve` pone la
máscara y el pending a 0, convierte handlers capturados a `SIG_DFL` y conserva
`SIG_IGN` (`reset_signals_for_exec`); `exit` y la muerte por señal limpian la
tabla del slot. La entrega usa `pending & !blocked`; `SIGKILL` se fuerza aunque
estuviera bloqueado.

- `rt_sigaction` (13) valida `sig` en 1..=64 y `sigsetsize == 8`. Lee 32 bytes
  del `struct sigaction` kernel (`handler`@0, `flags`@8, `restorer`@16,
  `mask`@24), guarda la acción en la tabla del slot actual y escribe la
  anterior en `oldact` si no es nulo. `SIGKILL` y `SIGSTOP` no se pueden
  capturar: `handler > SIG_IGN` devuelve `-EINVAL`. `-EFAULT`/`-EAGAIN` son los
  otros errores posibles.
- `rt_sigprocmask` (14) valida `how` (0 `BLOCK`, 1 `UNBLOCK`, 2 `SETMASK`) y
  `sigsetsize == 8`; lee el `set` u64, aplica
  `signal_mask_after(current, set, how)`, limpia el bit de `SIGKILL`, actualiza
  el proceso y escribe la máscara previa en `oldset` si no es nulo.
- `rt_sigpending` (127) escribe `pending & !blocked`. `kill` (62) usa los tres
  selectores POSIX (`pid > 0`, `pid == 0` = pgrp actual, `pid < 0` = grupo
  `-pid`; `kill(-1)` es el grupo 1), con `sig == 0` solo comprueba existencia.
  Con `1..=64` escribe el bit de pending en todos los destinos y pasa a
  `Runnable` un `Blocked` que no bloquee la señal. `tgkill` (234) exige
  `tgid == tid` y un PID existente porque no hay hilos reales.
- `rt_sigsuspend` (130) valida `sigsetsize == 8` y lee `mask` (0 si es nulo);
  guarda la máscara anterior en `sigsuspend_old_mask`, instala la nueva, limpia
  pending ignorados, marca `in_sigsuspend` y comprueba si queda alguna señal
  entregable. En ese caso devuelve 0 sin bloquear y el hook construye el frame;
  si no, deja el proceso `Blocked` y devuelve 0.
- `rt_sigreturn` (15) lee el frame actual, toma `user_rsp = frame.user_rsp()`,
  valida el magic en `user_rsp+176`, reconstruye el `InterruptFrame` desde los
  22 u64 en `user_rsp..+176` y la máscara en `+184`, escribe el frame
  restaurado y devuelve `(saved.rax, saved_mask)`; el dispatcher actualiza
  `sig_blocked` y escribe `saved.rax` en `rax`. Un frame ausente, una pila
  fuera de ventana o un magic distinto devuelven `-EFAULT`. Antes de restaurar,
  `valid_saved_context` exige `cs = 0x23`, `ss = 0x1b`, RIP/RSP dentro de
  `USER_BASE..USER_LIMIT`, el bit reservado de RFLAGS y ningún bit IOPL/NT/VM:
  como el retorno es `iretq`, un frame de señal forjado no puede volver a
  ring 0.
- `signals::deliver` sirve para cualquier señal: exige `handler > 1`,
  `restorer != 0` y el bit desbloqueado; calcula
  `sig_rsp = ((user_rsp - 256) & !15) | 8`, valida
  `sig_rsp + SIGNAL_FRAME_LEN (200) <= user_rsp` dentro de
  `USER_BASE..USER_LIMIT` y escribe en la pila de usuario el restorer (`+0`),
  los 22 u64 del frame (`+8..+184`), `FRAME_MAGIC` (`+184`) y la máscara a
  restaurar (`+192`): 200 bytes usados, 256 reservados por debajo de la pila
  interrumpida. El frame del handler deja `rip = handler`, `cs = 0x23`,
  `ss = 0x1b`, `rsp = sig_rsp`, `rflags = 0x202`, `rdi = señal`, `rax = 0` y
  el resto de GPRs a cero (también `vector`/`error_code`). Si falta el restorer
  se registra una vez `kernel: signal no restorer`; si la entrega falla, el
  pending se conserva.
- Las acciones por defecto terminan `SIGHUP`, `SIGINT`, `SIGQUIT`, `SIGILL`,
  `SIGTRAP`, `SIGABRT`, `SIGBUS`, `SIGFPE`, `SIGKILL`, `SIGSEGV`, `SIGPIPE`,
  `SIGTERM`, `SIGXCPU`, `SIGXFSZ` y `SIGSYS` (con core para los síncronos y
  `SIGQUIT`), ignoran `SIGCHLD`, `SIGCONT`, `SIGWINCH` y `SIGURG`, y también
  ignoran el grupo de stop (`SIGSTOP`/`SIGTSTP`/`SIGTTIN`/`SIGTTOU`) porque no
  hay stop/reanudación. El resto del rango termina. Una acción terminante
  marca el destino `Zombie`, guarda `señal` (`+0x80` si core), despierta al
  padre con `SIGCHLD` y el hook reselecciona antes de devolver un frame; un
  `SIGCHLD` pendiente con `SIG_IGN` también se despierta solo si hay handler
  real, conservando el ciclo de ash.
- La consola con `ISIG` consume `0x03`/`0x1c`/`0x1a` y envía
  `SIGINT`/`SIGQUIT`/`SIGTSTP` al pgrp de consola (fallback al proceso actual);
  el byte no se devuelve y `read` falla con `-EINTR`, que el hook de salida usa
  para entregar la señal. `Ctrl-C` mata un `cat` por defecto y ash recupera el
  prompt con su handler.
- `umask` (95) guarda `mask as u32` en el proceso (inicial `0o022`) y devuelve
  la anterior. El valor se conserva en `fork` y `execve`, pero todavía no se
  aplica a `open`/`create`.
- Cada proceso guarda `pgid` y `sid`; PID 1 arranca en 1/1, `fork` los hereda
  y `execve` los conserva. `getpgrp`/`getpgid`/`getsid` consultan la tabla y
  `setpgid`/`setsid` los actualizan. Las reglas están simplificadas: no se
  comprueba si el hijo hizo `execve`, no hay terminal de control por sesión y
  solo se valida que el grupo destino exista en la misma sesión.

Limitaciones: no hay `siginfo`, `sigaltstack`, `SA_RESTART` ni
stop/reanudación real (`SIGSTOP`/`SIGTSTP` se ignoran); el `mask` del handler
es simplificado (solo se restaura la máscara guardada). La pila de señal se
valida contra las PTEs de la ventana baja. Los page faults de ring 3 se
entregan como `SIGSEGV` (`process::on_page_fault`); los de ring 0 siguen
parando el CPU. `wait4` bloqueado se cancela con `-EINTR` ante una señal
entregable (no bloqueada y con acción distinta de `SIG_IGN`) antes de ejecutar
el handler o terminar; no hay `SA_RESTART`.

### execve

`execve(path, argv, envp)` vive en el módulo `exec` y usa el initramfs que
`init::kernel_main` guarda en un `SpinLock<Option<&'static [u8]>>`
(`init::initramfs()`). El frame allocator se presta con
`init::with_frames(|frames| ...)`, que mantiene `FRAME_ALLOCATOR` bloqueado
durante la operación: el closure no puede volver a entrar en `execve`,
`clone_address_space` ni el loader.

Flujo:

1. `current_frame()` (si no hay, `EINVAL`) y `process::current_root()`.
2. `CpioArchive::parse` del initramfs; el dispatcher ya resolvió la ruta
   contra el cwd y `exec` le quita los `/` iniciales. `resolve_executable`
   busca la entrada y, si es un symlink `S_IFLNK`, sigue su payload: un target
   absoluto se normaliza tal cual y uno relativo se une al directorio del link;
   `kernel_fs::path::normalize` trabaja sobre una ruta con `/` inicial, así que
   `..` se acota en la raíz y no escapa del initramfs. El bucle permite como
   máximo 8 links (`ELOOP` al noveno) y rechaza payloads no UTF-8 (`EINVAL`).
   Entrada inexistente `ENOENT`; directorio `EACCES`; otra entrada no regular
   `ENOEXEC`. El initramfs puede incluir `bin/busybox` (fixture opcional
   empaquetado por `kernel-tests/userland/build.sh`), que además crea los
   symlinks de applets (`bin/ls -> busybox`, `bin/sh -> busybox`, ...); el
   builtin `bb` de la shell ejecuta `bin/busybox` con
   `argv = ["busybox", NULL]`.
3. `user::initial_stack_size` valida el tamaño antes de tocar memoria;
   `argv`/`envp` que no caben devuelven `E2BIG`.
4. `clone_address_space(old_root)` copia ambas regiones a frames nuevos y
   comparte el kernel. `user_space::clear_user_space` libera las hojas USER y
   los PT privados del clon (ventana baja y región alta).
5. `PageTableBuilder::with_root(IdentityPageMemory, &mut frames, new_root)`
   reutiliza el root y `user::load_elf` carga el ELF y el stack. Un fallo de
   carga destruye el root nuevo y devuelve `ENOEXEC` sin activar nada.
6. `process::set_current_root(new_root)`, `cpu::switch_address_space(new_root)`,
   `init::destroy_address_space(old_root)` libera el address space anterior ya
   inactivo, `process::reset_slot(current)` limpia las VMAs altas y
   `process::set_current_brk(loaded.brk)`,
   `process::set_current_mmap_base(USER_STACK_BOTTOM)`,
   `process::set_current_fs_base(0)`, `process::reset_signals_for_exec()`,
   `kernel_core::fpu::reset_scratch()`, `process::reset_fpu_for_exec()` y
   `reset_frame_for_exec(frame, entry, rsp)`. El reset de FS evita que la
   imagen nueva herede el TLS de la anterior; el reset de FPU evita que herede
   x87/XMM (el scratch queda en la plantilla y `process.fpu` en el default).
   El break y la región anónima tampoco se heredan. El cwd y el `umask` sí se
   conservan; la máscara de señales bloqueadas vuelve a 0. `reset_frame_for_exec` deja `rip = entry`,
   `rsp = rsp`, `cs = 0x23`, `ss = 0x1b`, `rflags = 0x202`, `rax = 0` y limpia
   GPR, `vector` y `error_code`. Si algún paso posterior al cambio de root
   fallara, el kernel se detiene.

`process` expone `current_root() -> Option<Frame>` y
`set_current_root(root) -> KernelResult<()>`; el setter valida root no nulo y
alineado a 4 KiB y actualiza el slot actual. También expone
`current_fs_base() -> u64`, `set_current_fs_base(base) -> KernelResult<()>`,
`current_brk() -> u64`, `set_current_brk(brk) -> KernelResult<()>`,
`current_mmap_base() -> u64`, `set_current_mmap_base(base) ->
KernelResult<()>`, `current_cwd() -> Cwd`, `set_current_cwd(path) ->
KernelResult<()>`, `current_sig_blocked() -> u64`,
`set_current_sig_blocked(mask) -> KernelResult<()>`,
`signal_mask_after(current, set, how) -> KernelResult<u64>`,
`reset_signals_for_exec() -> KernelResult<()>`,
`reset_fpu_for_exec() -> KernelResult<()>`, `current_umask() -> u32`,
`set_current_umask(mask) -> KernelResult<u32>` y `pid_exists(pid) -> bool`.
Los tests usan una tabla fake.

### FS base (TLS) por proceso

`kernel-core` expone `cpu::read_fs_base()` y `cpu::write_fs_base(base)`. En
bare metal usan `rdmsr`/`wrmsr` sobre `IA32_FS_BASE` (MSR `0xC000_0100`, CPL0);
en host devuelven 0 o ignoran el valor. No se usa `FSGSBASE`, así que el
userland debe programar TLS con `arch_prctl(ARCH_SET_FS, ...)`.

- PID 1 se crea con `fs_base = 0` y `process::init` escribe el MSR.
- `fork` hereda el `fs_base` del padre (el hijo ve el mismo TLS hasta que lo
  cambie).
- El hook de salida de syscall escribe `IA32_FS_BASE` con el valor del proceso
  destino justo después de cambiar CR3.
- `execve` pone la base a 0 después de activar el nuevo root.
- `arch_prctl` soporta `ARCH_SET_FS` (0x1002) y `ARCH_GET_FS` (0x1003); el
  `ARCH_GET_FS` escribe un `u64` little-endian en el puntero de usuario y
  devuelve `-EFAULT` si es nulo o cae fuera de la ventana. GS no está
  implementado: `ARCH_SET_GS`/`ARCH_GET_GS` y los códigos desconocidos
  devuelven `-EINVAL`.

### Stack inicial SysV

`user::load_elf` mapea cuatro páginas (16 KiB) en
`USER_LIMIT - 16 KiB..USER_LIMIT` con `READ|WRITE|USER` y construye:

```text
rsp + 0                    argc (u64)
rsp + 8                    argv[0] ... argv[argc-1], NULL
                           envp[0] ... envp[n-1], NULL
                           auxv: AT_NULL (0), 0
                           padding
                           cadenas argv/envp (NUL-terminadas)
```

El tamaño se redondea a 16 bytes, el padding queda por encima de las cadenas y
`rsp` apunta al inicio del frame, por lo que está alineado a 16. Todos los
punteros caen en la misma pila de usuario; nunca se escribe un puntero del
kernel. Si el frame no cabe en 16 KiB, `load_elf` devuelve `None` y el caller
decide (`E2BIG` en `execve`).

El ELF se valida con `Elf64Header::validate_image`; los segmentos deben quedar
dentro de la ventana y no solapar la pila. Se cargan con un `UserSink` que
asigna frames, los zeroa y los mapea primero RW|USER; después se aplican los
permisos finales (W^X: RW y EX no pueden coexistir). El mapeo usa
`user::map_page`, una versión out-of-line de `PageTableBuilder::map` que recorre
las tablas con `PageTableMemory`/`FrameSource` y zeroa las tablas nuevas entrada
a entrada. La pila de kernel por proceso es de 64 KiB y varios
`PageTable::new()` de 4 KiB alineados en el mismo frame la desbordaban.

### Memoria de usuario (brk, mmap anónimo y file-backed)

`user::LoadedUser` incluye `brk`, calculado al cargar el ELF como el fin del
mayor segmento `LOAD` (`max(p_vaddr + p_memsz)`) redondeado a 4 KiB, o
`USER_BASE` si no hay segmentos. `load_elf` rechaza la imagen si el break
resultante supera `USER_STACK_BOTTOM`.

Cada `Process` conserva `brk` y `mmap_base` para la ventana baja. El break
sigue creciendo hacia arriba en `USER_BASE..USER_STACK_BOTTOM`; los mappings
nuevos viven en la región alta:

```text
USER_HIGH_BASE 0x0000_0010_0000_0000
  8 MiB reservados para intérprete/reserva
  mmap anónimo, de fichero y MAP_FIXED -> crece hacia abajo con guard page
USER_HIGH_MMAP_TOP = USER_HIGH_LIMIT - 8 MiB (pila dinámica futura)
USER_HIGH_LIMIT 0x0000_0010_0400_0000
```

`process::mmap(address, length, protection, flags, fd, offset)` implementa la
ABI de seis argumentos:

- Anónimo: exige `MAP_PRIVATE|MAP_ANONYMOUS`, `offset == 0`; rechaza
  `MAP_SHARED`. Inserta una `Vma::anon` y materializa páginas zeroed.
- Fichero: `fd` se resuelve con `vfs::fd_inode`, debe ser un fichero regular
  con `cache_id` y `offset` alineado a 4 KiB y menor que el tamaño. Se admiten
  `MAP_PRIVATE` RO/RX/RW y `MAP_SHARED` RO; `MAP_SHARED` escribible devuelve
  `EINVAL`. Inserta una `Vma::file` con `(fs_id, ino)` y `file_offset`.
- Sin `MAP_FIXED` busca el hueco más alto en
  `[USER_HIGH_MMAP_FLOOR, USER_HIGH_MMAP_TOP]` con guard page. `MAP_FIXED`
  exige dirección alineada dentro de la región alta, desmapea lo anterior y
  recorta las VMAs.
- `PROT_NONE` crea la VMA sin frames. `mprotect` posterior materializa cada
  página según el kind: zero para anónimo, contenido desde el page cache para
  fichero.
- Cada página de fichero se copia desde `page_cache::read_page` a un frame
  privado con `user::map_page_bytes`; no se comparten PTEs. El page cache
  sigue evitando relecturas del FS, pero cada proceso tiene su copia (deuda
  F2.1: refcounts y compartición de páginas de solo lectura).
- Si la asignación o la protección fallan, se liberan las páginas parciales
  (si están presentes) y se retira la VMA. Al terminar se ejecuta
  `flush_tlb_range`.

`process::munmap` y `process::mprotect` trabajan sobre las VMAs altas:
`munmap` limpia PTEs, libera frames privados y parte/elimina VMAs; `mprotect`
exige cobertura completa, actualiza VMA y PTEs, rechaza W^X, materializa
`PROT_NONE` y conserva `kind/file/file_offset` al dividir. Los rangos de la
ventana baja conservan el comportamiento no-op anterior para no romper
ash/busybox.

`user::map_anon`/`map_zero_page`/`map_page_bytes` asignan un frame por página,
lo zeroan o copian el contenido, y lo mapean con los flags pedidos. Los frames
liberados por `munmap`, `exec` o el reaping vuelven al `BitmapFrameAllocator`.

### Page cache

`page_cache` (en `kernel`) indexa páginas de 4 KiB por `(fs_id, ino,
page_index)` y las guarda como `Arc<[u8]>` en heap. Capacidad por defecto 2048
páginas (8 MiB) con LRU; `read_page` rellena desde `Inode::read` sin mantener
el lock durante el I/O, y `tmpfs` invalida por el hook `set_modify_hook`.
`PROT_NONE` registra el inodo para que `mprotect` pueda materializarlo. No hay
páginas sucias, writeback, `Loading` ni refcounts de mapeo: las páginas se
copian a frames privados y pueden desalojarse en cualquier momento. El detalle
de la compartición de page cache queda para F2.1.

Límites: 64 VMAs por proceso, sin página compartida entre procesos, sin COW ni
demand paging; la pila dinámica de la región alta llega con `PT_INTERP`/ld.so.

### Loader dinámico

`dynamic` extiende el loader con `PT_INTERP`. El ejecutable principal puede ser
`ET_EXEC` (bias 0) o `ET_DYN` (bias `USER_BASE - align_down(min_vaddr)`); sus
`PT_LOAD` se mapean con permisos finales y el BSS se zeroa. El intérprete se
resuelve por VFS (`/lib64/ld-linux-x86-64.so.2`), debe ser `ET_DYN` sin
`PT_INTERP` propio y se mapea en `USER_HIGH_BASE`, por debajo del área de mmap.
La entrada es `interp_bias + e_entry`.

El stack dinámico ocupa 8 MiB en `USER_HIGH_STACK_BOTTOM..TOP`, con guard page
bajo `USER_HIGH_MMAP_TOP`. El auxv incluye `AT_PHDR`, `AT_PHENT`, `AT_PHNUM`,
`AT_PAGESZ`, `AT_BASE`, `AT_FLAGS`, `AT_ENTRY`, credenciales, `AT_HWCAP`
conservador (FPU/TSC/CMOV/FXSR/SSE/SSE2), `AT_SECURE=0`, `AT_RANDOM` (16 bytes
de virtio-rng con fallback), `AT_EXECFN`, `AT_CLKTCK=100` y `AT_NULL`. El main
conserva el break bajo y las VMAs de intérprete/pila se registran para que
`ld.so` pueda aplicar RELRO con `mprotect`.

Syscalls añadidas para glibc/ld.so: `pread64`, `madvise`, `readlink`/
`readlinkat`, `getrlimit`/`prlimit64`, `sched_getaffinity`, `select`/`pselect6`.
`rseq` sigue devolviendo `ENOSYS` (glibc lo tolera).

### PTY y /dev/pts

`pty` implementa pares maestros/esclavos con `/dev/ptmx` y `/dev/pts/N`
(interceptados en `fd_open`). Cada par tiene buffers de 4 KiB, `termios`,
`winsize`, `pgrp`/`sid`, modo canónico con eco, `ISIG` (Ctrl-C/Ctrl-\), EOF y
poll readiness. La E/S bloqueante usa `Pending::PtyRead/PtyWrite`; el wake
marca también `Poll`/`Epoll`, que reevalúan readiness. Un `select`/`pselect6`
traduce `fd_set` a `fd_poll` (no bloquea; `poll`/PTY blocking cubren la espera).

Límites: job control completo (`SIGSTOP`/`SIGCONT`, `fg`), `/dev/tty` ligado al
PTY de control y `SIGWINCH` quedan pendientes; `/dev/pts/N` no aparece
dinámicamente en readdir.

### /proc dinámico

`ProcFs` consulta un `ProcBackend` registrado por el kernel para uptime,
meminfo, mounts, procesos, VMA, fds, cmdline, `exe` y `fd/N`; `/proc/self` es
un alias de directorio al pid actual. Sin backend mantiene el árbol estático de
fallback. `meminfo` usa frames libres y page cache; algunos contadores
(`PageTables`, `Buffers`, `starttime`, RSS) son aproximados o cero.

### exit y wait4

`exit(status)` marca el proceso actual como `Zombie`, guarda el wait status
POSIX `(status & 0xff) << 8`, limpia su `Pending` y pone `SIGCHLD` pendiente en
el padre (por PPID). Si el padre está `Blocked` en `rt_sigsuspend`, tiene
handler real y `SIGCHLD` no está bloqueado, pasa a `Runnable`. Además, si el
padre tiene `Pending::Wait` y su filtro de PID acepta al hijo que salió, también
se despierta. El zombie no se cosecha aquí. La muerte por señal hace lo mismo,
guarda `señal` en los 7 bits bajos (`+0x80` si core), limpia pending/acciones y
`Pending` del slot. PID 1 escribe una sola vez
`kernel: userland exit status=<status>` con el código original. El hook detecta
el zombie, cierra sus fds fuera del lock y cambia de tarea; si PID 1 sale y no
queda nadie, el CPU se detiene.

`wait4(pid, status, options, rusage)` solo considera hijos del proceso actual:

- `pid > 0` el exacto, `pid == -1` cualquiera, `pid == 0` el pgrp del llamador
  y `pid < -1` el grupo `-pid`.
- Si encuentra un zombie, valida `status_ptr`, libera el slot, encola o
  destruye su address space (según la ruta) y escribe el wait status crudo en
  4 bytes little-endian; devuelve el PID.
- Si solo hay hijos vivos y se pasa `WNOHANG`, devuelve 0 sin bloquear.
- Si solo hay hijos vivos y no se pasa `WNOHANG`, marca el proceso `Blocked`,
  guarda `Pending::Wait { status_ptr, pid, options }` en la tabla por slot y
  devuelve 0. El hook de salida guarda el frame y elige otro proceso.
- Sin hijos devuelve `ECHILD`. `rusage` se ignora.

La tabla `Pending` (`SpinLock<[Option<Pending>; MAX_PROCESSES]>`) contiene
`Wait`, `PipeRead`, `PipeWrite` y `Futex`.
`complete_pending(slot, frame)` se llama después de `activate_target`
(CR3/FS/GS del destino ya activos) y antes de `deliver_pending`. Para `Wait`:

- Si hay un zombie que coincide, lo cosecha, escribe `status_ptr` (0 = no
  escribir), pone `frame.rax = pid` y limpia el pending.
- Si no hay zombie y hay una señal entregable (`SIGKILL` o pending no bloqueado
  con acción distinta de `SIG_IGN`), cancela con `frame.rax = -EINTR`, limpia el
  pending y deja que `deliver_pending` ejecute el handler o termine el proceso.
  No hay `SA_RESTART`.
- Si no hay zombie ni señal, es un despertar espurio: restaura el pending,
  vuelve a `Blocked` y el hook reselecciona sin devolver el frame. Si no queda
  nadie, `hlt`.

Para `Futex`, el despertar normal deja `frame.rax = 0` y el slot en
`Running`; una señal entregable (`SIGKILL` incluido) cancela con
`frame.rax = -EINTR`, igual que `wait4` y los pipes. `Complete_pending` no
vuelve a leer el `u32`: el wake es autoritativo y userspace debe repetir el
bucle. Los sleeps futuros deben añadir su variante aquí y devolver
`PendingOutcome::Blocked` mientras la condición no se cumpla. Los pipes tienen
sus dos variantes y se describen en el apartado siguiente. Sin `waitid`; solo
se implementan los filtros de PID/pgrp descritos, sin `WUNTRACED` ni
`WCONTINUED`.

### futex privado y robust list

`syscall/futex.rs` implementa el subconjunto mínimo:

- `FUTEX_WAIT` valida `uaddr` con `read_user::<u32>` (ventana de usuario, sin
  desreferenciar fuera de ella), compara el valor con `val` y solo bloquea si
  coincide. La comparación pura (`futex_wait_on`) es testeable sin memoria de
  usuario real.
- La clave del waiter es `(slot del proceso, uaddr)`. El slot identifica el
  address space; `fork` da al hijo otro slot y copia las páginas, de modo que
  padre e hijo no comparten futex. Tampoco hay `MAP_SHARED` ni hilos reales, así
  que no existe futex compartido.
- `FUTEX_WAKE` no necesita que el llamador comparta ni mapee `uaddr`: recorre
  `Pending::Futex` con la misma clave, despierta como máximo `val` slots
  `Blocked` (`val == 0` no despierta), los marca `Runnable` y devuelve cuántos
  cambió. Un waiter ya `Runnable` por un wake anterior no se cuenta dos veces.
- `timeout != 0`, `REQUEUE`/`CMP_REQUEUE`/`WAKE_OP`/`FD`/`WAIT_BITSET`/
  `WAKE_BITSET`, prioridad heredada y flags desconocidos devuelven `-ENOSYS`;
  `uaddr2`/`val3` se ignoran. No hay hrtimers.
- El wake no completa la syscall: el hook de planificación llama a
  `complete_pending`, que fija `rax = 0` o `-EINTR` y limpia el pending.

`set_robust_list(head, len)` valida `len == 24` (tamaño de
`struct robust_list_head` en x86_64), acepta `head == 0` y, si no es nulo,
comprueba que los 24 bytes caen en la ventana de usuario. Guarda `RobustList {
head, len }` en `Process`. `get_robust_list(pid, head_ptr, len_ptr)` solo
atiende al proceso actual (`pid == 0` o su PID), valida ambos punteros de salida
y escribe `head`/`len`. El fork deja la lista del hijo vacía. La lista **no se
recorre en `exit`**: los robust mutexes no se marcan como `EOWNERDEAD` todavía y
`set_tid_address` sigue siendo un stub que devuelve el PID.

### Pipes bloqueantes

El dominio `fd` está dividido por responsabilidades:

```text
fd/mod.rs     declaraciones, re-exports y orden de locks
fd/table.rs   FD_MAX, FdObject, FdSlot, FD_TABLES y helpers de slot
fd/ops.rs     fd_init/copy/close/open/read/write/lseek/getdents/stat/dup/...
fd/pipe.rs    Pipe, PipeReadEnd, PipeWriteEnd, buffer y Drop
fd/poll.rs    fd_poll y bits POLL* de readiness
fd/epoll.rs   EpollState, epoll_ctl y epoll_collect
fd/tests.rs   tests de host (tabla, operaciones y pipes)
```

Un `Pipe` se comparte con `Arc` y guarda `SpinLock<PipeState>`:

```text
buffer: VecDeque<u8>   capacidad PIPE_CAPACITY = 4096
readers: usize         extremos de lectura vivos
writers: usize         extremos de escritura vivos
closed: bool           readers == 0 && writers == 0
```

`FdObject` añade `PipeRead(Arc<PipeReadEnd>)` y
`PipeWrite(Arc<PipeWriteEnd>)`. `readers`/`writers` cuentan objetos de extremo,
no descriptores: `dup`/`dup2`/`dup3`/`fork` clonan el mismo `Arc` y el `Drop`
del último `Arc` decrementa el contador y despierta a los waiters del otro
lado. `O_NONBLOCK` vive en el extremo (equivalente a la open file description):
los duplicados lo comparten y `fcntl(F_SETFL)` lo actualiza. `fd_stat` reporta
`S_IFIFO|0o600`, `lseek` da `-ESPIPE`, `ioctl` `-ENOTTY` (no es tty),
`getdents` `-ENOTDIR` y `fd_access` informa de la dirección.

Flujo de bloqueo, wake y completado:

1. `sys_read` valida `ptr/len` y llama a `fd_read`. En un pipe vacío con
   writers, `PipeReadEnd::read` devuelve `WouldBlock` después de soltar el lock
   de la tabla y el del objeto. Si el extremo es no bloqueante, el syscall
   devuelve `-EAGAIN`; si no, `process::block_on_pipe_read` guarda
   `Pending::PipeRead { end, ptr, len }`, marca el proceso `Blocked` y el
   syscall devuelve 0. El hook de salida guarda el frame y elige otra tarea.
2. `sys_write` es simétrico con `Pending::PipeWrite` cuando el buffer está
   lleno y hay readers. Un write sin readers no bloquea: `fd_write` devuelve
   `-EPIPE` y encola `SIGPIPE` para el proceso actual.
3. Al escribir datos, `PipeWriteEnd::write` libera el lock del pipe y llama a
   `wake_pipe_waiters(pipe, Read)`, que toma `PROCESSES -> PENDING`, recorre la
   tabla por slot y marca `Runnable` los `Pending::PipeRead` cuyo
   `Arc::ptr_eq(end.pipe_arc(), pipe)` coincide. Al leer y liberar espacio (o
   al cerrar un extremo) se despierta el lado simétrico. Los waiters no se
   eliminan: el scheduler reintenta la operación.
4. `complete_pending` corre con `PROCESSES` bloqueada y CR3 del destino activo.
   Para `PipeRead`/`PipeWrite` comprueba primero una señal entregable
   (`pending_deliverable`) y cancela con `frame.rax = -EINTR`; si no, valida el
   buffer de usuario y reintenta la lectura/escritura. Con progreso fija
   `frame.rax` (bytes) y deja el proceso `Running`; EOF fija 0; `EPIPE` fija
   `-EPIPE` y encola `SIGPIPE` con `send_signal_in`; si sigue vacío/lleno,
   vuelve a `Blocked`, restaura el `Pending` y el scheduler elige otra tarea
   (bucle de `on_syscall_exit`/`on_timer`).
5. La variante de completion no llama al wake normal (tomaría `PROCESSES` de
   nuevo y se autobloquearía): usa `wake_pipe_waiters_locked` con la tabla ya
   bloqueada. Tras el progreso despierta al lado contrario para que su propio
   `complete_pending` pueda avanzar.

Límites de esta entrega: buffer único de 4 KiB por pipe (no `PIPE_BUF`
atómico por escritor), escrituras parciales permitidas, `readv`/`writev` no
duermen sobre pipes; `poll`/`epoll` sí consultan datos y espacio. No hay
`splice`/`tee`, pipes con nombre/FIFO en el VFS ni `F_SETPIPE_SZ`.

### Limitaciones

- El quantum del timer no está calibrado y el scheduler es CFS-like sin
  deadline/EEVDF: usa `vruntime` y peso por nice, pero no hay syscall `nice`
  todavía (todos los procesos pesan `NICE_0_LOAD`), no mide el tiempo real de
  CPU (1 tick = 1 unidad), el quantum es fijo y SMP/runqueues por CPU siguen
  pendientes. La inanición está acotada por `vruntime`, no por una cota de
  latencia; `wait4`, los pipes bloqueantes y el futex privado ya duermen con
  `Pending`.
- `futex` solo cubre `WAIT`/`WAKE` privados: sin futex compartido, `REQUEUE`,
  `WAKE_OP`, bitsets, prioridad heredada ni timeouts (no hay hrtimers). La
  robust list se guarda pero no se procesa en `exit` y, sin hilos reales, dos
  tareas no comparten un futex.
- `vfork`/`clone` se sirven como `fork`: no comparten address space ni
  suspenden al padre; los hilos reales (`CLONE_THREAD`) no existen.
- Las señales 1..=64 tienen pending, máscara y acciones reales, pero el modelo
  es un subconjunto: no hay `siginfo`, `sigaltstack`, señales síncronas de
  hardware, `SA_RESTART` ni stop/reanudación (`SIGSTOP`/`SIGTSTP`/`SIGTTIN`/
  `SIGTTOU` se ignoran). `kill`/`tgkill` ya entregan; el `sa_mask` del handler
  es simplificado (solo se restaura la máscara guardada) y la pila de señal se
  valida contra la ventana de usuario, no contra las páginas mapeadas. Ash sale
  de `while (!got_sigchld && !pending_sig) sigsuspend()` porque el handler de
  busybox se ejecuta de verdad.
- `poll`/`ppoll`/`epoll` bloquean con deadline, pero el timeout se mide en
  ticks del LAPIC sin calibrar (redondeo hacia arriba y hasta un tick de
  retraso); `ppoll`/`epoll_pwait` ignoran la máscara de señales. La familia
  `epoll` es básica: sin `epoll_create` (213), `EPOLLET`, `EPOLLONESHOT`,
  `EPOLLEXCLUSIVE`, `eventfd` ni anidamiento; solo `epoll_create1`, `epoll_ctl`
  y `epoll_wait`/`epoll_pwait`.
- Con `bb sh` interactivo el prompt `# ` aparece, `ls /` imprime el listado y
  vuelve al prompt, `cat /hello.txt` imprime `hello from tmpfs`, `pwd` responde
  `/`, `cd /tmp` + `pwd` responde `/tmp` y `exit` devuelve `bb: status=0` y
  `kernel> `. En ese flujo ya no aparece `sendfile` (40): `cat /hello.txt`
  copia con `sendfile`. `build.sh` crea los
  symlinks `bin/<applet> -> busybox` (incluido `bin/ls`) y `execve` los
  resuelve: `/bin/ls /` imprime `dev etc hello.txt motd tmp`. El camino corto
  `ls /` sigue respondiendo `sh: ls: not found`: este BusyBox no lleva
  `FEATURE_SH_STANDALONE` y ash busca el comando en el `PATH` con `stat` contra
  el VFS/tmpfs, que no expone `/bin`; el initramfs solo se consulta en
  `execve`. Tras `/bin/ls /` ash recupera el prompt porque el hijo exit marca
  `SIGCHLD`, el padre se despierta de `rt_sigsuspend`, el handler de busybox se
  ejecuta y `rt_sigreturn` restaura el contexto. El builtin `bb ls /` de la
  shell del kernel también lista `hello.txt` porque ejecuta el applet
  directamente.
- Hay grupos y sesiones por proceso y pgrp de consola: ash entra en job
  control sin el aviso `can't access tty`. Con `ISIG`, `Ctrl-C`/`Ctrl-\`
  generan `SIGINT`/`SIGQUIT` y `Ctrl-Z` genera `SIGTSTP`; el byte se consume y
  `read` devuelve `-EINTR`. `SIGTSTP` se ignora porque no hay stop/reanudación,
  así que no se pueden suspender ni reanudar trabajos.
- `arch_prctl` solo cubre FS; GS no está soportado. `getrandom` usa virtio-rng
  cuando está presente y, si no, un xorshift64* de relleno; ninguno es un CSPRNG
  certificado.
- busybox imprime su banner, `bb echo hello`, `bb cat /hello.txt` y
  `bb ls /` terminan con `bb: status=0`. `bb ls /` ya imprime el listado
  (`dev etc hello.txt motd tmp`) porque `writev` (20) está implementada;
  `dup`/`dup2`/`dup3` también están implementados y `dup2` (33) ya no aparece
  en la secuencia `kernel: enosys`. `sendfile` (40)
  ya está implementada y `bb cat /hello.txt` termina con `bb: status=0`. Ya no
  aparecen `ioctl` (16), `fcntl` (72), `writev` (20), `rt_sigaction` (13),
  `rt_sigprocmask` (14) ni `getcwd` (79), ni antes `stat` (4),
  `clock_gettime` (228) o `gettimeofday` (96). En el flujo manual `bb sh` +
  `mount -t proc proc /proc` + `umount /proc` aparece `kernel: enosys 89`
  (`readlink`, consultado por busybox al comprobar/actualizar `/etc/mtab`);
  ambas operaciones terminan bien.
- La memoria de usuario está limitada a la ventana de 4 MiB: brk crece hacia
  arriba desde el ELF y mmap hacia abajo desde la pila, con una guard page entre
  ambos. Sin `MAP_FIXED`, sin mapeos de fichero, sin COW y sin `munmap` real;
  `brk` al decrecer y `munmap`/`mprotect` no liberan frames ni cambian
  permisos.
- `execve` solo carga ELF estáticos: no hay enlazador dinámico ni
  intérprete, y los segmentos deben caer en `USER_BASE..USER_LIMIT`.
- `envp` se copia a la pila, pero la shell pasa `NULL`; no hay entorno real ni
  variables heredadas.
- Cada proceso tiene una tabla de 64 descriptores (`FD_MAX`); no hay fds > 63.
  Los pipes usan un buffer de 4 KiB, contadores de extremos y
  `Pending::PipeRead`/`PipeWrite`; `readv`/`writev` no duermen sobre pipes,
  mientras que `poll`/`epoll` sí informan de datos y espacio libre. No hay
  `splice`/`tee` ni FIFOs con nombre.
- `fcntl` solo modela `FD_CLOEXEC`, `F_DUPFD*`, `O_NONBLOCK` de pipes y flags
  básicos; no hay `flock`, `F_SETLK`/`F_SETLKW`, leases ni flags avanzados.
- La consola tiene `winsize`/`termios` reales y pgrp de primer plano, pero no
  es un terminal POSIX completo: no entrega señales de control ni hay terminal
  de control por sesión. `fchdir` (81) y `statfs` (137) devuelven `-ENOSYS`.
- Zombies solo con `wait4`: sin padre que espere, el slot queda ocupado.
- No se liberan address spaces ni frames de hijos al cosecharlos; un `execve`
  fallido filtra el root clonado y sus frames.
- `wait4` bloquea sobre `Pending::Wait`; no hay `waitid`, `WUNTRACED`,
  `WCONTINUED` ni restart con `SA_RESTART` (una señal entregable devuelve
  `-EINTR`). Los filtros de pgrp (`pid <= 0`) son básicos: comparan el `pgid` actual
  del hijo, sin job control ni parada/reanudación.
- `int 0x80` no planifica ni soporta `fork`/`execve`/`exit` con cambio de
  tarea.

## 5. VFS y tabla de descriptores

El módulo `vfs` mantiene el registro de mounts y delega los descriptores en
`fd`:

```text
VFS: SpinLock<Vfs>                        registro de mounts (kernel-fs)
FD_TABLES: SpinLock<[FdTable; 8]>         una tabla de 64 fds por slot
FdTable { slots: [Option<FdSlot>; 64] }
FdSlot { object: Arc<SpinLock<FdObject>>, cloexec: bool }
FdObject = Console { read, write } | File(Box<dyn File>)
         | PipeRead(Arc<PipeReadEnd>) | PipeWrite(Arc<PipeWriteEnd>)
         | Epoll(Arc<EpollState>)
```

La implementación vive en `fd/`: `table.rs` (objetos, tabla y helpers),
`ops.rs` (init/copy/close/open/read/write/lseek/getdents/stat/dup/cloexec),
`pipe.rs` (buffer y extremos), `poll.rs` (readiness), `epoll.rs` (intereses y
recogida) y `tests.rs` (host). `mod.rs` solo declara, re-exporta y documenta el
orden de locks.

`vfs::init()` es idempotente (`kernel_core::sync::Once`): monta un `Tmpfs` en
`/`, crea `/etc`, `/tmp`, `/bin` y `/overlay`, monta el devtmpfs estático en
`/dev`, deja `/proc` y `/mnt` como targets para los montajes bajo demanda y
monta la demo overlay de `/overlay` (lower tmpfs con `hello.txt` y `dir/a`,
upper/work tmpfs) con `OverlayFs::new`; el resultado se registra como
`kernel: overlay ok` o `kernel: overlay error`. Antes del primer montaje
instala los callbacks de consola de devtmpfs (`write` hacia
`EARLY_CONSOLE`, `read` hacia `syscall::console_read`, que envuelve
`serial_read`); si la instalación falla se registra
`kernel: devfs console error` y el arranque continúa. En `kernel_main` se llama
antes de activar las page tables de usuario y de entrar en ring 3; si falla
solo se registra `kernel: vfs error` y el arranque continúa.

| Ruta | Tipo | Modo | Contenido |
|---|---|---|---|
| `/` | directorio | 0o755 | raíz del tmpfs |
| `/hello.txt` | fichero | 0o644 | `hello from tmpfs\n` |
| `/motd` | fichero | 0o644 | `welcome to kavrion\n` |
| `/etc`, `/tmp` | directorio | 0o755 | vacíos |
| `/bin` | directorio | 0o755 | metadatos ejecutables vacíos de busybox y sus applets; el ELF real se carga del initramfs |
| `/usr`, `/lib`, `/lib64` | cpio | 0o755 | initramfs read-only (`CpioFs`); incluye la closure dinámica mínima si `cache/rootfs` está disponible |
| `/dev` | devtmpfs | 0o755 | `null`, `zero`, `full`, `random`, `urandom`, `console`, `tty` |
| `/proc` | directorio | 0o555 | target de montaje; el `ProcFs` se adjunta con `mount` |
| `/mnt` | directorio | 0o555 | target del ext4 read-only sobre virtio-blk (`vfs::mount_ext4`) |
| `/overlay` | overlay | 0o755 | demo read/write (`lower` + `upper` + `work` tmpfs) con `hello.txt` y `dir/a` en lower |

`/dev` es primero un directorio tmpfs que sirve de target; el devtmpfs lo
oculta al montarse justo después del root. El árbol es estático (sin hotplug):
`null` lee EOF y descarta escrituras, `zero` rellena con ceros, `full` devuelve
`ENOSPC` al escribir, `random`/`urandom` usan xorshift64* (no criptográfico) y
`console`/`tty` delegan en los callbacks. Los nodos son `S_IFCHR | 0o666`
(salvo consola y tty, `0o600`) y su tamaño es 0.

`vfs::mount(target, source, fstype, flags)` valida que el target sea absoluto
y un directorio existente (`stat_path`), elige el driver (`proc` fuerza
`MountFlags::RDONLY`, `tmpfs`, `devtmpfs`, `sysfs`; otro `-ENODEV`) y llama a
`Vfs::mount_fs`. `devtmpfs` ya no es un placeholder: construye el árbol
estático descrito. `vfs::umount(target)` delega en `Vfs::umount`. El montaje de
`proc` construye un árbol estático en un `Tmpfs` privado (ver documentación de
`kernel-fs`); no refleja estado real. Un target ya montado devuelve `-EEXIST`
y `/` no se puede desmontar (`-EBUSY`).

`vfs::unlink`/`vfs::rmdir` resuelven la ruta contra `/` y delegan en
`Vfs::unlink`/`Vfs::rmdir`; el dispatcher ya entrega la ruta absoluta resuelta
contra el cwd. En ext4 devuelven `EROFS`; en overlay, `unlink` crea el whiteout
si la entrada solo existe en lower y `rmdir` exige un directorio vacío en la
vista fusionada.

Orden de locks (estricto, sin anidarlos):

1. `open`/`stat` toman `VFS` solo para clonar el `MountPoint` con
   `Vfs::mount_snapshot`; el walk (`kernel_fs::vfs::walk_mount`) y el I/O del
   filesystem ocurren ya sin el lock global. Así ext4 no lee el disco con el
   registro de montajes bloqueado. `create` sigue tomando `VFS` porque solo
   aplica a tmpfs.
2. Después toma `FD_TABLES` para asignar el descriptor.
3. `read`/`write`/`lseek`/`close`/`getdents64` clonan el `Arc` bajo
   `FD_TABLES`, sueltan la tabla y toman el lock del objeto; los locks por
   inodo de `kernel-fs` quedan siempre por debajo.
4. `stat_path`/`access_path` toman solo `VFS`; `stat_fd` toma solo la tabla y,
   como mucho, el lock del objeto. Nunca se anidan VFS y la tabla de fds en la
   misma operación de metadatos. `process::current_index()` se consulta y se
   suelta antes de tocar `FD_TABLES`.

Tabla por proceso:

| Rango | Uso |
|---|---|
| 0..=2 | consola inicial (0 lectura, 1/2 escritura); cerrables y duplicables |
| 3..=63 | ficheros, pipes y duplicados; se asigna el menor fd libre, incluidos 0..=2 |
| >= 64 | inválido (`-EBADF`) |

`fd_init(slot)` instala 0..=2; `fd_copy(parent, child)` clona Arcs y CLOEXEC en
un hijo vacío; `fd_close_all(slot)` limpia slots al salir; `fd_close_cloexec`
se ejecuta tras un `execve` correcto. `open` usa el menor hueco libre y
devuelve `-EMFILE` si no queda ninguno. `dup`, `dup2` y `dup3` comparten el
objeto (y por tanto el offset o el extremo de pipe); `dup2` cierra el destino y
es la base de las redirecciones de ash (`>`, `>>`, `2>`, `> /dev/null`).
`pipe`/`pipe2` instalan ambos extremos en los dos huecos más bajos; `fork`
comparte los objetos abiertos, no la tabla. Al cerrar o reemplazar un
descriptor, el `FdSlot` removido se dropea **después** de soltar `FD_TABLES`,
porque el `Drop` del último `Arc` de un pipe puede despertar waiters y tomar
`PROCESSES`.

`GETDENTS64` usa el offset del `File` como índice de `readdir`: cada llamada
empaqueta los registros que caben, actualiza el offset con `seek` y devuelve
los bytes escritos, o 0 cuando ya no quedan entradas. Si el buffer no admite ni
el primer registro devuelve `-EINVAL`. `GETDENTS` (78) usa el mismo cursor y
las mismas reglas con la cabecera clásica de 18 bytes. El registro de
`getdents64` es el de Linux x86_64:

| Offset | Campo | Tipo |
|---|---|---|
| 0 | `d_ino` | `u64` |
| 8 | `d_off` | `i64` (índice de la siguiente entrada) |
| 16 | `d_reclen` | `u16` (múltiplo de 8) |
| 18 | `d_type` | `u8` |
| 19 | `d_name` | C-string con NUL, rellenado con ceros |

`d_type`: directorio 4, fichero 8, symlink 10, carácter 2, bloque 6, FIFO 1,
socket 12, desconocido 0. El registro clásico omite `d_type`: `d_ino @0`,
`d_off @8`, `d_reclen @16` y nombre NUL desde 18, rellenado a 8.

Límites actuales: 64 descriptores por proceso, sin fds > 63. Los pipes
tienen 4 KiB de buffer, escritura parcial y `O_NONBLOCK` por extremo; no hay
`splice`/`tee`, FIFOs con nombre ni `F_SETPIPE_SZ`. `fcntl` modela
`FD_CLOEXEC`, `F_DUPFD*` y `O_NONBLOCK` de pipes; no hay `flock`, locks POSIX
ni flags avanzados. No se aplican permisos ni umask, no hay symlinks ni page cache, y
el heap es una arena estática de 64 MiB gestionada por el crate
`libs/free-list-alloc`: lista libre ordenada por dirección, first-fit, split del
sobrante y coalescing con los vecinos; `dealloc` devuelve los bloques a la
lista. Está dimensionado para leer el initramfs completo con el fixture opcional
de busybox (~1.2 MB), las 8 pilas de kernel de 64 KiB y las estructuras del VFS. `getdents` (78) empaqueta el
mismo listado con la cabecera clásica de 18 bytes (`d_ino`, `d_off`,
`d_reclen`, nombre desde 18, sin `d_type`). La consola tiene `winsize`,
`termios`, `ISIG` y pgrp de primer plano reales; falta el terminal de control
por sesión. La demo `/overlay` compone un lower y un upper `Tmpfs`; el workdir
se valida pero no se usa, y no hay xattrs, opaque dirs ni `rename`.

### Deuda de modularización

`fd/` está dividido en `table`, `ops`, `pipe`, `poll`, `epoll` y `tests`.
`ops.rs` ronda las 697 líneas: está por encima del límite blando de 600 y por
debajo del duro de 800; si crece, el siguiente corte natural es `dirent.rs`
(empaquetado de `linux_dirent`/`linux_dirent64`) o `wrappers.rs` (helpers sin
slot). `process/pending.rs` ya separó `pending/complete.rs` y
`pending/tests.rs`. Siguen por encima del límite duro `process/tests.rs`
(~1.1k), `syscall/tests.rs` (~1.4k) y `signals.rs` (~817); se dividirán al
tocarlos en `process/tests/{table,wait,sched,signal}.rs`,
`syscall/tests/{io,fs,poll,process,signal}.rs` y
`signals/{action,frame,delivery}.rs`. El resto de dominios ya usa `mod.rs` +
submódulos por responsabilidad.

## 6. Scheduler

La política efectiva de L0 es CFS-like por `vruntime`, implementada en
`sched` (funciones puras) y aplicada por los hooks de `process`:

- `weight_for_nice(nice)` usa la tabla Linux `prio_to_weight` (-20..=19, clamp
  fuera de rango, `NICE_0_LOAD = 1024` en nice 0).
- `vruntime_delta(ticks, weight) = ticks * 1024 / max(weight, 1)`, calculado
  en `u128`, saturado a `u64` y con mínimo 1 si `ticks > 0` y `weight > 0`;
  `advance` lo suma con `saturating_add`.
- `pick_next(states, vruntimes, current)` elige el `Runnable` con menor
  `(vruntime, índice)`; los empates son estables y el actual compite cuando
  está `Runnable`. El llamador decide si un `next == current` evita el cambio.
- El timer (IRQ 32) carga 1 tick al proceso interrumpido antes de elegir y da
  el quantum de preempción a las tareas de ring 3. La salida de syscall elige
  sin cargar (el coste de las syscalls no se mide). `sched_yield` carga 1
  quantum y el hook de salida elige al mínimo.
- `fork` hereda `weight` y `vruntime`; el padre (índice menor) gana el empate y
  no hay cambio inútil. En el polling `wait4(WNOHANG)` + `sched_yield` (smokes
  `spin`/`fpu`), el
  quantum cedido al padre deja correr al hijo y el timer devuelve la CPU al
  padre, así que ambos alternan y sigue apareciendo `kernel: preempt`.
- Los hooks de salida de syscall y de timer cambian CR3, `TSS.RSP0` y `GS:8`
  antes de devolver el frame.

`kernel-core::task::Scheduler` ya no se usa en `kernel`; la
interfaz de servicios no tiene todavía una implementación fair genérica. La
política vive en `sched`/`process` porque necesita los `InterruptFrame`, la
tabla, el FPU y el cambio de CR3.

Próximos pasos:

- EEVDF real (deadline y slice objetivo) sobre el mismo `vruntime`.
- Syscall `nice`/`setpriority` y pesos por proceso.
- Runqueue por CPU, balanceo SMP e IPI de reschedule.
- Tickless y medición del tiempo real de CPU (no 1 tick = 1 unidad).
- Quantum configurable; el bloqueo de `wait4`, pipes y futex privado ya usa
  `Pending`. Faltan futex compartido, `REQUEUE`/bitsets y procesar la robust
  list en `exit`.

## 7. virtio-blk legacy (`virtio_blk.rs`)

### Alcance

Driver mínimo para el dispositivo legacy virtio-blk 0.9 sobre PCI
(`vendor=0x1AF4`, `device=0x1001`), el que expone QEMU con
`-device virtio-blk-pci,disable-modern=on`. Se inicializa en `kernel_main`
después de `paging active` y antes de `process::init`/userland, cuando la
identidad y el direct map ya están activos y `DmaBuffer` puede tocar los frames.
No hay IRQ, block layer ni VFS: la única integración es la API del módulo.

### Descubrimiento y configuración

1. `LegacyPciConfig` escanea el bus 0 (dispositivos 0..32). Para cada función
   presente lee `vendor_id` y `header_type`; si el bit 7 de `header_type` está
   activo recorre las 8 funciones. Un `device` con `0x1AF4:0x1001` es el
   objetivo; `0x1AF4:0x1042` (moderno) registra
   `kernel: virtio-blk modern not supported` y devuelve `NotSupported`. Sin
   coincidencia devuelve `NotFound`.
2. Lee BAR0 (`0x10`): exige que sea I/O (`bit0=1`) y toma `base = bar & !3`.
   Comprueba que `base + 0x1C` cabe en los 16 bits de puertos.
3. Lee `command` (`0x04`) y activa I/O space (`bit0`) y bus master (`bit2`) sin
   tocar el resto de bits.
4. Asigna antes de tocar el dispositivo un `DmaBuffer` contiguo de 4 páginas
   (16 KiB) con `DmaBuffer::alloc`; si falla devuelve `NoMemory` y el
   dispositivo queda intacto.
5. Secuencia legacy: status `0` (reset), `ACKNOWLEDGE|DRIVER`, lectura e
   ignorado de las features del dispositivo, features de driver `0`, selección
   de la cola 0, lectura del `Queue Size`, PFN del buffer
   (`dma.phys() >> 12`), capacidad de sectores y `DRIVER_OK`. Nunca se escribe
   `FEATURES_OK`: no existe en el transporte legacy.
6. `init()` guarda el dispositivo en `SpinLock<Option<VirtioBlk>>` y es
   idempotente; las llamadas posteriores devuelven `(bus, device, capacity)`
   sin reescanear PCI ni repetir el self-test.

### Layout de la cola

El transporte legacy no negocia el tamaño de cola: el dispositivo calcula los
offsets de avail/used a partir de su propio `Queue Size`. QEMU reporta 256
entradas para virtio-blk legacy, así que el layout debe dimensionarse con 256
(y no con 128) para que el device encuentre el avail ring. Las 4 páginas
alcanzan justo:

| Región | Offset | Bytes |
|---|---:|---:|
| descriptor table | 0 | 4096 (`256 * 16`) |
| available ring | 4096 | 518 (`6 + 2*256`) |
| used ring | 8192 | 2054 (`6 + 8*256`) |
| header de request | 10256 | 16 |
| datos | 10272 | 4096 (8 sectores) |
| status | 14368 | 1 |
| fin | 14369 | `<= 16384` |

El descriptor table empieza en el PFN; avail se alinea a 2 y used a 4096
(`PAGE_SIZE`). Las regiones de header/datos/status se colocan después del used
ring, alineadas a 16, y una función pura (`RingLayout::for_size`) rechaza
cualquier tamaño que no sea potencia de dos entre 8 y 256 o que no quepa en el
buffer. Para 128 descriptores los offsets son 2048/4096/5136/5152/9248.

### Peticiones

Cada `read_sectors(sector, out)` o `write_sectors(sector, data)` valida que la
longitud sea distinta de cero, múltiplo de 512, `<= 4096` y que
`sector + sectores` no desborde ni supere `capacity`. Después:

1. escribe tres descriptores: 0 header (`NEXT`, `next=1`), 1 datos
   (`NEXT|WRITE` solo si el dispositivo escribe, es decir, en lectura) y 2
   status (`WRITE`, `next=0`);
2. escribe el header `type=REQ_IN/REQ_OUT`, `reserved=0`, `sector` y copia los
   datos de entrada en el área DMA;
3. pone el status a `0`, publica `avail.idx` incrementado y
   `avail.ring[avail_idx % size] = 0`, ejecuta `fence(SeqCst)` y notifica la
   cola 0;
4. hace polling de `used.idx` con `core::hint::spin_loop` y un máximo de
   10.000.000 iteraciones; al completar lee el ISR (read-to-clear) y el status:
   `0` OK, `1` `KernelError::Io`, `2` `NotSupported`, otro `Corrupted`. En
   timeout marca `FAILED` y devuelve `Timeout`.

`last_used` conserva el último `used.idx` observado. Solo hay una petición en
vuelo, así que un único descriptor chain es suficiente.

### Self-test y logs

`init()` lee el sector 0 (512 bytes) y registra
`kernel: virtio-blk sector0=<hex>` con los primeros cuatro bytes en
little-endian, o `kernel: virtio-blk read error` si falla. Es la única lectura
automática; el driver nunca escribe durante el boot. El wiring de `kernel_main`
registra:

- `kernel: virtio-blk capacity=<sectores>` si `init()` devuelve `Ok`;
- `kernel: virtio-blk none` si no hay dispositivo (`NotFound`);
- `kernel: virtio-blk error` para cualquier otro error (moderno, BAR no I/O,
  cola inválida, sin memoria, etc.).

Ningún fallo bloquea el boot.

### API

- `pub fn init() -> KernelResult<(u16, u16, u64)>`: `(bus, device, capacity)`.
- `pub fn read_sectors(sector: u64, out: &mut [u8]) -> KernelResult<()>`.
- `pub fn write_sectors(sector: u64, data: &[u8]) -> KernelResult<()>`.
- `pub fn capacity_sectors() -> KernelResult<u64>`.
- `pub struct VirtioBlockDevice`: implementa
  `kernel_fs::block::BlockDevice` con bloques de 512 bytes. `read_blocks`
  rechaza buffers vacíos o no alineados, valida `first * 512`, trocea en
  peticiones de <= 8 sectores y delega en `read_sectors`.

`VirtioBlk` y el global `VIRTIO_BLK` son privados; las funciones públicas
devuelven `NotFound` mientras no se haya inicializado el driver.

### Integración con el VFS (F3)

`vfs::mount_ext4(device)` construye `Ext4Fs` sobre el `Arc<dyn BlockDevice>`
(que en el kernel es `VirtioBlockDevice`), obtiene la raíz ext4 y la monta en
`/mnt` con `MountFlags::RDONLY`. `Ext4Fs::new` valida superbloque y
descriptores mediante `libs/ext4-ro`; el I/O de montaje ocurre antes de tomar
el lock del VFS. El parser y el dispositivo quedan bajo un `SpinLock` propio y
los inodos ext4 (`ino`, `mode`, `size`, ruta absoluta) implementan `lookup`,
`readdir` y `read`; las mutaciones devuelven `EROFS`.

`kernel: ext4 mounted` indica éxito; `kernel: ext4 none` cubre un disco
ausente o una imagen sin superbloque ext4 válido; `kernel: ext4 error` cubre
fallos de I/O, timeout o memoria. Ninguno altera el arranque normal.

### Limitaciones

- Sin IRQ: todo es polling síncrono con un límite de iteraciones.
- Solo transporte PCI legacy 0.9; no se soporta `0x1042`/virtio 1.0, MMIO ni
  MSI-X.
- Solo LBA con sectores de 512 bytes; no se interpreta MBR/GPT ni hay block
  layer genérico (ext4 usa el adaptador directo `VirtioBlockDevice`).
- Sin caché, flush, particiones ni segmentos múltiples; ext4 solo lee.
- Una petición en vuelo y sin reutilización concurrente de la cola.
- El `DmaBuffer` de 4 páginas no se libera: `kernel-core` todavía no tiene una
  API de liberación de frames para DMA.

## 8. virtio-rng legacy (`virtio_rng.rs`)

### Alcance

Driver mínimo para el dispositivo legacy virtio-rng 0.9 sobre PCI
(`vendor=0x1AF4`, `device=0x1005`), el que expone QEMU con
`-device virtio-rng-pci,disable-modern=on`. Se inicializa en `kernel_main`
justo después de `virtio_blk::init()` y antes de `process::init`/userland.
Alimenta la syscall `getrandom`; no hay IRQ, entropía acumulada ni CSPRNG.

### Descubrimiento y configuración

1. `LegacyPciConfig` escanea el bus 0 (dispositivos 0..32, funciones 0..8 si el
   bit 7 de `header_type` está activo). Un `0x1AF4:0x1005` es el objetivo;
   `0x1AF4:0x1044` (moderno) registra `kernel: virtio-rng modern not supported`
   y devuelve `NotSupported`. Sin coincidencia devuelve `NotFound`.
2. Lee BAR0 (`0x10`): exige I/O (`bit0=1`), toma `base = bar & !3` y comprueba
   que `base + 0x1C` cabe en los 16 bits de puertos.
3. Lee `command` (`0x04`) y activa I/O space (`bit0`) y bus master (`bit2`).
4. Asigna antes de tocar el dispositivo un `DmaBuffer` contiguo de 2 páginas
   (8 KiB); si falla devuelve `NoMemory` y el dispositivo queda intacto.
5. Secuencia legacy: status `0` (reset), `ACKNOWLEDGE|DRIVER`, lectura e
   ignorado de las features del dispositivo, features de driver `0`, selección
   de la cola 0 y lectura del `Queue Size`. El tamaño debe ser potencia de dos
   y `<= 128`; después publica el PFN (`dma.phys() >> 12`) y escribe
   `ACKNOWLEDGE|DRIVER|DRIVER_OK`.
6. `init()` guarda el dispositivo en `SpinLock<Option<VirtioRng>>` y es
   idempotente: las llamadas posteriores devuelven `Ok(())` sin reescanear PCI.

### Layout de la cola

El transporte legacy deriva los offsets de avail/used del `Queue Size` del
dispositivo. QEMU reporta 8 entradas para virtio-rng legacy; el driver acepta
hasta 128 porque el used ring debe quedar alineado a una página y el buffer de
datos de 256 bytes debe caber en la segunda página. Para 8 descriptores:

| Región | Offset | Bytes |
|---|---:|---:|
| descriptor table | 0 | 128 (`8 * 16`) |
| available ring | 128 | 22 (`6 + 2*8`) |
| used ring | 4096 | 70 (`6 + 8*8`) |
| datos aleatorios | 4176 | 256 |
| fin | 4432 | `<= 8192` |

`RingLayout::for_size` rechaza tamaños cero, no potencia de dos, `> 128` o que
no quepan en el buffer; avail se alinea a 2, used a 4096 y los datos a 16,
siempre sin solapes. Para 64 descriptores los offsets son 1024/4096/4624 y para
128 son 2048/4096/5136.

### Peticiones

`fill_random(buffer)` trocea el buffer en bloques de como máximo 256 bytes. Por
cada bloque:

1. escribe el descriptor 0 con `addr = phys(data)`, `len = bloque`, flags
   `WRITE` y `next = 0` (sin `NEXT`);
2. publica `avail.ring[avail_idx % size] = 0`, incrementa `avail.idx`, ejecuta
   `fence(SeqCst)` y notifica la cola 0;
3. hace polling de `used.idx` con `spin_loop` y un máximo de 10.000.000
   iteraciones; si expira marca `FAILED` y devuelve `Timeout`;
4. lee el elemento `used.ring[last_used % size]`, exige `id == 0` y
   `len == bloque` (`Corrupted` si no), avanza `last_used` y copia los datos del
   área DMA al buffer del llamante. El ISR se lee para limpiarlo aunque no haya
   IRQ.

Solo hay una petición en vuelo: el `SpinLock` global serializa las llamadas y
`last_used`/`avail_idx` conservan los índices entre bloques.

### Logs y API

`init()` no hace self-test. El wiring de `kernel_main` registra:

- `kernel: virtio-rng ok` si `init()` devuelve `Ok`;
- `kernel: virtio-rng none` si no hay dispositivo (`NotFound`);
- `kernel: virtio-rng error` para cualquier otro error (moderno, BAR no I/O,
  cola inválida, sin memoria, etc.).

Ningún fallo bloquea el boot. API pública:

- `pub fn init() -> KernelResult<()>`: idempotente.
- `pub fn fill_random(buffer: &mut [u8]) -> KernelResult<()>`: vacío es
  `Ok(())`; sin dispositivo devuelve `NotFound`.

`VirtioRng` y `VIRTIO_RNG` son privados. `getrandom` (318) llama a
`fill_random` después de validar flags y el buffer; si devuelve error, usa el
xorshift64* existente sin cambiar el valor de retorno (`len`) ni `EFAULT`.

### Limitaciones

- Sin IRQ: polling síncrono con un límite de 10M iteraciones por bloque.
- Solo transporte PCI legacy 0.9; no se soporta `0x1044`/virtio 1.0, MMIO ni
  MSI-X.
- Una petición en vuelo; el lock global serializa todos los llamantes.
- Sin entropía acumulada, sin `RDRAND` y sin certificación de CSPRNG.
- El `DmaBuffer` de 2 páginas no se libera: no hay API de liberación de frames
  para DMA.

## 9. Panic

En bare metal: escribe `kernel: panic: ...` en COM1 y `hlt` en bucle. En host no se
compila el handler (evita conflicto con `std`).

## 10. Testing

- **241 tests de host en este crate** (674 en el workspace a fecha de
  2026-12-08). Unit tests de scheduler, dispatcher, procesos y VFS en host. El dispatcher
  cubre ids, `sched_yield`, fd inválido (`-EBADF`), `openat` con `dirfd`
  distinto de `AT_FDCWD`, flags de acceso inválidos, punteros inválidos
  (`-EFAULT`, sin escribir), longitud cero, `wait4` sin hijos (`-ECHILD`),
  `wait4` bloqueante/espurio/EINTR/SIGKILL y la tabla `Pending`,
  `stat_to_abi`, la resolución `AT_FDCWD`/absoluta/`AT_EMPTY_PATH`, el rechazo
  de punteros inválidos de `stat`/`fstat`/`newfstatat`/`access`/`faccessat`,
  los valores nominales de los relojes y sus errores (`-EINVAL`/`-EFAULT`), y
  número desconocido (`-ENOSYS`).
- Tests de `sched`: tabla de pesos (valores Linux clave, monotonía y clamp),
  `vruntime_delta` (escala inversa al peso, mínimo 1, peso 0 sin división por
  cero, saturación a `u64::MAX`), `advance` saturante y `pick_next` (mínimo
  `(vruntime, índice)`, empate estable, `Blocked`/`Zombie` fuera, vacío
  `None`, alternancia con pesos iguales).
- Tests de `process` que no dependen de CR3: `next_runnable` (mínimo
  `vruntime`, empate por índice, slots vacíos/no `Runnable`), herencia de
  `vruntime`/`weight` en `fork` (`child_scheduling`), `sched_yield` antes de
  `init` y carga del quantum (`advance_for_yield`), `timer_select` (carga del
  tick, alternancia con `vruntime` iguales, actual con menor `vruntime`,
  destino inválido, sin slot actual, `Blocked` intacto), reparto de slots, IDs
  del slot actual, `process_root`/
  `set_root` (slot actual, root cero/desalineado, tabla vacía), `process_fs_base`
  y `set_fs_base` (slot actual, tabla vacía), fallback 1/0 y FS base 0 antes de
  `init`, rechazo de `init` inválido sin crear procesos, `wait_child`
  (zombie exacto/`-1`, hijos vivos, hijos de otro padre, `ECHILD`) y alineación
  del pool de pilas. `Cwd` cubre default `/`, `set`/`as_str`, ruta relativa y
  NUL (`-EINVAL`) y `CWD_MAX + 1` (`-ENAMETOOLONG`); helpers de cwd, máscara de
  señales (`signal_mask_after` BLOCK/UNBLOCK/SETMASK) y `umask` (roundtrip
  `0o022 -> 0o077 -> 0o022`) sobre una tabla fake; `pid_exists` y `kill` con
  PID, `pid == 0` (pgrp actual), grupo negativo, señal 0 y `-ESRCH`, wake de un
  `Blocked` con la señal libre, acciones por slot (set/copy/clear y reset de
  `exec` conservando `SIG_IGN`), `SIGKILL` no capturable, entrega de acciones
  ignoradas/terminantes (incluido `SIGKILL` bloqueado) y wait status raw de
  exit/señal. Para `SIGCHLD`: `wake_for_sigchld` (solo `Blocked` + handler real
  + bit libre), `note_child_exit` (pending en el padre, sin cosechar el zombie)
  y `begin_sigsuspend` sin tabla (no bloquea). Para memoria: `brk(0)`/`mmap(0)`
  antes de `init`, `brk_limit` (guard page), `mmap_placement` (redondeo,
  colisión con el break y `USER_BASE`, overflow), helpers
  `process_brk`/`set_brk` y `process_mmap_base`/`set_mmap_base` sobre una tabla
  fake, y `munmap`/`mprotect` no-ops. No llaman a `fork`/`exit` reales, no
  inicializan la tabla ni mapean memoria real.
- Tests de `signals`: `SigAction` mide 32 bytes y su default es `SIG_DFL`;
  `frame_to_words`/`frame_from_words` respetan el orden de memoria de los 22
  u64 y hacen roundtrip; los offsets del frame (magic 184, máscara 192, 200
  usados, 256 reservados, magic/máscara de sigreturn en 176/184) están fijados
  con `const assert!`; `handler_frame` deja el handler en `rip`, `cs/ss` de
  usuario, `rsp = sig_rsp`, `rflags = 0x202`, `rdi = señal` y el resto a cero;
  `deliver` rechaza frame nulo, `SIG_DFL`, `SIG_IGN`, restorer 0, señal fuera
  de rango y el bit bloqueado; la clasificación por defecto cubre terminantes,
  core, ignoradas y el grupo stop; helpers de bits, saneo de `SIGKILL` y
  codificación de wait status (`exit`, señal y core); `signal_stack_pointer`
  exige 8 mod 16 y rango; `sigreturn` rechaza pila nula/fuera de ventana o
  magic inválido. Los tests no mapean memoria de usuario real.
- Tests de `user`: layout del stack (alineación, límites, `argc`, punteros,
  NULL, `envp`, `AT_NULL`) y rechazo de frames mayores de 16 KiB.
- Tests de `exec`: normalización pura de targets de symlink (absoluto,
  relativo, `.`/`..` acotados en la raíz), resolución de un archivo real del
  cpio, directorio (`-EACCES`), entrada no regular (`-ENOEXEC`), cadena de 8
  links frente a 9 (`-ELOOP`), ciclo (`-ELOOP`) y payload no UTF-8 (`-EINVAL`)
  con archivos cpio sintéticos. No cargan ningún ELF.
- Tests de `syscall`: `user_cstr`/`user_string_array` con punteros nulos, fuera
  de la ventana o con menos de ocho bytes, `NULL` como array vacío, `execve`
  con rutas inválidas (`-EFAULT`) sin ejecutar nada real, `arch_prctl` con
  códigos inválidos/GS (`-EINVAL`), `ARCH_GET_FS` con punteros inválidos
  (`-EFAULT`) y `ARCH_SET_FS` sin tabla de procesos (`-EAGAIN`), `uname` y
  `getrandom` con punteros inválidos (`-EFAULT`) y flags no nulos (`-EINVAL`),
  `prctl` desconocido (`-EINVAL`), `set_tid_address` (PID 1 de fallback),
  `set_robust_list` con longitud inválida (`-EINVAL`) y punteros fuera de
  ventana (`-EFAULT`), y `get_robust_list` con punteros nulos (`-EFAULT`). El
  dominio `syscall::futex` añade tests de la comparación pura `WAIT`, bloqueo
  con `Pending::Futex`, wake 0/1/varios, claves de otra dirección, completion
  con `rax = 0`, `-EINTR`/`SIGKILL`, robust list y ops no soportadas. Rutas
  relativas contra el cwd de fallback `/`
  (`resolve_user_path`), `getcwd` con `ERANGE` antes que `EFAULT` y punteros
  fuera de ventana, `chdir` con punteros inválidos (`-EFAULT`), `rt_sigaction`
  con `sig` 0/65 y `sigsetsize` 7 (`-EINVAL`) y `act`/`oldact` inválidos
  (`-EFAULT`), `rt_sigaction` de cualquier señal con `act`/`oldact` fuera de
  ventana (`-EFAULT`), `rt_sigprocmask` con `how`/tamaño inválidos (`-EINVAL`)
  y `set` inválido (`-EFAULT`) o nulo (0), `rt_sigpending` con puntero
  inválido, `rt_sigsuspend` con `sigsetsize` 7 (`-EINVAL`), `mask` fuera de
  ventana (`-EFAULT`) y `mask` nulo (0 en host), `rt_sigreturn` sin frame
  (`-EFAULT`), `kill(pid, 0)` con PID 1/0/`-1`/999 (`0`/`-ESRCH`), `kill` con
  señal 9 (`-EAGAIN` sin tabla) y 65 (`-EINVAL`), `tgkill` con `tgid != tid`,
  PID inexistente y señal inválida, grupos/sesión con el PID actual, `clone` con
  flags fork-like (`-EAGAIN` sin frame) y el resto (`-ENOSYS`), `vfork`
  (`-EAGAIN` sin frame) y `umask` sin tabla (`-EAGAIN`). `poll`/`epoll` cubren
  `poll_scan` y los arrays de `pollfd`/`epoll_event`: `nfds` cero,
  `nfds > 1024` (`-EINVAL`), array nulo/fuera de ventana (`-EFAULT`), flags de
  `epoll_create1` (`-EINVAL`), operaciones `ADD`/`DEL`/`MOD`, duplicado
  (`-EEXIST`), ausente (`-ENOENT`), fd no epoll o el propio epfd (`-EINVAL`) y
  `maxevents` fuera de rango. Para memoria:
  `brk(0)` antes de `init`, `brk` de crecimiento sin tabla (`-EAGAIN`), `mmap`
  con longitud cero, `MAP_FIXED`, `MAP_SHARED` o sin `MAP_ANONYMOUS`
  (`-EINVAL`), pista de dirección ignorada y `munmap`/`mprotect` con punteros
  arbitrarios (0). Los tests de host nunca escriben en memoria de usuario
  válida ni mapean frames reales.
- Tests del VFS: `init`, open/read de `/hello.txt`, releer tras `lseek(0)`,
  `ENOENT`, apertura de `/` con `DIRECTORY`, `GETDENTS64` con `.`, `..`,
  `hello.txt`, `motd`, `dev`, `etc`, `tmp`, buffers cortos, `CREAT` +
  escritura/lectura con offset, `EEXIST` con `CREAT|EXCL`, `ENOTDIR`,
  `-EINVAL` en `lseek` negativo. Los descriptores 0..=2 se pueden cerrar,
  `lseek` sobre consola da `-ESPIPE` y `read`/`write` respetan la dirección.
  `stat_path` comprueba `/`, `/hello.txt`, rutas relativas y `.`, `Metadata`
  de error (`-EINVAL`/`-ENOENT`) y `access_path`; `stat_fd` comprueba 0..=2,
  un fichero abierto y el `-EBADF` tras `close`. La demo `/overlay` se cubre en
  `vfs/tests.rs`: lectura del lower, `dir/a`, escritura en upper y whiteout
  tras `unlink`. Los tests de devtmpfs
  comprueban `stat_path("/dev/null")` y el resto de nodos como `S_IFCHR`
  (0o666, consola/tty 0o600), `readdir /dev` vía `GETDENTS64` y el
  comportamiento de `/dev/zero`, `/dev/null` y `/dev/full` (`ENOSPC`). Los
  tests que usan el estado global se serializan con un `SpinLock<()>` propio y
  cierran todos los descriptores; no tocan el UART.
- Tests de `fd`: `fd_init`/`fd_copy`/`fd_close_all`/`fd_close_cloexec` por slot,
  herencia de Arcs y CLOEXEC, `open` en el menor hueco (incluido 1 tras
  cerrarlo), `dup`/`dup2`/`dup3` con solape de offset, `old == new` no-op,
  `dup3` con flags, `EMFILE`, `EBADF`, `EINVAL` y slots fuera de rango.
  `dup2` redirige stdout a un fichero y se restaura con otro `dup2`.
- Tests de readiness y epoll (`fd/poll.rs`, `fd/epoll.rs`): consola y ficheros
  en su dirección, `POLLNVAL` para fd cerrado, pipe vacío/lleno/EOF/peer
  cerrado (`POLLIN`/`POLLOUT`/`POLLHUP`/`POLLERR`), `epoll_ctl`
  `ADD`/`MOD`/`DEL` con `EEXIST`/`ENOENT`/`EBADF`/`EINVAL`, `epoll_collect`
  con datos y `data`, y descarte de un fd cerrado de la lista de intereses.
- Tests de `process::pending`: `set`/`take`/`clear` por slot, slots fuera de
  rango, wake de `PipeRead`/`PipeWrite` y de `Poll`/`Epoll` cuando cambia un
  pipe, y deadlines de poll/epoll. Usan `PENDING_TEST_LOCK` y no mapean memoria
  real.
- Tests de montaje y `sendfile`: `mount("proc", "/proc", "proc", 0)` tras
  `init`, `stat_path("/proc/version")`, segundo montaje `-EEXIST`,
  `umount("/proc")`, `fstype` desconocido (`-ENODEV`), target relativo
  (`-EINVAL`), inexistente (`-ENOENT`) o no directorio (`-ENOTDIR`), mapeo de
  `MS_*` y `tmpfs` en `/tmp`. Dispatcher: punteros inválidos de `mount`
  (165)/`umount2` (166) dan `-EFAULT`; `sendfile` (40) con fds 0..=2/3/64 o
  salida inválida da `-EBADF`, `offset` fuera de ventana `-EFAULT`, y la copia
  fichero->fichero usa `count = u64::MAX` (recortado a 1 MiB), comprueba el
  contenido y el 0 al llegar a EOF. `sendfile` valida ambos descriptores en la
  tabla por proceso. Los tests no leen memoria de usuario válida.
- Tests de I/O vectorizado y terminal: `readv`/`writev` con `iovcnt == 0` (0),
  `iovcnt > 1024` (`-EINVAL`), fd 0/1/2/3 (`-EBADF` según la dirección) e
  iovec nulo, fuera de ventana o que cruza `USER_LIMIT` (`-EFAULT`); `fcntl`
  con `F_GETFD`/`F_SETFD` (CLOEXEC), `F_DUPFD`/`F_DUPFD_CLOEXEC`, `F_GETFL`/
  `F_SETFL`, fd cerrado `-EBADF` y comando desconocido `-EINVAL`; `ioctl` por
  fd (`-EBADF` cerrado, `-ENOTTY` fichero) y `TIOCGWINSZ`/`TCGETS`/`TCSETS*`
  con punteros inválidos (`-EFAULT`). Los tests no tocan memoria de usuario
  válida.
- Tests de `virtio_blk` en host, sin I/O ni DMA reales: offsets exactos del
  layout para 8/128/256 descriptores, alineaciones y ausencia de solapes,
  rechazo de tamaños no potencia de dos o fuera de `8..=256`, selección de
  tamaño (redondeo a potencia de dos y cap de 256), flags de la cadena de
  descriptores (`NEXT`, `NEXT|WRITE` en lectura, `WRITE` en status), índice
  avail con wrap de 16 bits, validación de longitud/rango/capacidad y mapeo de
  status `OK`/`IOERR`/`UNSUPP`. La capacidad se verifica con un `PortIo` fake
  que sirve los dos dwords little-endian del device config.
- Tests de `virtio_rng` en host, sin I/O ni DMA reales: offsets exactos del
  layout para 8/64/128 descriptores, alineaciones y ausencia de solapes,
  rechazo de tamaños no potencia de dos o `> 128`, selección del tamaño real
  del dispositivo, descriptor `WRITE` sin `NEXT`, índices avail/used con wrap
  de 16 bits, límite de 256 bytes por petición y troceado del buffer, y
  `fill_random` sin dispositivo (`NotFound`) o con buffer vacío (`Ok`).
- Boot test en QEMU/OVMF que espera `kernel: boot ok`, `kernel: syscall ok`,
  `kernel: processes ok` y `kernel: entering userland`; sin disco exige
  `kernel: virtio-blk none` y `kernel: virtio-rng none`.
- Smoke virtio en QEMU/OVMF (`virtio-smoke.py`): añade un disco temporal de
  1 MiB (`KERNEL0!`) y `-device virtio-rng-pci,disable-modern=on`; exige
  `kernel: virtio-blk capacity=2048`,
  `kernel: virtio-blk sector0=0x000000004e52454b` y
  `kernel: virtio-rng ok`, y verifica que el disco no cambió.
- Adapter/ext4 en host: `block::BlockDevice` se prueba con un dispositivo de
  ceros (tamaño de bloque y forwarding) y `Ext4Fs::new` sobre una imagen no
  ext4 devuelve `Corrupted`; el mapeo `ext4_ro::Error -> KernelError` cubre
  `NotFound`, `ENOTDIR`, `EISDIR`, `NotSupported`, `Corrupted` y `NoMemory`.
- Smoke ext4 en QEMU/OVMF (`ext4-smoke.py`): crea una imagen de 16 MiB con
  `mkfs.ext4 -d` (`hello.txt` = `hello from ext4`, `subdir/`), arranca con
  `-device virtio-blk-pci,disable-modern=on,drive=disk`, exige
  `kernel: ext4 mounted`, `ls /mnt` (`hello.txt`, `subdir`),
  `cat /mnt/hello.txt` y `exit` (`kernel: userland exit status=0`). Si falta
  `mkfs.ext4`, se omite con aviso.
- Smoke overlay en QEMU/OVMF (`overlay-smoke.py`): valida la demo `/overlay`
  (lower tmpfs read-only con `hello.txt` y `dir/a`, upper/work tmpfs). Exige
  `ls /overlay` (`hello.txt`, `dir`), `cat /overlay/hello.txt`
  (`hello from overlay`), copy-up con `echo new > /overlay/new.txt` y
  `cat /overlay/new.txt` (`new`), whiteout con `rm /overlay/hello.txt` y
  `cat /overlay/hello.txt` con ENOENT, y el cierre de ash/shell con
  `bb: status=0` y `kernel: userland exit status=0`. Necesita el fixture
  busybox (`bb sh`); si falta, se omite con aviso. Limitaciones del driver:
  sin xattrs/ACL, opaque dirs, redirect, rename, workdir real ni copy-up de
  metadatos más allá del modo necesario para crear hijos.
- Smoke `poll`/`epoll` en QEMU/OVMF (`poll-smoke.py`): ejecuta el fixture
  `/bin/polltest`, que crea un pipe, deja al hijo girando en ring 3 y se
  bloquea en `poll(read_fd, POLLIN, -1)` hasta la escritura; verifica el
  payload y repite con `epoll_create1`/`epoll_ctl(ADD)`/`epoll_wait(-1)`
  comprobando `events` y `data`. Exige `poll ok`, `epoll ok` y
  `poll: status=0`; no necesita busybox. Limitaciones: timeout en ticks sin
  calibrar, sin `epoll_create`, `EPOLLET`, `EPOLLONESHOT`, `eventfd` ni
  anidamiento, y `ppoll` ignora la máscara de señales (las señales cancelan
  con `EINTR`).
- Smoke interactivo en QEMU/OVMF (`interactive-smoke.py`): `ls`,
  `cat /hello.txt`, `pid` (pid 1), `fork` (child pid 2 y
  `wait pid=2 status=7`), `run` (`hello from exec` y `run: status=0`) y `exit`
  (`kernel: userland exit status=0`). Con `BUSYBOX=1`: banner, `bb echo hello`,
  `bb cat /hello.txt` y `bb ls /` pasan; `bb ls /` imprime
  `dev etc hello.txt motd tmp` y termina con `bb: status=0`. El diagnóstico
  interactivo `bb sh` comprueba `ls /`, `cat /hello.txt`, `pwd`, `cd /tmp`,
  `pwd` y `exit` (`bb: status=0` + `kernel> `); el flujo de applets ya no
  registra `sendfile` (40). `ash-smoke.py` añade las redirecciones
  `echo redir > /tmp/redir`, `cat /tmp/redir`, `echo x > /dev/null`,
  `cat /dev/null` (sin salida), `ls -l /hello.txt` (modo `-rw-r--r--` y
  tamaño 17) y `ls /dev` (`null` y `zero`); además falla si ash imprime el
  aviso de tty. Con `mount -t proc proc /proc` + `umount /proc` solo aparece
  `kernel: enosys 89` (`readlink`), tolerado por busybox.
- Tests de syscall en guest y 24 h stress siguen pendientes.

## 11. Próximos pasos

1. `readlink` (89), `fchdir`, `statfs`, `mkdir` y el resto de syscalls que
   necesiten los applets. `pipe`/`pipe2`, `statx`, `getdents`, termios/pgrp
   reales, `dup`/`dup2`/`dup3`, `sendfile`, `unlink`/`unlinkat` y las
   redirecciones de ash ya están.
2. Completar el block layer (MBR/GPT, page cache, flush) y añadir IRQ/MSI-X y
   el transporte moderno a blk y rng; ext4 ya está montado read-only en `/mnt`
   sobre `VirtioBlockDevice`. Completar virtio-rng con entropía acumulada y
   liberar los frames DMA al desmontar.
3. Futex compartido, `REQUEUE`/bitsets/timeouts y procesamiento de la robust
   list en `exit`; prioridades/quantum configurable y calibración del LAPIC.
   El bloqueo de `wait4`, pipes, futex privado y `poll`/`epoll` ya está
   implementado; faltan `epoll` avanzado (ET/ONESHOT/eventfd) y calibrar el
   tick para timeouts reales.
4. `fcntl` completo (locks, flags) y pipes avanzados (`splice`/`tee`,
   `F_SETPIPE_SZ`, FIFOs con nombre); la tabla por proceso y los pipes básicos
   ya están.
5. `clone` real (hilos y compartición), liberación de address spaces/frames al
   cosechar y en fallos de `execve`; `munmap`/`mprotect` reales.
6. Syscalls de directorio que faltan (`mkdir`, `fchdir`), symlinks, permisos
   POSIX reales, aplicación del `umask`, `siginfo`/`sigaltstack`, señales
   síncronas de hardware y stop/reanudación de trabajos. En overlay faltan
   xattrs/ACL, opaque dirs, redirect, `rename` y workdir transaccional.
7. `copy_from_user`/`copy_to_user` con tratamiento de fallos de página.
8. Inicialización ordenada de servicios (initcalls).
9. Contabilidad del heap: arena fija de 64 MiB con free-list (sin crecimiento
   ni compactación de fragmentos).
10. Scheduler fair y SMP.
