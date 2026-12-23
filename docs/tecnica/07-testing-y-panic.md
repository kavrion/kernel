# 07 — Testing y panic

Panic handler de bare metal, tests de host, smokes de guest, matriz de
verificación y criterios de aceptación.

## Panic

En bare metal: escribe `kernel: panic: <mensaje> at <archivo>:<línea>:<columna>`
en COM1 y `hlt` en bucle. El stub UEFI usa el mismo formato por el puerto serie
(`kernel-uefi: panic: <mensaje> at <archivo>:<línea>:<columna>`) con un
`core::fmt::Write` sobre la UART, sin usar el heap. Si una asignación del
allocator del stub falla tras agotar el reintento con `page_cache::reclaim`,
se registra `kernel-uefi: alloc failed size=... align=... free=... largest=...`.
En host no se compila el handler (evita conflicto con `std`).

## Tests de host

**El recuento exacto cambia con cada bloque**: ejecuta `cargo test -p kernel`
para el número vigente de este crate. En el corte 2026-12-19 hay 1050 tests
lib en este crate (`kernel-fs` 372, `kernel-abi` 47, `kernel-gfx` 106 y
`ext4-ro` 112; el total del workspace se obtiene con
`cargo test --workspace --offline`). Unit tests de scheduler, dispatcher, procesos, page cache, VFS,
eventfd, red y drivers en host. El dispatcher cubre ids, `sched_yield`, fd inválido (`-EBADF`),
`openat` con `dirfd` real y con rutas absolutas, flags de acceso inválidos,
punteros inválidos (`-EFAULT`, sin escribir), longitud cero, `wait4` sin hijos
(`-ECHILD`), `wait4` bloqueante/espurio/EINTR/SIGKILL y la tabla `Pending`,
`stat_to_abi`, la resolución `AT_FDCWD`/absoluta/`AT_EMPTY_PATH`, el rechazo
de punteros inválidos de `stat`/`fstat`/`newfstatat`/`access`/`faccessat`,
los valores de los relojes (monótono calibrado o fallback nominal) y sus
errores (`-EINVAL`/`-EFAULT`), y
número desconocido (`-ENOSYS`). En el corte 2026-12-17 `kernel` suma 940 tests
lib, `kernel-fs` 340, `kernel-gfx` 106, `kernel-abi` 45 y `ext4-ro` 31. Los
tests de los demás crates se ejecutan aparte y no forman parte de los de este
crate.

### Scheduler y procesos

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
  (zombie exacto/`-1`, hijos vivos, hijos de otro padre, `ECHILD`), llenado de
  la tabla de 256 slots con `ENOMEM` y reutilización de huecos, alineación y
  unicidad de las 256 pilas perezosas de 128 KiB y huella estática documentada
  (1 490 944 B) de proceso/índice de FD/VMA/pending/señales/stacks, además de
  la actualización de readiness del signalfd al avisar `SIGCHLD`. `Cwd` cubre
  default `/`, `set`/`as_str`, ruta relativa y
  NUL (`-EINVAL`) y `CWD_MAX + 1` (`-ENAMETOOLONG`); helpers de cwd, máscara de
  señales (`signal_mask_after` BLOCK/UNBLOCK/SETMASK) y `umask` (roundtrip
  `0o022 -> 0o077 -> 0o022`) sobre una tabla fake; `pid_exists` y `kill` con
  PID, `pid == 0` (pgrp actual), grupo negativo, señal 0 y `-ESRCH`, wake de un
  `Blocked` con la señal libre, acciones por slot (set/copy/clear y reset de
  `exec` conservando `SIG_IGN`), `SIGKILL` no capturable, entrega de acciones
  ignoradas/terminantes (incluido `SIGKILL` bloqueado) y wait status raw de
  exit/señal. Para `SIGCHLD`: `wake_for_sigchld` (solo `Blocked` + handler real
  + bit libre), `note_child_exit` (pending en el padre, sin cosechar el zombie)
  y `begin_sigsuspend` sin tabla (no bloquea); `sigchld_wakes_a_blocked_sigtimedwait`
  cubre el despertar de `Pending::SignalWait` por `SIGCHLD`; `wait_sigmask_*` y
  `poll_timeout_restores_the_temporary_wait_sigmask` cubren la máscara temporal
  de `ppoll`. Para memoria: `brk(0)`/`mmap(0)`
  antes de `init`, `brk_limit` (guard page), `mmap_placement` (redondeo,
  colisión con el break y `USER_BASE`, overflow), helpers
  `process_brk`/`set_brk` y `process_mmap_base`/`set_mmap_base` sobre una tabla
  fake, y errores de `munmap`/`mprotect` sin cobertura. Incluyen stop/continue
  de grupo (`SIGSTOP`, `SIGCONT`, `SIGKILL` sobre `Stopped`) y eventos
  `WUNTRACED`/`WCONTINUED` de `wait4`. No llaman a `fork`/`exit` reales, no
  inicializan la tabla ni mapean memoria real.

### Señales

- Tests de `signals`: `SigAction` mide 32 bytes y su default es `SIG_DFL`;
  `frame_to_words`/`frame_from_words` respetan el orden de memoria de los 22
  u64 y hacen roundtrip; los offsets del frame (magic 184, máscara 192, 200
  usados, 256 reservados, magic/máscara de sigreturn en 176/184) están fijados
  con `const assert!`; `handler_frame` deja el handler en `rip`, `cs/ss` de
  usuario, `rsp = sig_rsp`, `rflags = 0x202`, `rdi = señal` y el resto a cero;
  `deliver` rechaza frame nulo, `SIG_DFL`, `SIG_IGN`, restorer 0, señal fuera
  de rango y el bit bloqueado; la clasificación por defecto cubre terminantes,
  core, ignoradas y el grupo stop; helpers de bits, saneo de `SIGKILL` y
  codificación de wait status (`exit`, señal, stop y core); `signal_stack_pointer`
  exige 8 mod 16 y rango bajo o alto; `sigreturn` rechaza pila nula/fuera de
  ventana o magic inválido y acepta contexto en la región alta. Los tests no
  mapean memoria de usuario real.

### Carga de usuario

- Tests de `user`: layout del stack (alineación, límites, `argc`, punteros,
  NULL, `envp`, `AT_NULL`) y rechazo de frames mayores de 16 KiB.
- Tests de `exec`: normalización pura de targets de symlink (absoluto,
  relativo, `.`/`..` acotados en la raíz), resolución de un archivo real del
  cpio, directorio (`-EACCES`), entrada no regular (`-ENOEXEC`), cadena de 8
  links frente a 9 (`-ELOOP`), ciclo (`-ELOOP`) y payload no UTF-8 (`-EINVAL`)
  con archivos cpio sintéticos. No cargan ningún ELF.

### Syscalls

- Tests de `syscall`: `user_cstr`/`user_string_array` con punteros nulos, fuera
  de la ventana o con menos de ocho bytes, `NULL` como array vacío, colección
  de hasta `MAX_EXEC_ARGS`/`MAX_EXEC_ENVP` entradas (más de 32) con `-E2BIG` al
  exceder y límite comprobado antes de decodificar, layout del stack SysV con
  128 `argv` + 256 `envp` y rechazo `E2BIG` de frames estáticos demasiado
  grandes, `execve`
  con rutas inválidas (`-EFAULT`) sin ejecutar nada real, `arch_prctl` con
  códigos inválidos/GS (`-EINVAL`), `ARCH_GET_FS` con punteros inválidos
  (`-EFAULT`) y `ARCH_SET_FS` sin tabla de procesos (`-EAGAIN`), `uname` y
  `getrandom` con punteros inválidos (`-EFAULT`) y bits de flags desconocidos
  (`-EINVAL`),
  `prctl` desconocido (`-EINVAL`) y de capabilities/securebits/ambient sobre
  credenciales explícitas, `capget`/`capset` (roundtrip de palabras de 64
  bits, versión con writeback y `data == NULL`, `-EPERM` de subconjuntos,
  subir effective desde permitted, reglas de inheritable y `-EFAULT`) y el
  dominio `syscall::net` añade `sendmmsg` (lotes stream/datagram y `msg_len`)
  y `sendmsg` de stream grande con escritura parcial y `SCM_RIGHTS`; `sysinfo` (tamaño y
  offsets de 112 bytes, fuentes y `-EFAULT`), `set_tid_address` (PID 1 de
  fallback),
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
  `maxevents` fuera de rango. `eventfd`/`eventfd2` validan flags desconocidos
  (`-EINVAL`), instalan el fd en el menor hueco, registran `EFD_CLOEXEC` y
  `EFD_NONBLOCK` y comprueban lecturas con y sin `EFD_SEMAPHORE`. Para memoria:
  `brk(0)` antes de `init`, `brk` de crecimiento sin tabla (`-EAGAIN`), `mmap`
  con longitud cero, `MAP_FIXED`, `MAP_SHARED` o sin `MAP_ANONYMOUS`
  (`-EINVAL`), pista de dirección ignorada y `munmap`/`mprotect` con punteros
  arbitrarios (0). Los tests de host nunca escriben en memoria de usuario
  válida ni mapean frames reales.

### Memoria y page cache

- Tests de `page_cache`: relleno/hit, cola parcial zeroed, página más allá de
  EOF, error de lectura sin insertar, invalidación por inodo, LRU con capacidad
  1/2/3 y orden tras `pin_existing`/`unpin`/`probe_shared`, alineación de
  `PageBuf`, páginas pinned que no se desalojan ni invalidan, no se
  reemplazan, no desplazan la capacidad unpinned y pueden superar la capacidad,
  `unpin`/`unpin_range`, underflows, `pin_existing` sin página (`NotFound`),
  pins duplicados al estilo `fork`, capacidad por defecto de 40960 páginas
  (160 MiB), estrés de expulsión con 4096 accesos, reutilización de ranuras
  libres y liberación de slabs vacíos, y escritura de ceros sobre rangos
  dispersos, `fd_read` a través del page
  cache con invalidación por escritura y cruce de página/EOF, y en
  `fd/tests/read_bypass.rs` el bypass `>= LARGE_READ_BYPASS`, el read-ahead adaptativo de lecturas pequeñas y el de
  `fd_read`/`fd_pread` (sin poblar el page cache), el umbral de 128 KiB, EOF,
  cursor, lecturas parciales y límites `i64`. Los tests de PTEs
  `SHARED`/`SOFTWARE_SHARED`, `clone_user_space` y `clear_user_space` con hojas
  `PROT_NONE` altas viven en `kernel-core`.
- Tests de `process/vma`: insert/remove/protect, place top-down, splits,
  pinned/shared y política W^X: `wx_tests.rs` cubre `mmap` anónimo privado RWX,
  `mprotect` RW/RWX/RX y `PROT_NONE`->RWX, rechazo `-EINVAL` en fichero
  (`mmap` y `mprotect`) y en `MAP_SHARED|MAP_ANONYMOUS`. La tabla crece bajo demanda hasta `MAX_VMAS = 65536` y los
  tests derivan el límite de esa constante; la fusión de adyacentes compatibles
  (en `insert` y tras `mprotect`/`munmap`) cubre los mappings de rustc y Mesa
  llvmpipe sin reservar el tope completo en reposo.

### VFS y descriptores

- Tests del VFS: `init`, open/read de `/hello.txt`, releer tras `lseek(0)`,
  `ENOENT`, apertura de `/` con `DIRECTORY`, `GETDENTS64` con `.`, `..`,
  `hello.txt`, `motd`, `dev`, `etc`, `tmp`, buffers cortos, `CREAT` +
  escritura/lectura con offset, `EEXIST` con `CREAT|EXCL`, `ENOTDIR`,
  `-EINVAL` en `lseek` negativo. Los descriptores 0..=2 se pueden cerrar,
  `lseek` sobre consola da `-ESPIPE` y `read`/`write` respetan la dirección.
  `stat_path` comprueba `/`, `/hello.txt`, rutas relativas y `.`, `Metadata`
  de error (`-EINVAL`/`-ENOENT`) y `access_path`; `stat_fd` comprueba 0..=2,
  un fichero abierto y el `-EBADF` tras `close`.
  `symlink_link_rename_and_metadata_operations` cubre `symlink`/`readlink`,
  `rename` de ida y vuelta, hard link con `nlink = 2`, `unlink`, `chmod`,
  `chown` y `set_times` sobre tmpfs. La demo `/overlay` se cubre en
  `vfs/tests.rs`: lectura del lower,
  `dir/a`, escritura en upper y whiteout tras `unlink`. Los tests de devtmpfs
  comprueban `stat_path("/dev/null")` y el resto de nodos como `S_IFCHR`
  (0o666, consola/tty 0o600), `readdir /dev` vía `GETDENTS64` y el
  comportamiento de `/dev/zero`, `/dev/null` y `/dev/full` (`ENOSPC`). Los
  tests de nodos de bloque cubren el registro global de `kernel-fs`
  (`register_block_device`/`unregister_block_device`/`block_device_names` y
  nombres inválidos), el modo `S_IFBLK | 0o660`, la lectura alineada a 512 bytes
  desde `/dev/vda1` y el `EROFS` de escritura; `mount_ext4_resolves_sources`
  valida `/dev/vdb1` y `vdb1`, rechaza fuentes vacías/con componentes extra/no
  registradas con `ENODEV` y confirma que una imagen a cero falla en el
  superbloque (`Corrupted`), no en la resolución. Los tests que usan el estado
  global se serializan con un `SpinLock<()>` propio y cierran todos los
  descriptores; no tocan el UART.
- Tests de `fd`: `fd_init`/`fd_copy`/`fd_close_all`/`fd_close_cloexec` por slot,
  herencia de Arcs y CLOEXEC, `open` en el menor hueco (incluido 1 tras
  cerrarlo), `dup`/`dup2`/`dup3` con solape de offset, `old == new` no-op,
  `dup3` con flags, `EMFILE`, `EBADF`, `EINVAL` y slots fuera de rango.
  `dup2` redirige stdout a un fichero y se restaura con otro `dup2`.
  `fd_dir_path` devuelve `/tmp` para un directorio, `ENOTDIR` para fichero y
  pipe, `EBADF` tras cerrar y `None` para un `FileObject` interno sin ruta.
  `resolve_dirfd` cubre `AT_FDCWD`, ruta absoluta que ignora un fd inválido,
  directorio real, fichero (`ENOTDIR`) y fd cerrado (`EBADF`).
- Tests de eventfd (`fd/eventfd.rs`): lectura/escritura del contador y
  `dup`/`fork` compartiendo estado, `EFD_SEMAPHORE` consumiendo 1, buffers de
  menos de 8 bytes (`-EINVAL`) y mayores (solo 8 transferidos), overflow en
  `u64::MAX - 1` (`-EAGAIN` incluso bloqueante), `EFD_NONBLOCK` compartido y
  mutable con `F_SETFL`, `poll`/`epoll` con `POLLIN`/`POLLOUT` según el
  contador, y un `write` que despierta a un lector con `Pending::EventfdRead`.
- Tests de xattrs: `xattr_syscalls_are_dispatched` recorre los doce números
  (188-199) y comprueba que llegan a la implementación (`-EFAULT`/`-EINVAL`/
  `-E2BIG`, nunca `-ENOSYS`); tmpfs cubre set/get/list/remove, `CREATE`/
  `REPLACE`, namespaces, límites de nombre/valor/presupuesto, hard links y
  `ENODATA` (ver `kernel-fs`).
- Tests de `flock` (`fd/flock.rs` y `fd/tests/flock.rs`): dos owners `SH`
  conviven, un `EX` de otro owner devuelve `WouldBlock`, la conversión `SH`/`EX`
  del mismo owner se actualiza y `release_owner` limpia sus entradas. Los tests
  de host cubren claves derivadas para inodos sin `cache_id` (`/dev/console`,
  nodos de carácter dinámicos), conflicto entre dos `open`, `dup` compartiendo
  owner, `LOCK_UN`, liberación al cerrar el último descriptor, FIFOs y el
  despacho de `flock` con `LOCK_NB` (`-EAGAIN`). El smoke `xattrflock` cubre el
  bloqueo real entre padre e hijo y el `dup`.
- Tests de `mknod` y FIFOs: `mknod_syscalls_are_dispatched_and_create_fifos`
  recorre 133/259, comprueba el tipo `S_IFIFO` en `st_mode` y que `S_IFCHR`
  devuelve `-EOPNOTSUPP`; `fd/tests.rs` crea una FIFO y valida que dos
  aperturas comparten el mismo `Arc<Pipe>`, que cerrar el último escritor deja
  EOF inmediato y que una apertura nueva no reutiliza el pipe liberado.
  `fd/tests/fifo_rdwr.rs` cubre `O_RDWR|O_NONBLOCK`: escritura y lectura por el
  mismo fd, `WouldBlock` en vacío/lleno sin EOF ni `EPIPE`, `poll`/`epoll`,
  `F_SETFL` en ambos sentidos, convivencia con lector/escritor externos,
  liberación al cerrar y `dup` compartido. Los tests de tmpfs cubren
  `mknod_creates_regular_files_and_fifos` y el rechazo de duplicados, tipos no
  soportados e I/O directo al inodo (`ENXIO`).
- Tests de readiness y epoll (`fd/poll.rs`, `fd/epoll.rs`, `syscall/f6*_tests.rs`):
  `PollState` con contador de pipe/eventfd, consola, ficheros, PTY y
  `POLLNVAL` para fd cerrado, pipe vacío/lleno/EOF/peer cerrado
  (`POLLIN`/`POLLOUT`/`POLLHUP`/`POLLERR`), `epoll_ctl`
  `ADD`/`MOD`/`DEL` con `EEXIST`/`ENOENT`/`EBADF`/`EINVAL`, `EPOLLET` por
  registro (un borde por transición/contador, rearme al vaciar o con `MOD`,
  actividad ajena que no rearma), `EPOLLONESHOT` que desarma hasta `MOD`,
  `epoll_collect` con datos y `data`, descarte de fd cerrado/token reciclado y
  aceptación de timerfd/sockets/eventfd.
- Tests de `process::pending`: `set`/`take`/`clear` por slot, slots fuera de
  rango, wake de `PipeRead`/`PipeWrite`, de `EventfdRead` al escribir el
  contador y de `Poll`/`Epoll` cuando cambia un pipe o un eventfd, y deadlines
  de poll/epoll. Usan `PENDING_TEST_LOCK` y no mapean memoria real.
- Tests de montaje y `sendfile`: `mount("proc", "/proc", "proc", 0)` tras
  `init`, `stat_path("/proc/version")`, segundo montaje sobre el mismo target
  (sobremontaje, último gana), `umount("/proc")`, `fstype` desconocido
  (`-ENODEV`), target relativo (`-EINVAL`), inexistente (`-ENOENT`) o no
  directorio (`-ENOTDIR`), mapeo de `MS_*`, bind de directorio/fichero con
  `fstype` nulo, `MS_REC`, `MS_REMOUNT`, `MS_MOVE`, propagación no-op,
  `MNT_DETACH` y `tmpfs` en `/tmp`. Dispatcher: punteros inválidos de `mount`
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
  fd (`-EBADF` cerrado, `-ENOTTY` fichero), `TIOCGWINSZ`/`TCGETS`/`TCSETS*`/
  `TCGETS2`/`TCSETS*2` con punteros inválidos (`-EFAULT`), `TIOCSPGRP` con
  pgrp inválido y `TIOCSCTTY`/`TIOCNOTTY` en PTY. Los tests no tocan memoria
  de usuario válida.

### Drivers

- Tests de `virtio_blk` en host, sin I/O ni DMA reales: offsets exactos del
  layout para 8/128/256 descriptores, alineaciones y ausencia de solapes,
  rechazo de tamaños no potencia de dos o fuera de `8..=256`, selección de
  tamaño (redondeo a potencia de dos y cap de 256), flags de la cadena de
  descriptores (`NEXT`, `NEXT|WRITE` en lectura, `WRITE` en status), índice
  avail con wrap de 16 bits, validación de longitud/rango/capacidad y mapeo de
  status `OK`/`IOERR`/`UNSUPP`. La capacidad se verifica con un `PortIo` fake
  que sirve los dos dwords little-endian del device config.
- Tests de `virtio_9p` en host, sin I/O ni DMA reales: constantes PCI/protocolo
  (`1AF4:1009`, moderno `1049`, `F_MOUNT_TAG = 1`, `MAX_MSIZE = 8192`), layout
  de anillo para 8/16/32/64/128/256 con alineaciones y offsets exactos de
  request/response, rechazo de tamaños inválidos, selección del Queue Size
  (8..=256 potencia de dos), validación de request/response vacíos o mayores que
  `MAX_MSIZE`, validación de completion (`id` 0, longitud acotada) y cadena de
  descriptores request/response. El parser de mount tag cubre tag válido UTF-8,
  vacío, truncado, oversize y UTF-8 inválido.
- Tests de `virtio_rng` en host, sin I/O ni DMA reales: offsets exactos del
  layout para 8/64/128 descriptores, alineaciones y ausencia de solapes,
  rechazo de tamaños no potencia de dos o `> 128`, selección del tamaño real
  del dispositivo, descriptor `WRITE` sin `NEXT`, índices avail/used con wrap
  de 16 bits, límite de 256 bytes por petición y troceado del buffer, y
  `fill_random` sin dispositivo (`NotFound`) o con buffer vacío (`Ok`).

### Red

- Tests de `net` (el módulo global): `poll` sin pila devuelve `false`;
  `next_hop` elige IP local, enlace directo, gateway y broadcast; un
  `UdpSocket`/`TcpSocket` sin pila devuelve `ENETDOWN`, no tiene dirección
  local/peer y no reporta readiness; `bind` de una IP ajena da
  `EADDRNOTAVAIL`; `TcpSocket::connect` sin pila da `ENETDOWN`; `shutdown(0)`
  es no-op.
- Tests de `virtio_net`: constantes PCI (`1AF4:1000`, moderno `1041`),
  cabecera de 10 bytes y layout little-endian, MAC desde los dos dwords de
  configuración y `format_mac`, layout de anillo para 8/16/32/64/128/256 con
  alineaciones y offsets exactos, rechazo de tamaños inválidos, selección de
  Queue Size, límites de trama (MTU 1500, `MAX_FRAME_SIZE` 1514), longitudes
  del used ring, wrap de slots y flags RX/TX. Sin I/O ni DMA reales.
- Tests de `syscall/net`: roundtrip de `sockaddr_in`/`sockaddr_un`/`sockaddr_nl`,
  rechazo de longitudes/familias inválidas, `socketpair`, `sendmsg`/`recvmsg` en
  todas las familias, cmsgs `SCM_CREDENTIALS` y timestamps OLD/NEW,
  `SO_TIMESTAMP*`/`SO_TIMESTAMPING*`, `SO_PASSRIGHTS`,
  `SO_ATTACH_FILTER`/`SO_DETACH_FILTER`, `SOL_NETLINK` ADD/DROP/LIST y hook de
  uevent de sysfs (`uevent::tests`), `sendmsg` AF_UNIX a pathname/abstract y
  errores, `SCM_RIGHTS` en datagramas/streams con fds de pipe/memfd, cierre del
  original, `MSG_CMSG_CLOEXEC`, truncado con cierre de no entregados y cmsgs
  malformados, buffers duplicados/`*BUFFORCE`, `SO_PASSPIDFD`, `SO_PEERCRED`
  y `SO_PEERGROUPS` (incluido `ERANGE` con `optlen` actualizado y `ENOTCONN`).
  `syscall/net/icmp_tests.rs` cubre `socket(AF_INET, SOCK_DGRAM/SOCK_RAW,
  IPPROTO_ICMP)`, metadatos `SO_TYPE`/`SO_DOMAIN`/`SO_PROTOCOL`, bind no local,
  opciones comunes y errores sin pila; la lógica de permisos
  (`ping_group_range`/`CAP_NET_RAW`) se prueba en `net::icmp_socket::tests`.
  `syscall/net/rights_tests.rs` simula dos slots de proceso y entrega por
  `SCM_RIGHTS` un listener `AF_UNIX` stream (comprueba `SO_DOMAIN`/`SO_TYPE`/
  `SO_PROTOCOL`/`SO_ACCEPTCONN`, `getsockname`, `listen` compartido, `accept4`
  no bloqueante, `SO_PEERCRED`, `shutdown` y datos) y un pipe/memfd (flags
  `O_NONBLOCK` y cursor compartidos, cierre del original y de los fds ocultos).
  Los ciclos de dos peticiones y dos respuestas sobre una misma conexión
  stream cubren `poll`/`epoll` bloqueantes con finalización real, lecturas
  parciales, `SCM_RIGHTS` en petición/respuesta, `SCM_CREDENTIALS` explícito y
  `SO_PASSCRED`, el despertar de escritores `POLLOUT` al drenar el canal y
  `accept4` bloqueante en dos conexiones sucesivas.
  Los de `getsockopt` cubren `ENOTSOCK`/`EBADF`, `ENOPROTOOPT` antes de tocar
  punteros y `EFAULT`; los de TCP confirman que `sendto` con dirección nula usa
  el stream (`ENETDOWN` sin pila), una dirección no nula da `EISCONN` y
  `recvfrom` ignora `addr`/`addrlen` (lectura de longitud cero = 0).
- Tests de `fd`: un socket TCP y un socket UDP se crean, `fstat` devuelve
  `S_IFSOCK | 0o600`, `lseek` da `-ESPIPE`, `getdents` `-ENOTDIR` y
  `read`/`write`/`poll` devuelven `ENETDOWN`/sin readiness sin pila.
- Tests de `process::pending`: `NetRead` compara socket/ptr/len/from y el wake
  de red marca `NetRead`, `Poll` y `Epoll`.

## Smokes de guest y matriz

### Boot, virtio y filesystems

- Boot test en QEMU/OVMF que espera `kernel: boot ok`, `kernel: syscall ok`,
  `kernel: processes ok` y `kernel: entering userland`; sin disco exige
  `kernel: virtio-blk none` y `kernel: virtio-rng none`.
- Smoke de la consola de framebuffer (`fbcon-smoke.py`): exige
  `kernel: fbcon ok width=... height=... cols=... rows=...` y el prompt
  `kernel> `, ejecuta `clear` y `echo FBCON_PROBE_12345` y comprueba el
  marcador de salida. No muestrea píxeles: la banda la cubren los tests de
  `kernel-gfx` y la línea media `cargo xtask screenshot`. La matriz lo ejecuta
  con `FBCON=1` y lo omite con `FBCON=0`, sin `python3` o si la entrada no es
  una ESP.
- Smoke virtio en QEMU/OVMF (`virtio-smoke.py`): añade un disco temporal de
  1 MiB (`KERNEL0!`) y `-device virtio-rng-pci,disable-modern=on`; exige
  `kernel: virtio-blk capacity=2048`,
  `kernel: virtio-blk sector0=0x000000004e52454b` y
  `kernel: virtio-rng ok`, y verifica que el disco no cambió.
- Smoke UDP sobre virtio-net (`net-smoke.py`): arranca QEMU/OVMF con
  `-device virtio-net-pci,disable-modern=on` y `-netdev user`, levanta un
  servidor UDP en `10.0.2.2:45678`, ejecuta el builtin `net` (bind efímero,
  `ping`) y exige `net: ok` y `net: status=0`. No necesita busybox.
- Smoke TCP cliente (`tcp-smoke.py`): mismo dispositivo y user-mode networking,
  servidor TCP de eco en `10.0.2.2:45679`; el fixture conecta, escribe `ping`,
  lee `pong` y exige `tcp: ok` y `tcp: status=0`. No necesita busybox.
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
- Smoke de particiones (`partition-smoke.py`): crea dos imágenes de 32 MiB, MBR
  (`sfdisk`, tipo 83 en el sector 2048) y GPT (`sgdisk -n 1:2048:32767`), las
  formatea ext4 in-place con `mkfs.ext4 -E offset` y arranca con virtio-blk
  legacy. Exige `ls /mnt`, `cat /mnt/hello.txt` (`hello from partition`) y
  `partition-smoke: MBR OK`/`GPT OK`. Con busybox añade `bb stat -c %F
  /dev/vda1` (`block special file`), `bb stat -c %t:%T /dev/vda1` (0:0 es
  válido), `bb mount -n -t ext4 /dev/vda1 /mnt2` (montaje por fuente), `cat
  /mnt2/hello.txt` y `umount`; sin busybox omite solo esos checks. Requiere
  `sfdisk`, `sgdisk` y `mkfs.ext4`; si faltan, se omite con aviso.
- Smoke 9p RW (`9p-smoke.py`): arranca QEMU/OVMF con
  `virtio-9p-pci,disable-modern=on,mount_tag=host0` y un directorio temporal
  con `hello.txt` y `subdir/nested.txt`; la fase de lectura exige `ls /host`,
  `cat /host/hello.txt` (`hello from 9p`), `bb stat -c %F /host/hello.txt`
  (`regular file`), `cat /host/subdir/nested.txt` y el marcador `9p-ok`. Después
  entra en ash y crea `rw.txt`, `rwdir`, un symlink, un hard link, una FIFO y
  `trunc.txt`, renombra `rw.txt` a `moved.txt`, aplica `chmod 600` y
  `touch -d @1234567890`. Al cerrar QEMU verifica en el host el contenido `rw`,
  el modo `600`, el mtime `1234567890`, `nlink = 2` en el hard link, la FIFO, el
  directorio, `trunc.txt` vacío y la ausencia de `rw.txt`, `rm.txt` y `rwdir`.
  Necesita busybox (`bb` y `bb sh`); sin él el paso falla (no se omite).
- Smoke overlay en QEMU/OVMF (`overlay-smoke.py`): valida la demo `/overlay`
  (lower tmpfs read-only con `hello.txt` y `dir/a`, upper/work tmpfs). Exige
  `ls /overlay` (`hello.txt`, `dir`), `cat /overlay/hello.txt`
  (`hello from overlay`), copy-up con `echo new > /overlay/new.txt` y
  `cat /overlay/new.txt` (`new`), `ln -s hello.txt /overlay/link` con
  `readlink`/`stat -c %F` (`hello.txt`, `symbolic link`), `chmod 640` y
  `chown 1000:1000` sobre el fichero lower con `stat -c %a` (`640`) y
  `stat -c %u:%g` (`1000:1000`), `touch -d @1234567890 /overlay/dir/a` con
  mtime visible en `stat`, `busybox setfattr -n user.k -v v` y
  `setfattr -x user.k` (`xattr-ok`) tras copy-up, `ln /overlay/hello.txt
  /overlay/hard` con `stat -c %h` (`2` y luego `1` tras `rm`),
  `mv /overlay/new.txt /overlay/moved` con `cat` del nuevo nombre y ausencia
  del anterior (`rename-ok`), whiteout con `rm /overlay/hello.txt` y
  `cat /overlay/hello.txt` con ENOENT, y el cierre de ash/shell con
  `bb: status=0` y `kernel: userland exit status=0`. Necesita el fixture
  busybox (`bb sh`); si falta, se omite con aviso. Limitaciones del driver:
  sin ACLs, opaque dirs, redirect ni workdir real; el rename de directorios
  devuelve `EXDEV` y los alias lower no copiados no se unifican. El copy-up
  cubre datos, modo, owner, `atime`/`mtime` y xattrs de ficheros y symlinks;
  la cadena de directorios copia modo, owner y tiempos, pero no sus xattrs.
- Smoke de metadatos y enlaces (`fsmeta-smoke.py`): con busybox ejecuta
  `mkdir -p`, `dd`, `ln`, `ln -s`, `chmod 600`, `chown 1000:1000`, `mv`,
  `stat -c %a:%u:%g:%h`, `stat -c %F`, `readlink` y `touch -d @1234567890`
  sobre `/tmp/fsmeta`; exige `600:1000:1000:2`, `symbolic link`, el target `a`
  y `1234567890`. Necesita busybox y se ejecuta por defecto en la matriz
  (`FSMETA=1`).
- Smoke de `dirfd` real (`fsat-smoke.py`): el fixture `/bin/fsat` abre `/tmp`
  con `O_RDONLY|O_DIRECTORY` y ejecuta `openat`, `newfstatat`, `mkdirat`,
  `symlinkat`, `readlinkat`, `linkat`, `renameat`, `fchmodat`, `fchownat`,
  `utimensat` y `unlinkat` relativos a ese descriptor; comprueba `EBADF` con
  el fd cerrado, `ENOTDIR` con un fichero y que una ruta absoluta ignora un
  `dirfd` inválido. Exige `fsat: ok` y `fsat: status=0`; se ejecuta por
  defecto (`FSAT=1`).
- Smoke de xattrs y `flock` (`xattrflock-smoke.py`): el fixture
  `/bin/xattrflock` ejercita `fsetxattr`/`fgetxattr`/`flistxattr`/
  `fremovexattr` y las variantes de ruta, `CREATE`/`REPLACE`, `ENODATA`,
  `LOCK_SH`/`LOCK_EX`/`LOCK_NB`/`LOCK_UN`, el `dup` que conserva el owner y el
  bloqueo real de un hijo que despierta cuando el padre libera. Exige
  `xattrflock: ok` y `xattrflock: status=0`; se ejecuta por defecto
  (`XATTRFLOCK=1`).
- Smoke de `mknod`/FIFOs (`mknod-smoke.py`): el builtin `mknod` hace fork de
  `/bin/mknod`, que crea `/tmp/mknod`, una FIFO y ficheros regulares, comprueba
  los tipos con `newfstatat` y hace I/O no bloqueante sobre la FIFO. Exige
  `mknod: ok` y `mknod: status=0`; se ejecuta por defecto en la matriz
  (`MKNOD=1`) y no necesita busybox.

### xpm y overlay persistente

- Smoke local de `xpm` (`xpm-smoke.py`): ejecuta
  `bb sh /usr/opt/xpm/xpm-local.sh`, que instala un paquete `.xp` pequeño
  generado por xpkq en `/tmp/xpmsmoke/root` y exige `xpm 0.1.1`,
  `XPM-VERSION=0`, `XPM-INSTALL=0`, el symlink
  `xaudit-link -> xaudit-hello` y el payload. Usa el binario `xpm` 0.1.1 prístino
  (8.5 MiB, `ET_DYN` PIE) y valida el camino de `fsync`; el binario, las libs y
  el paquete viven en la caché externa del workspace (`cache/xpm/xpm-local`), no
  se versionan. Se ejecuta por defecto (`XPM=1`) y se omite con aviso si falta la
  caché.
- Smoke HTTP de `xpm` (`xpm-net-smoke.py`, F3.2-a): genera un repositorio
  temporal desde `cache/xpm/xpm-local`, lo sirve por HTTP en
  `0.0.0.0:45680`, arranca QEMU/OVMF con virtio-net legacy y user-net e inyecta
  `usr/opt/xpm/xpm-net.sh` en una copia temporal del initramfs. El guest ejecuta
  `xpm -Sy` (descarga `xaudit.db`) y `xpm -Ss xaudit-hello`, y el smoke exige
  `XPM-NET-SYNC=0`, `XPM-NET-SEARCH=0`, la entrada
  `xaudit/xaudit-hello 1.0.0-1` y `XPM-NET-SMOKE-DONE`. Requiere busybox y el
  bundle `cache/xpm/xpm-local`; se ejecuta por defecto (`XPMNET=1`) y se omite
  con aviso si falta alguno. No cubre la descarga/instalación de paquetes, que
  sigue fallando después de la extracción, ni TLS/GPG.
- Smoke de overlay persistente (`persist-smoke.py`): arranca QEMU dos veces
  contra el mismo directorio exportado por virtio-9p; la primera sesión escribe
  `persist-ok` en `/persist/file.txt` con `bb sh` y la segunda lo lee de vuelta.
  Entre ambas, el host comprueba `root/upper/file.txt` y que `root/lower` no
  cambió. Exige `kernel: persist overlay ok`, `persist-ok` y `ls /persist`;
  necesita busybox y se ejecuta por defecto (`PERSIST=1`), omitiéndose con aviso
  si falta el fixture.

### Multiplexación, memoria y job control

- Smoke `poll`/`epoll` en QEMU/OVMF (`poll-smoke.py`): ejecuta el fixture
  `/bin/polltest`, que crea un pipe, deja al hijo girando en ring 3 y se
  bloquea en `poll(read_fd, POLLIN, -1)` hasta la escritura; verifica el
  payload y repite con `epoll_create1`/`epoll_ctl(ADD)`/`epoll_wait(-1)`
  comprobando `events` y `data`. Exige `poll ok`, `epoll ok` y
  `poll: status=0`; no necesita busybox. Limitaciones: timeout en ticks sin
  calibrar, sin `EPOLLEXCLUSIVE` ni anidamiento (`epoll_create` sí está);
  `EPOLLET` y
  `EPOLLONESHOT` están cubiertos por tests host (`fd/epoll.rs`,
  `syscall/f6_tests.rs`, `syscall/f6_epoll_tests.rs`); `ppoll` aplica la
  máscara temporal y la restaura, con tests unitarios de cambio/restauración y
  de `complete_poll` (las señales cancelan con `EINTR`). Eventfd tiene tests de
  host propios y no se añade al fixture `polltest`.
- Smoke `filemap` en QEMU/OVMF (`filemap-smoke.py`): mapea `/hello.txt`
  (tmpfs) y `/usr/bin/hello-dyn` (`CpioFs`) con `mmap` file-backed; exige
  `filemap: ok`, `filemap: status=0` y, cuando el `CpioFs` está presente,
  `filemap: share ok` (las páginas RO de `CpioFs` se comparten desde la page
  cache). El fixture histórico `filemap.rs` aún espera `EINVAL` de
  `MAP_SHARED|PROT_WRITE` sobre `/hello.txt` (tmpfs), por lo que debe
  actualizarse en `kernel-tests` ahora que tmpfs declara `shared_writable`.
- Smoke `job` en QEMU/OVMF (`job-smoke.py`): el fixture `/bin/job` para un hijo
  girando con `SIGSTOP`, lo reporta con `wait4(WUNTRACED)`, lo reanuda con
  `SIGCONT`, comprueba `WCONTINUED`, lo vuelve a parar y lo mata con `SIGKILL`.
  Exige `job: ok` y `job: status=0`.
- Smoke `ptyjob` en QEMU/OVMF (`ptyjob-smoke.py`): abre `/dev/ptmx`, desbloquea
  y numera el esclavo, ejecuta `bash -i` tras `setsid` + `TIOCSCTTY` y maneja
  Ctrl-Z, `jobs`, `bg`, `fg`, Ctrl-C, `SIGWINCH` y `exit`; exige
  `ptyjob: ok` y `ptyjob: status=0`. Necesita la closure de bash en la imagen.

### Shell interactiva y ash

- Smoke interactivo en QEMU/OVMF (`interactive-smoke.py`): `ls`,
  `cat /hello.txt`, `pid` (pid 1), `fork` (child pid 2 y
  `wait pid=2 status=7`), `run` (`hello from exec` y `run: status=0`) y `exit`
  (`kernel: userland exit status=0`). Con `BUSYBOX=1`: banner, `bb echo hello`,
  `bb cat /hello.txt` y `bb ls /` pasan; `bb ls /` imprime
  `dev etc hello.txt motd tmp` y termina con `bb: status=0`. El diagnóstico
  interactivo `bb sh` comprueba `ls /`, `cat /hello.txt`, `pwd`, `cd /tmp`,
  `pwd` y `exit` (`bb: status=0` + `kernel> `); el flujo de applets ya no
  registra `sendfile` (40). `build.sh` instala cada applet útil como symlink
  relativo a busybox (`bin/ls -> busybox`, `bin/cat -> busybox`, ...) y
  `execve` los resuelve. El camino corto `ls /` de ash sigue respondiendo
  `sh: ls: not found`: este BusyBox no lleva `FEATURE_SH_STANDALONE` y ash
  busca el comando en el `PATH` con `stat` contra el VFS/tmpfs, que no expone
  `/bin`; el initramfs solo se consulta en `execve`. Tras `/bin/ls /` ash
  recupera el prompt porque el hijo exit marca `SIGCHLD`, el padre se despierta
  de `rt_sigsuspend`, el handler de busybox se ejecuta y `rt_sigreturn`
  restaura el contexto. El builtin `bb ls /` de la shell del kernel también
  lista `hello.txt` porque ejecuta el applet directamente. `ash-smoke.py`
  añade las redirecciones
  `echo redir > /tmp/redir`, `cat /tmp/redir`, `echo x > /dev/null`,
  `cat /dev/null` (sin salida), `ls -l /hello.txt` (modo `-rw-r--r--` y
  tamaño 17) y `ls /dev` (`null` y `zero`); además falla si ash imprime el
  aviso de tty. Con `mount -t proc proc /proc` + `umount /proc` ya no aparece
  `kernel: enosys 89`: `readlink` (89/267) está implementado.

### Matriz de smokes

| Smoke | Cobertura principal | Marcador exigido |
|---|---|---|
| `boot-smoke.sh` | Arranque UEFI, framebuffer, memoria, paging, ACPI/APIC, timer y prompt | `kernel: boot ok`, `kernel: syscall ok`, `kernel: processes ok`, `kernel: entering userland` |
| `interactive-smoke.py` | Shell, VFS, `fork`/`wait`, `execve`; con `BUSYBOX=1`, busybox y ash | `kernel> `, `run: status=0`, `kernel: userland exit status=0`, `bb: status=0` |
| `ash-smoke.py` | Ash con job control, redirecciones, `ls -l`, pipes, `/dev/null` y procfs | Salida esperada de ash y ausencia del aviso de tty |
| `signal-smoke.py` | Handler, `rt_sigreturn`, `SIG_IGN`, `kill` y Ctrl-C sobre ash | Código de salida 0 |
| `poll-smoke.py` | `poll` bloqueante y `epoll_create1`/`epoll_ctl`/`epoll_wait` | `poll ok`, `epoll ok`, `poll: status=0` |
| `preempt-smoke.py` | Preempción por timer con un bucle de usuario sin syscalls | Código de salida 0 |
| `fpu-smoke.py` | Estado FPU/SSE2 por tarea a través de syscalls y preempción | Código de salida 0 |
| `high-smoke.py` | Región alta de 4 GiB, `mmap`/`mprotect`/`munmap`, W+X anónimo privado y transiciones `mprotect`, `EFAULT` y `SIGSEGV` | Código de salida 0 |
| `filemap-smoke.py` | `mmap` file-backed de tmpfs y `CpioFs` | `filemap: ok`, `filemap: status=0`, `filemap: share ok` con `CpioFs` |
| `dyn-smoke.py` | `PT_INTERP`/ld.so con `/usr/bin/hello-dyn` | Código de salida 0 |
| `bash-smoke.py` | Bash y coreutils dinámicos con pipes | Código de salida 0 |
| `pty-smoke.py` | `/dev/ptmx`, `/dev/pts/N` y `bash -i` | Código de salida 0 |
| `job-smoke.py` | `SIGSTOP`, `WUNTRACED`, `SIGCONT`, `WCONTINUED` y `SIGKILL` | `job: ok`, `job: status=0` |
| `ptyjob-smoke.py` | Job control PTY con `bash -i`, Ctrl-Z, `jobs`, `bg`, `fg`, Ctrl-C y `SIGWINCH` | `ptyjob: ok`, `ptyjob: status=0` |
| `pthread-smoke.py` | `pthread_create`/join, mutex y condición con glibc | Código de salida 0 |
| `virtio-smoke.py` | virtio-blk legacy de lectura y virtio-rng | `kernel: virtio-blk capacity=2048`, `kernel: virtio-blk sector0=0x000000004e52454b`, `kernel: virtio-rng ok` |
| `net-smoke.py` | virtio-net legacy, pila ARP/IPv4/UDP y socket UDP contra QEMU user-mode | `net: ok`, `net: status=0` |
| `tcp-smoke.py` | cliente TCP (handshake, datos y FIN/RST) contra un servidor de eco de QEMU user-mode | `tcp: ok`, `tcp: status=0` |
| `ext4-smoke.py` | ext4 read-only real en `/mnt` | `kernel: ext4 mounted`, `ls /mnt`, `cat /mnt/hello.txt`, `kernel: userland exit status=0` |
| `9p-smoke.py` | virtio-9p legacy y 9P2000.L RW en `/host`: lectura, create/mkdir/symlink/hard link/FIFO/rename/chmod/truncate y verificación en el host | `hello from 9p`, `nested`, `regular file`, `9p-ok`; host con `moved.txt`, modo `600`, mtime `1234567890`, `nlink = 2` y sin nombres viejos |
| `partition-smoke.py` | MBR/GPT, `PartitionDevice` y ext4 en la primera partición; con busybox, `/dev/vda1` como block special file y montaje por fuente en `/mnt2` | `partition-smoke: MBR OK`, `partition-smoke: GPT OK`, `hello from partition`; con busybox `block special file` y `0:0` |
| `overlay-smoke.py` | Overlay en `/overlay`: copy-up, edición, symlink, chmod/chown/touch, xattrs, hard links/`nlink`, rename de ficheros y whiteout | `ls /overlay`, `cat /overlay/hello.txt`, `symbolic link`, `640`, `1000:1000`, `xattr-ok`, `2`/`1` (`%h`), `rename-ok`, `bb: status=0`, `kernel: userland exit status=0` |
| `fsmeta-smoke.py` | tmpfs: `mkdir -p`, `dd`, `ln`, `ln -s`, `chmod`, `chown`, `mv`, `stat`, `readlink` y `touch` | `600:1000:1000:2` (chmod/chown/hard link), `symbolic link`, `a` (readlink), `1234567890` (utimensat) |
| `mknod-smoke.py` | `mknod`/`mknodat` y FIFOs: fichero regular vacío, FIFO, `newfstatat` e I/O no bloqueante | `mknod: ok`, `mknod: status=0` |
| `fsat-smoke.py` | `dirfd` real: `openat`/`newfstatat`/`mkdirat`/`symlinkat`/`readlinkat`/`linkat`/`renameat`/`fchmodat`/`fchownat`/`utimensat`/`unlinkat` | `fsat: ok`, `fsat: status=0` |
| `xattrflock-smoke.py` | xattrs `user.*` y `flock` con `LOCK_NB`, `dup` y wake padre/hijo | `xattrflock: ok`, `xattrflock: status=0` |
| `xpm-smoke.py` | Instalación local con el binario `xpm` 0.1.1 en `/tmp/xpmsmoke/root`: versión, `install`, symlink y payload | `xpm 0.1.1`, `XPM-VERSION=0`, `XPM-INSTALL=0`, `xaudit-link -> xaudit-hello`, `payload` |
| `xpm-net-smoke.py` | HTTP xpm: `-Sy` descarga `xaudit.db` y `-Ss` busca `xaudit-hello` contra un mirror local en QEMU user-net; no cubre instalar paquetes | `XPM-NET-SYNC=0`, `XPM-NET-SEARCH=0`, `xaudit/xaudit-hello 1.0.0-1`, `XPM-NET-SMOKE-DONE` |
| `persist-smoke.py` | Overlay persistente `/persist` sobre 9p RW: escritura en el primer arranque, comprobación en `root/upper/file.txt` y lectura tras el reinicio | `kernel: persist overlay ok`, `persist-ok`, `ls /persist` |
| `iommu-smoke.py` | Inventario ACPI y DMAR: arranque q35 con `-device intel-iommu` y segundo arranque sin él | `kernel: acpi tables=N dsdt=yes|no ssdt=N`, `kernel: iommu dmar units>0` con IOMMU y `none`/ausencia sin él; sin `acpi error`/`iommu error` |
| `matrix-smoke.sh` | Orquesta todos los anteriores (TCG, KVM si existe; la captura de pantalla se valida aparte) | Resultado agregado de la matriz |

La matriz completa de scripts, variables (`NET`, `TCP`, `EXT4`, `PARTITION`,
`DYN`, `BASH`, `PTY`, `PTYJOB`, `PTHREAD`, `FSMETA`, `FSAT`, `XATTRFLOCK`,
`MKNOD`, `NINEP`, `XPM`, `XPMNET`, `PERSIST`, etc.), fixtures y requisitos de
QEMU/OVMF vive en
[`kernel-tests/qemu/README.md`](../../../kernel-tests/qemu/README.md).

## Criterios de aceptación

- `cargo test -p kernel` pasa; el workspace mantiene sus tests de
  `kernel-core` para `clone`/`clear` con hojas `SHARED` y `PROT_NONE` altas.
- El boot test encuentra `kernel: boot ok`, `kernel: syscall ok`,
  `kernel: processes ok` y `kernel: entering userland`; sin disco exige
  `kernel: virtio-blk none` y `kernel: virtio-rng none`, sin NIC
  `kernel: virtio-net none` y `kernel: net none`, y sin 9p `kernel: 9p none`.
- `net-smoke.py` exige `net: ok`/`net: status=0` y `tcp-smoke.py`
  `tcp: ok`/`tcp: status=0`, con los puertos 45678/45679 libres en el host.
  `9p-smoke.py` exige los marcadores de `/host` y la verificación del share en
  el host tras QEMU; `partition-smoke.py` exige `MBR OK`/`GPT OK` y, con
  busybox, `block special file`.
- Los smokes de cada dominio exigen sus marcadores explícitos; la matriz
  omite con aviso los pasos cuyo fixture opcional falta (`pthread`,
  `mkfs.ext4`, `sfdisk`/`sgdisk`, `cache/xpm`, etc.). Sin busybox, `overlay`,
  `xpm-net` y `persist` se omiten pero `fsmeta` y `9p` fallan; `partition` omite
  solo los checks de `/dev/vda1`. `net`, `tcp`, `fsmeta`, `fsat`, `xattrflock`,
  `mknod`, `partition`, `9p`, `xpm`, `xpm-net` y `persist` se ejecutan por
  defecto (`NET=1`, `TCP=1`, `FSMETA=1`, `FSAT=1`, `XATTRFLOCK=1`, `MKNOD=1`,
  `PARTITION=1`, `NINEP=1`, `XPM=1`, `XPMNET=1`, `PERSIST=1`) y se omiten con el
  valor `0`.
- `xpm-smoke.py` exige los marcadores de versión, instalación, symlink y
  payload; `xpm-net-smoke.py` exige `XPM-NET-SYNC=0`, `XPM-NET-SEARCH=0`, la
  entrada `xaudit/xaudit-hello 1.0.0-1` y `XPM-NET-SMOKE-DONE` (sin cubrir la
  instalación de paquetes por HTTP); `persist-smoke.py` exige
  `kernel: persist overlay ok` y la lectura del fichero tras el segundo arranque.
  `iommu-smoke.py` exige `kernel: acpi tables=`, `kernel: iommu dmar units>0`
  con `-device intel-iommu` y `none`/ausencia sin él, sin `acpi error` ni
  `iommu error`; con `IOMMU=1` la matriz lo ejecuta.
  La última matriz funcional completa (TCG y arranque KVM, incluidos `xpm`,
  `xpm-net`, `persist`, `NET`, `TCP` y `NINEP`) quedó en verde; la captura de
  pantalla se valida aparte.
- `dyn`, `bash`, `pty` y `ptyjob` fallan con un mensaje claro si la imagen no
  lleva la closure dinámica.
- Los tests de host no tocan UART, CR3 ni frames reales; los smokes se
  ejecutan fuera de este repo con la ESP preparada.
- Siguen pendientes los tests de syscall en guest y el stress de 24 h.
