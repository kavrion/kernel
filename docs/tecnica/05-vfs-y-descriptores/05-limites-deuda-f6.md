# Límites, deuda y F6

[← Índice](../05-vfs-y-descriptores.md) · [Anterior: Descriptores, sockets y FIFOs](04-descriptores-sockets-fifos.md)

## Límites y heap

Límites actuales: 4096 descriptores por proceso (`FD_MAX`), sin fds >= 4096;
los hilos usan la tabla del líder. `fcntl` modela `FD_CLOEXEC`, `F_DUPFD*` y `O_NONBLOCK` de
pipes, PTY, eventfd y sockets de red, y valida `F_GETLK`/`F_SETLK`/`F_SETLKW`
como no-op sin conflictos POSIX; `flock` cubre `SH`/`EX`/`UN`/`NB` con bloqueo real, pero no
hay leases ni flags avanzados.
Los sockets son descriptores sin cursor: una sola interfaz virtio-net, `recv`
bloquea con `Pending::NetRead`, `send` no bloquea y TCP acepta un MSS. Existen
`listen`/`accept`/`accept4`, `socketpair`, `sendmsg`/`recvmsg`, `setsockopt`/
`getsockopt` con timestamps, `SCM_CREDENTIALS`, `SCM_RIGHTS`, `SO_PEERCRED`,
`SO_PEERGROUPS`, `SO_PASSPIDFD`, buffers duplicados `SO_RCVBUF`/`SO_SNDBUF`, `*BUFFORCE` con
`CAP_NET_ADMIN`, filtros estructurales y `SOL_NETLINK`; el no-bloqueo general
(`O_NONBLOCK`/`MSG_DONTWAIT`) se modela en UDP/TCP, UNIX, ICMP, netlink y
`accept4`; `sendmsg`/`recvmsg` cubren IPv4 y UNIX/netlink (TCP puede devolver
escritura parcial y UDP datagrama). `SCM_RIGHTS` conserva el mismo open-file-description
también cross-slot: sockets, pipes y ficheros mantienen opciones, `accept`/
`listen`, cursor, `fstat`/`lseek` y flags; `SCM_PIDFD` sigue pendiente. Un eventfd transfiere
8 bytes y comparte contador/flags entre duplicados. Los permisos POSIX DAC se
aplican con las credenciales del proceso (puente en `repos/services/src/vfs/permissions.rs`),
en `open(2)` y en mutaciones por ruta; los descriptores regulares ya abiertos
conservan su modo de acceso tras un `fchmod(0)` (patrón SHM de Wayland:
`fchmod(fd,0)` + `ftruncate`); el `umask` se aplica en el adaptador Linux
(`abi-linux/src/dispatch/fs/mod.rs`; servicios parte de `DEFAULT_UMASK = 0` y
el perfil Linux instala `0o022`); y el
page cache se usa en mappings file-backed y en `fd_read`/`fd_pread` de ficheros
regulares con `cache_id` (tmpfs, ext4, CpioFs) por debajo de 128 KiB; las
lecturas de `>= LARGE_READ_BYPASS` (128 KiB) van directas a `Inode::read` sin
insertar páginas. tmpfs
crea symlinks, hard links, xattrs `user.*`, ficheros regulares y FIFOs con
`mknod`; overlay implementa symlink, hard links, rename de ficheros y xattrs
con copy-up, pero el rename de directorios devuelve `-EXDEV` y los alias lower
no copiados no se unifican. El path walk de `kernel-fs` sí resuelve symlinks
(`MAX_SYMLINKS = 40`, `ELOOP`, variantes `nofollow`); el `dirfd` real guarda la
ruta del `FileObject`, que puede quedar obsoleta tras un rename de directorio o
un cambio de montaje. Los FIFOs admiten `O_RDWR` y `mknod` no
crea nodos char/block/socket; los nodos de bloque solo llegan por
`register_block_device`, son de solo lectura y no tienen major/minor real ni
hotplug. 9p se monta únicamente en `/host` al arrancar y es read-write; cubre
create/mkdir/mknod (REG/FIFO), unlink/rmdir, symlink/readlink, hard links,
rename, write/truncate y metadatos, pero no tiene xattrs nativos (el adaptador
del overlay persistente trata el listado no soportado como vacío) ni envía
`Tfsync`: `fsync`/`fdatasync` validan el fd y devuelven 0. Cada
operación usa un fid temporal, `UTIME_NOW` fija la época y la ruta de los
wrappers creados antes de un rename queda obsoleta. `faccessat2` y
`fchmodat2` ya están implementados; `openat2` acepta `open_how` v0 con
`RESOLVE_*` best-effort (sin dentry cache). Los límites
de pipes, terminal e IPC están en `04-ipc-terminal-proc.md`.

El heap es una arena estática de 1 GiB gestionada por el crate
`libs/free-list-alloc`: lista libre ordenada por dirección, first-fit, split del
sobrante y coalescing con los vecinos; `dealloc` devuelve los bloques a la
lista. Está dimensionado para leer el initramfs completo con el fixture opcional
de busybox (~1.2 MB), las pilas de kernel asignadas perezosamente y liberadas
al cosechar (128 KiB por slot vivo, hasta 256 MiB con 2048 slots), las tablas de
descriptores (8 KiB por slot con tabla) y las estructuras del VFS.
`getdents` (78) empaqueta el mismo listado con la cabecera clásica de 18 bytes
(`d_ino`, `d_off`, `d_reclen`, nombre desde 18, sin `d_type`).

La demo `/overlay` compone un lower y un upper `Tmpfs`; el workdir se valida
pero no se usa. El overlay mantiene la ruta lower de cada directorio, crea la
cadena upper con `ensure_upper`, copia datos, metadatos y xattrs en el copy-up y
soporta symlink, hard links, rename de ficheros y
`set_mode`/`set_owner`/`set_times`; el rename de directorios devuelve `-EXDEV`
y siguen sin soporte opaque dirs, `redirect_dir`, ACLs y el workdir
transaccional. La implementación vive en `repos/fs/src/overlay.rs` con los
módulos `overlay/copy.rs`, `overlay/links.rs` y `overlay/xattr.rs`. El overlay
persistente de `/persist` reutiliza `OverlayFs` sobre inodos 9p a través de
`OverlayBackingInode`, que normaliza `ENOENT`/`EEXIST` y el listado de xattrs no
soportado. Los límites de terminal y de IPC están en
`04-ipc-terminal-proc.md`.

## Deuda de modularización

`repos/services/src/fd/` está dividido en `table`, `mount`, `ops/`, `char`,
`dup`, `wrappers`, `pipe`, `fifo`, `poll`, `epoll`, `eventfd`, `timerfd`,
`flock`, `inotify`, `signalfd`, `namespace`, `pidfd`, `dma_buf`, `range` y
`tests` (no existe `fd/dirent.rs`: el wire `getdents`/`dirent` está en
`abi-linux/src/dispatch/fs/io.rs`); `repos/fs/src` dividió el overlay en
`overlay/{copy,links,xattr}.rs` y devtmpfs en
`devfs/{mod,block,nodes,links,catalog}.rs` con `catalog.rs` neutral vacío.
F4.1 añadió
`repos/services/src/drm/` y `repos/services/src/process/mm_device.rs`; el
bloque F6 dividió DRM en
`repos/services/src/drm/{backend,backend/*,file,file/*,props,events}.rs` con el
dispatcher Linux en `repos/abi-linux/src/dispatch/io/drm/`, la entrada en
`repos/services/src/input/{evdev,probe,queue,xhci,ps2,clients}.rs`,
`repos/abi-linux/src/dispatch/io/input.rs` y
`repos/abi-linux/src/dispatch/f6*_tests.rs`.
`repos/services/src/process/mm/mremap.rs` añade 702 líneas al dominio mm.
`repos/services/src/fd/inotify.rs` tiene 786 líneas. El VFS de servicios quedó
partido en `repos/services/src/vfs/{mod,state,mount,path,mutate,permissions,namespace,security,tests}.rs`
con `state/test_support.rs` para el catálogo de nodos Linux solo de test
(`namespace.rs` implementa namespaces de montaje por proceso y `security.rs`
gestiona xattrs gestionados por nombre/hook y magics de namespace, sin el
literal `security.capability`, que vive en `abi-linux/src/security_uapi/`);
`repos/fs/src` separa VFS/mount/tmpfs en carpetas. Los conteos de líneas son
del corte en que se midió la deuda.
Siguen por encima `repos/abi-linux/src/dispatch/io.rs` (~884),
`repos/abi-linux/src/dispatch/fs/` (~918), `repos/services/src/fd/tests.rs`
(~1.1k) y `repos/abi-linux/src/dispatch/tests.rs`;
`repos/services/src/fd/ops/` (~1.4k) suma el read-through y el bypass de
lecturas grandes; el dispatcher ya está dividido en
`repos/abi-linux/src/dispatch/fs/{mod,path,meta,mutate,io,tests}.rs`.
`repos/abi-linux/src/dispatch/xattr.rs` (~306) y
`repos/abi-linux/src/dispatch/flock.rs` (~42) ya están separados por dominio.
`repos/services/src/process/pending.rs` separó
`repos/services/src/process/pending/{complete,deadline,accept,signal_wait,tests}.rs`.
Siguen por encima del límite duro `repos/abi-linux/src/dispatch/tests.rs`
(~1.9k), `repos/services/src/process/tests.rs` (~1.36k),
`repos/services/src/fd/ops/` (~1.4k), `repos/services/src/signals.rs` (~894),
`repos/abi-linux/src/dispatch/io.rs` (~884) y
`repos/services/src/process/vma/tests.rs` (~803); se dividirán al tocarlos en
`repos/services/src/process/tests/{table,wait,sched,signal}.rs`,
`repos/abi-linux/src/dispatch/tests/{io,fs,poll,process,signal}.rs` y
`repos/services/src/signals/{action,frame,delivery}.rs`.
`repos/services/src/page_cache` ya quedó dividido en `page_cache.rs`,
`page_cache/global.rs`, `page_cache/slab.rs` y `page_cache/tests*.rs`. El resto
de dominios ya usa `mod.rs` + submódulos por responsabilidad.


## F6: inotify, memfd, epoll y mkdir

- `fd/inotify.rs` implementa `inotify_init`/`init1`, `add_watch` y `rm_watch`
  con una tabla `wd -> watch` por descriptor, cola acotada de 256 eventos,
  `IN_Q_OVERFLOW` (descarta el más antiguo y deja `wd = -1`), merge de máscaras
  (`IN_MASK_ADD`, `IN_MASK_CREATE` con `EEXIST`), `IN_ONLYDIR` (`ENOTDIR` si no
  es directorio), `IN_DONT_FOLLOW`, `IN_EXCL_UNLINK` y `IN_ONESHOT` (entrega
  una vez y añade `IN_IGNORED`). Los watches se identifican por la identidad
  estable `(fs_key, ino)` del VFS, no por ruta: un rename conserva el watch y
  un hard link reutiliza el mismo `wd`; las rutas con `DONT_FOLLOW` vigilan el
  inodo del symlink. `read` serializa `{wd, mask, cookie, len, name}` con
  padding a 4 y bloquea con `Pending::InotifyRead`; `poll` solo reporta
  `POLLIN`; un buffer menor que la cabecera (16 B) o que el primer registro da
  `EINVAL`.
- Los hooks de `vfs/`/`fd/ops/mod.rs` emiten `CREATE` (con `IN_ISDIR`),
  `DELETE`/`DELETE_SELF`, `MOVED_FROM`/`MOVED_TO` con cookie, `MOVE_SELF`,
  `MODIFY` (incluido `ftruncate`), `ATTRIB` y `CLOSE_WRITE` al cerrar el último
  descriptor escribible (también en `fd_close_all`/`fd_close_cloexec` y al
  ejecutar `execve`). `rmdir` emite `DELETE_SELF`+`IN_IGNORED`; `umount` emite
  `UNMOUNT`+`IN_IGNORED`; el hook de cgroup2 sintetiza `IN_MODIFY` sobre
  `cgroup.events` al cambiar `populated`/`frozen`; `cgroup2::rmdir` avisa
  `Removed` para que el VFS emita los eventos de directorio. Los eventos se
  entregan por identidad de padre (hijos, con nombre) o del objeto (sin
  nombre).
- Límites de inotify: `IN_OPEN`, `IN_ACCESS` e `IN_CLOSE_NOWRITE` no están
  implementados; `close_range`, `dup2`/`dup3` sobre un destino abierto no
  emiten `IN_CLOSE_WRITE`, y los caminos por fd (`fchmod`, `fchown`,
  `futimens`, `fsetxattr`) no pasan por los hooks de ruta `IN_ATTRIB` (sí lo
  hacen las variantes por ruta). El shim de laboratorio que sustituía inotify
  por eventfd ya no es necesario.
- `memfd_create` instala un fichero tmpfs privado con `FdObject::File`; el
  descriptor soporta `read`/`write`/`lseek`/`ftruncate` y `F_ADD_SEALS`/
  `F_GET_SEALS` (`F_SEAL_WRITE` bloquea escrituras y `SHRINK`/`GROW` bloquean
  truncados). `MFD_HUGETLB` es `EINVAL`.
- `epoll_ctl` devuelve `EPERM` para ficheros regulares, directorios y `O_PATH`,
  como Linux; solo los ficheros anónimos de memfd se aceptan. Sin esta regla
  systemd añadía `/proc/self/mountinfo` a epoll y giraba al ser siempre
  legible.
- `EPOLLET` (bit 31 de `events`) es edge-triggered por registro: cada interés
  guarda `edge_seen`, `last_revents` y `last_counter` (bytes de pipe o contador
  de eventfd vía `PollState`/`fd_poll_state`), sin época global. El borde se
  entrega una vez, se rearma cuando `fd_poll_state` deja de ver readiness o con
  `EPOLL_CTL_MOD`; actividad en otro fd no lo rearma, y un contador que crece
  (pipe/eventfd con `POLLIN`) o decrece (con `POLLOUT`) cuenta como actividad
  nueva. `EPOLLONESHOT` desarma el interés tras entregar (aunque la readiness
  siga) y solo se rearma con `EPOLL_CTL_MOD`; el rearme por `MOD` borra el edge
  previo y reporta la readiness actual una vez. `epoll_create` (213) está
  implementado como `epoll_create1(0)` tras validar `size > 0`;
  `EPOLLEXCLUSIVE` y el anidamiento siguen sin implementar.
- `fchdir` (81) resuelve un `dirfd` real con `fd_dir_path`, exige directorio
  (`ENOTDIR`), rechaza fds cerrados (`EBADF`) o internos sin ruta (`EINVAL`),
  valida que la ruta quede dentro del `chroot` vigente (`ENOENT` fuera) y fija
  el cwd con la ruta global canónica.
- `splice` (275) mueve bytes entre `pipe -> fichero`, `fichero -> pipe` y
  `pipe -> pipe` en trozos de 4 KiB. Acepta `SPLICE_F_MOVE`/`NONBLOCK`/`MORE`/
  `GIFT` (los hints no copian menos); dos ficheros `EINVAL`; offsets explícitos
  solo en ficheros (`ESPIPE` en pipes), se actualizan junto con las posiciones
  y no avanzan si la transferencia falla; EOF devuelve lo asentado. Como
  `Pending` aún no tiene variante `Splice`, un pipe bloqueante que no puede
  progresar devuelve `EAGAIN` en vez de dormir; `tee` y `F_SETPIPE_SZ` siguen
  fuera.
- `mkdir` comprueba primero si el destino ya existe y devuelve `EEXIST`,
  incluida la raíz de un montaje (systemd hace `mkdir` sobre
  `/sys/fs/cgroup`). Así no consulta el montaje padre, que puede ser de solo
  lectura (sysfs).
- La API nueva de montaje (`fsopen`/`fsconfig`/`fsmount`/`move_mount` y
  `open_tree`/`mount_setattr`; `fsopen` acepta `tmpfs`/`proc`/`sysfs`) permite a
  `systemd-executor` montar el tmpfs de
  credenciales (`/run/credentials/<unit>`) con `nosuid,nodev,noexec`, aplicar
  `ro` con `CMD_RECONFIGURE`, abrir el directorio con
  `openat(mount_fd, ".")` antes de moverlo y consumir el fd en `move_mount`;
  `fspick` queda en `-EOPNOTSUPP`.
