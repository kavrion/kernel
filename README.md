# kernel

Composition root del kernel: init, scheduler, despacho de syscalls, consola y
stub UEFI.

## Módulos

| Módulo | Responsabilidad |
|---|---|
| `init` | `kernel_main(BootInfo)`: valida el handoff, construye page tables, inicializa virtio, registra los nodos de bloque, monta ext4/9p, registra `/dev/dri/card0` (F4.1) con `drm::init()`, crea PID 1 y entra en ring 3; guarda el initramfs y presta el frame allocator |
| `exec` | `execve`: resuelve el programa y sus symlinks en el initramfs, clona el address space, carga el ELF y activa el nuevo root |
| `kma` | KMA-M0: embebe `repos/kernel-libs/kma/fixtures/demo.kmod`, lo carga tras paging/APs, aplica relocaciones locales, ejecuta `init`/`exit` con W^X y libera la ventana; un fallo se registra y no bloquea el arranque |
| `user` | loader de ELF/cpio, stack inicial SysV y ventanas de usuario: baja, intérprete dinámico, main `ET_DYN` grande, mmap y pila alta |
| `process` | tabla de procesos con hilos (`tgid`/`group_leader`/`clear_child_tid`), `fork`/`clone(CLONE_THREAD)`/`exit`/`exit_group`/`wait4` bloqueante, tabla global de operaciones pendientes por slot (`Pending` en `pending.rs`, con `pending/complete.rs` y `pending/tests.rs`) para syscalls dormidas (`wait4`, pipes, PTY, eventfd con `EventfdRead`, red con `NetRead`, futex privado, `poll`/`ppoll`, `epoll_wait`/`epoll_pwait` con deadline por tick y `flock`), robust list guardada en `Process`, `current_root`/`set_current_root`, FS base y estado FPU/SSE (`FpuState`) por proceso, memoria de usuario (`brk` bajo, `mmap` anónimo y file-backed alto con tabla de 256 VMAs y `munmap`/`mprotect`), terminal de control por sesión (`tty.rs`), estado `Stopped` con stop/reanudación de grupos, tabla global de acciones por slot, `sig_pending`/`sig_blocked`, `kill`/`tgkill`/pgrp, hooks de salida de syscall, timer y page fault, y scheduler fair por `vruntime` con preempción |
| `sched` | helpers CFS-like puros: `NICE_0_LOAD`, `weight_for_nice` (tabla Linux `prio_to_weight`), `vruntime_delta`, `advance` y `pick_next`; sin deadline/EEVDF todavía |
| `signals` | subconjunto POSIX: `SigAction`, clasificación `SIG_DFL`/`SIG_IGN`/handler, máscaras de 64 bits, frame de 200 bytes (contexto de 22 u64) en la pila de usuario baja o alta, restorer de musl y `sigreturn`; stop/reanudación por grupo y helpers puros de bits, disposición y wait status |
| `syscall` | `dispatch(nr, args) -> i64` Linux x86_64; I/O, VFS con `dirfd` real, `mknod`/FIFOs, xattrs (188-199), `flock`, `fsync`/`fdatasync` (74/75), `futimens` vía `utimensat`, procesos, memoria, señales, futex privado, `poll`/`ppoll` y familia `epoll` básica, `eventfd`/`eventfd2` (284/290), sockets `AF_INET` (41-53, incluido `getsockopt` 55), relojes, `getrandom` con flags `GRND_*` e identidad; `-ENOSYS` por defecto con log único `kernel: enosys <nr>` |
| `page_cache` | cache read-through global por `(fs_id, ino, página)`: `PageBuf` alineado a 4 KiB, LRU de 2048 páginas con evicción solo de entradas sin pin, `read_page`/`pin_page`/`pin_existing`/`unpin(_range)`/`invalidate`, registro de inodos para materializar `PROT_NONE` y stats de hits/misses/fills/evictions/pins |
| `dynamic` | loader ELF dinámico: `PT_INTERP`, bias `ET_DYN`/`ET_EXEC`, `MainPlan.high` para un `ET_DYN` grande en `USER_HIGH_MAIN_BASE..USER_HIGH_MAIN_LIMIT`, `AT_PHDR`/`AT_BASE`/`AT_ENTRY`, pila alta de 8 MiB, auxv completo, `AT_RANDOM`/`AT_EXECFN` y VMAs de los `PT_LOAD` altos, del intérprete y de la pila |
| `pty` | pares PTY (`/dev/ptmx`, `/dev/pts/N`): buffers, termios/termios2/winsize/pgrp/sesión por par, línea canónica, eco, ISIG, EOF, reglas de fondo (`SIGTTIN`/`SIGTTOU`/`TOSTOP`), `SIGWINCH`, poll y clasificación de paths |
| `proc_backend` | backend real de `/proc`: uptime, meminfo (incluye `PageCachePages`/`PageCachePinned`/`PageCacheRefs`), mounts, procesos/VMA/fds, cmdline y alias `/proc/self` |
| `drm` | F4.1 `/dev/dri/card0` sobre un backend DRM de memoria: `backend.rs` (dumb buffers en frames contiguos, CRTC/connector virtuales, framebuffers, SETCRTC/PAGE_FLIP síncrono y presupuesto de 64 MiB), `file.rs` (estado por descriptor, ownership de handles/framebuffers, cleanup al cerrar y `DumbMapping`), `ioctl.rs` (VALIDACIÓN de punteros de usuario y dispatcher VERSION/GET_CAP/GETRESOURCES/GETCONNECTOR/CREATE_DUMB/MAP_DUMB/DESTROY_DUMB/ADDFB2/ADDFB/SETCRTC/PAGE_FLIP; el resto `ENOTTY`) y `init`, que publica `dri/card0` en devfs |
| `fd` | tablas de descriptores por proceso (`FD_MAX = 64`, índice = slot de `process`; los hilos usan la tabla del líder del grupo), divididas en `fd/{table,ops,pipe,fifo,poll,epoll,flock,eventfd,tests}.rs`: objetos consola/fichero/pipe/socket/`Epoll`/`Eventfd` compartidos por `Arc`; `FileObject` envuelve cada fichero con su ruta absoluta y su owner de `flock`; `FdObject::Socket(Arc<NetSocket>)` unifica UDP y TCP; `FdObject::Eventfd(Arc<Eventfd>)` conserva el contador y los flags entre duplicados y `fork`; `FdObject::CharDevice(CharObject)` conserva el objeto por fichero de un nodo dinámico (`DrmFile` en DRM) y enruta `read`/`write`/`ioctl`/`poll`/`mmap`, mientras `Inode::char_device()` conecta devfs con el descriptor; `fifo.rs` mantiene el registro de FIFOs por `CacheId` con referencias débiles y traduce cada apertura a `PipeRead`/`PipeWrite`; `fd_dir_path` alimenta la resolución `*at`; tabla de advisory locks por open-file-description en `flock.rs`; `dup`/`dup2`/`dup3`, close-on-exec, `O_NONBLOCK` por extremo de pipe y en eventfd, readiness de descriptores y wrappers sin slot que resuelven el grupo del proceso actual |
| `vfs` | estado global del VFS: tmpfs raíz, devtmpfs en `/dev` con callbacks de consola, nodos de bloque y nodos de carácter dinámicos (`dri/card0`) de los registros globales, initramfs read-only como `CpioFs` en `/usr`, `/lib` y `/lib64`, targets `/proc`, `/mnt`, `/host` y `/persist` 0555/0755, demo overlay en `/overlay` (lower/upper/work tmpfs) con logs `kernel: cpio ok/error` y `kernel: overlay ok/error`, montajes `mount`/`umount` (incluido `ext4` resuelto por `/dev/vda1` o `vda1`), `mount_ext4`/`mount_ext4_disk` (ext4 read-only sobre virtio-blk y particiones), `mount_9p` (9P2000.L read-write en `/host` con `MountFlags::empty`), `mount_persistent_overlay` (crea `/host/root/{lower,upper,work}` y monta un overlay en `/persist`, con un adaptador que normaliza `ENOENT`/`EEXIST` y trata el listado de xattrs no soportado como vacío), `mkdir`/`rmdir`/`mknod`/`unlink`, `symlink`/`link`/`rename` (delegado al driver), `readlink`, `chmod`/`chown`/`set_times`, metadatos `stat_path`/`access_path` (`Metadata` con uid/gid/nlink/atime/mtime/ctime), comprobación de `MountFlags::RDONLY` en las mutaciones de ruta nuevas y `open_file` para `fd` (con `O_CREAT` sobre `ENOENT`) |
| `virtio_blk` | driver legacy virtio-blk 0.9 sobre I/O BAR (`1AF4:1001`): scan del bus 0, cola split en un `DmaBuffer` contiguo de 4 páginas, `read_sectors`/`write_sectors` síncronos por polling, self-test de sector 0, API global idempotente, `VirtioBlockDevice` (adaptador a `kernel_fs::block::BlockDevice`) y `register_block_devices`, que publica `vda` y `vdaN` desde MBR/GPT en devfs |
| `virtio_9p` | driver legacy virtio-9p 0.9 sobre I/O BAR (`1AF4:1009`): una cola split de 7 páginas DMA, dos descriptores (request/response), polling, lectura del mount tag y `NinePChannel` para el cliente 9P2000.L de `kernel-fs`; monta el share en `/host` |
| `virtio_rng` | driver legacy virtio-rng 0.9 sobre I/O BAR (`1AF4:1005`): scan del bus 0, cola split en un `DmaBuffer` de 2 páginas, peticiones de hasta 256 bytes por polling y `fill_random` preferente para `getrandom` con fallback al PRNG |
| `virtio_net` | driver legacy virtio-net 0.9 sobre I/O BAR (`1AF4:1000`): colas RX/TX en `DmaBuffer` de 4 páginas, cabecera virtio-net de 10 bytes, MAC desde device config, MTU 1500 y `NetDevice` por polling |
| `net` | pila IPv4 global sobre virtio-net: configuración fija de QEMU user-mode (`10.0.2.15/24`, gw `10.0.2.2`, DNS `10.0.2.3`), `NetStack`, `UdpSocket`/`TcpSocket`/`NetSocket`, `poll` y wake; `net/tcp_socket.rs` implementa el `connect` TCP acotado y el contrato de descriptor |
| `console` | consola serie COM1 en bare metal/UEFI; `KernelConsole` escribe primero la serie y después intenta el espejo de `gfx::fbcon` sin bloquear |
| `gfx` | integración local con `kernel-gfx`: `fbcon` monta un `TextGrid` sobre el tercio superior del framebuffer GOP y espeja la salida de consola; el servicio se re-exporta como `gfx_api` |
| `panic` | `#[panic_handler]` solo en `target_os = "none"`; salida serie primero y espejo fbcon best-effort |
| `src/bin/uefi.rs` | stub UEFI: lee el initramfs embebido del KBI (`.kavrion`) o el fichero `EFI\BOOT\initramfs.cpio`, construye `BootInfo` y hace el handoff tras ExitBootServices |

## Dependencias

`kernel-abi`, `kernel-boot`, `kernel-core`, `kernel-fs`, `kernel-net`,
`kernel-drivers`, `kernel-gfx`, `kernel-libs` (cpio/ELF en userland y PE en el
stub) y `libs/free-list-alloc` (heap del stub). Es el único crate que compone
servicios. El alias del crate de red es `kernel::net_api`; `kernel::net` es el
módulo local que integra la pila global y los sockets. El alias del crate de
gráficos es `kernel::gfx_api`; `kernel::gfx` es el módulo local que conecta
`kernel-gfx` con el framebuffer de arranque. Dependencia opcional
`uefi = "=0.42.0"` **solo** para el stub, vendorizada.

## Estado

**F0 completo; F1 funcionalmente cerrado; F2 y F2.1 cerrados; F3.1-a/b/c,
F3.2 (red virtual), F3.2-a/b (sincronización, búsqueda e instalación HTTP de
`xpm`), F3.3-a/b/c y F3.4 (xpm local y `/persist`) cerrados. F4.1 en curso:
`/dev/dri/card0` con backend DRM de memoria, ioctl dumb-scanout y mmap
`MAP_SHARED` de frames ya funciona en QEMU; virtio-gpu queda como siguiente
backend detrás del mismo nodo.** El camino local
de `xpm` quedó cerrado: el binario 0.1.1 (8.5 MiB, `ET_DYN` PIE) carga en la
ventana alta de main, `fsync`/`fdatasync` y `futimens` funcionan, `getrandom`
acepta los flags estándar y el overlay persistente `/persist` sobrevive a un
reinicio; los smokes `xpm` local, `xpm-net` y `persist` están en verde. La
sincronización y búsqueda HTTP de la base de datos también funciona (`xpm -Sy` descarga
`xaudit.db` y `xpm -Ss` lista `xaudit/xaudit-hello 1.0.0-1` contra un mirror
local en QEMU user-net), pero la descarga/instalación de paquetes por HTTP,
TLS/GPG y `xpm-aur` siguen pendientes. El servidor TCP pasivo ya expone
`listen`/`accept`/`accept4` sobre `kernel-net`; el siguiente bloque es ext4 RW,
virtio-fs y el resto de la deuda de red (DHCP). El stub compila como PE32+ y
arranca en OVMF.
F3.1 cerró metadatos, enlaces, `dirfd`, xattrs, `flock`, `mknod`/FIFOs y
overlay escribible; F3.2 cerró virtio-net, la pila IPv4/ARP/ICMP/UDP con TCP
cliente y los sockets `AF_INET` con smokes `net`, `tcp` y `tcp-server`; después se añadieron
eventfd/eventfd2, `getsockopt` mínimo y `sendto`/`recvfrom` sobre TCP para
reqwest/tokio, y F3.2-a/b cerró la sincronización, búsqueda e instalación HTTP de `xpm` con el
smoke `xpm-net`; F3.3-a cerró los nodos de bloque, F3.3-b el 9p RO y F3.3-c el
9p RW. Serial:

```text
kernel-uefi: start
initrd: embedded none
initrd: file size=21504
kernel-uefi: boot services exited
kernel-uefi: handoff
kernel: boot ok
kernel: arch ok
kernel: syscall ok
kernel: framebuffer 1280x800 stride=5120 format=2
kernel: fbcon ok width=1280 height=800 cols=160 rows=16
kernel: memory free_mib=1993 frames=510394
kernel: initrd len=21504
kernel: paging root=0x0000000000100000 pages=48 user=1
kernel: acpi fadt ok
kernel: acpi madt cpus=2 entries=9
kernel: acpi mcfg entries=1
kernel: apic ok
kernel: timer ok
kernel: overlay ok
kernel: vfs ok
kernel: paging activating
kernel: paging active
kernel: timer post-cr3
kernel: kma loaded name=kma-demo relocs=3
kernel: kma init=0x4b4d41
kernel: kma exit=ok
kernel: kma unload ok
kernel: virtio-blk none
kernel: ext4 none
kernel: virtio-rng none
kernel: virtio-net none
kernel: net none
kernel: 9p none
kernel: persist overlay none
kernel: processes ok
kernel: entering userland
kernel>
```

`kernel_main` valida el `BootInfo`, carga GDT/TSS/IDT, programa la entrada de
syscalls, dibuja el framebuffer, inicializa el frame allocator, construye page
tables con permisos por sección PE (`.text` RX, `.data/.bss` RW),
stack/framebuffer RW, direct map, parsea FADT/MADT/MCFG, activa CR3, inicializa
el LAPIC/timer, monta el tmpfs raíz, inicializa virtio-blk, registra `vda` y
`vdaN` en `/dev` y, si hay imagen ext4, la monta read-only en `/mnt`, inicializa
virtio-rng, prueba virtio-net, publica la pila de red si hay NIC, monta el share
9p en `/host` y el overlay persistente en `/persist` si existe, crea PID 1 en la
tabla de procesos con una pila de kernel de 64 KiB en el heap y entra en ring 3
a una shell interactiva. Antes de la primera sonda de driver, `kma` carga el
módulo de demostración KMA-M0 y lo descarga.
La aceptación F1
(busybox/ash, señales, scheduler preemptivo, VFS/fds y virtio legacy) está
cubierta por los smokes de `kernel-tests`; F2 cubre terminal, metadatos,
`poll`/`ppoll`, la familia `epoll` básica, la región alta de usuario de 256 MiB
(`USER_HIGH_SIZE`, `0x10_0000_0000`), `mmap`/`munmap`/`mprotect` con VMAs,
validación por PTE y
`SIGSEGV` en page faults de ring 3, page cache, `CpioFs`, `mmap` file-backed,
carga `PT_INTERP`/`ET_DYN` con auxv y pila alta (incluidos `ET_DYN` grandes en
la ventana alta de main), `ld.so`/`hello-dyn`, bash y coreutils dinámicos,
`/proc` dinámico y PTY/`/dev/pts` básicos. F2.1 cierra la
page cache compartida con pins por PTE, el ciclo fork/exec/exit/mprotect de las
hojas `SHARED` y el job control completo de PTY: stop/reanudación con
`SIGSTOP`/`SIGCONT`, `wait4(WUNTRACED|WCONTINUED)`, terminal de control por
sesión (`/dev/tty`), termios2 y `SIGWINCH`. Bash interactivo cubre Ctrl-Z,
`jobs`, `bg`, `fg`, Ctrl-C y `SIGWINCH` en el smoke `ptyjob`. F3 monta ext4
read-only en `/mnt` y una demo overlay en `/overlay`. F3.1-a cerró la superficie
local de metadatos y enlaces que necesita `xpm`: `stat`/`statx` reportan
uid/gid/nlink y timestamps del inodo, y tmpfs soporta `mkdir`/`rmdir`, symlinks
con `readlink`, hard links con `nlink`, `rename` vía `take_child`/`put_child`,
`chmod`/`chown` y `utimensat`. F3.1-b añadió `dirfd` real en las variantes `*at`,
xattrs `user.*` en tmpfs (syscalls 188-199, 64 KiB por inodo) y `flock`
advisory (`SH`/`EX`/`UN`/`NB`, owner por open-file-description y bloqueo con
`Pending::Flock`); el overlay ganó symlinks y copy-up de metadatos
(`chmod`/`chown`/`utimensat`, con modo, owner y `atime`/`mtime` del lower).
F3.1-c cerró `mknod`/`mknodat` (133/259) y los FIFOs con nombre: tmpfs crea
ficheros regulares vacíos y FIFOs y rechaza char/block/socket con
`EOPNOTSUPP`; el VFS aplica el guard `RDONLY` y `fd/fifo.rs` comparte un `Pipe`
por inodo con `O_RDONLY`/`O_WRONLY` y `O_NONBLOCK` (`O_RDWR` `EINVAL`). El
overlay soporta hard links con copy-up, rename de ficheros con whiteouts y
xattrs; el rename de directorios sigue devolviendo `EXDEV`. F3.2 cerró la red:
virtio-net legacy, `NetStack` con ARP/IPv4/ICMP echo/UDP/TCP cliente, la pila
global con configuración fija de QEMU user-mode y los sockets 41-53 sobre
`FdObject::Socket`, con smokes `net` y `tcp`. F3.3-a cerró los nodos de bloque:
`kernel-fs::devfs` mantiene un registro global (`register_block_device`,
`unregister_block_device`, `block_device`, `block_device_names` y
`reset_block_devices`), publica nodos `S_IFBLK | 0o660` en `/dev` con lectura
alineada a 512 bytes y `EROFS` en escritura/truncado, y `virtio_blk` registra
`vda` y `vdaN` desde MBR/GPT con el log `kernel: block devices ...`; el
auto-mount de `/mnt` sigue y `mount -t ext4 /dev/vda1 /dir` resuelve la fuente
por nombre. F3.3-b cerró el 9P2000.L de solo lectura y F3.3-c lo amplió a
read-write: el cliente de `kernel-fs` (dividido en `ninep.rs`,
`ninep/proto.rs`, `ninep/inode.rs` y `ninep/tests.rs`) añade `Tlcreate`,
`Tsymlink`, `Tmknod`, `Treadlink`, `Tsetattr`, `Tfsync`, `Tlink`, `Tmkdir`,
`Trenameat`, `Tunlinkat` y `Twrite` (troceado a `msize - 23`); `NinePInode`
implementa create, mkdir, mknod (solo REG/FIFO), unlink, rmdir, symlink,
hard_link, rename, write, truncate, set_mode, set_owner y set_times, con
`Trenameat` y `EXDEV` por `fs_id`. `vfs::mount_9p` monta `/host` con
`MountFlags::empty` y registra `kernel: 9p mounted rw tag=<tag>`; `open_file`
acepta `O_CREAT` cuando el walk devuelve `ENOENT`, `rename` delega en el driver
y `link` usa `filesystem_id`. El smoke `9p` añade una fase RW real y verifica el
share en el host tras QEMU. Sobre `/host`, `mount_persistent_overlay` crea
`/host/root/{lower,upper,work}` (ignora `EEXIST`) y monta un overlay en
`/persist`; un adaptador normaliza `Abi(ENOENT)`/`Abi(EEXIST)` y trata el
listado de xattrs no soportado como vacío. El smoke `persist` arranca QEMU dos
veces y verifica `root/upper/file.txt` en el host y su lectura tras el reinicio.
El camino local de `xpm` queda cerrado con el main `ET_DYN` alto, `fsync`,
`futimens`, `getrandom` y el lock de colocación/inserción de VMAs; el smoke
`xpm` instala un paquete pequeño en `/tmp/xpmsmoke/root` y valida versión,
salida de instalación, symlink y payload. La base de datos HTTP de `xpm`
(F3.2-a/b) también funciona: `xpm -Sy` descarga `xaudit.db` de un mirror local, `-Ss` busca y `-S` instala el paquete con su DB local
`xpm -Ss` lista `xaudit/xaudit-hello 1.0.0-1`; el smoke `xpm-net` lo cubre. La
descarga/instalación de paquetes `.xp` por HTTP no está cerrada (falla después
de la extracción) y TLS/GPG y `xpm-aur` siguen pendientes. Quedan ext4 RW con
journal y virtio-fs; en 9p no hay xattrs nativos,
`mknod` solo crea REG/FIFO, cada operación usa un fid temporal, `UTIME_NOW` fija
la época (limitación del VFS), `fsync`/`fdatasync` validan el fd y devuelven 0
sin enviar `Tfsync` al servidor, y los wrappers creados antes de un rename
quedan obsoletos. En la superficie local siguen `O_RDWR` de FIFO, `mknod` de
char/block/socket, el rename de directorios overlay, la unificación de alias
lower no copiados, el `dirfd` con ruta obsoleta tras rename de directorio, los
locks POSIX de `fcntl` y `faccessat2`/`openat2`/`fchmodat2`.

La entrada nativa `syscall` con retorno por `iretq` está activa (`EFER.SCE`,
`STAR`, `LSTAR`, `FMASK` y área GS) y `int 0x80` se mantiene como puente de
compatibilidad; ambas llaman al mismo dispatcher y
comparten el frame canónico `InterruptFrame` de 22 palabras. Implementadas: `read`
(0, consola, fichero o pipe; un pipe vacío con writers bloquea con
`Pending::PipeRead`), `write` (1, consola, fichero o pipe; un pipe lleno bloquea
con `Pending::PipeWrite`, y sin readers devuelve `-EPIPE` y encola `SIGPIPE`),
`pipe`/`pipe2` (22/293, buffer de 4 KiB y extremos read/write en los dos fds
libres más bajos), `readv`/`writev` (19/20, `struct iovec` Linux de 16 bytes,
hasta 1024 entradas, consola o VFS; sobre pipes no bloquean), `ioctl` (16,
consola, `/dev/tty` y PTY: termios y termios2, winsize, `TIOCGPGRP`/
`TIOCSPGRP`, `TIOCSCTTY`/`TIOCNOTTY` y `SIGWINCH`),
`fcntl` (72, flags, `F_DUPFD*` y `O_NONBLOCK` de pipes y eventfd), `flock` (73,
`LOCK_SH`/`LOCK_EX`/`LOCK_UN` con `LOCK_NB`, owner por open-file-description y
bloqueo con `Pending::Flock`), `dup`/`dup2`/`dup3`
(32/33/292), `eventfd`/`eventfd2` (284/290, contador de 8 bytes con
`EFD_SEMAPHORE`/`EFD_NONBLOCK`/`EFD_CLOEXEC`, `Pending::EventfdRead` y
readiness en `poll`/`epoll`), `poll`/`ppoll` (7/271) y
`epoll_create1`/`epoll_ctl`/`epoll_wait`/`epoll_pwait` (291/233/232/281) con
readiness de consola, ficheros, pipes, PTY, eventfd y sockets, bloqueo con
`Pending::Poll`/`Pending::Epoll`, deadline por tick y `-EINTR` por señal,
`open`/`openat` (`AT_FDCWD` o un `dirfd` de directorio real, con rutas
absolutas o relativas al cwd), `close` (incluye 0..=2),
`unlink`/`unlinkat` (87/263, VFS; `AT_REMOVEDIR` usa `rmdir`), `mkdir`/`mkdirat`/`rmdir`
(83/258/84, `mkdir("/")` devuelve `-EEXIST`), `mknod`/`mknodat` (133/259,
ficheros regulares y FIFOs), `readlink`/`readlinkat` (89/267),
`symlink`/`symlinkat` (88/266), `link`/`linkat` (86/265), `rename`/`renameat`
(82/264), `chmod`/`fchmod`/`fchmodat` (90/91/268), `chown`/`lchown`/`fchown`/
`fchownat` (92/94/93/260), `utimensat` (280, incluida la forma `futimens`
`utimensat(fd, NULL, times, 0)`) y las doce syscalls de xattrs
(188-199, tmpfs `user.*` y overlay con copy-up); las variantes `*at` resuelven
una ruta relativa contra el `dirfd` abierto (una ruta absoluta lo ignora), con
`-EBADF` si el descriptor está cerrado y `-ENOTDIR` si no es un directorio. `lseek`,
`getdents`/`getdents64` (78/217), `statx` (332), `fork` (57), `vfork` (58) y el subconjunto de `clone` (56) que se
comporta como fork, `wait4` (61), `execve` (59), `exit`/`exit_group` (zombie y
cambio de tarea), `getpid`/`gettid` (PID actual), `getppid` (PPID actual),
`getuid`/`geteuid`/`getgid`/`getegid` (0), `uname` (63), `prctl` (157, solo
`PR_SET_NAME`/`PR_SET_DUMPABLE`/`PR_SET_NO_NEW_PRIVS`), `arch_prctl` (158, FS
base), `set_tid_address` (218), `set_robust_list`/`get_robust_list` (273/274),
`futex` (202, `WAIT`/`WAKE` y bitsets privados), `getrandom` (318, acepta
`GRND_NONBLOCK`/`GRND_RANDOM`/`GRND_INSECURE`),
`brk` (12), `mmap` (9, anónimo y file-backed con `MAP_PRIVATE` o `MAP_SHARED`
RO), `munmap` (11) y `mprotect` (10) reales en la región alta,
`stat`/`lstat`/`fstat`/`newfstatat` y `access`/`faccessat`
(metadatos VFS, rutas relativas al cwd), `getcwd` (79), `chdir` (80),
`umask` (95), `rt_sigaction` (13, acciones por proceso para señales 1..=64),
`rt_sigprocmask` (14), `rt_sigpending` (127), `rt_sigsuspend` (130, bloquea el
proceso hasta una señal entregable), `rt_sigreturn` (15), `kill` (62) y
`tgkill` (234) con pending por proceso y entrega real,
`getpgid`/`getpgrp`/`setpgid`/`setsid`/`getsid` (121/111/109/112/124, con
`pgid`/`sid` por proceso y grupos reales),
`clock_gettime`/`clock_getres`/`gettimeofday`/`time` (relojes nominales),
`nanosleep`/`clock_nanosleep` (validan y devuelven 0 sin dormir),
`sendfile` (40, descriptor a descriptor, 1 MiB por llamada),
`fsync`/`fdatasync` (74/75, validan el fd y devuelven 0 porque el VFS escribe
de forma síncrona),
`socket`/`connect`/`accept`/`accept4`/`sendto`/`recvfrom`/`sendmsg`/`recvmsg`/
`shutdown`/`bind`/`listen`/`getsockname`/`getpeername`/`socketpair` (41-53 y
288, `AF_INET` `SOCK_DGRAM`/`SOCK_STREAM`; `SOCK_CLOEXEC`/`SOCK_NONBLOCK` e
`IPPROTO_TCP`/`IPPROTO_UDP` en `socket`; `sendto`/`recvfrom` sobre TCP con
dirección nula usan el stream; `listen`/`accept`/`accept4` pasivos sobre
`kernel-net`; `sendmsg`/`recvmsg`/`socketpair` devuelven `EOPNOTSUPP`),
`getsockopt` (55, `SOL_SOCKET`: `SO_ERROR`, `SO_TYPE`, `SO_DOMAIN` y
`SO_PROTOCOL`),
`mount`/`umount2` (165/166, `proc`/`tmpfs`/`devtmpfs`/`sysfs`) y
`sched_yield` (carga un quantum de `vruntime` y el hook de salida planifica);
el resto devuelve `-ENOSYS` y registra
`kernel: enosys <nr>` una sola vez por número (bitset estático de 512 números;
los `nr >= 512` se registran sin deduplicar). Es un diagnóstico permanente: no
cambia el valor de retorno.

### Syscalls

| Syscall | nr | Comportamiento |
|---|---|---|
| `read` | 0 | lee del objeto del fd: consola si tiene `read`, fichero VFS con su offset, extremo de lectura de pipe, eventfd (8 bytes LE) o socket; en un pipe vacío con writers bloquea con `Pending::PipeRead`, con `O_NONBLOCK` devuelve `-EAGAIN` y sin writers devuelve 0 (EOF); un eventfd con contador cero bloquea con `Pending::EventfdRead` o devuelve `-EAGAIN` con `EFD_NONBLOCK`; un socket sin datos bloquea con `Pending::NetRead` (TCP devuelve 0 tras FIN/RST); `-EBADF` si el fd está cerrado o no es legible |
| `write` | 1 | escribe en el objeto del fd: consola si tiene `write`, fichero VFS con su offset, extremo de escritura de pipe, eventfd (suma 8 bytes LE) o socket; un pipe lleno bloquea con `Pending::PipeWrite` o devuelve `-EAGAIN` con `O_NONBLOCK`; sin readers devuelve `-EPIPE` y encola `SIGPIPE`; un eventfd que desborda `u64::MAX - 1` devuelve `-EAGAIN`; en TCP acepta como mucho un MSS y en UDP no bloquea; admite escritura parcial; `-EBADF` si está cerrado o no es escribible |
| `pipe`/`pipe2` | 22/293 | crea un pipe anónimo de 4 KiB (`VecDeque`), instala el extremo de lectura y luego el de escritura en los dos fds libres más bajos; `pipe2` solo acepta `O_CLOEXEC` (0o2000000) y `O_NONBLOCK` (0o4000), otro flag `-EINVAL`; valida el buffer de dos `i32` LE (`-EFAULT`) antes de instalar; devuelve 0. `dup`/`fork` comparten los `Arc` de cada extremo y los contadores bajan al cerrar el último |
| `dup` | 32 | duplica `old` en el menor fd libre; comparte objeto y offset (o extremo de pipe); `-EBADF`/`-EMFILE` |
| `dup2` | 33 | redirige `new` a `old`, cierra el destino; `old == new` es no-op; `-EBADF` |
| `dup3` | 292 | como `dup2`; solo acepta `O_CLOEXEC`, `old == new` `-EINVAL`, resto de flags `-EINVAL` |
| `eventfd`/`eventfd2` | 284/290 | crea un contador de 64 bits compartido por `dup`/`fork`; `eventfd2` acepta `EFD_SEMAPHORE` (1), `EFD_NONBLOCK` (0o4000) y `EFD_CLOEXEC` (0o2000000), otro bit `-EINVAL`; `read`/`write` usan exactamente 8 bytes LE (buffers menores `-EINVAL`, mayores solo transfieren 8); una lectura normal drena el contador y `EFD_SEMAPHORE` consume 1; contador cero bloquea con `Pending::EventfdRead` o `-EAGAIN` con `EFD_NONBLOCK`; un write que supere `u64::MAX - 1` da `-EAGAIN`; `poll`/`epoll` informan `POLLIN` con contador no cero y `POLLOUT` mientras no esté lleno |
| `ioctl` | 16 | consola, nodos devtmpfs `console`/`tty` y PTY: `TIOCGWINSZ`/`TIOCSWINSZ` (winsize real; un cambio emite `SIGWINCH` al pgrp de primer plano), `TCGETS`/`TCSETS`/`TCSETSW`/`TCSETSF` de 60 bytes, `TCGETS2`/`TCSETS2`/`TCSETSW2`/`TCSETSF2` de 44 bytes, `TIOCGPGRP`/`TIOCSPGRP` (`i32`; en PTY se valida que el pgrp pertenezca a la sesión), `TIOCSCTTY`/`TIOCNOTTY` (terminal de control por sesión), `TIOCGPTN`/`TIOCSPTLCK` en el maestro y `TIOCNOTTY` no-op en consola; fichero normal `-ENOTTY`; fd cerrado `-EBADF`; puntero inválido `-EFAULT` |
| `readv` | 19 | iovec Linux de 16 bytes, máximo 1024; comprueba que el fd sea legible y usa `fd_read`; valida todos los buffers antes de transferir; corta en lectura corta; `-EINVAL`/`-EFAULT`/`-EBADF` |
| `writev` | 20 | iovec Linux de 16 bytes, máximo 1024; comprueba que el fd sea escribible y usa `fd_write`; valida todos los buffers antes de transferir; corta en escritura corta; `-EINVAL`/`-EFAULT`/`-EBADF` |
| `open` | 2 | `openat(AT_FDCWD, ...)` |
| `close` | 3 | cierra cualquier fd abierto, incluidos 0..=2; un fd ya cerrado o fuera de `0..FD_MAX` da `-EBADF` |
| `unlink` | 87 | resuelve la ruta contra el cwd y llama a `vfs::unlink`; ext4 devuelve `-EROFS`; en overlay crea el whiteout si la entrada solo existe en lower |
| `unlinkat` | 263 | `AT_FDCWD` o un `dirfd` de directorio real; una ruta absoluta ignora el descriptor; `AT_REMOVEDIR` (0x200) llama a `rmdir`, el resto a `unlink`; flags desconocidos `-EINVAL`; fd cerrado `-EBADF`, descriptor no directorio `-ENOTDIR`; `-EFAULT`/`-ENOENT`/`-ENOTEMPTY` |
| `mkdir`/`mkdirat` | 83/258 | crea un directorio con `mode & 0o7777` (sin aplicar `umask`); resuelve `AT_FDCWD` o un `dirfd` de directorio real (una ruta absoluta ignora el descriptor); un montaje `RDONLY` devuelve `-EROFS`; ruta existente `-EEXIST`, padre inexistente `-ENOENT`, padre no directorio `-ENOTDIR`; `mkdir("/")` devuelve `-EEXIST` para que `mkdir -p /` de busybox funcione |
| `mknod`/`mknodat` | 133/259 | crea un inodo con `mode & 0o7777` y el tipo de `mode`: `S_IFREG` produce un fichero regular vacío y `S_IFIFO` una FIFO con nombre; `S_IFCHR`/`S_IFBLK`/`S_IFSOCK` devuelven `-EOPNOTSUPP` y un tipo desconocido `-EINVAL`; `dev` se propaga al driver pero tmpfs lo ignora; solo tmpfs lo implementa (overlay `-ENOSYS`, ext4 `-EROFS` por `RDONLY`); el padre debe existir y estar en un montaje escribible (`-EROFS`), ruta existente `-EEXIST`, padre no directorio `-ENOTDIR`; `mknodat` acepta `AT_FDCWD` o un `dirfd` real (una ruta absoluta lo ignora, `-EBADF`/`-ENOTDIR`) |
| `rmdir` | 84 | elimina un directorio vacío vía `vfs::rmdir`; directorio no vacío `-ENOTEMPTY`, fichero `-ENOTDIR`; en ext4 devuelve `-EROFS`; `/` `-EINVAL`; no pasa por el guard `RDONLY` del VFS |
| `readlink`/`readlinkat` | 89/267 | lee el payload del inodo symlink sin NUL y devuelve los bytes copiados (mínimo entre payload y `buf`); `bufsize == 0` `-EINVAL`; inodo no symlink `-EINVAL`; `AT_FDCWD` o `dirfd` de directorio real; una ruta absoluta ignora el descriptor; fd cerrado `-EBADF`, no directorio `-ENOTDIR` |
| `symlink`/`symlinkat` | 88/266 | crea un symlink con el target copiado tal cual; target vacío, con NUL o mayor que `MAX_PATH_LEN` `-EINVAL`; nombre existente `-EEXIST`; tmpfs y overlay lo implementan (overlay escribe en upper y retira el whiteout); ext4 `-EROFS`; un montaje `RDONLY` se corta en el VFS con `-EROFS`; `symlinkat` acepta `dirfd` real |
| `link`/`linkat` | 86/265 | crea un hard link a un inodo existente; directorios `-EPERM`; tmpfs incrementa `nlink` y revierte la entrada si falla; `AT_SYMLINK_FOLLOW` se acepta pero no se sigue ningún symlink; otro flag `-EINVAL`; `linkat` acepta `dirfd` reales en ambos lados; tmpfs y overlay (el overlay materializa el target con copy-up; los alias lower que nunca se copiaron no se unifican); ext4 `-EROFS`; cruce de filesystems `-EXDEV` cuando ambos `cache_id` están disponibles |
| `rename`/`renameat` | 82/264 | rename con `take_child`/`put_child`: mismo path o dos enlaces al mismo inodo son no-op, el destino no directorio se `unlink`a y el directorio vacío se `rmdir`a; el origen se restaura si falla la inserción; `renameat` acepta `dirfd` reales; sin ciclos ni validación completa de tipos; tmpfs y overlay de ficheros (el overlay hace copy-up del origen lower-only y deja whiteout del nombre anterior); el rename de directorios en overlay devuelve `-EXDEV`; cruce de filesystems `-EXDEV` cuando ambos `cache_id` están disponibles |
| `chmod`/`fchmod`/`fchmodat` | 90/91/268 | cambia los bits `mode & 0o7777` conservando el tipo; sin comprobación de permisos; ruta en montaje `RDONLY` `-EROFS`; `fchmodat` acepta `dirfd` real y una ruta absoluta ignora el descriptor; overlay hace copy-up del fichero, symlink o directorio; `fchmod` opera sobre el inodo del fd y no pasa por el guard de montaje |
| `chown`/`lchown`/`fchown`/`fchownat` | 92/94/93/260 | fija uid/gid; `-1` (`u32::MAX`) deja el campo intacto; `lchown` se comporta como `chown` porque no se siguen symlinks; `fchownat` acepta `AT_SYMLINK_NOFOLLOW` y `dirfd` real; overlay hace copy-up con los mismos metadatos; sin comprobación de privilegios; ruta en montaje `RDONLY` `-EROFS`, `fchown` va directo al inodo |
| `utimensat` | 280 | fija `atime`/`mtime` desde dos `Timespec`; `UTIME_OMIT` deja el campo y `times == NULL` guarda `{0,0}`; en la forma de ruta `UTIME_NOW` también se guarda como `{0,0}` en esta fase, mientras que `utimensat(fd, NULL, times, 0)` (`futimens`) aplica los tiempos explícitos al inodo abierto; los tiempos explícitos se copian sin validar `tv_nsec`; solo `AT_SYMLINK_NOFOLLOW`; en la forma de ruta, `dirfd` real y ruta absoluta ignora el descriptor; overlay hace copy-up preservando el campo omitido; ruta en montaje `RDONLY` `-EROFS`; sin `AT_EMPTY_PATH` |
| `setxattr`…`fremovexattr` | 188-199 | xattrs de inodo; `l*` equivalen a las variantes de ruta porque el path walk no sigue el symlink final y `f*` usan el inodo del fd; nombres vacíos `-EINVAL` y mayores que `xattr::NAME_MAX` (255) `-ERANGE`; valor o lista por encima de 64 KiB `-E2BIG`; `XATTR_CREATE`/`XATTR_REPLACE` (ambos o desconocidos `-EINVAL`); `size == 0` consulta la longitud, buffer corto `-ERANGE` y puntero inválido `-EFAULT`; atributo ausente `-ENODATA`; tmpfs (`user.*`, presupuesto de 64 KiB por inodo) y overlay (get/list del backing efectivo; set/remove con copy-up y copia de los xattrs lower en ficheros y symlinks); ext4/cpio/devfs/procfs/sysfs `-EOPNOTSUPP`; `set*`/`remove*` de ruta en montaje `RDONLY` `-EROFS` |
| `stat`/`lstat` | 4/6 | resuelve contra el cwd, escribe `struct stat`; el VFS no sigue symlinks, así que ambos reportan el inodo del enlace; ruta vacía `-EINVAL`, inexistente `-ENOENT`, buffer inválido `-EFAULT` |
| `fstat` | 5 | consola/PTY: caracter ficticio `S_IFCHR\|0o620` (ino `fd+1` o número de par, tamaño 0, metadata por defecto); pipe/epoll y FIFO abierta: FIFO `S_IFIFO\|0o600` (tamaño 0); fichero: inodo del descriptor con uid/gid/nlink/timestamps reales en tmpfs y overlay; fd cerrado `-EBADF` |
| `access` | 21 | `stat` de existencia contra el cwd; sin permisos reales (`mode` se ignora) |
| `newfstatat` | 262 | `AT_FDCWD` resuelve contra el cwd; un `dirfd` de directorio real resuelve la ruta relativa contra su ruta absoluta y una ruta absoluta ignora el descriptor; path vacío + `AT_EMPTY_PATH` -> `fstat(dirfd)`; fd cerrado `-EBADF`, no directorio `-ENOTDIR`; `AT_SYMLINK_NOFOLLOW` se ignora |
| `statx` | 332 | misma resolución que `newfstatat`; escribe 256 bytes con `stx_mask = STATX_BASIC_STATS` (0x7ff), `stx_blksize = 4096`, `stx_nlink`/`stx_uid`/`stx_gid`/timestamps desde el inodo (tmpfs y overlay reales; cpio/ext4/devfs/procfs conservan los defaults 0/0/1/cero), modo/ino/tamaño/bloques reales, device 0 y `stx_mnt_id = 0`; `AT_SYMLINK_NOFOLLOW` y `mask` se ignoran; buffer inválido `-EFAULT` |
| `faccessat` | 269 | como `newfstatat` sin buffer de salida, con `dirfd` real; sin flags, path vacío `-ENOENT` |
| `getcwd` | 79 | copia el cwd absoluto + NUL; `size < len+1` `-ERANGE`, buffer inválido `-EFAULT`; devuelve el puntero |
| `chdir` | 80 | resuelve contra el cwd, exige un directorio en el VFS y lo guarda; `-ENOTDIR`, `-ENOENT`, `-EFAULT`, `-ENAMETOOLONG` |
| `fchdir` | 81 | `-ENOSYS` todavía |
| `lseek` | 8 | `SET`/`CUR`/`END`; fichero VFS; consola y pipes `-ESPIPE`; posición negativa `-EINVAL` |
| `sendfile` | 40 | `in_fd` y `out_fd` deben estar abiertos; copia en trozos de 4 KiB con `fd_read`/`fd_write`, `count` limitado a 1 MiB; `offset` no nulo lee en esa posición, restaura el cursor y actualiza `*offset`; `-EBADF`/`-EFAULT`/`-EINVAL` |
| `fsync`/`fdatasync` | 74/75 | validan el descriptor con `fd_inode`; un fichero devuelve 0, un fd cerrado `-EBADF` y un descriptor sin inodo (consola, pipe, PTY o socket) `-EINVAL`; no hay flush explícito porque el VFS escribe de forma síncrona y no se envía `Tfsync` al 9p |
| `socket` | 41 | `AF_INET` (2); `SOCK_DGRAM` (2) instala un `UdpSocket` y `SOCK_STREAM` (1) un `TcpSocket` en un `FdObject::Socket`; acepta `SOCK_CLOEXEC` (0o2000000) y `SOCK_NONBLOCK` (0o4000) en `type` (solo se registra CLOEXEC porque los sockets siguen bloqueando); `protocol` 0 o el `IPPROTO_TCP`/`IPPROTO_UDP` que corresponda, otro `-EPROTONOSUPPORT`; otra familia `-EAFNOSUPPORT`, otro tipo `-EINVAL`; devuelve el fd |
| `connect` | 42 | `sockaddr_in` de 16 bytes (`sin_family` host, `sin_port`/`sin_addr` red); UDP fija el peer y enlaza un puerto efímero si hace falta; TCP hace apertura activa y drena la pila hasta el handshake con un límite acotado, devolviendo `-EAGAIN`/`-ECONNREFUSED`; longitud corta `-EINVAL`, puntero nulo `-EFAULT`, familia no `AF_INET` `-EAFNOSUPPORT`, fd no socket `-ENOTSOCK` |
| `accept` | 43 | `accept4` con `flags = 0`; exige un listener TCP (`EINVAL` si el socket no llamó a `listen`), extrae una conexión establecida y devuelve el fd; sin conexión registra `Pending::NetAccept` y bloquea hasta el handshake; `sockaddr` nulo se acepta y, si no lo es, exige capacidad `>= 16`; UDP `-EOPNOTSUPP`, fd no socket `-ENOTSOCK` |
| `accept4` | 288 | como `accept`; solo acepta `SOCK_CLOEXEC` (0o2000000) y `SOCK_NONBLOCK` (0o4000), otro bit `-EINVAL`; CLOEXEC se registra en el nuevo fd y NONBLOCK queda guardado en el `TcpSocket` aceptado (las lecturas siguen bloqueando en esta fase) |
| `sendto` | 44 | UDP: `sockaddr` obligatorio, sin él `-ENOTCONN`; TCP: `sockaddr` nulo escribe en el stream conectado y uno no nulo `-EISCONN`; `flags != 0` (incluido `MSG_DONTWAIT`) `-EINVAL`; valida el buffer y envía, reintentando un ARP pendiente de forma acotada; devuelve los bytes enviados o `-EAGAIN` si el ARP no se resuelve |
| `recvfrom` | 45 | UDP: devuelve el origen en `sockaddr_in`; `sockaddr` nulo se acepta y uno con capacidad `< 16` `-EINVAL`; TCP: ignora `sockaddr`/`addrlen` y lee el stream conectado; `flags != 0` `-EINVAL`; valida el buffer antes de dormir; sin datos registra `Pending::NetRead` y el completion escribe datos y, en UDP, origen con `addrlen = 16` |
| `sendmsg` | 46 | `-EOPNOTSUPP`: vectores de socket todavía no soportados |
| `recvmsg` | 47 | `-EOPNOTSUPP`: vectores de socket todavía no soportados |
| `shutdown` | 48 | `how` 0 (`SHUT_RD`) es no-op; 1/2 (`SHUT_WR`/`SHUT_RDWR`) envían FIN en TCP y son no-op en UDP; `how > 2` `-EINVAL` |
| `bind` | 49 | solo `0.0.0.0` o `10.0.2.15`; otra IP `-EADDRNOTAVAIL`; puerto 0 reserva uno efímero; un socket ya enlazado `-EINVAL`; puerto ocupado `-EADDRINUSE` |
| `listen` | 50 | solo TCP; un socket enlazado convierte su reserva de `bind` en listener y uno sin `bind` reserva un puerto efímero; crea el listener pasivo de `kernel-net` con el backlog recortado a `TCP_MAX_BACKLOG` (0/negativo -> 1), repite `listen` como no-op, un socket conectado `-EINVAL`, UDP `-EOPNOTSUPP`, puerto ocupado `-EADDRINUSE` |
| `getsockname` | 51 | escribe `sockaddr_in` local y `addrlen = 16`; en un listener y en una conexión aceptada informa el puerto de escucha; sin puerto devuelve `0.0.0.0:0`; `sockaddr` nulo, `addrlen_ptr` nulo o buffer inválido `-EFAULT`; capacidad `< 16` `-EINVAL` |
| `getpeername` | 52 | escribe el peer fijado por `connect` o el origen de una conexión aceptada; sin peer `-ENOTCONN`; mismos errores de buffer que `getsockname` |
| `getsockopt` | 55 | solo `SOL_SOCKET`: `SO_ERROR` (0), `SO_TYPE` (`SOCK_DGRAM`/`SOCK_STREAM`), `SO_DOMAIN` (`AF_INET`) y `SO_PROTOCOL` (`IPPROTO_UDP`/`IPPROTO_TCP`); escribe un `i32` de 4 bytes y fija `optlen = 4`; nivel/opción desconocidos `-ENOPROTOOPT`, `optlen` corto o inválido `-EINVAL`/`-EFAULT`, fd no socket `-ENOTSOCK` |
| `socketpair` | 53 | `-EOPNOTSUPP`: pares de sockets todavía no soportados |
| `mount` | 165 | `source` nulo -> `""`, `target` absoluto y existente como directorio, `fstype` `proc` (fuerza `RDONLY`), `tmpfs`, `devtmpfs`, `sysfs` o `ext4`; en `ext4` la fuente es `/dev/vda1` o el nombre desnudo `vda1`, se resuelve en el registro de devfs y se monta siempre `RDONLY` (fuente vacía, con componentes extra o no registrada `-ENODEV`); otro `fstype` `-ENODEV`; mapea `MS_RDONLY`/`MS_NOSUID`/`MS_NODEV`/`MS_NOEXEC`; target ya montado `-EEXIST`; `data` ignorado |
| `umount2` | 166 | `vfs::umount(target)`; `/` `-EBUSY`, target sin montaje `-ENOENT`; flags ignorados |
| `mmap` | 9 | región alta de 256 MiB con tabla de 256 VMAs; anónimo exige `MAP_PRIVATE\|MAP_ANONYMOUS`; fichero admite `MAP_PRIVATE` RO/RX/RW con copia privada y `MAP_SHARED` RO; RO/RX de `CpioFs`/ext4 RO comparten páginas del page cache con pin por PTE; `MAP_SHARED` escribible `-EINVAL`; `MAP_FIXED` reemplaza el rango; `len == 0`/offset no alineado o fuera del fichero `-EINVAL`; sin hueco/frames `-ENOMEM` |
| `mprotect` | 10 | valida cobertura y PTEs, materializa `PROT_NONE` y rechaza W^X; un mapeo privado pinned que pasa a RW se privatiza (copia desde el page cache y suelta los pins); un `MAP_SHARED` que pasa a RW devuelve `-EINVAL`; el rango bajo sigue siendo no-op |
| `munmap` | 11 | desmapea la región alta, libera frames privados, suelta los pins de las VMAs retiradas y recorta/divide VMAs; el rango bajo sigue siendo no-op |
| `brk` | 12 | `0` devuelve el break actual; crece mapeando páginas zeroed; si no cabe devuelve el break actual sin error; decrecer solo baja el puntero |
| `getdents` | 78 | `struct linux_dirent` (cabecera 18 bytes, nombre NUL alineado a 8) desde el mismo offset que `getdents64` |
| `getdents64` | 217 | `linux_dirent64` desde el offset del fichero |
| `fcntl` | 72 | `F_GETFD`/`F_SETFD` modelan `FD_CLOEXEC`; `F_DUPFD`/`F_DUPFD_CLOEXEC` duplican desde `arg`; `F_GETFL`/`F_SETFL` consultan y fijan `O_NONBLOCK` en pipes, PTY y eventfd (consola/ficheros conservan el no-op); fd cerrado `-EBADF`; resto `-EINVAL`; los locks POSIX (`F_SETLK`/`F_SETLKW`/`F_GETLK`) siguen sin implementarse |
| `flock` | 73 | advisory lock por open-file-description: `LOCK_SH`/`LOCK_EX`/`LOCK_UN` con `LOCK_NB` opcional; la clave es `(fs_id, ino)` y el owner vive en el `FileObject`, así que `dup`/`fork` lo comparten y dos `open` separados compiten; un conflicto sin `LOCK_NB` duerme con `Pending::Flock` y se reintenta al liberar; `LOCK_UN` o el cierre del último duplicado libera; fd no fichero `-EINVAL`, inodo sin `cache_id` (overlay/dev/proc) `-EOPNOTSUPP`, conflicto con `LOCK_NB` `-EAGAIN`; la conversión `SH`/`EX` del mismo owner actualiza el modo |
| `poll` | 7 | `nfds <= 1024`; valida el array de `pollfd` (8 bytes) y consulta `fd_poll`: consola lista en la dirección permitida, ficheros en `POLLIN`/`POLLOUT`, pipes según datos/espacio/EOF/peer cerrado (`POLLIN`/`POLLOUT`/`POLLHUP`/`POLLERR`), eventfd con `POLLIN` si el contador no es cero y `POLLOUT` si no está lleno, fd cerrado `POLLNVAL`, fd negativo ignorado; `timeout` en ms redondeado a ticks (`0` sondeo, negativo infinito); si no hay nadie listo duerme con `Pending::Poll`; `-EINVAL`/`-EFAULT`/`-EINTR` |
| `ppoll` | 271 | como `poll` pero el timeout es `timespec` (nulo = infinito, `tv_nsec` fuera de rango `-EINVAL`); la máscara de señales se ignora y una señal entregable cancela con `-EINTR` |
| `epoll_create1` | 291 | crea un `FdObject::Epoll` compartido por `dup`/`fork`; solo acepta `EPOLL_CLOEXEC` (0o2000000), otro flag `-EINVAL`; devuelve el fd |
| `epoll_ctl` | 233 | `ADD`/`DEL`/`MOD` sobre una lista de intereses `(fd, events, data)`; evento `epoll_event` packed de 12 bytes; acepta eventfd igual que pipes/PTY; fd cerrado `-EBADF`, duplicado `-EEXIST`, ausente `-ENOENT`, operación inválida `-EINVAL` |
| `epoll_wait`/`epoll_pwait` | 232/281 | `maxevents` 1..=1024; recoge los intereses listos (incluido eventfd; los cerrados se descartan) y escribe `epoll_event` packed; si no hay ninguno duerme con `Pending::Epoll` y el timeout en ms (o `timespec` en `pwait`); `-EINVAL`/`-EFAULT`/`-EINTR` |
| `clock_gettime` | 228 | REALTIME(0), MONOTONIC(1), PROCESS/THREAD_CPUTIME(2/3), MONOTONIC_RAW(4), COARSE(5/6) y BOOTTIME(7); escribe `Timespec`; clockid desconocido `-EINVAL`, puntero inválido `-EFAULT` |
| `clock_getres` | 229 | escribe `{0, 1_000_000}` (1 ms nominal) para los clockid soportados |
| `gettimeofday` | 96 | escribe `Timeval` con el reloj REALTIME nominal; timezone ignorada |
| `time` | 201 | devuelve los segundos REALTIME y, si `tloc != NULL`, los escribe como `i64` |
| `nanosleep`/`clock_nanosleep` | 35/230 | validan clockid/flags/timespec y devuelven 0; todavía no duermen |
| `openat` | 257 | `AT_FDCWD` o un `dirfd` de directorio real; una ruta absoluta ignora el descriptor; fd cerrado `-EBADF`, no directorio `-ENOTDIR`; valida flags y modo antes de copiar la ruta |
| `getpid`/`gettid` | 39/186 | PID del proceso actual |
| `getppid` | 110 | PPID del proceso actual (0 para PID 1) |
| `getuid`/`geteuid`/`getgid`/`getegid` | 102/107/104/108 | 0 |
| `uname` | 63 | rellena `struct utsname` (`Linux`, `kavrion`, release del crate, `x86_64`); puntero inválido `-EFAULT` |
| `prctl` | 157 | `PR_SET_NAME` (15), `PR_SET_DUMPABLE` (4) y `PR_SET_NO_NEW_PRIVS` (38) devuelven 0 sin leer punteros; resto `-EINVAL` |
| `arch_prctl` | 158 | `ARCH_SET_FS`/`ARCH_GET_FS`; GS no soportado (`-EINVAL`); puntero de `GET_FS` inválido `-EFAULT` |
| `set_tid_address` | 218 | PID actual (no lee el puntero) |
| `set_robust_list` | 273 | guarda `head`/`len` en el proceso; `len` debe ser 24 (si no `-EINVAL`), `head == 0` permitido y un `head` no nulo debe caber en la ventana de usuario (`-EFAULT`); no recorre la lista al salir |
| `get_robust_list` | 274 | devuelve `head`/`len` del proceso actual (`pid == 0` o su PID); cualquier otro PID `-ESRCH`; escribe dos `u64` LE y valida ambos punteros antes de escribir (`-EFAULT`) |
| `getrandom` | 318 | usa `virtio_rng::fill_random` si el dispositivo está disponible y, si no, xorshift64* sembrado con TSC/PID/puntero; `len == 0` 0; acepta `GRND_NONBLOCK` (1), `GRND_RANDOM` (2) y `GRND_INSECURE` (4) porque el PRNG de respaldo siempre tiene entropía; bits desconocidos `-EINVAL`; buffer inválido `-EFAULT` |
| `umask` | 95 | guarda la máscara u32 del proceso (inicial `0o022`) y devuelve la anterior |
| `rt_sigaction` | 13 | `sig` 1..=64 y `sigsetsize == 8`; lee el `struct sigaction` kernel de 32 bytes (`handler`@0, `flags`@8, `restorer`@16, `mask`@24), escribe el anterior en `oldact` y guarda la acción por proceso/slot; `SIGKILL`/`SIGSTOP` no capturables (`-EINVAL` si `handler > SIG_IGN`); `-EFAULT`/`-EAGAIN` |
| `rt_sigprocmask` | 14 | `how` 0/1/2 (BLOCK/UNBLOCK/SETMASK) y `sigsetsize == 8`; aplica `set` u64, escribe `oldset` y devuelve la máscara anterior; `SIGKILL` no se puede bloquear (se limpia el bit); `-EINVAL`/`-EFAULT` |
| `rt_sigpending` | 127 | escribe `pending & !blocked` (máscara u64 de señales 1..=64); puntero inválido `-EFAULT` |
| `rt_sigsuspend` | 130 | `sigsetsize == 8`; lee `mask` (o 0 si es nulo), guarda la máscara anterior, instala la nueva y marca `in_sigsuspend`; si hay cualquier señal entregable pendiente devuelve 0 sin dormir; si no, marca el proceso `Blocked` y devuelve 0 (el hook guarda el frame y cambia); `-EINVAL`/`-EFAULT` |
| `rt_sigreturn` | 15 | restaura el frame y la máscara guardados por `signals::deliver` (cualquier señal); acepta pila baja o región alta; valida el magic en `user_rsp+176`, los selectores ring 3 y RIP/RSP dentro de la ventana baja o alta; devuelve el `rax` guardado o `-EFAULT` si el frame o el magic no son válidos |
| `kill` | 62 | `sig == 0`: comprueba existencia (`pid > 0`, `pid == 0` = pgrp actual, `pid < 0` = pgrp `-pid`); `1..=64`: pending en todos los destinos y despierta un `Blocked` que no bloquee la señal; `SIGSTOP`/`SIGTSTP`/`SIGTTIN`/`SIGTTOU` paran el grupo y `SIGCONT` lo reanuda; `SIGKILL` despierta grupos parados para poder terminarlos; `-ESRCH`/`-EINVAL` |
| `tgkill` | 234 | `tgid` debe existir y `tid` puede ser cualquier hilo del grupo; `sig == 0` comprueba existencia; `1..=64` encola solo en ese hilo; la entrega del hook aplica las mismas reglas de stop/reanudación; `-ESRCH`/`-EINVAL` |
| `getpgrp` | 111 | `pgid` del proceso actual |
| `getpgid` | 121 | `pgid` de `pid` (0 = actual); PID desconocido `-ESRCH` |
| `setpgid` | 109 | mueve el actual o un hijo directo a un grupo de la misma sesión; `pgid == 0` usa el PID objetivo; repetir el mismo `pgid` es no-op; líder de sesión/grupo inexistente `-EPERM`; PID desconocido `-ESRCH` (simplificación: un hijo que hizo `execve` aún puede moverse) |
| `setsid` | 112 | crea sesión con `pgid = sid = pid`, limpia su terminal de control y falla con `-EPERM` si ya es líder (`pgid == pid`) |
| `getsid` | 124 | `sid` de `pid` (0 = actual); PID desconocido `-ESRCH` |
| `vfork` | 58 | igual que `fork`; el hijo ejecuta enseguida |
| `clone` | 56 | sin `CLONE_THREAD` se sirve con `fork`; `CLONE_THREAD|CLONE_VM` crea un hilo con slot líder, pila/TLS propios y `ptid`/`ctid`; flags de namespace `-EINVAL`; `clone3` sigue `-ENOSYS` |
| `fork` | 57 | clona el address space; 0 en el hijo, PID en el padre |
| `execve` | 59 | busca el programa en el initramfs, clona/carga el address space y reinicia el frame; errores: `-ENOENT`, `-EACCES`, `-ENOEXEC`, `-E2BIG`, `-EFAULT` |
| `futex` | 202 | `FUTEX_WAIT`/`WAIT_BITSET`/`WAKE`/`WAKE_BITSET` con o sin `FUTEX_PRIVATE_FLAG`; el dominio es `(tgid, uaddr)`, compartido por los hilos del proceso. `WAIT` compara el `u32`, devuelve `-EAGAIN` si cambió y bloquea con `Pending::Futex`; `WAIT_BITSET` exige `val3 != 0` y acepta el deadline sin usarlo; `WAKE` despierta hasta `val`. El timeout de `WAIT`, `REQUEUE`/`CMP_REQUEUE`/`WAKE_OP`/`FD`/PI siguen `-ENOSYS`; sin futex compartido entre procesos distintos |
| `wait4` | 61 | `pid > 0` exacto, `pid == -1` cualquiera, `pid == 0` el pgrp del llamador y `pid < -1` el grupo `-pid`; cosecha un zombie y escribe el wait status POSIX ya codificado (`(exit & 0xff) << 8` o señal + `0x80` core); con `WUNTRACED` reporta un hijo `Stopped` sin cosecharlo (`señal << 8 \| 0x7f`) y con `WCONTINUED` reporta `0xffff` una vez por reanudación; con hijos vivos y `WNOHANG` devuelve 0; sin `WNOHANG` marca el proceso `Blocked` con `Pending::Wait` y devuelve 0 (el hook completa con el PID en el siguiente evento); `-ECHILD` sin hijos, `-EFAULT` si el puntero de estado no es escribible; `rusage` se ignora |
| `sched_yield` | 24 | avanza el `vruntime` del actual un quantum (`advance(vruntime, 1, weight)`) y devuelve 0; el hook de salida elige al mínimo |
| `exit`/`exit_group` | 60/231 | `exit` de un hilo libera su slot; `exit` de proceso/`exit_group` deja el líder zombie, cierra fds una vez y libera el root; PID 1 reporta el estado una vez |
| resto | | `-ENOSYS`; log único `kernel: enosys <nr>` para 0..=511 |

### Metadatos, cwd y relojes

`kernel-abi` define `struct stat` con el layout x86_64 exacto (144 bytes,
alineación 8):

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
`{ ino, mode, size, uid, gid, nlink, atime, mtime, ctime }`. `metadata_for`
consulta los getters del `Inode`; tmpfs guarda y devuelve los valores reales y
overlay delega en upper o lower, mientras que cpio, ext4, devfs y procfs heredan
los defaults del trait (`uid = gid = 0`, `nlink = 1`, timestamps a cero) hasta
que implementen sus propios metadatos.

`stat_to_abi` rellena `st_ino` y `st_mode` desde el inodo (el modo incluye los
bits de tipo `S_IF*`), `st_nlink`/`st_uid`/`st_gid` y los tres timestamps desde
`Metadata`, `st_blksize = 4096` y `st_blocks = (size + 511) / 512`.
`st_dev`/`st_rdev` siguen siendo 0: no hay números de dispositivo en el VFS
todavía. `statx_to_abi` aplica el mismo criterio a `stx_nlink`, `stx_uid`,
`stx_gid`, `stx_atime`, `stx_mtime` y `stx_ctime`; `fstat` sobre consola, PTY,
pipe y epoll mantiene la metadata sintética con esos defaults.

Cada proceso guarda su cwd en un `Cwd` inline de 256 bytes (`CWD_MAX`), sin
allocación: PID 1 arranca en `/`, `fork` lo copia y `execve` lo conserva, como
Linux. `chdir` resuelve la ruta contra el cwd con
`kernel_fs::path::resolve_at`, normaliza `.`/`..` sin escapar de `/`, exige que
`vfs::stat_path` la vea como directorio (`S_IFMT == S_IFDIR`) y la guarda;
`getcwd` escribe el cwd absoluto más NUL, devuelve el puntero y falla con
`-ERANGE` si `size < len+1` o `-EFAULT` si el buffer no es válido. `fchdir`
sigue en `-ENOSYS`.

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
limitación conocida del `dirfd` actual; no hay `openat2` ni resolución por
`dentry`. El VFS no sigue symlinks al recorrer un path: `stat` y `lstat`
reportan el inodo del enlace, `open` abre ese inodo y solo `readlink` lee su
payload; `execve` sigue resolviendo los symlinks del initramfs. Tampoco hay
`fchdir` ni `statfs` todavía.

Los relojes son nominales y no están calibrados: `ticks()` del LAPIC se divide
por `TIMER_TICKS_PER_SEC = 100`. `CLOCK_REALTIME` suma el epoch fijo
`1767225600` (2026-01-01T00:00:00Z); los monótonos parten de 0.
`clock_getres` responde 1 ms para todos los clockid soportados.
`nanosleep`/`clock_nanosleep` validan los argumentos pero no bloquean.

`kernel_main` monta un tmpfs en `/` con contenido de demostración:

| Ruta | Tipo | Modo | Contenido |
|---|---|---|---|
| `/` | directorio | 0o755 | raíz del tmpfs |
| `/hello.txt` | fichero | 0o644 | `hello from tmpfs\n` |
| `/motd` | fichero | 0o644 | `welcome to kavrion\n` |
| `/etc`, `/tmp`, `/bin` | directorio | 0o755 | `/bin` expone metadatos ejecutables vacíos de los applets; el ELF real se carga del initramfs |
| `/usr`, `/lib`, `/lib64` | cpio | 0o755 | initramfs read-only (`CpioFs`); con `cache/rootfs` incluye `hello-dyn`, `ld-linux` y `libc` |
| `/dev` | devtmpfs | 0o755 | `null`, `zero`, `full`, `random`, `urandom`, `console`, `tty`, `ptmx`, `pts/` |
| `/proc` | directorio | 0o555 | target de montaje; el procfs estático se adjunta con `mount` |
| `/overlay` | overlay | 0o755 | demo read/write: lower tmpfs con `hello.txt` y `dir/a`, upper y work tmpfs; los logs son `kernel: overlay ok` o `kernel: overlay error` |

`mkdir`/`mkdirat` no aplican el `umask` del proceso y `mkdir("/")` responde
`-EEXIST` para que `mkdir -p /` de busybox funcione. tmpfs guarda
uid/gid/nlink/timestamps, crea ficheros regulares y FIFOs con `mknod`, crea
symlinks y hard links, renombra con `take_child`/`put_child`, aplica
`chmod`/`chown`/`utimensat` y guarda xattrs `user.*`. Overlay añade symlinks,
hard links, rename de ficheros y xattrs con copy-up de datos, metadatos y
xattrs sobre su upper; el rename de directorios devuelve `EXDEV`. Ext4 sigue
read-only y no implementa las operaciones nuevas. Las mutaciones de ruta nuevas
comprueban `MountFlags::RDONLY` y devuelven `-EROFS`; `unlink`/`rmdir` siguen
delegando en el driver. El `flock` es independiente del filesystem y se indexa
por `cache_id`, así que overlay, devfs y procfs devuelven `-EOPNOTSUPP`.

Cada proceso tiene su propia tabla de `FD_MAX = 64` descriptores; los hilos
usan la tabla del líder del grupo (`current_resource_slot`), igual que sus VMAs
y su root:

| Rango | Uso |
|---|---|
| 0..=2 | consola inicial (0 lectura, 1/2 escritura), cerrables y duplicables |
| 3..=63 | primer hueco libre para `open`/`dup`; el menor fd libre, incluidos 0..=2 |
| >= 64 | inválido (`-EBADF`) |

`FdSlot` guarda un `Arc<SpinLock<FdObject>>` y el bit close-on-exec.
`FdObject` es `Console { read, write }`, `File(FileObject)`,
`PipeRead(Arc<PipeReadEnd>)`, `PipeWrite(Arc<PipeWriteEnd>)`,
`PtyMaster`/`PtySlave(PtyEnd)`, `Epoll(Arc<EpollState>)`,
`Eventfd(Arc<Eventfd>)` o `Socket(Arc<NetSocket>)`. `FileObject` envuelve el
`File` con su ruta absoluta (para `fd_dir_path`) y su owner de `flock`, de modo
que `dup`/`fork` comparten ruta, offset y lock. El pipe usa un buffer de 4 KiB y
extremos con contadores, `EpollState` guarda la lista de intereses compartida
por los duplicados, `Eventfd` conserva el contador y los flags
`EFD_SEMAPHORE`/`O_NONBLOCK` a través de `dup`/`fork` y `NetSocket` (UDP o TCP)
conserva puerto y peer; su `Drop` libera el puerto cuando cae el último
duplicado. `fork` clona los Arcs (padre e hijo comparten ficheros y offsets, no
la tabla) y `exec` cierra solo los CLOEXEC. Un `read` de socket sin datos duerme
con `Pending::NetRead`; el drenaje de la NIC (`net::poll`) despierta a los
waiters con `wake_net_waiters`. Un eventfd (284/290) es un contador `u64` de
8 bytes: `read` lo drena o consume 1 con `EFD_SEMAPHORE`, `write` lo incrementa
y desbordar `u64::MAX - 1` devuelve `-EAGAIN`; un contador cero bloquea con
`Pending::EventfdRead` salvo `EFD_NONBLOCK`, y `poll`/`epoll` informan
`POLLIN`/`POLLOUT` según el contador.
`dup`, `dup2` y `dup3` comparten el objeto y son la base de las redirecciones
de ash (`echo hi > /tmp/x`, `echo x > /dev/null`). La tabla no se mantiene
bloqueada durante la I/O bloqueante: se clona el Arc y se suelta el lock. La
tabla de `flock` vive en `fd/flock.rs` y se indexa por `(fs_id, ino)`; el owner
se libera en el `Drop` del último `FileObject`.

El heap es una arena estática de 64 MiB gestionada por `libs/free-list-alloc`
(lista libre ordenada, first-fit, split y coalescing; `alloc`/`dealloc` reales).
Debe caber el initramfs completo (~1.2 MiB), las pilas de kernel (8 × 64 KiB) y
las estructuras del VFS; los bloques liberados se reutilizan.

### Procesos y scheduler con preempción por timer

`process` mantiene una tabla global `SpinLock<ProcessTable>` con 8 slots
(`MAX_PROCESSES`). Cada `Process` guarda `pid`, `ppid`, el estado
(`kernel_core::task::TaskState`), el `Frame` raíz de sus page tables, el tope de
su pila de kernel, el `InterruptFrame` guardado **por valor** (`Process::user`),
el `fs_base` (base del segmento FS, puntero TLS), el estado FPU/SSE por tarea
(`FpuState`, 512 bytes FXSAVE), el `vruntime` (`u64`, inicia en 0) y el peso
(`weight: u32`, inicia en `NICE_0_LOAD`), el cwd inline (`Cwd`), la máscara
de señales bloqueadas (`sig_blocked: u64`), la máscara de pendientes
(`sig_pending: u64`, señal `n` = bit `n-1`), el estado de `rt_sigsuspend`
(`in_sigsuspend` y `sigsuspend_old_mask`), el `umask` (inicial `0o022`) y el
wait status crudo. Las acciones (`SigAction`) viven en una tabla global por
slot (`SpinLock<[[SigAction; 64]; MAX_PROCESSES]>`) para no inflar `Process` y
las comparten `fork` (copia), `execve` (handlers capturados a `SIG_DFL`,
`SIG_IGN` se conserva, pending a 0) y `exit` (limpia).
PID 1 se crea en `process::init` con el root de arranque y una pila de kernel
de 64 KiB en el heap; los hijos reciben otra pila de 64 KiB del mismo pool
(`STACK_TOPS`, reservado una vez en `process::init`). Las pilas estáticas de
16 KiB de `kernel-core` quedan como respaldo de la entrada temprana, pero el
planificador ya no las usa: `clone_address_space` es demasiado profundo para
ellas y desbordaba la zona GS adyacente.

El scheduler combina dos hooks. `on_syscall_exit`, registrado con
`set_syscall_exit_hook`, se ejecuta al final de cada syscall nativa.
`on_timer`, registrado con `set_timer_hook`, se ejecuta en cada tick del LAPIC
(vector 32) que interrumpió ring 3; el handler ya envió el EOI. Ambos copian el
contexto actual a `Process::user`, eligen el proceso `Runnable` con menor
`(vruntime, índice)` y, si cambia, actualizan `current`, copian `target.user`
sobre el frame vivo con `write_frame`, escriben CR3 con el root del destino,
programan `IA32_FS_BASE` con su `fs_base`, ajustan `TSS.RSP0` y `GS:8` a su
pila de kernel y entregan las señales pendientes del destino. Antes de elegir destino
guardan el estado FPU del proceso actual desde el scratch de la entrada y, al
final y también cuando `next == current`, restauran el `FpuState` del destino
con `FXRSTOR`; el kernel pudo usar SSE entre ambos puntos. Si el destino tiene
una operación en la tabla `Pending`, `complete_pending` la termina justo
después de activar CR3/TSS/FS y antes de `deliver_pending`: `wait4` cosecha al
hijo y escribe el estado en la memoria del padre (CR3 ya activo) o cancela con
`-EINTR`. Si el despertar era espurio el destino vuelve a `Blocked` y el hook
repite la selección con `next_runnable`; nunca devuelve el frame de un proceso
bloqueado ni entra en busy-loop. Si la entrega
mata al destino (acción por defecto terminante o `SIGKILL`), el hook lo deja
`Zombie`, despierta al padre y elige otro proceso antes de devolver un frame;
si no queda nadie, la salida de syscall detiene la CPU en `hlt` (el timer
también detiene si no hay destino). Antes de aceptar un cambio, `on_timer`
comprueba que
`target.user` sea un contexto ring 3 con RIP/RSP dentro de
`USER_BASE..USER_LIMIT`; si no lo es, no cambia de tarea.

#### CFS-like por `vruntime`

`sched` define `NICE_0_LOAD = 1024` y la tabla Linux `prio_to_weight` para nice
-20..=19; `weight_for_nice(nice)` la consulta con clamp y devuelve 1024 para
nice 0. El coste virtual de un tick es:

```text
delta = ticks * NICE_0_LOAD / max(weight, 1)   // en u128, satura a u64
vruntime = vruntime.saturating_add(max(delta, 1))  // si ticks > 0 y weight > 0
```

Así un peso mayor (nice menor) avanza más despacio y recibe más CPU. El tick
del timer carga exactamente 1 unidad (`on_timer`); la salida de syscall no
carga nada (el coste de las syscalls no se mide) y `sched_yield` carga 1 unidad
antes de planificar. `sched::pick_next` considera solo `Runnable`, incluye al
actual si lo está y desempata por índice (menor primero), de modo que los
empates son estables y el llamador decide si merece la pena cambiar. `fork`
hereda `weight` y `vruntime` del padre; como el padre tiene índice menor, gana
el empate y no se produce un cambio inútil al crear al hijo. Esta política es
CFS-like, no EEVDF: no hay deadline, slice objetivo, `min_vruntime` global ni
medición precisa del tiempo de CPU; el quantum es un tick del LAPIC y el
`vruntime` solo se actualiza en timer, `sched_yield` y (heredado) `fork`. La
inanición está acotada porque toda tarea `Runnable` con menor `vruntime` gana
en la siguiente selección, pero no hay garantía de latencia.

El quantum del LAPIC no está calibrado: `TIMER_INITIAL_COUNT = 100_000` con
divide-by-16 deja el tick en decenas de milisegundos en QEMU/TCG. Las primeras
8 preempciones de un arranque se registran como
`kernel: preempt <n> from=<pid> to=<pid>`; `process::preemptions()` expone el
contador total. En el smoke `spin`, el padre llama `sched_yield` en el bucle de
`wait4(WNOHANG)`; el quantum cargado al padre deja correr al hijo (que heredó su
`vruntime`) y el timer devuelve la CPU al padre, por lo que ambos alternan y la
línea `kernel: preempt` sigue apareciendo.

`fork` copia la ventana de usuario con `paging::clone_user_window` (hojas USER a
frames nuevos, kernel compartido), hereda el `fs_base` del padre, busca slot y
pila, copia el contexto del padre por valor con `rax = 0` (`child_context`) y
publica el hijo como `Runnable`. El padre recibe el PID
en rax; el hijo continúa tras el `syscall` con rax = 0. Los recursos se eligen
antes de ocupar el slot: sin slot se devuelve `-EAGAIN` y sin frames o pila
`-ENOMEM`; no quedan procesos a medias.

`vfork` (58) se sirve con el mismo `process::fork`: el hijo recibe una copia
privada del address space y ejecuta enseguida. `clone` (56) solo se acepta si
incluye `CLONE_VM` (`0x100`) o `CLONE_VFORK` (`0x4000`) y no incluye
`CLONE_THREAD` (`0x10000`); en ese caso también se usa `process::fork` y se
ignoran `child_stack`, `ptid`, `ctid` y `tls`. Los hilos y el resto de
combinaciones devuelven `-ENOSYS`.

#### Subconjunto POSIX de señales

Se modelan las señales 1..=64. Cada proceso guarda `sig_pending: u64` (señal
`n` = bit `n-1`) y la `sig_blocked` existente; las acciones viven en una tabla
global indexada por slot y `sig-1`. `rt_sigaction` acepta cualquier señal del
rango con el `struct sigaction` kernel de 32 bytes (`handler`@0, `flags`@8,
`restorer`@16, `mask`@24), escribe la acción anterior en `oldact` y rechaza
capturar `SIGKILL`/`SIGSTOP` (`handler > SIG_IGN` -> `-EINVAL`). `fork` copia
las acciones y hereda `sig_blocked`, pero el hijo empieza con `sig_pending = 0`;
`execve` convierte los handlers capturados en `SIG_DFL`, conserva `SIG_IGN`,
limpia el pending y el estado de `sigsuspend`; `exit` y la muerte por señal
limpian la tabla del slot. La entrega solo considera
`sig_pending & !sig_blocked`; `SIGKILL` se fuerza aunque estuviera bloqueado y
`rt_sigprocmask`/`rt_sigsuspend`/`rt_sigreturn` limpian su bit de la máscara.

Acciones por defecto:

| Señales | Acción |
|---|---|
| `SIGHUP`, `SIGINT`, `SIGKILL`, `SIGPIPE`, `SIGTERM` | terminar |
| `SIGQUIT`, `SIGILL`, `SIGTRAP`, `SIGABRT`, `SIGBUS`, `SIGFPE`, `SIGSEGV`, `SIGXCPU`, `SIGXFSZ`, `SIGSYS` | terminar con core (`+0x80` en el wait status) |
| `SIGCHLD`, `SIGCONT`, `SIGWINCH`, `SIGURG` | ignorar |
| `SIGSTOP`, `SIGTSTP`, `SIGTTIN`, `SIGTTOU` | parar el grupo (`Stopped`) hasta `SIGCONT`; `SIGKILL` también lo termina |
| resto del rango | terminar |

`kill(pid, sig)` implementa los tres selectores POSIX: `pid > 0` un proceso,
`pid == 0` el process group del llamador y `pid < 0` el grupo `-pid`
(`kill(-1)` se interpreta como el grupo 1, no como "todos"). Con `sig == 0` solo
comprueba existencia y devuelve `-ESRCH` si no hay ningún destino. Con
`1..=64` escribe el bit de pending en todos los destinos y pasa a `Runnable`
cualquier destino `Blocked` que no bloquee esa señal. `tgkill(tgid, tid, sig)`
localiza el hilo `tid` dentro del grupo `tgid` y encola la señal solo en él.

El grupo de stop (`SIGSTOP`/`SIGTSTP`/`SIGTTIN`/`SIGTTOU`) se aplica cuando la
disposición efectiva es `Stop`: todos los hilos vivos del grupo pasan a
`TaskState::Stopped` y el líder guarda `stop_signal`/`stop_reported`; el padre
recibe `SIGCHLD`. Un hilo `Running` se para en el siguiente hook de entrega
(posee el frame vivo), no desde el emisor. `SIGCONT` limpia los stop pendientes,
mueve los `Stopped` a `Runnable`, marca `continue_pending` y notifica al padre.
`SIGKILL` despierta un grupo parado para que la entrega pueda terminarlo.
`wait4` consume estos eventos con `WUNTRACED` y `WCONTINUED`.

La entrega se hace al volver a ring 3, después de activar CR3/TSS/FS/GS del
destino, en `on_syscall_exit` y `on_timer`, y también cuando el destino sigue
siendo el proceso actual. Una acción `SIG_IGN` o un `SIG_DFL` que ignora limpia
el bit; un handler real escribe este frame en la pila de usuario y deja que
`rt_sigreturn` restaure el contexto:

```text
sig_rsp + 0     restorer de musl (u64)
sig_rsp + 8     InterruptFrame guardado, orden de memoria r15..ss (22 * u64)
sig_rsp + 184   FRAME_MAGIC
sig_rsp + 192   máscara a restaurar en rt_sigreturn
                (200 bytes usados, 256 reservados)
```

`sig_rsp = ((user_rsp - 256) & !15) | 8`; se exige
`sig_rsp + 200 <= user_rsp` y que el rango caiga en la ventana baja
(`USER_BASE..USER_LIMIT`) o en la región alta (`USER_HIGH_BASE..USER_HIGH_LIMIT`).
El handler arranca con `rip = handler`, `cs = 0x23`, `ss = 0x1b`,
`rsp = sig_rsp`, `rflags = 0x202`, `rdi = señal`, `rax = 0` y el resto de GPRs
a cero. `rt_sigreturn` reconstruye el frame, valida el magic en `+176`,
comprueba con `valid_saved_context` que `cs`/`ss` son de usuario, que RIP/RSP
caen en la ventana baja o alta y que RFLAGS no trae IOPL/NT/VM, restaura la
máscara de `+184` y devuelve el `rax` salvado. Si el handler no tiene restorer
se registra una vez `kernel: signal no restorer`; si la entrega falla, el
pending se conserva. `rt_sigsuspend` considera entregable cualquier pending no
bloqueado, recuerda la máscara anterior en `sigsuspend_old_mask` y bloquea el
proceso si no hay ninguno.

Si la disposición efectiva termina el proceso, el hook marca el destino
`Zombie`, guarda el wait status POSIX (`señal` en los 7 bits bajos, `+0x80` si
la acción es core), despierta al padre con `SIGCHLD` y vuelve a elegir otro
`Runnable` antes de devolver el frame; nunca devuelve el contexto del muerto.
Si no queda nadie runnable, la CPU se detiene en `hlt`. El padre recibe
`SIGCHLD` pendiente tanto con handler como con `SIG_IGN`; solo se despierta de
`rt_sigsuspend` cuando tiene un handler real y el bit no está bloqueado, lo que
conserva el ciclo actual de ash.

La consola aplica `ISIG` cuando el termios global lo habilita: `0x03`
(`Ctrl-C`) envía `SIGINT` al pgrp de consola (o al proceso actual si no hay),
`0x1c` (`Ctrl-\`) envía `SIGQUIT` y `0x1a` (`Ctrl-Z`) envía `SIGTSTP`. El byte
de control nunca se devuelve al lector: `read` termina con `-EINTR`
(`KernelError::Interrupted`) y el hook de salida entrega la señal. Un `cat`
muere por `SIGINT` con la acción por defecto; ash, que instala handler, ejecuta
su handler y recupera el prompt.

Limitaciones de este subconjunto: no hay `siginfo`/`siginfo_t`, `sigaltstack`,
señales síncronas de hardware (las excepciones no se traducen a `SIGSEGV`/
`SIGFPE`) ni `SA_RESTART`; el `sa_mask` del handler es simplificado (solo se
restaura la máscara guardada) y la pila de señal se valida contra la ventana de
usuario (baja o alta), no contra las páginas realmente mapeadas. Un `wait4`
bloqueado se cancela con `-EINTR` cuando llega una señal entregable (no
bloqueada y con acción distinta de `SIG_IGN`), antes de ejecutar el handler o
terminar; no hay `SA_RESTART`.

`exit` marca el proceso como `Zombie`, guarda el wait status POSIX
`(status & 0xff) << 8` y publica `SIGCHLD` pendiente en el padre. La muerte por
señal guarda directamente `señal` (`+0x80` si la acción es core). PID 1 escribe
una sola vez `kernel: userland exit status=<status>` con el código original.
`wait4(pid, status, options, rusage)` busca hijos del proceso actual:
`pid > 0` el exacto, `pid == -1` cualquiera, `pid == 0` el process group del
llamador y `pid < -1` el grupo `-pid`. Si hay un zombie lo cosecha (libera el
slot) y copia el wait status crudo tal cual en los 4 bytes indicados, sin
volver a desplazarlo. Con `WUNTRACED` reporta una parada (`señal << 8 | 0x7f`)
y con `WCONTINUED` una reanudación (`0xffff`) sin cosechar el hijo; cada evento
se consume una vez. Con solo hijos vivos y `WNOHANG` devuelve 0; sin `WNOHANG`
el proceso pasa a `Blocked`, guarda `Pending::Wait` y devuelve 0, y el hook de
planificación termina la syscall (PID en `rax` y estado escrito) cuando el hijo
sale, se para o continúa. Sin hijos devuelve `-ECHILD`. Un puntero de estado
nulo no escribe; uno fuera de la ventana devuelve `-EFAULT` antes de cosechar.
Los builtins de ash que decodifican `status >> 8` siguen funcionando para exits
normales; una muerte por señal se ve como el número de señal en los bits bajos.

El despertar del padre lo hace `exit`/la muerte por señal: además de poner
`SIGCHLD` pendiente, si el proceso tiene `Pending::Wait` y el filtro de PID
acepta al hijo que salió, lo marca `Runnable`. Si el padre no espera, el zombie
permanece en la tabla hasta `wait4`. Una señal entregable cancela la espera con
`-EINTR` (sin `SA_RESTART`); `SIGKILL` termina el proceso y limpia el pending.
La tabla `Pending` está indexada por slot (`SpinLock<[Option<Pending>; 8]>`) y
contiene `Wait`, `PipeRead`, `PipeWrite`, `EventfdRead`, `PtyRead`, `PtyWrite`,
`NetRead`, `Poll`, `Epoll`, `Futex` y `Flock`; se vacía al reapear, en
`exit`/muerte por señal y al reutilizar un slot en `fork`, para que un slot
reutilizado no herede una espera.

`futex(uaddr, op, val, timeout, uaddr2, val3)` implementa `WAIT`/`WAKE` y sus
variantes `WAIT_BITSET`/`WAKE_BITSET` (con o sin `FUTEX_PRIVATE_FLAG`). El
waiter se indexa por `(tgid, uaddr)`: los hilos del mismo proceso comparten el
dominio; `fork` crea otro tgid y páginas privadas. `WAIT` lee el `u32` de
`uaddr` (`-EFAULT`), devuelve `-EAGAIN` si ya no vale `val` y, si coincide,
duerme con `Pending::Futex`; al despertar `complete_pending` pone `rax = 0`,
salvo una señal entregable, que cancela con `-EINTR` como `wait4`/pipes.
`WAIT_BITSET` exige `val3 != 0` (`-EINVAL`) y acepta un deadline nulo/cero sin
usarlo. `WAKE`/`WAKE_BITSET` no leen el puntero, despiertan hasta `val` waiters
`Blocked` de la misma clave (`val == 0` no despierta a nadie), los marcan
`Runnable` y devuelven cuántos despertó. No hay timeouts/hrtimers en `WAIT`
(`timeout != 0` es `-ENOSYS`), `REQUEUE`, `WAKE_OP` ni prioridad heredada.
`set_robust_list` guarda `head`/`len` (24) en el proceso y `get_robust_list`
los devuelve; la lista no se recorre al salir, así que los robust mutexes aún
no se liberan al morir.

La shell demuestra el ciclo completo:

```text
kernel> fork
child pid 2
wait pid=2 status=7
kernel> run
hello from exec
run: status=0
kernel> exit
kernel: userland exit status=0
```

### FS base por proceso (TLS)

`fs_base` es la base del segmento FS que usa el userland para TLS (glibc y
musl la programan con `arch_prctl(ARCH_SET_FS, ...)`). `kernel-core` expone
`cpu::read_fs_base()`/`cpu::write_fs_base(base)`, que en bare metal leen y
escriben el MSR `IA32_FS_BASE` (0xC000_0100) con `rdmsr`/`wrmsr` y en host son
no-op/0.

La tabla de procesos arranca PID 1 con `fs_base = 0` y programa el MSR en
`process::init`. `fork` hereda el `fs_base` del padre. El hook de cambio de
tarea escribe `IA32_FS_BASE` con el valor del proceso destino, de modo que cada
proceso conserva su TLS al ser reanudado. `execve` resetea la base a 0 después
de activar el nuevo root: la imagen nueva no hereda el TLS de la anterior.

### execve y stack SysV

El initramfs contiene `init` (shell) en la raíz, el directorio `bin`,
`bin/echo` (el binario de `echo`) y, cuando el fixture busybox está presente,
`bin/busybox` más los symlinks de applets (`bin/ls`, `bin/sh`, ...). `execve(59)`
copia `path` y los arrays `argv`/`envp` del usuario, normaliza la ruta quitando
el `/` inicial y resuelve la entrada en el archivo cpio. Si la entrada es un
symlink, su payload se decodifica como UTF-8 y se construye el siguiente nombre:
un target absoluto se normaliza tal cual y uno relativo se une al directorio del
link; en ambos casos `kernel_fs::path::normalize` trabaja sobre una ruta con `/`
inicial, de modo que `..` se acota en la raíz del initramfs y nunca escapa de
ella. El bucle sigue como máximo 8 links (`-ELOOP` al noveno). Una entrada
inexistente devuelve `-ENOENT`, un directorio `-EACCES`, otra entrada no regular
`-ENOEXEC`, un payload de symlink no UTF-8 `-EINVAL` y un `argv`/`envp` que no
cabe en la pila `-E2BIG`.

Flujo de una ejecución con éxito:

1. Se lee el root actual con `process::current_root()` y se clona con
   `init::clone_address_space` (hojas USER a frames nuevos, kernel compartido).
2. `clear_user_window` borra la ventana del clon.
3. `PageTableBuilder::with_root` reutiliza el root clonado; `user::load_elf`
   valida el ELF, carga los segmentos con W^X, mapea cuatro páginas de pila y
   escribe el stack inicial.
4. Solo si todo lo anterior funciona: `process::set_current_root(new_root)`,
   `cpu::switch_address_space(new_root)` (flush de TLB),
   `process::set_current_fs_base(0)` (la imagen nueva arranca sin TLS) y
   `reset_frame_for_exec(frame, entry, rsp)` dejan `rip = entry`,
   `rsp = stack`, `cs = 0x23`, `ss = 0x1b`, `rflags = 0x202` y `rax = 0`.
5. El dispatcher devuelve 0 e `iretq` entra en la nueva imagen. Cualquier
   fallo anterior deja el root viejo intacto y devuelve `-errno`.

El stack inicial x86_64 que construye `load_elf` (16 KiB en
`USER_LIMIT - 16 KiB..USER_LIMIT`, RW|USER) es:

```text
rsp + 0                    argc (u64)
rsp + 8                    argv[0] ... argv[argc-1], NULL
                           envp[0] ... envp[n-1], NULL
                           auxv: AT_NULL (0), 0
                           padding
                           cadenas argv/envp (NUL-terminadas)
```

`rsp` queda alineado a 16 bytes y todos los punteros apuntan a la misma pila
de usuario, nunca a memoria del kernel. La shell invoca
`execve("/bin/echo", ["echo", "hello", "from", "exec"], NULL)` en el hijo y el
padre imprime el wait status.

### Memoria de usuario: brk, mmap y page cache compartida

Cada proceso conserva el `brk` bajo y usa la región alta para `mmap` e imágenes
dinámicas grandes:

```text
0x0040_0000  USER_BASE
             imagen ELF pequeña (ET_EXEC o ET_DYN) y brk -> crece hacia arriba
0x007F_C000  USER_STACK_BOTTOM / pila SysV
0x0080_0000  USER_LIMIT

0x0010_0000_0000  USER_HIGH_BASE (región de 256 MiB; intérprete de 8 MiB)
0x0010_0080_0000  USER_HIGH_INTERP_LIMIT
0x0010_0100_0000  USER_HIGH_MAIN_BASE (main ET_DYN grande, ventana de 16 MiB)
0x0010_0200_0000  USER_HIGH_MAIN_LIMIT / USER_HIGH_MMAP_FLOOR
                  mmap anónimo/file-backed -> crece hacia abajo desde MMAP_TOP
0x0010_0F7F_F000  USER_HIGH_MMAP_TOP (guard page bajo la pila)
0x0010_0F80_0000  USER_HIGH_STACK_BOTTOM (pila dinámica de 8 MiB)
0x0010_1000_0000  USER_HIGH_LIMIT
```

Un `ET_DYN` que no cabe en la ventana baja se coloca con bias
`USER_HIGH_MAIN_BASE - align_down(min_vaddr)` y todos sus `PT_LOAD` deben quedar
en la ventana de main; es el caso del binario `xpm` 0.1.1 de 8.5 MiB. El main
alto conserva `brk = USER_BASE` para que `malloc`/`brk` sigan creciendo en la
ventana baja; un `ET_DYN` pequeño mantiene el camino bajo. `MainPlan.high`
transporta la decisión y `register_vmas` registra los `PT_LOAD` del main alto,
el intérprete y la pila para que `ld.so` pueda aplicar RELRO con `mprotect`.

`brk(12)` mantiene el comportamiento Linux: `0` consulta, crecer mapea páginas
zeroed RW|USER|NX, decrecer solo mueve el puntero y una petición que no cabe
devuelve el break actual. `mmap(9)` admite anónimo privado y fichero en la
región alta, con `MAP_FIXED` y offset alineado; `munmap` y `mprotect` son reales
allí y los rangos bajos siguen siendo no-op. W^X se rechaza en `mmap` y
`mprotect`. La colocación top-down y la inserción de la VMA ocurren bajo el
mismo lock de la tabla (`with_table`), así que dos `mmap` concurrentes no
reservan el mismo hueco; la materialización posterior queda fuera del lock y
revierte la VMA si falla.

Para ficheros, `CpioFs` y ext4 read-only declaran `Inode::cache_sharable`:
los mapeos RO/RX y `MAP_SHARED` RO comparten la página física del page cache y
la fijan con un pin por PTE. `fork` duplica el pin de cada hoja `SHARED`; un
`mprotect` a RW sobre un mapeo privado pinned copia la página a un frame
privado y suelta el pin; `MAP_SHARED` escribible se rechaza con `-EINVAL`
(no hay writeback). tmpfs, overlay, devtmpfs y procfs no son compartibles: sus
mapeos RO usan copias privadas del page cache. No hay COW ni demand paging.

La page cache (`src/page_cache.rs`) indexa `PageBuf` de 4 KiB alineados por
`(fs_id, ino, página)`, con capacidad de 2048 páginas y LRU que solo desaloja
entradas sin pin. `pin_page` rellena y fija, `pin_existing` fija una página ya
residente (fork), `unpin`/`unpin_range` sueltan referencias; la invalidación
también respeta los pins. `/proc/meminfo` expone `PageCachePages`,
`PageCachePinned` y `PageCacheRefs` además de `Cached`.

Límites: sin COW, sin writeback ni páginas sucias y sin `MAP_SHARED` escribible;
la ventana baja es de 4 MiB, la región alta de 256 MiB, el intérprete tiene
8 MiB, el main alto 16 MiB y `mmap` crece desde `USER_HIGH_MMAP_FLOOR` hasta
`USER_HIGH_MMAP_TOP` (~216 MiB menos una guard page), con una guard page bajo la
pila dinámica. La tabla de VMAs es de 256 entradas (`MAX_VMAS`): los tests usan
esa constante y el tamaño cubre los más de 64 mappings que reqwest/tokio crean
con sus hilos. El crecimiento de `brk` sigue limitado a la ventana baja.

### I/O vectorizado y terminal

`readv`/`writev` reciben un array de `struct iovec` x86_64 de 16 bytes
(`{ base: u64, len: u64 }`). Se valida `iovcnt <= 1024` (`-EINVAL`) y cada
iovec se lee con `read_user_u64`, de modo que un array fuera de la ventana o un
`base + len` que cruza `USER_LIMIT` devuelve `-EFAULT` sin desbordar. Los
buffers se validan todos antes de transferir; después se recorren en orden y se
acumula el total. Una transferencia corta corta el bucle: `writev` devuelve los
bytes escritos y `readv` devuelve 0 solo si la primera lectura es 0.

El objeto del fd decide la dirección: la consola 0 es legible, 1/2
escribibles y un fichero admite ambos según `open`. Un fd redirigido con
`dup2` cambia de objeto, así que `readv`/`writev` respetan la redirección sin
mirar el número de fd.

`fcntl` mantiene el bit `FD_CLOEXEC` (`F_GETFD`/`F_SETFD`), duplica con
`F_DUPFD`/`F_DUPFD_CLOEXEC` desde `arg` y consulta o fija `O_NONBLOCK` en
pipes/PTY; un fd cerrado devuelve `-EBADF` y el resto `-EINVAL`. Los locks
POSIX (`F_SETLK`/`F_SETLKW`/`F_GETLK`) no están implementados; `flock` (73) es
una llamada aparte con su propia tabla.

`ioctl` atiende los descriptores de consola (aunque 1/2 se hayan redirigido a
un fichero, el objeto manda), los nodos devtmpfs `console`/`tty` y los PTY. El
estado de la consola es global; cada par PTY tiene su propio `termios`,
`winsize`, pgrp y sesión. `TIOCGWINSZ`/`TIOCSWINSZ` leen o fijan el `winsize`
(24x80 por defecto) y un cambio real emite `SIGWINCH` al pgrp de primer plano.
`TCGETS`/`TCSETS`/`TCSETSW`/`TCSETSF` usan el `termios` x86_64 de 60 bytes;
`TCGETS2`/`TCSETS2`/`TCSETSW2`/`TCSETSF2` usan el `termios2` de 44 bytes
(`c_cc[19]`), y `TCSETSF*` vacía la entrada. `TIOCGPGRP`/`TIOCSPGRP` leen o
fijan el pgrp; en un PTY se exige que el llamador pertenezca a la sesión y que
el pgrp exista en ella. `TIOCSCTTY`/`TIOCNOTTY` instalan o retiran el terminal
de control de la sesión y `setsid` lo limpia; `/dev/tty` se resuelve por la
tabla de terminal de control (`src/process/tty.rs`) y cae al nodo de consola si
no hay PTY. En el esclavo, una lectura de fondo genera `SIGTTIN` y una escritura
`SIGTTOU` solo con `TOSTOP`; con la señal bloqueada o ignorada la lectura
devuelve `-EIO` y la escritura continúa. Un fd de fichero normal devuelve
`-ENOTTY`; uno cerrado `-EBADF`.

### Consola de framebuffer (F4.0 preview)

`src/gfx/fbcon.rs` monta una consola de texto sobre el tercio superior del
framebuffer GOP. `init(BootInfo.framebuffer, format)` valida 32 bpp RGB/BGR y
la geometría (`stride >= width * 4`), reclama la ventana con `kernel_core::fb::FbMem`,
calcula `band_height = height / 3`, `cols = min(width / 8, MAX_COLS)` y
`rows = min(band_height / 16, MAX_ROWS)`, pinta solo el fondo de la banda y
publica `kernel: fbcon ok width=<w> height=<h> cols=<c> rows=<r>`. Un formato,
geometría o claim inválido deja la consola en serie y registra
`kernel: fbcon off reason=<motivo>` (`unsupported-format`, `invalid-geometry`,
`fbmem-claimed` o `no-framebuffer`).

El `KernelConsole` global escribe primero COM1 y después llama a
`fbcon::write`, que usa `try_lock`, no asigna memoria, no registra logs y
descarta el espejo si el framebuffer está ocupado; la salida serie y su orden
de bytes no cambian. El mismo camino hace que el `panic_handler` sea
serie-primero y que no pueda bloquearse si el pánico ocurre con el lock de
fbcon tomado. `TextGrid` interpreta `ESC[2J`/`ESC[H` y los saltos de línea,
mientras que un shadow de celdas redibuja solo lo que cambia. El tercio
superior no toca la línea media que muestrea `cargo xtask screenshot`.

Límites de esta vista previa: sin parpadeo de cursor, sin colores por celda ni
SGR real, sin escalado de fuente, sin scrollback fuera de la banda y sin
redibujado fuera de `write` (la banda se queda con el último estado impreso).

### Fixture busybox opcional

`repos/kernel-tests/userland/build.sh` empaqueta `build/busybox` como
`bin/busybox` cuando el binario está presente (no se versiona: `build/` está
ignorado). La shell lo lanza con el builtin `bb` (`fork` +
`execve("/bin/busybox", ["busybox", NULL], NULL)`) y espera con
`wait4(WNOHANG)` + `sched_yield`; busybox sin argumentos imprime
`BusyBox v1.35.0 ...`, el marcador que exige `interactive-smoke.py` con
`BUSYBOX=1`. El heap real de 64 MiB del stub cubre el cpio resultante (~1.2 MiB
frente a los ~35 KiB del fixture base).

Con `arch_prctl`, `brk`, `mmap`, los metadatos VFS, los relojes, `ioctl`,
`fcntl` y `writev` implementados, busybox imprime su banner
(`BusyBox v1.35.0 ...`), y `bb echo hello`, `bb cat /hello.txt` y `bb ls /`
terminan con `bb: status=0`. `bb ls /` ya imprime el listado
(`dev  etc  hello.txt  motd  tmp`), porque busybox escribe las entradas con
`writev` (20) y ahora la llamada llega a la consola.

Con la tabla de fds por proceso, `dup`/`dup2`/`dup3` (32/33/292) están
implementados y `dup2` (33) ya no aparece en la secuencia de
`kernel: enosys <nr>` del smoke con `BUSYBOX=1`. `sendfile` (40) tampoco
aparece: `bb cat /hello.txt` copia con `sendfile` y termina con
`bb: status=0`. Tampoco aparecen `ioctl` (16), `writev` (20), `fcntl` (72),
`rt_sigaction` (13), `rt_sigprocmask` (14) ni `getcwd` (79). `bb ls /` sigue
siendo diagnóstico en `interactive-smoke.py`, pero sus marcadores
(`hello.txt` y `bb: status=0`) están presentes. En el flujo manual `bb sh` +
`mount`/`umount` ya no aparece `kernel: enosys 89`: `readlink` (89/267) está
implementado, así que busybox puede consultar los enlaces de `/etc/mtab`; el
montaje y el desmontaje terminan bien.

`poll`/`ppoll` (7/271) y la familia `epoll` básica usan `fd_poll`: la consola
está lista en la dirección permitida, los ficheros regulares en ambas, y los
pipes informan de datos, espacio libre, EOF y peer cerrado. Si no hay ningún
descriptor listo, la llamada duerme con `Pending::Poll`/`Pending::Epoll` hasta
que un pipe cambia o vence el deadline; una señal entregable cancela con
`-EINTR`. Esto cubre el editor de línea de ash, que ya no depende de que el
`read` posterior bloquee.

Con el subconjunto de señales y el `SIGCHLD` real, ash interactivo ya completa
el ciclo de un applet externo: `bb sh` muestra `# `, `ls /` imprime el listado y vuelve al
prompt, `cat /hello.txt` imprime `hello from tmpfs`, `pwd` responde `/`,
`cd /tmp` + `pwd` responde `/tmp` y `exit` devuelve `bb: status=0` y
`kernel> `. El hijo llama a `rt_sigsuspend`; al exit del applet el padre recibe
el `SIGCHLD` pendiente, se despierta, ejecuta el handler de busybox, hace
`sigreturn` y `wait4` cosecha el zombie. El flujo de `bb sh` ya no registra
`sendfile` (40): `cat /hello.txt` copia con `sendfile`.

`build.sh` instala además cada applet útil como symlink relativo a busybox
(`bin/ls -> busybox`, `bin/cat -> busybox`, ...). `execve` resuelve esos
symlinks dentro del initramfs, así que `/bin/ls /` ejecuta de verdad el applet y
busybox imprime el listado (`dev etc hello.txt motd tmp`). El camino corto
`ls /` de ash sigue respondiendo `sh: ls: not found`: ash busca `ls` en el
`PATH` con `stat` contra el VFS/tmpfs, que solo expone el árbol de demostración
y no `/bin`; el initramfs solo se consulta en `execve`.

Con un applet externo, ash recupera el prompt como se describió arriba: el
bucle `while (!got_sigchld && !pending_sig) sigsuspend()` sale porque el kernel
entrega `SIGCHLD` y ejecuta el handler de busybox; `rt_sigreturn` restaura el
contexto. Al ejecutar un comando externo, ash usa `wait4` sin `WNOHANG` y queda
`Blocked` hasta que el hijo sale, sin polling ni busy-loop. `Ctrl-C`/`kill` ya
entregan `SIGINT`/`SIGTERM` y matan al applet por defecto; ash con handler
recupera el prompt. `Ctrl-Z` sobre un PTY detiene el grupo con `SIGTSTP` y
`jobs`/`bg`/`fg` funcionan sobre `wait4(WUNTRACED|WCONTINUED)`; `TIOCSWINSZ`
entrega `SIGWINCH`. No hay `siginfo`.

Limitaciones actuales:

- El quantum del timer no está calibrado y el scheduler es CFS-like sin
  deadline/EEVDF: usa `vruntime` y peso por nice, pero no hay syscall `nice`
  todavía (todos los procesos pesan `NICE_0_LOAD`), no mide el tiempo real de
  CPU (1 tick = 1 unidad), el quantum es fijo y SMP/runqueues por CPU siguen
  pendientes; `wait4`, los pipes, los PTY, eventfd, la red y el futex privado
  usan `Pending` y el hook de salida. La inanición está acotada por `vruntime`,
  no por una cota de latencia.
- `futex` cubre `WAIT`/`WAKE` y bitsets dentro del mismo tgid; sin futex
  compartido entre procesos, `REQUEUE`, `WAKE_OP`, prioridad heredada ni
  timeouts (no hay hrtimers). La robust list se guarda pero no se procesa en
  `exit`; los robust mutexes no se liberan todavía.
- `vfork`/`clone` se sirven como `fork`: no comparten address space ni
  suspenden al padre; los hilos usan `clone(CLONE_THREAD|CLONE_VM)`.
- Las señales 1..=64 tienen acciones, pending, entrega real y stop/reanudación
  por grupo, pero el modelo es un subconjunto: no hay `siginfo`, `sigaltstack`,
  señales síncronas de hardware ni `SA_RESTART`. El `sa_mask` del handler es
  simplificado (solo se restaura la máscara guardada) y la pila de señal se
  valida contra la ventana de usuario baja o alta, no contra las páginas
  mapeadas. Si la entrega de un handler falla, el pending se conserva.
- `poll`/`ppoll`/`epoll` soportan bloqueo y deadline, pero el timeout se mide
  en ticks del LAPIC sin calibrar (precisión de un tick, redondeo hacia arriba);
  `ppoll`/`epoll_pwait` ignoran la máscara de señales. La familia `epoll` es
  básica: sin `epoll_create` (213), `EPOLLET`, `EPOLLONESHOT`, `EPOLLEXCLUSIVE`
  ni anidamiento de epoll; `eventfd` ya se puede observar con `epoll_ctl` y
  `epoll_wait`, y solo existen `epoll_create1`, `epoll_ctl` y
  `epoll_wait`/`epoll_pwait`.
- La red usa una sola interfaz virtio-net legacy con configuración estática de
  QEMU user-mode (`10.0.2.15/24`, gw `10.0.2.2`, DNS `10.0.2.3`): no hay DHCP,
  DNS resuelto en kernel, IPv6, rutas múltiples ni `setsockopt`; `getsockopt`
  solo cubre `SOL_SOCKET` (`SO_ERROR`, `SO_TYPE`, `SO_DOMAIN` y `SO_PROTOCOL`).
  Los sockets son `AF_INET` `SOCK_DGRAM`/`SOCK_STREAM` cliente y servidor;
  `listen`/`accept`/`accept4` ya crean listeners y consumen handles aceptados
  de `kernel-net`, mientras `sendmsg`/`recvmsg` y `socketpair` devuelven
  `EOPNOTSUPP`. La dirección nula de `sendto`/`recvfrom` sobre TCP usa el
  stream conectado (no hay origen de datagrama). No hay `O_NONBLOCK` ni
  `MSG_DONTWAIT` para sockets: `recv`/`read` bloquean con `Pending::NetRead` y
  `accept` con `Pending::NetAccept`; el `SOCK_NONBLOCK` de `accept4` solo se
  guarda en el descriptor nuevo. TCP no tiene retransmisión, RTO, ventana
  dinámica, temporizadores ni reensamblado fuera de orden, y `send` acepta como
  mucho un MSS. La pila descarta fragmentos IPv4 y no implementa checksum UDP de
  salida.
- `execve` soporta ELF estáticos y dinámicos (`PT_INTERP`); un `ET_DYN` que no
  cabe en la ventana baja usa la ventana alta de main de 16 MiB (`xpm`), el
  intérprete dispone de 8 MiB y no hay COW/demand paging.
- `envp` se copia a la pila; la shell pasa `NULL`, pero bash/ld.so reciben un
  entorno mínimo cuando el fixture lo construye.
- Cada proceso tiene 64 descriptores como máximo (`FD_MAX`); no hay fds > 63.
  Los pipes usan un buffer circular (`VecDeque`) de 4 KiB, extremos con
  contadores de readers/writers y `Pending::PipeRead`/`PipeWrite` para el
  bloqueo. `readv`/`writev` sobre un pipe no duermen (devuelven `-EAGAIN` si no
  hay progreso); `poll`/`epoll` sí informan de datos disponibles y del espacio
  libre. No hay `splice`/`tee`; los FIFOs con nombre existen en tmpfs y
  comparten un `Pipe` por inodo, pero no admiten `O_RDWR` ni bloquean en
  `open` esperando al otro extremo.
- `fcntl` solo modela `FD_CLOEXEC`, `F_DUPFD`/`F_DUPFD_CLOEXEC`, `O_NONBLOCK`
  de pipes, PTY y eventfd y los flags básicos; no hay `F_SETLK`/`F_SETLKW`/`F_GETLK`,
  leases ni flags avanzados. `flock` (73) es independiente: cubre
  `SH`/`EX`/`UN`/`NB` con owner por open-file-description, bloqueo con
  `Pending::Flock` y liberación al cerrar el último duplicado; overlay, devfs y
  procfs no exponen `cache_id` y devuelven `-EOPNOTSUPP`.
- La consola tiene termios y winsize globales reales y cada PTY su propio
  estado; los procesos tienen `pgid`/`sid` y un terminal de control por sesión
  (`src/process/tty.rs`). `TIOCGPGRP`/`TIOCSPGRP` mueven el grupo de primer
  plano y `TIOCSCTTY`/`TIOCNOTTY` lo instalan o retiran. `Ctrl-C`/`Ctrl-\`
  generan `SIGINT`/`SIGQUIT` por `ISIG`, `Ctrl-Z` genera `SIGTSTP` y
  `kill`/`tgkill` entregan señales 1..=64; stop/reanudación y `jobs`/`bg`/`fg`
  funcionan sobre PTY. Las reglas de `setpgid` siguen simplificadas: no se
  comprueba que el hijo haya hecho `execve`.
- Los zombies solo se cosechan con `wait4`; si nadie espera, el slot queda
  ocupado (8 procesos como máximo). El reaping y `execve` liberan el root y los
  frames privados; las hojas `SHARED` las posee el page cache y solo se
  desenlazan.
- `munmap`/`mprotect` son reales en la región alta y `brk` al decrecer sigue sin
  liberar frames. La ventana baja es de 4 MiB, la región alta de 256 MiB, el
  intérprete de 8 MiB, el main alto de 16 MiB y `mmap` cubre el tramo hasta
  `USER_HIGH_MMAP_TOP` (~216 MiB menos una guard page); la tabla de VMAs es de
  256 entradas (`MAX_VMAS`), sin COW, sin writeback ni `MAP_SHARED` escribible.
- `fchdir` (81), `statfs` (137), `faccessat2` (439), `openat2` (437) y
  `fchmodat2` (452) siguen devolviendo `-ENOSYS`.
  `statx` (332), `readlink`/`readlinkat` (89/267), `mkdir`/`rmdir`,
  `mknod`/`mknodat` (133/259), `symlink`/`link`/`rename`, `chmod`/`chown`,
  `utimensat`, `flock` y las syscalls de xattrs ya están implementados. El VFS
  no sigue symlinks: los crea y `readlink` lee el payload, pero
  `stat`/`lstat`/`open` operan sobre el inodo del enlace; `execve` solo resuelve
  los `S_IFLNK` del initramfs (máximo 8 saltos, `..` acotado en `/`). Overlay
  implementa symlink, `hard_link`, `take_child`/`put_child` (rename de ficheros,
  `-EXDEV` en directorios) y xattrs con copy-up; ext4 sigue read-only. Un
  montaje `RDONLY` corta las mutaciones de ruta con `-EROFS`; `unlink`/`rmdir`
  no usan ese guard y dependen del driver. El `dirfd` real guarda la ruta del
  `FileObject` y puede quedar obsoleto si el directorio se renombra o cambia el
  montaje. `sendfile` (40), `writev`, `fcntl`, `ioctl`, `getcwd`, `chdir`,
  `rt_sigaction`, `rt_sigprocmask`, `rt_sigpending`, `rt_sigsuspend`,
  `rt_sigreturn`, `kill`, `tgkill`, `fsync`/`fdatasync` y la forma `futimens`
  de `utimensat` ya están cubiertos.
- tmpfs, overlay y 9p reportan uid/gid/nlink/atime/mtime/ctime reales (overlay
  delega en upper o lower; 9p los lee con `Tgetattr`); cpio, ext4, devfs y
  procfs conservan los defaults (`0/0/1/cero`). Los timestamps de tmpfs se
  inicializan a cero y no se actualizan en `write`/`truncate`: solo cambian con
  `utimensat`/`set_times`; la forma de ruta con `times == NULL`/`UTIME_NOW` los
  deja a cero en esta fase (la misma limitación alcanza a 9p, que recibe la
  época), mientras que `futimens` (`utimensat(fd, NULL, times, 0)`) aplica los
  tiempos explícitos al inodo abierto. Los
  xattrs existen en tmpfs (`user.*`, nombres de hasta 255 bytes, valor y lista
  de hasta 64 KiB, presupuesto de 64 KiB por inodo, `ENODATA` si falta) y en
  overlay (get/list del backing efectivo, set/remove con copy-up y copia de los
  xattrs lower; el copy-up falla si el backing no los soporta). ext4, cpio,
  devfs, procfs y 9p devuelven `-EOPNOTSUPP`/`-ENOSYS`. No hay permisos reales
  (los ids de proceso siguen siendo 0) ni se aplica `umask` a
  `open`/`create`/`mkdir`; tampoco `O_RDWR` de FIFO, `mknod` de
  char/block/socket, locks POSIX de `fcntl` ni resolución de symlinks en el path
  walk.
- `wait4` bloquea sin `WNOHANG` con `Pending::Wait`, acepta `WUNTRACED` y
  `WCONTINUED`, pero no hay `waitid` ni restart con `SA_RESTART` (una señal
  entregable devuelve `-EINTR`). Los filtros de pgrp (`pid <= 0`) comparan el
  `pgid` actual del hijo.
- `int 0x80` no participa en el cambio de tarea; `fork`/`execve`/`exit` usan la
  entrada nativa `syscall`.
- La pila de kernel por proceso es de 64 KiB y vive en el heap (se reserva
  una vez en `process::init` y no se libera). El loader usa un mapeador
  out-of-line (`user::map_page`) para no materializar varios `PageTable::new()`
  de 4 KiB en la pila.

### virtio-blk legacy

`virtio_blk::init()` se ejecuta en `kernel_main` justo después de `paging
active` y antes de crear procesos o entrar en userland. Nunca bloquea el boot:
si no hay dispositivo, `NotFound` se traduce en `kernel: virtio-blk none`; un
dispositivo moderno (`1AF4:1042`) o un BAR no utilizable se registra como
`kernel: virtio-blk error`.

El driver:

- escanea el bus 0 (dispositivos 0..32 y funciones 0..8 si `header_type` tiene
  el bit de multifunción) con `LegacyPciConfig` y busca `vendor=0x1AF4`,
  `device=0x1001`;
- exige BAR0 de I/O (`bit0=1`), toma la base `bar & !3` y activa I/O space y bus
  master en el registro `command` (`0x04`);
- resetea el dispositivo, hace `ACKNOWLEDGE|DRIVER`, lee e ignora las features
  del dispositivo, negocia features de driver 0 y no usa `FEATURES_OK` (no
  existe en legacy);
- selecciona la cola 0, lee su tamaño máximo y publica el PFN del `DmaBuffer`
  de 4 páginas (`phys >> 12`); lee la capacidad en sectores de 512 bytes y
  escribe `DRIVER_OK`;
- usa un layout de cola dimensionado con el `Queue Size` del dispositivo. QEMU
  reporta 256 entradas para virtio-blk legacy y el transporte legacy no permite
  negociar un tamaño menor, así que las 4 páginas se reparten como descriptor
  table en `0`, avail ring tras `size*16` alineada a 2, used ring alineada a
  4096, header de 16 bytes, área de datos de 4 KiB y status de 1 byte, todo sin
  solapes (14.369 bytes para 256 descriptores);
- por petición escribe la cadena `header -> data -> status`
  (`NEXT`, `NEXT|WRITE` solo en lectura, `WRITE`), el header
  `{type, reserved=0, sector}`, copia los datos, publica `avail.idx`, hace
  fence, notifica la cola 0 y hace polling del `used.idx` con un límite de
  10M iteraciones (`spin_loop`), sin IRQ;
- interpreta el status `0=OK`, `1=IOERR`, `2=UNSUPP`;
- `register_block_devices(capacity)` publica `vda` y las particiones primarias
  `vdaN` en devfs, con `vda` primero para que un disco sin tabla siga visible.

API pública: `init() -> KernelResult<(bus, device, capacity_sectors)>`
(idempotente), `read_sectors(sector, &mut [u8])`,
`write_sectors(sector, &[u8])`, `capacity_sectors()` y
`register_block_devices(capacity) -> KernelResult<Vec<String>>`, todas sobre
`SpinLock<Option<VirtioBlk>>`. Las transferencias exigen múltiplos de 512 bytes,
como máximo 8 sectores (4 KiB) y rango válido dentro de la capacidad. El
self-test de `init` lee el sector 0 y registra
`kernel: virtio-blk sector0=<hex>` con sus primeros cuatro bytes; después el
registro lee MBR/GPT y el driver no escribe nunca automáticamente.

Limitaciones: sin IRQ (polling), protocolo legacy exclusivamente (no modern
transport), solo LBA/sectores de 512, sin block layer genérico con buffer cache
(ext4 usa el adaptador `VirtioBlockDevice`), sin flush/ro/segmentos, una
petición en vuelo y el `DmaBuffer` no se libera (no hay API de free de frames
todavía). Los nodos de bloque son de solo lectura, sin major/minor real ni
eventos hotplug.

### ext4 read-only sobre virtio-blk

F3 integra `libs/ext4-ro` como filesystem real de solo lectura:

- `kernel-fs` expone `block::BlockDevice` y el adaptador `Ext4Fs`; el parser
  `ext4-ro` se compila como miembro del workspace raíz.
- `VirtioBlockDevice` implementa `BlockDevice` sobre el driver global: 512
  bytes por bloque, valida múltiplo/overflow y trocea la lectura en peticiones
  de <= 8 sectores (4 KiB).
- `vfs::mount_ext4(device)` monta la raíz ext4 (`ino` 2) en `/mnt` con
  `MountFlags::RDONLY`; `mount_ext4_disk` escanea MBR/GPT y prueba cada
  partición antes de caer al disco completo. `vfs::mount` también acepta
  `-t ext4 /dev/vda1 /dir` (o `vda1`) y resuelve la fuente en el registro de
  devfs. La validación y el I/O ocurren antes de tomar el lock del VFS; el
  `SpinLock` del parser protege dispositivo y metadatos.
- `init` lo intenta justo después de `virtio_blk::init()` y antes de
  `virtio_rng`/procesos: `kernel: ext4 mounted` (o `... mounted partition=N`) en
  éxito, `kernel: ext4 none` sin disco o con imagen no ext4, `kernel: ext4
  error` para fallos de I/O, timeout o memoria. Nunca bloquea el arranque.
- `ls /mnt`, `cat`, `stat`, `getdents` y `open` funcionan por el VFS normal;
  `write`/`create`/`mkdir`/`unlink`/`rmdir`/`truncate` devuelven `-EROFS`.

Limitaciones: sin escritura ni journal replay, sin caché de inodos/extents; el
auto-mount usa un solo dispositivo y una sola imagen, aunque `mount -t ext4`
puede montar otra fuente registrada. Las lecturas normales de ext4 no pasan por
el page cache (solo los mappings file-backed lo usan). El overlay es un driver
aparte (`kernel-fs/src/overlay.rs` y `overlay/{copy,links,xattr}.rs`), no una
capa sobre ext4. El smoke
`repos/kernel-tests/qemu/ext4-smoke.py` crea una imagen real de 16 MiB con
`mkfs.ext4 -d` y verifica `hello.txt`/`subdir` y `cat /mnt/hello.txt`.

### 9p read-write sobre virtio-9p

`virtio_9p::init()` busca el dispositivo legacy `1AF4:1009` (el moderno
`1AF4:1049` se rechaza), negocia `F_MOUNT_TAG`, lee el tag del device config y
publica una cola split de 7 páginas DMA con dos descriptores (request y
response) en polling. `kernel-fs::NinePFs` implementa el cliente 9P2000.L
read-write en `ninep.rs` (fachada), `ninep/proto.rs` (mensajes, reader/writer y
fids temporales) y `ninep/inode.rs` (`NinePInode`). Cubre
`Tversion`/`Tattach`/`Twalk`/`Tlopen`/`Tread`/`Treaddir`/`Tgetattr`/`Tclunk` y
las mutaciones `Tlcreate`, `Tsymlink`, `Tmknod`, `Treadlink`, `Tsetattr`,
`Tfsync`, `Tlink`, `Tmkdir`, `Trenameat`, `Tunlinkat` y `Twrite`, con `msize`
máximo 8192, fids temporales y errores `Rlerror`. Cada `Twrite` se trocea a
`msize - 23` bytes y cada `Tread` a `msize - 11`. El kernel monta la raíz en
`/host` con `MountFlags::empty`, de modo que el VFS reenvía creates, writes,
metadatos y rename al share. Sobre `/host`, `mount_persistent_overlay()` crea
`/host/root/{lower,upper,work}` (ignora `EEXIST`) y monta un `OverlayFs` en
`/persist`; el adaptador `OverlayBackingInode` normaliza `Abi(ENOENT)`/
`Abi(EEXIST)` a `NotFound`/`AlreadyExists` y trata `list_xattrs` no soportado
como lista vacía. El smoke `persist` arranca QEMU dos veces con el mismo share:
la primera escritura de `/persist/file.txt` aparece en `root/upper/file.txt` del
host y el segundo arranque la lee de vuelta.

`NinePInode` implementa `create`, `mkdir`, `mknod` (solo `S_IFREG` y `S_IFIFO`),
`unlink`, `rmdir`, `symlink`/`readlink`, `hard_link`, `rename`, `write`,
`truncate`, `set_mode`, `set_owner` y `set_times`; los xattrs siguen en
`NotSupported`. `rename` usa `Trenameat` y el par `filesystem_id` (el `fs_id`
del cliente) para devolver `EXDEV` fuera del montaje; `hard_link` usa `Tlink`.
La ruta de un `NinePInode` se captura al construir el wrapper: un rename no
reescribe los handles anteriores, que a partir de ahí fallan con `ENOENT` o
alcanzan el nombre nuevo si el servidor lo reutiliza (no hay dentry cache).

Logs: `kernel: 9p mounted rw tag=<tag>`, `kernel: 9p none` (sin dispositivo),
`kernel: 9p mount error`, `kernel: 9p error`, `kernel: persist overlay ok`,
`kernel: persist overlay error` y `kernel: persist overlay none`. Nunca bloquea
el arranque. Límites: sin xattrs nativos (el listado no soportado se ve como
vacío), `mknod` solo REG/FIFO, un fid por operación (sin caché de fids),
`UTIME_NOW` fija la época porque el VFS lo traduce a `{0,0}`, `fsync`/`fdatasync`
validan el fd y devuelven 0 sin enviar `Tfsync` al servidor (solo
`NinePFs::sync` lo hace sobre la raíz), sin page cache (`cache_id = None`,
`cache_sharable = false`) y sin virtio-fs. El smoke
`repos/kernel-tests/qemu/9p-smoke.py` primero lista y lee el share y después
entra en ash para crear `rw.txt`, `rwdir`, un symlink, un hard link, una FIFO y
`trunc.txt`, renombrar, aplicar `chmod 600` y `touch -d @1234567890`; al cerrar
QEMU verifica en el host el contenido, modo, mtime, `nlink`, la FIFO, el
directorio y la ausencia de los nombres viejos.

### virtio-rng legacy

`virtio_rng::init()` se ejecuta justo después de `virtio_blk::init()` y antes
de `process::init`/userland. Nunca bloquea el boot: sin dispositivo registra
`kernel: virtio-rng none`; un dispositivo moderno (`1AF4:1044`) o un BAR/cola
no utilizables se registran como `kernel: virtio-rng error` (el moderno deja
además `kernel: virtio-rng modern not supported`). El éxito se anuncia con
`kernel: virtio-rng ok`.

El driver:

- escanea el bus 0 con `LegacyPciConfig` buscando `vendor=0x1AF4`,
  `device=0x1005`; `0x1044` devuelve `NotSupported` con log y la ausencia de
  ambos devuelve `NotFound`;
- exige BAR0 de I/O (`bit0=1`), activa I/O space y bus master, resetea el
  dispositivo, hace `ACKNOWLEDGE|DRIVER`, lee e ignora las features del
  dispositivo, negocia features de driver 0 y selecciona la cola 0;
- lee el `Queue Size` real (debe ser potencia de dos y caber en el layout) y
  publica el PFN de un `DmaBuffer` contiguo de 2 páginas (8 KiB), con
  descriptor table en `0`, avail ring alineado a 2, used ring alineado a 4096
  y un buffer de datos de 256 bytes después del used ring, sin solapes
  (128 descriptores ocupan hasta el byte 5392);
- por petición escribe el descriptor 0 como `addr=data`, `len<=256`,
  `WRITE` y sin `NEXT`, publica `avail.ring[avail_idx % size] = 0`,
  incrementa `avail.idx`, hace fence, notifica la cola 0 y hace polling de
  `used.idx` con un límite de 10M iteraciones; al completar exige
  `used.len == len` e `id == 0` y copia los datos al buffer del llamante;
- `fill_random(&mut [u8])` trocea en peticiones de 256 bytes, mantiene
  `avail_idx`/`last_used` y devuelve `NotFound` si no se inicializó.

`getrandom` (318) intenta primero `virtio_rng::fill_random`; si el dispositivo
no existe o falla, usa el xorshift64* de siempre. No cambian `flags`, `EFAULT`
ni el caso `len == 0`.

Limitaciones: protocolo legacy exclusivamente (no `0x1044`/virtio 1.0), sin
IRQ (polling), una sola petición en vuelo (el `SpinLock` global serializa),
sin reutilización concurrente de la cola, sin CSPRNG certificado y el
`DmaBuffer` de 2 páginas no se libera (no hay API de free de frames todavía).

### Red: virtio-net, pila IPv4 y sockets

`virtio_net::init()` se ejecuta después de `virtio_rng::init()` y antes de
`net::init`/procesos. Busca `1AF4:1000` en el bus 0; un dispositivo moderno
(`1AF4:1041`) registra `kernel: virtio-net modern not supported` y devuelve
`NotSupported`. Exige BAR0 de I/O y bus master, negocia solo `VIRTIO_NET_F_MAC`,
publica dos `DmaBuffer` de 4 páginas (cola 0 RX, cola 1 TX) y lee la MAC de los
seis primeros bytes del device config. `init()` es idempotente. El wiring
registra `kernel: virtio-net mac=...`, `kernel: virtio-net none` o
`kernel: virtio-net error`; nunca bloquea el arranque.

El driver es síncrono y sin IRQ:

- la cabecera virtio-net legacy es de 10 bytes y se escribe a cero (sin
  offloads, GSO ni checksum);
- `send` publica un descriptor TX, notifica la cola 1 y hace polling del used
  ring con un límite de 10M iteraciones; un timeout marca `FAILED`;
- `recv` consulta el used ring RX, copia la trama sin los 10 bytes de cabecera,
  rearma el descriptor y notifica la cola 0; un buffer corto no detiene la cola;
- MTU 1500 y `MAX_FRAME_SIZE = 1514`; el layout se dimensiona con el Queue Size
  real (QEMU anuncia 256) y una sola operación está en vuelo por el `SpinLock`.

`net::init()` construye una única `NetStack<VirtioNet>` con la configuración
fija de QEMU user-mode: `10.0.2.15/24`, gateway `10.0.2.2` y DNS `10.0.2.3`.
`kernel: net ok` indica pila publicada; `kernel: net none` que no hay NIC;
`kernel: net error` que la inicialización falló. La pila (en `kernel-net`)
resuelve ARP, responde ICMP echo, mantiene colas UDP de 16 datagramas/64 KiB y
conexiones TCP activas y pasivas; `kernel/src/net.rs` añade `UdpSocket`/
`TcpSocket`/`NetSocket`, puerto efímero, peer, listeners, handles aceptados y
`Drop` que libera el puerto/handle.

Las syscalls 41-53 y 55 cubren `socket` (`AF_INET` `SOCK_DGRAM`/`SOCK_STREAM`,
`SOCK_CLOEXEC`/`SOCK_NONBLOCK` e `IPPROTO_TCP`/`IPPROTO_UDP`), `bind`,
`connect`, `listen`, `accept`/`accept4`, `sendto`, `recvfrom`, `shutdown`,
`getsockname`, `getpeername` y `getsockopt` (`SOL_SOCKET`); `sendmsg`/
`recvmsg`/`socketpair` devuelven `EOPNOTSUPP`. Sobre TCP, `sendto`/`recvfrom`
con dirección nula usan el stream conectado (`sendto` con dirección no nula da
`EISCONN`). `recv`/`read` bloquean con `Pending::NetRead` y `accept` con
`Pending::NetAccept`; `send`/`write` no bloquean y TCP acepta como mucho un MSS
por llamada. `kernel::net::poll` drena la NIC desde el timer, la salida de
syscall y el idle del scheduler, y `wake_net_waiters` despierta `NetRead`/
`NetAccept`/`Poll`/`Epoll`.

Limitaciones de red: una sola interfaz con configuración estática (sin
DHCP/DNS resuelto), sin `O_NONBLOCK`/`MSG_DONTWAIT` para sockets, sin
retransmisión/RTO/ventana dinámica, TCP con un MSS por `send`, sin IPv6, sin
`setsockopt` más allá de los valores guardados, `getsockopt` solo `SOL_SOCKET`
y sin reensamblado de fragmentos IPv4. La deuda detallada está en
`docs/tecnica/08-proximos-pasos.md`.

F3 integra ext4 read-only sobre virtio-blk en `/mnt`, con escaneo de
particiones MBR/GPT (`PartitionDevice`) y fallback whole-disk, y una demo
overlay en `/overlay` con whiteouts y copy-up. F3.1-a cierra la superficie local
de metadatos y enlaces para `xpm`: tmpfs implementa symlink/readlink, hard links
con `nlink`, rename vía `take_child`/`put_child`, `chmod`/`chown`/`utimensat` y
`stat`/`statx` reportan esos campos; el smoke `fsmeta` lo valida con busybox.
F3.1-b añade `dirfd` real en las variantes `*at`, xattrs `user.*` en tmpfs y
`flock` advisory con bloqueo real; el overlay gana symlinks y copy-up de
metadatos y el smoke `overlay` cubre `ln -s`, `readlink`, `chmod`, `chown` y
`touch -d`. `fsat` valida el `dirfd` real y `xattrflock` los xattrs y `flock`
(con wake entre padre e hijo). F3.1-c cierra `mknod`/`mknodat` y los FIFOs con
nombre: el smoke `mknod` valida ficheros regulares, FIFOs, tipos con
`newfstatat` e I/O no bloqueante; `overlay` amplía su cobertura con hard
links/`nlink`, rename de ficheros y `setfattr`/`removexattr` tras copy-up.
F3.2 cierra la red: virtio-net legacy, `NetStack` con ARP/IPv4/ICMP/UDP/TCP
cliente, la pila global con configuración de QEMU user-mode, los sockets 41-53
sobre `FdObject::Socket` y los smokes `net` (UDP echo) y `tcp` (TCP echo) con
`-netdev user` y virtio-net; después se añadieron eventfd y el ABI de socket
que necesita reqwest (`getsockopt`, flags de `socket`, `sendto`/`recvfrom`
sobre TCP con dirección nula) y F3.2-a/b cerró la sincronización, búsqueda e instalación HTTP de
`xpm` con el smoke `xpm-net`. F3.3-a cierra los nodos de bloque en el VFS
(`S_IFBLK | 0o660`, `vda`/`vdaN` y montaje ext4 por fuente), F3.3-b el 9p RO y
F3.3-c el 9p RW (`/host`, cliente 9P2000.L con create/write/rename y virtio-9p
legacy); después se cerró el camino local de `xpm` (main `ET_DYN` alto,
`fsync`/`futimens`, `getrandom` y lock de VMAs) y el overlay persistente
`/persist`. Quedan ext4 RW con journal, virtio-fs, la descarga/instalación de
paquetes `xpm` por HTTP (falla después de la extracción), TLS/GPG, `xpm-aur` y
DHCP y el resto de la pila de red. El overlay mantiene `EXDEV`
al renombrar directorios, no unifica alias lower que nunca se copiaron y no usa
el workdir; los FIFOs no admiten `O_RDWR` y `mknod` solo crea ficheros regulares
y FIFOs.

F2 y F2.1 cubren `poll`/`ppoll`, la familia `epoll` básica, región alta, VMAs,
`mmap`/`munmap`/`mprotect` reales, page cache compartida con pins por PTE,
`CpioFs` en `/usr`/`/lib`/`/lib64`, block layer MBR/GPT, `mmap` file-backed
compartido o con copia privada, loader dinámico (`PT_INTERP`, `AT_PHDR`/
`AT_BASE`, ventana alta de main y pila alta de 8 MiB), bash/coreutils
dinámicos, `/proc` dinámico,
PTY/`/dev/pts` con bloqueo de E/S, job control completo de PTY y pthreads
básicos. Quedan `epoll` avanzado, `rseq`/`pselect` completos, robust list sin
procesar y `clone3`. Límites de hilos: máximo 8 slots, exec solo desde el
líder. Higher-half y SMP siguen pendientes; el heap tiene `alloc`/`free` reales
y el reaping/exec liberan address spaces.

### KMA-M0: módulo de demostración

El crate embebe `repos/kernel-libs/kma/fixtures/demo.kmod` y lo ejecuta una vez, después de
activar CR3 y aparcar las APs, antes de virtio-blk. `kernel-core::kma` parsea
con `repos/kernel-libs/kma`, exige ABI 1.0, `vermagic = 0x4b4d4130`, cero imports y un único
`kma_module`; mapea `.text` RX, `.rodata`/`.kma.meta` R y `.data`/`.bss` RW en
una ventana propia (slot PML4 288), aplica las relocaciones locales, llama a
`init` (debe devolver `0x4b4d41`), llama a `exit` y libera tablas y frames. No
hay firmas Ed25519 (KMA-M1), imports, scheduling de módulos ni descarga en
caliente real.

Logs: `kernel: kma loaded name=kma-demo relocs=3`, `kernel: kma
init=0x4b4d41`, `kernel: kma exit=ok`, `kernel: kma unload ok`; un fallo emite
`kernel: kma error <motivo>` y el arranque continúa. Contrato completo en
`kernel-core/docs/tecnica/05-kma-m0.md`; smoke en
`repos/kernel-tests/qemu/kma-smoke.py`.

## Build y test

```bash
source scripts/env.sh

# Host (lib + tests, 498 tests de host; 1393 en el workspace)
cargo test -p kernel

# Kernel bare-metal (librería)
cargo check -p kernel --target x86_64-unknown-none
cargo clippy -p kernel --target x86_64-unknown-none -- -D warnings

# Stub UEFI + imagen + QEMU
cargo xtask uefi
cargo xtask image
cargo xtask run

# KBI: initramfs embebido en la sección .kavrion del propio PE
repos/kernel-tests/qemu/build-kbi.sh esp/EFI/BOOT/BOOTX64.EFI \
  repos/kernel-tests/userland/build/initramfs.cpio /tmp/kbi.efi
mkdir -p /tmp/kbi-esp/EFI/BOOT
cp /tmp/kbi.efi /tmp/kbi-esp/EFI/BOOT/BOOTX64.EFI
repos/kernel-tests/qemu/boot-smoke.sh /tmp/kbi-esp
```

El arranque KBI no necesita `initramfs.cpio` en la ESP: el stub copia la
sección `.kavrion` a su heap antes de `ExitBootServices` y el kernel registra
`kernel: initrd len=<n>`. Sin sección embebida se mantiene el camino anterior
(`EFI\BOOT\initramfs.cpio`, con `initrd: file size=<n>` en serie). El contrato
completo y el comando `objcopy` con VMA ajustada están en
[`kernel-libs/docs/tecnica.md`](../kernel-libs/docs/tecnica.md) §6 y en
[`kernel-tests/qemu/README.md`](../kernel-tests/qemu/README.md).

El boot smoke está en `../kernel-tests/qemu/boot-smoke.sh ../../esp`; el de la
consola de framebuffer, que exige `kernel: fbcon ok`, `kernel> ` y el eco de
`clear` + `echo FBCON_PROBE_12345`, en
`python3 ../kernel-tests/qemu/fbcon-smoke.py ../../esp` (la matriz lo ejecuta
por defecto con `FBCON=1` y lo omite con `FBCON=0`). La prueba interactiva
(ls, cat, pid, fork/wait, fork/exec/wait y exit) en
`python3 ../kernel-tests/qemu/interactive-smoke.py ../../esp`, el smoke ext4
en `python3 ../kernel-tests/qemu/ext4-smoke.py ../../esp`, el de UDP sobre
virtio-net en `python3 ../kernel-tests/qemu/net-smoke.py ../../esp`, el de TCP
cliente en `python3 ../kernel-tests/qemu/tcp-smoke.py ../../esp`, el de
`poll`/`epoll` en `python3 ../kernel-tests/qemu/poll-smoke.py ../../esp`, el de
overlay en
`python3 ../kernel-tests/qemu/overlay-smoke.py ../../esp` (copy-up, symlinks y
metadatos, hard links/NLINK, rename de ficheros y setfattr/removexattr), el de
metadatos y enlaces en `python3 ../kernel-tests/qemu/fsmeta-smoke.py ../../esp`,
el de `dirfd` real en `python3 ../kernel-tests/qemu/fsat-smoke.py ../../esp`, el
de xattrs y `flock` en `python3 ../kernel-tests/qemu/xattrflock-smoke.py
../../esp`, el de `mknod`/FIFOs en
`python3 ../kernel-tests/qemu/mknod-smoke.py ../../esp` y el de región alta en
`python3 ../kernel-tests/qemu/high-smoke.py ../../esp`,
el de ficheros mapeados en `python3 ../kernel-tests/qemu/filemap-smoke.py
../../esp` (exige `filemap: share ok` cuando el `CpioFs` está montado), el
dinámico en `dyn-smoke.py`, bash en `bash-smoke.py`, PTY en `pty-smoke.py`, job
control en `job-smoke.py` y `ptyjob-smoke.py`, pthread en `pthread-smoke.py`,
particiones MBR/GPT en `partition-smoke.py` y 9p RW en `9p-smoke.py` (fase de
lectura más create/mkdir/symlink/hard link/FIFO/rename/chmod/truncate y
verificación del share en el host). El smoke local de `xpm` (`xpm-smoke.py`)
instala un paquete pequeño en `/tmp/xpmsmoke/root` y exige `xpm 0.1.1`,
`XPM-VERSION=0`, `XPM-INSTALL=0`, el symlink y el payload; el binario, las libs
y el paquete viven en la caché externa del workspace, no en este repo. El smoke
HTTP (`xpm-net-smoke.py`) sirve un repositorio temporal por HTTP en
`0.0.0.0:45680`, ejecuta `xpm -Sy` (descarga `xaudit.db`) y
`xpm -Ss xaudit-hello`, y exige la entrada `xaudit/xaudit-hello 1.0.0-1`; no
cubre la descarga/instalación de paquetes, que sigue fallando después de la
extracción. El de persistencia (`persist-smoke.py`) arranca QEMU dos veces sobre
el mismo share 9p y verifica `root/upper/file.txt` en el host y su lectura tras
el reinicio. La matriz ejecuta `net`, `tcp`, `fsmeta`, `fsat`, `xattrflock`,
`mknod`, `9p`, `xpm`, `xpm-net` y `persist` por defecto (`NET=1`, `TCP=1`,
`FSMETA=1`, `FSAT=1`, `XATTRFLOCK=1`, `MKNOD=1`, `NINEP=1`, `XPM=1`,
`XPMNET=1`, `PERSIST=1`); el valor `0` omite cada uno. La última matriz
funcional completa (TCG y arranque KVM, incluidos `xpm`, `xpm-net`, `persist`,
`net`, `tcp` y `9p`) quedó en verde; la captura de pantalla se valida aparte.

## Documentación

- [`docs/README.md`](docs/README.md): portal, estado y por dónde empezar.
- [`docs/tecnica.md`](docs/tecnica.md): índice de la documentación técnica y
  orden de lectura.
- [`docs/tecnica/`](docs/tecnica/): detalle por dominio (arranque/ABI,
  procesos/scheduler/señales, memoria/page cache, IPC/terminal/red, VFS/fds,
  virtio y red, testing y próximos pasos).
- [`docs/estructura.md`](docs/estructura.md): árbol, responsabilidades, dónde
  añadir código/tests y límites del repo.

## License

Doble licencia: GPL-3.0-or-later o comercial Kavrion - X - Xscriptor. Copyright (C) 2026 Kavrion - X - Xscriptor <x@xscriptor.com>. See `LICENSE`, `LICENSE-GPL-3.0` and `COMMERCIAL.md`.

## Workspace

This repository is part of the Kavrion kernel workspace. Cross-repo crates use
sibling path dependencies (`../kernel-*`); check out the full workspace to build.
