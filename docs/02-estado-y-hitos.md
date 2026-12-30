# 02 — Estado y hitos

El detalle canónico por fase está en [docs/README.md](README.md) (Estado verificado)
y la deuda viva en [tecnica/08-proximos-pasos.md](tecnica/08-proximos-pasos.md).

## Actualización 2026-12-30

Cierre A–E: H7/H8/M2, IOMMU/DMA estricto (e1000e/NVMe/xHCI + faults +
RMRR/ATSR), ASLR usuario, fuzz determinista y correcciones proc-fd/xattr están
aplicados; `mmio_mapper` está en `repos/core`; `systemd-tmpfiles --create`
devuelve rc=0. Validación: 3251 tests host (0 failed, 7 ignored), fmt/clippy
host/bare-metal/UEFI, builds release, QEMU boot/compositor/IOMMU y libvirt
`live`/`auto`/`installed` con ISO reproducible
`out/kavrion-online-final5/` (SHA-256 `d25cac3d...`). Los párrafos fechados
2026-12-29 y anteriores se conservan como registro histórico.

## Estado

**Refactor ABI Fase 2/3, extracción/neutralización de semántica Linux residual
y KNA-1 (2026-12-29).** El contrato neutral KNA-1 vive en `repos/abi`
(`kavrion-abi`, 37 tests) con `Timespec`, escalares, `CLOCK_*`,
`PeerCredentials`, metadata FS (`FileKind`/`FileMetadata`/`FsDirEntry`),
`seek`, flags/handles/IPC/syscall/VM (`IpcHub`, `VmMapRequest`, `TimerSpec`);
todos los layouts POSIX/Linux (`Timeval`, `Itimerval`, `Itimerspec`, `Termios`,
`WinSize`, `Rlimit`, `UtsName`, `SockaddrIn`, `SigEvent`, `SignalfdSiginfo`)
están en `repos/abi-linux/src/structs.rs`. Los servicios neutrales se extrajeron
a `repos/services` (`kernel-services`, 773 tests), con APIs/hooks neutrales de
red (`kernel_net::network`, `SocketOption*`, `AuxData`/`SocketRights`,
`MessageSocket`), DRM/input (`InputDeviceOps`/`InputEventCodec`/`DrmIoctlHook`/
`DrmEventCodec`, lifecycle/VT y nodos configurables), proceso/exec/señales/file
caps (`Resource`/`ResourceLimit`, `WaitSelector`/`WaitOptions`/`Wait4Options`/
`ProcessExitStatus` sin máscaras POSIX, `SignalOrigin`, `ImageFormat`/
`AuxvProfile`/`ScriptInvocationHook`, `ExecPolicyHook`/`FilePrivilegeReader`),
scheduler neutral (`DEFAULT_WEIGHT`/`weight_for_priority`/
`set_priority_weight_hook`), VMA W+X (`set_exec_map_policy`), umask neutral 0
(`set_default_umask`), fachada `kernel_core::arch` (`TaskFrame`, `USER_BASE`,
`USER_LIMIT`), hooks VFS/montaje (`set_root_layout_hook`,
`set_virtual_mount_hook`, `set_unmount_hook`, `set_mount_authorization_hook`,
`set_mknod_authorization_hook`, `set_capability_gate_hook`,
`set_socket_node_mode_hook`), FD neutral (`SealSet`/`SealCodec`, `EventfdFlags`,
`NamespaceKind`, `fd_block_device`, `PendingPeerAddress`/
`set_pending_address_writer`, `Inode::is_terminal`), terminal
(`TerminalConfig`/`ControlChar(s)`/`WindowSize`/`FlushQueue`, keymap en
`console/keymap.rs`), poll/select (`Readiness`/`Interest`/`EpollOp`), SysV IPC
solo tipos/hooks y klog ring (`LogRecord`), más `process::result`,
`process::policy`, `signals`, signalfd/inotify, timerfd, `CURRENT_ABI` y feature
`test-support` (y catálogo de nodos Linux de host solo de test en
`vfs/state/test_support.rs`). La personalidad Linux opcional en
`repos/abi-linux` (880 tests = 60 contrato + 820 adaptador, 60 standalone)
aloja contrato, `dispatch/` (más de 130 archivos `.rs` con uAPI de
red/netlink/rtnetlink, DRM/input/master-auth, proceso/exec/ELF64/CFS/cred,
montajes, consola, poll/select, SysV IPC y klog), `seccomp/`, `signal_frame.rs`,
`security_uapi/`, `linux_views/` (`proc`, `sysfs`, `cgroup2`, `devfs`,
`devpts`, `kmsg`, `uapi`) y `user_runtime/` (`user-runtime`).
`dispatch::install_kernel_hooks()` (incluye `io::install_device_policy()` y
hooks de red/exec/FS) y `linux_views::install()` instalan hooks/vistas;
`linux_entry::install()` instala layout Linux/`LINUX_FMASK=0x257fd5`/hook
int80/`AllowUser`; en nativo se instalan `SyscallEntryLayout::NEUTRAL` y
`WriteExecutePolicy::Strict`. La composición `kernel` es delgada: registra
`NativePersonality` siempre y `LinuxPersonality` solo con la feature
`abi-linux`, enruta por `AbiId` con match directo sobre la cache `CURRENT_ABI`
y su dispatcher nativo KNA-1 implementa VERSION/EXIT/YIELD/TASK_SELF/
CONSOLE_WRITE/TIME_*/HANDLE_*/CHANNEL_*/EVENT_WAIT/VM_*/FS_*/TIMER_* (solo
`TASK_SPAWN` reservado). El build por defecto es native-only
(`default = ["abi-native"]`, sin `abi-linux`): `src/native.rs` ejecuta el init
nativo de línea; el perfil Arch-compat activa `--features abi-linux` y fija
PID 1 a `AbiId::LINUX`. `repos/user` (`kernel-user`, 22 tests) es userland
nativo KNA-1 sobre `kavrion-abi`; el runtime Linux se movió a
`abi_linux::user_runtime`. `kernel-core` (252 tests lib + 29 de arquitectura)
tiene `WriteExecutePolicy::{Strict,AllowUser}` (default de librería `Strict`;
`AllowUser` solo lo instala `abi-linux/src/linux_entry.rs`),
`SyscallEntryLayout` configurable, `int 0x80` neutral y
`repos/core/tests/architecture.rs` ampliado a 29 tests que escanea también
`kernel-services` e imports reales. Validación del corte: workspace 3251
passed, 0 failed, 7 ignored (`kernel` 5 por defecto y 5 con `abi-linux`;
`kavrion-abi` 37; `abi-native` 3; `abi-linux` 880 = 60 contrato + 820
adaptador; `kernel-core` 252 lib + 29 arquitectura; `kernel-services` 773;
`kernel-fs` 289; `kernel-net` 169 = 82 unit + 87 integración; `kernel-gfx` 91 =
65 unit + 26 integración; `kernel-drivers` 406; `kernel-user` 22;
`kernel-tools` 6; `kernel-boot` 3; `kernel-libs` 62; `ext4-ro` 120;
`free-list-alloc` 15; `kna` 88 + 1 doctest); `cargo fmt --check`, clippy host
(`--workspace --all-targets`), clippy bare-metal default/`abi-linux` y clippy
UEFI (`--features uefi,abi-linux --bin kernel-uefi`) OK; builds release
`x86_64-unknown-none` y UEFI Arch-compat OK; `cargo tree -p kernel` sin
`abi-linux` por defecto y con la feature lo incluye; `repos/packaging/tests/run.sh`
OK; `repos/tests/userland/build.sh` por defecto rc=2 y con `KAVRION_ABI=linux`
build+cpio OK. En el cierre 2026-12-30 se ejecutaron smokes QEMU/libvirt/E2E y se construyó la ISO reproducible `out/kavrion-online-final5/`/`final6` (ver HANDOFF).
Deuda restante: modelo POSIX de proceso en services (`session`/`tty`/`fork`),
DAC chmod/chown en `vfs/permissions.rs`, opciones tmpfs en `fd/mount.rs`,
rutas/sysfs DRM, `ping_group_range` (movido a `abi-linux`), comentarios `CLONE_NEWUTS`, catálogo de
test, `abi-linux.toml signed=false`, `TASK_SPAWN`/KNA nativa pendiente,
reloj/timers KNA con polling/yield, `kavrion-abi` con `Timespec`/`CLOCK_*`,
ARM/aarch64/microkernel y release firmado/hardware físico. Los hitos y conteos
siguientes son históricos de cortes anteriores.

**F0 completo; F1 funcionalmente cerrado; F2 y F2.1 cerrados; F3.1-a/b/c,
F3.2 (red virtual), F3.2-a/b (sincronización, búsqueda e instalación HTTP de
`xpm`), F3.3-a/b/c y F3.4 (xpm local y `/persist`) cerrados. F4.1 en curso:
`/dev/dri/card0` (y desde wave-1 `/dev/dri/renderD128`) con backend DRM de memoria, ioctl dumb-scanout y mmap
`MAP_SHARED` de frames ya funciona en QEMU; virtio-gpu queda como siguiente
backend detrás del mismo nodo.** El camino local
de `xpm` quedó cerrado: el binario 0.1.1 (8.5 MiB, `ET_DYN` PIE) carga en la
ventana alta de main, `fsync`/`fdatasync` y `futimens` funcionan, `getrandom`
acepta los flags estándar y el overlay persistente `/persist` sobrevive a un
reinicio; los smokes `xpm` local, `xpm-net` y `persist` están en verde. La
sincronización y búsqueda HTTP de la base de datos también funciona (`xpm -Sy` descarga
`xaudit.db` y `xpm -Ss` lista `xaudit/xaudit-hello 1.0.0-1` contra un mirror
local en QEMU user-net), y la descarga/instalación de paquetes por HTTP está integrada (F3.2-b);
el gate F5 de entrada añade el fallback xHCI para `/dev/input/event0`
(`qemu-xhci` + `usb-kbd`, `xhci-input-smoke`), conservando virtio-input cuando
está presente, y el fallback de red e1000e (`8086:10d3`, `NetStack<Nic>`,
`e1000e-smoke` sin virtio-net) manteniendo virtio-net como primera opción;
el inventario ACPI/DMAR integra `AcpiTables` (FACP/DSDT/SSDT), el parser
`Dmar` (DRHD/RMRR/ATSR) y el remapping VT-d real: `repos/services/src/iommu.rs` crea
root/context tables y un SLPT identidad de 48 bits, habilita TE y registra
faults; `iommu-smoke.py` exige `iommu remap ok` y `nvme-smoke.py` con
`IOMMU_DEV=1` valida DMA traducido. Además, AML mínimo resuelve `\_S5` y el
kernel apaga por ACPI (`poweroff`, `aml-poweroff-smoke.py`), e1000e usa MSI-X
(vector 0x50) con IRQ real, y las APs quedan online con IPIs y TLB shootdown
(`ap online`, `ap ipi ok`, `tlb shootdown ok`). Sin interrupt remapping ni
remapping por dispositivo;
TLS/GPG se validan con smokes locales y `xpm-aur` tiene cobertura tier 0. El
servidor TCP pasivo expone `listen`/`accept`/`accept4` sobre `kernel-net`; DHCP,
ext4 RW y `/persist` también están integrados. El AUR real, los builds en
chroot, virtio-fs y el mirror HTTPS externo siguen pendientes. El stub compila
como PE32+ y arranca en OVMF.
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
kernel: cpu ok
kernel: syscall ok
kernel: framebuffer 1280x800 stride=5120 format=2
kernel: fbcon ok width=1280 height=800 cols=160 rows=16
kernel: memory free_mib=1993 frames=510394
kernel: initrd len=21504
kernel: paging root=0x0000000000100000 pages=48 user=1
kernel: acpi fadt ok
kernel: acpi madt cpus=2 entries=9
kernel: acpi mcfg entries=1
kernel: acpi tables=6 dsdt=yes ssdt=0
kernel: iommu dmar none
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

## Hitos por fase

La aceptación F1
(busybox/ash, señales, scheduler preemptivo, VFS/fds y virtio legacy) está
cubierta por los smokes de `kernel-tests`; F2 cubre terminal, metadatos,
`poll`/`ppoll`, la familia `epoll` básica, la región alta de usuario de 4 GiB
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
por inodo con `O_RDONLY`/`O_WRONLY` y `O_NONBLOCK` (después se añadió `O_RDWR`
con `PipeDual`). El
overlay soporta hard links con copy-up, rename de ficheros con whiteouts y
xattrs; el rename de directorios sigue devolviendo `EXDEV`. F3.2 cerró la red:
virtio-net legacy, `NetStack` con ARP/IPv4/ICMP echo/UDP/TCP cliente, la pila
global con configuración fija de QEMU user-mode y los sockets 41-53 sobre
`FdObject::Socket`, con smokes `net` y `tcp`. F3.3-a cerró los nodos de bloque:
`kernel_fs::devfs` mantiene un registro global (`register_block_device`,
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
descarga/instalación de paquetes `.xp` por HTTP está integrada (F3.2-b);
TLS/GPG se validan con smokes locales y `xpm-aur` tiene tier 0. Quedan el
journal de ext4, virtio-fs y el AUR real; en 9p no hay xattrs nativos,
`mknod` solo crea REG/FIFO, cada operación usa un fid temporal, `UTIME_NOW` fija
la época (limitación del VFS), `fsync`/`fdatasync` validan el fd y devuelven 0
sin enviar `Tfsync` al servidor, y los wrappers creados antes de un rename
quedan obsoletos. En la superficie local siguen `mknod` de
char/block/socket, el rename de directorios overlay, la unificación de alias
lower no copiados, el `dirfd` con ruta obsoleta tras rename de directorio, la
  tabla de conflictos de los locks POSIX de `fcntl` (la validación ya existe) y
  `faccessat2`/`fchmodat2`; `openat2` v0 ya acepta la máscara `RESOLVE_*` y la
  delega al path walker existente (best-effort).

## Cierre de F2, F2.1 y F3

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
paquetes `xpm` ya está integrada (F3.2-b), TLS/GPG se validan con smokes y
`xpm-aur` tiene tier 0; quedan el AUR real/builds en chroot y la deuda de red
(renovación DHCP/DNS, retransmisión/ventana TCP, IPv6). El overlay mantiene `EXDEV`
al renombrar directorios, no unifica alias lower que nunca se copiaron y no usa
el workdir; los FIFOs admiten `O_RDWR` y `mknod` solo crea ficheros regulares y
FIFOs.

F2 y F2.1 cubren `poll`/`ppoll`, la familia `epoll` básica, región alta, VMAs,
`mmap`/`munmap`/`mprotect` reales, page cache compartida con pins por PTE,
`CpioFs` en `/usr`/`/lib`/`/lib64`, block layer MBR/GPT, `mmap` file-backed
compartido o con copia privada, loader dinámico (`PT_INTERP`, `AT_PHDR`/
`AT_BASE`, ventana alta de main y pila alta de 8 MiB), bash/coreutils
dinámicos, `/proc` dinámico,
PTY/`/dev/pts` con bloqueo de E/S, job control completo de PTY y pthreads
básicos. `clone3` (435) cubre el subconjunto de systemd: `clone_args` de
64/80/88 bytes, fork/hilo y `CLONE_PIDFD`. Quedan `epoll` avanzado,
`rseq` real (`EOPNOTSUPP` tras validar), `pselect` completo, robust list sin
procesar y los namespaces restantes/
`CLONE_INTO_CGROUP` de `clone3`. Límites de hilos: máximo 2048 slots (PID 1 y
2047 hijos/hilos), exec solo desde el líder. Higher-half y SMP siguen pendientes; el heap tiene
`alloc`/`free` reales y el reaping/exec liberan address spaces.


## F5 y F6 (2026-12-13)

F5 quedó cerrado en VM: NVMe, xHCI/HID, e1000e, MSI-X, VT-d con interrupt
remapping y dominios por BDF, AML/poweroff, APs online, KMA-M1/M2 y release
`xtask dist --with-kbi`. F4.4 (Mesa/EGL) sigue diferido.

F6 cierra el arranque de systemd 262 sobre el rootfs Arch: `chroot` y exec
desde el VFS, `inotify`, `waitid`, `memfd_create` con `ftruncate` y
`F_ADD_SEALS`, netlink `KOBJECT_UEVENT` con cola, grupos 1/2/3, envio
usuario-usuario unicast/multicast y snapshot de dispositivos, `recvfrom`/
`recvmsg` de netlink con `sockaddr_nl` real y `SCM_CREDENTIALS`, `epoll_ctl`
que rechaza ficheros regulares con
`EPERM`, `mkdir` que devuelve `EEXIST` sobre la raíz de un montaje y cgroup2
que acepta `chmod`/`chown`/`O_TRUNC`. La cadena de ejecución ya funciona
(capabilities/ambient caps, credenciales, `close_range`, `clone3` con pidfd y
`vfork` con pila): los generadores salen con 0 y `systemd-executor` executa
`/proc/self/fd/9`. El arranque multiusuario con udevd usaba 32 slots de
proceso/hilo (hoy ampliados a 256), `fork`/`clone` devuelven `-ENOMEM` solo con la
tabla llena (nunca `-EAGAIN` por falta de hueco) y `execve` acepta hasta 128
`argv` y 256 `envp` con cadenas de hasta 4096 B.

El cuelgue del executor/loader era un **auto-deadlock del VFS**: el backend de
`fdinfo` consultaba la tabla de montajes durante el path walk, que ya tenía el
lock, al resolver `/proc/self/fdinfo/N`. Se corrigió con una instantánea
`mount_table_try` no bloqueante y el executor ya no se cuelga.

La API nueva de montaje (`fsopen`/`fsconfig`/`fsmount`/`move_mount` y
`open_tree`/`mount_setattr`; `fspick` devuelve `-EOPNOTSUPP`) está implementada
en `syscall/mount_api.rs` y `fd/mount.rs`: `systemd-executor` monta el
credentials fs de journald, udev y tmpfiles sin errores `CREDENTIALS`, abre el
directorio con `openat(mount_fd, ".")` antes de moverlo y aplica `ro` con
`CMD_RECONFIGURE`; `fsconfig` aplica las opciones `tmpfs mode=`/`size=`/`uid=`/
`gid=`/`nr_inodes=`. El `mount`/`umount2` clásicos resuelven rutas dentro del
`chroot`, operan en el namespace de montaje del proceso (`unshare`/`setns` de
`CLONE_NEWNS`) y `/proc/self/mountinfo` tiene
notificación de cambios por generación para el monitor epoll edge-triggered de
libmount. El primer campo de cada línea de `mountinfo` es el mismo
`MountPoint::id()` que publica `statx(STX_MNT_ID)`, por lo que
`dev_is_devtmpfs()` de systemd queda alineado tras remontar `/mnt`; los tests
host de `proc_backend` comparan ambos valores para el mismo path y para el caso
de `chroot`.

El smoke **Multi-User System** está **verde en imagen release** (KVM):
`Systemd 262` monta todo, `journald` y `udevd` arrancan, udev procesa el
snapshot de uevents y crea `dev-ttyS0.device` (`Found device /dev/ttyS0`),
`serial-getty@ttyS0.service` inicia sesión con autologin root y `/dev/ttyS0`
da una shell interactiva (`uid=0`, `tty` = `/dev/ttyS0`, prompt
`[root@kavrion ~]#`). Tiempos de referencia del corte 2026-12-14: ~42 s de
pared en modo contenedor y ~60 s en `F6_SYSTEMD_NOCONTAINER=1` con login (el
corte vigente 2026-12-17 baja a ~28 s con la caché de directorios de ext4).
`filemap-smoke.py` también es
verde. La imagen debe compilarse con `cargo xtask image --release`: en debug el
kernel es demasiado lento para el arranque completo.

Bloque wave-1 (2026-12-15): `mremap`, `fchdir`, `splice`, `ioprio_set`/
`ioprio_get`, `EPOLLET` por registro y `EPOLLONESHOT` con rearme por `MOD`,
inotify real por identidad `(fs_key, ino)` (sin shim), hook de `cgroup.events`,
DRM/KMS extendido con `/dev/dri/renderD128`, plano primario, propiedades/blob,
`MODE_ATOMIC` y eventos vblank, y evdev extendido con grab por open y reloj.
`kernel-fs` añadió permisos POSIX DAC, namespaces de montaje clonables,
atributos/árboles de montaje y tmpfs `mode=`/`size=`; en `kernel` ya hay glue
DAC (`vfs/permissions.rs`) y tanto el montaje clásico como `fsconfig` aplican
las opciones de cadena.

Oleadas posteriores (2026-12-15): `unshare`/`setns` de montaje por proceso,
`open_tree`/`mount_setattr`, seccomp BPF, file capabilities y permisos VFS;
`cgroup.events` con `IN_MODIFY`, inotify real sin shim; netlink `ROUTE` con
provider del kernel; `KmaManager` integrado en el arranque; TPM 2.0 CRB con
PCR 16, `/dev/tpm0` y `/sys/class/tpm/tpm0`; y región alta de 4 GiB con
`MAX_VMAS = 65536` (tabla bajo demanda con fusión de adyacentes compatibles). Mesa/Wayland y los smokes de laboratorio
`mesa-smoke.py`/`wayland-smoke.py` pasan sin shim (`F6_SYSTEMD_SHIM=0`,
`WAYLAND_SMOKE_SHIM=0`), igual que `sandbox-smoke.py`, `tpm-smoke.py` y
`secureboot-smoke.py`; no están cableados en `matrix-smoke.sh` (salvo `KMA=1`
opcional). La deuda detallada está en
[`11-deuda-y-limites.md`](11-deuda-y-limites.md).

## Oleada de red/arranque/integración (2026-12-17)

**Red, netlink y sysfs.**

- Netlink/route: dumps, ACK/DONE, mutaciones, grupos, opciones y
  `NETLINK_GENERIC`; el ACK devuelve el `nlmsg_pid` del emisor; el provider
  describe la NIC activa; el dispatch tolera padding de ceros y un último frame
  no alineado (iproute2); Ethernet físico ya no publica
  `IFLA_INFO_KIND=ether`.
- Sysfs/uevent: `lo` (ifindex 1, `ARPHRD_LOOPBACK`) y `eth0` (ifindex 2);
  `IFINDEX` aparece en `/sys/class/net/*/uevent` y en el snapshot
  `NETLINK_KOBJECT_UEVENT`.

**Arranque y hilos.**

- Poll/epoll en hilos: el completion usaba el slot del hilo en lugar del líder;
  corregido con `resource_slot_for` en `process/table.rs` y usado en
  `process/pending/{complete.rs,deadline.rs}`. Eliminó el crash
  GLib/NetworkManager (`iks->is_bored`) y falsos `POLLNVAL`.
- initramfs (`repos/packaging/initramfs/init.c`): copia `/etc/resolv.conf`
  del initramfs a `/mnt/etc/resolv.conf`; el `argv` de `kavrion-init` lleva
  terminador NULL (el defecto anterior causaba `execve` rc=-14).

**Consola, login, UTS y syscalls.**

- Disciplina canónica de consola (`ICANON`/`ECHO`/`ISIG` y `Pending::ConsoleRead`
  con sondeo UART), `getrusage` (98, `struct rusage` de 144 bytes con
  `ru_utime`/`ru_stime` para `SELF`/`THREAD` y ceros para `CHILDREN`), `openat2` con `RESOLVE_*` (máscara 0x3f
  delegada, best-effort), namespaces UTS/mnt en `/proc/<pid>/ns`, resolución de
  paths mágicos y `access`, alias `/dev/tty0`, `fsopen` de `sysfs`.
- Instalación/live: `xinstall` quedó cerrado el 2026-12-17 con validación
  post-instalación y autoinstalación `cidata`, confirmado en la ISO online final
  del 2026-12-20; deja `getty@tty1`, hwdb pregenerado y
  `systemd-hwdb-update.service` enmascarado, branding Kavrion en
  `os-release`/`issue`/systemd y login x/kavrion con `zsh`. El live Kavrion
  real (ISO9660 + SquashFS + loop + overlay, initramfs live y KBI UEFI) quedó
  cerrado y validado en libvirt (`live`, `auto`, `installed`) con la ISO
  reproducible `final5`/`final6`; el sistema instalado arranca con Kavrion
  sobre ext4.

**Identidad del kernel (2026-12-17; ubicación tras el split 2026-12-28).**
`repos/abi/src/identity.rs` (`kavrion-abi`) define `PRODUCT="Kavrion"`,
`PRODUCT_VERSION="0.1.0"`, `RELEASE="0.1.0-kavrion"`, `VERSION="#1 Kavrion
0.1.0"`, `MACHINE="x86_64"`, `VERSION_LINE="Kavrion version 0.1.0-kavrion
(Kavrion) #1 Kavrion 0.1.0"`, `OS_RELEASE=RELEASE` y `VERSION_SYSCTL=VERSION`;
`SYSNAME="Linux"` (compatibilidad glibc/systemd/userland) se aporta en
`repos/abi-linux/src/identity.rs`. `uname` en `dispatch/misc.rs`,
`KERNEL_NAME`/`KERNEL_RELEASE` en `lib.rs` y procfs (`/proc/version`,
`/proc/sys/kernel/{osrelease,version}`) usan esas constantes; la identidad de
la vista `/proc` la instala `repos/abi-linux/src/linux_views/` con
`ProcIdentity`/`set_proc_identity` (`ostype` `"Kavrion"` en nativo y `"Linux"`
en el perfil Arch-compat). Verificado en VM instalada: `uname -a` -> `Linux kavrion
0.1.0-kavrion #1 Kavrion 0.1.0 x86_64 GNU/Linux`; `hostnamectl` -> `Operating
System: Kavrion`, `Kernel: Linux 0.1.0-kavrion`; `/proc/sys/kernel/osrelease`
-> `0.1.0-kavrion`.

**Rendimiento de arranque (2026-12-17).** `repos/fs/src/ext4_fs/dir_cache.rs`
añade una caché de directorios por montaje (LRU acotada a 16384 entradas;
`BTreeMap<String, Arc<InodeSlot>>` por inodo de directorio; se invalida en
create/mkdir/unlink/rmdir/symlink/hard_link/rename). `inode_cache.rs` guarda
`Weak<InodeSlot>` en la tabla; los slots los poseen handles vivos y entradas de
la caché de directorios. `lookup` consulta/llena la caché con `readdir_inode`
(`libs/ext4-ro/src/path.rs`). Medido en VM: `os.stat /usr/bin/ls` 1.004 ms -> 0.068
ms; `scandir+stat` de todo `/usr/bin` 1365.6 ms -> 186.7 ms. QEMU/OVMF/KVM sobre
imagen instalada baja de ~41 s de pared (37.3-37.7 s userspace) a ~28 s; línea
final de systemd: `Startup finished in 250ms (kernel) + 24.897s (userspace) =
25.148s`. Fases: firmware load 0.506s, kernel-uefi start 0.633s, kernel boot ok
0.640s, entering userland 0.816s, systemd start 1.163s, local-fs target 11.793s,
sysinit target 22.375s, basic target 22.881s, multi-user target 25.879s, login
prompt 26.288s. El kernel pesa ~0.25 s; userspace es dominante.

**Rendimiento de directorios y lectura (2026-12-19).** `Inode::readdir_cached`
comparte el snapshot del listado en ext4 (respaldado por `DirCache` y
`ext4_ro::Ext4::for_each_entry_in` en streaming) y tmpfs (generación +
snapshot); `syscall/fs/io.rs` empaqueta `getdents`/`getdents64` directamente
desde él. En la imagen `hyprland-target-w2.qcow2` con QEMU/OVMF/KVM:
`getdents` de `/usr/lib` cacheado 386 ms -> 0-1 ms; `ls /usr/lib` en bucle
(~37 ms por invocación, frente a ~440 ms de la medición interactiva previa);
`read(2)` de 48 MiB en bloques de 4 KiB 1392 ms -> ~424 ms (~118 MB/s) con el
detector secuencial de 32 páginas; `getdents+stat` de `/usr/lib` 1686 ms ->
~124-376 ms según calentamiento; `ldconfig -X` en caliente 2.29 s -> 1.3-1.4 s.
El coste residual dominante de los comandos externos es el arranque de proceso
(~/15 ms por `fork+exec+wait` de `/usr/bin/true`), ajeno a VFS.

**Validación local.** `cargo test --workspace --offline`, `cargo fmt --check`,
clippy host+UEFI y tests de packaging en verde (kernel 1009 tests lib, kernel-fs
370, kernel-abi 47, ext4-ro 112). QEMU/OVMF (imagen release, KVM) llega a
Multi-User en ~28 s, con validación post-instalación superada (`polkit.service`
falla en el perfil `core` mínimo, limitación conocida), sin crash GLib y solo
`kernel: enosys 467` benigno; imagen `cache/live-test/install-target.qcow2` y log
`cache/live-test/final4-serial.log` (ignorados por git).

**Limitaciones vigentes en ese corte (histórico).** Los sockets ICMP `SOCK_DGRAM` y `SOCK_RAW` funcionan
y `ping_group_range` se expone en `/proc/sys/net/ipv4/ping_group_range`; faltan
los errores ICMP completos. El DNS externo no se puede verificar en el entorno;
LUKS y btrfs quedan fuera del MVP; systemd mantiene el Warning/taint old-kernel
benigno por la versión numérica `0.1.0` (< 5.14) aunque la identidad ya es
Kavrion y `sysname` sigue `Linux` por compatibilidad; polkit y las ACL de
journal tienen limitaciones. En este corte histórico la ISO live usaba el kernel
de compatibilidad Arch con `quiet` y Kavrion aún no tenía ISO9660, SquashFS ni
loop devices; el live Kavrion real (KBI UEFI, ISO9660 + SquashFS + loop +
overlay) se cerró y validó después con las ISO reproducibles `final5`/`final6`.

**Pendientes obligatorios del propietario.**

1. Identidad del kernel: cerrada el 2026-12-17 (histórico: entonces en
   `kernel-abi/src/identity.rs`; hoy identidad de producto en
   `repos/abi/src/identity.rs` y `SYSNAME="Linux"` en
   `repos/abi-linux/src/identity.rs`).
2. Tiempo de arranque: cerrado el 2026-12-17 con la caché de directorios de
   ext4 (~28 s de pared, kernel ~0.25 s, userspace dominante).
3. `xinstall`: cerrado el 2026-12-17 con validación post-instalación y
   autoinstalación `cidata`, confirmado en la ISO online final del 2026-12-20
   (paquetes, servicios, bootloader, usuario, NetworkManager y perfiles sin
   fallos silenciosos). En ese corte el siguiente hito era el live Kavrion
   completo con ISO9660/SquashFS/dispositivos loop, después cerrado y validado
   con `final5`/`final6`; siguen abiertos hardware físico, scheduler SMP por
   CPU, ATS/RMRR efectivo, hardware físico y CI local; el aislamiento DMA
   estricto quedó implementado en 2026-12-30.
