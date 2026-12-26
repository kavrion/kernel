# kernel — documentación

Esta carpeta reúne la documentación de `kernel`, el composition root del kernel
Kavrion. Aquí se explica qué documento abrir según la tarea, qué módulos
existen y dónde está su código y su verificación. El diseño detallado vive en
[`tecnica.md`](tecnica.md) (índice) y en [`tecnica/`](tecnica/) (detalle por
dominio); la organización física está en [`estructura.md`](estructura.md).
Este índice no repite esas tablas. Las páginas 01-12 contienen el contenido
técnico que antes vivía en el README raíz; el README raíz es ahora un índice.

## Cómo usar esta carpeta

| Documento | Propósito | Contenido y secciones clave | Cuándo abrirlo |
|---|---|---|---|
| [`../README.md`](../README.md) | Índice del repositorio | Enlaces a las páginas de `docs/` | Primera lectura |
| [`tecnica.md`](tecnica.md) | Índice técnico | Propósito, tabla archivo -> contenido, orden de lectura y enlaces a `tecnica/*.md` | Primera parada para localizar el detalle |
| [`tecnica/`](tecnica/) | Detalle por dominio | Arranque/ABI, procesos/scheduler/señales, memoria/page cache, IPC/terminal/red/`/proc`, VFS/fds, virtio, testing y próximos pasos | Para entender o cambiar un mecanismo concreto |
| [`estructura.md`](estructura.md) | Organización física | Árbol de `src/`, responsabilidad por archivo, dependencias, dónde añadir código/tests, artefactos y límites | Antes de crear, mover o dividir un módulo |
| [`../LICENSE`](../LICENSE) y [`../NOTICE`](../NOTICE) | Licencia y atribución | doble licencia GPL-3.0-or-later/comercial y copyright | Distribución y cabeceras |

## Páginas del repositorio

El contenido sustantivo del README raíz vive ahora en estas páginas. Cada una
conserva el texto original y enlaza al documento canónico de `tecnica/` o
`estructura.md` cuando el tema ya está cubierto allí.

| Página | Contenido | Sección del README original |
|---|---|---|
| [`01-proposito-y-alcance.md`](01-proposito-y-alcance.md) | Propósito, alcance del workspace y enlaces de entrada | Introducción y `Workspace` |
| [`02-estado-y-hitos.md`](02-estado-y-hitos.md) | Estado por fases, log serie y cierre de F1/F2/F2.1/F3 | `Estado` |
| [`03-arquitectura.md`](03-arquitectura.md) | Tabla de módulos y dependencias del crate | `Módulos` y `Dependencias` |
| [`04-arranque-y-abi.md`](04-arranque-y-abi.md) | `kernel_main`, KMA-M0..M3, entrada de syscalls y tabla de syscalls | `Estado` (arranque y KMA) y `Syscalls` |
| [`05-vfs-descriptores-y-terminal.md`](05-vfs-descriptores-y-terminal.md) | Metadatos, cwd, relojes, tmpfs, tabla de fds, heap, I/O vectorizado y `ioctl` | `Metadatos, cwd y relojes` e `I/O vectorizado y terminal` |
| [`06-procesos-scheduler-y-senales.md`](06-procesos-scheduler-y-senales.md) | Tabla de procesos, scheduler CFS-like, señales, `wait4` y TLS | `Procesos y scheduler...` y `FS base por proceso (TLS)` |
| [`07-memoria-y-ejecucion.md`](07-memoria-y-ejecucion.md) | `execve`, stack SysV, `brk`, `mmap`, VMAs y page cache | `execve y stack SysV` y `Memoria de usuario...` |
| [`08-drivers-y-red.md`](08-drivers-y-red.md) | virtio-blk, ext4 RO, 9p RW, virtio-rng, virtio-net y e1000e | `virtio-blk legacy`, `ext4`, `9p`, `virtio-rng` y `Red` |
| [`09-consola-y-userland.md`](09-consola-y-userland.md) | Consola de framebuffer y fixture busybox | `Consola de framebuffer` y `Fixture busybox opcional` |
| [`10-build-y-testing.md`](10-build-y-testing.md) | Comandos de build, KBI y smokes de QEMU | `Build y test` |
| [`11-deuda-y-limites.md`](11-deuda-y-limites.md) | Limitaciones actuales del kernel | `Limitaciones actuales` |
| [`12-licencia-y-referencias.md`](12-licencia-y-referencias.md) | Enlaces de documentación y licencia | `Documentación` y `License` |

## Estructura de la documentación

| Documento | Rol |
|---|---|
| [`README.md`](README.md) | Portal: estado, mapa por tarea, contratos y verificación |
| [Páginas 01-12](01-proposito-y-alcance.md) | Contenido migrado del README raíz: propósito, estado, arquitectura, ABI, subsistemas, build, deuda y licencia |
| [`tecnica.md`](tecnica.md) | Índice técnico breve: qué contiene cada archivo y en qué orden leerlo |
| [`tecnica/*.md`](tecnica/) | Detalle por dominio: arranque/ABI, procesos/scheduler/señales, memoria/page cache, IPC/terminal/red, VFS/fds, virtio, testing y próximos pasos |
| [`estructura.md`](estructura.md) | Mapa del código: árbol de `src/`, responsabilidad por archivo y dónde añadir código o tests |

Los archivos de `tecnica/` se dividen por dominio cuando superan unas 400-600
líneas. Si un tema crece o cambia de dueño, muévelo al archivo de dominio
correspondiente y actualiza el índice y este portal; no crees un monolito nuevo.

El README raíz es un índice; el contenido técnico que antes contenía vive en
las páginas 01-12 de esta carpeta. Algunas de sus frases de estado pueden
quedar por detrás del código. Si una afirmación de estado contradice `src/`,
los tests o los smokes, prioriza el código y actualiza la documentación en el
mismo cambio.

## Estado verificado

- **F0 completo**: stub UEFI PE, `BootInfo`, GDT/TSS/IDT, excepciones,
  page tables propias, frame allocator, ACPI, LAPIC/timer y entrada nativa
  `syscall`/`iretq`; `int 0x80` sigue como puente. El initramfs puede venir
  embebido en el KBI (sección `.kavrion` del PE, copiada antes de
  `ExitBootServices`) o del fichero `EFI\BOOT\initramfs.cpio`; el arranque KBI
  está verificado en QEMU/OVMF con la ESP sin cpio externo.
- **F1 funcionalmente cerrado**: initramfs cpio, ELF64 estático, ring 3,
  procesos, scheduler fair con preempción por timer, señales POSIX básicas,
  VFS/tmpfs/devtmpfs, tabla de fds por proceso, pipes bloqueantes, `wait4`
  bloqueante, futex privado, TLS/FPU por tarea y virtio-blk/rng legacy.
- **F2 cerrado**: región alta de usuario ampliada a 4 GiB (`USER_HIGH_SIZE`) en
  `0x10_0000_0000`, VMAs (1024 por proceso), `mmap` de seis argumentos anónimo y
  file-backed,
  `munmap`/`mprotect` reales, `SIGSEGV` en page faults de ring 3, page cache
  read-through, `CpioFs` en `/usr`/`/lib`/`/lib64`, loader dinámico
  (`PT_INTERP`, `ET_DYN`, auxv, ld.so), bash/coreutils dinámicos, `/proc`
  dinámico, PTY/`/dev/pts` y pthreads (`CLONE_THREAD`/`CLONE_VM`, `tgid`,
  `exit_group`, futex por tgid).
- **F2.1 cerrado**: page cache compartida con `PageBuf` alineado a 4 KiB y un
  pin por PTE (`pin_page`, `pin_existing`, `unpin`, `unpin_range`), PTEs
  `SHARED` con ciclo fork/exec/exit/mprotect, stop/reanudación de grupos
  (`SIGSTOP`/`SIGTSTP`/`SIGTTIN`/`SIGTTOU`/`SIGCONT`, `TaskState::Stopped`),
  `wait4(WUNTRACED|WCONTINUED)`, `SIGKILL` sobre grupos parados, terminal de
  control por sesión (`/dev/tty`, `TIOCSCTTY`/`TIOCNOTTY`), termios2,
  `SIGWINCH` y job control PTY (`SIGTTIN`/`SIGTTOU`/`TOSTOP`). Bash `-i` con
  Ctrl-Z, `jobs`, `bg`, `fg`, Ctrl-C y `SIGWINCH` queda cubierto por `ptyjob`.
- **F3 cerrado; F3.1-a/b/c, F3.2 (red virtual), F3.2-a/b (sincronización, búsqueda e instalación HTTP de `xpm`), F3.3-a/b/c y F3.4 (xpm local y `/persist`) cerrados**:
  F3.1 dejó la superficie local de metadatos, enlaces, `dirfd`, xattrs, `flock`,
  `mknod`/FIFOs
  y overlay escribible (tmpfs con `mkdir`/`rmdir`, symlink/readlink, hard links
  con `nlink`, rename, `chmod`/`chown`/`utimensat`, xattrs `user.*` de 64 KiB por
  inodo y `O_RDONLY`/`O_WRONLY`/`O_RDWR` sobre FIFOs con `O_NONBLOCK`; `Metadata` y
  `stat`/`statx` con uid/gid/nlink/timestamps reales en tmpfs y overlay; las
  variantes `*at` con `dirfd` real y sus errores `-EBADF`/`-ENOTDIR`; `flock` con
  owner por open-file-description y `Pending::Flock`). F3.2 añadió la red:
  virtio-net legacy (`1AF4:1000`, colas RX/TX, cabecera de 10 bytes, polling y
  MTU 1500), el fallback Intel 82574L (`8086:10d3`, BAR0 MMIO, rings legacy,
  DHCP/UDP sobre `NetStack<Nic>` y smoke sin virtio-net), la pila `NetStack`
  con ARP, IPv4, ICMP echo reply, UDP (16
  datagramas/64 KiB) y TCP cliente (handshake, datos, FIN/RST y checksum con
  pseudo-cabecera), la pila global con configuración `10.0.2.15/24`, gw
  `10.0.2.2` y DNS `10.0.2.3`, y los sockets 41-53 sobre `FdObject::Socket`
  (`UdpSocket`/`TcpSocket`/`NetSocket`, auto-bind, `Pending::NetRead` y wake
  desde `poll`). Después se añadieron los descriptores que necesitan
  reqwest/tokio: eventfd/eventfd2 (284/290, contador de 8 bytes compartido por
  `dup`/`fork`, `EFD_SEMAPHORE`/`EFD_NONBLOCK`/`EFD_CLOEXEC`,
  `Pending::EventfdRead` y readiness en `poll`/`epoll`), `socket` con
  `SOCK_CLOEXEC`/`SOCK_NONBLOCK` e `IPPROTO_TCP`/`IPPROTO_UDP`, `getsockopt`
  `SOL_SOCKET` y `sendto`/`recvfrom` sobre TCP con dirección nula. F3.3-a
  añadió los nodos de bloque: registro global en
  `kernel-fs::devfs`, nodos `S_IFBLK | 0o660` en `/dev`, lectura de 512 bytes
  alineada, `EROFS`/`EOPNOTSUPP` en escritura, `vda`/`vdaN` desde MBR/GPT y
  montaje ext4 por fuente (`/dev/vda1` o `vda1`). F3.3-b añadió el cliente
  9P2000.L de solo lectura (`msize` 8192) y F3.3-c lo amplió a read-write con
  `Tlcreate`/`Twrite`/`Trenameat`/`Tsetattr` y el resto de mutaciones, dividido
  en `ninep.rs`, `ninep/proto.rs`, `ninep/inode.rs` y `ninep/tests.rs`, y montado
  en `/host` con `MountFlags::empty`; el smoke `9p` valida el share en el host
  tras QEMU. Después se cerró el camino local de `xpm`: el main `ET_DYN` grande
  usa `USER_HIGH_MAIN_BASE`, `fsync`/`fdatasync` y `futimens` funcionan,
  `getrandom` acepta los flags estándar y la colocación/inserción de VMAs
  comparte lock; el smoke `xpm` instala un paquete en `/tmp/xpmsmoke/root`. La
  sincronización, búsqueda e instalación HTTP de la base de datos (F3.2-a/b) están
  cerradas: `xpm -Sy` descarga `xaudit.db` y `xpm -Ss` lista
  `xaudit/xaudit-hello 1.0.0-1`; el smoke `xpm-net` lo cubre. La
  descarga/instalación de paquetes `.xp` por HTTP está integrada (F3.2-b);
  TLS/GPG se validan con smokes locales y `xpm-aur` tiene cobertura tier 0. El
  AUR real, los builds en chroot y el mirror HTTPS externo siguen pendientes. El 9p RW monta
  además el overlay persistente `/persist` sobre
  `/host/root/{lower,upper,work}`, con un adaptador que normaliza
  `ENOENT`/`EEXIST` y ve lista vacía de xattrs; `persist` valida dos arranques.
  Quedan ext4 RW con journal y virtio-fs; en 9p
  no hay xattrs nativos, `mknod` solo crea REG/FIFO, cada operación usa un fid
  temporal, `UTIME_NOW` fija la época, `fsync`/`fdatasync` validan el fd y
  devuelven 0 sin enviar `Tfsync`, y los wrappers anteriores a un rename quedan
  obsoletos. La deuda de red (retransmisión/RTO/ventana, IPv6, `SCM_PIDFD`,
  filtros BPF reales y hotplug netlink) se detalla en [`tecnica/08-proximos-pasos.md`](tecnica/08-proximos-pasos.md).
- **F4.0 preview**: consola de texto GOP a pantalla completa (sin patrón de bandas)
  (`src/gfx/fbcon.rs`), con `FbMem` como única ventana validada, `TextGrid` +
  `FbSurface` de `kernel-gfx`, espejo serie-primero best-effort y la línea
  `kernel: fbcon ok width=... height=... cols=... rows=...`. La línea media del
  consola es monocroma y la validación de píxeles sigue en `cargo xtask screenshot`.
- **F5 gate (ADR-0021)**: las APs se aparcan tras `ExitBootServices` con un
trampoline real-mode/protected/long, `INIT`-`SIPI`-`SIPI` y `cli; hlt`; con
`-smp 4` el arranque registra `kernel: ap parked=3` y sigue en userland. El
las APs están online (`percpu`, IPIs 0xF0/0xF1 y TLB shootdown con ack), pero
el planificador sigue en el BSP: no hay runqueues/timer/TSS/GS por CPU. El
smoke `qemu/smp-park-smoke.py` exige `ap online`, `ap ipi ok` y
`tlb shootdown ok` en TCG/KVM.
- **F5 ACPI/DMAR/VT-d/AML**: `src/acpi.rs` lee el RSDP, conserva el recorrido
MADT/MCFG/FACP y ejecuta `AcpiTables::parse` para FACP/DSDT/SSDT y DMAR. El
AML mínimo resuelve `\_S5`/`_CRS`/`_PRT`/`_DSM` y `poweroff`; `src/iommu.rs`
programa el dominio identidad VT-d (root/context/SLPT, fault records e IOTLB).
Logs `kernel: acpi aml ...`, `kernel: iommu dmar ...` e `iommu remap ok`;
`iommu-smoke.py` exige remapping, `iommu-ir-smoke.py` valida interrupt
remapping y dominios por BDF con e1000e, y `nvme-smoke.py` con `IOMMU_DEV=1`
valida DMA traducido. Faltan ATS y aislamiento DMA estricto por dispositivo.
- **F6 wave-1 (2026-12-15)**: syscalls base del escritorio (`mremap` 25,
  `fchdir` 81, `ioprio_set`/`ioprio_get` 251/252 con tabla lateral por PID y
  herencia, `splice` 275 limitado a pipe<->fichero y pipe<->pipe sin `Pending`),
  `EPOLLET` por registro con contador de pipe/eventfd y `EPOLLONESHOT` con
  rearme por `EPOLL_CTL_MOD`; inotify real por identidad `(fs_key, ino)` con
  `DELETE_SELF`/`MOVE_SELF`/`UNMOUNT`/`IN_ONESHOT`/`Q_OVERFLOW`, cierres masivos
  y hook de `cgroup.events`; DRM/KMS extendido (planes primarios, propiedades y
  blobs, `MODE_ATOMIC`, `PAGE_FLIP` con eventos `drm_event_vblank`, GEM
  FLINK/OPEN/CLOSE, `/dev/dri/renderD128` no master, ARGB8888, `DRM_CAP_PRIME` con dma-buf real);
  evdev extendido (`EVIOCGNAME/PHYS/UNIQ`, `GBIT` por tipo, estado
  key/LED/SW/SND/ABS, grab exclusivo por open, `EVIOCSCLOCKID`); en `kernel-fs`,
  VFS partido con permisos POSIX DAC (`Credentials`/`AccessMode`/`InodeMeta`),
  namespaces de montaje clonables, `MountAttrUpdate`, `DetachedMountTree` y
  tmpfs `mode=`/`size=`.
- **F4.4/F6 wave-2/3 (2026-12-15)**: región alta de 4 GiB y `MAX_VMAS = 8192`;
  `fsconfig` aplica las opciones tmpfs y la API nueva incluye `open_tree` y
  `mount_setattr` (`fspick` queda `-EOPNOTSUPP`); `unshare`/`setns` de montaje
  por proceso, seccomp BPF, file capabilities y DAC en VFS; `cgroup.events` con
  `IN_MODIFY`, inotify real sin shim y netlink `ROUTE` con provider del kernel;
  `KmaManager` integrado en el arranque; TPM 2.0 CRB (`ACPI TPM2`, PCR 16,
  `/dev/tpm0`, `/sys/class/tpm/tpm0`). Los smokes `mesa-smoke.py` y
  `wayland-smoke.py` pasan sin shim (`F6_SYSTEMD_SHIM=0`,
  `WAYLAND_SMOKE_SHIM=0`), igual que `sandbox-smoke.py`, `tpm-smoke.py` y
  `secureboot-smoke.py`; no están cableados en `matrix-smoke.sh`. Los límites
  vigentes están en `11-deuda-y-limites.md`.
- **Oleada de red/arranque/integración (2026-12-17)**:
  - Netlink/route: dumps, ACK/DONE, mutaciones, grupos, opciones y
    `NETLINK_GENERIC`; el ACK devuelve el `nlmsg_pid` del emisor; el provider
    describe la NIC activa; el dispatch tolera padding de ceros y un último
    frame no alineado (iproute2); Ethernet físico ya no publica
    `IFLA_INFO_KIND=ether`.
  - Sysfs/uevent: `lo` (ifindex 1, `ARPHRD_LOOPBACK`) y `eth0` (ifindex 2);
    `IFINDEX` aparece en `/sys/class/net/*/uevent` y en el snapshot
    `NETLINK_KOBJECT_UEVENT`.
  - Poll/epoll en hilos: el completion usaba el slot del hilo en lugar del
    líder; corregido con `resource_slot_for` en `process/table.rs` y usado en
    `process/pending/{complete.rs,deadline.rs}`. Eliminó el crash
    GLib/NetworkManager (`iks->is_bored`) y falsos `POLLNVAL`.
  - initramfs (`kernel-packaging/initramfs/init.c`): copia
    `/etc/resolv.conf` del initramfs a `/mnt/etc/resolv.conf`; el `argv` de
    `kavrion-init` lleva terminador NULL (antes el `execve` devolvía rc=-14).
  - Consola/login/UTS/syscalls: disciplina canónica de consola, `getrusage`
    (98), `openat2` con `RESOLVE_*`, namespaces UTS/mnt en `/proc/<pid>/ns`,
    resolución de paths mágicos y `access`, alias `/dev/tty0`, `fsopen` de
    `sysfs`, `getty@tty1`, hwdb pregenerado y `systemd-hwdb-update.service`
    enmascarado, branding Kavrion en `os-release`/`issue`/systemd y login
    x/kavrion con `zsh`.
  - Identidad del kernel (2026-12-17): `repos/kernel-abi/src/identity.rs`
    define `SYSNAME="Linux"` (compatibilidad glibc/systemd/userland),
    `PRODUCT="Kavrion"`, `PRODUCT_VERSION="0.1.0"`, `RELEASE="0.1.0-kavrion"`,
    `VERSION="#1 Kavrion 0.1.0"`, `MACHINE="x86_64"`, `VERSION_LINE="Kavrion
    version 0.1.0-kavrion (Kavrion) #1 Kavrion 0.1.0"`, `OS_RELEASE=RELEASE` y
    `VERSION_SYSCTL=VERSION`. `uname` (misc.rs), `KERNEL_NAME`/`KERNEL_RELEASE`
    (lib.rs) y procfs (`/proc/version` y `/proc/sys/kernel/{ostype,osrelease,
    version}`) usan esas constantes. Verificado en VM: `uname -a` -> `Linux
    kavrion 0.1.0-kavrion #1 Kavrion 0.1.0 x86_64 GNU/Linux`; `hostnamectl` ->
    `Operating System: Kavrion`, `Kernel: Linux 0.1.0-kavrion`;
    `/proc/sys/kernel/osrelease` -> `0.1.0-kavrion`.
  - Rendimiento de arranque (2026-12-17): `kernel-fs/src/ext4_fs/dir_cache.rs`
    añade una caché de directorios por montaje (LRU acotada a 16384 entradas,
    invalidada en create/mkdir/unlink/rmdir/symlink/hard_link/rename); la tabla
    de inodos guarda `Weak<InodeSlot>` y `lookup` usa `readdir_inode`. Medido en
    VM: `os.stat /usr/bin/ls` 1.004 ms -> 0.068 ms; `scandir+stat` de `/usr/bin`
    1365.6 ms -> 186.7 ms. QEMU/OVMF/KVM instalado baja de ~41 s de pared a ~28 s;
    línea final de systemd: `Startup finished in 250ms (kernel) + 24.897s
    (userspace) = 25.148s`; fases: firmware load 0.506s, kernel-uefi start
    0.633s, kernel boot ok 0.640s, entering userland 0.816s, systemd start
    1.163s, local-fs target 11.793s, sysinit target 22.375s, basic target
    22.881s, multi-user target 25.879s, login prompt 26.288s.
  - Validación local: `cargo test --workspace --offline`, `cargo fmt --check`,
    clippy host+UEFI y tests de packaging en verde; QEMU/OVMF final ~28 s hasta
    Multi-User, validación post-instalación superada (`polkit.service` falla en el
    perfil `core` mínimo, limitación conocida), sin crash GLib y solo `kernel:
    enosys 467`
    benigno; imagen `cache/live-test/install-target.qcow2` y log
    `cache/live-test/final4-serial.log` (ignorados por git).
  - Límites actuales: los sockets ICMP `SOCK_DGRAM` (ping) y `SOCK_RAW` ya
    funcionan y `ping_group_range` se expone como
    `/proc/sys/net/ipv4/ping_group_range`; faltan los errores ICMP completos;
    el DNS externo no se puede verificar en el entorno; LUKS y
    btrfs quedan fuera del MVP; systemd aún registra el Warning/taint old-kernel
    benigno porque la versión numérica `0.1.0` < 5.14, aunque la identidad es
    Kavrion y `sysname` sigue `Linux` por compatibilidad; polkit y las ACL de
    journal tienen limitaciones.
  - Pendientes obligatorios del propietario: (1) identidad Kavrion: cerrada el
    2026-12-17 (ver arriba); (2) tiempo de arranque: cerrado el 2026-12-17 con
    la caché de directorios de ext4 (~28 s de pared, kernel ~0.25 s, userspace
    dominante); (3) instalación completa de `xinstall`: cerrada el 2026-12-17
    con validación post-instalación y autoinstalación `cidata`, confirmada en la
    ISO online final del 2026-12-20. La ISO live sigue usando el kernel de
    compatibilidad Arch enmascarado con `quiet` (Kavrion aún no tiene ISO9660,
    SquashFS ni dispositivos loop); el sistema instalado arranca con Kavrion.
    Próximo hito: live Kavrion completa con ISO9660/SquashFS/loop; siguen
    abiertos hardware físico, scheduler SMP por CPU, aislamiento DMA estricto y
    CI local/remota.
- **Aparcado**: scheduling SMP/per-CPU, higher-half y contabilidad del heap
  dinámica.

Los conteos de host cambian con cada bloque. En el corte 2026-12-18 `kernel`
suma 1009 tests lib, `kernel-fs` 370 y `kernel-abi` 47 (`kernel-gfx` 106);
ejecuta `cargo test --workspace --offline` o `cargo test -p kernel` para el
número vigente. `ext4-ro` suma 112 tests en total.

## Mapa por tarea

Cada fila responde a una pregunta concreta: dónde se explica, dónde se
implementa y cómo se verifica. La tabla exhaustiva de archivos está en
[`estructura.md`](estructura.md); el detalle de comportamiento, en
[`tecnica/`](tecnica/) (índice en [`tecnica.md`](tecnica.md)).

| Necesito... | Documento y sección | Código | Verificación |
|---|---|---|---|
| Seguir el arranque UEFI, el initramfs/KBI y la entrada a ring 3 | [`tecnica/01-arranque-y-abi.md`](tecnica/01-arranque-y-abi.md#stub-uefi-initramfs-y-kbi); `estructura.md` §1-2 | [`src/bin/uefi.rs`](../src/bin/uefi.rs), [`src/init.rs`](../src/init.rs), [`src/user.rs`](../src/user.rs); [`kernel-libs/src/pe.rs`](../../kernel-libs/src/pe.rs) | `boot-smoke.sh esp`, `build-kbi.sh` + `boot-smoke.sh`, `interactive-smoke.py esp` |
| Cargar/ejecutar el módulo KMA-M0..M3 o depurar `kernel: kma` | [`tecnica/01-arranque-y-abi.md`](tecnica/01-arranque-y-abi.md#kma-m0m3-en-el-arranque); [`kernel-core/docs/tecnica/06-kma-m3.md`](../../kernel-core/docs/tecnica/06-kma-m3.md) | [`src/kma.rs`](../src/kma.rs), [`kernel-core/src/kma/mod.rs`](../../kernel-core/src/kma/mod.rs), [`repos/kernel-libs/kma`](../../../repos/kernel-libs/kma) | `cargo test -p kernel-core`; `python3 repos/kernel-tests/qemu/kma-smoke.py esp`; `KMA=1` en la matriz |
| Trabajar en el inventario ACPI, DSDT/SSDT o DMAR/VT-d | [`tecnica/01-arranque-y-abi.md`](tecnica/01-arranque-y-abi.md#inventario-acpi-y-dmar-f5) y [`kernel-drivers/docs/README.md`](../../kernel-drivers/docs/README.md) | [`src/acpi.rs`](../src/acpi.rs), [`src/init.rs`](../src/init.rs); parser en [`kernel-drivers/src/acpi.rs`](../../kernel-drivers/src/acpi.rs) y [`kernel-drivers/src/acpi/dmar.rs`](../../kernel-drivers/src/acpi/dmar.rs) | `cargo test -p kernel-drivers`; `python3 repos/kernel-tests/qemu/iommu-smoke.py esp`; `IOMMU=1` en la matriz |
| Ver o cambiar la consola de framebuffer (F4.0 preview) | [`09-consola-y-userland.md`](09-consola-y-userland.md#consola-de-framebuffer-f40-preview); `estructura.md` §2 | [`src/gfx/fbcon.rs`](../src/gfx/fbcon.rs), [`src/console.rs`](../src/console.rs), [`src/init.rs`](../src/init.rs) | `cargo test -p kernel`, `fbcon-smoke.py esp`, `cargo xtask screenshot` |
| Añadir o cambiar una syscall | `estructura.md` §4 (checklist); [`tecnica/01-arranque-y-abi.md`](tecnica/01-arranque-y-abi.md#tabla-de-syscalls) | [`src/syscall/mod.rs`](../src/syscall/mod.rs), dominio en [`src/syscall/`](../src/syscall/), validación en [`src/syscall/user.rs`](../src/syscall/user.rs), ABI en [`kernel-abi`](../../kernel-abi/docs/README.md) | `cargo test -p kernel`; smoke del dominio afectado |
| Entender `fork`, `clone`, hilos, `execve`, `wait4` y `exit` | [`tecnica/02-procesos-scheduler-senales.md`](tecnica/02-procesos-scheduler-senales.md#fork-y-hilos); `estructura.md` §2 | [`src/process/fork.rs`](../src/process/fork.rs), [`src/exec/`](../src/exec/), [`src/process/wait.rs`](../src/process/wait.rs), [`src/process/exit.rs`](../src/process/exit.rs) | `ash-smoke.py esp`, `pthread-smoke.py esp`, `dyn-smoke.py esp`, `bash-smoke.py esp`, `job-smoke.py esp` |
| Cambiar señales, `sigaction`, `sigreturn`, stop/reanudación o el reparto por pgrp | [`tecnica/02-procesos-scheduler-senales.md`](tecnica/02-procesos-scheduler-senales.md); `estructura.md` §2 | [`src/signals.rs`](../src/signals.rs), [`src/process/signal.rs`](../src/process/signal.rs), [`src/syscall/signal.rs`](../src/syscall/signal.rs) | `signal-smoke.py esp`, `job-smoke.py esp`, `ptyjob-smoke.py esp` |
| Trabajar en `mmap`, VMAs, `munmap`, `mprotect`, `msync`, page cache o pins por PTE | [`tecnica/03-memoria-y-page-cache.md`](tecnica/03-memoria-y-page-cache.md#page-cache-compartida-y-pins); `estructura.md` §2 | [`src/process/mm.rs`](../src/process/mm.rs), [`src/process/vma.rs`](../src/process/vma.rs), [`src/page_cache.rs`](../src/page_cache.rs), [`src/user.rs`](../src/user.rs) | `high-smoke.py esp`, `filemap-smoke.py esp` (marcador `filemap: share ok`) |
| Tocar VFS, montajes, fds, pipes, FIFOs, `mknod`, `stat` o `getdents` | [`tecnica/05-vfs-y-descriptores.md`](tecnica/05-vfs-y-descriptores.md#estado-del-vfs) y [`tecnica/04-ipc-terminal-proc.md`](tecnica/04-ipc-terminal-proc.md#pipes-bloqueantes); `estructura.md` §2 | [`src/vfs/`](../src/vfs/mod.rs), [`src/fd/`](../src/fd/), [`src/fd/fifo.rs`](../src/fd/fifo.rs), [`src/syscall/fs/mod.rs`](../src/syscall/fs/mod.rs), [`src/syscall/io.rs`](../src/syscall/io.rs); FS real en [`kernel-fs`](../../kernel-fs/docs/README.md) | `interactive-smoke.py esp`, `ash-smoke.py esp`, `overlay-smoke.py esp`, `fsmeta-smoke.py esp`, `mknod-smoke.py esp` |
| Resolver `*at` contra un `dirfd` o depurar rutas relativas | [`tecnica/05-vfs-y-descriptores.md`](tecnica/05-vfs-y-descriptores.md#dirfd-real), [`tecnica/01-arranque-y-abi.md`](tecnica/01-arranque-y-abi.md#reglas-de-dispatch) | [`src/fd/ops/mod.rs`](../src/fd/ops/mod.rs) (`fd_dir_path`), [`src/syscall/fs/mod.rs`](../src/syscall/fs/mod.rs) (`resolve_dirfd`), [`src/fd/table.rs`](../src/fd/table.rs) (`FileObject`) | `cargo test -p kernel`; `fsat-smoke.py esp` (`FSAT=1` en la matriz) |
| Trabajar en nodos de bloque, montaje ext4 por fuente o 9p RW | [`tecnica/05-vfs-y-descriptores.md`](tecnica/05-vfs-y-descriptores.md#nodos-de-bloque-en-dev), [`tecnica/06-virtio/01-blk.md`](tecnica/06-virtio/01-blk.md) y [`tecnica/06-virtio/03-9p.md`](tecnica/06-virtio/03-9p.md); docs de [`kernel-fs`](../../kernel-fs/docs/README.md) | [`src/vfs/`](../src/vfs/mod.rs) (`mount`, `block_device_from_source`, `mount_9p`), [`src/virtio_blk.rs`](../src/virtio_blk.rs) (`register_block_devices`), [`src/virtio_9p.rs`](../src/virtio_9p.rs); registro y cliente en `kernel-fs/src/devfs/mod.rs` y `kernel-fs/src/ninep/{proto,inode}.rs` | `partition-smoke.py esp`, `9p-smoke.py esp` (`PARTITION=1`/`NINEP=1` en la matriz) |
| Implementar o depurar xattrs y `flock` | [`tecnica/05-vfs-y-descriptores.md`](tecnica/05-vfs-y-descriptores.md#xattrs) y [`flock`](tecnica/05-vfs-y-descriptores.md#flock), [`tecnica/01-arranque-y-abi.md`](tecnica/01-arranque-y-abi.md#tabla-de-syscalls) | [`src/syscall/xattr.rs`](../src/syscall/xattr.rs), [`src/syscall/flock.rs`](../src/syscall/flock.rs), [`src/fd/flock.rs`](../src/fd/flock.rs), [`kernel-fs/src/tmpfs/mod.rs`](../../kernel-fs/src/tmpfs/mod.rs), [`kernel-fs/src/overlay/xattr.rs`](../../kernel-fs/src/overlay/xattr.rs) | `cargo test -p kernel`; `xattrflock-smoke.py esp` (`XATTRFLOCK=1` en la matriz) y `overlay-smoke.py esp` |
| Crear directorios, nodos, symlinks, hard links, renombrar o cambiar metadatos | [`tecnica/05-vfs-y-descriptores.md`](tecnica/05-vfs-y-descriptores.md#mutaciones-enlaces-y-metadatos), [`tecnica/01-arranque-y-abi.md`](tecnica/01-arranque-y-abi.md#metadatos-vfs-y-struct-stat) | [`src/vfs/`](../src/vfs/mod.rs) (`mkdir`, `mknod`, `symlink`, `link`, `rename`, `chmod`, `chown`, `set_times`, `readlink`), [`src/syscall/fs/mod.rs`](../src/syscall/fs/mod.rs), [`kernel-fs/src/tmpfs/mod.rs`](../../kernel-fs/src/tmpfs/mod.rs); overlay en [`kernel-fs/src/overlay.rs`](../../kernel-fs/src/overlay.rs) y [`kernel-fs/src/overlay/links.rs`](../../kernel-fs/src/overlay/links.rs) | `cargo test -p kernel`; `fsmeta-smoke.py esp` (`FSMETA=1` en la matriz), `mknod-smoke.py esp` y `overlay-smoke.py esp` |
| Trabajar en consola, `termios`, PTY, terminal de control o job control | [`tecnica/01-arranque-y-abi.md`](tecnica/01-arranque-y-abi.md#ioctl-termios-y-terminal) y [`tecnica/04-ipc-terminal-proc.md`](tecnica/04-ipc-terminal-proc.md); `estructura.md` §2 | [`src/console.rs`](../src/console.rs), [`src/pty.rs`](../src/pty.rs), [`src/process/tty.rs`](../src/process/tty.rs), [`src/fd/ops/mod.rs`](../src/fd/ops/mod.rs), [`src/syscall/io.rs`](../src/syscall/io.rs) | `pty-smoke.py esp`, `ptyjob-smoke.py esp`, `job-smoke.py esp`, `interactive-smoke.py esp` |
| Cambiar `/proc` o sus datos | [`tecnica/04-ipc-terminal-proc.md`](tecnica/04-ipc-terminal-proc.md); `estructura.md` §2 | [`src/proc_backend.rs`](../src/proc_backend.rs), [`src/vfs/`](../src/vfs/mod.rs) | `ash-smoke.py esp`; manual `mount -t proc proc /proc` |
| Cambiar el loader ELF, `PT_INTERP`, auxv, static PIE o ld.so | [`tecnica/03-memoria-y-page-cache.md`](tecnica/03-memoria-y-page-cache.md); `estructura.md` §2 | [`src/dynamic/`](../src/dynamic/), [`src/exec/`](../src/exec/), [`src/user.rs`](../src/user.rs) | `dyn-smoke.py esp`, `bash-smoke.py esp`, `pty-smoke.py esp`, `pthread-smoke.py esp`; tests host de `exec/` |
| Instalar paquetes locales con `xpm`, sincronizar su base HTTP o depurar un PIE grande | [`tecnica/03-memoria-y-page-cache.md`](tecnica/03-memoria-y-page-cache.md), [`tecnica/05-vfs-y-descriptores.md`](tecnica/05-vfs-y-descriptores.md), [`tecnica/07-testing-y-panic.md`](tecnica/07-testing-y-panic.md) | [`src/user.rs`](../src/user.rs) (`USER_HIGH_MAIN_*`), [`src/dynamic/`](../src/dynamic/), [`src/syscall/fs/mod.rs`](../src/syscall/fs/mod.rs) (`fsync`, `utimensat`), [`src/vfs/`](../src/vfs/mod.rs) (`mount_persistent_overlay`) | `xpm-smoke.py esp` (`XPM=1`), `xpm-net-smoke.py esp` (`XPMNET=1`), `persist-smoke.py esp` (`PERSIST=1`) |
| Tocar virtio-blk/rng/net/9p, e1000e, ext4, particiones u overlay | [`tecnica/06-virtio.md`](tecnica/06-virtio.md) (subpáginas `01`-`05`), [`tecnica/05-vfs-y-descriptores.md`](tecnica/05-vfs-y-descriptores.md#estado-del-vfs) y [`../../kernel-drivers/docs/tecnica/06-e1000e.md`](../../kernel-drivers/docs/tecnica/06-e1000e.md); docs de [`kernel-fs`](../../kernel-fs/docs/README.md) | [`src/virtio_blk.rs`](../src/virtio_blk.rs), [`src/virtio_rng.rs`](../src/virtio_rng.rs), [`src/virtio_net.rs`](../src/virtio_net.rs), [`src/e1000e.rs`](../src/e1000e.rs), [`src/virtio_9p.rs`](../src/virtio_9p.rs), [`src/vfs/`](../src/vfs/mod.rs); drivers en `kernel-fs/src/{ext4_fs,partition,overlay,ninep,devfs}.rs` | `virtio-smoke.py esp`, `net-smoke.py esp`, `tcp-smoke.py esp`, `e1000e-smoke.py esp`, `ext4-smoke.py esp`, `partition-smoke.py esp`, `9p-smoke.py esp`, `overlay-smoke.py esp` |
| Trabajar en la pila de red o en los sockets | [`tecnica/06-virtio/04-net.md`](tecnica/06-virtio/04-net.md), [`tecnica/04-ipc-terminal-proc.md`](tecnica/04-ipc-terminal-proc.md#red-y-multiplexación) y [`tecnica/05-vfs-y-descriptores.md`](tecnica/05-vfs-y-descriptores.md#sockets-de-red-como-descriptores); docs de [`kernel-net`](../../kernel-net/docs/README.md) y [`kernel-drivers`](../../kernel-drivers/docs/interfaz/e1000e.md) | [`src/net.rs`](../src/net.rs), [`src/net/tcp_socket.rs`](../src/net/tcp_socket.rs), [`src/e1000e.rs`](../src/e1000e.rs), [`src/syscall/net.rs`](../src/syscall/net.rs); pila en `kernel-net/src/stack.rs` y `stack/tcp.rs` | `net-smoke.py esp`, `tcp-smoke.py esp`, `e1000e-smoke.py esp` (`NET=1`/`TCP=1`/`E1000E=1` en la matriz) |
| Cambiar scheduler, preempción o FPU | [`tecnica/02-procesos-scheduler-senales.md`](tecnica/02-procesos-scheduler-senales.md); `estructura.md` §2 | [`src/sched.rs`](../src/sched.rs), [`src/process/sched.rs`](../src/process/sched.rs), [`src/process/fpu.rs`](../src/process/fpu.rs) | `preempt-smoke.py esp`, `fpu-smoke.py esp` |
| Añadir o depurar tests | [`tecnica/07-testing-y-panic.md`](tecnica/07-testing-y-panic.md); [`kernel-tests/qemu/README.md`](../../kernel-tests/qemu/README.md) | Tests `#[cfg(test)]` en `src/`; fixtures en `kernel-tests` | `cargo test -p kernel`; matriz de QEMU |

## Mapa de módulos

La responsabilidad línea a línea está en [`estructura.md`](estructura.md) §2.
Este mapa agrupa por subsistema para localizar rápido el punto de entrada.

| Subsistema | Archivos principales | Responsabilidad | Límite o nota |
|---|---|---|---|
| Raíz y arranque | [`src/lib.rs`](../src/lib.rs), [`src/init.rs`](../src/init.rs), [`src/acpi.rs`](../src/acpi.rs), [`src/panic.rs`](../src/panic.rs), [`src/bin/uefi.rs`](../src/bin/uefi.rs) | Declarar módulos, orquestar `kernel_main`, validar `BootInfo`, resolver el initramfs KBI/fichero, descubrir ACPI/DMAR/TPM2, construir page tables, montar el VFS y entrar en ring 3 | `init.rs` contiene `unsafe` acotado de TCB; `acpi.rs` inventaría tablas, AML mínimo y `TPM2`; `iommu.rs` programa VT-d; el stub copia la sección PE antes de `ExitBootServices` |
| Carga de usuario | [`src/exec/`](../src/exec/), [`src/user.rs`](../src/user.rs), [`src/dynamic/`](../src/dynamic/) | `execve`, carga ELF/cpio, stack SysV, ventanas alta/baja, loader dinámico y static PIE (`ET_DYN` sin `PT_INTERP`, bias, W^X, `AT_BASE=0` y entry `bias+e_entry`) | `exec/` separa lógica, soporte y tests; `dynamic/` separa loader (`mod.rs`) y stack/auxv (`stack.rs`); ambos por debajo del límite duro |
| Procesos y scheduler | [`src/process/`](../src/process/), [`src/sched.rs`](../src/sched.rs) | Tabla de 256 slots (procesos e hilos), `fork`/`clone`, hilos, `exit`/`wait4`/`waitid`, `Pending` (incluido `ConsoleRead`), VMAs, FPU, futex, sesiones, terminal de control, stop/reanudación y hooks de planificación; `poll`/`epoll` en hilos resuelven el líder con `resource_slot_for` | `process/tests.rs` supera el límite duro; dividir por dominio al tocarlo; la tabla llena devuelve `ENOMEM` y reutiliza slots cosechados; pilas de kernel perezosas y `CHILD_STACK_PROCESS_LIMIT = 256` con pool estático temprano fijo |
| Señales | [`src/signals.rs`](../src/signals.rs), [`src/process/signal.rs`](../src/process/signal.rs) | Acciones, máscaras, frame de 200 bytes en pila baja o alta, entrega, `sigreturn`, `kill`/`tgkill`, stop/reanudación y grupos | `signals.rs` supera el límite duro de 800 líneas |
| Memoria y page cache | [`src/process/mm.rs`](../src/process/mm.rs), [`src/process/vma.rs`](../src/process/vma.rs), [`src/page_cache.rs`](../src/page_cache.rs), [`src/user.rs`](../src/user.rs), [`src/fd/ops/mod.rs`](../src/fd/ops/mod.rs) | `brk` bajo, `mmap` alto, `munmap`/`mprotect` (W+X solo en anónimo privado; fichero/dispositivo W^X), demanda perezosa con ventana secuencial adaptativa, page cache read-through sobre slabs con pins y para `fd_read`/`fd_pread` de ficheros regulares con bypass `>= 128 KiB`, PTEs `SHARED` y mapeo de frames | 65536 VMAs por proceso con tabla bajo demanda y fusión de adyacentes compatibles (rustc, Mesa llvmpipe); page cache de 40960 páginas (160 MiB, slabs alineados con pool de ranuras libres y reclaim desde el allocator, presupuesto dinámico por RAM) con LRU O(log n), read-ahead de 1 MiB y `read_pages_window`; el writeback omite páginas cero ya dispersas; pinned puede exceder la capacidad; `read_page` no registra inodos |
| VFS y descriptores | [`src/vfs/`](../src/vfs/mod.rs), [`src/fd/`](../src/fd/), [`src/syscall/xattr.rs`](../src/syscall/xattr.rs), [`src/syscall/flock.rs`](../src/syscall/flock.rs) | Montajes (incluido ext4 por fuente, 9p RW en `/host` y overlay persistente en `/persist`), tmpfs/devtmpfs/CpioFs/ProcFs, nodos de bloque del registro de devfs, mutaciones locales (`mkdir`, `mknod`, `symlink`, `link`, `rename` delegado al driver, `chmod`, `chown`, `set_times`), `readlink`, `dirfd` real, xattrs, `flock`, `fsync`/`fdatasync` como no-op validado, tabla de 512 fds por proceso (los hilos usan la del líder; el completion de `poll`/`epoll` usa `resource_slot_for`), pipes anónimos y FIFOs con nombre (`fd/fifo.rs`), sockets (`FdObject::Socket`), eventfd (`FdObject::Eventfd`), `poll`/`epoll` (intereses con token de slot para descartar fds reciclados), `getdents`, metadatos, `O_CREAT` en `open_file` y read-through del page cache en `fd_read`/`fd_pread` | `fd/ops/` y `syscall/fs/` superan el límite duro; `FD_TABLES` es un índice de 2 KiB (`256 * 8`) y cada tabla de 512 fds (8 KiB) se asigna en el heap la primera vez que el slot la usa; `fd/table.rs` guarda `FileObject` (ruta y owner), `Socket(Arc<NetSocket>)` y `Eventfd(Arc<Eventfd>)`; `fd/eventfd.rs` implementa el contador y `Pending::EventfdRead`; `fd/poll.rs` y `fd/epoll.rs` solo calculan readiness; `fd/flock.rs` mantiene la tabla de locks; `fd/fifo.rs` indexa por `CacheId` y solo guarda `Weak`; los nodos de bloque no tienen major/minor real ni hotplug |
| Terminal | [`src/console.rs`](../src/console.rs), [`src/pty.rs`](../src/pty.rs), [`src/process/tty.rs`](../src/process/tty.rs) | Consola COM1 con disciplina canónica (`ICANON`/`ECHO`/`ISIG`, `Pending::ConsoleRead`), `termios`/`winsize`/pgrp, alias `/dev/tty0`/`tty1`/`ttyS0`, pares PTY, `termios2`, reglas de fondo, `/dev/tty` y terminal de control por sesión | `pty.rs` ronda 772 líneas; `process/tty.rs` ~110 |
| `/proc` | [`src/proc_backend.rs`](../src/proc_backend.rs) | Backend real de uptime, meminfo, mounts, `mountinfo` (IDs `MountPoint::id()`), procesos, VMA, fds, cmdline, `exe` heredado en fork/clone, capabilities del `status` y sysctl `net/ipv4/ping_group_range` | Sin backend, procfs mantiene el árbol estático de respaldo; la tabla de comandos tiene 256 slots y poda PIDs muertos |
| DRM e input | [`src/drm/`](../src/drm/), [`src/input.rs`](../src/input.rs), [`src/input/`](../src/input/) | `/dev/dri/card0` y `/dev/dri/renderD128` con backend memoria/virtio-gpu (dumb, GEM, PRIME/dma-buf con fds reales, propiedades/blobs y `OBJ_GETPROPERTIES` con `ANY`, plano primario, `MODE_ATOMIC`, `MODE_CLOSEFB`, `CRTC_GET_SEQUENCE`, eventos vblank, master); evdev con `InputFile` por open, grab, `EVIOCGBIT/GABS/GKEY/GLED/GSW/GSND` y reloj monótono/realtime | DRM: `DRM_CAP_PRIME=IMPORT\|EXPORT`, `ADDFB2` admite `DRM_MODE_FB_MODIFIERS` con `LINEAR`, propiedades `GAMMA_LUT_SIZE`/`DEGAMMA_LUT_SIZE` a 0 y eventos de flip FIFO sin `EBUSY`; sin cursor, flip asíncrono, modifiers con tiling ni syncobj; leases solo `LIST_LESSEES` vacío y `EOPNOTSUPP`; un plano primario a pantalla completa. Input: un solo `/dev/input/event0`, virtio-input por polling sin MSI-X y fallback xHCI con MSI-X opcional (0x52)/IRQ, sin repeat ni multitouch |
| TPM | [`src/tpm.rs`](../src/tpm.rs) | TPM 2.0 CRB sobre `TPM2` ACPI: transporte MMIO, `GetCapability`, lectura y `PCR_Extend` SHA-256 de PCR 16 con initramfs/imagen de kernel, y `CharDevice` raw para `/dev/tpm0` (`TPM_MAX_BUFFER=4096`) | Solo CRB polling (start method 7); sin TIS, TPM 1.2, `/dev/tpmrm0`, log de eventos ni sellado/atestación; fallo no bloqueante |
| Drivers legacy | [`src/virtio_blk.rs`](../src/virtio_blk.rs), [`src/virtio_rng.rs`](../src/virtio_rng.rs), [`src/virtio_net.rs`](../src/virtio_net.rs), [`src/virtio_9p.rs`](../src/virtio_9p.rs) | virtio-blk/rng/net/9p 0.9 sobre PCI I/O BAR, polling, adaptador de bloque, búfer bulk opcional de hasta 1 MiB en virtio-blk, registro `vda`/`vdaN`, `NetDevice`, `NinePChannel` y mount tag | `virtio_net.rs` (~805) supera el límite duro; `virtio_blk.rs` (~658) tiene el adaptador y tests en `virtio_blk/{block,tests}.rs`; `virtio_9p.rs` ronda 687; sin IRQ ni liberación de DMA |
| Red | [`src/net.rs`](../src/net.rs), [`src/net/udp_socket.rs`](../src/net/udp_socket.rs), [`src/net/tcp_socket.rs`](../src/net/tcp_socket.rs), [`src/net/dhcp_runtime.rs`](../src/net/dhcp_runtime.rs), [`src/net/route.rs`](../src/net/route.rs), [`src/net/sockopt.rs`](../src/net/sockopt.rs), [`src/net/unix_socket.rs`](../src/net/unix_socket.rs), [`src/net/rights.rs`](../src/net/rights.rs), [`src/net/netlink_socket.rs`](../src/net/netlink_socket.rs), [`src/net/uevent.rs`](../src/net/uevent.rs), [`src/syscall/net.rs`](../src/syscall/net.rs) | Pila IPv4 global sobre `Nic` (virtio-net/e1000e, DHCP o fallback), TCP fiable (retransmisión/RTO, OOO, ventana del peer y `window scale` del peer, congestión mínima, keepalive, `TIME_WAIT`, errores ICMP), sockets UDP/ICMP/TCP y `AF_UNIX`, netlink `ROUTE`/`KOBJECT_UEVENT`/`GENERIC` con provider mutable (flags/addr/route/neighbor aplicados a pila/FIB/ARP), `SOL_NETLINK` booleano con `NETLINK_PKTINFO`, syscalls 41-55, timestamps OLD/NEW, `SCM_CREDENTIALS`, `SCM_RIGHTS`, `SO_RCVBUF`/`SO_SNDBUF`, `SO_KEEPALIVE`/`TCP_KEEP*`, `SO_BINDTODEVICE`, `SO_PRIORITY`, `SO_RCVTIMEO`/`SO_SNDTIMEO`, `SO_ERROR`, `IP_TOS`/`IP_RECVTTL`/`IP_RETOPTS`/`IP_PKTINFO`, `SO_PEERCRED`/`SO_PEERGROUPS`/`SO_PASSPIDFD`, sockets ICMP ping/raw y snapshot de red para `/proc/net` | Una interfaz, `recv` bloquea con `Pending::NetRead`, `SO_RCVTIMEO` con bucle de poll, `SO_PRIORITY` sin qdisc, `resolv.conf` solo al arranque, sin IPv6, `SCM_PIDFD`, filtros BPF reales, SACK/SYN cookies/PMTU ni TLVs de ACK extendido; `SCM_RIGHTS` comparte el mismo `FdObject` también cross-slot |
| Tests | `src/**/tests.rs` y módulos `#[cfg(test)]` | Tests de host de scheduler, syscalls, procesos, VFS, fds, PTY, red y drivers | No tocan CR3, UART ni frames reales; serializan con locks de test |

Regla de tamaño: límite blando de 600 líneas por archivo y duro de 800. A fecha
de esta revisión, los archivos por encima del duro son `syscall/tests.rs`
(~1.9k), `process/tests.rs` (~1.36k), `page_cache.rs` (~1.08k), `signals.rs`
(~894), `fd/ops/` (~975), `syscall/fs/` (~918),
`syscall/io.rs` (~884), `virtio_net.rs` (~805) y
`process/vma/tests.rs` (~803). `exec/` y `dynamic/` se dividieron en
submódulos (`exec/mod.rs`, `exec/tests.rs`, `exec/loader_tests.rs`,
`exec/mapping_tests.rs`, `exec/test_support.rs`, `dynamic/mod.rs` y
`dynamic/stack.rs`) y quedan por debajo del duro. Superan el blando `pty.rs`
(~772), `process/signal.rs` (~750), `user.rs` (~769), `process/pending.rs`
(~767), `process/mm.rs` (~711), `virtio_9p.rs` (~687), `process/table.rs`
(~665) y `process/sched.rs` (~622). Quedan dentro del límite `syscall/net.rs`
(~528), `fd/poll.rs` (~515), `process/vma.rs` (~500), `net.rs` (~477),
`net/tcp_socket.rs` (~462), `fd/eventfd.rs` (~439), `syscall/xattr.rs` (~306),
`fd/table.rs` (~200), `syscall/misc.rs` (~164), `fd/flock.rs` (~108) y
`syscall/flock.rs` (~42).
El corte natural de cada uno está anotado en [`estructura.md`](estructura.md)
§8. No añadir responsabilidades nuevas a un archivo que ya está por encima del
límite: divide primero por responsabilidad.

## Contratos ABI y syscalls

La ABI es Linux x86_64: número en `rax`, argumentos en `rdi`, `rsi`, `rdx`,
`r10`, `r8` y `r9`, resultado en `rax` y `-errno` en error. La entrada nativa
`syscall` retorna por `iretq` con el `InterruptFrame` canónico de 22 palabras;
`int 0x80` comparte dispatcher como puente de compatibilidad. El contrato
binario (structs `repr(C)`, flags, `errno`, números de syscall, señales,
`Stat`, `Statx`, `Termios`, `WinSize`, `LinuxDirent`) vive en
[`kernel-abi`](../../kernel-abi/docs/README.md); sus layouts y reglas de
compatibilidad están en [`kernel-abi/docs/tecnica.md`](../../kernel-abi/docs/tecnica.md).

Cobertura actual por grupos. La referencia rápida por número está en
[`04-arranque-y-abi.md`](04-arranque-y-abi.md#syscalls) y los detalles de
implementación y límites en
[`tecnica/01-arranque-y-abi.md`](tecnica/01-arranque-y-abi.md#tabla-de-syscalls),
con los dominios de VFS/fds en
[`tecnica/05-vfs-y-descriptores.md`](tecnica/05-vfs-y-descriptores.md) y los de
IPC/terminal en
[`tecnica/04-ipc-terminal-proc.md`](tecnica/04-ipc-terminal-proc.md); si una
entrada discrepa, manda el `match` de
[`src/syscall/mod.rs`](../src/syscall/mod.rs).

- **Descriptores e I/O**: `read`, `write`, `pread64`, `readv`/`writev`,
  `pipe`/`pipe2`, `dup`/`dup2`/`dup3`, `eventfd`/`eventfd2`, `fcntl`, `flock`,
  `ioctl`, `lseek`, `sendfile`.
- **Ficheros y VFS**: `open`/`openat` y variantes `*at` con `dirfd` real,
  `close`, `unlink`/`unlinkat`, `mkdir`/`mkdirat`/`rmdir`, `mknod`/`mknodat`,
  `symlink`/`symlinkat`, `link`/`linkat`, `rename`/`renameat`,
  `chmod`/`fchmod`/`fchmodat`/`fchmodat2`, `chown`/`lchown`/`fchown`/`fchownat`,
  `utimensat`, `stat`/`lstat`/`fstat`/`newfstatat`/`statx`, `statfs`/`fstatfs`,
  `access`/`faccessat`/`faccessat2`, `getdents`/`getdents64`, `readlink`/`readlinkat`,
  `getcwd`, `chdir`/`fchdir`, `mount`/`umount2`, la API nueva de montaje
  (`fsopen`/`fsconfig`/`fsmount`/`move_mount`/`open_tree`/`mount_setattr`;
  `fspick` `-EOPNOTSUPP`), `unshare`/`setns` de montaje y las doce syscalls de
  xattrs (188-199).
- **Seguridad y proceso**: `seccomp`, `capget`/`capset`, `prctl` (caps,
  securebits, ambient), `file capabilities`/setuid en exec, `unshare`/`setns`,
  `rt_sigtimedwait`, `kcmp`.
- **Memoria**: `brk`, `mmap`, `mprotect`, `munmap`, `msync`, `madvise`.
- **Procesos e hilos**: `fork`, `vfork`, `clone` (fork-like y
  `CLONE_THREAD|CLONE_VM`), `execve`, `exit`/`exit_group`, `wait4`,
  `getpid`/`gettid`/`getppid`, `set_tid_address`, `sched_yield`,
  `sched_getaffinity`, `getrlimit`/`prlimit64`.
- **Señales y sesiones**: `rt_sigaction`, `rt_sigprocmask`, `rt_sigpending`,
  `rt_sigsuspend`, `rt_sigreturn`, `kill`, `tgkill`, `getpgrp`, `getpgid`,
  `setpgid`, `setsid`, `getsid`.
- **Espera y multiplexación**: `poll`, `ppoll`, `epoll_create`, `epoll_create1`, `epoll_ctl`,
  `epoll_wait`, `epoll_pwait`, `select`, `pselect6`; eventfd participa en
  `poll`/`epoll` y bloquea con `Pending::EventfdRead`.
- **Red**: `socket`, `socketpair`, `bind`, `connect`, `listen`,
  `accept`/`accept4`, `sendto`, `recvfrom`, `sendmsg`/`sendmmsg`/`recvmsg`, `shutdown`,
  `getsockname`, `getpeername`, `setsockopt`/`getsockopt` (41-55, `AF_INET`
  `SOCK_DGRAM`/`SOCK_STREAM`, `AF_UNIX` y `AF_NETLINK`); `socket` acepta
  `SOCK_CLOEXEC`/`SOCK_NONBLOCK` e `IPPROTO_TCP`/`IPPROTO_UDP`; `socketpair`
  crea pares `AF_UNIX` stream/datagram/seqpacket; `sendmsg`/`sendmmsg`
  (cableados en `syscall/mod.rs`; `sendmmsg` 307 recorre `mmsghdr`, recorta
  `vlen` a 1024 y escribe `msg_len`) cubren `AF_UNIX` (destino `sockaddr_un`
  con o sin NUL final o peer conectado, stream grande con escritura parcial y
  derechos en el primer byte) y netlink, y `recvmsg` entrega `SCM_CREDENTIALS`,
  `SCM_RIGHTS` (el mismo `FdObject` compartido instalado en el receptor también
  cross-slot, con `MSG_CMSG_CLOEXEC`; los no entregados se cierran con
  `MSG_CTRUNC`) y cmsgs de timestamp
  (`SO_TIMESTAMP*`, `SO_TIMESTAMPNS*`, `SO_TIMESTAMPING*` OLD/NEW).
  `setsockopt`/`getsockopt` cubren `SOL_SOCKET` (timestamps, `SO_PASSRIGHTS`,
  `SO_PASSPIDFD`, `SO_PEERCRED`, `SO_RCVBUF`/`SO_SNDBUF` duplicados con topes y
  `*BUFFORCE` con `CAP_NET_ADMIN`, `SO_ATTACH_FILTER`/`SO_DETACH_FILTER`) y
  `SOL_NETLINK` (`NETLINK_ADD_MEMBERSHIP`/`DROP_MEMBERSHIP`/
  `LIST_MEMBERSHIPS` y booleanas `PKTINFO`/`BROADCAST_ERROR`/`NO_ENOBUFS`/
  `LISTEN_ALL_NSID`/`CAP_ACK`/`EXT_ACK`/`GET_STRICT_CHK`); netlink
  (`ROUTE`/`KOBJECT_UEVENT`/`GENERIC`) soporta bind con grupos 1/2/3, autobind,
  `EADDRINUSE`, unicast/multicast, snapshot uevent al grupo 1, hook de
  `/sys/.../uevent`, inventario rtnetlink de enlaces/direcciones/rutas/vecinos,
  GET/NEW/SET/DEL con ACK/DONE, multicast de mutaciones, `MSG_PEEK|MSG_TRUNC`,
  cmsg `NETLINK_PKTINFO` y controlador genérico mínimo. `read`/`write` funcionan
  sobre `FdObject::Socket`.
- **Tiempo, azar y miscelánea**: `clock_gettime`, `clock_getres`,
  `gettimeofday`, `time`, `nanosleep`/`clock_nanosleep` bloqueantes,
  `timer_create`..`timer_delete` POSIX, `getitimer`/
  `setitimer`/`alarm` (`ITIMER_REAL` + `SIGALRM`), `getrusage` (98: `struct rusage`
  de 144 bytes con `ru_utime`/`ru_stime` para `SELF`/`THREAD` y ceros para
  `CHILDREN`), `syslog` (103), `/dev/kmsg` y `/proc/kmsg` con ring de log del kernel,
  `uname`, `prctl`,
  (`PR_GET_DUMPABLE` incluido), `arch_prctl`, `sysinfo`, `getrandom`, `umask`,
  `getpriority`/`setpriority`, `sched_get_priority_max`/`min` (146/147),
  `/proc/loadavg` y `utime`/`stime` básicos en `/proc/<pid>/stat`, `vhangup`,
  `keyctl` (stub), `capget`/`capset`
  (versión 3 con writeback de versión preferida y `data == NULL` -> 0;
  `capset` permite activar effective desde permitted).
  Los relojes visibles, `timerfd`, `ITIMER_REAL`, `sysinfo` y `/proc/uptime`
  leen el reloj monótono calibrado por TSC (`arch::monotonic_nanos()`, legible
  con `IF=0`, fallback a ticks nominales); los timeouts de `poll`/`epoll` y el
  quantum del scheduler siguen en ticks nominales del LAPIC.
- **Futex**: `futex` con `WAIT`/`WAKE`, bitsets privados con timeouts y PI (`LOCK_PI`/`UNLOCK_PI`/`TRY`/`LOCK_PI2`)
  (`WAIT` relativo y `WAIT_BITSET` absoluto); `set_robust_list` y
  `get_robust_list`.

Límites que conviene tener presentes: `getpid` devuelve el `tgid` y `gettid`
el tid; `clone3` cubre el subconjunto de systemd (`clone_args` de 64/80/88
bytes, fork/hilo y `CLONE_PIDFD`); `openat2` acepta el `open_how` v0 con la
máscara `RESOLVE_*` (0x3f) y la delega al path walker existente, con
contención/`NO_SYMLINKS` best-effort y rechazo de `BENEATH|IN_ROOT` juntos;
`rseq` valida registro/desregistro pero devuelve `-EOPNOTSUPP` al
registrar (sin estado real); `epoll_create` clásico delega en `epoll_create1(0)`; `splice`
solo mueve entre pipe y fichero o pipe y pipe, sin `Pending` (un pipe
bloqueante sin progreso devuelve `EAGAIN`), y `mremap` trabaja sobre la región
alta y VMAs. `nanosleep` duerme con deadline y `EINTR` con restante; `getrandom` prefiere
virtio-rng y cae a xorshift64* (no es CSPRNG); `epoll` soporta `EPOLLET` y
`EPOLLONESHOT` (estado por registro, sin época global ni anidamiento, con
eventfd/timerfd/sockets) y `ppoll` instala temporalmente la máscara no nula y la restaura al volver o tras el handler de la señal; `epoll_pwait`/`epoll_pwait2` y `pselect6` aún ignoran la máscara.
Las mutaciones locales
viven en tmpfs y, con copy-up, en el upper del overlay; ext4 sirve datos y
namespace sobre montajes RW y hereda `-ENOSYS` solo en `mknod`/metadatos no
implementados; un montaje `RDONLY` corta las rutas nuevas con `-EROFS`;
`unlink`/`rmdir` dependen del driver. Los xattrs existen en
tmpfs (`user.*`, 64 KiB por inodo) y en overlay (backing efectivo y copy-up);
`flock` funciona en inodos con `cache_id`, en 9P y en pseudofilesystems sin
identidad propia (devtmpfs/procfs/sysfs/overlay) mediante una clave derivada del
montaje, incluyendo `/dev/console`, nodos de carácter y FIFOs.
`mknod` solo crea ficheros regulares y FIFOs (char/block/socket
`-EOPNOTSUPP`); los FIFOs admiten `O_RDWR` y el rename de directorios del
overlay devuelve `-EXDEV`. El path walk resuelve symlinks y los permisos POSIX
DAC se aplican con las credenciales del proceso; el `umask` se aplica en
`open(O_CREAT)`/`creat`, `mkdir`/`mkdirat`, `mknod`/`mknodat` (y al inodo
`S_IFSOCK`), faltan la tabla de conflictos
de los locks POSIX de `fcntl` (hoy se validan como no-op) y la resolución de
`dirfd` por dentry: la ruta guardada puede quedar obsoleta tras un rename de
directorio o un cambio de montaje. La red es una sola interfaz (virtio-net legacy o el fallback e1000e)
con configuración DHCP/estática de QEMU (`10.0.2.15/24`, gw `10.0.2.2`, DNS
`10.0.2.3`): DHCP de arranque con renovación/rebinding en runtime y aplicación
de IP/máscara/gateway/DNS en memoria (el fichero `resolv.conf` se escribe al
arrancar), sin IPv6; `O_NONBLOCK`/`SOCK_NONBLOCK` y `MSG_DONTWAIT` se modelan
en sockets de red y `accept4`; `sendmsg`/`recvmsg` cubren IPv4, UNIX y
netlink; los sockets ICMP `SOCK_DGRAM`/`SOCK_RAW` ya funcionan y los errores
ICMP type 3/11 se entregan a TCP/UDP; el netlink `ROUTE` tolera padding de
ceros de iproute2, publica `lo`/`eth0` con `IFINDEX` y aplica mutaciones
reales de enlaces/direcciones/rutas/vecinos a la pila/FIB/ARP;
`setsockopt`/`getsockopt` cubren `SOL_SOCKET` (timestamps, credenciales,
`SO_PEERCRED`, `SO_PEERGROUPS`, `SO_PASSPIDFD`, `SO_RCVBUF`/`SO_SNDBUF`,
`SO_KEEPALIVE`/`TCP_KEEP*`, `SO_BINDTODEVICE`, `SO_PRIORITY`,
`SO_RCVTIMEO`/`SO_SNDTIMEO`, `SO_ERROR`, `IP_TOS`/`IP_RECVTTL`/`IP_RETOPTS`/
`IP_PKTINFO`, `*BUFFORCE`, filtros estructurales) y `SOL_NETLINK`; TCP cliente
y servidor (`listen`/`accept`/`accept4`) fiable con retransmisión/RTO, OOO,
ventana del peer y `window scale` del peer, congestión mínima, keepalive,
`TIME_WAIT` y cola de envío/backpressure; `sendto`/`recvfrom` TCP con dirección
nula usan el stream y `MSG_PEEK`/`MSG_DONTWAIT` funcionan;
`recv` bloquea con `Pending::NetRead` salvo `O_NONBLOCK`/`MSG_DONTWAIT`, y la
pila descarta fragmentos IPv4. El resto devuelve
`-ENOSYS` con un log único
`kernel: enosys <nr>` para números menores de 512.

## Tests host y smokes QEMU

Los tests de host viven dentro del crate y no necesitan QEMU:

```bash
source scripts/env.sh

cargo test -p kernel
cargo check -p kernel --target x86_64-unknown-none
cargo clippy -p kernel --target x86_64-unknown-none -- -D warnings
```

No uses `--all-features` en el workspace: activaría el stub UEFI para el host.
La distribución histórica de tests por archivo está en
[`estructura.md`](estructura.md) §5; los conteos cambian y se actualizan al
cerrar cada bloque. La cobertura detallada, la matriz de smokes y los criterios
de aceptación están en
[`tecnica/07-testing-y-panic.md`](tecnica/07-testing-y-panic.md).

Los smokes de guest se ejecutan desde la raíz del workspace y necesitan una ESP
preparada con `cargo xtask image` (ver
[`kernel-tools`](../../kernel-tools/docs/README.md)):

```bash
cargo xtask image
bash repos/kernel-tests/qemu/boot-smoke.sh esp
TIMEOUT=90 bash repos/kernel-tests/qemu/matrix-smoke.sh
python3 repos/kernel-tests/qemu/interactive-smoke.py esp
BUSYBOX=1 python3 repos/kernel-tests/qemu/interactive-smoke.py esp
python3 repos/kernel-tests/qemu/net-smoke.py esp
python3 repos/kernel-tests/qemu/tcp-smoke.py esp
python3 repos/kernel-tests/qemu/fsmeta-smoke.py esp
python3 repos/kernel-tests/qemu/fsat-smoke.py esp
python3 repos/kernel-tests/qemu/xattrflock-smoke.py esp
python3 repos/kernel-tests/qemu/mknod-smoke.py esp
python3 repos/kernel-tests/qemu/9p-smoke.py esp
python3 repos/kernel-tests/qemu/xpm-smoke.py esp
python3 repos/kernel-tests/qemu/xpm-net-smoke.py esp
python3 repos/kernel-tests/qemu/persist-smoke.py esp
python3 repos/kernel-tests/qemu/sandbox-smoke.py esp
```

Los smokes de laboratorio `mesa-smoke.py`, `wayland-smoke.py`,
`secureboot-smoke.py` y `tpm-smoke.py` se ejecutan a mano (no están cableados
en `matrix-smoke.sh`). La matriz de smokes (cobertura, marcadores y criterios de aceptación) está en
[`tecnica/07-testing-y-panic.md`](tecnica/07-testing-y-panic.md#matriz-de-smokes).

Invocación individual desde la raíz del workspace, con la ESP ya preparada:

```bash
python3 repos/kernel-tests/qemu/interactive-smoke.py esp
python3 repos/kernel-tests/qemu/ash-smoke.py esp
python3 repos/kernel-tests/qemu/signal-smoke.py esp
python3 repos/kernel-tests/qemu/poll-smoke.py esp
python3 repos/kernel-tests/qemu/preempt-smoke.py esp
python3 repos/kernel-tests/qemu/fpu-smoke.py esp
python3 repos/kernel-tests/qemu/high-smoke.py esp
python3 repos/kernel-tests/qemu/filemap-smoke.py esp
python3 repos/kernel-tests/qemu/dyn-smoke.py esp
python3 repos/kernel-tests/qemu/bash-smoke.py esp
python3 repos/kernel-tests/qemu/pty-smoke.py esp
python3 repos/kernel-tests/qemu/job-smoke.py esp
python3 repos/kernel-tests/qemu/ptyjob-smoke.py esp
python3 repos/kernel-tests/qemu/pthread-smoke.py esp
python3 repos/kernel-tests/qemu/virtio-smoke.py esp
python3 repos/kernel-tests/qemu/net-smoke.py esp
python3 repos/kernel-tests/qemu/tcp-smoke.py esp
python3 repos/kernel-tests/qemu/ext4-smoke.py esp
python3 repos/kernel-tests/qemu/partition-smoke.py esp
python3 repos/kernel-tests/qemu/overlay-smoke.py esp
python3 repos/kernel-tests/qemu/fsmeta-smoke.py esp
python3 repos/kernel-tests/qemu/fsat-smoke.py esp
python3 repos/kernel-tests/qemu/xattrflock-smoke.py esp
python3 repos/kernel-tests/qemu/mknod-smoke.py esp
python3 repos/kernel-tests/qemu/9p-smoke.py esp
python3 repos/kernel-tests/qemu/xpm-smoke.py esp
python3 repos/kernel-tests/qemu/xpm-net-smoke.py esp
python3 repos/kernel-tests/qemu/persist-smoke.py esp
```

La matriz omite con aviso los pasos cuyo fixture opcional falta (`pthread`,
`mkfs.ext4`, `sfdisk`/`sgdisk`, `cache/xpm`, etc.); `overlay` y `persist` se
omiten sin busybox y `fsmeta`/`9p` fallan sin él. `xpm-net` necesita busybox y
`cache/xpm/xpm-local`, y se omite con aviso si falta alguno. `dyn`, `bash`,
`pty` y `ptyjob` fallan con un mensaje claro si la imagen no lleva la closure
dinámica. `net`, `tcp`, `fsmeta`, `fsat`, `xattrflock`, `mknod`, `partition`,
`9p`, `xpm`, `xpm-net` y `persist` se ejecutan por defecto (`NET=1`, `TCP=1`,
`FSMETA=1`, `FSAT=1`, `XATTRFLOCK=1`, `MKNOD=1`, `PARTITION=1`, `NINEP=1`,
`XPM=1`, `XPMNET=1`, `PERSIST=1`) y se omiten con el valor `0`. El paso
`partition` omite solo los checks de `/dev/vda1` y montaje por fuente cuando no
hay busybox. La última matriz funcional completa quedó en verde (TCG y arranque
KVM, incluidos `xpm`, `xpm-net`, `persist`, `net`, `tcp` y `9p`); la captura de
pantalla se valida aparte. Los requisitos exactos, las
variables (`NET`, `TCP`, `EXT4`, `PARTITION`, `DYN`, `BASH`, `PTY`, `PTYJOB`,
`PTHREAD`, `FSMETA`, `FSAT`, `XATTRFLOCK`, `MKNOD`, `NINEP`, `XPM`, `XPMNET`,
`PERSIST`, etc.) y los marcadores de cada script están en
[`kernel-tests/qemu/README.md`](../../kernel-tests/qemu/README.md).

## Deuda, límites y próximos pasos

- **Pendiente de F2/F2.1**: `rseq` real (hay validación y `EOPNOTSUPP`),
  `pselect` completo, `epoll` anidado y `EPOLLEXCLUSIVE`, procesar la robust
  list en `exit`. `kcmp` y `rt_sigtimedwait` ya están; `clone3` cubre el
  subconjunto de systemd (fork/hilo, `CLONE_PIDFD`, `CLONE_NEWUTS` y
  `clone_args` VER0/VER1/VER2); `CLONE_INTO_CGROUP` y los namespaces
  user/pid/net/ipc/cgroup/time siguen fuera.
- **F3 cerrado; F3.1-a/b/c, F3.2 (red virtual), F3.2-a/b (sincronización, búsqueda e instalación HTTP de
  búsqueda HTTP de `xpm`), F3.3-a/b/c y F3.4 (xpm local y `/persist`) cerrados**:
  F3.1 dejó disponible la superficie local de metadatos, enlaces, `dirfd`, xattrs, `flock`,
  `mknod`/FIFOs y overlay escribible (tmpfs con symlink/readlink, hard links,
  rename, chmod/chown/utimensat, xattrs `user.*`, `mknod` de ficheros/FIFOs y
  `stat`/`statx` con uid/gid/nlink/timestamps; overlay con symlinks, hard
  links, rename de ficheros y xattrs con copy-up). F3.2 dejó la red: virtio-net
  legacy, `NetStack` con ARP/IPv4/ICMP/UDP/TCP cliente, la pila global con
  configuración estática y los sockets 41-53 sobre `FdObject::Socket`, con los
  smokes `net`/`tcp`. Después se añadieron eventfd/eventfd2 (284/290),
  `getsockopt` mínimo, flags de `socket` y `sendto`/`recvfrom` TCP con dirección
  nula para reqwest/tokio. F3.2-a cerró la sincronización y búsqueda HTTP de
  `xpm`: `xpm -Sy` descarga `xaudit.db`, `xpm -Ss` lista
  `xaudit/xaudit-hello 1.0.0-1` y el smoke `xpm-net` lo cubre; la
  descarga/instalación de paquetes por HTTP está integrada (F3.2-b); TLS/GPG se
  validan con smokes locales y `xpm-aur` tiene cobertura tier 0. F3.3-a dejó los nodos de
  bloque (`S_IFBLK | 0o660` en `/dev`, registro global de devfs, `vda`/`vdaN` y
  montaje ext4 por fuente),
  F3.3-b el 9p RO y F3.3-c el 9p RW (`/host`, cliente 9P2000.L con
  create/write/rename y virtio-9p legacy). ext4 pasó a RW acotado (sin journal
  ni htree) con el adaptador `Ext4Device`/`WritableBlockDevice` y el smoke
  `ext4-rw-smoke.py`. Después se cerró el camino local de
  `xpm` (main `ET_DYN` alto, `fsync`/`futimens`, `getrandom` y lock de VMAs) y
  el overlay persistente `/persist` sobre `/host/root/{lower,upper,work}`.
  Quedan journal replay/consistencia de ext4 RW y virtio-fs; en 9p faltan xattrs nativos
  (el adaptador del overlay ve lista vacía),
  `mknod` de char/block/socket y los wrappers anteriores a un rename quedan
  obsoletos; `fsync`/`fdatasync` validan el fd y devuelven 0 sin enviar
  `Tfsync`. En la superficie local siguen `mknod` de
  char/block/socket, rename de directorios en overlay, unificar los alias lower
  que nunca se copiaron, la tabla de conflictos de los locks POSIX de `fcntl`
  (la validación ya existe) y la resolución de `dirfd` por dentry (`openat2`
  acepta ya la máscara `RESOLVE_*` best-effort; `faccessat2` y `fchmodat2`
  también están).
- **F6 wave-1**: inotify ya no usa el shim de laboratorio; cubre watches por
  `(fs_key, ino)`, `CREATE`/`DELETE`/`MOVED_FROM`/`MOVED_TO`/`MODIFY`/`ATTRIB`/
  `CLOSE_WRITE`/`DELETE_SELF`/`MOVE_SELF`/`IGNORED`/`UNMOUNT`/`Q_OVERFLOW` y
  `ONESHOT`/`EXCL_UNLINK`/`MASK_ADD`/`MASK_CREATE`/`ONLYDIR`/`DONT_FOLLOW`.
  Siguen fuera `IN_OPEN`/`IN_ACCESS`/`IN_CLOSE_NOWRITE`, `close_write` en
  `dup2`/`dup3` sobre destino abierto y `close_range`, y los caminos `*at` por
  fd (`fchmod`/`fchown`/`futimens`/`fsetxattr`) no emiten `IN_ATTRIB` de ruta.
  `kernel/src/vfs/` quedó dividido en `mod.rs`, `state.rs`, `mount.rs`,
  `path.rs`, `mutate.rs`, `permissions.rs`, `namespace.rs` (namespaces de
  montaje por proceso) y `security.rs` (`security.capability`); `fd/inotify.rs`
  (786 líneas) sigue por encima del límite blando. Las rutas y mutaciones usan
  DAC con las credenciales del proceso, y tanto `mount(2)` clásico como
  `fsconfig` aplican `tmpfs mode=`/`size=`. Sandbox (namespaces de montaje,
  `open_tree`/`mount_setattr`, seccomp, file caps, VFS DAC), `cgroup.events`,
  inotify real sin shim, netlink `ROUTE` con provider y TPM 2.0 CRB están
  implementados. Los smokes `mesa` y `wayland` pasan sin shim (`F6_SYSTEMD_SHIM=0`,
  `WAYLAND_SMOKE_SHIM=0`) y no están cableados en `matrix-smoke.sh`; lo mismo
  aplica a `sandbox-smoke.py`, `secureboot-smoke.py` y `tpm-smoke.py`.
- **Deuda de red**: IPv6, `SCM_PIDFD`, filtros BPF reales, timestamps de
  hardware, SACK selectivo/SYN cookies/PMTU, reensamblado de fragmentos IPv4,
  `SO_RCVTIMEO` sin deadline en `Pending::NetRead`, `SO_PRIORITY` sin qdisc y
  actualización de `/etc/resolv.conf` tras renovación DHCP; netlink `ROUTE`
  tiene provider mutable del kernel con inventario `lo`/interfaz, direcciones,
  rutas y vecinos ARP aplicados a la pila, GETLINK/GETADDR/GETROUTE/GETNEIGH,
  ACK/DONE, mutaciones con multicast a los grupos rtnetlink, `SOL_NETLINK` booleano con
  `NETLINK_PKTINFO`/cmsg y `NETLINK_GENERIC` mínimo de controlador, pero no
  tiene FIB mutable/rutas multipath ni TLVs de ACK extendido; `getsockopt`
  cubre `SOL_SOCKET`/`SOL_NETLINK`, TCP acepta un MSS por `send` y la pila usa
  configuración estática de QEMU user-mode. `recv` bloquea con
  `Pending::NetRead`.
