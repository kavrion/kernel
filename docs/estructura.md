# kernel — estructura del repositorio

Referencia de "qué hay y dónde va cada cosa" en el crate `kernel`. Se actualiza
al crear o mover módulos, al cambiar APIs y al cerrar cada fase. El diseño y el
comportamiento se detallan en [`tecnica/`](tecnica/) (índice en
[`tecnica.md`](tecnica.md)); este documento se centra en la organización
física. El flujo instalado de `xinstall` quedó cerrado y validado (2026-12-17 y
ISO online final 2026-12-20); la ISO live aún usa el kernel de compatibilidad
Arch enmascarado con `quiet`, porque Kavrion no tiene todavía ISO9660, SquashFS
ni dispositivos loop.

## 1. Vista general

`kernel` es el composition root: un crate `no_std` con `alloc` que compila como
librería para `x86_64-unknown-none` y, con la feature `uefi`, como binario
`kernel-uefi` para `x86_64-unknown-uefi`. No contiene código de host fuera de
los tests unitarios. No hay carpetas `tests/` ni `scripts/` en este repo: los
tests de host viven en `src/` y los smokes de guest en `kernel-tests`.

```text
kernel/
├── Cargo.toml              # crate, dependencias, feature `uefi` y binario
├── rust-toolchain.toml     # Rust 1.100.0 y targets
├── README.md               # índice de documentación
├── LICENSE / NOTICE        # Doble licencia GPL-3.0-or-later/comercial y atribución
├── docs/
│   ├── README.md           # portal de documentación
│   ├── tecnica.md          # índice técnico
│   ├── tecnica/            # detalle por dominio (01..11; 06 en subpáginas)
│   └── estructura.md       # este documento
└── src/
    ├── lib.rs              # raíz: módulos, re-exports de servicios y constantes
    ├── panic.rs            # #[panic_handler] solo en target_os = "none"
    ├── acpi.rs             # inventario ACPI (RSDP/XSDT/RSDT, FACP/DSDT/SSDT, DMAR, TPM2) y PciAccess (ECAM/legacy)
    ├── ahci.rs             # adaptador bloque AHCI/SATA: BAR5, AhciController, /dev/sdaN y flush
    ├── console.rs          # consola serie COM1 (disciplina canónica ICANON/ECHO/ISIG), KernelConsole y estado de terminal
    ├── gfx/
    │   ├── mod.rs          # integración local con kernel-gfx
    │   └── fbcon.rs        # consola de texto GOP a pantalla completa
    ├── init.rs             # kernel_main: arranque, page tables y entrada a ring 3
    ├── smp.rs              # parking de APs (INIT-SIPI-SIPI) tras ExitBootServices
    ├── kma.rs              # KMA-M0..M3: fixtures, KmaManager, Busy/descarga, imports y tampered
    ├── tpm.rs              # TPM 2.0 CRB: MMIO, GetCapability, PCR16, /dev/tpm0
    ├── page_cache.rs       # page cache read-through: LRU, CacheStats y reclamo
    ├── page_cache/
    │   ├── slab.rs         # PageData, PageSlab, SlabPool y PageBuf con ranuras reutilizables
    │   ├── global.rs       # instancia global PAGE_CACHE, entry points y reclaim
    │   ├── tests.rs        # tests host base de página, pins, stats y read-through
    │   └── tests/
    │       ├── lru.rs      # tests de orden LRU, capacidad de 160 MiB y estrés
    │       └── support.rs  # inodos mock y helpers de test
    ├── net.rs              # pila IPv4 global sobre Nic (virtio-net/e1000e), sockets y poll
    ├── net/
    │   ├── boot_dhcp.rs    # sonda DHCP de arranque sobre NetStack
    │   ├── dhcp_runtime.rs # renovación/rebinding DHCP en runtime y aplicación de lease
    │   ├── cmsg.rs         # SCM_CREDENTIALS/SCM_RIGHTS y cmsgs de timestamp: ControlWriter, parseo y encoders
    │   ├── icmp_socket.rs  # IcmpSocket (ping SOCK_DGRAM y SOCK_RAW ICMP), ping_group_range y wake
    │   ├── net_socket.rs   # union NetSocket (UDP/ICMP/TCP/UNIX/netlink) y despacho de descriptores
    │   ├── netlink_socket.rs # wrapper netlink: bind/snapshot, membresía, passcred, envio/recepcion
    │   ├── rights.rs       # SCM_RIGHTS: referencias compartidas del FdObject, payload y entrega cross-slot
    │   ├── route.rs        # provider NETLINK_ROUTE mutable y hotplug al publicar la pila
    │   ├── sockopt.rs      # setsockopt/getsockopt y SockOptions (buffers, timeouts, keepalive, bindtodevice, prioridad...)
    │   ├── sockopt/tests.rs # tests host de opciones de socket
    │   ├── tcp_socket.rs   # TcpSocket y contrato de descriptor
    │   ├── udp_socket.rs   # UdpSocket y contrato de descriptor
    │   ├── uevent.rs       # snapshot de inventario y hook de /sys/.../uevent hacia netlink grupo 1
    │   └── unix_socket.rs  # wrapper AF_UNIX de descriptor con credenciales, grupos, derechos y opciones
    ├── e1000e.rs           # adaptador Intel 82574L: PCI, BAR0, DMA y NetDevice
    ├── dynamic/            # loader con bias: dinámico y static PIE
    │   ├── mod.rs          # planes ET_DYN/ET_EXEC, PT_INTERP, load, VMAs y random
    │   └── stack.rs        # stack SysV de 8 MiB y auxv (AT_BASE=0 para static PIE)
    ├── proc_backend.rs     # backend real de /proc
    ├── exec/               # execve y resolución de ejecutables
    │   ├── mod.rs          # execve, selección VFS/cpio, intérpretes y root lógico
    │   ├── test_support.rs # ELF sintéticos compartidos por los tests de host
    │   ├── tests.rs        # tests de rutas, symlinks, selección y root
    │   ├── loader_tests.rs # tests de planes, bias, static PIE, auxv y stack
    │   └── mapping_tests.rs # test host de mapeo W^X/entry/brk de un static PIE
    ├── user.rs             # loader cpio/ELF, stack SysV y re-exports de mapeo
    ├── user/map.rs         # map_anon/map_page* y map_page (con rollback de frames)
    ├── sched.rs            # política fair pura (pesos y vruntime)
    ├── signals.rs          # modelo POSIX de señales y frame de usuario
    ├── pty.rs              # pares PTY, line discipline y /dev/ptmx
    ├── vfs/                # estado VFS partido por responsabilidad
    │   ├── mod.rs          # declaraciones y re-exports
    │   ├── state.rs        # VFS global, generaciones, boot y hook de cgroup.events
    │   ├── mount.rs        # mount/umount, drivers, API nueva y montajes ocultos
    │   ├── path.rs         # resolución, identidades de inodo, metadata y devfs virtual
    │   ├── mutate.rs       # mutaciones de namespace y metadatos con DAC
    │   ├── permissions.rs  # puente Credentials del proceso <-> DAC de kernel-fs
    │   ├── namespace.rs    # namespaces de montaje por proceso (unshare/setns/inherit/forget)
    │   ├── security.rs     # security.capability y magic de namespaces
    │   └── tests.rs        # tests de host del VFS y de la demo overlay
    ├── drm/                # /dev/dri/card0 y /dev/dri/renderD128 (F4.1 + extended)
    │   ├── mod.rs          # selección de backend, registro de nodos, errores
    │   ├── backend.rs      # backend de memoria: dumb buffers, CRTC/connector/plano, framebuffers
    │   ├── backend/
    │   │   ├── ops.rs      # seam DrmBackendOps
    │   │   ├── device.rs   # adaptador DrmDevice del backend de memoria
    │   │   ├── state.rs    # estado compartido de scanout/objetos
    │   │   ├── gem.rs      # handles GEM y FLINK/OPEN con refcounts
    │   │   ├── props.rs    # propiedades KMS y blobs
    │   │   ├── atomic.rs   # validación y aplicación atómica
    │   │   └── tests*.rs   # tests del backend
    │   ├── file.rs         # DrmFile por open: handles, fbs, blobs, cliente, eventos y master
    │   ├── file/
    │   │   ├── handles.rs  # ownership y refcounts de handles/fbs/blobs
    │   │   └── modeset.rs  # SETCRTC, PAGE_FLIP, SETPLANE y MODE_ATOMIC
    │   ├── ioctl.rs        # dispatcher DRM y allowlist de renderD128
    │   ├── ioctl/
    │   │   ├── gem.rs      # VERSION, GET_CAP, UNIQUE, caps, GEM/PRIME y client name
    │   │   ├── kms.rs      # recursos, CRTC/connector, dumb, fb, page flip, plano y DIRTYFB
    │   │   ├── props.rs    # GETPROPERTY/PROPBLOB/OBJ_* y SETPROPERTY
    │   │   ├── atomic.rs   # MODE_ATOMIC (flags, test-only, validación)
    │   │   ├── user.rs     # UserCopy sobre syscall/user
    │   │   ├── wire.rs     # structs de usuario
    │   │   └── tests*.rs   # tests del dispatcher
    │   ├── events.rs       # cola acotada de drm_event_vblank/CRTC_SEQUENCE y read/poll
    │   ├── sysfs_hooks.rs  # hook de conectores DRM/EDID y revocación de master por VT
    │   ├── dma_buf.rs      # descriptor dma-buf/PRIME sobre un handle GEM
    │   ├── props.rs        # catálogo de propiedades KMS y helpers de modo
    │   ├── memory.rs       # DumbMemory y frames contiguos
    │   ├── virtio.rs       # backend DRM sobre virtio-gpu 2D
    │   ├── virtio/tests.rs # tests del backend virtio-gpu
    │   ├── backend/simpledrm.rs # backend DRM sobre framebuffer GOP de firmware
    │   ├── backend/syncobj.rs   # syncobj binario/timeline síncrono
    │   └── tests.rs        # tests de integración del módulo
    ├── mmio_mapper.rs      # MmioMapper sobre tablas activas (virtio-gpu, xHCI)
    ├── virtio_blk.rs       # driver legacy virtio-blk 0.9 y registro vda/vdaN
    ├── nvme.rs             # probe PCI, BAR0/MMIO, block device nvme0n1
    ├── nvme/
    │   └── tests.rs        # tests host del adaptador de bloque NVMe
    ├── virtio_rng.rs       # driver legacy virtio-rng 0.9
    ├── virtio_net.rs       # driver legacy virtio-net 0.9 y NetDevice
    ├── virtio_9p.rs        # driver legacy virtio-9p 0.9 y NinePChannel
    ├── input.rs            # nodos evdev /dev/input/event0..7 (virtio-input + fallback xHCI, timestamps monótonos calibrados)
    ├── input/
    │   ├── clients.rs      # colas por descriptor abierto (una copia por cliente) y broadcast de eventos
    │   ├── probe.rs        # probe virtio-input moderno, capas, cola y metadata
    │   ├── queue.rs        # adaptador split-ring DMA del event queue
    │   ├── queue/tests.rs  # tests host de la cola
    │   ├── evdev.rs        # InputInfo, EvdevState, bitmaps por tipo, ABS info y event forwarding
    │   ├── ioctl.rs        # EVIOC* (EVIOCGNAME/PHYS/UNIQ, GBIT, GABS/SABS, GRAB, SCLOCKID) y UserCopy
    │   ├── tests.rs        # tests host de evdev, routing, grab y timestamps
    │   ├── tests_ioctl.rs  # tests host del dispatcher ioctl con ventana de usuario fake
    │   └── xhci.rs         # probe xHCI, BAR0/DMA, metadata y adaptador de poll
    ├── bin/
    │   └── uefi.rs         # stub UEFI: BootInfo, KBI/initramfs y handoff
    ├── fd/                 # tabla de descriptores, pipes, FIFOs, PTY, sockets, eventfd, poll, inotify y flock
    │   ├── mod.rs          # declaraciones, re-exports y orden de locks
    │   ├── table.rs        # FD_MAX (512), FdObject, FdSlot y tablas
    │   ├── dup.rs          # dup/dup2/dup3 y fd_dup_from para compartir objetos entre slots
    │   ├── mount.rs        # fsopen/fsconfig/fsmount y descriptor de montaje
    │   ├── ops.rs          # open/read/write/lseek/getdents/stat/dup...
    │   ├── pidfd.rs        # pidfd_open, pidfd_send_signal y readiness P_PIDFD
    │   ├── namespace.rs    # descriptor de namespace /proc/.../ns/{mnt,uts} para setns
    │   ├── range.rs        # close_range y CLOEXEC masivo sobre la tabla
    │   ├── pipe.rs         # Pipe, extremos, buffer de 4 KiB, attach y Drop
    │   ├── fifo.rs         # registro de FIFOs por CacheId con Weak<Pipe>, O_RDONLY/O_WRONLY/O_RDWR
    │   ├── poll.rs         # PollState (revents + contador) y readiness de consola/fichero/pipe/PTY/eventfd/socket
    │   ├── epoll.rs        # EpollState, intereses con estado edge/oneshot, epoll_ctl, recogida y epoll anidado/pollable
    │   ├── epoll/tests.rs  # tests host de epoll_ctl/readiness, edge y oneshot
    │   ├── epoll/nested_tests.rs # tests host de epoll anidado y poll sobre fd epoll
    │   ├── eventfd.rs      # contador de 8 bytes, EFD_* y wake de lectores
    │   ├── timerfd.rs      # timerfd: expiraciones en ns monótonos y deadline de despertar en ticks
    │   ├── inotify.rs      # Inotify: watches por (fs_key, ino), cola de 256, máscaras, notificaciones y read/poll (786 líneas)
    │   ├── signalfd.rs     # signalfd y cola de siginfo por slot
    │   ├── flock.rs        # tabla de advisory locks por open-file-description y clave de inodo
    │   ├── tests.rs        # tests de host del dominio
    │   └── tests/
    │       ├── read_bypass.rs # tests del bypass de lecturas grandes del page cache
    │       ├── inotify.rs     # tests de watches, identidad, máscaras y read/poll
    │       └── inotify_events.rs # eventos, cgroup hook, DELETE_SELF/UNMOUNT/ONESHOT y límites
    ├── process/            # procesos, scheduler, señales por slot y esperas
    │   ├── mod.rs          # declaraciones, re-exports y constantes
    │   ├── table.rs        # Process, ProcessTable, pilas y getters/setters
    │   ├── sched.rs        # hooks de timer, salida de syscall y page fault
    │   ├── fork.rs         # fork y CLONE_THREAD (slot lider, TLS, tid/ctid, CLONE_NEWUTS)
    │   ├── exit.rs         # exit de hilo, exit_group y liberacion diferida
    │   ├── vma.rs          # tabla de VMAs Anon/File, flags pinned/shared
    │   ├── vma/slot.rs     # reset/copy/with_table y release_vma (teardown sin heap)
    │   ├── vma/tests.rs    # tests host de place/insert/remove/protect/pinned
    │   ├── vma/wx_tests.rs # tests host de W^X anónimo privado y rechazo en fichero
    │   ├── wait.rs         # exit, wait4, reaping, liberación de roots y SIGCHLD
    │   ├── wait/tests.rs   # tests host de wait4, stop/continue y reaping
    │   ├── waitid.rs       # waitid, P_PIDFD, siginfo de 128 bytes y liveness
    │   ├── signal.rs       # acciones, pending, entrega, stop/continue y kill/tgkill
    │   ├── tty.rs          # terminal de control por sesión (CTTY)
    │   ├── pending.rs      # Pending por slot, wake de pipes/PTY/eventfd/red/poll y deadlines
    │   ├── pending/
    │   │   ├── accept.rs   # bloqueo de accept/accept4 con Pending::NetAccept
    │   │   ├── complete.rs # finalización con CR3 del destino, EINTR y slot de recursos del líder
    │   │   ├── deadline.rs # next_io_deadline/wake_expired_io (poll/epoll/timerfd/futex/señales)
    │   │   ├── signal_wait.rs # rt_sigtimedwait y siginfo de espera
    │   │   └── tests.rs    # tests de host de la tabla Pending
    │   ├── fpu.rs          # reset del estado FPU por proceso
    │   ├── mm.rs           # brk bajo, mmap alto con VMAs, munmap y mprotect
    │   ├── mm/fork_pins.rs # pins de páginas compartidas en fork y rollback fallible
    │   ├── mm/mremap.rs    # mremap(25): grow/shrink in-place, move, MREMAP_FIXED y DONTUNMAP
    │   ├── futex.rs        # claves privadas y wake de futex
    │   ├── robust.rs       # robust list guardada (sin procesar al salir)
    │   ├── session.rs      # pgid y sid por proceso
    │   ├── uts.rs          # namespace UTS por slot: hostname/domainname, unshare/setns/inherit/forget
    │   ├── uts/tests.rs    # tests host de aislamiento, herencia y capacidades UTS
    │   ├── cred.rs         # credenciales POSIX y capability sets por proceso
    │   ├── cred/
    │   │   └── tests.rs    # tests de host de credenciales y capabilities
    │   ├── file_caps.rs    # security.capability, setuid/setgid y transformación en exec
    │   ├── seccomp.rs      # filtros seccomp BPF clásicos por proceso/hilo
    │   ├── seccomp/
    │   │   └── tests.rs    # tests host de verificación BPF, acciones y herencia
    │   └── tests.rs        # tests de host del dominio
    └── syscall/            # dispatcher y dominios de syscalls
        ├── mod.rs          # dispatch, constantes y registro por número
        ├── user.rs         # validación y copia de memoria de usuario
        ├── fs/             # open/creat/stat/getdents/mount/cwd, dirfd, umask y mutaciones
        │   ├── mod.rs      # declaraciones, re-exports y helpers de umask
        │   ├── path.rs     # resolución de paths, mount, openat/creat, chroot, readlink
        │   ├── meta.rs     # stat/statx/access/statfs
        │   ├── mutate.rs   # mkdir/mknod/chmod/chown/rename/link/symlink/fallocate
        │   ├── io.rs       # close/dup/getdents/fcntl/preadv/pwritev
        │   └── tests.rs    # tests host de umask y creación
        ├── mount_api.rs    # fsopen/fsconfig/fsmount/move_mount/open_tree/mount_setattr; fspick EOPNOTSUPP
        ├── namespace.rs    # unshare/setns de montaje y UTS; sethostname/setdomainname; tests en namespace/
        ├── namespace/tests.rs # tests host de UTS, /proc/.../ns/uts y setns
        ├── seccomp.rs      # seccomp(2) y enforcement de filtros BPF clásicos
        ├── compat.rs       # kcmp(312) y compatibilidad de syscalls
        ├── xattr.rs        # xattrs 188-199
        ├── fs_extra/
        │   ├── mod.rs      # openat2(437), fadvise64(221), setxattrat(463), fachada y tests
        │   └── copy.rs     # copy_file_range(326) y fallback de FICLONE/FICLONERANGE en trozos de 1 MiB
        ├── fs_extra/tests.rs # tests host de fs_extra
        ├── misc_extra.rs   # add_key(248), name_to_handle_at(303), bpf(321), rseq(334), ioperm(173), get_mempolicy(239)
        ├── misc_extra/tests.rs # tests host de misc_extra
        ├── flock.rs        # flock advisory 73
        ├── io.rs           # read/write/readv/writev/ioctl (incl. FICLONE/FICLONERANGE)/fcntl
        ├── poll.rs         # poll/ppoll y familia epoll (create/create1/wait/pwait/pwait2)
        ├── select.rs       # select/pselect6 por fd_set
        ├── fchdir.rs       # fchdir(81): dirfd real, EBADF/ENOTDIR y prefijo de chroot
        ├── ioprio.rs       # ioprio_set/get(251/252): WHO_*, clases y niveles, permisos y tabla lateral
        ├── splice.rs       # splice(275): pipe<->fichero y pipe<->pipe, flags, offsets y EAGAIN sin pending
        ├── mm.rs           # brk/mmap/mprotect/munmap/mremap
        ├── process.rs      # fork/clone/vfork/execve/wait4/waitid/pidfd/umask/inherit_priority
        ├── clone3.rs       # clone3 (args v0-v2, CLONE_PIDFD, vfork y stack)
        ├── close_range.rs  # close_range (436) y CLOEXEC masivo
        ├── signal.rs       # rt_sig*/kill/tgkill
        ├── time.rs         # relojes calibrados, itimer, alarm, timerfd y enlaces a sleep/posix
        ├── time/sleep.rs   # nanosleep/clock_nanosleep bloqueantes (Pending::Poll vacío, ABSTIME y restante)
        ├── time/posix.rs   # timer_create/settime/gettime/getoverrun/delete POSIX (222-226)
        ├── time/tick.rs    # calibración única del tick LAPIC y tick_deadline_for
        ├── time/settimeofday.rs # settimeofday(164): validación, CAP_SYS_TIME y epoch
        ├── time/tests.rs   # tests host de tiempo, relojes, itimer, sleeps y POSIX timers
        ├── misc.rs         # uname/prctl/arch_prctl/sysinfo/getrandom/eventfd
        ├── caps.rs         # capget/capset v1/v2/v3 sobre las credenciales del slot
        ├── net.rs          # sockets AF_INET/AF_UNIX/AF_NETLINK, opciones 54/55, sockaddr y sendmmsg
        ├── net/seqpacket_tests.rs # tests host de AF_UNIX SOCK_SEQPACKET (bind/listen/accept4, límites, derechos)
        ├── net/mmsg_tests.rs # tests host de sendmmsg y sendmsg de stream grande con derechos
        ├── net/unterminated_tests.rs # tests host de sockaddr_un sin NUL en bind/connect
        ├── futex.rs        # entradas WAIT/WAKE, bitsets, robust list y despacho PI
        ├── futex/pi.rs     # LOCK_PI/UNLOCK_PI/TRYLOCK_PI y transferencia de dueño
        ├── futex/tests.rs  # tests host de futex, PI y robust list
        ├── f6_tests.rs     # tests host de ioprio, fchdir, splice, mremap y epoll edge/oneshot
        ├── f6_epoll_tests.rs # tests host de EPOLLET en timerfd/sockets
        └── tests.rs        # tests de host del dominio
```

## 2. Responsabilidad de cada archivo

### Raíz y arranque

| Archivo | Responsabilidad | Notas |
|---|---|---|
| `src/lib.rs` | Declara los módulos públicos, re-exporta `kernel_drivers`, `kernel_fs`, `kernel_gfx` (como `gfx_api`) y `kernel_net`, declara el módulo local `gfx` y define `KERNEL_NAME = kernel_abi::identity::PRODUCT` (`Kavrion`) y `KERNEL_RELEASE = kernel_abi::identity::RELEASE` (`0.1.0-kavrion`). | Punto de entrada de la API del crate; no debe contener lógica. El alias `gfx_api` evita confundir el servicio con el módulo local `gfx`. |
| `src/panic.rs` | `#[panic_handler]` de bare metal: escribe `kernel: panic: ...` y detiene la CPU. | Solo se compila en `target_os = "none"`; en host usa el panic de `std`. |
| `src/bin/uefi.rs` | Stub UEFI: `ExitBootServices`, mapa de memoria, GOP, RSDP, rango `LoadedImage`, initramfs embebido del KBI (`.kavrion`) con fallback a `EFI\BOOT\initramfs.cpio`, y salto a `kernel_main`. | Usa `kernel_libs::pe` para validar el PE cargado y copia la sección a un `Vec` antes de salir de boot services. Usa el crate externo `uefi = "=0.42.0"` (vendorizado) y una arena estática de 1 GiB (`HEAP_SIZE`) con el allocator free-list de `libs/free-list-alloc` (lazy init y `GlobalAlloc` con spinlock); la copia del initramfs embebido y del cmdline usan reserva fallible y el stub registra `image base`/`len` y el tamaño del initrd. Es la única dependencia externa permitida. |
| `src/init.rs` | `kernel_main`: valida `BootInfo`, inicializa arch/syscall, dibuja el patrón de framebuffer, inicializa `gfx::fbcon`, el frame allocator, ACPI, page tables, VFS, timer, aparca las APs, virtio (blk/rng/net/9p), NVMe y procesos; registra `vda`/`vdaN` y `nvme0n1`, monta ext4 y 9p, y entra en ring 3 o queda en `idle`. También expone `with_frames`, `initramfs` y `clone_address_space`. | Orquesta el arranque; no implementa políticas de servicio. Contiene `unsafe` acotado con `// SAFETY:` para el mapa de memoria, CR3, el patrón de framebuffer y la entrada a ring 3. |
| `src/acpi.rs` | Descubrimiento ACPI del arranque: lee el RSDP identidad-mapeado, recorre XSDT/RSDT con `read_table` (longitud ≤ 1 MiB y checksum), conserva el recorrido MADT/MCFG/FACP de `smp::park`, ejecuta `AcpiTables::parse` para FACP/DSDT/SSDT, DMAR (DRHD/RMRR/ATSR) y `TPM2`, construye `AmlMachine` (`\_S5`) y guarda `PlatformInfo` (PM1/reset/DRHD/tpm2). Escribe `kernel: acpi aml ...`, `kernel: acpi tpm2 ...`, `kernel: iommu dmar ...` y las líneas de error sin bloquear el arranque. | `src/iommu.rs` programa VT-d con dominio identidad, interrupt remapping y dominios por BDF; faltan ATS y aislamiento DMA estricto. `phys_slice` es el `unsafe` acotado con `// SAFETY:`. |
| `src/smp.rs` | Lee la lista de CPUs de la MADT, filtra el BSP, clona un address space estable para las APs, instala un trampoline por AP, envía `INIT`-`SIPI`-`SIPI` y espera el contador `kernel: ap parked=N`. | Solo parking: no hay scheduling, timer ni IPIs de reschedule en APs. Un fallo se registra y el arranque sigue; las APs quedan en `cli; hlt`. |
| `src/kma.rs` | Integración KMA: embebe `demo.kmod`, `demo-imports.kmod` y `demo-bad.kmod`, usa `KmaManager` bajo `with_frames` (load/init, `acquire`/`Busy`, `release`, unload con teardown, imports y stats) y escribe `kernel: kma ...`, `tampered=rejected` o `kernel: kma error`. | Se ejecuta tras CR3/APs y antes de virtio-blk. El loader verifica Ed25519/keyring/revocación antes de mapear; no soporta descarga en caliente SMP. Límites en `kernel-core/docs/tecnica/06-kma-m3.md`. |
| `src/tpm.rs` | TPM 2.0 CRB: mapea `control_address - 0x40` con `ActivePageTablesMapper`, ejecuta `GetCapability`, lee/extiende PCR 16 con SHA-256 de initramfs/KBI (o imagen del kernel) y registra `/dev/tpm0` (`10:224`) como `CharDevice` acotado a 4096 B; logs `kernel: tpm2 ...`. | Solo start method 7 (CRB polling); fallo no bloqueante; sin TIS/TPM 1.2/`/dev/tpmrm0`/log de eventos. Tests en `src/tpm/tests.rs`. |

### Userland, VFS, memoria y consola

| Archivo | Responsabilidad | Notas |
|---|---|---|
| `src/exec/mod.rs` | `execve`: resuelve la ruta y los symlinks del initramfs, detecta `PT_INTERP`, lee el intérprete por VFS, clasifica `ET_DYN` (dinámico o static PIE) frente a `ET_EXEC`, clona el address space, carga la imagen con bias/auxv y activa el nuevo root/frame. | Un fallo antes de activar destruye el root nuevo y deja la imagen vieja intacta; tras el cambio de CR3 libera el root viejo y `reset_slot` suelta los pins de las VMAs antiguas. `ElfError::NoMemory` se propone como `ENOMEM`, el resto de errores ELF como `ENOEXEC`/`E2BIG`, y la lectura del ejecutable/intérprete usa `try_reserve_exact`. Los static PIE (`ET_DYN` sin `PT_INTERP`) usan `dynamic` con `interpreter = None`, `AT_BASE = 0`, `AT_PHDR`/`AT_ENTRY` del main y entrada `bias + e_entry`; `ET_EXEC` sin intérprete conserva `user::load_elf`. |
| `src/exec/test_support.rs` | Constructores ELF sintéticos compartidos: cabecera, `PT_LOAD`, imagen static PIE con `PT_GNU_RELRO`, delta `vaddr - offset` y `PT_GNU_STACK`. | Solo bajo `cfg(test)`. |
| `src/exec/tests.rs` | Tests de host de `execve`: normalización de rutas, symlinks, cadena límite, selección VFS/cpio, intérpretes en el root lógico y resolutor de root. | No mapea frames ni toca CR3. |
| `src/exec/loader_tests.rs` | Tests de host de planes de carga: bias `ET_DYN`/`ET_EXEC`, ventana alta, W^X, `PT_INTERP`, auxv completo y stack de 8 MiB; incluye static PIE sin `PT_INTERP` con `AT_BASE = 0`, `ET_EXEC` de 54 MiB y PIE con 64 MiB de `.bss`. | Cubre el plan y el stack; el mapeo real está en `mapping_tests.rs`. |
| `src/exec/mapping_tests.rs` | Tests host Linux x86_64 que materializan el static PIE con `dynamic::load` y un `ET_EXEC` con `.bss` con `user::load_elf` sobre pools de frames propios; comprueban bias, PTE W^X, entry, brk, stack, copia de segmentos y `NoMemory` cuando el pool se agota. | El pool es un `mmap` fijo de test; no toca CR3. |
| `src/dynamic/mod.rs` | Loader con bias: `plan_main` (`ET_DYN`/`ET_EXEC`), `PT_INTERP`, `MainPlan.high` para un `ET_DYN` grande entre `USER_HIGH_MAIN_BASE` y `USER_HIGH_MAIN_LIMIT` (ventana de 256 MiB), `plan_interp`, `load` con intérprete opcional (static PIE), mapeo W^X y `register_vmas`. | Sin COW/demand paging; un `ET_DYN` pequeño sigue en la ventana PIE de ~8 MiB, el main grande (por ejemplo `xpm`, `Hyprland`, `xwww`) usa la ventana alta y conserva `brk = USER_BASE`, un `ET_EXEC` fijo (como `cc1` de GCC, ~54 MiB) se planifica en la ventana baja de 1 GiB y el intérprete ocupa los 8 MiB de `USER_HIGH_BASE`. `PageMap` es un `Vec` ordenado con `try_reserve` y `load`/`load_image`/`map_stack` devuelven `ElfError` (`NoMemory` se propaga como `ENOMEM`). Un static PIE entra por `interpreter = None`; el `mprotect` de RELRO de glibc es real en la ventana alta con VMA registrada y no-op en la baja. |
| `src/dynamic/stack.rs` | Construcción del stack SysV de 8 MiB y auxv completo (`AT_PHDR`/`AT_PHENT`/`AT_PHNUM`/`AT_ENTRY`/`AT_BASE`, `AT_RANDOM`, `AT_EXECFN`, `AT_HWCAP`...). | `AT_BASE` es el bias del intérprete en binarios dinámicos y cero para static PIE, de modo que glibc puede auto-relocalizarse. |
| `src/page_cache.rs` | Page cache global por `(fs_id, ino, página)`: `PageBuf` sobre `PageSlab` de `page_cache/slab.rs` (slabs alineados de 4 páginas / 16 KiB con `UnsafeCell` documentado para slots exclusivos, mapa de bits de ranuras libres y marca `pooled` para inserciones/extracciones O(1)), `SlabPool` por cache que reutiliza huecos antes de crear otro slab y libera los slabs vacíos, capacidad por defecto `DEFAULT_CAPACITY = 40960` páginas (160 MiB, presupuesto dinámico 4-160 MiB según RAM), índice `BTreeMap<Key, Entry>` más orden de expulsión `BTreeSet<(stamp, Key)>` de entradas sin pin, `read_page`/`read_page_limited`/`read_pages_window(_with)`/`pin_page`/`pin_existing`/`unpin(_range)`/`invalidate`, `evict_pages`/`reclaim`, `resident_page`, registro de inodos y `CacheStats` (capacidad y contadores de read-ahead). Read-ahead de hasta 256 páginas (1 MiB, máximo bulk de virtio-blk) alineadas en `fill_window`, con `scratch`; `probe_untouched` evita mover la LRU por cada página de una ventana. `read_page` no registra inodos; `mmap` lo hace con `register_inode` y `fd_read`/`fd_pread` lo usan como read-through de ficheros regulares con `cache_id` (EOF, cursor e invalidación por `notify_modified`); las lecturas de `>= LARGE_READ_BYPASS` (128 KiB) van directas a `Inode::read` sin insertar páginas. | La evicción y la invalidación saltan entradas pinned; `invalidate` recorre solo el rango de `id` en el `BTreeMap` sin asignar un `Vec` intermedio; el orden de expulsión se mantiene en `O(log n)` por acceso o cambio de pin y la capacidad solo acota las entradas sin pin (el mapa puede crecer por pinned); los inodos compartibles (CpioFs/ext4 RO) y los mapeos `MAP_SHARED` de tmpfs mapean la página física con `PageFlags::SHARED`; el writeback lee la página residente, omite páginas cero si el inodo ya era cero en ese rango y llama a `Inode::write` sin el lock; sin estado `Loading`. `page_cache/global.rs` contiene la instancia global, los entry points y `reclaim(bytes)`, que el allocator UEFI invoca al fallar una asignación para evictar páginas sin pin con `try_lock`. Tests en `page_cache/tests.rs` y `page_cache/tests/lru.rs`, incluidos orden LRU, capacidad de 160 MiB, estrés de expulsión, reutilización de ranuras/slabs, ventana contigua y read-through de `fd_read` con invalidación por escritura. |
| `src/pty.rs` | Pares PTY para `/dev/ptmx` y `/dev/pts/N`: buffers, termios/termios2/winsize/pgrp/sesión, canónico, eco, ISIG/EOF, `TOSTOP`, `SIGTTIN`/`SIGTTOU`, `SIGWINCH` y poll readiness. | El bloqueo se completa con `Pending::PtyRead/PtyWrite`; el terminal de control se resuelve en `process/tty.rs` y `/dev/tty` en `fd/ops/mod.rs`. |
| `src/proc_backend.rs` | Backend de `/proc` (incluye `proc_stat`, `cpuinfo`, `/proc/net` sobre `route_snapshot`, `thread_ids`/`comm`, control de acceso por PID y auxv/io/sched): uptime, meminfo, mounts, `mountinfo`, procesos, VMA, fds, `fdinfo`, cmdline, readlink, capabilities del `status` (`CapabilitySets`), `loadavg`, `kmsg`, `utime`/`stime` en `ProcProcess`, sysctl `net/ipv4/ping_group_range`, `/proc/<pid>/cgroup` y registro del nodo `/dev/kmsg` al instalar (tabla `PROCESS_CGROUPS` actualizada por el hook de cgroup2, con herencia por `ppid` y `cgroup_for(pid)`). | Snapshots cortos bajo `PROCESSES`; `uptime_ticks()` devuelve nanosegundos del reloj monótono calibrado con `ticks_per_second() = 1e9` para formatear `seconds.centiseconds`; `meminfo` incluye `PageCachePages`/`PageCachePinned`/`PageCacheRefs`; `mountinfo` publica como primer campo `MountPoint::id()` (igual que `statx(STX_MNT_ID)`/`fdinfo`), padres visibles y el orden/visibilidad de `mount_table`/`mount_table_try`; `fdinfo` rellena `ProcFdInfo` con `pos`/`flags`/`mnt_id`/`ino` y `Pid:` para pidfds; `readlink` de `fd/N` devuelve la ruta real del `FileObject` recortando el root del proceso para respetar el chroot y `readlink` de `exe` aplica el mismo recorte (`visible_exe_path`) para que `/proc/self/exe` sea seguible por `stat`/`open`/`realpath` dentro de un chroot; `build_process` rellena los cinco conjuntos de capabilities desde `credentials_of(pid)` (root solo para el PID 1 sintético, ceros si falla) y `COMMAND_SLOTS = 256` con poda de PIDs muertos; `inherit_command(parent, child)` copia cmdline/exe en `fork`/`CLONE_THREAD`; `ping_group_range`/`set_ping_group_range` delegan en `net::icmp_socket`; `loadavg` cuenta `running/total` y `last_pid` del snapshot; `kmsg` devuelve el texto del ring; `build_process` convierte `cpu_time_ns` a ticks `USER_HZ=100`; tests en `proc_backend/tests.rs` (split para el límite de tamaño). |
| `src/net.rs` | Pila IPv4 global sobre el enum `Nic` (`VirtioNet` o `E1000eNet`): `NET_IP`/`NET_PREFIX_LEN`/`NET_GATEWAY`/`NET_DNS`, `NetStack<Nic>` bajo `SpinLock`, `IcmpSocket`, `poll` (frames + temporizadores + DHCP runtime), `set_active_config`, `snapshot()` de solo lectura, `device_kind()` y `wake_net_waiters`; re-export de `kernel_net::*`, `SockOptions`, `cmsg` y `rights`; `uevent::init` instala el hook de sysfs. | Selección virtio-net → e1000e; configuración DHCP/fallback/rtnetlink; `poll` se llama desde los hooks; `recv` devuelve `WouldBlock` para que `fd` instale `Pending::NetRead`. `NetSocket::Netlink` admite `read`/`write` y el wrapper netlink expone `send_message`, `recv_message`, `peek_message`, `peek_len`, `set_membership`, `groups_mask`, opciones booleanas `SOL_NETLINK`, `pktinfo`, `passcred` y snapshot al bind del grupo 1; los wrappers UNIX/UDP/TCP exponen `timestamp_state`/`take_error`. |
| `src/net/tcp_socket.rs` | `TcpSocket` (connect acotado por `SO_SNDTIMEO`/5 s, send a cola de 128 KiB/`SO_SNDBUF`, read/peek con `SO_RCVTIMEO`, shutdown, `take_error`), `NetSocket` (unión UDP/ICMP/TCP/UNIX/netlink para `FdObject::Socket`), auto-bind y `Drop` que libera el puerto. | Aplica `SO_KEEPALIVE`/`TCP_KEEP*`, `SO_RCVBUF`/`SO_SNDBUF`, `IP_TOS` y `SO_BINDTODEVICE`; un ARP pendiente se tolera con `ARP_POLL_LIMIT`; `listen`/`accept` se cablean desde `syscall/net.rs` con `Pending::NetAccept`. |
| `src/net/udp_socket.rs` | `UdpSocket`: bind (incluye loopback), recv/recv_from con filtro de peer y `SO_RCVTIMEO`/`MSG_DONTWAIT`, envío con ARP acotado, TOS, `SO_BINDTODEVICE`, `SO_ERROR` para ICMP unreachable y `Drop`. | Comparte las reglas de `SO_*`/`bind_device_allows` con TCP. |
| `src/net/dhcp_runtime.rs` | Máquina pura de renovación/rebinding DHCP (T1/T2/expiry, ACK/NAK, acciones `Send`/`Apply`) y `service()` que drena el puerto 68, envía REQUEST/DISCOVER y aplica `NetConfig` al stack/snapshot. | Instalado en `net::init` si el sondeo DHCP obtuvo lease; se ejecuta desde `net::poll`; tests unitarios host. |
| `src/net/route.rs` | `KernelRouteProvider`: snapshot de `lo` + NIC activa con overlay mutable de flags/direcciones/rutas/vecinos; las mutaciones rtnetlink actualizan `set_active_config`/gateway/link/ARP y se reflejan en el snapshot. | Loopback sigue usando el overlay de `kernel-net`; sin IPv6 real ni múltiples IPs simultáneas en la pila. |
| `src/net/sockopt.rs` | `SockOptions` y constantes `SOL_SOCKET`/`IPPROTO_IP`/`IPPROTO_TCP`: `SO_*`, `IP_TOS`/`IP_RECVTTL`/`IP_RETOPTS`/`IP_PKTINFO`, `TCP_NODELAY`/`TCP_KEEPIDLE`/`KEEPINTVL`/`KEEPCNT`, `SO_BINDTODEVICE`, `SO_PRIORITY`, timeouts y getters para aplicación en la pila. | `SO_RCVBUF`/`SO_SNDBUF` mantienen la semántica Linux de duplicado/topes; `tests.rs` en `net/sockopt/` cubre opciones nuevas. |
| `src/net/icmp_socket.rs` | `IcmpSocket` (ping `SOCK_DGRAM` y `SOCK_RAW` ICMP), comprobación `ping_group_range`/`CAP_NET_RAW`, auto-bind de id efímero, reenvío ARP acotado y `Drop` que libera el handle. | `PING_GROUP_RANGE = (0, 0x7fffffff)` por defecto en un estado mutable; `ping_group_range()`/`set_ping_group_range(low, high)` son la API pública que usa el backend de procfs para `/proc/sys/net/ipv4/ping_group_range` (`low > high` deshabilita, valores fuera de `0..=0x7fffffff` dan `EINVAL`); `SOCK_RAW` exige `CAP_NET_RAW`; `SOCK_DGRAM` denegado con `EACCES`. |
| `src/user.rs` | Loader de userland: parsea cpio, valida y carga ELF64, construye el stack SysV (`argc/argv/envp/auxv`), mapea la ventana baja de 1 GiB y la región alta y expone `map_anon`, `map_zero_page`, `map_page_bytes`, `map_pages_bytes`, `map_page_phys`, `page_align_up` y `USER_*`. | Usa `kernel_libs::cpio`/`elf`; contiene `unsafe` de mapeo con `FrameSource`/`PageTableMemory` documentado como deuda del TCB; `map_pages_bytes` mapea una ventana contigua con un solo lock de frames y builder. `load_elf` devuelve `Result<_, ElfError>` y `ENOMEM` no se confunde con `ENOEXEC`; `UserSink` usa un `Vec` ordenado con `try_reserve` en vez de `BTreeMap` y zeroa el `.bss` página a página sin un buffer temporal del tamaño del segmento; `map_anon` revierte las páginas ya mapeadas si se agota la memoria. `map_page_phys` materializa páginas `SHARED` del page cache. |
| `src/nvme.rs` | Probe PCI de la clase `01:08:02`, BAR0 de 64 bits, mapeo MMIO, tres `DmaBuffer` (admin/I/O/data), arranque de `NvmeController` con MSI-X (vector 0x51) e IOMMU, logs `kernel: nvme ...` y registro `/dev/nvme0n1`; adaptador `NvmeBlockDevice` (512 B, RW, troceo 64 KiB, flush). | Nunca bloquea el arranque: `NotFound` se registra como `kernel: nvme none`. Sin SGL, un namespace; polling de respaldo; los frames DMA no se liberan. |
| `src/nvme/tests.rs` | Tests host del adaptador: tamaño de bloque, alineación, overflow, rango de capacidad y `NotFound` sin hardware. | No toca MMIO ni DMA reales. |
| `src/vfs/` | Estado global del VFS partido en `state.rs` (VFS global, generaciones, boot, hook de `cgroup.events`), `mount.rs` (mount/umount, drivers, API nueva), `path.rs` (resolución, identidades, `Metadata`), `mutate.rs` (mutaciones con DAC), `permissions.rs` (puente `process::Credentials` <-> DAC de `kernel-fs`), `namespace.rs` (namespaces de montaje por proceso) y `security.rs` (`security.capability`/magics) y `tests.rs`: monta el tmpfs raíz, `/dev` devtmpfs, `CpioFs` en `/usr`/`/lib`/`/lib64`, crea `/proc`, `/mnt`, `/host`, `/persist` y `/overlay`, monta la demo overlay, instala el hook de invalidación del page cache y expone `mount`/`mount_with_data`, los helpers de la API nueva (`mount_flags_from_attr`, `attach_detached_mount`, `move_detached_mount`, `move_mount_path`, `set_mount_flags`, `remove_detached_mount`), `mount_generation()` para el aviso de `/proc/self/mountinfo` y la tabla `mount_table`/`mount_table_try` filtrada de montajes internos (drivers, ext4 por `/dev/vda1` o `vda1`, `MS_BIND`/`MS_REC`, `MS_MOVE`, `MS_REMOUNT` y propagación con `fstype` nulo; sobremontaje con último gana), `umount_with_flags` (`MNT_DETACH`), `mount_ext4`/`mount_ext4_disk` (escaneo MBR/GPT y fallback whole-disk), `mount_9p` (9P2000.L read-write en `/host` con `MountFlags::empty`) y `mount_persistent_overlay` (overlay en `/persist` sobre `/host/root/{lower,upper,work}`, con el adaptador que normaliza `ENOENT`/`EEXIST` y trata el listado de xattrs no soportado como vacío). También compone `mkdir`/`rmdir`/`unlink`, `symlink`/`link`/`rename` (delegado al driver), `readlink`, `chmod`/`chown`/`set_times`, `inode_at`/`target_for_mutation`, `Metadata`, el guard `RDONLY` de las mutaciones de ruta y `open_file` con `O_CREAT`. | Re-exporta las operaciones de `fd`; el filesystem real vive en `kernel-fs`. `mount(2)` copia `data` y el montaje clásico de tmpfs lo reenvía con `mount_fs_with_data` (aplica `mode=`/`size=`); `fsopen`/`fsconfig` acepta `tmpfs`, `proc` y `sysfs` y aplica las opciones de cadena; los bits `MS_*` desconocidos se ignoran al montar un driver y las operaciones de `fstype` nulo se validan por flags. Cada proceso puede tener su celda de namespace (`namespace.rs`: `unshare`/`setns`, herencia en fork/clone, conservación en exec), mientras que la propagación entre montajes sigue siendo no-op validada. La invalidación de tmpfs respeta las páginas pinned. `block_device_from_source` resuelve el registro de devfs. `link` compara `filesystem_id` y `rename` llama a `Inode::rename`. Logs `kernel: ext4 mounted [partition=N]`, `kernel: 9p mounted rw tag=...`, `kernel: cpio ok/error`, `kernel: overlay ok/error` y `kernel: persist overlay ok/error/none`. |
| `src/vfs/tests.rs` | Tests de host del VFS: init, open/read, metadatos, devtmpfs, nodos de bloque registrados, montaje ext4 por fuente, montajes, sobremontaje, bind de directorio/fichero, `MS_REMOUNT`/`MS_MOVE`, `MNT_DETACH`, propagación con `fstype` nulo, flags desconocidos, target inexistente, `unlink`/`rmdir`, demo `/overlay` (lower, copy-up y whiteout) y `symlink`/`link`/`rename`/`chmod`/`chown`/`set_times` sobre tmpfs. | Usa `TEST_LOCK`, un registro de bloque mock y no toca hardware ni CR3. |
| `src/console.rs` | Consola serie COM1 y estado global de terminal: `Termios` (disciplina canónica `ICANON`/`ECHO`/`ICRNL`/`ISIG`), `WinSize`, pgrp/sid de consola, `ISIG` y helpers de escritura. `SerialConsole` es el sumidero de bytes; `KernelConsole` (el `EARLY_CONSOLE` global) escribe primero la serie, después `gfx::fbcon::write` best-effort y captura las líneas `kernel:` en `console/klog.rs`. | El estado es único para todos los descriptores de consola y nodos devtmpfs `console`/`tty`/`tty0`/`tty1`/`ttyS0`. El orden serie -> espejo mantiene intacta la salida de COM1 y el `panic_handler` no puede bloquearse en fbcon; la captura del log usa `try_lock` y no asigna memoria. |
| `src/console/klog.rs` | Ring fijo de 256 registros × 256 B con `seq`, timestamp monótono, prioridad syslog y texto; máquina de estados por líneas (`kernel:`) para separar el log del kernel del eco de `/dev/console`; `KmsgDevice`/`KmsgFile` para `/dev/kmsg` (formato Linux `priority,seq,usec,flags;mensaje`, cursor por apertura, escritura con prefijo `<prio>`, `O_NONBLOCK`/`poll`), `read_plain`/`text_all`/`clear` y `kmsg_device()`. | Registrado como `/dev/kmsg` 1:11 por `proc_backend::install`; las líneas de usuario en `/dev/console` se descartan; el prefijo `kernel: ` se omite en el payload de `/dev/kmsg` (journald lo añade como `SYSLOG_IDENTIFIER=kernel`) y se restituye en `/proc/kmsg`/`syslog`; el texto de `/proc/kmsg` es una foto no destructiva. |
| `src/gfx/mod.rs` | Declara la integración local con `kernel-gfx`; el servicio puro se usa mediante `gfx_api`. | Sin lógica propia: solo el punto de entrada del módulo. |
| `src/gfx/fbcon.rs` | Consola de texto GOP: `SpinLock<Option<State>>` con `FbMem`, `Framebuffer`, `TextGrid`, shadow de celdas y colores; `init(info, format)` valida 32 bpp RGB/BGR, geometría y claim, pinta toda la pantalla, fija `TIOCGWINSZ` y registra `kernel: fbcon ok width=... height=... cols=... rows=...`; `write` usa `try_lock` y descarta bytes bajo contención. | Sin asignación, sin logs recursivos y sin bloquear la serie. El framebuffer se limpia a negro y no quedan bandas de color. API de vista previa sin parpadeo, colores, SGR ni escalado de fuente. |
| `src/signals.rs` | Modelo POSIX: `SigAction`, clasificación por defecto (incluido `Stop`), máscaras de 64 bits, frame de señal de 200 bytes, `deliver` (con root explícito), `sigreturn`, `valid_user_context` y wait status de stop/continue. | Las acciones por proceso viven en `process`; `deliver` y `sigreturn` aceptan pila baja o región alta y validan las PTEs del root recibido para no recursar `PROCESSES`. |

### Procesos y scheduler

| Archivo | Responsabilidad | Notas |
|---|---|---|
| `src/process/mod.rs` | Declara los submódulos, re-exporta la API pública y define `MAX_PROCESSES = 256`, `KERNEL_STACK_SIZE = 128 KiB`, `CWD_MAX = 256` y `DEFAULT_UMASK`. | Solo declaraciones/re-exports; no debe crecer con lógica. El assert de compilación exige que `CHILD_STACK_PROCESS_LIMIT` de `kernel-core` (límite de 256 slots; el pool estático temprano es de 31 pilas hijas) coincida con `MAX_PROCESSES`. Los hilos comparten el límite de procesos. |
| `src/process/table.rs` | `Process` (incluidos `utime_ns`/`stime_ns`), `ProcessTable`, `Cwd`, tabla global `PROCESSES`, índice de pilas `KERNEL_STACKS` con asignación perezosa y liberación al cosechar, `init`, `resource_slot_for` (slot del líder del grupo de hilos), helpers de slot, `cpu_time_ns(pid)`, `account_system_nanos(ns)`, `process_table_ready()` y getters/setters del proceso actual (`root`, `fs_base`, `brk`, `mmap_base`, `cwd`, `umask`, `cred`). | Estado por slot; el frame de usuario se guarda por valor e incluye `stop_signal`/`stop_reported`/`continue_pending`. `PROCESSES` ocupa 421 888 B de BSS (256 × 1 648 B) más el lock; cada pila de 128 KiB se reserva en el heap la primera vez que el slot se usa (`try_reserve_exact`, hasta 32 MiB) y se devuelve al cosechar el slot. `free_slot` devuelve `NoMemory` (`ENOMEM`) si no hay hueco y nunca reutiliza el slot 0. Mantiene el contrato de `process::init` idempotente. |
| `src/process/sched.rs` | Hooks de planificación: `on_syscall_exit`, `on_timer` y `on_page_fault`; selección del siguiente `Runnable` sin arrays temporales, cambio de CR3/TSS/FS/GS, restauración de FPU, entrega de señales, vencimiento de `ITIMER_REAL` (`SIGALRM`) y contabilidad de `utime_ns` por tick de timer en modo usuario. | Aquí vive la política efectiva; `src/sched.rs` solo aporta fórmulas puras. Preempción y SIGSEGV solo desde ring 3; la entrega puede devolver `Stopped`. El bucle idle combina el deadline de alarma con `next_io_deadline`. `on_syscall_exit` tiene un fast path que consulta la bitmask atómica de `Pending` y solo sondea red/entrada/consola cada 250 µs; `on_page_fault` recarga el scratch SSE sin tomar `PROCESSES`. |
| `src/process/fork.rs` | `fork` y `clone_thread`: hilos con slot lider, pila/TLS propios, `tgid` compartido y `ptid`/`ctid`; fork copia ambas regiones y VMAs y duplica los pins de page cache; ambos copian las credenciales del padre, heredan el nice con `syscall::inherit_priority` y llaman a `proc_backend::inherit_command(parent_pid, pid)` tras soltar la tabla para heredar `/proc/<pid>/exe` y `cmdline`. | Los hilos no copian fds/VMA/root; comparten los del lider, pero cada slot conserva su propia copia de `Credentials`. `pin_forked_file_pages` revierte sus pins si el fork falla; un slot libre con fds obsoletos se limpia y reintenta una vez. |
| `src/process/exit.rs` | Salida de hilo, `exit_group`, finalizacion del grupo, `clear_child_tid`, auto-reap de padres con `SIGCHLD` en `SIG_IGN`/`SA_NOCLDWAIT`, reparentado de huerfanos a PID 1, cola de roots activos y cola de cierre diferido de fds. | Un hilo libera solo su slot; `reset_slot` suelta los pins de sus VMAs; el lider zombie se cosecha con `wait4`/`waitid` cuando no quedan hilos o se descarta si el padre auto-cosecha; las pilas se devuelven al heap al liberar el slot. |
| `src/process/vma.rs` | Tabla de hasta 65536 VMAs por slot (`MAX_VMAS`; `Vma`, `VmaTable`) con `Vec` denso que crece bajo demanda con `try_reserve` y se libera en `reset`; `insert`, `remove_range`, `protect_range_with_pinned`/`protect_range_with_state`, `place_top_down`, `copy_from` falible, helpers por slot en `vma/slot.rs` (`reset_slot`, `copy_slot`, `with_table`, `release_vma`), política de compartición de ficheros, política W^X (solo anónimo privado) y writeback de rangos `MAP_SHARED` sucios. | Orden `PROCESSES -> VMA_TABLES`; fusiona entradas adyacentes compatibles (anónimas con misma protección o fichero con inodo y offsets contiguos) en `insert` y tras `mprotect`/`munmap`, para que rustc y Mesa no agoten la tabla; `pinned`, `shared` y `shared_dirty` describen la relación con la page cache; `reset_slot` mueve el `Vec` existente con `mem::take` (sin reservar) antes de hacer writeback/unpin; `copy_slot` devuelve `ENOMEM` si no puede crecer y el rollback de `fork` limpia el slot. |
| `src/process/wait.rs` | `exit`, `wait4` (filtros POSIX, zombie, `WNOHANG`, `WUNTRACED`, `WCONTINUED`, bloqueo con `Pending::Wait`), reaping, liberación diferida del root, `note_child_exit/stop/continue`, `SIGCHLD`/signalfd, despertar de `Pending::SignalWait` y finalización de esperas. | La escritura del wait status ocurre con el CR3 del padre activo y root explícito; el root del zombie se destruye al cosecharlo y `reset_slot` suelta sus pins. |
| `src/process/waitid.rs` | `waitid` con `P_ALL`/`P_PID`/`P_PGID`/`P_PIDFD`, `siginfo_t` de 128 bytes, `WNOHANG`/`WNOWAIT`, bloqueo con `Pending::WaitId` y sonda `pidfd_exited`. | `P_PIDFD` se normaliza a `P_PID` antes de tomar `PROCESSES` para conservar el orden de locks; la sonda de liveness usa `try_lock` porque `poll` puede ejecutarse desde la finalización de un `Pending`. |
| `src/process/signal.rs` | Estado de señales por slot: acciones, `sig_blocked`, `sig_pending`, `rt_sigsuspend`, entrega (`deliver_pending`), stop/reanudación de grupos (`stop_group`/`resume_group`), `kill`/`tgkill`, `pid_exists` y `send_console_signal`. | `SIGKILL` no se puede capturar ni bloquear; `SIGSTOP`/`SIGTSTP`/`SIGTTIN`/`SIGTTOU` paran el grupo y `SIGCONT` lo reanuda. `deliver_pending` pasa el root del slot a `signals::deliver`; `begin_wait_sigmask`/`end_wait_sigmask` y `restore_wait_sigmask_locked` implementan la máscara temporal de `ppoll`/`pselect`/`epoll_pwait`. |
| `src/process/tty.rs` | Terminal de control por sesión: `CTTY` indexada por el slot del líder, `current_tty`, `set_current_tty`, `clear_current_tty`, `clear_slot`, `pgrp_in_session` y `current_is_session_leader`. | Orden `PROCESSES -> CTTY`; `fork` no copia nada y `setsid`/`TIOCNOTTY` limpian la entrada. |
| `src/process/pending.rs` | Tabla `PENDING` por slot con `Wait`, `WaitId`, `Vfork`, `ConsoleRead`, `SignalWait`, `Futex`, `PipeRead`, `PipeWrite`, `EventfdRead`, `SignalfdRead`, `InotifyRead`, `TimerfdRead`, `PtyRead`, `PtyWrite`, `NetRead`, `NetAccept`, `Poll`, `Epoll` y `Flock`; bloqueo, wake de consola/pipes/PTY/eventfd/red/flock y deadlines. | Orden `PROCESSES -> PENDING -> pipe/PTY/eventfd/red state`; un `Pending::Epoll` mantiene vivo el `EpollState`, `EventfdRead` el `Arc<Eventfd>`, `NetRead` el `Arc<NetSocket>` y `Flock` reintenta la tabla de `fd/flock.rs`. |
| `src/process/pending/complete.rs` | Finalización de la operación pendiente con el CR3 del destino activo: reintenta `wait4`, consola, pipes, PTY, eventfd, `NetRead`/`NetAccept`, `poll`, `epoll` y `flock`, prioriza readiness sobre deadline y cancela con `-EINTR`; `poll`/`epoll` resuelven el slot de fds con `resource_slot_for`. | Un despertar espurio restaura el `Pending` y deja el proceso `Blocked`; `EventfdRead` relee el contador, `ConsoleRead` usa el sondeo UART y `NetRead` escribe datos y `sockaddr_in` con el CR3 del destino. |
| `src/process/pending/deadline.rs` | `next_io_deadline` y `wake_expired_io`: combinan deadlines de `ConsoleRead`/`poll`/`epoll`/`timerfd` con los nanosegundos absolutos de `futex`/`rt_sigtimedwait`; `poll`/`epoll` usan `resource_slot_for` para los fds del líder. | Lo llaman el hook de salida, el timer y el bucle idle; `complete.rs` reconfirma la condición antes de devolver `ETIMEDOUT`/`EAGAIN` o eventos. |
| `src/process/pending/tests.rs` | Tests de host de la tabla `Pending`, wake de pipes y deadlines de poll/epoll. | No mapea memoria real; usa `PENDING_TEST_LOCK`. |
| `src/process/fpu.rs` | `reset_fpu_for_exec`: instala el `FpuState` por defecto y resetea el scratch tras `execve`. | El guardado/restauración real está en los hooks y en `kernel-core::fpu`. |
| `src/process/mm.rs` | `brk` bajo, `mmap` anónimo y file-backed de seis argumentos en la región alta, `MAP_FIXED`, `munmap`/`mprotect` reales sobre VMAs y materialización desde page cache con PTEs `SHARED`; `mm/fault.rs` hace demanda perezosa con búsqueda binaria de VMA, ventana secuencial adaptativa, `map_pages_bytes` y flush local de TLB. | Filtra permisos, admite W^X solo en anónimo privado (`mmap`/`mprotect`) y lo rechaza en fichero/dispositivo, admite `MAP_SHARED` escribible solo en inodos `shared_writable`, comparte/pinea RO/RX y `MAP_SHARED` de tmpfs, privatiza pinned->RW, conserva pin/PTE compartido en `mprotect` RW de tmpfs, revierte pins y frames en fallos y hace `invlpg`; `mprotect` reserva los segmentos con `try_reserve`, `mm/fork_pins.rs` reserva sus rangos/contadores de forma fallible (y unpin sin asignar si falla) y los rangos bajos siguen siendo no-op. |
| `src/process/futex.rs` | `FutexKey` por `(tgid, uaddr)`, `block_on_futex` (con deadline opcional) y `wake_futex`; los hilos del mismo tgid comparten dominio. | `WAIT`/`WAKE`, bitsets y wait de PI con timeouts; el syscall añade `LOCK_PI`/`UNLOCK_PI`/`TRYLOCK_PI`; sin `REQUEUE`/requeue PI ni futex compartido entre procesos. |
| `src/process/robust.rs` | Guarda `head`/`len` de la robust list por proceso y la expone a `get_robust_list`. | No se recorre en `exit`; los robust mutexes no se liberan al morir. |
| `src/process/session.rs` | `pgid`/`sid` por proceso: `getpgrp`, `getpgid`, `setpgid`, `setsid`, `getsid`. | `setpgid` repetido es no-op; `setsid` limpia el terminal de control (`tty::clear_slot`). Sigue sin comprobar `execve` del hijo. |
| `src/process/cred.rs` | `Credentials` (uid/euid/suid, gid/egid/sgid, fsuid/fsgid, hasta `MAX_GROUPS = 32` grupos suplementarios, `keepcaps` y `securebits`) y `CapabilitySets` (effective, permitted, inheritable, ambient y bounding, con `ALL_KNOWN`); constantes `SECBIT_*`; API de lectura/escritura por slot, getters de IDs y transiciones `apply_setuid`/`apply_setgid`/`apply_setreuid`/`apply_setregid`/`apply_setresuid`/`apply_setresgid`/`apply_setfsuid`/`apply_setfsgid`, fixup de capabilities y `after_exec`. | PID 1 arranca como root; `fork`/`CLONE_THREAD` copian el valor del padre. Las transiciones aplican las reglas Linux (sentinel `-1`, `CAP_SETUID`/`CAP_SETGID`, `SECBIT_NO_SETUID_FIXUP` y `KEEP_CAPS`) y limpian ambient al dejar root. Divergencia consciente: Linux comparte credenciales entre hilos y admite 65536 grupos; aquí se copia por slot y se limitan a 32. Los bits por encima de `CAP_LAST_CAP` se ignoran. Tests en `cred/tests.rs`. |
| `src/process/tests.rs` | Tests de host del dominio: tabla, scheduling, fork, wait, señales, stop/continue, cwd, umask, brk/mmap y robust list. | No ejecuta CR3 ni mapea memoria real; usa la tabla fake de `test_support`. |
| `src/process/vma/shared_tests.rs` | Tests host de `MAP_SHARED|PROT_WRITE` sobre tmpfs: compartición entre mapeos, `mprotect` RO->RW, rechazo sin `shared_writable`, writeback al desmapear/`reset_slot` con recorte al tamaño y preservación de `MAP_PRIVATE`/RO. | Usa un pool de frames host de bajo rango y un `PageTableBuilder` real en memoria; no toca CR3. |
| `src/sched.rs` | Política fair pura: `NICE_0_LOAD`, tabla `prio_to_weight`, `weight_for_nice`, `vruntime_delta`, `advance`, `pick_next`. | No toca la tabla de procesos; testeable en host. |

### Descriptores y pipes

| Archivo | Responsabilidad | Notas |
|---|---|---|
| `src/fd/mod.rs` | Declara `table`, `mount`, `ops`, `pidfd`, `namespace`, `dup`, `range`, `pipe`, `fifo`, `poll`, `epoll`, `eventfd`, `timerfd`, `inotify`, `signalfd`, `flock`, `dma_buf` y tests; re-exporta la API; documenta el orden de locks. | `mod.rs` solo declara/re-exporta/dispatcha. |
| `src/fd/table.rs` | `FD_MAX = 512`, `FileObject` (`file`, `path`, `flock_owner`, `flock_key`, `nonblock`, `mountinfo_seen`), `CharObject` (`flock_key`, `flock_owner`, `nonblock`), `FdObject` (`Console`/`File`/`CharDevice` con estado `O_NONBLOCK`, `PipeRead`, `PipeWrite`, `PipeDual`, `PtyMaster`, `PtySlave`, `Epoll`, `Eventfd`, `Inotify`, `Signalfd`, `Timerfd`, `Socket`, `FsContext`, `Mount`, `Namespace`, `DmaBuf`), `FdSlot`, `FD_TABLES` (array de `Option<Box<FdTable>>` por slot) y helpers de lookup/inserción. | El índice estático ocupa 2 KiB (`256 * 8`) y cada tabla de 512 entradas (8 KiB) se asigna en el heap la primera vez que el slot instala o clona descriptores; el assert de compilación mantiene ambos tamaños. El objeto se comparte con `Arc<SpinLock<FdObject>>`; `fork`/`dup`/`SCM_RIGHTS` clonan el `Arc` y comparten ruta/owner de `flock`, contador/eventfd, pidfd, cursor de fichero, extremo de pipe, puerto/peer del socket o dma-buf. `active_slot` resuelve el líder del grupo para los hilos. El `Drop` del último `FileObject`/`FdObject` libera el owner de `flock`, el del último `Socket` libera el puerto y el del último `DmaBuf` suelta la referencia GEM del backend. |
| `src/fd/dma_buf.rs` | Trait `DmaBufObject` (`handle`, `backend_key`, `size`, `mmap`) y helpers `fd_dma_buf_install`, `fd_dma_buf_get`, `fd_is_dma_buf` para descriptores dma-buf de PRIME; se comparten con `dup`/`fork`/`SCM_RIGHTS`. | El objeto concreto lo aporta DRM (`drm/dma_buf.rs`); al soltar el último `Arc` se ejecuta su `Drop` y se libera la referencia GEM. `fd_char_mmap` también enruta el `mmap` de un dma-buf. |
| `src/fd/dup.rs` | `fd_dup`, `fd_dup2`, `fd_dup3`, `fd_dup_from` y `fd_install_shared` (en `table.rs`): duplican el `Arc<SpinLock<FdObject>>` bajo un único `FD_TABLES` sin tomar el lock por objeto. | `fd_install_shared` instala una referencia ya compartida en el receptor respetando su `RLIMIT_NOFILE`; la usan los `SCM_RIGHTS` cross-slot sin crear descriptores ocultos en el emisor. Slots inválidos `InvalidArgument`, origen cerrado `EBADF`, destino lleno `EMFILE`. |
| `src/fd/pidfd.rs` | `fd_pidfd_open` (434), `fd_pidfd_pid`, objeto `PidfdDevice` y readiness de `poll`; el PID vive en el `ino` marcado de un `FdObject::CharDevice`. | `O_CLOEXEC` es el único flag aceptado; PID no positivo `EINVAL`, inexistente `ESRCH`, tabla llena `EMFILE`. `poll` informa `POLLIN` si el proceso es zombie o ya no existe. La sonda usa `PROCESSES::try_lock` para no bloquear en la finalización de `Pending`. |
| `src/fd/range.rs` | Ventana `first..=last` acotada a la tabla: cierra descriptores (`fd_close_range`) o los marca `CLOEXEC` (`fd_set_cloexec_range`). | Usado por `close_range`; no toca la tabla fuera de la ventana y libera los objetos fuera del lock. |
| `src/fd/mount.rs` | Contexto `FsContext` de `fsopen`, descriptor `MountFd` de `fsmount`, `fsconfig` con opciones tmpfs/proc/sysfs (flags y `mode`/`size`/`uid`/`gid`/`nr_inodes` aplicados), `fd_fsmount`, `fd_move_mount_to`, `fd_open_tree_*`, `fd_mount_setattr` y limpieza del montaje oculto al cerrar el último descriptor. | Acepta `tmpfs`, `proc` y `sysfs` (`ENODEV` para otro `fstype`); `fsconfig` valida y aplica las opciones soportadas y rechaza nombres desconocidos con `EINVAL`; `CMD_CREATE` realiza el superbloque con las opciones y `CMD_RECONFIGURE` las reaplica/actualiza los montajes ya creados; un segundo `move_mount` consume el descriptor y devuelve `EINVAL`; tests inline en el mismo archivo. |
| `src/fd/ops/` (`open.rs`, `file.rs`, `io.rs`, `meta.rs`) | Operaciones sin slot y wrappers: `fd_init`, `fd_copy`, `fd_close*`, `fd_open` (incluye `/dev/tty` por CTTY, detecta FIFOs y registra `flock_key` de cada inodo), `fd_socket_alloc`, `fd_tcp_socket_alloc`, `fd_socket`, `fd_read/write`, `fd_lseek`, `fd_getdents*`, `fd_stat`, `fd_dup*`, `fd_pipe*`, `fd_access`, `fd_fallocate`, `fd_truncate`, CLOEXEC, flags, `fd_dir_path`, `fd_flock_target`, `fd_flock_unlock` y `eventfd`; `read_file`/`read_paged` para el read-through, con la constante `LARGE_READ_BYPASS = 128 * 1024`, detector secuencial por `CacheId` (tabla LRU de 64 cursores; ventana de 32 páginas tras lecturas contiguas) y la lectura directa integrada en `read_paged`. | No mantiene la tabla bloqueada durante I/O bloqueante; clona el `Arc` y suelta el lock. `fd_read`/`fd_pread`/`preadv` de ficheros regulares con `cache_id` leen páginas de 4 KiB del page cache si la longitud solicitada es menor que `LARGE_READ_BYPASS`; con `>= 128 KiB` leen directas del inodo (cache de bloques ext4, read-ahead, bulk DMA) sin insertar páginas, respetando EOF, cursor, lecturas parciales y límites `i64`. `fd_read` avanza el cursor y `fd_pread` no lo toca; solo escritura, directorios, symlinks y dispositivos usan `File::read`/`Inode::read`. `fd_write`/`fd_pwrite`/`fd_truncate`/`fd_fallocate` exigen el modo de acceso del descriptor (no revalidan DAC tras `fchmod(0)`); `ftruncate` sobre fd de solo lectura es `EINVAL`. `fd_dir_path` trata también el descriptor de montaje como directorio; `fd_inode`/`fd_stat` exponen su raíz tmpfs; `FdObject::FsContext`/`Mount` no tienen readiness de `poll` y `epoll_ctl` los rechaza con `EPERM`. `/dev/tty` usa la tabla de terminal de control y cae al nodo de consola. Una FIFO se sirve con `fifo::open`, no con `InodeFile`, y `PipeDual` se expone como lectura y escritura a `fd_pipe_read`/`fd_pipe_write`; `fd_flock_target` admite `File`, `CharDevice` y los tres extremos de FIFO. Un socket devuelve `ENOTSOCK` en `fd_socket` si el fd no lo es. |
| `src/fd/eventfd.rs` | `Eventfd` (`SpinLock<u64>`, `EFD_SEMAPHORE`/`EFD_NONBLOCK`/`EFD_CLOEXEC`), `fd_eventfd`, `fd_eventfd_object`, lecturas/escrituras de 8 bytes LE, límite `u64::MAX - 1` (write que lo supera `-EAGAIN`), wake de lectores y readiness para `poll`/`epoll`. | Compartido por `dup`/`fork`; un contador cero devuelve `WouldBlock` para que `syscall/io.rs` instale `Pending::EventfdRead` o `-EAGAIN`. |
| `src/fd/timerfd.rs` | `Timerfd` (`CLOCK_REALTIME`/`CLOCK_MONOTONIC`/`CLOCK_BOOTTIME`), `fd_timerfd_create`, `fd_timerfd_object`, `fd_timerfd_state`, `settime`/`gettime`, lectura del contador de expiraciones, readiness de `poll`/`epoll` y `next_tick_deadline`. | Las expiraciones y el remaining se calculan en nanosegundos con `arch::monotonic_nanos()` (el epoch RTC se suma solo para `CLOCK_REALTIME`); `next_tick_deadline` redondea el restante a ticks nominales para el despertar del scheduler. Compartido por `dup`/`fork` y probado con un reloj de test inyectable. |
| `src/fd/poll.rs` | `PollState { revents, counter }` y `fd_poll_state`/`fd_poll`: readiness de consola, ficheros, pipes, PTY, eventfd, pidfd, sockets, inotify, signalfd y timerfd; `/proc/self/mountinfo` informa una vez por generación de montajes; bits `POLLIN`/`POLLOUT`/`POLLERR`/`POLLHUP`/`POLLNVAL`. | Un fd cerrado da `POLLNVAL`; un epoll anidado no reporta readiness propia; eventfd informa `POLLIN` con contador no cero y `POLLOUT` mientras no esté lleno; pidfd informa `POLLIN` solo tras el zombie o la desaparición del proceso. El `counter` (bytes de pipe o contador de eventfd) permite a `EPOLLET` distinguir actividad nueva; el resto de descriptores usa `None`. |
| `src/fd/pipe.rs` | `Pipe`, `PipeReadEnd`, `PipeWriteEnd`, `PipeDualEnd`, buffer `VecDeque` de 4 KiB, contadores de extremos, `O_NONBLOCK`, claves/owner de `flock` para FIFOs, `attach_read`/`attach_write`/`attach_*_fifo`, `Drop` y consultas de readiness. | Un `Pipe` se comparte con `Arc`; cerrar el último extremo despierta al lado contrario y a los waiters de poll/epoll. `PipeDualEnd` mantiene un lector y un escritor del mismo pipe para `O_RDWR`, sincroniza `O_NONBLOCK` en ambos sentidos y delega la propiedad del lock en su extremo de lectura. |
| `src/fd/fifo.rs` | Registro global `BTreeMap<CacheId, Entry>` con `Weak<Pipe>`/`Weak` de los extremos; `open` traduce `O_RDONLY`/`O_WRONLY` a `PipeRead`/`PipeWrite` y `O_RDWR` a `PipeDual`; `O_ACCMODE == 3` es `EINVAL`. | No mantiene vivo el `Pipe`; el registro se limpia al abrir y nunca se destruye un pipe bajo su lock. Usa `Pipe::attach_read_fifo`/`attach_write_fifo`/`attach_dual_fifo` y el `Pending` de pipes; `open` nunca bloquea, incluido `O_RDWR` con `O_NONBLOCK`. |
| `src/fd/epoll.rs` | `EpollState`, `EpollEvent` packed de 12 bytes, `EPOLLET`/`EPOLLONESHOT`, `fd_epoll_create`, `fd_epoll_ctl` (`ADD`/`DEL`/`MOD`, acepta `/proc/self/mountinfo` y `/proc/sys/kernel/hostname` y rechaza el resto de ficheros regulares con `EPERM`) y `epoll_collect`. | Cada interés guarda `edge_seen`, `last_revents`, `last_counter` y `oneshot_disabled`; el edge es por registro (sin época global), se rearma al perder readiness o con `MOD`, y el contador del pipe/eventfd distingue datos nuevos. `EPOLLONESHOT` desarma tras entregar y solo rearma con `EPOLL_CTL_MOD`. Los duplicados y `fork` comparten intereses; los fds cerrados o con token obsoleto se descartan. 737 líneas. |
| `src/fd/flock.rs` | Tabla global `Vec<Entry>` indexada por clave estable de inodo y owner; `key_for_inode`, `new_owner`, `try_lock`, `unlock` y `release_owner`. | No bloquea dentro de la tabla: devuelve `WouldBlock` y `Pending::Flock` reintenta. La clave usa `cache_id`, `filesystem_id + ino` o dominio sintético por montaje (`MOUNT_KEY_FLAG`) para pseudo filesystems; libera al cerrar el último duplicado. |
| `src/fd/inotify.rs` | `Inotify`: tabla `wd -> InotifyWatch` (clave `(fs_key, ino)`, `mount_id`, máscara, `excl_unlink`, `oneshot`), cola acotada de 256 eventos con `IN_Q_OVERFLOW`, `add_watch`/`rm_watch` (merge con `IN_MASK_ADD`, `EEXIST` con `IN_MASK_CREATE`, `ENOTDIR` con `IN_ONLYDIR`), entrega por identidad de padre/objeto, `notify_{create,delete,move,modify,modify_inode,attrib,close_write_inode,unmount}` y `read`/`poll` (786 líneas). | Los watches se resuelven por `identity_at`/`parent_identity` del VFS, no por ruta; un rename conserva el watch del inodo. `handle_unmount` emite `IN_UNMOUNT`+`IN_IGNORED`; `remove_for_key` emite `DELETE_SELF`+`IN_IGNORED`; `IN_ONESHOT` entrega una vez y añade `IN_IGNORED`. La cola llena descarta el evento más antiguo y deja un `Q_OVERFLOW` (`wd = -1`). Sin `IN_OPEN`/`IN_ACCESS`/`IN_CLOSE_NOWRITE`. |
| `src/fd/tests.rs` | Tests de host de tabla, operaciones, dup/CLOEXEC, pipes, `/dev/tty`/PTY, `fd_dir_path` y límite `FD_MAX`; `tests/read_bypass.rs` cubre el bypass de lecturas grandes en `fd_read`/`fd_pread`, el umbral de 128 KiB, EOF, cursor, lecturas parciales y límites `i64`; `tests/fifo_rdwr.rs` cubre FIFOs `O_RDWR|O_NONBLOCK`, poll/epoll, convivencia con otros extremos y `dup`; `tests/flock.rs` cubre claves sin `cache_id` (`/dev/console`), `CharDevice`, FIFOs, `LOCK_UN`, liberación al cerrar y `EAGAIN` con `LOCK_NB`; `tests/dup_across.rs` cubre `fd_dup_from` entre slots (cursor compartido, CLOEXEC por slot, cierre del origen y errores); `tests/inotify.rs` y `tests/inotify_events.rs` cubren watches, identidad, máscaras, cierres, truncado, cgroup hook y eventos `DELETE_SELF`/`MOVE_SELF`/`UNMOUNT`/`ONESHOT`. | Usa el estado global bajo `TEST_LOCK`; no toca el UART. Usa inodos mock con contador de lecturas y `cache_id` propio. |

### Syscalls

| Archivo | Responsabilidad | Notas |
|---|---|---|
| `src/syscall/mod.rs` | `dispatch(number, a1..a6) -> i64`, constantes ABI, log único de `ENOSYS`, identidad/grupos (`getpid`, `getppid`, ids, `getpgrp`, `setpgid`, etc.) y registro de todos los dominios, incluida la API nueva de montaje y las sondas `ENOSYS` de `open_tree`/`fspick`/`mount_setattr`. | El número y los argumentos llegan crudos desde `kernel-core`; el resultado es valor o `-errno`. |
| `src/syscall/user.rs` | Validación por PTE de la ventana baja y la región alta, `read_user`, `write_user`, `user_slice(_for)`, `user_slice_mut(_for)`, `user_cstr`, `user_string_array` y copias seguras. | Único punto de acceso a memoria de usuario; las variantes `_for` reciben el root para las rutas de finalización que ya tienen `PROCESSES`. `user_string_array`/`read_string_array` construyen `Vec<String>` en heap con reserva fallible (`ENOMEM`), límite de entradas y cadena (`E2BIG`), y no dejan arrays grandes en la pila del kernel. Contiene `unsafe` documentado. |
| `src/syscall/cred.rs` | `setuid`/`setgid`, `setreuid`/`setregid`, `setresuid`/`setresgid`, `getresuid`/`getresgid`, `setgroups`/`getgroups` y `setfsuid`/`setfsgid`: decodifica los sentinel `-1`, comprueba `CAP_SETUID`/`CAP_SETGID`, copia la lista de grupos y guarda las credenciales del slot actual. | Las reglas de transición y el fixup viven en `process/cred.rs`; este módulo solo hace de pegamento con `syscall/user.rs`. `setgroups` exige `CAP_SETGID` (o `euid == 0`), limita a `MAX_GROUPS` y devuelve `EFAULT`/`EINVAL`; `getgroups` distingue cuenta, buffer corto y puntero inválido; `setfsuid`/`setfsgid` siempre devuelven el ID anterior. Tests inline en el mismo archivo. |
| `src/syscall/fs/` | `mod.rs` (declaraciones, re-exports y `apply_umask`/`masked_mode`/`masked_mknod_mode`), `path.rs` (`open`/`openat`/`creat`, mount, chroot, readlink, cwd), `meta.rs` (stat/statx/access/statfs), `mutate.rs` (mkdir/mkdirat, mknod/mknodat, chmod/chown, rename/link/symlink/rmdir, truncate/fallocate, sync), `io.rs` (close/dup/getdents/fcntl/preadv/pwritev; `getdents_cached` empaqueta desde `Inode::readdir_cached()` sin reconstruir el listado) y `tests.rs` host de umask/creación. | `creat` (85) se cablea como `open(O_CREAT\|O_WRONLY\|O_TRUNC)`; `openat`/`openat2`/`creat`, `mkdir`/`mkdirat` y `mknod`/`mknodat` aplican `mode & 0o7777 & !(umask & 0o777)` (en `mknod` se preservan los bits `S_IF*` y especiales) antes de llamar al VFS; `chmod` no se filtra. `resolve_dirfd` unifica `AT_FDCWD`, ruta absoluta que ignora el descriptor y `dirfd` real vía `fd_dir_path` (`-EBADF`/`-ENOTDIR`/`-EINVAL`); `statx` rellena `stx_mnt_id` y los bits `STATX_MNT_ID`/`STATX_MNT_ID_UNIQUE` con `covering_mount` y marca `STATX_ATTR_MOUNT_ROOT`; `unlinkat` acepta `AT_REMOVEDIR`; las mutaciones de ruta comprueban `RDONLY` y DAC en `vfs/`. |
| `src/syscall/mount_api.rs` | `fsopen` (430), `fsconfig` (431), `fsmount` (432), `move_mount` (429), `open_tree` (428) y `mount_setattr` (442); `fspick` (433) devuelve `-EOPNOTSUPP`. | Valida los punteros de usuario y las claves/valores con `user_cstr`/`user_slice` (máx. 256/4096/64 KiB); `fsopen` acepta `tmpfs`, `proc` y `sysfs`; `fsconfig` sigue el enum Linux (`SET_FLAG=0..CMD_CREATE_EXCL=8`), aplica `mode`/`size`/`uid`/`gid`/`nr_inodes` o valida `hidepid`/`gid`/`subset` (proc/sysfs) y tolera el número comprimido legado; `fsmount` valida `FSMOUNT_CLOEXEC` y `MOUNT_ATTR_*`; `open_tree` referencia o clona (`OPEN_TREE_CLONE`); `mount_setattr` aplica atributos por ruta o fd de montaje y rechaza `propagation`/`IDMAP`/`userns_fd`; `move_mount` soporta origen fd de montaje con `MOVE_MOUNT_F_EMPTY_PATH`, destino con `AT_FDCWD`/`dirfd` o `MOVE_MOUNT_T_EMPTY_PATH`, y rechaza `MOVE_MOUNT_BENEATH` con `EINVAL`; tests inline en el mismo archivo. |
| `src/syscall/fs_extra/{mod,copy}.rs` | `mod.rs`: `openat2` (437), `fadvise64` (221), `setxattrat` (463); `copy.rs`: `copy_file_range` (326) y `clone_file_range` para `FICLONE`/`FICLONERANGE`. | `openat2` acepta `open_how` v0 y la máscara `RESOLVE_*` 0x3f (rechaza bits desconocidos y `RESOLVE_BENEATH\|RESOLVE_IN_ROOT` juntos) y la delega a `openat`/path walker con contención best-effort; `fadvise64` valida advice/offsets; `copy_file_range` y el fallback de clon copian en trozos de hasta 1 MiB con búfer en heap (`copy_buffer`), `pread`/`pwrite` y semántica Linux (`src_length=0` a EOF, `EISDIR`/`EINVAL`/`EBADF`/`EOPNOTSUPP`, sin solapamiento en el mismo inodo); `setxattrat` reutiliza `setxattr`. Tests en `fs_extra/tests.rs`. |
| `src/syscall/xattr.rs` | `setxattr`/`lsetxattr`/`fsetxattr`, `getxattr`/`lgetxattr`/`fgetxattr`, `listxattr`/`llistxattr`/`flistxattr` y `removexattr`/`lremovexattr`/`fremovexattr` (188-199). | Valida nombre (<= 255 bytes), valor/lista (<= 64 KiB), flags `CREATE`/`REPLACE`, `ENODATA`, `ERANGE`/`E2BIG`; `set*`/`remove*` de ruta pasan por `target_for_mutation` (`RDONLY` -> `EROFS`). |
| `src/syscall/flock.rs` | `flock` (73): `LOCK_SH`/`LOCK_EX`/`LOCK_UN` con `LOCK_NB`; usa `fd_flock_target` y `Pending::Flock`. | Conflicto con `LOCK_NB` `EAGAIN`; soporta ficheros, nodos de carácter (incluido `/dev/console`) y FIFOs mediante `key_for_inode`; descriptores sin inodo (pipes anónimos, sockets, eventfd, epoll, PTY) `EINVAL`. |
| `src/syscall/vector.rs` | `readv`/`writev` (19/20): en sockets reúne/esparce un único mensaje con los topes de datagram/seqpacket/stream; en el resto delega en `syscall/io.rs`. Tests en `syscall/net/vector_tests.rs`. | Conserva el orden de validación por iovec y el `EMSGSIZE` de datagramas; `readv` en socket devuelve `EAGAIN` si no hay datos (no añade `Pending`). |
| `src/syscall/quota.rs` | `quotactl_fd` (443): valida fd y tipo de cuota (truncando `fd`/`cmd` a 32 bits) y devuelve `-ENOSYS` para filesystems sin cuotas; tests inline. | No toca `addr`; usa `kernel_abi::quota`. |
| `src/syscall/io.rs` | `read`/`write`, `readv`/`writev` (fallback no socket), `pipe`/`pipe2`, `dup`/`dup2`/`dup3`, `fcntl`, `ioctl` (termios/termios2, winsize, pgrp, CTTY, PTY, `TIOCGSID`/`TCFLSH`/`TIOCVHANGUP`, `FIONBIO`/`FIONREAD`, `FICLONE`/`FICLONERANGE`), `lseek` y `sendfile`. | Los pipes/PTY bloquean con `Pending`; `readv`/`writev` sobre pipes no duermen; `TIOCSWINSZ` emite `SIGWINCH`; `fcntl` valida `F_GETLK`/`F_SETLK`/`F_SETLKW` como no-op y `FIONBIO`/`F_GETFL`/`F_SETFL` comparten `O_NONBLOCK` en pipes/PTY/sockets/consola/ficheros; un `read` no bloqueante de consola sin datos devuelve `EAGAIN`; consola y PTY mantienen pgrp/sid y `TCFLSH` vacía colas PTY; `console_try_read` implementa la disciplina canónica (`ICANON`/`ECHO`/`ICRNL`/`ISIG`) y duerme con `Pending::ConsoleRead` al no haber bytes. |
| `src/syscall/poll.rs` | `poll`/`ppoll`, `epoll_create`, `epoll_create1`, `epoll_ctl`, `epoll_wait`/`epoll_pwait`/`epoll_pwait2`; validación de `pollfd`/`epoll_event`/`timespec`, deadlines y bloqueo. | Usa `fd_poll_state`/`epoll_collect` y `Pending::Poll`/`Epoll`; el timeout se mide en ticks sin calibrar. `EPOLLET` y `EPOLLONESHOT` se interpretan en `fd/epoll.rs`; `epoll_pwait2` reutiliza la ruta de `epoll_pwait` con timeout `timespec` (NULL = infinito); `ppoll` aplica y restaura la máscara temporal con `begin_wait_sigmask`/`end_wait_sigmask`/`restore_wait_sigmask_locked`. |
| `src/syscall/mm.rs` | `brk`, `mmap` de seis argumentos, `munmap`, `mprotect`, `msync` y `mremap`. | `mmap` decodifica la ABI completa y delega en `process`; `mprotect` traduce rango no cubierto a `ENOMEM`; `msync` valida flags/alineación/rango y hace writeback de rangos `MAP_SHARED` sucios; `mremap` (25) valida flags/alineación y delega en `VmaTable::mremap`; los rechazos de `MAP_SHARED` escribible sin `shared_writable` se propagan. |
| `src/syscall/fchdir.rs` | `fchdir` (81): resuelve el `dirfd` con `fd_dir_path`, exige directorio (`ENOTDIR`), rechaza fds cerrados (`EBADF`) y objetos internos sin ruta (`EINVAL`), valida que la ruta caiga dentro del `chroot` (`ENOENT` si queda fuera) y fija el cwd. | El cwd guarda la ruta global canónica con prefijo de `chroot`; `fchdir_target` es la función pura testeable. |
| `src/syscall/ioprio.rs` | `ioprio_set` (251) e `ioprio_get` (252): decodifica `who` (`WHO_PROCESS`/`PGRP`/`USER`), valida el word Linux (`class << 13 \| data`) y aplica permisos (`RT` exige `CAP_SYS_ADMIN`; cambiar otro proceso exige `CAP_SYS_NICE` o uid/euid/suid coincidente). | `NONE` exige `data == 0`; `BE`/`RT` niveles `0..=7`; `IDLE` ignora `data`; bits > 16 o clase desconocida `EINVAL`. El valor vive en la tabla lateral `IOPRIOS` por PID (`ProcessInfo::set_ioprio_of`/`ioprio_of`) y `fork`/`clone_thread` lo heredan con `inherit_priority`. |
| `src/syscall/splice.rs` | `splice` (275): `pipe -> file`, `file -> pipe` y `pipe -> pipe` en trozos de 4 KiB; `SPLICE_F_MOVE`/`MORE`/`GIFT` se aceptan como hints y `SPLICE_F_NONBLOCK` se valida (el kernel no duerme). | Ambos fds regulares `EINVAL`; offsets solo válidos en ficheros (`ESPIPE` en pipes); los offsets explícitos y las posiciones se actualizan al total asentado y no avanzan si falla la transferencia; EOF devuelve lo transferido. Sin variante en `Pending`: un pipe bloqueante sin progreso devuelve `EAGAIN`. |
| `src/syscall/process.rs` | `fork`, `vfork`, `clone` fork-like y `CLONE_THREAD`, `execve` (con `Credentials::after_exec` y file capabilities/setuid tras el éxito), `wait4` (`WNOHANG`/`WUNTRACED`/`WCONTINUED`), `waitid` (incluido `P_PIDFD`), `pidfd_open` (434), `pidfd_send_signal` (424), `getpriority`/`setpriority` (140/141 con tabla lateral por PID), `vhangup` (153), rlimits, afinidad y `umask`. | Los hilos comparten tgid/recursos del líder; los flags de namespace distintos de `CLONE_NEWNS` son `EINVAL`; `clone` conserva su clasificación fork/hilo y, con `CLONE_VFORK`, bloquea al padre en `Pending::Vfork` hasta el exec/exit del hijo usando `fork_with_stack`; `pidfd_send_signal` exige `info`/`flags` nulos y delega en `send_signal`; `waitid(P_PIDFD)` resuelve el fd antes de tomar `PROCESSES`. `execve` acepta hasta 128 entradas de `argv` y 256 de `envp` con cadenas de hasta 4096 bytes; excederlas devuelve `E2BIG` y un fallo de reserva `ENOMEM`. La ruta de éxito de `execve` despierta vfork y aplica capabilities de fichero/setuid. `umask` guarda la máscara; el filtrado se aplica en `syscall/fs/`. |
| `src/syscall/clone3.rs` | `clone3` (435): `struct clone_args` VER0/VER1/VER2 (64/80/88), validación de flags, despacho a `fork`/`clone_thread` vía `sys_clone`, pila inicial desde `stack`/`stack_size`, `CLONE_VFORK` con suspensión del padre y publicación de `CLONE_PIDFD` con `fd_pidfd_open`. | `size < 64` o `> 88` `EINVAL`, copia exacta de `size` bytes y campos posteriores a cero; namespaces, `set_tid_size`, `cgroup`/`CLONE_INTO_CGROUP`, `stack_size` sin `stack` y `exit_signal > 64` `EINVAL`; `CLONE_SETTLS`/`*_SETTID`/`CLONE_CHILD_CLEARTID` solo en hilos; con `CLONE_VFORK` el padre queda en `Pending::Vfork` hasta el `execve`/exit del hijo y recibe su pid; el pidfd es `O_CLOEXEC` y se escribe como `int` en `args.pidfd`; tests host en el propio módulo. |
| `src/syscall/close_range.rs` | `close_range` (436): valida `first <= last`, `UNSHARE`/`CLOEXEC` y aplica la ventana a la tabla del slot actual. | `UNSHARE` es no-op (tablas por slot); `CLOEXEC` marca en vez de cerrar; flags desconocidos o rango invertido `EINVAL`. |
| `src/syscall/signal.rs` | `rt_sigaction`, `rt_sigprocmask`, `rt_sigpending`, `rt_sigtimedwait`, `rt_sigsuspend`, `rt_sigreturn`, `kill` y `tgkill`. | Valida `sigset_t` de 8 bytes y el `struct sigaction` de 32 bytes; `rt_sigtimedwait` usa `Pending` con deadline monótono y escribe `siginfo_t` de 128 bytes. |
| `src/syscall/time.rs` | `clock_gettime`, `clock_getres`, `gettimeofday`, `time`, `getitimer`, `setitimer`, `alarm` (`ITIMER_REAL` por PID), `getrusage` (98), `syslog` (103 en `syslog.rs`) y la validación de `timerfd_*`; re-exporta `sys_nanosleep`, `sys_clock_nanosleep`, `sys_timer_*` y `calibrated_nanos_per_tick`. | Lee `arch::monotonic_nanos()` (TSC calibrado; fallback nominal si falla) con epoch del RTC o `1_767_225_600`; `clock_getres` publica el periodo del TSC o un tick; `setitimer`/`getitimer` usan `Itimerval` (microsegundos); `calibrate_nanos_per_tick` mide una vez 32 ticks LAPIC contra el TSC (los 100 Hz nominales daban sleeps ~6x cortos en KVM) y `tick_deadline_for` usa ese periodo; `ITIMER_REAL` guarda deadlines en nanosegundos y `next_alarm_deadline` fusiona su deadline con el de los POSIX timers; `take_expired_timers` entrega `SIGALRM` y vence timers POSIX. `getrusage` acepta `SELF`/`CHILDREN`/`THREAD` y escribe un `struct rusage` de 144 bytes con `ru_utime`/`ru_stime` desde `process::cpu_time_ns` (nanosegundos acumulados por tick de timer en modo usuario y dispatch de syscalls en modo kernel), resto a cero; `RUSAGE_CHILDREN` queda a cero. Tests en `time/tests.rs`. |
| `src/syscall/syslog.rs` | `syslog(2)` (103): `OPEN`/`CLOSE`, `READ`, `READ_ALL`, `READ_CLEAR`, `CLEAR`, `CONSOLE_OFF`/`ON`/`LEVEL`, `SIZE_UNREAD`, `SIZE_BUFFER`. | Lectura permitida sin privilegios (`dmesg_restrict=0`); `READ_CLEAR`/`CLEAR`/`CONSOLE_*` exigen `CAP_SYSLOG`; `CONSOLE_LEVEL` valida 1..=8; el texto sale de `console::klog`; tipo desconocido `EINVAL`, puntero inválido `EFAULT`. |
| `src/syscall/time/sleep.rs` | `nanosleep` (35) y `clock_nanosleep` (230) bloqueantes con `Pending::Poll` (`nfds=0`), `TIMER_ABSTIME`, calibración de tick y registro del restante para `rt_sigreturn`. | Un `timespec` 0 devuelve 0; los errores de puntero son `EFAULT` y los de valor/flags `EINVAL`; `remain` se valida antes de bloquear y se escribe al volver del handler si el deadline no venció; las entradas se indexan por slot y PID. |
| `src/syscall/time/posix.rs` | `timer_create`..`timer_delete` (222-226) con tabla fija de 64 timers por tgid. | `SIGEV_SIGNAL`/`SIGEV_NONE`/`SIGEV_THREAD_ID`; sigevent nulo = `SIGALRM`; `TIMER_ABSTIME`; rearme periódico, overrun, `SI_TIMER` en `siginfo`, poda de dueños muertos y `SIGEV_THREAD` `-EINVAL`. |
| `src/syscall/time/tests.rs` | Tests host de conversiones `Timespec`/nanosegundos, resolución de relojes, saturación de realtime, frontera de deadline a ticks, `ITIMER_REAL`/`alarm`, sleeps, POSIX timers y `settimeofday`. | Usa `TIMER_TEST_LOCK` y no modifica el reloj global del host. |
| `src/syscall/caps.rs` | `capget` (125) y `capset` (126) versiones 1/2/3: lee `CapUserHeader`, valida versión y PID, y traduce una o dos `CapUserData` de 12 bytes a los conjuntos de 64 bits. | `capget` escribe solo las entradas de la versión pedida (v1 no toca la segunda), no reescribe el header en éxito, devuelve 0 con `data == NULL`, y en versión desconocida escribe de vuelta `LINUX_CAPABILITY_VERSION_3` en el campo `version` (preservando `pid`, con `EFAULT` si falla) antes de `-EINVAL`; PID 0/actual usa el slot llamante y otro PID `credentials_of` (sin mediación de permisos, documentado). `capset` lee una o dos entradas (v1 deja la palabra alta a 0), exige effective ⊆ permitted, permitted ⊆ old.permitted y ⊆ bounding, y reglas de inheritable (`old.inheritable \| old.permitted` sin `CAP_SETPCAP`, siempre dentro de `old.inheritable \| old.bounding`), permitiendo activar en effective bits ya presentes en permitted; escribe únicamente el llamante y limpia el ambient fuera de permitted ∩ inheritable. |
| `src/syscall/misc.rs` | `uname`, `prctl`, `arch_prctl`, `sysinfo` (99), `getrandom`, `eventfd` (284), `eventfd2` (290) y `keyctl` (250, stub de `pam_keyinit`). | `uname` usa las constantes de `kernel_abi::identity` (`SYSNAME="Linux"`, `PRODUCT="Kavrion"`, `PRODUCT_VERSION="0.1.0"`, `RELEASE="0.1.0-kavrion"`, `VERSION="#1 Kavrion 0.1.0"`, `MACHINE="x86_64"`), con nodename/domainname del namespace UTS. `prctl` cubre `PR_GET_DUMPABLE` (1), `PR_CAP_AMBIENT`, `PR_CAPBSET_READ`/`DROP`, `PR_SET`/`GET_KEEPCAPS` y `PR_SET`/`GET_SECUREBITS` sobre las credenciales del slot, además de los no-ops históricos. `sysinfo` rellena el struct x86_64 de 112 bytes con uptime en segundos del reloj monótono calibrado, frame allocator, page cache y snapshot de procesos (mem_unit 1); `getrandom` usa virtio-rng si existe y cae a xorshift64*; no es CSPRNG. `eventfd2` valida `EFD_SEMAPHORE`/`EFD_NONBLOCK`/`EFD_CLOEXEC` y usa el slot del líder en hilos. |
| `src/syscall/net.rs` | `socket`, `socketpair`, `bind`, `connect`, `listen`, `accept`/`accept4`, `sendto`, `recvfrom`, `sendmsg`/`sendmmsg`/`recvmsg`, `shutdown`, `getsockname`, `getpeername`, `setsockopt`/`getsockopt`, `decode_sockaddr`/`encode_sockaddr` y validación de buf/addrlen. Incluye `SOCK_DGRAM`/`SOCK_RAW` ICMP (permisos `ping_group_range`/`CAP_NET_RAW`), `recvmsg` ICMP bloqueante no-vacío y `SO_PEERGROUPS` (`ENOTCONN`/`ERANGE`/`EFAULT`). | `AF_INET`, `AF_UNIX` (stream/datagram/`SOCK_SEQPACKET`) y `AF_NETLINK` (`ROUTE`/`KOBJECT_UEVENT`/`GENERIC` mínimo): bind con autobind, `EADDRINUSE` y grupos 1/2/3; `sockaddr_un` pathname/abstract con o sin NUL final; envío unicast/multicast por `sendto`/`sendmsg`/`sendmmsg` (cuya `vlen` se recorta a 1024, escribe `msg_len` por mensaje y devuelve el lote); `sendmsg` de stream `AF_UNIX` copia solo la capacidad del canal y devuelve escritura parcial sin tope de 256 KiB, mientras datagram/seqpacket/netlink conservan sus límites (`EMSGSIZE`); `recvfrom`/`recvmsg` con nombre de origen, validación de control (`EFAULT`/`EINVAL`/`MSG_CTRUNC`), `SCM_CREDENTIALS` con `SO_PASSCRED`, cmsgs de timestamp OLD/NEW, `NETLINK_PKTINFO` y `MSG_PEEK`/`MSG_TRUNC` netlink (devuelve `datagram_len`), `MSG_CMSG_CLOEXEC`; `setsockopt`/`getsockopt` cubren timestamps, `SO_PASSRIGHTS`, `SO_ATTACH_FILTER`/`SO_DETACH_FILTER` (no-op estructural), `SO_PASSPIDFD`, `SO_PEERCRED`, `SO_TYPE`/`SO_ACCEPTCONN` (incluido `SOCK_SEQPACKET`), `SO_RCVBUF`/`SO_SNDBUF` duplicados con topes y `*BUFFORCE` con `CAP_NET_ADMIN` y `SOL_NETLINK` ADD/DROP/LIST más booleanas `PKTINFO`/`BROADCAST_ERROR`/`NO_ENOBUFS`/`LISTEN_ALL_NSID`/`CAP_ACK`/`EXT_ACK`/`GET_STRICT_CHK`; `sendmsg`/`sendmmsg` están cableados en `syscall/mod.rs` y en `AF_UNIX` cubren datagram/stream/seqpacket con destino `sockaddr_un`/peer y `SCM_RIGHTS` (instalación en `recvmsg` del mismo `FdObject` compartido, también cross-slot, con `MSG_CMSG_CLOEXEC`, cierre de no entregados); `sendto`/`setsockopt` netlink requieren `CAP_NET_ADMIN` salvo destino kernel. En host, `slot()` acepta un override thread-local solo de tests para resolver slots falsos sin `process::init`. |
| `src/syscall/net/seqpacket_tests.rs` | Tests host de `AF_UNIX` `SOCK_SEQPACKET` a través del dispatcher: `SOCK_CLOEXEC`/`SOCK_NONBLOCK`, `SO_TYPE`/`SO_ACCEPTCONN`, límites/truncado, `poll`/`epoll`, pathname/abstract, `bind`/`listen`/`connect`/`accept4`, errores y `sendmsg`/`recvmsg` con `SCM_RIGHTS`. | Usa la página de usuario de `tests.rs` y el `TEST_LOCK` del VFS. |
| `src/syscall/net/mmsg_tests.rs` | Tests host de `sendmmsg` (stream y datagram, `msg_len`, lote parcial y validación de `vlen`/flags/fd/punteros) y de `sendmsg` de stream grande (362799 bytes con escritura parcial, `SCM_RIGHTS` en el primer byte, `EMSGSIZE` de seqpacket). | Usa la página de usuario de `tests.rs` y una página grande mapeada para el payload. |
| `src/syscall/net/unterminated_tests.rs` | Tests host de `bind`/`connect` con `sockaddr_un` sin NUL final en stream y datagram. | Usa la página de usuario de `tests.rs` y el `TEST_LOCK` del VFS. |
| `src/syscall/net/vector_tests.rs` | Tests host de `readv`/`writev` sobre sockets: datagrama de usuario (uid+gid+unidad), stream concatenado, seqpacket y esparcido/truncado de un datagrama en `readv`. | Reproduce el fallo de systemd "too short user lookup message" y usa la página de usuario de `tests.rs`. |
| `src/syscall/net/icmp_tests.rs` | Tests host de sockets ICMP `SOCK_DGRAM`/`SOCK_RAW`, metadatos/opciones, bind no local, errores sin pila y `SO_PEERGROUPS` (vacío, longitud, `ERANGE`, `ENOTCONN`, `ENOPROTOOPT`). |
| `src/syscall/net/rights_tests.rs` | Tests host de `SCM_RIGHTS` cross-slot entre dos slots de proceso: listener `AF_UNIX` stream (opciones `SO_DOMAIN`/`SO_TYPE`/`SO_PROTOCOL`/`SO_ACCEPTCONN`, `getsockname`, `listen` compartido, `accept4` no bloqueante, `SO_PEERCRED`, `shutdown`, datos) y pipes/memfd con `O_NONBLOCK` y cursor compartidos; comprueba que el emisor no consume slots ocultos y que el receptor respeta su `RLIMIT_NOFILE` con `MSG_CTRUNC`. | Instala una tabla de procesos falsa por slot y usa un override thread-local del slot de socket; toma `TEST_LOCK`, `TABLE_TEST_LOCK` y `PENDING_TEST_LOCK`. |
| `src/syscall/futex.rs` | `futex` privado (`WAIT`/`WAKE`, bitsets, `LOCK_PI`/`LOCK_PI2`/`TRYLOCK_PI`/`UNLOCK_PI`, con o sin `FUTEX_PRIVATE_FLAG`), timeouts relativos/absolutos y validación; `set_robust_list`/`get_robust_list` en `process/robust.rs`; PI en `futex/pi.rs` y tests en `futex/tests.rs`. | `WAIT` acepta timeout relativo y `WAIT_BITSET` deadline absoluto monótono/realtime con `-ETIMEDOUT`; `LOCK_PI`/`UNLOCK_PI`/`TRYLOCK_PI` manipulan el TID propietario y transfieren al primer waiter con `wake_futex`, silenciando la sonda PI de glibc (`EPERM` en `UNLOCK_PI` sin dueño, `EAGAIN`/`EDEADLK` en trylock); `REQUEUE`/`WAKE_OP`/`FD`/requeue PI siguen `-ENOSYS`; sin futex compartido entre procesos. |
| `src/syscall/tests.rs` | Tests de host del dispatcher y de los dominios: punteros inválidos, flags, errores, relojes, señales, futex, memoria, pipes, `resolve_dirfd` y dispatch de xattrs. | No escribe en memoria de usuario válida salvo casos controlados; no mapea frames reales. |
| `src/syscall/f6_tests.rs` | Tests host de `ioprio` (validación y roundtrip, `inherit_priority`), `fchdir`, `splice` con offsets, `mremap` (validación y VMA/PTE) y epoll edge/oneshot a nivel de descriptor. | Comparten la página de usuario y el `TEST_LOCK` del VFS; no tocan CR3. |
| `src/syscall/f6_epoll_tests.rs` | Tests host de `EPOLLET`/`EPOLLONESHOT` con `timerfd` y sockets `AF_UNIX`. | Usa el reloj inyectable de timerfd y sockets en memoria. |

### DRM, entrada y xHCI

| Archivo | Responsabilidad | Notas |
|---|---|---|
| `src/drm/mod.rs` | Selección de backend (virtio-gpu moderno o memoria), registro de `dri/card0` (226:0) y `dri/renderD128` (226:128), logs y traducción de `DrmError`. | Ambos nodos comparten el backend; el render node no puede ser master y aplica allowlist `render_allowed` (`EACCES` para modeset, master y auth). |
| `src/drm/backend.rs` + `backend/` | Backend de memoria con `DrmBackendOps` (`ops.rs`), estado (`state.rs`), adaptador `DrmDevice` (`device.rs`), handles GEM/FLINK (`gem.rs`), propiedades/blobs (`props.rs`) y validación/aplicación atómica (`atomic.rs`). | Un CRTC, un connector y un plano primario con id 2; los ids históricos de CRTC/connector/encoder siguen siendo 1. Formatos XRGB8888 y ARGB8888. `DRM_CAP_PRIME` anuncia `IMPORT|EXPORT`; `OBJ_GETPROPERTIES` con `DRM_MODE_OBJECT_ANY` resuelve y fusiona las propiedades de los objetos con ese id (necesario porque los ids legacy colisionan en 1); `ADDFB2` acepta `DRM_MODE_FB_MODIFIERS` solo con `modifier = LINEAR (0)`. |
| `src/drm/file.rs` + `file/` | `DrmFile` por open: ownership de handles/fbs/blobs (`handles.rs`), export/import dma-buf y `MODE_CLOSEFB` diferido (`handles.rs`), `SETCRTC`/`PAGE_FLIP`/`SETPLANE`/`MODE_ATOMIC`/`CRTC_GET_SEQUENCE` (`modeset.rs`), client caps/nombre, master, `AUTH_MAGIC` (solo master; `magic=0` -> `EINVAL` para `drmIsMaster`) y limpieza al cerrar. | `dup`/`fork` comparten `DrmFile`; cerrar el último descriptor libera master y marca los buffers mapeados `destroy_on_unmap`. Varios fds y card0/renderD128 comparten el mismo backend, por lo que un handle importado por PRIME usa el mismo id global y el mismo `DumbMemory`. |
| `src/drm/dma_buf.rs` | `DrmDmaBuf` implementa `DmaBufObject`: guarda `Arc<DrmBackendOps>`, clave de backend, handle y tamaño; exporta un `mmap` sobre las mismas páginas (`acquire_pages`/`DumbMapping`) y libera la referencia GEM en `Drop`. | `PRIME_HANDLE_TO_FD` retiene el objeto y lo instala en la tabla de fds del proceso; `PRIME_FD_TO_HANDLE` valida la clave de backend, retiene y registra el handle en el `DrmFile` destino. Compartir entre fds distintos y entre card0/renderD128 funciona; otro backend recibe `EINVAL`. |
| `src/drm/ioctl.rs` + `ioctl/` | Dispatcher `DRM_IOCTL_*` con `UserCopy` sobre `syscall/user`: VERSION/GET_CAP/GET_UNIQUE/SET_UNIQUE, GEM_CLOSE/FLINK/OPEN, PRIME_HANDLE_TO_FD/PRIME_FD_TO_HANDLE, SET/GET_CLIENT_CAP, SET_CLIENT_NAME, KMS (`GETRESOURCES`, CRTC, encoder, connector, dumb, fb, `CLOSEFB`, `CRTC_GET_SEQUENCE`, `LIST_LESSEES` vacío, leases `EOPNOTSUPP`), `PAGE_FLIP`, `DIRTYFB`, planos (`GETPLANERESOURCES`/`GETPLANE`/`SETPLANE`), propiedades/blobs (`GETPROPERTY`, `GETPROPBLOB`, `CREATEPROPBLOB`, `DESTROYPROPBLOB`, `OBJ_GETPROPERTIES`, `OBJ_SETPROPERTY`, `SETPROPERTY`) y `MODE_ATOMIC`. | `GET_CLIENT_CAP` es extensión Kavrion; `DRM_CAP_PRIME = IMPORT|EXPORT` y `PRIME_*` devuelve fds reales de la tabla del proceso. `MODE_ATOMIC` admite `TEST_ONLY`/`NONBLOCK`/`ALLOW_MODESET`/`PAGE_FLIP_EVENT`, rechaza `ASYNC`, valida de forma coherente y aplica; el flip es síncrono, no devuelve `EBUSY` con eventos anteriores sin leer y encola un `FLIP_COMPLETE` FIFO por commit (`TEST_ONLY` no emite). Límites: sin cursor, flip asíncrono, modifiers con tiling, syncobj ni más plano que el primario a pantalla completa. |
| `src/drm/events.rs`, `props.rs`, `memory.rs`, `virtio.rs` | Cola acotada de 32 eventos vblank (32 bytes, drop cuenta), catálogo de 16 propiedades KMS con enums/rangos/blob de modo (`GAMMA_LUT_SIZE`/`DEGAMMA_LUT_SIZE` a 0), `DumbMemory` y backend virtio-gpu 2D. | `props.rs` usa `PRIMARY_PLANE_ID = 2` y prop ids `0x100..`; `events.rs` convierte timestamps monótonos a `tv_sec`/`tv_usec`. El backend virtio-gpu rehace transfer+flush en cada commit activo, también con el mismo fb. |
| `src/input.rs` + `input/{probe,queue,xhci,ps2}.rs` | Nodos `/dev/input/event0..event31` (13:64+N): probe virtio-input `1af4:1052`, fallback xHCI con MSI-X opcional (vector 0x52) y fallback final PS/2 (i8042 teclado/ratón), cola `EventQueue`, timestamps monótonos calibrados o realtime por open, `InputFile` por descriptor con id de grab y reloj, repeat por software, multitouch, LED/SND output y FF básico; registro del hook `sysfs_input_devices` para publicar `InputInfo` real en `/sys/class/input/eventN`. | Hasta 32 nodos, uno por dispositivo; el event ring se sondea desde hooks además de la IRQ opcional. El grab es exclusivo y se libera al cerrar el último descriptor. Los nodos `event0..eventN` se publican dinámicamente en sysfs con capacidades e IDs reales. |
| `src/input/evdev.rs` | `InputInfo`, `EvdevState` (key/LED/SW/SND/ABS), bitmaps por tipo (8 B; KEY 96 B), `input_absinfo` de 24 B y conversión a `InputEvent`. | `ev_bits` se reconstruye desde los bitmaps por tipo; `observe_event` actualiza el estado y `value` ABS. Se reenvían `EV_REL`/`ABS`/`SW`/`MSC`/`LED`/`SND` cuando el backend los reporta. |
| `src/input/ioctl.rs` | Dispatcher evdev con `UserCopy`: `EVIOCGVERSION`/`GID`, `GNAME`/`GPHYS`/`GUNIQ` de longitud variable (hasta 256 B, límites 128/64/64), `GPROP`, `GBIT` por tipo, `GKEY`/`GLED`/`GSND`/`GSW`, `GABS`/`SABS`, `EVIOCGRAB`/ungrab y `EVIOCSCLOCKID`. | `EVIOCGRAB` con arg != 0 toma el grab (`EBUSY` si ya hay uno activo); arg 0 desarma al dueño y ungrab ajeno da `EINVAL`. Solo `CLOCK_MONOTONIC` (por defecto) y `CLOCK_REALTIME`; el resto `ENOTTY`/`EINVAL`. |
| `src/input/tests.rs`, `tests_ioctl.rs` | Tests host de metadata, cola, routing, grab, reloj y dispatcher ioctl con ventana de usuario simulada. | No tocan hardware ni MMIO. |

### Drivers legacy

| Archivo | Responsabilidad | Notas |
|---|---|---|
| `src/ahci.rs` | `AhciBlockDevice` sobre `kernel-drivers::ahci::AhciController` (`01:06:01`, ABAR/BAR5, `AHCI_DMA_FRAMES`), identificación del primer puerto SATA, lectura/escritura/`FLUSH CACHE EXT` y registro de `/dev/sda` y particiones `sdaN` con flush. | `init()` publica la capacidad y el dispositivo; fallos de hardware se registran como `kernel: ahci none|error` sin bloquear el arranque. Probado en QEMU `ich9-ahci` y con mocks de driver. |
| `src/virtio_blk.rs` | Driver legacy virtio-blk 0.9 sobre PCI I/O BAR (`1AF4:1001`): scan del bus 0, cola split en un `DmaBuffer` contiguo de 4 páginas más un `DmaBuffer` bulk opcional de hasta 256 páginas (1 MiB, fallback 128/64/32/16/8), `read_sectors`/`write_sectors` por polling con `used.idx` alineado sin fences por vuelta, self-test de sector 0, `VirtioBlockDevice` para `kernel-fs` y `register_block_devices` (`vda` + `vdaN` desde MBR/GPT). El adaptador y sus tests viven en `virtio_blk/{block,tests}.rs`. | Sin IRQ, block layer genérico ni transporte moderno. Los DMA no se liberan. El adaptador trocea en peticiones de hasta 1 MiB (o el bulk disponible; 4 KiB si no hay bulk) y valida rango; expone escritura por `REQ_OUT` para ext4 RW, mientras los ficheros de `/dev` siguen siendo read-only. |
| `src/virtio_rng.rs` | Driver legacy virtio-rng 0.9 sobre PCI I/O BAR (`1AF4:1005`): cola split en 2 páginas, `fill_random` en bloques de 256 bytes por polling. | `getrandom` lo prefiere y cae al PRNG si falta. Sin CSPRNG ni liberación de DMA. |
| `src/virtio_net.rs` | Driver legacy virtio-net 0.9 sobre PCI I/O BAR (`1AF4:1000`): scan del bus 0, colas RX/TX en dos `DmaBuffer` de 4 páginas, cabecera virtio-net de 10 bytes, MAC de device config, MTU 1500 y `NetDevice`. | Polling sin IRQ, una operación en vuelo, sin offloads ni buffers fusionables; los 8 frames DMA no se liberan. Tests de layout y constantes. Es la primera opción de `net::init`. |
| `src/e1000e.rs` | Adaptador Intel 82574L (`8086:10d3/10f6/150c`): scan PCI del bus 0, `COMMAND.MEMORY\|BUS_MASTER`, BAR0 de 128 KiB con `ActivePageTablesMapper`/`MmioRegion`, `DmaBuffer` de 17 frames, MSI-X (vector 0x50) con IRQ e IOMMU/interrupt remapping, `E1000eNet` con `SpinLock<E1000e<...>>` e `impl NetDevice` (`eth0`). | Fallback cuando no hay virtio-net; sondeo con `service()` en `recv` y reintento tras `QueueFull`; sin VLAN, offloads, EEPROM/PHY avanzado, jumbo ni varias colas; el DMA no se libera. `init()` cachea `None` y el error. |
| `src/virtio_9p.rs` | Driver legacy virtio-9p 0.9 sobre PCI I/O BAR (`1AF4:1009`): una cola split de 7 páginas, dos descriptores, polling, mount tag y `NinePChannel` para `kernel_fs::NinePFs`. | Sin IRQ ni virtio-fs; `MAX_MSIZE = 8192`, una petición en vuelo y DMA de 7 frames sin liberar. `vfs::mount_9p` lo monta en `/host`. |

El detalle técnico está en [`tecnica/06-virtio.md`](tecnica/06-virtio.md)
(subpáginas [`01-blk`](tecnica/06-virtio/01-blk.md),
[`02-rng`](tecnica/06-virtio/02-rng.md),
[`03-9p`](tecnica/06-virtio/03-9p.md),
[`04-net`](tecnica/06-virtio/04-net.md) y
[`05-gpu`](tecnica/06-virtio/05-gpu.md)); la guía de uso, en
[`08-drivers-y-red.md`](08-drivers-y-red.md).

## 3. Mapa de módulos y dependencias internas

Dirección permitida: `init`/`syscall` -> dominios -> `vfs`/`fd`/`process` ->
infraestructura (`kernel-core`, `kernel-abi`, `kernel-boot`, `kernel-libs`) y
`libs/free-list-alloc` para el heap del stub.
No hay dependencias circulares a nivel de crate.

```text
lib.rs
├── init.rs
│   ├── kernel-core (arch, paging, frame, cpu, pe, sync, kma)
│   ├── kernel-boot (BootInfo)
│   ├── kernel-drivers (acpi)
│   ├── vfs/ -> kernel-fs, virtio_blk (VirtioBlockDevice)
│   ├── vfs::mount_9p -> kernel-fs NinePChannel (virtio_9p)
│   ├── process (init)
│   └── virtio_blk / virtio_rng / virtio_9p / input -> kernel-core (dma, port, mem)
├── syscall/
│   ├── user.rs -> kernel-core (USER_BASE/LIMIT)
│   ├── fs.rs -> vfs/ (resolve_dirfd -> fd)
│   ├── mount_api.rs -> fs.rs (resolve_dirfd), fd/mount, vfs/
│   ├── xattr.rs -> vfs/, kernel-fs Inode
│   ├── flock.rs -> vfs/, fd::flock, process::pending
│   ├── io.rs -> fd, vfs, console, signals
│   ├── poll.rs -> fd::poll/epoll, process::pending, timer
│   ├── mm.rs -> process::mm
│   ├── process.rs -> process (waitid/pidfd), fd::pidfd, exec, user
│   ├── signal.rs -> process::signal, signals
│   ├── time.rs -> kernel-core arch/clock/timer, time (epoch), process::pending (sleep)
  ├── time/posix.rs -> process::signal, fd::signalfd (siginfo)
│   ├── misc.rs -> process, virtio_rng, fd::eventfd
│   ├── net.rs -> net, fd::socket, process::pending, kernel-net
│   └── futex.rs -> process::futex/signal/pending
├── process/
│   ├── table.rs -> sched, signals, user, kernel-core
│   ├── sched.rs -> sched, signals, pending, kernel-core
│   ├── wait.rs -> signals, pending, tty, kernel-core
│   ├── waitid.rs -> fd::pidfd, signals, pending, table
│   ├── signal.rs -> signals, pending, wait, tty
│   ├── tty.rs -> pty, table
│   ├── pending.rs -> fd, signals, futex, timer
│   ├── pending/complete.rs -> wait, pipes, fd::poll/epoll, signals
│   ├── pending/deadline.rs -> pending, timer, fd::timerfd, syscall (tick)
│   └── mm.rs -> user, page_cache, kernel-core
├── fd/
│   ├── ops.rs -> vfs, signals, kernel-fs
│   ├── pidfd.rs -> table, process (liveness), kernel-fs CharDevice
│   ├── pipe.rs -> process (wake)
│   ├── poll.rs -> table, pipe/epoll/eventfd readiness
│   ├── epoll.rs -> table, poll, ops
│   ├── eventfd.rs -> table, process (wake), kernel-core sync
│   ├── flock.rs -> process (wake), kernel-fs CacheId/Inode, vfs/ (mount_id_of_path)
│   └── table.rs -> process (MAX_PROCESSES)
├── vfs/ -> kernel-fs (Vfs, Ext4Fs), fd, console, process
├── page_cache.rs -> kernel-fs (Inode), kernel-core sync
├── net.rs -> kernel-net (NetStack, NetDevice), virtio_net, e1000e, process
├── e1000e.rs -> kernel-drivers e1000e/pci, kernel-core dma/mmio/sync, mmio_mapper, kernel-net netdev
├── net/tcp_socket.rs -> net, kernel-net (TcpState), process
├── bin/uefi.rs -> kernel-libs pe, kernel-boot BootInfo, uefi crate
├── exec/mod.rs -> init, user, dynamic, process, kernel-core paging, kernel-libs cpio
├── dynamic/mod.rs -> user, process, kernel-core paging, kernel-libs elf
├── user.rs -> kernel-core paging/mem, kernel-libs cpio/elf
├── sched.rs -> kernel-core task
├── signals.rs -> kernel-core exceptions/syscall
├── console.rs -> kernel-abi structs, kernel-core console/sync, gfx::fbcon
├── gfx/fbcon.rs -> kernel-boot FramebufferInfo, kernel-core fb/sync, kernel-gfx FbSurface/Framebuffer/TextGrid/font, console
├── virtio_blk.rs -> kernel-drivers pci/port/virtio, kernel-core dma, kernel-fs block/devfs
├── virtio_rng.rs -> kernel-drivers pci/port, kernel-core dma
├── virtio_net.rs -> kernel-drivers pci/port/virtio, kernel-core dma, kernel-net netdev
├── virtio_9p.rs -> kernel-drivers pci/port/virtio, kernel-core dma, kernel-fs NinePChannel
├── input.rs -> kernel-drivers virtio_input/xhci, kernel-core dma/mmio/sync/arch, kernel-fs devfs, kernel-gfx input
└── input/xhci.rs -> kernel-drivers pci/xhci, kernel-core dma/mmio, mmio_mapper
```

Reglas:

- `kernel` es el único crate que compone servicios; los servicios no deben
  depender de `kernel`.
- `kernel-core` no depende de servicios; `kernel-abi`/`kernel-boot` no dependen
  de nadie.
- Los parsers reutilizables (cpio, ELF, PE) viven en `kernel-libs`, no aquí.
- `unsafe` nuevo solo se admite en `kernel-core`/`arch`; las excepciones
  actuales de `kernel` están marcadas con `// SAFETY:` y son deuda técnica.

## 4. Dónde añadir código nuevo

| Cambio | Dónde | Pasos |
|---|---|---|
| Nueva syscall | `src/syscall/<dominio>.rs` | Añade el handler con la firma `pub(super) fn sys_*`, usa los helpers de `syscall/user.rs` para memoria de usuario, declara el `match` en `dispatch` (`syscall/mod.rs`) y añade tests en `syscall/tests.rs` (o inline en el módulo cuando el dominio es nuevo, como `mount_api.rs`). Actualiza la tabla de syscalls de `docs/04-arranque-y-abi.md` y el archivo de dominio en `docs/tecnica/`. |
| Nueva readiness de descriptor | `src/fd/poll.rs` | Añade el caso a `fd_poll` con los bits Linux (`POLLIN`/`POLLOUT`/`POLLERR`/`POLLHUP`/`POLLNVAL`) y cubre datos, EOF y peer cerrado en `fd/poll.rs`; los waiters de `poll`/`epoll` se despiertan desde el dominio que cambia el estado (por ejemplo `pipe.rs` o `eventfd.rs`). |
| Nueva operación epoll | `src/fd/epoll.rs` + `src/syscall/poll.rs` | La lista de intereses y `epoll_collect` viven en `fd/epoll.rs`; el ABI, los flags y el bloqueo en `syscall/poll.rs` con `Pending::Epoll`. Mantén el evento packed de 12 bytes y los errores `EBADF`/`EEXIST`/`ENOENT`/`EINVAL`. |
| Nueva operación de descriptor | `src/fd/ops/mod.rs` | Reutiliza `FdSlot`/`FdObject` de `table.rs`; si el objeto es nuevo, añádelo a `FdObject`; si bloquea, usa `process::pending`; tests en `fd/tests.rs`. |
| Nuevo pipe o cambio de bloqueo | `src/fd/pipe.rs` | Mantén el orden `PROCESSES -> PENDING -> pipe state`; el `Drop` del último extremo despierta waiters; completa la operación en `process/pending/complete.rs`. |
| Nuevo estado por proceso | `src/process/table.rs` | Añade el campo a `Process`, inicialízalo en `init`/`fork`/`execve` y limpia al reapear. Si es grande, valora una tabla lateral por slot como `SIG_ACTIONS`, `PENDING` o `CTTY`. Las credenciales son la excepción documentada: viven en `cred.rs` y se copian por slot. |
| Nuevo módulo de proceso | `src/process/<nombre>.rs` | Declara el archivo en `process/mod.rs`, re-exporta solo la API pública y usa `PROCESSES`/`PENDING`; tests en `process/tests.rs` o en el propio archivo. Mantenlo bajo 600 líneas. |
| Job control o terminal de control | `src/process/tty.rs` + `src/pty.rs` + `src/syscall/io.rs` | La tabla `CTTY` vive en `tty.rs` (locks `PROCESSES -> CTTY`); las reglas del esclavo (`TOSTOP`, `SIGTTIN`/`SIGTTOU`, `SIGWINCH`) en `pty.rs`; el ABI y `TIOCSCTTY`/`TIOCNOTTY`/`TIOCSPGRP` en `syscall/io.rs`. Cubre `job-smoke.py`/`ptyjob-smoke.py`. |
| Nueva operación dormida | `src/process/pending.rs` + `src/process/pending/complete.rs` | Añade una variante a `Pending`, su wake en el dominio que la produce y su finalización en `complete_pending`; si tiene deadline, añádelo a `next_io_deadline`/`wake_expired_io`; devuelve `PendingOutcome::Blocked` mientras no se cumpla la condición. Tests en `process/pending/tests.rs`; `EventfdRead` es el ejemplo de wake desde un contador. |
| Cambiar page cache, pins o PTEs compartidos | `src/page_cache.rs` + `src/page_cache/global.rs` + `src/process/mm.rs` + `src/process/vma.rs` | Mantén el pin por PTE, el flag `PageFlags::SHARED`/`SOFTWARE_SHARED` y la invariante del índice `evictable` (entradas sin pin) al insertar, tocar, pinner, despinnear e invalidar; cada ranura de `PageSlab` pertenece a un único `PageBuf`, se muta antes de publicarlo y vuelve al mapa de bits al soltar el último `Arc<PageBuf>`; cualquier camino de retirada de VMA debe llamar a `unpin_removed`/`reset_slot` y los fallos de `mmap`/`mprotect` deben revertir pins. Tests en `page_cache/tests.rs`, `page_cache/tests/lru.rs`, `process/vma/tests.rs` y `kernel-core` para el clonado de hojas. |
| Cambiar stop/reanudación o `wait4` | `src/process/signal.rs` + `src/process/wait.rs` + `src/syscall/process.rs` | `stop_group`/`resume_group` viven en `signal.rs`; los eventos `WUNTRACED`/`WCONTINUED` y `stop_reported`/`continue_pending` en `wait.rs`; el ABI en `syscall/process.rs`. Tests en `process/tests.rs` y `process/wait/tests.rs`. |
| Nuevo hook de scheduler | `src/process/sched.rs` + `src/sched.rs` | La fórmula pura va en `sched.rs`; el acceso a la tabla, CR3/TSS/FS/FPU y la entrega de señales, en `process/sched.rs`. Tests en `process/tests.rs` y `sched.rs`. |
| Nueva syscall de FS o VFS | `src/syscall/fs/mod.rs` + `src/vfs/` | La implementación del filesystem va en `kernel-fs`; aquí solo se envuelve y se valida el ABI. No dupliques inodos ni mounts. Los ejemplos F3 son `vfs::mount_ext4` + `VirtioBlockDevice`, `vfs::mount_9p` + `NinePFs` y la demo `setup_overlay` + `OverlayFs` de `kernel-fs`. |
| Nuevo nodo de bloque o cambio de 9p | `kernel-fs/src/devfs/mod.rs` y `kernel-fs/src/ninep/{proto,inode}.rs` + `src/virtio_blk.rs`/`virtio_9p.rs` | El registro de bloque y el cliente 9P viven en `kernel-fs`; el transporte y la publicación `vda`/`vdaN` en `kernel`. Mantén los nodos `S_IFBLK | 0o660` de solo lectura y no añadas un modelo hotplug sin eventos. En 9p conserva el fid temporal por operación, el troceado de `Twrite` a `msize - 23`, el `EXDEV` por `filesystem_id` y la semántica de wrappers obsoletos tras rename. Valida con `partition-smoke.py`/`9p-smoke.py` y los tests de `vfs/tests.rs`. |
| Nueva syscall de socket o cambio de ABI | `src/syscall/net.rs` + `src/fd/ops/mod.rs` + `src/process/pending*` | El socket vive en `FdObject::Socket`; `fd_socket` clona el `Arc` y `NetSocket` decide la semántica UDP/TCP. Si la operación bloquea, añade la variante a `Pending` y su completion. Actualiza la tabla de syscalls y `04`/`05`. |
| Cambiar la pila de red o el driver | `kernel-net` (pila) + `src/net.rs` / `src/virtio_net.rs` / `src/e1000e.rs` (integración) | La pila, ARP, IPv4, UDP y TCP viven en `kernel-net`; aquí solo se compone `NetStack<Nic>` con `VirtioNet`/`E1000eNet`, se fija la configuración y se conectan los descriptores. Valida `net-smoke.py`, `tcp-smoke.py`, `e1000e-smoke.py` y los tests host de `kernel-net`/`kernel-drivers`. No dupliques protocolos en `kernel`. |
| Nuevo xattr o cambio de `flock` | `src/syscall/xattr.rs` / `src/syscall/flock.rs` + `src/fd/flock.rs` | Los xattrs se implementan en el `Inode` de `kernel-fs`; aquí se valida el ABI y se resuelve la ruta/fd. `flock` usa la tabla de `fd/flock.rs` y `Pending::Flock`; el owner debe vivir en el objeto del descriptor (`FileObject`, `CharObject` o extremo de FIFO) para que `dup`/`fork` lo compartan, y la clave se deriva con `flock::key_for_inode`. |
| Nueva demo o montaje de FS | `src/vfs/state.rs` + `src/vfs/mount.rs` + `src/vfs/tests.rs` | Crea los nodos con `Tmpfs`/`InodeRef`, monta con `mount_fs` y registra el resultado (`kernel: <fs> ok` o `kernel: <fs> error`). Los tests de la demo van en `vfs/tests.rs`, no en `syscall/tests.rs`. |
| Nuevo driver | `kernel-drivers` (otro repo) | Los drivers nuevos no entran aquí. La excepción actual son los virtio legacy (blk, rng, net y 9p), que necesitan `DmaBuffer`/port I/O al arrancar; cualquier excepción nueva debe documentarse y justificarse. |
| Nueva API del TCB | `kernel-core` (otro repo) | No implementes page tables, IRQ, FPU ni CPU en `kernel`; solicita la API segura a `kernel-core` y limita este repo a la política. |
| Nuevo test host | `#[cfg(test)] mod tests` del archivo, `*_tests.rs` del dominio o `src/vfs/tests.rs` | Los tests unitarios viven en el crate; los e2e/smoke van a `kernel-tests` (`poll-smoke.py`, `overlay-smoke.py`, `fsat-smoke.py`, `xattrflock-smoke.py`). Sin crates externos ni QEMU desde este repo. |

Checklist rápida para una syscall:

1. Confirma el número y el layout ABI en `kernel-abi`; no inventes structs en
   `kernel`.
2. Valida todos los punteros con `syscall/user.rs` antes de escribir.
3. Devuelve `-ENOSYS` solo si la operación no existe; documenta el caso.
4. Añade tests de éxito, `EFAULT`, `EINVAL` y `EBADF`/`ESRCH` cuando aplique.
5. Actualiza `docs/04-arranque-y-abi.md`, el archivo de dominio en `docs/tecnica/` y, si hay
   módulo nuevo, `docs/estructura.md`.

## 5. Dónde van los tests

- **Tests unitarios de host**: dentro de `src/` con `#[cfg(test)] mod tests` o
  en el `tests.rs` del dominio (`fd/tests.rs`, `fd/poll.rs`, `fd/epoll.rs`,
  `process/tests.rs`, `process/wait/tests.rs`, `process/pending/tests.rs`,
  `process/vma/tests.rs`, `syscall/tests.rs`, `vfs/tests.rs`). `page_cache`
  divide sus tests en `page_cache/tests.rs` y `page_cache/tests/lru.rs`;
  `fd/tests/read_bypass.rs` cubre el bypass de lecturas grandes. `signals.rs`
  lleva sus tests inline. Se ejecutan con `cargo test -p kernel`.
- **Estado global**: los dominios con tablas globales (`vfs`, `fd`, `process`,
  `syscall`) serializan con `TEST_LOCK`/`TABLE_TEST_LOCK`; no tocan UART, CR3
  ni memoria física real.
- **Smokes de guest**: en `kernel-tests` (boot TCG/KVM, fbcon, virtio, net, tcp, ext4,
  partition, 9p, overlay, fsmeta, fsat, xattrflock, mknod, xpm, xpm-net,
  persist, interactive, ash, signal, poll, preempt, fpu, filemap, job, ptyjob,
  screenshot). No se ejecutan aquí.

El crate mantiene más de 800 tests de host (el recuento exacto cambia con cada
bloque; ejecuta `cargo test -p kernel`). Los grupos actuales son:

| Dominio | Archivos principales |
|---|---|
| Dispatcher y syscalls | `src/syscall/tests.rs`, `src/syscall/clone3.rs`, `src/syscall/futex.rs` |
| Procesos, esperas y scheduler | `src/process/tests.rs`, `src/process/cred/tests.rs`, `src/process/wait/tests.rs`, `src/process/pending/tests.rs`, `src/process/vma/tests.rs`, `src/sched.rs` |
| Señales | `src/signals.rs` |
| Memoria y page cache | `src/page_cache.rs`, `src/page_cache/tests/`, `src/user.rs`, `src/process/mm/fault.rs`, `src/process/vma/shared_tests.rs`, `src/process/mm/mremap.rs`, `src/syscall/f6_tests.rs`, `src/fd/tests/read_bypass.rs` |
| VFS, descriptores y PTY | `src/vfs/tests.rs`, `src/fd/tests.rs`, `src/fd/tests/dup_across.rs`, `src/fd/tests/fifo_rdwr.rs`, `src/fd/tests/flock.rs`, `src/fd/tests/inotify*.rs`, `src/fd/poll.rs`, `src/fd/epoll.rs`, `src/fd/eventfd.rs`, `src/fd/flock.rs`, `src/fd/inotify.rs` |
| DRM e input | `src/drm/tests.rs`, `src/drm/backend/`, `src/drm/file/tests.rs`, `src/drm/ioctl/tests*`, `src/drm/ioctl/tests/`, `src/drm/virtio/tests.rs`, `src/input/tests.rs`, `src/input/tests_ioctl.rs`, `src/input/queue/tests.rs` |
| Red | `src/net.rs`, `src/virtio_net.rs`, `src/e1000e.rs`, `src/syscall/net.rs`, `src/syscall/net/rights_tests.rs`, `src/process/pending/tests.rs` |
| Carga y miscelánea | `src/exec/` (`tests.rs`, `loader_tests.rs`, `mapping_tests.rs`), `src/console.rs`, `src/gfx/fbcon.rs`, `src/proc_backend.rs`, `src/virtio_blk.rs`, `src/virtio_rng.rs`, `src/virtio_9p.rs` |

Los tests de `kernel-core` (clone/clear con hojas `SHARED` y `PROT_NONE` altas)
se ejecutan en el workspace, no con `cargo test -p kernel`.

## 6. Artefactos generados

- `target/` (ignorado por `.gitignore`): salida de `cargo`.
- `esp/` en el workspace (fuera de este repo): imagen UEFI, initramfs y
  artefactos de `cargo xtask image`.
- `userland/build/` en `kernel-tests` (fuera de este repo): initramfs y busybox
  del fixture.
- Nada de `target/`, `esp/` ni binarios debe versionarse en este repo.

## 7. Qué no debe entrar en este repo

- Implementaciones de filesystem, protocolos de red, DRM/gráficos o drivers
  nuevos: van a `kernel-fs`, `kernel-net`, `kernel-gfx` y `kernel-drivers`. La
  integración de sockets (`net`, `net/tcp_socket`, `syscall/net`) y los drivers
  legacy `virtio_net`/`virtio_9p` son las excepciones documentadas de F3.2/F3.3.
- Structs y constantes ABI nuevas: van a `kernel-abi`; el contrato de arranque,
  a `kernel-boot`.
- Parsers/allocators reutilizables (cpio, ELF, PE, ext4, AML, virtqueue,
  free-list): `kernel-libs` o `libs/`, no `kernel`. El adaptador VFS de ext4 vive en `kernel-fs`
  (`block.rs`/`ext4_fs.rs`); este crate crea `VirtioBlockDevice`, monta y
  escribe sectores bajo demanda del filesystem.
- Scripts de test, imágenes QEMU y fixtures: `kernel-tests`.
- Crates externos: la única excepción es `uefi = "=0.42.0"` vendorizado para el
  stub, con feature `uefi`.
- `unsafe` nuevo fuera de los wrappers justificados; `static mut`; estado
  global nuevo sin ciclo de vida/limpieza documentado.
- `unwrap`/`expect`/`todo!`/`unimplemented!` fuera de tests.
- Artefactos de build, secretos, rutas absolutas locales o datos de entorno.

## 8. Notas de mantenimiento

- Tamaños aproximados tras el cierre local de `xpm`: `syscall/tests.rs` ~1.9k, `process/tests.rs`
  1360, `page_cache.rs` 713 más `page_cache/slab.rs` 313,
  `page_cache/global.rs` 336, `page_cache/tests.rs` 583 y
  `page_cache/tests/lru.rs` 228, `fd/ops/` ~1.4k, `syscall/fs/` 918,
  `signals.rs` 894, `syscall/io.rs` 884, `virtio_net.rs` 805,
  `process/vma/tests.rs` 803, `virtio_blk.rs` 562,
  `exec/mod.rs` 463, `exec/loader_tests.rs` 602, `exec/tests.rs` 321,
  `exec/test_support.rs` 135, `exec/mapping_tests.rs` 245,
  `dynamic/mod.rs` 684, `dynamic/stack.rs` 257,
  `pty.rs` 772, `user.rs` 632 más `user/map.rs` 263, `process/pending.rs` 767,
  `process/signal.rs` 750, `process/pending/complete.rs` 709
  (más `pending/deadline.rs` y `pending/accept.rs`),
  `process/mm.rs` 771 más `mm/fork_pins.rs` 98 y `mm/mremap.rs` 702,
  `virtio_9p.rs` 687, `process/table.rs` 665,
  `process/wait.rs` 558, `fd/poll.rs` 515, `process/vma.rs` 718 más
  `vma/slot.rs` 124,
  `net.rs` ~700, `net/tcp_socket.rs` 462, `e1000e.rs` ~272, `process/exit.rs` 444,
  `fd/eventfd.rs` 439, `syscall/net.rs` ~2.1k (incluye tests inline; producción ~1.4k),
  `process/fork.rs` 346,
  `syscall/clone3.rs` 517, `syscall/xattr.rs` 306, `fd/table.rs` 200, `process/session.rs` 171,
  `syscall/misc.rs` 164, `fd/fifo.rs` 130, `process/tty.rs` 110,
  `fd/flock.rs` 108 y `syscall/flock.rs` 42. No hace falta exactitud al byte;
  evita que las cifras de este documento y las de `docs/README.md` diverjan.
- `src/init.rs`, `src/user.rs` y `src/syscall/user.rs` contienen las únicas
  excepciones de `unsafe` en este crate; cualquier cambio ahí requiere revisar
  `// SAFETY:` y la frontera usuario/kernel.
- Superan el límite duro de 800 líneas `syscall/tests.rs` (~1.9k),
  `process/tests.rs` (~1.36k), `fd/ops/` (~1.4k), `syscall/fs/` (~918),
  `signals.rs` (~894), `syscall/io.rs` (~884),
  `virtio_net.rs` (~805) y `process/vma/tests.rs` (~803).
  `exec/` se separó en `mod.rs`, `test_support.rs`, `tests.rs`,
  `loader_tests.rs` y `mapping_tests.rs`, y `dynamic/` en `mod.rs` y
  `stack.rs`, todos por debajo del duro. `page_cache.rs` quedó en 713 con `page_cache/slab.rs` (313),
  `page_cache/global.rs` (336), `page_cache/tests.rs` (583, más
  `page_cache/tests/support.rs` 163 y `page_cache/tests/lru.rs` 228). `virtio_blk.rs` quedó en ~562 tras separar
  `virtio_blk/block.rs` y `virtio_blk/tests.rs`. Al tocar los grandes, divide
  por subdominio (`io/fs/xattr/flock/process/signal`,
  `table/wait/sched/signal`) según el estándar. `virtio_net.rs` puede separar
  `layout`/`queue`/`driver`; `virtio_blk.rs` ya separó `block`/`tests`;
  `net.rs`, `net/tcp_socket.rs` y `virtio_9p.rs` quedan por debajo del duro
  (800).
- `src/fd/poll.rs` y `src/fd/epoll.rs` solo calculan readiness y lista de
  intereses; el bloqueo, los deadlines y el `EINTR` viven en
  `syscall/poll.rs` y `process/pending*`. Mantén esa separación al añadir
  eventos nuevos.
- `src/signals.rs` ronda las 894 líneas: si crece, el corte natural es
  `signals/{action,frame,delivery}.rs`.
- `src/process/tty.rs` concentra la tabla `CTTY`; si el job control crece,
  mantén las reglas del esclavo en `pty.rs` y el ABI en `syscall/io.rs` para no
  mezclar capas. Los smokes `job`/`ptyjob` cubren el ciclo completo.
- La documentación de este archivo debe actualizarse en el mismo bloque que
  cree o mueva un módulo; si no, el bloque no está terminado.


### F6: archivos añadidos en el cierre 2026-12-13

| Archivo | Responsabilidad |
|---|---|
| `src/fd/inotify.rs` | Tabla `wd -> watch` por identidad `(fs_key, ino)`, cola de eventos con `Q_OVERFLOW`, máscaras `ONESHOT`/`EXCL_UNLINK`/`MASK_ADD`/`MASK_CREATE`/`ONLYDIR`/`DONT_FOLLOW`, entrega por identidad de padre/objeto, eventos `DELETE_SELF`/`MOVE_SELF`/`UNMOUNT`/`IGNORED`, `read`/`poll` y hooks de mutación; tests en `fd/tests/inotify*.rs`. |
| `src/syscall/inotify.rs` | Validación de flags, resolución de ruta y despacho 253/254/255/294. |
| `src/process/waitid.rs` | `waitid`, selector `P_*`, `siginfo_t` y `Pending::WaitId`. |
| `src/net/uevent.rs` | Inventario de devfs, formateador de payloads `add@/devices/...`, hook de sysfs (`set_uevent_hook`) que reenvía `/sys/.../uevent` al grupo kernel 1 con `SEQNUM` y hook de red (`set_net_devices_hook`) que traduce `route_snapshot()` a `NetDeviceInfo` para `/sys/class/net/{lo,eth0}`; snapshot solo en bind con grupo 1. |
| `src/net/cmsg.rs` | `ControlWriter` (múltiples cmsgs, alineación y truncado Linux), parseo de `sendmsg` con `SCM_CREDENTIALS`/`SCM_RIGHTS`, `put_rights` y encoders de `SCM_TIMESTAMP*`/`SCM_TIMESTAMPING*` (OLD/NEW). |
| `src/net/rights.rs` | `SCM_RIGHTS`: `intake_rights` clona referencias compartidas del `FdObject` del emisor sin slots ocultos ni `RLIMIT_NOFILE` del emisor; `RightsPayload` conserva las referencias y `deliver_rights` las instala en el receptor con `fd_install_shared` respetando su `RLIMIT_NOFILE` (`MSG_CTRUNC`) y soltando las no entregadas. |
| `src/net/netlink_socket.rs` | Wrapper netlink: bind con snapshot del grupo 1, `SO_PASSCRED`, `send_message`/`send`, `recv_message`/`peek_message`/`recv`, `peek_len`, membresía, opciones booleanas `SOL_NETLINK`, `pktinfo` y `timestamp_state`; el resto en `syscall/net.rs`. |
| `src/net/unix_socket.rs` | Wrapper AF_UNIX: credenciales y grupos suplementarios del emisor/peer, `send_with_rights`/`send_to_with_rights`, `recv_with_metadata`, `peer_groups`, opciones y wake de waiters (stream y seqpacket). |
| `src/fd/ops/mod.rs` | `fd_memfd_alloc`, `fd_truncate`, `fd_add_seals`/`fd_get_seals` y `EPERM` de `epoll_ctl`. |
| `src/vfs/state.rs` y `src/vfs/mutate.rs` | `mkdir` EEXIST sobre montajes, `O_CREAT` tolerante a `EROFS`, hooks de inotify, `set_event_hook` de cgroup2 que encola `cgroup.events`, hook `set_pid_cgroup_hook` hacia `proc_backend` y mutaciones con comprobaciones DAC. `vfs/mount.rs` instala ambos hooks al montar `cgroup2` y los limpia al desmontar. |

`kernel-core/src/dma.rs` documenta la regla de lectura alineada de índices DMA
en `docs/tecnica/02-paging-frames-dma.md`; `kernel-fs/src/sysfs/` y
`kernel-net/src/netlink/tests.rs` se describen en sus repos.

## Archivos añadidos (extensiones de escritorio, 2026-12-19)

- `src/drm/sysfs_hooks.rs`: registro de hooks de sysfs (conectores DRM con
  `status/modes/edid/enabled/dpms`, `tty0/active`) y revocación de master al
  cambiar de VT.
- `src/drm/backend/simpledrm.rs`: backend simple-framebuffer/GOP que copia el
  scanout al framebuffer UEFI mediante `gfx::fbcon::blit_rect`/`blank`.
- `src/drm/backend/syncobj.rs`: syncobj binario/timeline síncrono (puntos,
  signal/reset/transfer/query) con tests host.
- `src/drm/ioctl/tests/desktop.rs`: tests de syncobj, plano cursor, LUT gamma,
  `IN_FORMATS`/EDID, `CRTC_QUEUE_SEQUENCE` y revocación de master por VT.
- `src/proc_backend/commands.rs`, `support.rs`, `text.rs`: tablas de comandos,
  cgroup/hilos y `comm`, ayudas de formato (`proc_stat`, `cpuinfo`, `/proc/net`)
  y formateadores de `meminfo`/montajes/dispositivos/particiones.
- `src/proc_backend/desktop_tests.rs`: tests de `comm`, `/proc/stat`,
  `/proc/cpuinfo`, `/proc/net` y `auxv`.
