# 03 — Arquitectura

El mapa físico y las reglas de composición están en [estructura.md](estructura.md);
el detalle de arranque y ABI, en
[tecnica/01-arranque-y-abi.md](tecnica/01-arranque-y-abi.md). Este crate es una
composición delgada: el código de los servicios vive en `repos/services`
(`kernel-services`) y el dispatcher Linux en `repos/abi-linux/src/dispatch`.

## Módulos propios de `kernel`

| Módulo | Responsabilidad |
|---|---|
| `lib.rs` | Reexporta los módulos de `kernel-services` (`acpi`, `ahci`, `console`, `crypto`, `drm`, `dynamic`, `e1000e`, `exec`, `fd`, `gfx`, `input`, `iommu`, `kma`, `loop_device`, `mmio_mapper`, `net`, `nvme`, `page_cache`, `pci`, `proc_backend`, `process`, `pty`, `sched`, `signals`, `smp`, `tpm`, `user`, `user_mem`, `vfs`, `virtio_*`) y los alias `drivers`, `fs`, `gfx_api`, `net_api`; expone `KERNEL_NAME`/`KERNEL_RELEASE` desde `kavrion-abi::identity` |
| `abi.rs` | Registro estático de personalidades ABI (`kavrion_abi::AbiId`), enrutado por la personalidad de la tarea (`Process.abi_id`, `current_abi_id` cacheado en `CURRENT_ABI` / `set_current_abi_id`), `dispatch_for` y `dispatch_current` con match directo `NATIVE`/`LINUX` sin trait object, y dispatcher nativo KNA-1 (`VERSION`, `TASK_SELF`, `YIELD`, `EXIT`, consola, tiempo, handles, canales, `EVENT_WAIT`, VM con W^X, FS por handles, timers; `TASK_SPAWN` devuelve `KvError::NotSupported` por falta de loader nativo validado). `NATIVE_PERSONALITY` está siempre; `LINUX_PERSONALITY` solo con `#[cfg(feature = "abi-linux")]` y enlaza `abi_linux::dispatch::dispatch`. El hub KNA vive tras un `SpinLock` estático; los FDs internos de FS no se exponen como handles |
| `init.rs` | `kernel_main(BootInfo)`: valida el handoff, inicializa arquitectura y handler de syscalls (`crate::abi::dispatch_current`), registra `set_result_encoder(crate::abi::encode_result)`, framebuffer/fbcon, frame allocator/initramfs/espacios con `kernel_services::init`, ACPI/DMAR/TPM2, SMP, KMA, drivers, VFS/ext4/9p/overlay, DRM/input, RTC y entropía; con `#[cfg(feature = "abi-linux")]` llama `abi_linux::linux_entry::install()`, `abi_linux::dispatch::install_kernel_hooks()` y `abi_linux::linux_views::install()`, inicializa procesos, fija PID 1 a `AbiId::LINUX` y entra en ring 3; sin la feature instala `SyscallEntryLayout::NEUTRAL`/`WriteExecutePolicy::Strict` y ejecuta `crate::native::run(console)` |
| `native.rs` | Init nativo KNA-1 por defecto en builds sin `abi-linux`: banner `X (Kavrion): KNA-1 native init`, información KNA 1.0 (`PRODUCT`, `RELEASE`, `KnaVersion`), features y consola de línea (`help`, `version`, `info`, `echo`) sobre `kernel_services::console_io::console_try_read`; corre en contexto kernel (todavía no es el userland ring 3 completo) |
| `panic.rs` | `#[panic_handler]` solo en `target_os = "none"`; salida serie primero y espejo fbcon best-effort |
| `bin/uefi.rs` | Stub UEFI: lee el initramfs embebido del KBI (`.kavrion`) o el fichero `EFI\BOOT\initramfs.cpio`, construye `BootInfo` y hace el handoff tras `ExitBootServices`; usa reexports de servicios (`kernel_services::libs`/`fs` etc.) y la dependencia opcional `uefi` |

## Servicios compuestos (`kernel-services`)

El crate `kernel-services` (`repos/services`, 773 tests) concentra los
servicios neutrales que antes vivían en `repos/kernel/src`, con API
`KernelError`/`KernelResult` (`KvError`/`KvResult` de `kavrion-abi`), sin
dependencias de personalidades ABI y sin semántica Linux de red/netlink,
DRM/input, proceso/exec/señales/file caps, VFS/montajes/vistas, consola/termios,
poll/select, SysV IPC, klog, ELF64 ni master/auth DRM (toda esa uAPI y sus
codecs están en `abi-linux`). Los servicios exponen hooks neutrales
(`set_priority_weight_hook`, `set_exec_map_policy`, `set_default_umask`,
`set_root_layout_hook`, `set_virtual_mount_hook`, `set_unmount_hook`,
`set_mount_authorization_hook`, `set_mknod_authorization_hook`,
`set_capability_gate_hook`, `set_socket_node_mode_hook`, `SealCodec`,
`set_seal_codec`, `set_pending_address_writer`, hooks de DRM lifecycle/VT y
números de nodo). Queda deuda residual honesta (modelo POSIX de proceso, DAC
chmod/chown, opciones tmpfs, rutas/sysfs DRM, `ping_group_range`, catálogo de
test y KNA nativa pendiente) documentada en `repos/services/docs/tecnica.md`.
Se reexportan desde `kernel` para que los adaptadores y los smokes mantengan
las rutas de módulo:

| Dominio | Módulos en `kernel-services` | Detalle |
|---|---|---|
| Arranque e init | `init`, `acpi`, `iommu`, `smp`, `tpm`, `kma` | `init` guarda frame allocator/initramfs/kernel image y helpers de address space (`with_frames`, clone/fresh/destroy); ACPI/AML, VT-d, parking SMP, TPM 2.0 CRB y KMA-M0..M3 |
| Procesos y ejecución | `process` (`table`, `sched`, `fork`, `exit`, `wait`, `waitid`, `signal`, `tty`, `session`, `pending/`, `vma`, `mm`, `futex`, `cred`, `limits`, `prctl`, `priority`, `policy`, `result`, `file_caps`, `uts`), `signals`, `sched`, `exec`, `dynamic`, `user`, `user_mem` | Tabla de 2048 slots, scheduler neutral (`DEFAULT_WEIGHT`/`weight_for_priority`/`set_priority_weight_hook`), señales neutrales y hooks de frame, `wait4`/`waitid` neutrales (`WaitSelector`/`WaitOptions`/`Wait4Options`/`ProcessExitStatus` sin máscaras POSIX), VMAs/mmap/page cache (hook `set_exec_map_policy`), política (`no_new_privs`/hooks), result encoder, umask neutral 0 (`set_default_umask`), file caps neutrales (`FilePrivilege`/`ExecImage`/`ExecPolicy`/`ExecPolicyHook`/`FilePrivilegeReader`), loader ELF/cpio con hooks `ImageFormat`/`AuxvProfile`/`ScriptInvocationHook` (`plan_main_image`) y validación/copia de memoria de usuario; seccomp, frame de señal, `security_uapi/`, credenciales/transiciones, ELF64, CFS/nice y exec Linux viven en `abi-linux` |
| Descriptores y VFS | `fd` (`table`, `char`, `dup`, `ops/`, `pipe`, `fifo`, `poll`, `epoll`, `eventfd`, `timerfd`, `inotify`, `notify_mask`, `signalfd`, `flock`, `socket`, `mount`, `namespace`, `pidfd`, `dma_buf`, `range`), `vfs` (estado con `set_root_layout_hook` y catálogo `test_support` solo de test), `page_cache`, `proc_backend` | Tabla de fds por proceso, pipes/FIFOs, epoll/poll (`Readiness`/`Interest`/`EpollOp`), eventfd/timerfd/inotify con `NotifyMask` propio y codecs por hook (`EventfdFlags`, `SealSet`/`SealCodec`, `NamespaceKind`, `fd_block_device`), `flock`, `SCM_RIGHTS`, VFS global con montajes/namespace/DAC/xattrs gestionados por nombre/hook y hooks de montaje/autorización/socket node, `Inode::is_terminal`, page cache y backend neutral de `/proc`; wire `getdents` y codecs Linux en `abi-linux` |
| Red y almacenamiento | `net` (`udp_socket`, `tcp_socket`, `icmp_socket`, `unix_socket`, `net_socket`, `sockopt`, `route`, `rights`, `cmsg`, `dhcp_runtime`, `boot_dhcp`, `netlink_socket`), `loop_device`, `virtio_blk`, `nvme`, `ahci`, `e1000e`, `virtio_9p`, `virtio_net`, `virtio_rng`, `pci`, `mmio_mapper` | Pila IPv4/sockets neutral (`kernel_net::network`, `SocketOption*`, `AuxData`/`SocketRights`, `ShutdownHow`, `MessageSocket`/`NetlinkOption`), direcciones pendientes por hook, block devices virtio/NVMe/AHCI/loop y NICs virtio-net/e1000e; `NetSocket::take_error` neutral; rtnetlink/wire Linux en `abi-linux` |
| Gráficos, entrada y drivers | `drm`, `virtio_gpu`, `virtio_modern`, `gfx`, `input` (`probe`, `queue`, `xhci`, `ps2`, `evdev`, `clients`), `console`, `console/terminal`, `console/keymap`, `console/klog`, `console_io` | DRM/KMS `card0`/`renderD128` con hooks (`DrmIoctlHook`/`DrmEventCodec`, lifecycle/VT y números de nodo), virtio-gpu 2D, entrada neutral (`InputDeviceOps`/`InputEventCodec`), virtio-input/PS2/xHCI, consola serie/fbcon, terminal neutral (`TerminalConfig`/`ControlChar(s)`/`WindowSize`/`FlushQueue`) y keymap en `console/keymap.rs`, klog ring neutral y disciplina de línea (`ConsoleReadOutcome`); master/auth DRM y uAPI Linux en `abi-linux` |
| Soporte del dispatcher | `user_mem`, `console_io`, `timer`/`timer::posix` (ns/`Timespec`), `poll_support`, `select` (`SelectState`), `sysvipc` (tipos/hooks neutrales `Caller`/`MessageReceive*`/`SemaphoreOp*`), hooks neutrales (`process::result`, `process::policy`, `signals`, `waitid`/`wait4`, signalfd/inotify, red, DRM/input, terminal, poll/select, SysV, klog, exec/file caps), cache `CURRENT_ABI` y feature `test-support` | APIs y hooks para que `abi-linux::dispatch` sea un adaptador fino; la traducción Linux vive en `abi-linux` (`dispatch/`, `seccomp/`, `signal_frame.rs`, `security_uapi/`, `linux_views/`) |

El detalle de cada dominio está en
[`repos/services/docs/README.md`](../../services/docs/README.md); las páginas
`05`-`09` de este repo describen el comportamiento implementado por esos
servicios.

## Personalidades y matriz de features

| Feature de `kernel` | Qué incluye | Uso |
|---|---|---|
| `default = ["abi-native"]` | `abi-native` siempre, `kernel-services`, `kavrion-abi`, `kernel-boot`, `kernel-core`, `abi-native`, `kernel-gfx`/`kernel-libs` transitivos | Build nativo por defecto (`native-only`): `cargo tree -p kernel` no muestra `abi-linux`; `init.rs` ejecuta `src/native.rs`; el default de tareas en `kernel-services` es `AbiId::NATIVE` |
| `abi-linux` (`dep:abi-linux`) | Añade `abi-linux` con su feature `kernel-adapter` (contrato Linux + `dispatch/` de más de 130 archivos `.rs` + `src/seccomp/` + `src/signal_frame.rs` + `src/security_uapi/` + `src/linux_views/` sobre `kernel-services`) y `user-runtime` (`src/user_runtime/`), registra `LINUX_PERSONALITY` en `src/abi.rs` e instala layout/hooks/vistas con `linux_entry::install()`, `install_kernel_hooks()` (incluye `io::install_device_policy()` para nodos/master-auth/firmware y hooks de red/exec/FS) y `linux_views::install()` | Perfil Arch-compat (systemd 263, NetworkManager, Wayland/Hyprland, `xpm`/`xpkg`); `init.rs` inicializa procesos, llama a los instaladores y fija PID 1 a `AbiId::LINUX`. El `xtask uefi` compila con `--features uefi,abi-linux` |
| `uefi` (`dep:uefi`, `dep:free-list-alloc`) | Habilita el binario `kernel-uefi` (`src/bin/uefi.rs`, target `x86_64-unknown-uefi`) | Stub UEFI/KBI; se combina con `abi-linux` en el perfil compat (`--features uefi,abi-linux`) o sin ella para el stub native-only |

## Dependencias

`Cargo.toml` declara `kavrion-abi`, `abi-native`, `abi-linux` (opcional,
`optional = true`), `kernel-boot`, `kernel-core`, `kernel-services`,
`free-list-alloc` (opcional, para el heap del stub) y `uefi = "=0.42.0"`
(opcional y vendorizado, solo stub). `kernel-services` compone a su vez
`kavrion-abi`, `kernel-boot`, `kernel-core`, `kernel-fs`, `kernel-net`,
`kernel-drivers`, `kernel-gfx` y `kernel-libs`; ningún servicio depende de
`abi-linux`, `abi-native` ni `kernel`. `abi-linux` solo depende hacia dentro
(`kavrion-abi` siempre; `kernel-core`/`kernel-services` con `kernel-adapter`).
`repos/user` (`kernel-user`) es userland nativo KNA-1 sobre `kavrion-abi`; el
runtime Linux vive en `abi_linux::user_runtime` (feature `user-runtime`).
`repos/core/tests/architecture.rs` (29 tests) fija este grafo, comprueba los 7
servicios (incluido `kernel-services`, que además escanea), exige que la
dependencia `abi-linux` de `kernel` sea opcional y que `default` contenga
`abi-native` pero no `abi-linux`, que la feature `abi-linux` active
`dep:abi-linux`, y valida imports reales y los restos extraídos (scheduler CFS,
fachada arch, ELF64, DRM master/auth, VFS/mount, net wire/`IFF_`,
sysfs/devfs/uevent, ext4 dev_t, tmpfs mode, 9P, gfx input/DRM, firmware, HID,
fixtures gateadas y default `Strict`).
