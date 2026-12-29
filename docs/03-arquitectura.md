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
| `abi.rs` | Registro estático de personalidades ABI (`kavrion_abi::AbiId`), enrutado por la personalidad de la tarea (`Process.abi_id`, `current_abi_id` cacheado en `CURRENT_ABI` / `set_current_abi_id`), `dispatch_for` (registro estático para API/tests) y `dispatch_current` con match directo `NATIVE`/`LINUX` sin trait object, y dispatcher nativo KNA-1 (`VERSION` con copia validada de `KnaVersion` vía `kernel_services::user_mem::write_user`, `TASK_SELF`, `YIELD`, `EXIT`; resto `KvError::NotSupported`). `NATIVE_PERSONALITY` está siempre; `LINUX_PERSONALITY` solo con `#[cfg(feature = "abi-linux")]` y enlaza `abi_linux::dispatch::dispatch`. Sin locks ni allocations |
| `init.rs` | `kernel_main(BootInfo)`: valida el handoff, inicializa arquitectura y handler de syscalls (`crate::abi::dispatch_current`), registra `set_result_encoder(crate::abi::encode_result)`, framebuffer/fbcon, frame allocator/initramfs/espacios con `kernel_services::init`, ACPI/DMAR/TPM2, SMP, KMA, drivers, VFS/ext4/9p/overlay, DRM/input, RTC y entropía; con `#[cfg(feature = "abi-linux")]` inicializa procesos, llama `abi_linux::dispatch::install_kernel_hooks()`, `set_proc_ostype(abi_linux::identity::SYSNAME)`, fija PID 1 a `AbiId::LINUX` y entra en ring 3; sin la feature ejecuta `crate::native::run(console)` |
| `native.rs` | Init nativo KNA-1 por defecto en builds sin `abi-linux`: banner `X (Kavrion): KNA-1 native init`, información KNA 1.0 (`PRODUCT`, `RELEASE`, `KnaVersion`), features y consola de línea (`help`, `version`, `info`, `echo`) sobre `kernel_services::console_io::console_try_read`; corre en contexto kernel (todavía no es el userland ring 3 completo) |
| `panic.rs` | `#[panic_handler]` solo en `target_os = "none"`; salida serie primero y espejo fbcon best-effort |
| `bin/uefi.rs` | Stub UEFI: lee el initramfs embebido del KBI (`.kavrion`) o el fichero `EFI\BOOT\initramfs.cpio`, construye `BootInfo` y hace el handoff tras `ExitBootServices`; usa reexports de servicios (`kernel_services::libs`/`fs` etc.) y la dependencia opcional `uefi` |

## Servicios compuestos (`kernel-services`)

El crate El crate `kernel-services` (`repos/services`, 779 tests) concentra los
servicios neutrales que antes vivían en `repos/kernel/src`, con API
`KernelError`/`KernelResult` (`KvError`/`KvResult` de `kavrion-abi`), sin
dependencias de personalidades ABI y sin constantes/structs Linux en los caminos
de proceso/fd/hooks (las superficies de servicio/protocolo `/proc`, `/sys`,
cgroup2, netlink, DRM/input/console y loader siguen como deuda documentada). Se
reexportan desde `kernel` para que los adaptadores y los smokes mantengan las
rutas de módulo:

| Dominio | Módulos en `kernel-services` | Detalle |
|---|---|---|
| Arranque e init | `init`, `acpi`, `iommu`, `smp`, `tpm`, `kma` | `init` guarda frame allocator/initramfs/kernel image y helpers de address space (`with_frames`, clone/fresh/destroy); ACPI/AML, VT-d, parking SMP, TPM 2.0 CRB y KMA-M0..M3 |
| Procesos y ejecución | `process` (`table`, `sched`, `fork`, `exit`, `wait`, `waitid`, `signal`, `tty`, `session`, `pending/`, `vma`, `mm`, `futex`, `cred`, `limits`, `prctl`, `priority`, `policy`, `result`, `uts`), `signals`, `sched`, `exec`, `dynamic`, `user`, `user_mem` | Tabla de 2048 slots, scheduler CFS-like, señales neutrales y hooks de frame, `wait4`/`waitid` neutrales, VMAs/mmap/page cache, política (`no_new_privs`/hooks), result encoder, file caps, loader ELF/cpio y validación/copia de memoria de usuario; seccomp y frame de señal viven en `abi-linux` |
| Descriptores y VFS | `fd` (`table`, `dup`, `ops/`, `pipe`, `fifo`, `poll`, `epoll`, `eventfd`, `timerfd`, `inotify`, `notify_mask`, `signalfd`, `flock`, `socket`, `mount`, `namespace`, `pidfd`, `dma_buf`, `range`), `vfs`, `page_cache`, `proc_backend` | Tabla de 512 fds por proceso, pipes/FIFOs, epoll/poll/eventfd/timerfd/inotify con `NotifyMask` propio y codecs por hook, `flock`, `SCM_RIGHTS`, VFS global con montajes/namespace/DAC/capabilities, page cache y backend de `/proc` (`set_proc_ostype`) |
| Red y almacenamiento | `net` (`udp_socket`, `tcp_socket`, `icmp_socket`, `unix_socket`, `net_socket`, `sockopt`, `route`, `uevent`, `rights`, `cmsg`, `dhcp_runtime`, `boot_dhcp`, `netlink_socket`), `loop_device`, `virtio_blk`, `nvme`, `ahci`, `e1000e`, `virtio_9p`, `virtio_net`, `virtio_rng`, `pci`, `mmio_mapper` | Pila IPv4/sockets, netlink `ROUTE`/`KOBJECT_UEVENT`/`GENERIC`, block devices virtio/NVMe/AHCI/loop y NICs virtio-net/e1000e; `NetSocket::take_error` neutral |
| Gráficos, entrada y drivers | `drm`, `virtio_gpu`, `virtio_modern`, `gfx`, `input` (`probe`, `queue`, `xhci`, `ps2`, `evdev`, `ioctl`, `clients`), `console`, `console_io` | DRM/KMS `card0`/`renderD128`, virtio-gpu 2D, evdev/PS2/xHCI, consola serie/fbcon y disciplina de línea (`ConsoleReadOutcome`) |
| Soporte del dispatcher | `user_mem`, `console_io`, `timer`/`timer::posix`, `poll_support`, `select` (`SelectState`), `sysvipc` (`Sembuf`/`Caller`/`try_*`/`sys_*`), hooks neutrales (`process::result`, `process::policy`, `signals`, `waitid`/`wait4`, signalfd/inotify), cache `CURRENT_ABI` y feature `test-support` | APIs y hooks para que `abi-linux::dispatch` sea un adaptador fino; la traducción Linux vive en `abi-linux` |

El detalle de cada dominio está en
[`repos/services/docs/README.md`](../../services/docs/README.md); las páginas
`05`-`09` de este repo describen el comportamiento implementado por esos
servicios.

## Personalidades y matriz de features

| Feature de `kernel` | Qué incluye | Uso |
|---|---|---|
| `default = ["abi-native"]` | `abi-native` siempre, `kernel-services`, `kavrion-abi`, `kernel-boot`, `kernel-core`, `abi-native`, `kernel-gfx`/`kernel-libs` transitivos | Build nativo por defecto (`native-only`): `cargo tree -p kernel` no muestra `abi-linux`; `init.rs` ejecuta `src/native.rs`; el default de tareas en `kernel-services` es `AbiId::NATIVE` |
| `abi-linux` (`dep:abi-linux`) | Añade `abi-linux` con su feature `kernel-adapter` (contrato Linux + `dispatch/` de 62 archivos + `src/seccomp/` + `src/signal_frame.rs` sobre `kernel-services`), registra `LINUX_PERSONALITY` en `src/abi.rs` e instala hooks con `install_kernel_hooks()` | Perfil Arch-compat (systemd 263, NetworkManager, Wayland/Hyprland, `xpm`/`xpkg`); `init.rs` inicializa procesos, llama `install_kernel_hooks()`/`set_proc_ostype(SYSNAME)` y fija PID 1 a `AbiId::LINUX`. El `xtask uefi` compila con `--features uefi,abi-linux` |
| `uefi` (`dep:uefi`, `dep:free-list-alloc`) | Habilita el binario `kernel-uefi` (`src/bin/uefi.rs`, target `x86_64-unknown-uefi`) | Stub UEFI/KBI; se combina con `abi-linux` en el perfil compat (`--features uefi,abi-linux`) o sin ella para el stub native-only |

## Dependencias

`Cargo.toml` declara `kavrion-abi`, `abi-native`, `abi-linux` (opcional,
`optional = true`), `kernel-boot`, `kernel-core`, `kernel-services`,
`free-list-alloc` (opcional, para el heap del stub) y `uefi = "=0.42.0"`
(opcional y vendorizado, solo stub). `kernel-services` compone a su vez
`kavrion-abi`, `kernel-boot`, `kernel-core`, `kernel-fs`, `kernel-net`,
`kernel-drivers`, `kernel-gfx` y `kernel-libs`; ningún servicio depende de
`abi-linux`, `abi-native` ni `kernel`. `abi-linux` solo depende hacia dentro
(`kavrion-abi` siempre; `kernel-core`/`kernel-services` con `kernel-adapter`) y
`kernel-user` la declara con `default-features = false` (solo contrato).
`repos/core/tests/architecture.rs` (5 tests) fija este grafo, comprueba los 7
servicios (incluido `kernel-services`), exige que la dependencia `abi-linux` de
`kernel` sea opcional y que `default` contenga `abi-native` pero no
`abi-linux`, y que la feature `abi-linux` active `dep:abi-linux`.
