# Deuda del refactor ABI

[← Índice](../11-deuda-y-limites.md) · [Siguiente: Limitaciones actuales →](02-limitaciones-actuales.md)

## Deuda del refactor ABI (Fase 2/3 y extracción/neutralización de semántica Linux residual, 2026-12-29)

- El dispatcher Linux ya no vive en `repos/kernel`: se movió a
  `repos/abi-linux/src/dispatch/` (más de 130 archivos `.rs`, adaptador fino
  sobre `kernel-services`), junto con el motor seccomp
  (`src/seccomp/{mod,abi,engine,tests}.rs`), el codec Linux del frame de señal
  (`src/signal_frame.rs`), `security_uapi/`, las vistas Linux `linux_views/`
  (`proc`, `sysfs`, `cgroup2`, `devfs`, `devpts`, `kmsg`, `uapi`) y el runtime
  Linux `user_runtime/` (feature `user-runtime`). Aloja también toda la uAPI
  Linux extraída de red/netlink/rtnetlink
  (`dispatch/net/netlink/route/linux.rs`, cmsg/SCM/sockaddr_un/netlink_uapi),
  DRM/input (`dispatch/io/{drm,input}`, master/auth en
  `dispatch/io/drm/master.rs`, firmware Linux y keymap HID/evdev),
  proceso/exec (`dispatch/process/{rlimit,priority,exec}`, ELF64 en
  `linux_elf.rs`, tabla CFS/nice, `dispatch/cred.rs` con
  `CredentialTransitions`), montajes (`dispatch/fs/{mount,mount_api}` con
  layout Linux, FS virtuales, cleanup cgroup/fscontext, umask y modo socket),
  consola/termios (`dispatch/io/console.rs`), poll/select
  (`dispatch/{poll,select}.rs` con límite 1024 y rutas especiales), FD
  (`dispatch/fs/io.rs` para `getdents`/`dirent`, `dispatch/fs/fd_seals.rs`,
  `dispatch/misc.rs` para `EventfdFlags`, `dispatch/namespace.rs` para
  `NamespaceKind`, `dispatch/io.rs` para `BLK*` y `dispatch/net.rs` para
  direcciones pendientes de sockets), SysV IPC (`dispatch/sysvipc/`) y klog
  (`linux_views/kmsg.rs`). Se activa con la feature `kernel-adapter` del crate
  `abi-linux` y el `kernel` solo lo enlaza con su feature opcional `abi-linux`.
  El build por defecto es native-only (`default = ["abi-native"]`;
  `cargo tree -p kernel` no incluye `abi-linux`); sin la feature, `src/native.rs`
  ejecuta el init nativo KNA-1 de línea y el default de tareas en
  `kernel-services` es `AbiId::NATIVE`. El perfil Arch-compat
  (systemd/Hyprland/xpm) activa `--features abi-linux`, llama a
  `abi_linux::linux_entry::install()`,
  `abi_linux::dispatch::install_kernel_hooks()` y
  `abi_linux::linux_views::install()` (con `io::install_device_policy()` y
  hooks de red/exec/FS) y fija PID 1 a `AbiId::LINUX`; en nativo se instalan
  `SyscallEntryLayout::NEUTRAL` y `WriteExecutePolicy::Strict`.
- `kernel-services` (`repos/services`, 773 tests) contiene los servicios
  neutrales extraídos de `repos/kernel/src`, con APIs/hooks neutrales de red
  (`kernel_net::network`, `SocketOption*`, `AuxData`/`SocketRights`,
  `ShutdownHow`, `MessageSocket`/`NetlinkOption`), DRM/input
  (`InputDeviceOps`/`InputEventCodec`/`DrmIoctlHook`/`DrmEventCodec`, hooks de
  lifecycle/VT y números de nodo configurables), proceso/exec/señales/file caps
  (`Resource`/`ResourceLimit`, `WaitSelector`/`WaitOptions`/`Wait4Options`/
  `ProcessExitStatus` sin máscaras POSIX, `SignalOrigin`, `ImageFormat`/
  `AuxvProfile`/`ScriptInvocationHook`, `ExecPolicyHook`/`FilePrivilegeReader`),
  scheduler neutral (`DEFAULT_WEIGHT`/`weight_for_priority`/
  `set_priority_weight_hook`), VMA W+X (`set_exec_map_policy`), umask neutral 0
  (`set_default_umask`), fachada `kernel_core::arch` (`TaskFrame`, `USER_BASE`,
  `USER_LIMIT`), hooks VFS/montaje (`set_root_layout_hook`,
  `set_virtual_mount_hook`, `set_unmount_hook`, `set_mount_authorization_hook`,
  `set_mknod_authorization_hook`, `set_capability_gate_hook`,
  `set_socket_node_mode_hook`), FD neutral (`SealSet`/`SealCodec`,
  `EventfdFlags`, `NamespaceKind`, `fd_block_device`, `Inode::is_terminal`,
  `PendingPeerAddress`/`set_pending_address_writer`), terminal
  (`TerminalConfig`/`ControlChar(s)`/`WindowSize`/`FlushQueue`, keymap en
  `console/keymap.rs`), poll/select (`Readiness`/`Interest`/`EpollOp`), SysV
  IPC solo tipos/hooks y klog ring (`LogRecord`), más `process::result`,
  `process::policy`, señales, `waitid`/`wait4`, signalfd/inotify, timerfd,
  cache lock-free `CURRENT_ABI` y feature `test-support` (catálogo de nodos
  Linux de host solo en `vfs/state/test_support.rs`); `kernel` reexporta sus
  módulos y conserva solo `lib.rs`, `init.rs`, `abi.rs`, `native.rs`,
  `panic.rs` y `bin/uefi.rs`. Los servicios no dependen de
  `abi-linux`/`abi-native`/`kernel` (fijado por
  `repos/core/tests/architecture.rs`, 29 tests, que escanea también
  `kernel-services`, valida imports reales y comprueba que la dep `abi-linux`
  de `kernel` sea opcional y que `default` contenga `abi-native` sin
  `abi-linux`).
- `repos/user` (`kernel-user`, 22 tests) es ahora userland nativo KNA-1 mínimo
  sobre `kavrion-abi` (sin `abi-linux` ni `kernel-services`), con wrappers KNA
  y esqueletos `sh.rs`/`compositor.rs`; el runtime Linux se movió a
  `abi_linux::user_runtime` (feature `user-runtime`).
- El repo `repos/abi-linux` incluye el manifiesto `abi-linux.toml` (schema 1,
  `default=false`, `kernel-adapter`, `user-runtime`, runtime
  arch/systemd/hyprland/xpm, `contract_tests=60`, `adapter_tests=820`,
  `signed=false`) y el `PKGBUILD` de `kavrion-abi-linux` (provides
  `abi-linux`, depends `kavrion-kernel`, instala
  `/usr/lib/kavrion/abis/abi-linux/manifest.toml`); la firma del adaptador y la
  activación modular completa por perfiles quedan pendientes.
- `kernel-core` (`repos/core`, 252 tests lib + 29 de arquitectura) tiene
  `WriteExecutePolicy::{Strict,AllowUser}` con hooks
  `set_write_execute_policy`/`write_execute_allowed`/`check_write_execute`
  (default de librería `Strict`; `AllowUser` solo lo instala
  `repos/abi-linux/src/linux_entry.rs`), `SyscallEntryLayout`/`RegisterSlot`/
  `NEUTRAL_FMASK`/`set_entry_layout` y `int 0x80` neutral con
  `set_int80_hook`/`clear_int80_hook`; `repos/abi-linux/src/linux_entry.rs`
  instala `LINUX_FMASK=0x257fd5`, `LINUX_ENTRY_LAYOUT`, hook int80 y
  `AllowUser`. La fachada neutral `core/src/arch.rs` (`TaskFrame`, `USER_BASE`,
  `USER_LIMIT`, helpers de frame/timer/tss) evita imports directos de
  `arch::x86_64` en `services/src/process/**`.
- **Deuda restante honesta:** modelo POSIX de proceso en services
  (`process/session.rs`, `tty.rs`, `fork.rs`, nombres `CLONE_NEWUTS` en
  `uts.rs`), DAC chmod/chown en `vfs/permissions.rs`, nombres de opciones tmpfs
  en `fd/mount.rs` (`is_tmpfs_option`), rutas/sysfs DRM en services
  (`drm/mod.rs`, `drm/sysfs_hooks.rs`), `ping_group_range` movido a `abi-linux`, `input/model.rs` como modelo neutral y catálogo de
  nodos Linux solo de test en `vfs/state/test_support.rs` (producción vacía);
  `abi-linux.toml` `signed=false` (sin clave del propietario en el workspace);
  `TASK_SPAWN` reservado, transferencia de handles IPC, VM
  shared/reserve/guard/parcial y timers con wait-queue pendientes de servicios
  nativos; reloj/timers KNA con polling/yield; `kavrion-abi` conserva
  `Timespec`, escalares y `CLOCK_*`. `kernel-net` conserva el modelo neutral
  (`kernel_net::network`/`netlink::route`, sin wire rtnetlink ni
  `network/convert.rs`; la traducción Linux está en
  `abi-linux/src/dispatch/net/netlink/route/linux.rs`); los fallbacks
  `fs/src/sysfs/fallback.rs` y `fs/src/devfs/catalog.rs` son neutrales vacíos
  y las vistas Linux viven en `abi-linux/src/linux_views/`. El ELF64 se parsea
  en `abi-linux/src/dispatch/process/exec/linux_elf.rs` (sin wrapper
  `plan_main(&Elf64Header)`/`image_info_from_elf` en producción; permanece
  `dynamic::plan_main_image(&ImageInfo)`), el scheduler CFS y nice/prioridad en
  `abi-linux/src/dispatch/process/priority.rs`, las transiciones de
  credenciales en `abi-linux/src/dispatch/cred.rs`, master/auth DRM en
  `abi-linux/src/dispatch/io/drm/master.rs` y el keymap en
  `services/src/console/keymap.rs`; los fixtures Linux están en
  `repos/tests/userland/linux/` con `build.sh` gateado (por defecto rc=2; solo
  compila con `KAVRION_ABI=linux` o `KAVRION_BUILD_LINUX_FIXTURES=1`). Los
  servidores KNA-1 nativos completos, el userland ring3 nativo,
  ARM/aarch64/microkernel, el release firmado de producción y el hardware físico
  siguen pendientes; el init nativo actual es una consola de línea en contexto
  kernel.
- Validación de este corte: workspace 3251 passed, 0 failed y 7 ignored
  (`kavrion-abi` 37; `abi-native` 3; `abi-linux` 880 = 60 contrato + 820
  adaptador y 60 standalone; `kernel-core` 252 lib + 29 de arquitectura;
  `kernel-services` 773; `kernel-fs` 289; `kernel-net` 169 = 82 unit + 87
  integración; `kernel-gfx` 91 = 65 unit + 26 integración; `kernel-drivers`
  404; `kernel-user` 22; `kernel-tools` 6; `kernel` 5 por defecto y 5 con
  `abi-linux`; `kernel-boot` 3; `kernel-libs` 62; `ext4-ro` 120;
  `free-list-alloc` 15; `kna` 88 + 1 doctest). `cargo fmt --check`, clippy host
  (`--workspace --all-targets`), clippy bare-metal default/`abi-linux` y clippy
  UEFI (`--features uefi,abi-linux --bin kernel-uefi`) OK; builds release
  `x86_64-unknown-none` y `x86_64-unknown-uefi` con `--features uefi,abi-linux`
  OK; `cargo tree -p kernel` sin `abi-linux` por defecto y con la feature lo
  incluye; `repos/packaging/tests/run.sh` OK (`kernel-packaging: ok`);
  `repos/tests/userland/build.sh` por defecto rc=2 y con `KAVRION_ABI=linux`
  build+cpio OK. En el cierre 2026-12-30 se ejecutaron smokes QEMU/libvirt/E2E y se construyó la ISO reproducible `out/kavrion-online-final5/`/`final6` (ver HANDOFF). Los
  cambios de código de esta pasada están commiteados y pusheados a `dev` (mergeado a `main` mediante PR) en abi-linux, core, drivers, fs, gfx, net, services y tests.
