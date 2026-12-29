# Deuda del refactor ABI

[← Índice](../11-deuda-y-limites.md) · [Siguiente: Limitaciones actuales →](02-limitaciones-actuales.md)

## Deuda del refactor ABI (Fase 2/3 y extracción de semántica Linux residual, 2026-12-29)

- El dispatcher Linux ya no vive en `repos/kernel`: se movió a
  `repos/abi-linux/src/dispatch/` (más de 130 archivos `.rs`, adaptador fino
  sobre `kernel-services`), junto con el motor seccomp
  (`src/seccomp/{mod,abi,engine,tests}.rs`), el codec Linux del frame de señal
  (`src/signal_frame.rs`), `security_uapi/`, las vistas Linux `linux_views/`
  (`proc`, `sysfs`, `cgroup2`, `devfs`, `devpts`, `kmsg`, `uapi`) y el runtime
  Linux `user_runtime/` (feature `user-runtime`). Aloja también toda la uAPI
  Linux extraída de red/netlink (`dispatch/net/`), DRM/input
  (`dispatch/io/{drm,input}`), proceso/exec/rlimit
  (`dispatch/process/{rlimit,exec}`), montajes (`dispatch/fs/{mount,mount_api}`),
  consola/termios (`dispatch/io/console.rs`), poll/select
  (`dispatch/{poll,select}.rs` con límite 1024 y rutas especiales), SysV IPC
  (`dispatch/sysvipc/`) y klog (`linux_views/kmsg.rs`). Se activa con la feature
  `kernel-adapter` del crate `abi-linux` y el `kernel` solo lo enlaza con su
  feature opcional `abi-linux`. El build por defecto es native-only
  (`default = ["abi-native"]`; `cargo tree -p kernel` no incluye `abi-linux`);
  sin la feature, `src/native.rs` ejecuta el init nativo KNA-1 de línea y el
  default de tareas en `kernel-services` es `AbiId::NATIVE`. El perfil
  Arch-compat (systemd/Hyprland/xpm) activa `--features abi-linux`, llama a
  `abi_linux::linux_entry::install()`,
  `abi_linux::dispatch::install_kernel_hooks()`,
  `abi_linux::linux_views::install()` y fija PID 1 a `AbiId::LINUX`; en nativo
  se instalan `SyscallEntryLayout::NEUTRAL` y `WriteExecutePolicy::Strict`.
- `kernel-services` (`repos/services`, 705 tests) contiene los servicios
  neutrales extraídos de `repos/kernel/src`, con APIs/hooks neutrales de red
  (`kernel_net::network`, `SocketOption*`, `AuxData`/`SocketRights`,
  `ShutdownHow`, `MessageSocket`/`NetlinkOption`), DRM/input
  (`InputDeviceOps`/`InputEventCodec`/`DrmIoctlHook`/`DrmEventCodec`), proceso/
  exec/señales/file caps (`Resource`/`ResourceLimit`, `WaitSelector`/
  `WaitOptions`/`Wait4Options`/`ProcessExitStatus`, `SignalOrigin`,
  `ImageFormat`/`AuxvProfile`/`ScriptInvocationHook`, `ExecPolicyHook`/
  `FilePrivilegeReader`), terminal (`TerminalConfig`/`ControlChar(s)`/
  `WindowSize`/`FlushQueue`), poll/select (`Readiness`/`Interest`/`EpollOp`),
  SysV IPC solo tipos/hooks y klog ring (`LogRecord`), más `process::result`,
  `process::policy`, señales, `waitid`/`wait4`, signalfd/inotify, timerfd, cache
  lock-free `CURRENT_ABI` y feature `test-support`; `kernel` reexporta sus
  módulos y conserva solo `lib.rs`, `init.rs`, `abi.rs`, `native.rs`,
  `panic.rs` y `bin/uefi.rs`. Los servicios no dependen de
  `abi-linux`/`abi-native`/`kernel` (fijado por
  `repos/core/tests/architecture.rs`, 5 tests, que incluye `kernel-services`
  entre los 7 servicios y verifica que la dep `abi-linux` de `kernel` sea
  opcional y que `default` contenga `abi-native` sin `abi-linux`).
- `repos/user` (`kernel-user`, 22 tests) es ahora userland nativo KNA-1 mínimo
  sobre `kavrion-abi` (sin `abi-linux` ni `kernel-services`), con wrappers KNA
  y esqueletos `sh.rs`/`compositor.rs`; el runtime Linux se movió a
  `abi_linux::user_runtime` (feature `user-runtime`).
- El repo `repos/abi-linux` incluye el manifiesto `abi-linux.toml` (schema 1,
  `default=false`, `kernel-adapter`, `user-runtime`, runtime
  arch/systemd/hyprland/xpm, `contract_tests=50`, `adapter_tests=723`,
  `signed=false`) y el `PKGBUILD` de `kavrion-abi-linux` (provides
  `abi-linux`, depends `kavrion-kernel`, instala
  `/usr/lib/kavrion/abis/abi-linux/manifest.toml`); la firma del adaptador y la
  activación modular completa por perfiles quedan pendientes.
- `kernel-core` (`repos/core`, 230 tests + 5 de arquitectura) tiene
  `WriteExecutePolicy::{Strict,AllowUser}` con hooks
  `set_write_execute_policy`/`write_execute_allowed`/`check_write_execute`
  (default de librería `AllowUser` por compatibilidad de tests de servicios; el
  kernel nativo instala `Strict`), `SyscallEntryLayout`/`RegisterSlot`/
  `NEUTRAL_FMASK`/`set_entry_layout` y `int 0x80` neutral con
  `set_int80_hook`/`clear_int80_hook`; `repos/abi-linux/src/linux_entry.rs` instala
  `LINUX_FMASK=0x257fd5`, `LINUX_ENTRY_LAYOUT`, hook int80 y `AllowUser`.
- **Deuda restante honesta:** `TASK_SPAWN`, transferencia de handles IPC, VM
  shared/reserve/guard/parcial y timers con wait-queue pendientes de servicios
  nativos; `abi-linux.toml` `signed=false` (sin clave del propietario en el
  workspace); tablas numéricas rtnetlink privadas en
  `repos/net/src/netlink/route.rs` (API pública neutral `kernel_net::network`
  separada y `network/convert.rs` traduce); `repos/fs/src/sysfs/fallback.rs` y
  `repos/fs/src/devfs/catalog.rs` conservan catálogo mínimo neutral para tests nativos
  (mientras las vistas Linux y sus 130+ tests están en `abi-linux`);
  `repos/services/src/fd/mount.rs`/comentarios residuales;   `repos/tests/userland/
  compositor.rs` usa constantes DRM antiguas (fuera de workspace tests); el
  wrapper `dynamic::plan_main(&Elf64Header)`/`ElfError` en services lo usa
  `repos/abi-linux/src/dispatch/mm.rs`; reloj/timers KNA con polling/yield; `kavrion-abi`
  aún conserva `Timespec`, escalares y `CLOCK_*`. Los servidores KNA-1 nativos
  completos, el userland ring3 nativo y ARM/microkernel son el siguiente gran
  bloque; el init nativo actual es una consola de línea en contexto kernel.
- Validación de este corte: workspace 3006 passed, 0 failed y 1 ignored
  (`kavrion-abi` 33; `abi-native` 3; `abi-linux` 773 = 50 contrato + 723
  adaptador y 50 standalone; `kernel-core` 230 + 5 de arquitectura;
  `kernel-services` 705; `kernel-fs` 280; `kernel-net` 166; `kernel-gfx` 59 unit
  + 28 integración; `kernel-drivers` 404; `kernel-user` 22; `kernel-tools` 6;
  `kernel` 5 por defecto y 5 con `abi-linux`).
  `cargo fmt --check`, clippy host/bare-metal/UEFI (`--features uefi,abi-linux
  --bin kernel-uefi`) OK; `cargo xtask uefi --release --offline` OK; UEFI
  native-only `--features uefi` OK; `repos/packaging/tests/run.sh` OK
  (`kernel-packaging: ok`); `mkxiso/tests/test.sh` no se re-ejecutó tras la
  última oleada (última ejecución: 785 passed, 1 failed por caso 629
  preexistente, 0 skipped). No se ejecutaron smokes QEMU/libvirt/E2E, builds de
  ISO ni `xpm`/`xpkg`/`xpm-aur`; no hay VM ni build corriendo.
