# kernel

Composition root delgado del kernel Kavrion/X. Su código propio son
`src/lib.rs` (reexporta los módulos de `kernel-services`), `src/init.rs`
(secuencia de arranque e idle, sin statics duplicados: usa
`kernel_services::init` para allocator de frames, initramfs/kernel image y
espacios de direcciones), `src/abi.rs` (registro estático de personalidades y
enrutado por `AbiId`), `src/native.rs` (init nativo KNA-1), `src/panic.rs` y el
stub UEFI `src/bin/uefi.rs`. Los servicios neutrales viven en `repos/services`
(`kernel-services`): procesos, fd, VFS, consola, red, DRM, input,
almacenamiento y drivers integrados; el contrato neutral es `kavrion-abi`
(`repos/abi`) y la personalidad nativa `abi-native` (`repos/abi-native`). El
nombre del package sigue siendo `kernel` en `repos/kernel`. El detalle está en
[docs/03-arquitectura.md](docs/03-arquitectura.md) y
[docs/estructura.md](docs/estructura.md).

**Composición ABI y features (2026-12-29):** `default = ["abi-native"]`,
`abi-native = []`, `abi-linux = ["dep:abi-linux"]`,
`uefi = ["dep:uefi", "dep:free-list-alloc"]`. `src/abi.rs` registra
`NATIVE_PERSONALITY` siempre y `LINUX_PERSONALITY` solo con
`#[cfg(feature = "abi-linux")]`, apuntando a `abi_linux::dispatch::dispatch`
(el dispatcher Linux, más de 130 archivos `.rs`, vive ahora en
`repos/abi-linux/src/dispatch`, junto a `src/seccomp/`, `src/signal_frame.rs`,
`src/security_uapi/`, `src/linux_views/` y `src/user_runtime/`, y se activa en
el crate `abi-linux` con la feature `kernel-adapter`, default del crate).
`dispatch_current` hace match directo por el `AbiId` cacheado en
`CURRENT_ABI` (`kernel_services::process::current_abi_id`,
`publish_current_abi` en `process/table.rs`), sin trait object;
`dispatch_for` conserva el registro estático para API/tests. `init.rs` instala
`crate::abi::dispatch_current`, registra
`set_result_encoder(crate::abi::encode_result)` —que traduce a `-errno` solo
para `AbiId::LINUX` con feature `abi-linux`— y, en el bloque compat, llama a
`abi_linux::linux_entry::install()`,
`abi_linux::dispatch::install_kernel_hooks()` (result encoder, política seccomp,
exec-formato, `security_uapi`, `waitid`/`wait4`, signal-wait, signalfd,
inotify, poll/select, SysV IPC y signal-frame) y
`abi_linux::linux_views::install()` (vistas `/proc`, `/sys`, cgroup2, `/dev`,
`/dev/pts` y `/dev/kmsg`); en nativo instala `SyscallEntryLayout::NEUTRAL` y
`WriteExecutePolicy::Strict`. El dispatcher nativo KNA-1
implementa `VERSION`, `TASK_SELF`, `YIELD`, `EXIT`, `CONSOLE_WRITE`, `TIME_*`,
handles (`HANDLE_CLOSE/DUP/INFO`), canales (`CHANNEL_*`), `EVENT_WAIT`, VM
(`VM_CREATE/MAP/UNMAP/PROTECT` con W^X estricto y mappings exactos), FS por
handles (`FS_OPEN/READ/WRITE/STAT/READDIR` sobre descriptores internos no
expuestos) y timers (`TIMER_CREATE/SET`, caducidad en `EVENT_WAIT`).
`TASK_SPAWN` sigue reservado con `KvError::NotSupported` porque falta un loader
nativo validado y bootstrap de handles; los punteros de usuario se validan con
`kernel_services::user_mem`.

El build por defecto es **native-only**: `cargo tree -p kernel` no incluye
`abi-linux`. Sin la feature, `init.rs` ejecuta `crate::native::run(console)`,
que muestra `X (Kavrion): KNA-1 native init`, la información KNA 1.0 y una
consola de línea (`help`, `version`, `info`, `echo`) sobre `console_io`; el
default de tareas en `kernel-services` es `AbiId::NATIVE`. El perfil
Arch-compat activa explícitamente la feature `abi-linux` (por ejemplo
`cargo xtask uefi --release`, que compila con `--features uefi,abi-linux`, y la
matriz de release para clippy UEFI): en `init.rs`, el bloque `#[cfg(feature =
"abi-linux")]` inicializa procesos, fija PID 1 a `AbiId::LINUX` y entra en ring
3 con el userland Linux/Arch (systemd 263, NetworkManager, Wayland genérico,
Hyprland/Quickshell opcional). `repos/user` (`kernel-user`) es userland nativo
KNA-1 sobre `kavrion-abi`; el runtime Linux está en `abi_linux::user_runtime`.

**Estado:** F0-F6 y las oleadas de red/arranque/integración cerradas; el live
Kavrion real (KBI UEFI, initramfs live, ISO9660 + SquashFS + loop + overlay,
systemd-boot sin `quiet`) está validado en libvirt (`live`, `auto`, `installed`)
con la ISO reproducible `out/kavrion-live-final69/` y `out/kavrion-live-final70/`
(mismo SHA-256). El kernel por defecto ya no enlaza `abi-linux`; el perfil
compat lo activa por feature. La documentación histórica de subsistemas (fases
F1-F6, smokes, límites) sigue en [`docs/`](docs/README.md). Pendientes
principales: release firmado de producción, hardware físico UEFI (Secure
Boot/TPM 2.0 reales), scheduler SMP por CPU con runqueues, aislamiento DMA
estricto, userland KNA-1 ring 3 completo (shell/servicios nativos, spawn de
tareas, transferencia de handles IPC y red asíncrona) y portabilidad
ARM/microkernel. Deuda restante honesta del refactor: `TASK_SPAWN`, transferencia
de handles IPC, VM shared/reserve/guard/parcial y timers con wait-queue
pendientes de servicios nativos; `abi-linux.toml` `signed=false`; tablas
numéricas rtnetlink privadas en `repos/net/src/netlink/route.rs` (API pública
neutral `kernel_net::network` separada); fallbacks mínimos en
`repos/fs/src/sysfs/fallback.rs` y `repos/fs/src/devfs/catalog.rs`; comentarios en
`repos/services/src/fd/mount.rs`; `repos/tests/userland/compositor.rs` con constantes
DRM antiguas (fuera de workspace tests); wrapper
`dynamic::plan_main(&Elf64Header)`/`ElfError` en services usado por
`repos/abi-linux/src/dispatch/mm.rs`; default `AllowUser` en
`repos/core/src/policy.rs` (el kernel
nativo instala `Strict`); reloj/timers KNA con polling/yield; `kavrion-abi`
aún conserva `Timespec`, escalares y `CLOCK_*`. Las vistas Linux (`/proc`,
`/sys`, cgroup2, `/dev`, `/dev/pts`, `/dev/kmsg`), DRM/input, red/netlink,
proceso/exec/señales/file caps, consola/termios, SysV IPC, poll/select y klog
ya viven en `abi-linux`. Ver
[`docs/11-deuda-y-limites.md`](docs/11-deuda-y-limites.md).

**Validación del corte (2026-12-29, local, sin CI remota; cambios ya commiteados y mergeados a `main` y `dev`, árbol de trabajo limpio):**
`cargo test --workspace --offline --no-fail-fast -- --test-threads=1` =
3006 passed, 0 failed, 1 ignored (`kavrion-abi` 33; `abi-native` 3;
`abi-linux` 773 = 50 contrato + 723 adaptador y 50 standalone;
`kernel-core` 230 + 5 de arquitectura; `kernel-services` 705; `kernel-fs` 280;
`kernel-net` 166; `kernel-gfx` 59 unit + 28 integración; `kernel-drivers` 404;
`kernel-user` 22; `kernel-tools` 6; `kernel` 5 por defecto y 5 con
`--features abi-linux`). `cargo fmt --check`, clippy host/bare-metal/UEFI
(`--features uefi,abi-linux --bin kernel-uefi`) OK; `cargo xtask uefi --release
--offline` OK; UEFI native-only `--features uefi` OK;
`repos/packaging/tests/run.sh` OK (`kernel-packaging: ok`);
`mkxiso/tests/test.sh` no se re-ejecutó tras la última oleada y su última
ejecución dio 785 passed, 1 failed (caso 629 preexistente), 0 skipped. No se
ejecutaron smokes QEMU/libvirt/E2E, builds de ISO ni `xpm`/`xpkg`/`xpm-aur`;
no hay VM ni build corriendo.

## Documentación

| Página | Contenido |
|---|---|
| [01 — Propósito y alcance](docs/01-proposito-y-alcance.md) | Qué es el crate, alcance del workspace y enlaces de entrada. |
| [02 — Estado y hitos](docs/02-estado-y-hitos.md) | Estado por fases, log serie y cierre de F1/F2/F2.1/F3. |
| [03 — Arquitectura](docs/03-arquitectura.md) | Módulos propios, composición de servicios, personalidades ABI y features. |
| [04 — Arranque y ABI](docs/04-arranque-y-abi.md) | `kernel_main`, KMA-M0..M3, entrada de syscalls y tabla de syscalls Linux. |
| [05 — VFS, descriptores y terminal](docs/05-vfs-descriptores-y-terminal.md) | Metadatos, cwd, relojes, tmpfs, fds, heap, I/O vectorizado e `ioctl`. |
| [06 — Procesos, scheduler y señales](docs/06-procesos-scheduler-y-senales.md) | Tabla de procesos, scheduler CFS-like, señales, `wait4` y TLS. |
| [07 — Memoria y ejecución](docs/07-memoria-y-ejecucion.md) | `execve`, stack SysV, `brk`, `mmap`, VMAs y page cache. |
| [08 — Drivers y red](docs/08-drivers-y-red.md) | ACPI/DMAR, virtio-blk, NVMe, ext4 RO/RW, 9p RW, virtio-rng, virtio-net/e1000e, pila IPv4 y netlink `ROUTE`/uevents. |
| [09 — Consola y userland](docs/09-consola-y-userland.md) | Consola de framebuffer y fixture busybox. |
| [10 — Build y testing](docs/10-build-y-testing.md) | Comandos de build nativo/compat, KBI y smokes de QEMU. |
| [11 — Deuda y límites](docs/11-deuda-y-limites.md) | Índice + subpáginas: deuda del refactor ABI, limitaciones actuales e histórico F6/login/red. |
| [12 — Licencia y referencias](docs/12-licencia-y-referencias.md) | Enlaces de documentación y licencia. |
| [docs/README.md](docs/README.md) | Índice maestro de la documentación. |
| [docs/tecnica.md](docs/tecnica.md) | Índice técnico por dominio. |
| [docs/estructura.md](docs/estructura.md) | Árbol de `src/`, responsabilidades y reglas del repo. |

Las páginas de detalle describen el comportamiento implementado en los módulos
de servicio; tras el split, el código físico de esos módulos vive en
`repos/services/src/` (reexportado por `kernel`) y el dispatcher Linux en
`repos/abi-linux/src/dispatch/`.

Licencia: GPL-3.0-or-later o comercial Kavrion - X - Xscriptor; véanse `LICENSE`, `LICENSE-GPL-3.0` y `COMMERCIAL.md`.
