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

**Composición ABI y features (2026-12-30):** `default = ["abi-native"]`,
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
con la ISO reproducible `out/kavrion-online-final5/` y `out/kavrion-online-final6/`
(mismo SHA-256). El kernel por defecto ya no enlaza `abi-linux`; el perfil
compat lo activa por feature. La documentación histórica de subsistemas (fases
F1-F6, smokes, límites) sigue en [`docs/`](docs/README.md). Pendientes
principales: KASLR fuerte, release firmado de producción (claves del
propietario), hardware físico UEFI (Secure Boot/TPM 2.0 reales), scheduler SMP
por CPU con runqueues, userland KNA-1 ring 3 completo (shell/servicios nativos,
spawn de tareas, transferencia de handles IPC y red asíncrona) y portabilidad
ARM/microkernel. H7/H8/M2 (entropía/AT_RANDOM), IOMMU/DMA estricto, ASLR usuario
y fuzz determinista de parsers están cerrados en 2026-12-30. Deuda restante
honesta tras la extracción/neutralización:
modelo POSIX de proceso en services (`process/{session,tty,fork}.rs`), DAC
chmod/chown en `vfs/permissions.rs`, nombres de opciones tmpfs en
`fd/mount.rs`, rutas/sysfs DRM en services, `ping_group_range` en
`abi-linux/src/dispatch/net/ping_group_range.rs`, comentarios/nombres
`CLONE_NEWUTS` en `process/uts.rs` y
catálogo de nodos Linux solo de test en `vfs/state/test_support.rs` (producción
usa catálogo vacío); `abi-linux.toml` `signed=false`; `TASK_SPAWN` reservado,
transferencia de handles IPC, VM shared/reserve/guard/parcial y timers con
wait-queue pendientes de servicios nativos; reloj/timers KNA con polling/yield;
`kavrion-abi` conserva `Timespec`, escalares y `CLOCK_*`; ARM/aarch64,
microkernel, release firmado y hardware físico siguen fuera de esta pasada.
`repos/core/src/policy.rs` usa `WriteExecutePolicy::Strict` por defecto y
`AllowUser` solo lo instala `abi-linux/src/linux_entry.rs`; la política W+X de
VMA es el hook neutral `process::vma::set_exec_map_policy` instalado por
`abi-linux`. `kernel-net` conserva solo el modelo neutral
(`kernel_net::network`/`netlink::route` sin wire ni `network/convert.rs`); la
traducción rtnetlink/Linux está en
`abi-linux/src/dispatch/net/netlink/route/linux.rs`. Los fallbacks
`fs/src/sysfs/fallback.rs` y `fs/src/devfs/catalog.rs` son neutrales vacíos;
las vistas Linux (`/proc`, `/sys`, cgroup2, `/dev`, `/dev/pts`, `/dev/kmsg`)
viven en `abi-linux/src/linux_views/`. El ELF64 se parsea en
`abi-linux/src/dispatch/process/exec/linux_elf.rs`, el scheduler CFS y
nice/prioridad en `abi-linux/src/dispatch/process/priority.rs` (services solo
tiene niveles/pesos neutrales y `set_priority_weight_hook`), las transiciones
de credenciales en `abi-linux/src/dispatch/cred.rs`, master/auth DRM en
`abi-linux/src/dispatch/io/drm/master.rs`, el keymap de consola en
`services/src/console/keymap.rs` y los fixtures Linux en
`repos/tests/userland/linux/` con `build.sh` gateado (por defecto rc=2). No
quedan `plan_main(&Elf64Header)` ni `image_info_from_elf` en producción
(permanece `dynamic::plan_main_image(&ImageInfo)`). Ver
[`docs/11-deuda-y-limites.md`](docs/11-deuda-y-limites.md).

**Validación del corte (2026-12-29, local, sin CI remota; cambios de código commiteados y pusheados a `dev` (mergeado a `main` mediante PR) en abi-linux, core, drivers, fs, gfx, net, services y tests):**
`cargo test --workspace --offline --no-fail-fast -- --test-threads=1` =
3251 passed, 0 failed, 7 ignored (`kavrion-abi` 37; `abi-native` 3;
`abi-linux` 880 = 60 contrato + 820 adaptador y 60 standalone;
`kernel-core` 252 lib + 29 de arquitectura; `kernel-services` 773;
`kernel-fs` 289; `kernel-net` 169 = 82 unit + 87 integración; `kernel-gfx` 91 =
65 unit + 26 integración; `kernel-drivers` 406; `kernel-user` 22;
`kernel-tools` 6; `kernel` 5 por defecto y 5 con `--features abi-linux`;
`kernel-boot` 3; `kernel-libs` 62; `ext4-ro` 120; `free-list-alloc` 15; `kna`
88 + 1 doctest). `cargo fmt --check`, clippy host (`--workspace --all-targets`)
y clippy bare-metal (default y con `abi-linux`) OK; clippy UEFI
(`--features uefi,abi-linux --bin kernel-uefi`) OK; build release del kernel
para `x86_64-unknown-none` OK y para `x86_64-unknown-uefi` con
`--features uefi,abi-linux` OK; `cargo tree -p kernel` no incluye `abi-linux`
por defecto y sí con `--features abi-linux`; `repos/packaging/tests/run.sh` OK
(`kernel-packaging: ok`); `repos/tests/userland/build.sh` por defecto sale
rc=2 (gate) y con `KAVRION_ABI=linux` compila y empaqueta correctamente. No se
ejecutaron smokes QEMU/libvirt/E2E, `xtask image`/builds de ISO, `mkxiso`,
`xpm`/`xpkg`/`xpm-aur`; no hay VM ni build corriendo.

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
