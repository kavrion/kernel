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
(el dispatcher Linux, 62 archivos, vive ahora en `repos/abi-linux/src/dispatch`,
junto a `src/seccomp/` y `src/signal_frame.rs`, y se activa en el crate
`abi-linux` con la feature `kernel-adapter`, default del crate).
`dispatch_current` hace match directo por el `AbiId` cacheado en
`CURRENT_ABI` (`kernel_services::process::current_abi_id`,
`publish_current_abi` en `process/table.rs`), sin trait object;
`dispatch_for` conserva el registro estático para API/tests. `init.rs` instala
`crate::abi::dispatch_current`, registra
`set_result_encoder(crate::abi::encode_result)` —que traduce a `-errno` solo
para `AbiId::LINUX` con feature `abi-linux`— y, en el bloque compat, llama a
`abi_linux::dispatch::install_kernel_hooks()` (result encoder, política seccomp,
`waitid`/`wait4`, signal-wait, signalfd, inotify y signal-frame) y
`set_proc_ostype(abi_linux::identity::SYSNAME)`. El dispatcher nativo KNA-1
implementa `VERSION` (copia validada de `KnaVersion` con
`kernel_services::user_mem::write_user`), `TASK_SELF`, `YIELD` y `EXIT`; el
resto devuelve `KvError::NotSupported`.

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
Hyprland/Quickshell opcional). `kernel-user` usa `abi-linux` con
`default-features = false` (solo contrato, sin `kernel-services`).

**Estado:** F0-F6 y las oleadas de red/arranque/integración cerradas; el live
Kavrion real (KBI UEFI, initramfs live, ISO9660 + SquashFS + loop + overlay,
systemd-boot sin `quiet`) está validado en libvirt (`live`, `auto`, `installed`)
con la ISO reproducible `out/kavrion-live-final69/` y `out/kavrion-live-final70/`
(mismo SHA-256). El kernel por defecto ya no enlaza `abi-linux`; el perfil
compat lo activa por feature. La documentación histórica de subsistemas (fases
F1-F6, smokes, límites) sigue en [`docs/`](docs/README.md). Pendientes
principales: release firmado de producción, hardware físico UEFI (Secure
Boot/TPM 2.0 reales), scheduler SMP por CPU con runqueues, aislamiento DMA
estricto, userland/servicios KNA-1 completos (VM/IPC/FS por handles, shell
ring3) y portabilidad ARM/microkernel. Deuda restante honesta del refactor:
`/proc`, `/sys`, cgroup2 y sus backends en `kernel-fs`/servicios; netlink y
`net/netlink_socket`; DRM/input/console termios e ioctls UAPI; structs
POSIX/Linux compartidos (`Termios`, `WinSize`, `Timeval`, `Itimerval`,
`Itimerspec`, `Rlimit`) en `kavrion-abi`; codecs wire 9P2002.L/netlink
(`wire_error`, `linux_errno`); y loader ELF/auxv/platform Linux en servicios.
Ya no viven aquí la codificación numérica antigua de errores, seccomp, señales
Linux, inotify Linux, `waitid`/`wait4` Linux, `ostype` fijo, `int 0x80` con
consola Linux ni el antiguo adaptador de tests de `abi-linux`. Ver
[`docs/11-deuda-y-limites.md`](docs/11-deuda-y-limites.md).

**Validación del corte (2026-12-29, local, sin CI remota ni commits):**
`cargo test --workspace --offline --no-fail-fast -- --test-threads=1` =
2891 passed, 0 failed, 1 ignored (`kernel` 4 por defecto y 4 con
`--features abi-linux`; `kernel-services` 779; `abi-linux` 404 con
`kernel-adapter` y 49 standalone; `kavrion-abi` 22; `abi-native` 2;
`kernel-core` 225 + 5 de arquitectura; `kernel-fs` 406; `kernel-net` 221;
`kernel-drivers` 397; `kernel-user` 23; `kernel-tools` 6). `cargo fmt --check`,
clippy host/bare-metal/UEFI (`--features uefi,abi-linux --bin kernel-uefi`) OK;
`repos/packaging/tests/run.sh` OK (`kernel-packaging: ok`);
`mkxiso/tests/test.sh` no se re-ejecutó tras la última oleada y su última
ejecución dio 785 passed, 1 failed (caso 629 preexistente), 0 skipped. No se
ejecutaron smokes QEMU/libvirt/E2E, builds de ISO, `cargo xtask uefi` ni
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
| [11 — Deuda y límites](docs/11-deuda-y-limites.md) | Limitaciones actuales del kernel y deuda transitoria. |
| [12 — Licencia y referencias](docs/12-licencia-y-referencias.md) | Enlaces de documentación y licencia. |
| [docs/README.md](docs/README.md) | Índice maestro de la documentación. |
| [docs/tecnica.md](docs/tecnica.md) | Índice técnico por dominio. |
| [docs/estructura.md](docs/estructura.md) | Árbol de `src/`, responsabilidades y reglas del repo. |

Las páginas de detalle describen el comportamiento implementado en los módulos
de servicio; tras el split, el código físico de esos módulos vive en
`repos/services/src/` (reexportado por `kernel`) y el dispatcher Linux en
`repos/abi-linux/src/dispatch/`.

Licencia: GPL-3.0-or-later o comercial Kavrion - X - Xscriptor; véanse `LICENSE`, `LICENSE-GPL-3.0` y `COMMERCIAL.md`.
