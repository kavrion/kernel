# kernel — documentación

`docs/` reúne la documentación de `kernel`, el composition root del kernel
Kavrion. Tras el refactor ABI y la limpieza de deuda (2026-12-29), el crate
`kernel` es delgado: sus archivos propios son `src/lib.rs`, `src/abi.rs`,
`src/init.rs`, `src/native.rs`, `src/panic.rs` y `src/bin/uefi.rs`; los
servicios neutrales viven en `repos/services` (`kernel-services`), el contrato
neutral en `repos/abi` (`kavrion-abi`), la personalidad nativa en
`repos/abi-native` (`abi-native`) y la personalidad Linux con su dispatcher,
motor seccomp y codec de frame de señal en `repos/abi-linux` (`abi-linux`,
`src/dispatch/` con más de 130 archivos `.rs`, `src/seccomp/`,
`src/signal_frame.rs`, `src/security_uapi/`, `src/linux_views/` y
`src/user_runtime/`). Las
páginas `05`-`12` y `tecnica/*` describen el comportamiento implementado por
esos servicios; sus rutas lógicas `src/...` de servicio corresponden a
`repos/services/src/...` (reexportado por `kernel`) y el dispatcher Linux a
`repos/abi-linux/src/dispatch/`.

## Cómo usar esta carpeta

| Documento | Propósito | Contenido y secciones clave | Cuándo abrirlo |
|---|---|---|---|
| [`../README.md`](../README.md) | Índice del repositorio | Composición, features, estado y build rápido | Primera lectura |
| [`tecnica.md`](tecnica.md) | Índice técnico | Tabla archivo -> contenido, orden de lectura y enlaces a `tecnica/*.md` | Primera parada para localizar el detalle |
| [`tecnica/`](tecnica/) | Detalle por dominio | Arranque/ABI, procesos/scheduler/señales, memoria/page cache, IPC/terminal/red/`/proc`, VFS/fds, virtio, testing y próximos pasos; los dominios extensos (`01`, `02`, `05`, `06` y `07`) tienen índice + subpáginas | Para entender o cambiar un mecanismo concreto |
| [`estructura.md`](estructura.md) | Organización física | Árbol real de `src/` (6 archivos), features, mapa de dónde vive cada dominio, tests y límites | Antes de crear, mover o dividir algo en este repo |
| [`../LICENSE`](../LICENSE) y [`../NOTICE`](../NOTICE) | Licencia y atribución | doble licencia GPL-3.0-or-later/comercial y copyright | Distribución y cabeceras |

## Páginas del repositorio

| Página | Contenido |
|---|---|
| [`01-proposito-y-alcance.md`](01-proposito-y-alcance.md) | Propósito, alcance del workspace y enlaces de entrada. |
| [`02-estado-y-hitos.md`](02-estado-y-hitos.md) | Estado por fases, log serie y cierre de F1/F2/F2.1/F3. |
| [`03-arquitectura.md`](03-arquitectura.md) | Módulos propios, composición de servicios, personalidades y matriz de features. |
| [`04-arranque-y-abi.md`](04-arranque-y-abi.md) | `kernel_main`, KMA-M0..M3, entrada de syscalls, ABI nativa/compat y tabla de syscalls Linux. |
| [`05-vfs-descriptores-y-terminal.md`](05-vfs-descriptores-y-terminal.md) | Metadatos, cwd, relojes, tmpfs, tabla de fds, heap, I/O vectorizado e `ioctl`. |
| [`06-procesos-scheduler-y-senales.md`](06-procesos-scheduler-y-senales.md) | Tabla de procesos, scheduler CFS-like, señales, `wait4` y TLS. |
| [`07-memoria-y-ejecucion.md`](07-memoria-y-ejecucion.md) | `execve`, stack SysV, `brk`, `mmap`, VMAs y page cache. |
| [`08-drivers-y-red.md`](08-drivers-y-red.md) | ACPI/DMAR, virtio-blk, NVMe, ext4 RO/RW, 9p RW, virtio-rng, virtio-net/e1000e, pila IPv4 y netlink `ROUTE`/uevents. |
| [`09-consola-y-userland.md`](09-consola-y-userland.md) | Consola de framebuffer y fixture busybox. |
| [`10-build-y-testing.md`](10-build-y-testing.md) | Comandos de build nativo/compat, KBI y smokes de QEMU; validación 2026-12-29. |
| [`11-deuda-y-limites.md`](11-deuda-y-limites.md) | Índice + subpáginas: deuda del refactor ABI, limitaciones actuales e histórico F6/login/red. |
| [`12-licencia-y-referencias.md`](12-licencia-y-referencias.md) | Enlaces de documentación y licencia. |

## Actualización 2026-12-30

El bloque A–E quedó cerrado: `mmio_mapper` vive en `repos/core/src/mmio_mapper.rs`
(hook de frames instalado por services), H7/H8/M2/IOMMU estricto/ASLR usuario/
fuzz determinista están aplicados (KASLR fuerte y firma con claves del
propietario pendientes), y la ISO vigente es
`out/kavrion-online-final5/kavrion-2026.12.20-x86_64.iso` (SHA-256
`d25cac3d...`, reproducible en `final6`), validada en libvirt
`live`/`auto`/`installed`; el workspace suma 3251 tests (0 failed, 7 ignored).

## Estado verificado

- **Refactor ABI Fase 2/3, extracción/neutralización de semántica Linux residual
  y KNA-1 (2026-12-29):** `repos/abi` (`kavrion-abi`, 37 tests) es el contrato
  neutral KNA-1 con `Timespec`, escalares, `CLOCK_*`, `PeerCredentials`,
  `FileKind`/`FileMetadata`/`FsDirEntry`, `seek`, flags/mount/caps/identidad/
  error/handles (`Handle`/`Rights`/`ObjectKind`/`HandleInfo`)/IPC (`IpcHub`,
  canales, timers, VM, FS handles)/syscall y `VmMapRequest`/`TimerSpec`; todos
  los layouts POSIX/Linux (`Timeval`, `Itimerval`, `Itimerspec`, `Termios`,
  `WinSize`, `Rlimit`, `UtsName`, `SockaddrIn`, `SigEvent`,
  `SignalfdSiginfo`) viven en `repos/abi-linux/src/structs.rs`. `repos/services`
  (`kernel-services`, 773 tests) contiene los servicios neutrales (procesos,
  fd, VFS, consola, red, DRM, input, almacenamiento, drivers, `user_mem`,
  `console_io`, `timer`, `poll_support`, `select`, `sysvipc`, `init`) con APIs
  y hooks neutrales de red (`kernel_net::network` sin wire ni `convert.rs`,
  `SocketOption*`, `AuxData`/`SocketRights`, `ShutdownHow`, `MessageSocket`/
  `NetlinkOption`), input/DRM (`InputDeviceOps`/`InputEventCodec`/
  `DrmIoctlHook`/`DrmEventCodec`, hooks de lifecycle/VT y números de nodo
  configurables), RLIMIT/wait/señales/exec neutrales (`Resource`/
  `ResourceLimit`, `WaitSelector`/`WaitOptions`/`Wait4Options`/
  `ProcessExitStatus` sin máscaras POSIX, `SignalOrigin`, `MaskOperation`,
  hooks `ImageFormat`/`AuxvProfile`/`ScriptInvocationHook`, `ExecPolicyHook`/
  `FilePrivilegeReader`), scheduler neutral (`DEFAULT_WEIGHT`, `PRIORITY_LEVELS`,
  `DEFAULT_PRIORITY_LEVEL`, `weight_for_priority`, `set_priority_weight_hook`),
  hook W+X de VMA (`process::vma::set_exec_map_policy`), fachada neutral
  `kernel_core::arch` (`TaskFrame`, `USER_BASE`, `USER_LIMIT`), umask neutral 0
  (`set_default_umask`), hooks de VFS (`set_root_layout_hook`,
  `set_virtual_mount_hook`, `set_unmount_hook`, `set_mount_authorization_hook`,
  `set_mknod_authorization_hook`, `set_capability_gate_hook`,
  `set_socket_node_mode_hook`), FD neutral (`SealSet`/`SealCodec`,
  `EventfdFlags`, `NamespaceKind`, `fd_block_device`, `PendingPeerAddress`/
  `PendingAddressWriter`/`set_pending_address_writer`, `Inode::is_terminal()`),
  terminal neutral (`TerminalConfig`/`ControlChar(s)`/`WindowSize`/`FlushQueue`,
  keymap en `console/keymap.rs`), poll/select (`Readiness`/`Interest`/
  `EpollOp`), SysV IPC solo tipos/hooks y klog ring (`LogRecord`); hooks ABI
  neutrales (`process::result`, `process::policy`, señales, `waitid`/`wait4`,
  signalfd/inotify, timerfd, `CURRENT_ABI`) y feature `test-support`, sin
  depender de capas ABI. `repos/abi-native` (`abi-native`, 3 tests) es la
  personalidad nativa default; `repos/abi-linux` (`abi-linux`, 880 tests = 60 contrato + 820 adaptador, 60 standalone) contiene el contrato Linux opcional,
  `src/dispatch/` (más de 130 archivos: red/netlink/rtnetlink, DRM/input,
  proceso/exec/rlimit/priority/cred, montajes, consola, poll/select, SysV IPC,
  klog), `src/seccomp/`, `src/signal_frame.rs`, `src/security_uapi/`,
  `src/linux_views/` (`proc`, `sysfs`, `cgroup2`, `devfs`, `devpts`, `kmsg`,
  `uapi`) y `src/user_runtime/` (`user-runtime`). `install_kernel_hooks()`
  registra result encoder, política seccomp, exec-formato, `security_uapi`,
  `waitid`/`wait4`, signal-wait, signalfd, inotify, poll/select, SysV IPC,
  signal-frame, hooks de red (direcciones pendientes), `io::install_device_policy()`
  y hooks de montaje/exec (layout Linux, virtuales, umask 0o022, VFS/socket,
  CFS/nice, file caps); `linux_views::install()` instala las vistas; `src/init.rs`
  los llama en el bloque compat, y `abi_linux::linux_entry::install()` instala
  layout Linux/`LINUX_FMASK=0x257fd5`/hook int80/`AllowUser` (en nativo se
  instalan `SyscallEntryLayout::NEUTRAL` y `WriteExecutePolicy::Strict`).
  `repos/kernel/src/abi.rs` registra `NATIVE_PERSONALITY` siempre y
  `LINUX_PERSONALITY` solo con `#[cfg(feature = "abi-linux")]`
  (`abi_linux::dispatch::dispatch`); `dispatch_current` hace match directo por
  `AbiId::NATIVE`/`LINUX` usando la cache lock-free `CURRENT_ABI`, mientras
  `dispatch_for` conserva el registro estático. El dispatcher nativo KNA-1
  implementa `VERSION`, `EXIT`, `YIELD`, `TASK_SELF`, `CONSOLE_WRITE`,
  `TIME_MONOTONIC`/`TIME_REALTIME`, `HANDLE_CLOSE/DUP/INFO`,
  `CHANNEL_CREATE/SEND/RECV`, `EVENT_WAIT`, `VM_CREATE/MAP/UNMAP/PROTECT`,
  `FS_OPEN/READ/WRITE/STAT/READDIR` y `TIMER_CREATE/SET`; solo `TASK_SPAWN`
  queda reservado con `KvError::NotSupported`. Límites: tabla global 32
  handles/4 canales/8 timers/16 mappings; canales sin transferencia de handles
  (flags HANDLES/CLOSE -> `NotSupported`); VM anónimo privado con W^X estricto/
  FIXED/LAZY, sin SHARED/RESERVE/GUARD ni unmap/protect parciales; FS solo
  ficheros regulares/directorios, buffers 64 KiB, path 4096; `EVENT_WAIT` con
  timer/deadline y polling con `yield_current` (sin cola de espera nativa aún).
  El build por defecto es native-only (`default = ["abi-native"]`; `cargo tree
  -p kernel` no incluye `abi-linux`) y sin la feature `init.rs` ejecuta
  `src/native.rs` (`X (Kavrion): KNA-1 native init`, info KNA 1.0, consola de
  línea `help/version/info/echo` sobre `console_io` en contexto kernel). El
  perfil Arch-compat activa la feature `abi-linux` (`cargo xtask uefi` compila
  con `--features uefi,abi-linux`), inicializa procesos y fija PID 1 a
  `AbiId::LINUX`; el default de tareas en `kernel-services` es `AbiId::NATIVE`.
  `repos/user` (`kernel-user`, 22 tests) es userland nativo KNA-1 sobre
  `kavrion-abi`; el runtime Linux está en `abi_linux::user_runtime`.
  `repos/abi-linux` incluye manifiesto `abi-linux.toml` (`contract_tests=60`,
  `adapter_tests=820`, `signed=false`) y `PKGBUILD` de `kavrion-abi-linux`.
  `repos/core` (`kernel-core`, 252 tests lib + 29 de arquitectura) tiene
  `WriteExecutePolicy::{Strict,AllowUser}` con hooks (default de librería
  `Strict`; `AllowUser` solo lo instala `abi-linux/src/linux_entry.rs`),
  `SyscallEntryLayout`/`RegisterSlot`/`NEUTRAL_FMASK`/`set_entry_layout` y
  `int 0x80` neutral con `set_int80_hook`/`clear_int80_hook` (fallback
  `KernelError::NotSupported.as_status()`). `repos/core/tests/architecture.rs`
  (29 tests) fija grafo, features y aislamiento ABI, escanea también
  `kernel-services`, elimina comentarios/`#[cfg(test)]`/tests y valida imports
  reales más los restos extraídos. Validación del corte: workspace 3251 passed,
  0 failed, 7 ignored; `kernel` 5 tests por defecto y 5 con `abi-linux`;
  `kernel-boot` 3; `kernel-libs` 62; `ext4-ro` 120; `free-list-alloc` 15;
  `kna` 88 + 1 doctest; `cargo fmt --check`, clippy host
  (`--workspace --all-targets`), clippy bare-metal default/`abi-linux` y clippy
  UEFI (`--features uefi,abi-linux --bin kernel-uefi`) OK; builds release del
  kernel para `x86_64-unknown-none` y para `x86_64-unknown-uefi` con
  `--features uefi,abi-linux` OK; `cargo tree -p kernel` sin `abi-linux` por
  defecto y con `--features abi-linux` lo incluye; `repos/packaging/tests/run.sh`
  OK (`kernel-packaging: ok`); `repos/tests/userland/build.sh` por defecto sale
  rc=2 (gate) y con `KAVRION_ABI=linux` compila y empaqueta OK; no se
  ejecutaron smokes QEMU/libvirt/E2E, `xtask image`/builds de ISO, `mkxiso`,
  `xpm`/`xpkg`/`xpm-aur` y no hay VM ni build corriendo. Hay cambios de código commiteados y pusheados a `dev` (mergeado a `main` mediante PR) en abi-linux, core, drivers, fs, gfx,
  net, services y tests. Deuda restante honesta: modelo POSIX de proceso en
  services (`process/{session,tty,fork}.rs`), DAC chmod/chown en
  `vfs/permissions.rs`, nombres de opciones tmpfs en `fd/mount.rs`,
  rutas/sysfs DRM, `ping_group_range` en `abi-linux`, comentarios
  `CLONE_NEWUTS`, catálogo de nodos Linux solo de test en
  `vfs/state/test_support.rs` (producción vacía), `abi-linux.toml`
  `signed=false`, `TASK_SPAWN`/transferencia de handles IPC/VM
  shared/reserve/guard/parcial/timers con wait-queue pendientes de servicios
  nativos, reloj/timers KNA con polling/yield, `kavrion-abi` con `Timespec`,
  escalares y `CLOCK_*`, ARM/aarch64/microkernel y release firmado/hardware
  físico. Los servidores/servicios KNA-1 nativos completos, el userland ring3
  nativo y la revalidación E2E quedan pendientes.
- **F0 completo**: stub UEFI PE, `BootInfo`, GDT/TSS/IDT, excepciones, page
  tables propias, frame allocator, ACPI, LAPIC/timer y entrada nativa
  `syscall`/`iretq`; `int 0x80` sigue como puente. El initramfs puede venir
  embebido en el KBI (sección `.kavrion` del PE) o del fichero
  `EFI\BOOT\initramfs.cpio`; el arranque KBI está verificado en QEMU/OVMF.
- **F1-F4**: F1 (initramfs, ELF64, ring 3, procesos, scheduler fair, señales,
  VFS/tmpfs/devtmpfs, fds, pipes, `wait4`, futex, TLS/FPU, virtio-blk/rng), F2
  (región alta 4 GiB, VMAs/mmap, page cache, CpioFs, loader dinámico, bash,
  `/proc`, PTY, pthreads), F2.1 (page cache compartida con pins por PTE,
  stop/reanudación, job control PTY) y F3 (ext4 RO/RW, overlay, 9p,
  particiones, `xpm` local/HTTP) cerrados; F4.0-F4.3 (consola GOP, DRM/KMS,
  input evdev y compositor software) cerrados; F4.4 Mesa diferido.
- **F5/F6 y red**: NVMe, xHCI, e1000e, IOMMU/VT-d, AML/poweroff, KMA-M0..M3,
  TPM 2.0 CRB, Secure Boot/TPM en QEMU, systemd 263 hasta multi-user, sandbox
  (namespaces de montaje/UTS, `open_tree`/`mount_setattr`, seccomp, file
  caps), cgroup2/inotify/netlink `ROUTE`, `lo`/`eth0` en sysfs/uevent con
  `IFINDEX`, `resource_slot_for` en `poll`/`epoll` de hilos, `SCM_RIGHTS`
  compartido, `FIONREAD` de inotify, `listen`/`rename` de sockets Unix y
  `dbus-broker` de usuario corregido; NetworkManager/DHCP/HTTP/TCP validados
  en VM. El live Kavrion real (KBI, initramfs live, ISO9660 + SquashFS + loop
  + overlay, systemd-boot sin `quiet`) está validado en libvirt (`live`,
  `auto`, `installed`) con la ISO reproducible `final5`/`final6`.
- **Histórico**: los conteos y detalles de cortes anteriores (F1-F6, smokes
  QEMU, validaciones 2026-12-17/20/25) siguen en las páginas `02`,
  `10` y `tecnica/`; la foto operativa vigente está en `HANDOFF.md`.

## Mapa por tarea

| Necesito... | Documento y sección | Código | Verificación |
|---|---|---|---|
| Seguir el arranque UEFI, initramfs/KBI y entrada a ring 3 | [`tecnica/01-arranque-y-abi.md`](tecnica/01-arranque-y-abi.md); [`estructura.md`](estructura.md) §2 | [`src/bin/uefi.rs`](../src/bin/uefi.rs), [`src/init.rs`](../src/init.rs), [`kernel_core`](../../core/src/user_space.rs), servicios en [`repos/services/src`](../../services/src/) | `boot-smoke.sh esp`, `build-kbi.sh` + `boot-smoke.sh`, `interactive-smoke.py esp` |
| Cargar/ejecutar KMA-M0..M3 o depurar `kernel: kma` | [`tecnica/01-arranque-y-abi.md`](tecnica/01-arranque-y-abi.md); [`core/docs/tecnica/06-kma-m3.md`](../../core/docs/tecnica/06-kma-m3.md) | [`repos/services/src/kma.rs`](../../services/src/kma.rs), [`repos/core/src/kma/`](../../core/src/kma/mod.rs), [`repos/libs/kma`](../../libs/kma) | `cargo test -p kernel-core`; `kma-smoke.py esp`; `KMA=1` en la matriz |
| Trabajar en ACPI/DMAR/VT-d | [`tecnica/01-arranque-y-abi.md`](tecnica/01-arranque-y-abi.md); [`repos/drivers/docs/README.md`](../../drivers/docs/README.md) | [`repos/services/src/acpi.rs`](../../services/src/acpi.rs), [`repos/services/src/iommu.rs`](../../services/src/iommu.rs); parser en `repos/drivers/src/acpi.rs` | `cargo test -p kernel-drivers`; `iommu-smoke.py esp` |
| Ver/cambiar consola de framebuffer | [`09-consola-y-userland.md`](09-consola-y-userland.md) | [`repos/services/src/gfx/fbcon.rs`](../../services/src/gfx/fbcon.rs), [`repos/services/src/console.rs`](../../services/src/console.rs), [`src/init.rs`](../src/init.rs) | `cargo test -p kernel-services`, `fbcon-smoke.py esp`, `cargo xtask screenshot` |
| Añadir/cambiar una syscall Linux | [`04-arranque-y-abi.md`](04-arranque-y-abi.md) §Entrada y cobertura; [`estructura.md`](estructura.md) §3 | [`repos/abi-linux/src/dispatch/`](../../abi-linux/src/dispatch/) (más de 130 archivos `.rs`), contrato en [`repos/abi-linux/src/syscall.rs`](../../abi-linux/src/syscall.rs), motor en [`repos/abi-linux/src/seccomp/`](../../abi-linux/src/seccomp/), vistas en `linux_views/` y hooks/helpers en `kernel-services` (`user_mem`, `timer`, `poll_support`, `select`, `sysvipc`...) | `cargo test -p abi-linux` (880/50), `cargo test -p kernel-services`, smoke del dominio |
| Añadir una syscall o personalidad KNA-1 | [`04-arranque-y-abi.md`](04-arranque-y-abi.md) §ABI neutral y personalidades | [`src/abi.rs`](../src/abi.rs), [`repos/abi/src/syscall.rs`](../../abi/src/syscall.rs), [`repos/abi-native`](../../abi-native/docs/README.md) | `cargo test -p kernel`, `cargo test -p kavrion-abi`, `cargo test -p abi-native` |
| Depurar el init nativo KNA-1 (build sin `abi-linux`) | [`04-arranque-y-abi.md`](04-arranque-y-abi.md) §Flujo de arranque; [`03-arquitectura.md`](03-arquitectura.md) | [`src/native.rs`](../src/native.rs), [`repos/services/src/console_io.rs`](../../services/src/console_io.rs) | `cargo build -p kernel --target x86_64-unknown-none --release` (native-only), `cargo test -p kernel` |
| Entender procesos, `fork`, `clone`, `execve`, `wait4`, señales | [`tecnica/02-procesos-scheduler-senales.md`](tecnica/02-procesos-scheduler-senales.md) | [`repos/services/src/process/`](../../services/src/process/), [`repos/services/src/exec/`](../../services/src/exec/) | `ash-smoke.py esp`, `pthread-smoke.py esp`, `dyn-smoke.py esp`, `bash-smoke.py esp`, `job-smoke.py esp`; `cargo test -p kernel-services` |
| Trabajar en `mmap`, VMAs, page cache o pins | [`tecnica/03-memoria-y-page-cache.md`](tecnica/03-memoria-y-page-cache.md) | [`repos/services/src/process/mm.rs`](../../services/src/process/mm.rs), [`repos/services/src/process/vma.rs`](../../services/src/process/vma.rs), [`repos/services/src/page_cache.rs`](../../services/src/page_cache.rs), [`repos/services/src/user.rs`](../../services/src/user.rs) | `high-smoke.py esp`, `filemap-smoke.py esp`; `cargo test -p kernel-services` |
| Tocar VFS, montajes, fds, pipes, FIFOs, `mknod`, `stat` o `getdents` | [`tecnica/05-vfs-y-descriptores.md`](tecnica/05-vfs-y-descriptores.md), [`tecnica/04-ipc-terminal-proc.md`](tecnica/04-ipc-terminal-proc.md); FS real en [`repos/fs`](../../fs/docs/README.md) | [`repos/services/src/vfs/`](../../services/src/vfs/), [`repos/services/src/fd/`](../../services/src/fd/), [`repos/services/src/process/pending/`](../../services/src/process/pending/) | `interactive-smoke.py esp`, `ash-smoke.py esp`, `overlay-smoke.py esp`, `fsmeta-smoke.py esp`, `mknod-smoke.py esp` |
| Implementar/depurar xattrs y `flock` | [`tecnica/05-vfs-y-descriptores.md`](tecnica/05-vfs-y-descriptores.md) | [`repos/abi-linux/src/dispatch/xattr.rs`](../../abi-linux/src/dispatch/xattr.rs), [`repos/abi-linux/src/dispatch/flock.rs`](../../abi-linux/src/dispatch/flock.rs), [`repos/services/src/fd/flock.rs`](../../services/src/fd/flock.rs) | `cargo test -p abi-linux`, `xattrflock-smoke.py esp`, `overlay-smoke.py esp` |
| Trabajar en consola, `termios`, PTY, terminal de control o job control | [`tecnica/01-arranque-y-abi.md`](tecnica/01-arranque-y-abi.md), [`tecnica/04-ipc-terminal-proc.md`](tecnica/04-ipc-terminal-proc.md) | [`repos/services/src/console.rs`](../../services/src/console.rs), [`repos/services/src/console_io.rs`](../../services/src/console_io.rs), [`repos/services/src/pty.rs`](../../services/src/pty.rs), [`repos/services/src/process/tty.rs`](../../services/src/process/tty.rs) | `pty-smoke.py esp`, `ptyjob-smoke.py esp`, `job-smoke.py esp`, `interactive-smoke.py esp` |
| Cambiar `/proc` o sus datos | [`tecnica/04-ipc-terminal-proc.md`](tecnica/04-ipc-terminal-proc.md) | Vistas Linux en [`repos/abi-linux/src/linux_views/proc/`](../../abi-linux/src/linux_views/proc/mod.rs), contenedor neutral en [`repos/fs/src/procfs.rs`](../../fs/src/procfs.rs) y backend en [`repos/services/src/proc_backend.rs`](../../services/src/proc_backend.rs) | `ash-smoke.py esp`; `cargo test -p abi-linux -p kernel-services -p kernel-fs` |
| Cambiar el loader ELF, `PT_INTERP`, auxv, static PIE o ld.so | [`tecnica/03-memoria-y-page-cache.md`](tecnica/03-memoria-y-page-cache.md) | [`repos/services/src/dynamic/`](../../services/src/dynamic/), [`repos/services/src/exec/`](../../services/src/exec/), [`repos/services/src/user/`](../../services/src/user/) | `dyn-smoke.py esp`, `bash-smoke.py esp`, `pty-smoke.py esp`, `pthread-smoke.py esp`; `cargo test -p kernel-services` |
| Instalar paquetes locales con `xpm` o depurar un PIE grande | [`tecnica/03-memoria-y-page-cache.md`](tecnica/03-memoria-y-page-cache.md), [`tecnica/05-vfs-y-descriptores.md`](tecnica/05-vfs-y-descriptores.md) | [`repos/services/src/user.rs`](../../services/src/user.rs), [`repos/services/src/dynamic/`](../../services/src/dynamic/), [`repos/abi-linux/src/dispatch/fs/`](../../abi-linux/src/dispatch/fs/), [`repos/services/src/vfs/`](../../services/src/vfs/) | `xpm-smoke.py esp`, `xpm-net-smoke.py esp`, `persist-smoke.py esp` |
| Tocar virtio-blk/rng/net/9p, e1000e, ext4, particiones u overlay | [`tecnica/06-virtio.md`](tecnica/06-virtio.md) y [`tecnica/05-vfs-y-descriptores.md`](tecnica/05-vfs-y-descriptores.md); docs de [`repos/fs`](../../fs/docs/README.md) y [`repos/drivers`](../../drivers/docs/README.md) | [`repos/services/src/virtio_*.rs`](../../services/src/), [`repos/services/src/e1000e.rs`](../../services/src/e1000e.rs), [`repos/services/src/loop_device.rs`](../../services/src/loop_device.rs); FS en `repos/fs/src/` | `virtio-smoke.py esp`, `net-smoke.py esp`, `tcp-smoke.py esp`, `e1000e-smoke.py esp`, `ext4-smoke.py esp`, `partition-smoke.py esp`, `9p-smoke.py esp`, `overlay-smoke.py esp` |
| Trabajar en la pila de red o sockets | [`tecnica/06-virtio/04-net.md`](tecnica/06-virtio/04-net.md), [`tecnica/04-ipc-terminal-proc.md`](tecnica/04-ipc-terminal-proc.md); docs de [`repos/net`](../../net/docs/README.md) y [`repos/drivers`](../../drivers/docs/README.md) | [`repos/services/src/net.rs`](../../services/src/net.rs), [`repos/services/src/net/`](../../services/src/net/) (API neutral `SocketOption*`/`AuxData`/`SocketRights`/`MessageSocket`), pila en `repos/net/src/{network,stack,stack/tcp}.rs`, uAPI y dispatcher en [`repos/abi-linux/src/dispatch/net/`](../../abi-linux/src/dispatch/net/) | `net-smoke.py esp`, `tcp-smoke.py esp`, `e1000e-smoke.py esp`; `cargo test -p kernel-net` (169), `cargo test -p kernel-services` |
| Cambiar scheduler, preempción o FPU | [`tecnica/02-procesos-scheduler-senales.md`](tecnica/02-procesos-scheduler-senales.md) | [`repos/services/src/sched.rs`](../../services/src/sched.rs), [`repos/services/src/process/sched.rs`](../../services/src/process/sched.rs), [`repos/services/src/process/fpu.rs`](../../services/src/process/fpu.rs) | `preempt-smoke.py esp`, `fpu-smoke.py esp`; `cargo test -p kernel-services` |
| Añadir o depurar tests | [`tecnica/07-testing-y-panic.md`](tecnica/07-testing-y-panic.md); [`repos/tests/qemu/README.md`](../../tests/qemu/README.md) | Tests de host en `kernel-services`/`abi-linux`/`abi`/`kernel`; smokes en `repos/tests` | `cargo test -p kernel`, `-p kernel-services`, `-p abi-linux`, `-p abi`; matriz de QEMU |

## Mapa de módulos

El código propio de `kernel` está en [`estructura.md`](estructura.md) §2. El
detalle de servicios está en [`repos/services/docs/tecnica.md`](../../services/docs/tecnica.md)
y el contrato Linux/dispatcher en [`repos/abi-linux/docs/README.md`](../../abi-linux/docs/README.md).

| Dominio | Dónde vive | Responsabilidad | Límite o nota |
|---|---|---|---|
| Raíz, ABI y arranque | [`src/lib.rs`](../src/lib.rs), [`src/abi.rs`](../src/abi.rs), [`src/init.rs`](../src/init.rs), [`src/native.rs`](../src/native.rs), [`src/panic.rs`](../src/panic.rs), [`src/bin/uefi.rs`](../src/bin/uefi.rs) | Reexports de servicios, registro/enrutado de personalidades, `kernel_main`, init nativo KNA-1, panic y stub UEFI | `abi-linux` opcional por feature; native-only por defecto; `init.rs` usa `kernel_services::init` sin statics duplicados |
| Procesos y ejecución | [`repos/services/src/process/`](../../services/src/process/), `signals.rs`, `sched.rs`, `exec/`, `dynamic/`, `user/`, `user_mem.rs` | Tabla de 2048 slots, scheduler neutral (`DEFAULT_WEIGHT`/`weight_for_priority`/`set_priority_weight_hook`), señales neutrales (`SignalOrigin`, `MaskOperation`) y hooks de frame, `wait4`/`waitid` neutrales (`WaitSelector`/`WaitOptions`/`Wait4Options`/`ProcessExitStatus` sin máscaras POSIX), VMAs/mmap/page cache (hook `set_exec_map_policy` para W+X), política (`no_new_privs`/hooks), result encoder, credenciales neutrales (transiciones en `abi-linux/dispatch/cred.rs`), umask neutral 0, file caps neutrales (`FilePrivilege`/`ExecImage`/`ExecPolicy`, `ExecPolicyHook`/`FilePrivilegeReader`), loader ELF/cpio (`ImageFormat`/`AuxvProfile`/`ScriptInvocationHook`, `plan_main_image`) y copias de usuario | 773 tests de `kernel-services`; seccomp, frame de señal, `security_uapi/`, exec Linux (`linux_elf.rs`), tabla CFS/nice (`dispatch/process/priority.rs`) y dispatcher en `repos/abi-linux/` |
| VFS, descriptores y terminal | [`repos/services/src/vfs/`](../../services/src/vfs/), `fd/`, `page_cache.rs`, `pty.rs`, `console.rs`, `console_io.rs`, `proc_backend/` | VFS global/montajes/namespaces/DAC con hooks, fds 4096, pipes/FIFOs, epoll/poll, eventfd/timerfd/inotify, `flock`, consola (keymap en `console/keymap.rs`) y PTY; wire `getdents` y codecs Linux en `abi-linux` | `fd/ops/` y `vfs/` son los dominios mayores; `console_io` extraído para `abi-linux` y `native.rs` |
| Red y almacenamiento | [`repos/services/src/net.rs`](../../services/src/net.rs), `net/`, `virtio_net.rs`, `e1000e.rs`, `virtio_blk.rs`, `nvme.rs`, `ahci.rs`, `loop_device.rs`, `virtio_9p.rs` | Pila IPv4/sockets UDP/TCP/ICMP/UNIX/netlink neutral, DHCP runtime, NICs virtio/e1000e, block devices virtio/NVMe/AHCI/loop y 9p | Pila neutral en `repos/net` (169 tests); modelo neutral `kernel_net::network` sin wire/`convert.rs` y traducción rtnetlink en `repos/abi-linux/src/dispatch/net/netlink/route/linux.rs` |
| Gráficos, entrada y drivers | [`repos/services/src/drm/`](../../services/src/drm/), `virtio_gpu/`, `input/`, `gfx/`, `acpi.rs`, `iommu.rs`, `smp.rs`, `tpm/`, `pci.rs`, `kma.rs` | DRM/KMS `card0`/`renderD128`, virtio-gpu, evdev/PS2/xHCI, fbcon, ACPI/AML, VT-d, parking SMP, TPM 2.0 CRB, KMA y PCI | `kernel-drivers`/`kernel-fs`/`kernel-net`/`kernel-gfx` aportan los parsers y protocolos puros |
| Dispatcher Linux | [`repos/abi-linux/src/dispatch/`](../../abi-linux/src/dispatch/) (más de 130 archivos `.rs`), `src/seccomp/`, `src/signal_frame.rs`, `src/security_uapi/`, `src/linux_views/` y `src/user_runtime/` | Handlers Linux sobre `kernel-services` (`user_mem`, `console_io`, `timer`/`posix`, `poll_support`, `select`, `sysvipc`, `process::{limits,prctl,priority}`, `init`, result/policy), wrappers `Errno`, completions de sleep/pending, uAPI Linux de red/netlink, DRM/input (master/auth en `dispatch/io/drm/master.rs`), proceso/exec/ELF64, montajes, consola, poll/select, SysV IPC y klog, vistas Linux, file caps y hooks neutrales (`install_kernel_hooks`, `linux_views::install`) | Feature `kernel-adapter` (default del crate); 880 tests (60 contrato + 820 adaptador); `kernel` lo enlaza solo con `--features abi-linux` |

## Contratos ABI y syscalls

La entrada nativa `syscall` retorna por `iretq` con el `InterruptFrame`
canónico de 22 palabras; `int 0x80` es un puente mínimo con
`set_int80_hook`/`clear_int80_hook` (fallback neutral
`KernelError::NotSupported.as_status()`). `init.rs` instala
`crate::abi::dispatch_current`, que enruta por el `AbiId` cacheado en
`CURRENT_ABI` (`AbiId::NATIVE`/`AbiId::LINUX` con match directo):
la personalidad Linux (`abi-linux`, `AbiId::LINUX`) solo existe con la feature
`abi-linux` y conserva el contrato binario Linux (todos los layouts POSIX/Linux
en `repos/abi-linux/src/structs.rs`: `Timeval`, `Rlimit`, `Termios`, `WinSize`,
`Itimerval`, `Itimerspec`, `UtsName`, `SockaddrIn`, `SigEvent`,
`SignalfdSiginfo`, `Stat`, `Statx`, `LinuxDirent`; flags, `errno`, números de
syscall, señales); el contrato neutral KNA-1 (`kavrion-abi`, `repos/abi`)
define errores propios, tipos neutrales (`Timespec`, escalares, `CLOCK_*`,
`PeerCredentials`, metadata FS y `seek`), flags, handles, IPC, VM y la tabla
KNA-1 (`0..=25`, `NEXT=26`), y `abi-native` implementa la personalidad nativa
por defecto. El dispatcher nativo implementa VERSION, EXIT, YIELD, TASK_SELF,
CONSOLE_WRITE, TIME_MONOTONIC/TIME_REALTIME, HANDLE_CLOSE/DUP/INFO,
CHANNEL_CREATE/SEND/RECV, EVENT_WAIT, VM_CREATE/MAP/UNMAP/PROTECT,
FS_OPEN/READ/WRITE/STAT/READDIR y TIMER_CREATE/SET; solo `TASK_SPAWN` queda
reservado con `KvError::NotSupported`.
La tabla de syscalls Linux implementadas y sus límites están en
[`04-arranque-y-abi.md`](04-arranque-y-abi.md) §Syscalls y
[`tecnica/01-arranque-y-abi.md`](tecnica/01-arranque-y-abi.md); si una entrada
discrepa, manda el `match` de `repos/abi-linux/src/dispatch/mod.rs`.
Documentación: [`abi-linux`](../../abi-linux/docs/README.md),
[`kavrion-abi`](../../abi/docs/README.md),
[`abi-native`](../../abi-native/docs/README.md) y
[`kernel-services`](../../services/docs/README.md).

## Tests host y smokes QEMU

Los tests de host viven en cada crate del workspace y no necesitan QEMU:

```bash
source scripts/env.sh

cargo test -p kernel                                  # native-only (5 tests)
cargo test -p kernel --features abi-linux             # compat (5 tests)
cargo test -p kernel-services --lib                   # 773 tests
cargo test -p abi-linux                               # 880 tests (50 + 820)
cargo test -p abi-linux --no-default-features         # 50 tests
cargo test -p kavrion-abi                             # 37 tests
cargo check -p kernel --target x86_64-unknown-none
cargo clippy -p kernel --target x86_64-unknown-none -- -D warnings
cargo clippy -p kernel --target x86_64-unknown-none --features abi-linux -- -D warnings
cargo clippy -p kernel --target x86_64-unknown-uefi --features uefi,abi-linux \
  --bin kernel-uefi -- -D warnings
```

No uses `--all-features` en el workspace: activaría el stub UEFI para el host.
La matriz y los smokes de guest se ejecutan desde la raíz del workspace con una
ESP preparada con `cargo xtask image` ([`repos/tools/docs/README.md`](../../tools/docs/README.md));
los catálogos, requisitos y variables están en
[`repos/tests/qemu/README.md`](../../tests/qemu/README.md). La validación
vigente (2026-12-30) y los resultados históricos están en
[`10-build-y-testing.md`](10-build-y-testing.md) y
[`tecnica/07-testing-y-panic.md`](tecnica/07-testing-y-panic.md).

## Deuda, límites y próximos pasos

- **Refactor ABI:** el dispatcher Linux, seccomp, frame de señal,
  `security_uapi/`, `linux_views/` y el runtime Linux están en
  `repos/abi-linux` y se activan por feature (`kernel` default native-only;
  compat con `--features abi-linux`); `kernel-services` expone hooks/APIs
  neutrales, cache `CURRENT_ABI` y feature `test-support`; `kernel-user` es
  userland nativo KNA-1 sobre `kavrion-abi`. Quedan la firma del adaptador
  (`signed=false`), la activación modular completa por perfiles y el
  userland/servicios KNA-1 completos (spawn, transferencia de handles IPC, VM
  shared/reserve/guard/parcial, timers wait-queue).
- **Deuda restante:** `TASK_SPAWN`/transferencia de handles IPC/VM shared/
  reserve/guard/parcial/timers wait-queue en servicios KNA nativos; modelo
  POSIX de proceso en services (`process/{session,tty,fork}.rs`), DAC
  chmod/chown en `vfs/permissions.rs`, opciones tmpfs en `fd/mount.rs`,
  rutas/sysfs DRM en services, `ping_group_range` en `abi-linux`,
  comentarios `CLONE_NEWUTS` y catálogo de nodos Linux solo de test en
  `vfs/state/test_support.rs`; `abi-linux.toml` `signed=false`, reloj/timers
  KNA con polling/yield y `kavrion-abi` con `Timespec`, escalares y `CLOCK_*`.
  `repos/core/src/policy.rs` usa `Strict` por defecto (`AllowUser` solo lo
  instala `abi-linux`); `kernel-net` conserva el modelo neutral sin wire
  rtnetlink ni `network/convert.rs`; los fallbacks `fs/src/sysfs/fallback.rs`
  y `fs/src/devfs/catalog.rs` son neutrales vacíos; los fixtures Linux viven
  en `repos/tests/userland/linux/` con `build.sh` gateado (por defecto rc=2).
- **Límites históricos del kernel** (scheduler sin deadline/EEVDF ni SMP por
  CPU, futex sin requeue, señales sin `sigaltstack`, red sin IPv6/SACK,
  `fcntl` locks POSIX sin tabla de conflictos, overlay sin rename de
  directorios, 9p sin xattrs nativos, KMA en modo demo, etc.) y la deuda de
  hardware físico/Secure Boot/TPM real están detallados en
  [`11-deuda-y-limites.md`](11-deuda-y-limites.md) y
  [`tecnica/08-proximos-pasos.md`](tecnica/08-proximos-pasos.md).
