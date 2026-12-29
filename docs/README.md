# kernel — documentación

`docs/` reúne la documentación de `kernel`, el composition root del kernel
Kavrion. Tras el refactor ABI y la limpieza de deuda (2026-12-29), el crate
`kernel` es delgado: sus archivos propios son `src/lib.rs`, `src/abi.rs`,
`src/init.rs`, `src/native.rs`, `src/panic.rs` y `src/bin/uefi.rs`; los
servicios neutrales viven en `repos/services` (`kernel-services`), el contrato
neutral en `repos/abi` (`kavrion-abi`), la personalidad nativa en
`repos/abi-native` (`abi-native`) y la personalidad Linux con su dispatcher,
motor seccomp y codec de frame de señal en `repos/abi-linux` (`abi-linux`,
`src/dispatch/` con 62 archivos, `src/seccomp/` y `src/signal_frame.rs`). Las
páginas `05`-`12` y `tecnica/*` describen el comportamiento implementado por
esos servicios; sus rutas lógicas `src/...` de servicio corresponden a
`repos/services/src/...` (reexportado por `kernel`) y el dispatcher Linux a
`repos/abi-linux/src/dispatch/`.

## Cómo usar esta carpeta

| Documento | Propósito | Contenido y secciones clave | Cuándo abrirlo |
|---|---|---|---|
| [`../README.md`](../README.md) | Índice del repositorio | Composición, features, estado y build rápido | Primera lectura |
| [`tecnica.md`](tecnica.md) | Índice técnico | Tabla archivo -> contenido, orden de lectura y enlaces a `tecnica/*.md` | Primera parada para localizar el detalle |
| [`tecnica/`](tecnica/) | Detalle por dominio | Arranque/ABI, procesos/scheduler/señales, memoria/page cache, IPC/terminal/red/`/proc`, VFS/fds, virtio, testing y próximos pasos | Para entender o cambiar un mecanismo concreto |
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
| [`11-deuda-y-limites.md`](11-deuda-y-limites.md) | Limitaciones actuales y deuda transitoria del refactor ABI. |
| [`12-licencia-y-referencias.md`](12-licencia-y-referencias.md) | Enlaces de documentación y licencia. |

## Estado verificado

- **Refactor ABI Fase 2/3 y limpieza de deuda (2026-12-29):** `repos/abi`
  (`kavrion-abi`, 22 tests) es el contrato neutral KNA-1 con tipos compartidos
  que siguen en servicios (`Timespec`, `Timeval`, `Rlimit`, `Termios`,
  `WinSize`, `Itimerval`, `Itimerspec`, escalares, `CLOCK_*`, `seek`,
  `PeerCredentials`); `UtsName`, `SockaddrIn`, `SigEvent` y `SignalfdSiginfo`
  viven ya en `repos/abi-linux/src/structs.rs`. `repos/services`
  (`kernel-services`, 779 tests) contiene los servicios neutrales (procesos, fd,
  VFS, consola, red, DRM, input, almacenamiento, drivers, `user_mem`,
  `console_io`, `timer`, `poll_support`, `select`, `sysvipc`, `init`) con hooks
  ABI neutrales (`process::result`, `process::policy`, señales, `waitid`/`wait4`,
  signalfd/inotify, timerfd, `CURRENT_ABI`) y feature `test-support`, sin
  depender de capas ABI ni contener constantes/structs Linux. `repos/abi-native`
  (`abi-native`, 2 tests) es la personalidad nativa default; `repos/abi-linux`
  (`abi-linux`, 404 tests con `kernel-adapter` y 49 standalone) contiene el
  contrato Linux opcional, `src/dispatch/` (62 archivos), `src/seccomp/`
  (`mod`, `abi`, `engine`, `tests`) y `src/signal_frame.rs`
  (`rt_sigframe`/`siginfo_t`/`ucontext_t`/`sigreturn`). `install_kernel_hooks()`
  registra result encoder, hooks de política seccomp, `waitid`/`wait4`,
  signal-wait, signalfd, inotify y signal-frame; `src/init.rs` lo llama en el
  bloque compat junto con `set_result_encoder(crate::abi::encode_result)` y
  `set_proc_ostype(abi_linux::identity::SYSNAME)`. `repos/kernel/src/abi.rs`
  registra `NATIVE_PERSONALITY` siempre y `LINUX_PERSONALITY` solo con
  `#[cfg(feature = "abi-linux")]` (`abi_linux::dispatch::dispatch`);
  `dispatch_current` hace match directo por `AbiId::NATIVE`/`LINUX` usando la
  cache lock-free `CURRENT_ABI` (`current_abi_id()` sin `PROCESSES`), mientras
  `dispatch_for` conserva el registro estático. El dispatcher nativo KNA-1
  implementa `VERSION` con copia validada de `KnaVersion` vía
  `kernel_services::user_mem::write_user`, `TASK_SELF`, `YIELD` y `EXIT`; el
  resto devuelve `KvError::NotSupported`. El build por defecto es native-only
  (`default = ["abi-native"]`; `cargo tree -p kernel` no incluye `abi-linux`) y
  sin la feature `init.rs` ejecuta `src/native.rs` (`X (Kavrion): KNA-1 native
  init`, info KNA 1.0, consola de línea `help/version/info/echo` sobre
  `console_io` en contexto kernel). El perfil Arch-compat activa la feature
  `abi-linux` (`cargo xtask uefi` compila con `--features uefi,abi-linux`),
  inicializa procesos y fija PID 1 a `AbiId::LINUX`; el default de tareas en
  `kernel-services` es `AbiId::NATIVE`. `kernel-user` usa `abi-linux` con
  `default-features = false` (solo contrato). `repos/abi-linux` incluye el
  manifiesto `abi-linux.toml` (schema 1, `default=false`) y `PKGBUILD` de
  `kavrion-abi-linux`. `repos/core` (`kernel-core`, 225 tests + 5 de
  arquitectura) sacó `int 0x80` de la lógica Linux: `set_int80_hook`/
  `clear_int80_hook` delegan en la personalidad y, sin hook ni handler,
  devuelven `KernelError::NotSupported.as_status()`. `repos/core/tests/
  architecture.rs` (5 tests) incluye `kernel-services` entre los 7 servicios y
  verifica el grafo y las features de `kernel`. Validación del corte: workspace
  2891 passed, 0 failed, 1 ignored; `kernel` 4 tests por defecto y 4 con
  `abi-linux`; `cargo fmt --check`, clippy host/bare-metal/UEFI
  (`--features uefi,abi-linux --bin kernel-uefi`) OK; `repos/packaging/tests/run.sh`
  OK (`kernel-packaging: ok`); `mkxiso/tests/test.sh` no re-ejecutado tras la
  última oleada (última ejecución: 785 passed, 1 failed por caso 629
  preexistente, 0 skipped); no se ejecutaron smokes QEMU/libvirt/E2E, builds de
  ISO, `cargo xtask uefi` ni `xpm`/`xpkg`/`xpm-aur` y no hay VM ni build
  corriendo. Deuda restante honesta: superficies de servicio/protocolo `/proc`,
  `/sys`, cgroup2 y sus backends; netlink y `net/netlink_socket`; DRM/input/
  console termios e ioctls UAPI; structs POSIX/Linux compartidos (`Termios`,
  `WinSize`, `Timeval`, `Itimerval`, `Itimerspec`, `Rlimit`) en `kavrion-abi`;
  codecs wire 9P2002.L/netlink (`wire_error`, `linux_errno`); y loader
  ELF/auxv/platform Linux en servicios. Los servidores/servicios KNA-1 nativos
  completos, el userland ring3 nativo y ARM/microkernel quedan pendientes.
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
  `auto`, `installed`) con la ISO reproducible `final69`/`final70`.
- **Histórico**: los conteos y detalles de cortes anteriores (F1-F6, smokes
  QEMU, validaciones 2026-12-17/20/25) siguen en las páginas `02`,
  `10` y `tecnica/`; la foto operativa vigente está en `HANDOFF.md`.

## Mapa por tarea

| Necesito... | Documento y sección | Código | Verificación |
|---|---|---|---|
| Seguir el arranque UEFI, initramfs/KBI y entrada a ring 3 | [`tecnica/01-arranque-y-abi.md`](tecnica/01-arranque-y-abi.md); [`estructura.md`](estructura.md) §2 | [`src/bin/uefi.rs`](../src/bin/uefi.rs), [`src/init.rs`](../src/init.rs), [`kernel_core`](../../core/src/user_space.rs), servicios en [`repos/services/src`](../../services/src/) | `boot-smoke.sh esp`, `build-kbi.sh` + `boot-smoke.sh`, `interactive-smoke.py esp` |
| Cargar/ejecutar KMA-M0..M3 o depurar `kernel: kma` | [`tecnica/01-arranque-y-abi.md`](tecnica/01-arranque-y-abi.md); [`core/docs/tecnica/06-kma-m3.md`](../../core/docs/tecnica/06-kma-m3.md) | [`repos/services/src/kma.rs`](../../services/src/kma.rs), [`core/src/kma/`](../../core/src/kma/mod.rs), [`repos/libs/kma`](../../libs/kma) | `cargo test -p kernel-core`; `kma-smoke.py esp`; `KMA=1` en la matriz |
| Trabajar en ACPI/DMAR/VT-d | [`tecnica/01-arranque-y-abi.md`](tecnica/01-arranque-y-abi.md); [`repos/drivers/docs/README.md`](../../drivers/docs/README.md) | [`repos/services/src/acpi.rs`](../../services/src/acpi.rs), [`repos/services/src/iommu.rs`](../../services/src/iommu.rs); parser en `repos/drivers/src/acpi.rs` | `cargo test -p kernel-drivers`; `iommu-smoke.py esp` |
| Ver/cambiar consola de framebuffer | [`09-consola-y-userland.md`](09-consola-y-userland.md) | [`repos/services/src/gfx/fbcon.rs`](../../services/src/gfx/fbcon.rs), [`repos/services/src/console.rs`](../../services/src/console.rs), [`src/init.rs`](../src/init.rs) | `cargo test -p kernel-services`, `fbcon-smoke.py esp`, `cargo xtask screenshot` |
| Añadir/cambiar una syscall Linux | [`04-arranque-y-abi.md`](04-arranque-y-abi.md) §Entrada y cobertura; [`estructura.md`](estructura.md) §3 | [`repos/abi-linux/src/dispatch/`](../../abi-linux/src/dispatch/) (62 archivos), contrato en [`repos/abi-linux/src/syscall.rs`](../../abi-linux/src/syscall.rs), motor en [`repos/abi-linux/src/seccomp/`](../../abi-linux/src/seccomp/) y helpers en `kernel-services` (`user_mem`, `timer`, `poll_support`, `select`, `sysvipc`...) | `cargo test -p abi-linux` (404/49), `cargo test -p kernel-services`, smoke del dominio |
| Añadir una syscall o personalidad KNA-1 | [`04-arranque-y-abi.md`](04-arranque-y-abi.md) §ABI neutral y personalidades | [`src/abi.rs`](../src/abi.rs), [`repos/abi/src/syscall.rs`](../../abi/src/syscall.rs), [`repos/abi-native`](../../abi-native/docs/README.md) | `cargo test -p kernel`, `cargo test -p kavrion-abi`, `cargo test -p abi-native` |
| Depurar el init nativo KNA-1 (build sin `abi-linux`) | [`04-arranque-y-abi.md`](04-arranque-y-abi.md) §Flujo de arranque; [`03-arquitectura.md`](03-arquitectura.md) | [`src/native.rs`](../src/native.rs), [`repos/services/src/console_io.rs`](../../services/src/console_io.rs) | `cargo build -p kernel --target x86_64-unknown-none --release` (native-only), `cargo test -p kernel` |
| Entender procesos, `fork`, `clone`, `execve`, `wait4`, señales | [`tecnica/02-procesos-scheduler-senales.md`](tecnica/02-procesos-scheduler-senales.md) | [`repos/services/src/process/`](../../services/src/process/), [`repos/services/src/exec/`](../../services/src/exec/) | `ash-smoke.py esp`, `pthread-smoke.py esp`, `dyn-smoke.py esp`, `bash-smoke.py esp`, `job-smoke.py esp`; `cargo test -p kernel-services` |
| Trabajar en `mmap`, VMAs, page cache o pins | [`tecnica/03-memoria-y-page-cache.md`](tecnica/03-memoria-y-page-cache.md) | [`repos/services/src/process/mm.rs`](../../services/src/process/mm.rs), [`repos/services/src/process/vma.rs`](../../services/src/process/vma.rs), [`repos/services/src/page_cache.rs`](../../services/src/page_cache.rs), [`repos/services/src/user.rs`](../../services/src/user.rs) | `high-smoke.py esp`, `filemap-smoke.py esp`; `cargo test -p kernel-services` |
| Tocar VFS, montajes, fds, pipes, FIFOs, `mknod`, `stat` o `getdents` | [`tecnica/05-vfs-y-descriptores.md`](tecnica/05-vfs-y-descriptores.md), [`tecnica/04-ipc-terminal-proc.md`](tecnica/04-ipc-terminal-proc.md); FS real en [`repos/fs`](../../fs/docs/README.md) | [`repos/services/src/vfs/`](../../services/src/vfs/), [`repos/services/src/fd/`](../../services/src/fd/), [`repos/services/src/process/pending/`](../../services/src/process/pending/) | `interactive-smoke.py esp`, `ash-smoke.py esp`, `overlay-smoke.py esp`, `fsmeta-smoke.py esp`, `mknod-smoke.py esp` |
| Implementar/depurar xattrs y `flock` | [`tecnica/05-vfs-y-descriptores.md`](tecnica/05-vfs-y-descriptores.md) | [`repos/abi-linux/src/dispatch/xattr.rs`](../../abi-linux/src/dispatch/xattr.rs), [`repos/abi-linux/src/dispatch/flock.rs`](../../abi-linux/src/dispatch/flock.rs), [`repos/services/src/fd/flock.rs`](../../services/src/fd/flock.rs) | `cargo test -p abi-linux`, `xattrflock-smoke.py esp`, `overlay-smoke.py esp` |
| Trabajar en consola, `termios`, PTY, terminal de control o job control | [`tecnica/01-arranque-y-abi.md`](tecnica/01-arranque-y-abi.md), [`tecnica/04-ipc-terminal-proc.md`](tecnica/04-ipc-terminal-proc.md) | [`repos/services/src/console.rs`](../../services/src/console.rs), [`repos/services/src/console_io.rs`](../../services/src/console_io.rs), [`repos/services/src/pty.rs`](../../services/src/pty.rs), [`repos/services/src/process/tty.rs`](../../services/src/process/tty.rs) | `pty-smoke.py esp`, `ptyjob-smoke.py esp`, `job-smoke.py esp`, `interactive-smoke.py esp` |
| Cambiar `/proc` o sus datos | [`tecnica/04-ipc-terminal-proc.md`](tecnica/04-ipc-terminal-proc.md) | [`repos/services/src/proc_backend.rs`](../../services/src/proc_backend.rs), [`repos/fs/src/procfs.rs`](../../fs/src/procfs.rs) | `ash-smoke.py esp`; `cargo test -p kernel-services -p kernel-fs` |
| Cambiar el loader ELF, `PT_INTERP`, auxv, static PIE o ld.so | [`tecnica/03-memoria-y-page-cache.md`](tecnica/03-memoria-y-page-cache.md) | [`repos/services/src/dynamic/`](../../services/src/dynamic/), [`repos/services/src/exec/`](../../services/src/exec/), [`repos/services/src/user/`](../../services/src/user/) | `dyn-smoke.py esp`, `bash-smoke.py esp`, `pty-smoke.py esp`, `pthread-smoke.py esp`; `cargo test -p kernel-services` |
| Instalar paquetes locales con `xpm` o depurar un PIE grande | [`tecnica/03-memoria-y-page-cache.md`](tecnica/03-memoria-y-page-cache.md), [`tecnica/05-vfs-y-descriptores.md`](tecnica/05-vfs-y-descriptores.md) | [`repos/services/src/user.rs`](../../services/src/user.rs), [`repos/services/src/dynamic/`](../../services/src/dynamic/), [`repos/abi-linux/src/dispatch/fs/`](../../abi-linux/src/dispatch/fs/), [`repos/services/src/vfs/`](../../services/src/vfs/) | `xpm-smoke.py esp`, `xpm-net-smoke.py esp`, `persist-smoke.py esp` |
| Tocar virtio-blk/rng/net/9p, e1000e, ext4, particiones u overlay | [`tecnica/06-virtio.md`](tecnica/06-virtio.md) y [`tecnica/05-vfs-y-descriptores.md`](tecnica/05-vfs-y-descriptores.md); docs de [`repos/fs`](../../fs/docs/README.md) y [`repos/drivers`](../../drivers/docs/README.md) | [`repos/services/src/virtio_*.rs`](../../services/src/), [`repos/services/src/e1000e.rs`](../../services/src/e1000e.rs), [`repos/services/src/loop_device.rs`](../../services/src/loop_device.rs); FS en `repos/fs/src/` | `virtio-smoke.py esp`, `net-smoke.py esp`, `tcp-smoke.py esp`, `e1000e-smoke.py esp`, `ext4-smoke.py esp`, `partition-smoke.py esp`, `9p-smoke.py esp`, `overlay-smoke.py esp` |
| Trabajar en la pila de red o sockets | [`tecnica/06-virtio/04-net.md`](tecnica/06-virtio/04-net.md), [`tecnica/04-ipc-terminal-proc.md`](tecnica/04-ipc-terminal-proc.md); docs de [`repos/net`](../../net/docs/README.md) y [`repos/drivers`](../../drivers/docs/README.md) | [`repos/services/src/net.rs`](../../services/src/net.rs), [`repos/services/src/net/`](../../services/src/net/), pila en `repos/net/src/stack.rs` y `stack/tcp.rs`, dispatcher en [`repos/abi-linux/src/dispatch/net.rs`](../../abi-linux/src/dispatch/net.rs) | `net-smoke.py esp`, `tcp-smoke.py esp`, `e1000e-smoke.py esp`; `cargo test -p kernel-net` (221), `cargo test -p kernel-services` |
| Cambiar scheduler, preempción o FPU | [`tecnica/02-procesos-scheduler-senales.md`](tecnica/02-procesos-scheduler-senales.md) | [`repos/services/src/sched.rs`](../../services/src/sched.rs), [`repos/services/src/process/sched.rs`](../../services/src/process/sched.rs), [`repos/services/src/process/fpu.rs`](../../services/src/process/fpu.rs) | `preempt-smoke.py esp`, `fpu-smoke.py esp`; `cargo test -p kernel-services` |
| Añadir o depurar tests | [`tecnica/07-testing-y-panic.md`](tecnica/07-testing-y-panic.md); [`repos/tests/qemu/README.md`](../../tests/qemu/README.md) | Tests de host en `kernel-services`/`abi-linux`/`abi`/`kernel`; smokes en `repos/tests` | `cargo test -p kernel`, `-p kernel-services`, `-p abi-linux`, `-p abi`; matriz de QEMU |

## Mapa de módulos

El código propio de `kernel` está en [`estructura.md`](estructura.md) §2. El
detalle de servicios está en [`repos/services/docs/tecnica.md`](../../services/docs/tecnica.md)
y el contrato Linux/dispatcher en [`repos/abi-linux/docs/README.md`](../../abi-linux/docs/README.md).

| Dominio | Dónde vive | Responsabilidad | Límite o nota |
|---|---|---|---|
| Raíz, ABI y arranque | [`src/lib.rs`](../src/lib.rs), [`src/abi.rs`](../src/abi.rs), [`src/init.rs`](../src/init.rs), [`src/native.rs`](../src/native.rs), [`src/panic.rs`](../src/panic.rs), [`src/bin/uefi.rs`](../src/bin/uefi.rs) | Reexports de servicios, registro/enrutado de personalidades, `kernel_main`, init nativo KNA-1, panic y stub UEFI | `abi-linux` opcional por feature; native-only por defecto; `init.rs` usa `kernel_services::init` sin statics duplicados |
| Procesos y ejecución | [`repos/services/src/process/`](../../services/src/process/), `signals.rs`, `sched.rs`, `exec/`, `dynamic/`, `user/`, `user_mem.rs` | Tabla de 2048 slots, scheduler, señales neutrales y hooks de frame, `wait4`/`waitid` neutrales, VMAs/mmap/page cache, política (`no_new_privs`/hooks), result encoder, file caps, loader ELF/cpio y copias de usuario | 779 tests de `kernel-services`; seccomp, frame de señal y dispatcher Linux en `repos/abi-linux/` (`seccomp/`, `signal_frame.rs`, `dispatch/process.rs`) |
| VFS, descriptores y terminal | [`repos/services/src/vfs/`](../../services/src/vfs/), `fd/`, `page_cache.rs`, `pty.rs`, `console.rs`, `console_io.rs`, `proc_backend/` | VFS global/montajes/namespaces/DAC, fds 512, pipes/FIFOs, epoll/poll, eventfd/timerfd/inotify, `flock`, consola y PTY | `fd/ops/` y `vfs/` son los dominios mayores; `console_io` extraído para `abi-linux` y `native.rs` |
| Red y almacenamiento | [`repos/services/src/net.rs`](../../services/src/net.rs), `net/`, `virtio_net.rs`, `e1000e.rs`, `virtio_blk.rs`, `nvme.rs`, `ahci.rs`, `loop_device.rs`, `virtio_9p.rs` | Pila IPv4/sockets UDP/TCP/ICMP/UNIX/netlink, DHCP runtime, NICs virtio/e1000e, block devices virtio/NVMe/AHCI/loop y 9p | Pila neutral en `repos/net` (221 tests); dispatcher en `repos/abi-linux/src/dispatch/net.rs` |
| Gráficos, entrada y drivers | [`repos/services/src/drm/`](../../services/src/drm/), `virtio_gpu/`, `input/`, `gfx/`, `acpi.rs`, `iommu.rs`, `smp.rs`, `tpm/`, `pci.rs`, `kma.rs` | DRM/KMS `card0`/`renderD128`, virtio-gpu, evdev/PS2/xHCI, fbcon, ACPI/AML, VT-d, parking SMP, TPM 2.0 CRB, KMA y PCI | `kernel-drivers`/`kernel-fs`/`kernel-net`/`kernel-gfx` aportan los parsers y protocolos puros |
| Dispatcher Linux | [`repos/abi-linux/src/dispatch/`](../../abi-linux/src/dispatch/) (62 archivos), `src/seccomp/` y `src/signal_frame.rs` | Handlers Linux sobre `kernel-services` (`user_mem`, `console_io`, `timer`/`posix`, `poll_support`, `select`, `sysvipc`, `process::{limits,prctl,priority}`, `init`, result/policy), wrappers `Errno`, completions de sleep/pending y hooks neutrales (`install_kernel_hooks`) | Feature `kernel-adapter` (default del crate); 404 tests (49 contrato + 336 dispatcher + 9 motor seccomp + 10 `signal_frame`); `kernel` lo enlaza solo con `--features abi-linux` |

## Contratos ABI y syscalls

La entrada nativa `syscall` retorna por `iretq` con el `InterruptFrame`
canónico de 22 palabras; `int 0x80` es un puente mínimo con
`set_int80_hook`/`clear_int80_hook` (fallback neutral
`KernelError::NotSupported.as_status()`). `init.rs` instala
`crate::abi::dispatch_current`, que enruta por el `AbiId` cacheado en
`CURRENT_ABI` (`AbiId::NATIVE`/`AbiId::LINUX` con match directo):
la personalidad Linux (`abi-linux`, `AbiId::LINUX`) solo existe con la feature
`abi-linux` y conserva el contrato binario Linux (structs `repr(C)` incluidos
`UtsName`, `SockaddrIn`, `SigEvent` y `SignalfdSiginfo`, flags, `errno`,
números de syscall, señales, `Stat`, `Statx`, `Termios`, `WinSize`,
`LinuxDirent`); el contrato neutral KNA-1 (`kavrion-abi`, `repos/abi`) define
errores propios, tipos compartidos (incluidos `Timeval`, `Rlimit`, `Termios`,
`WinSize`, `Itimerval`/`Itimerspec`, `Timespec`, `PeerCredentials`, `CLOCK_*`),
handles, IPC y la tabla KNA-1 (`0..=25`, `NEXT=26`), y `abi-native` implementa
la personalidad nativa por defecto. El dispatcher nativo cubre `VERSION`,
`TASK_SELF`, `YIELD` y `EXIT` y devuelve `KvError::NotSupported` para el resto.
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

cargo test -p kernel                                  # native-only (4 tests)
cargo test -p kernel --features abi-linux             # compat (4 tests)
cargo test -p kernel-services --lib                   # 779 tests
cargo test -p abi-linux                               # 404 tests (49 + 355)
cargo test -p abi-linux --no-default-features         # 49 tests
cargo test -p kavrion-abi                             # 22 tests
cargo check -p kernel --target x86_64-unknown-none
cargo clippy -p kernel --target x86_64-unknown-none -- -D warnings
cargo clippy -p kernel --target x86_64-unknown-none --features abi-linux -- -D warnings
cargo clippy -p kernel --target x86_64-unknown-uefi --features uefi,abi-linux \
  --bin kernel-uefi -- -D warnings
```

No uses `--all-features` en el workspace: activaría el stub UEFI para el host.
La matriz y los smokes de guest se ejecutan desde la raíz del workspace con una
ESP preparada con `cargo xtask image` ([`../repos/tools/docs/README.md`](../../tools/docs/README.md));
los catálogos, requisitos y variables están en
[`repos/tests/qemu/README.md`](../../tests/qemu/README.md). La validación
vigente (2026-12-29) y los resultados históricos están en
[`10-build-y-testing.md`](10-build-y-testing.md) y
[`tecnica/07-testing-y-panic.md`](tecnica/07-testing-y-panic.md).

## Deuda, límites y próximos pasos

- **Refactor ABI:** el dispatcher Linux, seccomp y el frame de señal están en
  `repos/abi-linux` (`dispatch/`, `seccomp/`, `signal_frame.rs`) y se activan
  por feature (`kernel` default native-only; compat con `--features abi-linux`);
  `kernel-services` expone hooks ABI neutrales, cache `CURRENT_ABI` y feature
  `test-support`; `kernel-user` usa `abi-linux` con
  `default-features = false`. Quedan la firma del adaptador, la sincronización
  del manifiesto, la activación modular completa por perfiles, el
  userland/servicios KNA-1 completos (VM/IPC/FS por handles, shell ring3) y
  ARM/microkernel.
- **Deuda restante:** superficies de servicio/protocolo `/proc`, `/sys`,
  cgroup2 y sus backends; netlink y `net/netlink_socket`; DRM/input/console
  termios e ioctls UAPI; structs POSIX/Linux compartidos (`Termios`, `WinSize`,
  `Timeval`, `Itimerval`, `Itimerspec`, `Rlimit`) en `kavrion-abi`; codecs wire
  9P2002.L/netlink (`wire_error`, `linux_errno`); y loader ELF/auxv/platform
  Linux en servicios.
- **Límites históricos del kernel** (scheduler sin deadline/EEVDF ni SMP por
  CPU, futex sin requeue, señales sin `sigaltstack`, red sin IPv6/SACK,
  `fcntl` locks POSIX sin tabla de conflictos, overlay sin rename de
  directorios, 9p sin xattrs nativos, KMA en modo demo, etc.) y la deuda de
  hardware físico/Secure Boot/TPM real están detallados en
  [`11-deuda-y-limites.md`](11-deuda-y-limites.md) y
  [`tecnica/08-proximos-pasos.md`](tecnica/08-proximos-pasos.md).
