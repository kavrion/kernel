# kernel — estructura del repositorio

Referencia de "qué hay y dónde va cada cosa" en el crate `kernel`. Tras el
refactor ABI, este repositorio es una composición delgada: el código de los
servicios vive en `repos/services` (`kernel-services`), el contrato neutral en
`repos/abi` (`kavrion-abi`), la personalidad nativa en `repos/abi-native`
(`abi-native`) y la personalidad Linux más su dispatcher en `repos/abi-linux`
(`abi-linux`). El diseño y el comportamiento de cada dominio siguen en
[`tecnica/`](tecnica/) (índice en [`tecnica.md`](tecnica.md)); este documento
se centra en la organización física del crate `kernel`. El live Kavrion real
(KBI UEFI, initramfs live, ISO9660 + SquashFS + loop + overlay, systemd-boot) y
el flujo instalado de `xinstall` están cerrados y validados (ISO reproducible
`out/kavrion-online-final5/`/`out/kavrion-online-final6/`).

## 1. Vista general

`kernel` es el composition root: un crate `no_std` con `alloc` que compila como
librería para `x86_64-unknown-none` y, con la feature `uefi`, como binario
`kernel-uefi` para `x86_64-unknown-uefi`. No contiene código de host fuera de
los tests unitarios de `src/abi.rs`. No hay carpetas `tests/` ni `scripts/` en
este repo: los tests de host viven en `src/` y los smokes de guest en
`repos/tests`.

```text
kernel/
├── Cargo.toml              # deps: kavrion-abi, kernel-boot, kernel-core, kernel-services,
│                           #       abi-native, abi-linux (opcional), uefi/free-list-alloc (opcionales)
├── rust-toolchain.toml     # Rust 1.100.0 y targets
├── README.md               # índice de documentación
├── LICENSE / NOTICE        # Doble licencia GPL-3.0-or-later/comercial y atribución
├── docs/
│   ├── README.md           # portal de documentación
│   ├── 01..12-*.md         # páginas de propósito, estado, arquitectura, arranque, deuda...
│   ├── tecnica.md          # índice técnico
│   ├── tecnica/            # detalle de dominio (01..11; 01, 02, 05, 06 y 07 en subpáginas)
│   │                       # los módulos de servicio citados viven en repos/services/src
│   ├── 11-deuda-y-limites/ # subpáginas del índice de deuda y límites
│   └── estructura.md       # este documento
└── src/
    ├── lib.rs              # raíz: módulos propios, re-exports de kernel-services y constantes
    ├── abi.rs              # registro estático de personalidades, enrutado por AbiId y dispatcher KNA-1
    ├── init.rs             # kernel_main: arranque, page tables, drivers, native vs compat
    ├── native.rs           # init nativo KNA-1 (consola de línea) en builds sin abi-linux
    ├── panic.rs            # #[panic_handler] solo en target_os = "none"
    └── bin/uefi.rs         # stub UEFI (feature uefi; binario kernel-uefi)
```

## 2. Responsabilidad por archivo

| Archivo | Responsabilidad | Notas |
|---|---|---|
| `src/lib.rs` | Declara `abi`, `init`, `native` y (en bare-metal) `panic`; reexporta los módulos de `kernel-services` (`acpi`, `ahci`, `console`, `crypto`, `drm`, `dynamic`, `e1000e`, `exec`, `fd`, `gfx`, `input`, `iommu`, `kma`, `loop_device`, `mmio_mapper`, `net`, `nvme`, `page_cache`, `pci`, `proc_backend`, `process`, `pty`, `sched`, `signals`, `smp`, `tpm`, `user`, `user_mem`, `vfs`, `virtio_*`) y los alias `drivers`/`fs`/`gfx_api`/`net_api`; define `KERNEL_NAME`/`KERNEL_RELEASE` desde `kavrion_abi::identity`. | No contiene lógica de servicio; las reexportaciones mantienen las rutas de módulo que usan docs/adaptadores. |
| `src/abi.rs` | Registra `NATIVE_PERSONALITY` siempre y `LINUX_PERSONALITY` solo con `#[cfg(feature = "abi-linux")]`; implementa `personality`, `dispatch_for`, `dispatch_current` y `encode_result`; dispatcher nativo KNA-1 con VERSION/EXIT/YIELD/TASK_SELF/CONSOLE_WRITE/TIME_*/HANDLE_*/CHANNEL_*/EVENT_WAIT/VM_*/FS_*/TIMER_* y solo `TASK_SPAWN` reservado `NotSupported`; límites 32 handles/4 canales/8 timers/16 mappings. | Hub KNA en `SpinLock` estático; los tests del dispatcher viven en `src/native.rs` (5 de host). |
| `src/init.rs` | `kernel_main(BootInfo)`: valida handoff, inicializa arquitectura y handler de syscalls (`crate::abi::dispatch_current`), instala `set_result_encoder(crate::abi::encode_result)`, framebuffer/fbcon, frame allocator/initramfs/kernel image/espacios con `kernel_services::init::{with_frames,set_initramfs,set_kernel_image,...}` (sin statics duplicados), ACPI/DMAR/TPM2, SMP, KMA, drivers, VFS/ext4/9p/overlay, DRM/input, RTC y entropía. Con `#[cfg(feature = "abi-linux")]` llama `abi_linux::linux_entry::install()`, `abi_linux::dispatch::install_kernel_hooks()` y `abi_linux::linux_views::install()` antes de montar VFS/sondear drivers, inicializa proceso/PID 1, fija `AbiId::LINUX` y entra en ring 3; sin la feature instala `SyscallEntryLayout::NEUTRAL`/`WriteExecutePolicy::Strict` y llama a `crate::native::run(console)`. | Contiene `unsafe` acotado de arranque (lectura de `BootInfo` y cambio de CR3/entrada a ring 3) con `// SAFETY:`; deuda documentada. |
| `src/native.rs` | Init nativo KNA-1 por defecto: imprime `kernel: abi=native`, banner `X (Kavrion): KNA-1 native init`, `PRODUCT`/`RELEASE`, versión KNA 1.0, features y consola de línea `help`/`version`/`info`/`echo` sobre `kernel_services::console_io::console_try_read`. | Corre en contexto kernel (todavía no es el userland ring 3 completo); en host/bare-metal sin shell compila una espera con `halt`. |
| `src/panic.rs` | `#[panic_handler]` solo en `target_os = "none"`; salida serie primero y espejo fbcon best-effort. | No se compila en tests de host. |
| `src/bin/uefi.rs` | Stub UEFI: lee initramfs embebido del KBI (`.kavrion`) o `EFI\BOOT\initramfs.cpio`, construye `BootInfo` y hace el handoff tras `ExitBootServices`; usa reexports de servicios y `uefi` vendorizado. | Requiere feature `uefi` (`required-features = ["uefi"]`); `xtask uefi` lo compila con `--features uefi,abi-linux`. |

## 3. Dónde está ahora cada dominio

| Dominio | Repo/crate | Módulos |
|---|---|---|
| Contrato neutral KNA-1 | `repos/abi` (`kavrion-abi`) | `abi`, `caps`, `error`, `flags`, `handle`, `identity`, `ipc`, `memory`, `mount`, `syscall`, `time`, `types` |
| Servicios neutrales | `repos/services` (`kernel-services`) | `process` (incl. `policy`, `result`, `wait`/`waitid` neutrales, `file_caps`, `limits`, `priority`, hooks `set_exec_map_policy`/`set_default_umask`), `fd` (incl. `SealSet`/`SealCodec`, `EventfdFlags`, `NamespaceKind`, `fd_block_device`, `notify_mask`, codecs signalfd/inotify/timerfd, `Readiness`/`Interest`/`EpollOp`, `Inode::is_terminal`), `vfs` (mount neutral, hooks de layout/virtuales/unmount/authorization/capability/socket node, xattrs por nombre/hook, `test_support` solo de test), `console`/`console/terminal`/`console/keymap`/`console/klog`/`console_io`, `net` (sockets neutrales, `MessageSocket`, direcciones pendientes por hook), `drm`, `input`, `page_cache`, `pci`, `iommu`, `smp`, `tpm`, `kma`, `loop_device`, `virtio_*`, `e1000e`, `ahci`, `nvme`, `acpi`, `crypto`, `exec`, `dynamic` (`plan_main_image`), `user`/`user_mem`, `proc_backend`, `signals`, `sched` (pesos/niveles neutrales + `set_priority_weight_hook`), `init`, `timer`/`timer::posix`, `poll_support`, `select`, `sysvipc`; feature `test-support`; 773 tests |
| Personalidad nativa | `repos/abi-native` (`abi-native`) | `NativePersonality` (`AbiId::NATIVE`, `kna-1`), 3 tests |
| Personalidad Linux + dispatcher | `repos/abi-linux` (`abi-linux`) | contrato Linux (`errno`, syscall nr, todos los layouts POSIX/Linux locales en `structs.rs` incluidos `Timeval`/`Rlimit`/`Termios`/`WinSize`/`Itimerval`/`Itimerspec`/`SignalfdSiginfo`/`UtsName`/`SigEvent`/`SockaddrIn`, flags, caps, señales, sockets, `statfs`, quota, time, identity), `convert`, `personality`, `seccomp/`, `signal_frame.rs`, `security_uapi/`, `linux_views/` (`proc`, `sysfs`, `cgroup2`, `devfs`, `devpts`, `kmsg`, `uapi`), `user_runtime/` (feature `user-runtime`) y `dispatch/` (más de 130 archivos `.rs` con red/netlink/rtnetlink, DRM/input/master-auth, proceso/exec/ELF64/CFS/cred, montajes, consola, poll/select, SysV IPC y klog) tras feature `kernel-adapter` (default del crate); `install_kernel_hooks()`/`linux_views::install()`; 880 tests (60 contrato + 820 adaptador; 60 standalone) |
| TCB, FS, red, drivers, gfx, libs | `repos/core`, `repos/fs`, `repos/net`, `repos/drivers`, `repos/gfx`, `repos/libs` | crates `kernel-core`, `kernel-fs`, `kernel-net`, `kernel-drivers`, `kernel-gfx`, `kernel-libs` |
| Boot, stub y herramientas | `repos/boot`, `repos/tools`, `repos/packaging`, `repos/tests`, `repos/user` | `kernel-boot`, `kernel-tools` (`xtask`), packaging/initramfs/instalador, smokes, `kernel-user` |

## 4. Features y matriz de compilación

```toml
[features]
default = ["abi-native"]
abi-native = []
abi-linux = ["dep:abi-linux"]
uefi = ["dep:uefi", "dep:free-list-alloc"]
```

- `default = ["abi-native"]`: build native-only; `cargo tree -p kernel` no
  incluye `abi-linux`. `init.rs` ejecuta `src/native.rs` y el default de tareas
  en `kernel-services` es `AbiId::NATIVE`.
- `abi-linux`: dependencia opcional `abi-linux`, registra `LINUX_PERSONALITY` y
  en `init.rs` inicializa procesos y fija PID 1 a `AbiId::LINUX` (perfil
  Arch-compat). `cargo xtask uefi` y `scripts/ci-release-matrix.sh` usan
  `--features uefi,abi-linux`; `scripts/build-iso-online.sh` y
  `repos/packaging/PKGBUILD` invocan `cargo xtask uefi`.
- `uefi`: habilita `kernel-uefi`; el stub native-only se compila/chequea con
  `--features uefi` y target `x86_64-unknown-uefi`.

## 5. Mapa de dependencias

```text
kernel
├── kavrion-abi (repos/abi)             -> nada
├── abi-native (repos/abi-native)       -> kavrion-abi
├── abi-linux (repos/abi-linux, opcional con feature `abi-linux`)
│   ├── kavrion-abi siempre
│   └── kernel-core, kernel-services con feature `kernel-adapter` (default del crate)
├── kernel-boot, kernel-core
├── kernel-services (repos/services)
│   ├── kavrion-abi, kernel-boot, kernel-core, kernel-fs, kernel-net,
│   │   kernel-drivers, kernel-gfx, kernel-libs
│   └── (no depende de abi-linux, abi-native ni kernel)
├── free-list-alloc (opcional, feature `uefi`, heap del stub)
└── uefi = "=0.42.0" (opcional, feature `uefi`, vendorizado)
```

Reglas:

- `kernel` es el único crate que compone servicios y personalidades; los
  servicios no dependen de `kernel` ni de capas ABI.
- `kernel-services` contiene los servicios neutrales y no incluye
  `abi_linux`, `abi_native`, `Errno` ni `KernelError::Abi`.
- `abi-linux` solo depende hacia dentro (`kavrion-abi`, `kernel-core`,
  `kernel-services`); `abi-native` solo de `kavrion-abi`; `repos/user`
  (`kernel-user`) es userland nativo KNA-1 sobre `kavrion-abi`; el runtime
  Linux está en `abi_linux::user_runtime` (feature `user-runtime`).
- `repos/core/tests/architecture.rs` (29 tests) fija el grafo, incluye
  `kernel-services` entre los 7 servicios (escaneándolo también), comprueba que
  la dep `abi-linux` de `kernel` es `optional = true`, que `default` contiene
  `abi-native` y no `abi-linux`, que la feature `abi-linux` activa
  `dep:abi-linux`, valida imports reales y comprueba los restos extraídos
  (scheduler CFS, fachada arch, ELF64, master/auth DRM, VFS/mount, net wire,
  sysfs/devfs/uevent, ext4 dev_t, tmpfs mode, 9P, gfx input/DRM, firmware, HID,
  fixtures gateadas y default `Strict`).
- `unsafe` nuevo solo se admite en `kernel-core`/`arch`; las excepciones
  restantes de `kernel` (`init.rs`, `bin/uefi.rs`) están marcadas con
  `// SAFETY:` y son deuda documentada.

## 6. Tests y artefactos

- Tests de host: `cargo test -p kernel --offline` da 5 tests en
  `src/native.rs`/`src/abi.rs`; con `--features abi-linux` también da 5
  (incluye el registro de `LINUX_PERSONALITY` y el result encoder). Los tests
  masivos de servicios viven en `kernel-services` (773) y los de `abi-linux`
  en `repos/abi-linux` (880 = 60 contrato + 820 adaptador; 60 standalone). El
  workspace suma 3251 passed, 0 failed, 7 ignored (validación 2026-12-29);
  `kernel-core` suma 252 lib + 29 de arquitectura, `kernel-fs` 289,
  `kernel-net` 169 (82 unit + 87 integración), `kernel-gfx` 91 (65 unit + 26
  integración), `kernel-boot` 3, `kernel-libs` 62, `ext4-ro` 120,
  `free-list-alloc` 15 y `kna` 88 + 1 doctest.
- Smokes de guest: en `repos/tests` (boot TCG/KVM, fbcon, virtio, net, tcp,
  ext4, partition, 9p, overlay, fsmeta, fsat, xattrflock, mknod, xpm, xpm-net,
  persist, interactive, ash, signal, poll, preempt, fpu, filemap, job, ptyjob,
  screenshot, KMA, DRM/input, SMP, TPM/Secure Boot).
- Artefactos: `target/` (ignorado) y `esp/`/`dist/` en el workspace; nada de
  binarios, imágenes ni logs se versiona en este repo. Los smokes y la ISO se
  generan desde la raíz del workspace (`cargo xtask uefi/image`, `mkxiso`).

## 7. Qué no debe entrar en este repo

- Implementaciones de filesystem, protocolos de red, DRM/gráficos, drivers,
  procesos, fd, VFS o consola: viven en `repos/services` (`kernel-services`),
  `kernel-fs`, `kernel-net`, `kernel-gfx`, `kernel-drivers` o `kernel-core`.
- Contratos ABI Linux o neutrales: `abi-linux` (`repos/abi-linux`) y
  `kavrion-abi` (`repos/abi`); la personalidad nativa en `abi-native`. El
  dispatcher Linux (`dispatch/`) pertenece a `abi-linux`; el nativo mínimo a
  `src/abi.rs`.
- Structs y constantes ABI nuevas, parsers/allocators reutilizables, scripts de
  test, imágenes QEMU, fixtures, crates externos (salvo `uefi` vendorizado con
  feature `uefi`), `unsafe` no justificado, `unwrap`/`expect`/`todo!`/
  `unimplemented!` fuera de tests, artefactos de build, secretos o rutas
  locales.

## 8. Notas de mantenimiento

- La documentación de dominio en `docs/tecnica/` describe el comportamiento de
  los módulos; si cambia un mecanismo de servicio, actualiza el repo dueño
  (`repos/services`, `repos/abi-linux`, `repos/core`, etc.) y el documento de
  dominio o su subpágina. Los índices divididos (`01`, `02`, `05`, `06`, `07` en
  `tecnica/` y `11-deuda-y-limites` en `docs/`) enlazan sus subpáginas con
  navegación; al crear o mover algo en este repo, actualiza el árbol de §1 y la
  tabla de §2.
- `InterruptFrame` (22 `u64`) es contrato compartido con `kernel-core`; si
  cambia, actualiza `kernel-core` y los documentos de dominio a la vez.
- No añadas `unwrap`/`expect` ni `unsafe` nuevos fuera de `init.rs`/`bin/uefi.rs`
  y, si tocas esas excepciones, revisa `// SAFETY:` y la frontera usuario/kernel.
- `cargo fmt --check` y clippy host/bare-metal/UEFI se ejecutan desde la raíz
  del workspace; para el UEFI usa siempre `--features uefi,abi-linux` (o
  `--features uefi` para el stub native-only) y nunca `--all-features`.
