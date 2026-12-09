# kernel — documentación

Índice de la documentación del crate `kernel`, el composition root del kernel de
X Linux. Este crate inicializa el TCB, compone los servicios y expone la entrada
de syscalls y el userland inicial.

## Propósito

`kernel` es el único crate que compone servicios. Su responsabilidad es:

- arrancar desde el `BootInfo` que produce el stub UEFI;
- construir el address space inicial, cargar el initramfs y entrar en ring 3;
- mantener la tabla de procesos, el scheduler preemptivo y las señales;
- despachar las syscalls Linux x86_64 sobre VFS, descriptores, memoria,
  procesos, señales, tiempo, futex privado, `poll`/`ppoll` y la familia `epoll`
  básica;
- montar el VFS de demostración: tmpfs raíz, devtmpfs, procfs bajo demanda,
  ext4 read-only en `/mnt` y overlay read/write en `/overlay`;
- alojar los drivers legacy virtio-blk y virtio-rng que usa el arranque,
  incluido el adaptador de bloque para ext4;
- mantener la consola serie y el estado de terminal compartido.

No implementa el filesystem, la pila de red ni los drivers genéricos: eso vive
en `kernel-fs`, `kernel-net` y `kernel-drivers`. Las reglas de dependencia, de
`unsafe` y de modularización son las del workspace: cada crate respeta su
`Cargo.toml`, sin ciclos y sin crates externos salvo el stub UEFI vendorizado.

## Estado actual

- **F0 completo**: stub UEFI, GDT/TSS/IDT, excepciones, page tables propias,
  frame allocator, ACPI, LAPIC/timer y entrada nativa `syscall`/`iretq`.
- **Heap real**: el stub UEFI usa una arena estática de 64 MiB y
  `libs/free-list-alloc` (lista ordenada, first-fit, split y coalescing) en
  lugar del bump sin free; `GlobalAlloc` con lazy init y spinlock.
- **F1 funcionalmente cerrado**: initramfs cpio, ELF estático, ring 3,
  procesos, scheduler fair por `vruntime` con preempción por timer, señales
  POSIX básicas, VFS/tmpfs/devtmpfs/procfs estático, tabla de fds por proceso,
  pipes bloqueantes, `wait4` bloqueante, futex privado, TLS/FPU por tarea y los
  drivers legacy virtio-blk/virtio-rng. La aceptación con busybox 1.35 y ash
  interactivo está cubierta por los smokes de `kernel-tests`.
- **F2 en curso**: `statx`, termios/ioctl, `getdents` clásico, job control,
  `wait4` bloqueante, futex privado, `unlink`/`unlinkat`, `poll`/`ppoll` con
  bloqueo y deadline, `epoll_create1`/`epoll_ctl`/`epoll_wait`/`epoll_pwait`
  básicos, región alta de usuario (`0x10_0000_0000`), VMAs, `mmap` de seis
  argumentos, `munmap`/`mprotect` reales, validación por PTE, `SIGSEGV` en
  page faults de ring 3, page cache read-through, `CpioFs` en
  `/usr`/`/lib`/`/lib64` y `mmap` file-backed (copias privadas). Quedan
  `/proc` dinámico, `/dev/pts` con bash -i y bloqueo de E/S, loader dinámico
  (`PT_INTERP`, auxv, ld.so), bash/coreutils dinámicos, PTY básico y pthreads
  (`CLONE_THREAD`, futex por tgid, `exit_group`, join/mutex/cond). Quedan
  shared page cache/refcounts, job control completo de PTY, `epoll` avanzado
  (ET/ONESHOT/eventfd) y `rseq`/`pselect` completos; límites de hilos: 8
  slots, exec solo desde el líder y robust list sin procesar.
- **F3 en curso**: `libs/ext4-ro` integrado read-only en `/mnt` sobre
  virtio-blk (`vfs::mount_ext4`, `VirtioBlockDevice`) y demo overlay en
  `/overlay` con lower/upper/work tmpfs, whiteouts y copy-up
  (`kernel-fs/src/overlay.rs`, logs `kernel: overlay ok`/`kernel: overlay error`).
  Sin escritura en ext4, journal replay ni xattrs/opaque/rename en overlay;
  el page cache ya cubre mmap file-backed y lecturas de fichero mapeado.

Tests de host: **334 en este crate** (819 en el workspace a fecha de esta
revisión). Los smokes de arranque, virtio, ext4, overlay, ash, señales, poll,
preempción, FPU, región alta, filemap, dinámico, bash, PTY, pthread y particiones viven en
`kernel-tests` y no se ejecutan desde este repo.

## Por dónde empezar

| Documento | Contenido | Cuándo usarlo |
|---|---|---|
| [`../README.md`](../README.md) | Propósito, módulos, syscalls soportadas, estado, build y limitaciones | Primera lectura y referencia de comportamiento |
| [`tecnica.md`](tecnica.md) | Diseño detallado: arranque, ABI de syscalls, procesos/scheduler, señales, VFS/fds, `poll`/`epoll`, overlay, virtio y testing | Para entender o cambiar un mecanismo |
| [`estructura.md`](estructura.md) | Árbol de `src/`, responsabilidad de cada archivo, mapa de dependencias, dónde añadir código y tests, límites del repo | Antes de crear o mover módulos, o para localizar código |
| [`../LICENSE`](../LICENSE) y [`../NOTICE`](../NOTICE) | Licencia GPL-3.0-or-later y atribución | Distribución y cabeceras |

## Orden de lectura recomendado

1. `README.md` raíz: qué hace el kernel y qué syscalls hay.
2. `docs/tecnica.md`: cómo encajan init, syscall, procesos, VFS y drivers.
3. `docs/estructura.md`: dónde está cada cosa y dónde va el código nuevo.

## Build y test rápido

```bash
source scripts/env.sh

cargo test -p kernel
cargo check -p kernel --target x86_64-unknown-none
cargo clippy -p kernel --target x86_64-unknown-none -- -D warnings
```

El stub UEFI y la imagen se compilan con `cargo xtask uefi`, `cargo xtask image`
y `cargo xtask run` desde el workspace. No se debe usar `--all-features` en el
workspace: activaría el stub UEFI para el host.

## Convenciones

- Documentación en español; código, identificadores y `// SAFETY:` en inglés.
- Sin emojis en archivos.
- Límite blando de 600 líneas por archivo y duro de 800; al superarlo se divide
  por responsabilidad (`mod.rs` + submódulos).
- `unsafe` nuevo fuera del TCB está prohibido; las excepciones actuales en
  `init`, `user` y `syscall::user` son deuda documentada.
- Sin `unwrap`/`expect`/`todo!`/`unimplemented!` fuera de tests.
- Licencia GPL-3.0-or-later en todo el repo.
