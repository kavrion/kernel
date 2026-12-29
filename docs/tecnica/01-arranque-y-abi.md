# 01 — Arranque y ABI

Propósito, flujo de arranque y contrato de syscalls Linux x86_64 del crate
`kernel`.

> **Ubicación tras el split y la extracción de semántica Linux residual
> (2026-12-29):** el código físico de los módulos de servicio citados aquí
> (`acpi`, `iommu`, `kma`, `virtio_blk`, `virtio_rng`, `virtio_net`,
> `virtio_9p`, `net`, `console`, `process`, `vfs`, `fd`, etc.) vive en
> `repos/services/src/` (`kernel-services`, 705 tests) y se reexporta desde
> `kernel`; el dispatcher Linux (`src/dispatch/`, más de 130 archivos `.rs`),
> `src/seccomp/`, `src/signal_frame.rs`, `src/security_uapi/`,
> `src/linux_views/` (`proc`, `sysfs`, `cgroup2`, `devfs`, `devpts`, `kmsg`,
> `uapi`) y `src/user_runtime/` viven en `repos/abi-linux` (773 tests = 50
> contrato + 723 adaptador) tras la feature `kernel-adapter` y solo se enlazan
> en `kernel` con `--features abi-linux` (perfil Arch-compat), donde `init.rs`
> llama a `linux_entry::install()`, `install_kernel_hooks()` y
> `linux_views::install()`. El build por defecto es native-only: `init.rs`
> ejecuta `src/native.rs` (init nativo KNA-1 en contexto kernel) e instala
> `SyscallEntryLayout::NEUTRAL` y `WriteExecutePolicy::Strict`. El dispatcher
> nativo KNA-1 está en `repos/kernel/src/abi.rs` (VERSION/EXIT/YIELD/TASK_SELF/
> CONSOLE_WRITE/TIME_*/HANDLE_*/CHANNEL_*/EVENT_WAIT/VM_*/FS_*/TIMER_*; solo
> `TASK_SPAWN` reservado `NotSupported`) y usa la cache `CURRENT_ABI`.

## Propósito

Ser el punto de composición: inicializa el core, conecta los servicios y expone
la entrada de syscalls. Compone `kernel-services` (`repos/services`), que a su
vez integra `kernel-fs` (VFS + tmpfs), `kernel-net` y `kernel-drivers`; no
implementa el filesystem ni los protocolos de red. Los drivers legacy
virtio-blk, virtio-rng, virtio-net y virtio-9p que necesita el arranque, la
consola serie y la pila global de red (`net`) viven en `kernel-services`; el
dispatcher Linux vive en `repos/abi-linux/src/dispatch/` (feature
`kernel-adapter`, activada en `kernel` con la feature `abi-linux`). El estado
del VFS del kernel
(raíz montada y tabla de descriptores) vive en el módulo `vfs`; la tabla de
procesos, `fork`/`exit`/`wait4` bloqueante sobre una tabla `Pending` por slot,
el subconjunto POSIX de señales y el scheduler fair tipo CFS por `vruntime` con
preempción por timer viven en los módulos `process`/`signals`; las fórmulas y
la selección puras están en `sched`. La readiness de descriptores y la familia
`epoll` básica viven en `fd/poll.rs`/`fd/epoll.rs`, con el ABI y el bloqueo en
`syscall/poll.rs` y `process/pending*`; la calibración de tick y deadline viven
en `syscall/time/tick.rs`. La page cache compartida con pins por
PTE está en `page_cache`, y el terminal de control por sesión y el job control
PTY se reparten entre `process/tty.rs`, `pty.rs` y `syscall/io.rs`.

## Flujo de arranque (objetivo)

```text
loader → kernel_main(BootInfo)
  → validate()
  → arch::early_init()
  → arch::init_syscall() + handler
  → console
  → clear_framebuffer() + gfx::fbcon::init() (pantalla completa del GOP)
  → mm (frames, page tables, heap)
  → irq/timers
  → smp::park() (INIT-SIPI-SIPI; APs en cli;hlt, solo tras CR3/timer)
  → kma::run_demo() (KMA-M0..M3: fixtures embebidos, KmaManager, W^X, init/exit, imports, tampered y unload)
  → vfs::init() (tmpfs raíz + contenido demo + targets /proc, /mnt, /host y /persist + demo overlay /overlay)
  → virtio_blk::init() (I/O BAR legacy + self-test de sector 0, tras CR3)
  → virtio_blk::register_block_devices() (vda/vdaN en /dev desde MBR/GPT)
  → vfs::mount_ext4_disk() (ext4 read-only en /mnt si hay imagen válida)
  → virtio_rng::init() (I/O BAR legacy, alimenta getrandom)
  → virtio_net::init() (I/O BAR legacy, colas RX/TX y MAC)
  → net::init() (NetStack con la configuración de QEMU user-mode)
  → virtio_9p::init() + vfs::mount_9p() (9P2000.L RW en /host si hay share)
  → vfs::mount_persistent_overlay() (overlay RW en /persist sobre /host/root)
  → process::init(root, syscall_stack_top) (PID 1 + exit hook)
  → enter ring 3 (/init)
  → idle
```

Hoy `kernel_main` valida el `BootInfo`, imprime `kernel: boot ok`, inicializa
GDT/TSS/IDT y la entrada de syscalls, limpia el framebuffer GOP a negro,
publica `kernel: framebuffer ...`, inicializa la consola de texto a pantalla
completa (`gfx::fbcon`, que reclama la ventana con
`kernel_core::fb::FbMem` y puede quedar en serie con `kernel: fbcon off`),
inicializa el frame allocator bitmap, parsea la MADT/MCFG/FADT y el inventario
ACPI/DMAR (ver más abajo),
construye las page tables, monta el tmpfs y la demo overlay, activa CR3, aparca
las APs de la MADT (`smp::park`: trampoline bajo, GDT/IDT, `cli;hlt`), inicializa
virtio-blk, registra `vda`/`vdaN` en `/dev`, intenta montar su imagen
ext4 read-only en `/mnt`, inicializa virtio-rng y virtio-net (si existen),
publica la pila de red con `net::init`, monta el share 9p en `/host` y el
overlay persistente en `/persist`, y crea PID 1 antes de entrar en ring 3. El
stub UEFI
(`src/bin/uefi.rs`, feature `uefi`) produce el `BootInfo` a partir del mapa de
memoria, GOP y RSDP de UEFI, y llama `ExitBootServices`.

## Stub UEFI, initramfs y KBI

El stub obtiene una sola vez el rango `LoadedImage` (base y tamaño) antes de
salir de boot services. Ese rango sirve para dos cosas: publicar
`kernel_image` y parsear el propio PE con `kernel_libs::pe::PeImage`. El
initramfs se resuelve en este orden:

1. **Sección embebida (KBI)**: busca `KAVRION_INITRD_SECTION` (`.kavrion`, el
   nombre de ocho bytes que cabe en el campo PE para el lógico
   `.kavrion.initrd`). Si existe y no está vacía, copia los bytes a un `Vec`
   del heap estático del stub y registra `initrd: embedded size=<n>`. La copia
   ocurre antes de `ExitBootServices`, así que la imagen del firmware puede
   desaparecer sin perder el initramfs; el `Vec` se publica como
   `BootInfo.initrd`.
2. **Fichero externo (compatibilidad)**: si no hay sección, lee
   `EFI\BOOT\initramfs.cpio` con `FileSystem` y registra
   `initrd: file size=<n>`; los fallos siguen siendo `initrd: no fs` o
   `initrd: read error`.
3. El kernel registra `kernel: initrd len=<n>` o `kernel: initrd none` antes
   de construir las page tables.

Un KBI es el propio PE `BOOTX64.EFI` con la sección `.kavrion` que contiene el
initramfs `newc`, y arranca sin `initramfs.cpio` en la ESP. El comando de
construcción (usado por `cargo xtask image` + `build-kbi.sh`) es:

```sh
objcopy \
  --add-section .kavrion.initrd=initramfs.cpio \
  --set-section-flags .kavrion.initrd=alloc,load,readonly,data \
  --change-section-vma .kavrion.initrd=<ImageBase + align_up(SizeOfImage, SectionAlignment)> \
  esp/EFI/BOOT/BOOTX64.EFI /tmp/kbi.efi
```

Sin `--change-section-vma`, GNU objcopy deja la sección en una VMA inválida
(por debajo de la base) y no actualiza `SizeOfImage`; OVMF no la mapea. Con la
VMA al final de la imagen, objcopy reordena la sección, actualiza
`SizeOfImage` y mantiene `Subsystem = EFI application`. Los detalles del
parser y del contrato están en
[`kernel-libs/docs/tecnica.md`](../../../libs/docs/tecnica.md) §6 y el
constructor reproducible en
[`kernel-tests/qemu/build-kbi.sh`](../../../tests/qemu/build-kbi.sh).

El initramfs oficial de `kernel-packaging` (`initramfs/init.c`) completa el
arranque tras montar el root ext4: copia `/etc/resolv.conf` del initramfs a
`/mnt/etc/resolv.conf` (para que el rootfs tenga la DNS activa), monta
proc/sysfs/cgroup2/devtmpfs/devpts/tmpfs, hace `chroot("/mnt")` y ejecuta
systemd con un `argv` terminado en NULL. El defecto anterior sin terminador
NULL causaba `execve` rc=-14.

## Inventario ACPI y DMAR (F5)

`kernel/src/acpi.rs` es el único consumidor de ACPI del arranque. `kernel_main`
lo llama una vez, después de construir las page tables y antes de inicializar el
timer:

```text
kernel: acpi rsdp=0x...
kernel: acpi fadt ok
kernel: acpi madt cpus=N entries=N
kernel: acpi mcfg entries=N
kernel: acpi tables=N dsdt=yes|no ssdt=N
kernel: iommu dmar units=N        (con -device intel-iommu)
kernel: iommu dmar none           (sin DMAR)
```

`probe(rsdp)` lee el RSDP desde el mapa físico identidad (20 bytes para ACPI
1.0, 36 para ACPI 2.0+, según el byte de revisión 15) y hace dos recorridos del
mismo XSDT/RSDT con `read_table`, que valida longitud (≤ 1 MiB) y checksum:

1. El recorrido histórico de MADT/MCFG/FACP que alimenta `smp::park` y el
   timer. No cambia: `kernel: acpi madt cpus=... entries=...`,
   `kernel: acpi mcfg entries=...` y `kernel: acpi fadt ok` conservan su
   semántica. El recorrido también anota si existe una entrada DMAR.
2. `AcpiTables::parse(rsdp, |addr| read_table(addr))` de `kernel-drivers`.
   Publica `kernel: acpi tables=N dsdt=yes|no ssdt=N` (tablas de raíz con
   cabecera válida, DSDT resuelto por `X_DSDT`/DSDT/raíz y número de SSDT) y
   `kernel: iommu dmar units=N`, donde `N` es el número de DRHD. Sin DMAR
   escribe `kernel: iommu dmar none`.

Un fallo de descubrimiento no detiene el arranque: se registra
`kernel: acpi error tables <tag>` (y `kernel: iommu error dmar` si la entrada
DMAR existía) y el kernel sigue con el timer/APs que hubiera podido obtener o
con el fallback UP documentado. Un RSDP ausente escribe `kernel: acpi none` y
`kernel: iommu dmar none`; un RSDP/raíz inválidos dejan las líneas
`acpi invalid`/`rsdp error`/`root error` de siempre.

Límites: de FACP, DSDT y SSDT solo se conserva dirección y longitud validada;
sus payloads se escanean con el intérprete AML mínimo (`kernel-drivers`),
que resuelve `\_S5`/`_CRS`/`_PRT`/`_DSM`. Del DMAR se parsean DRHD, RMRR,
ATSR, `include_pci_all`, segmentos y device scopes; `src/iommu.rs` programa VT-d
con dominio identidad, tablas de contexto/segundo nivel, fault records, IOTLB
por QI, interrupt remapping y dominios por BDF (`kernel: iommu remap ok`,
`kernel: iommu ir ok`, `kernel: iommu domains=N`). Faltan ATS, aislamiento DMA
estricto por dispositivo, reserva efectiva de RMRR y liberación dinámica de
dominios. El gate de QEMU es `qemu/iommu-smoke.py` (inventario/remap con y sin
`-device intel-iommu`) e `iommu-ir-smoke.py` (IR y dominios por BDF con e1000e);
`IOMMU=1` los añade a la matriz.

## KMA-M0..M3 en el arranque

`kernel/src/kma.rs` embebe `demo.kmod`, `demo-imports.kmod` y `demo-bad.kmod`
y usa `KmaManager` bajo `with_frames` justo después de `smp::park` y antes de
virtio-blk. El cargador del TCB parsea el ELF con `repos/libs/kma`,
verifica firma Ed25519/keyring/revocación y ABI/`vermagic`, planifica
`.text`/`.rodata`/`.data`/`.bss`/`.kma.meta`, aplica las relocaciones locales y
mapea la imagen en un slot de 1 GiB dentro del PML4 288 con W^X. El demo se
carga, inicializa (`0x4b4d41`), se referencia para comprobar `Busy`, se libera
y se descarga con `exit`/teardown; `demo-imports.kmod` valida imports/exports y
`demo-bad.kmod` se rechaza antes de mapear (`kernel: kma tampered=rejected`).

El arranque no depende del módulo: un error de parseo, relocación, mapeo,
firma, `init` o descarga se registra como `kernel: kma error ...` y el kernel
continúa. No hay descarga en caliente con SMP real ni exposición de stats por
`/proc`/sysfs. El contrato completo está en
`kernel-core/docs/tecnica/06-kma-m3.md`; el smoke es
`repos/tests/qemu/kma-smoke.py`.

## Entrada de syscalls

La entrada nativa `syscall` con retorno por `iretq` está activa en
`kernel-core`: `init_syscall` prepara el área GS, la pila estática de kernel y,
en bare metal, programa `EFER.SCE`, `STAR`, `LSTAR` y `FMASK`. El stub construye
un `InterruptFrame` canónico de 22 palabras y comparte el camino de retorno con
las excepciones/IRQ, de modo que `rcx` y `r11` quedan como registros reales
(prerrequisito de la preempción por timer). `set_syscall_handler` registra
el dispatcher del crate `kernel`. El gate `int 0x80` se conserva como puente
mínimo neutral: `set_int80_hook`/`clear_int80_hook` (`Int80Hook = fn(&mut
InterruptFrame)`) delegan en la personalidad; sin hook ni handler, escribe
`KernelError::NotSupported.as_status()` y también retorna por `iretq`. No hay
constantes ni consola Linux en `kernel-core`.

`dispatch(nr, a1..a6)` recibe los registros crudos y devuelve un `i64` (valor o
`-errno`). La tabla siguiente resume el contrato implementado.

## Tabla de syscalls

| Syscall | Comportamiento |
|---|---|
| `read` (0) | usa `fd_read` sobre el objeto del fd: consola si tiene `read` (aplica la disciplina canónica `ICANON`/`ECHO`/`ICRNL`/`ISIG`, bloquea con `Pending::ConsoleRead` hasta completar la línea o recibir bytes en modo no canónico), fichero VFS con su offset, extremo de lectura de pipe, eventfd (8 bytes LE) o socket (TCP/UDP/UNIX/ICMP/netlink); en un pipe vacío con writers bloquea con `Pending::PipeRead` (o `-EAGAIN` con `O_NONBLOCK`), sin writers devuelve 0 (EOF); un eventfd con contador cero bloquea con `Pending::EventfdRead` (o `-EAGAIN` con `EFD_NONBLOCK`); un socket sin datos bloquea con `Pending::NetRead` o devuelve `-EAGAIN` si el socket es no bloqueante; `len == 0` devuelve 0 salvo en eventfd, que exige 8 bytes (`-EINVAL`); fd cerrado o no legible `-EBADF` |
| `write` (1) | usa `fd_write`: consola si tiene `write`, fichero VFS con su offset, extremo de escritura de pipe, eventfd (suma 8 bytes LE) o socket; un pipe lleno bloquea con `Pending::PipeWrite` (o `-EAGAIN` con `O_NONBLOCK`), sin readers devuelve `-EPIPE` y encola `SIGPIPE`; un eventfd que supera `u64::MAX - 1` devuelve `-EAGAIN`; admite escritura parcial; fd cerrado o no escribible `-EBADF` |
| `pipe` (22), `pipe2` (293) | crea un pipe anónimo de 4 KiB; instala read end y write end en los dos fds libres más bajos; `pipe2` acepta solo `O_CLOEXEC` (0o2000000) y `O_NONBLOCK` (0o4000), otro flag `-EINVAL`; valida el buffer de dos `i32` LE (`-EFAULT`) antes de instalar y devuelve 0 |
| `eventfd` (284), `eventfd2` (290) | crea un contador de 64 bits compartido por `dup`/`fork`; `eventfd2` acepta `EFD_SEMAPHORE` (1), `EFD_NONBLOCK` (0o4000) y `EFD_CLOEXEC` (0o2000000), otro bit `-EINVAL`; `read`/`write` usan 8 bytes LE (buffers menores `-EINVAL`, mayores solo transfieren 8); una lectura normal drena el contador y `EFD_SEMAPHORE` consume 1; contador cero bloquea con `Pending::EventfdRead` o `-EAGAIN` con `EFD_NONBLOCK`; un write que supere `u64::MAX - 1` da `-EAGAIN`; `poll`/`epoll` informan `POLLIN` con contador no cero y `POLLOUT` mientras no esté lleno |
| `dup` (32) | duplica `old` en el menor fd libre (incluidos 0..=2 si están cerrados); comparte objeto y offset (o extremo de pipe); `-EBADF`/`-EMFILE` |
| `dup2` (33) | si `old == new` y es válido devuelve `new`; si no, cierra `new` e instala el objeto de `old`; `-EBADF` |
| `dup3` (292) | como `dup2` pero solo admite `O_CLOEXEC`; `old == new` o flags extra `-EINVAL`; si `new` está fuera de rango `-EBADF` |
| `ioctl` (16) | consola, nodos devtmpfs `console`/`tty` y PTY: `TIOCGWINSZ`/`TIOCSWINSZ` leen o fijan el `WinSize` real (un cambio emite `SIGWINCH` al pgrp de primer plano), `TCGETS`/`TCSETS`/`TCSETSW`/`TCSETSF` usan 60 bytes y `TCGETS2`/`TCSETS2`/`TCSETSW2`/`TCSETSF2` el `termios2` de 44 bytes; `TCFLSH` (selectores 0/1/2; no-op en consola, vacía colas en PTY), `TIOCGPGRP`/`TIOCSPGRP` leen o fijan el pgrp (`i32`; en PTY se valida sesión y pgrp), `TIOCGSID` devuelve la sesión, `TIOCSCTTY`/`TIOCNOTTY` instalan o retiran el terminal de control (en consola exige líder o `arg == 1` con `CAP_SYS_ADMIN`), `TIOCVHANGUP` es no-op y `TIOCGPTN`/`TIOCSPTLCK` operan sobre el maestro; `FIONBIO` fija `O_NONBLOCK` en cualquier descriptor y `FIONREAD` devuelve los bytes disponibles en pipes, sockets y eventos inotify en cola; en ficheros regulares `FICLONE` (`0x40049409`, entero `src_fd`) y `FICLONERANGE` (`0x4020940d`, `struct file_clone_range` de 32 bytes) clonan por copia independiente con offsets/longitud (`src_length=0` hasta EOF) en bloques de hasta 1 MiB con búfer en heap (sin copia por 4 KiB), validan acceso/`EISDIR`/`EINVAL`/`EBADF`/`EOPNOTSUPP` y rechazan solapamientos en el mismo inodo; otro ioctl de fichero `-ENOTTY`, cerrado `-EBADF`, puntero inválido `-EFAULT` |
| `readv` (19) | `iovcnt <= 1024`; valida todos los iovecs/buffers antes de transferir. En sockets lee un mensaje en un buffer contiguo (tope 256 KiB) y lo reparte entre los iovecs, sin partir datagramas; en el resto delega en la ruta por iovec de `io.rs` (un pipe vacío devuelve `-EAGAIN`) |
| `writev` (20) | `iovcnt <= 1024`; valida todos los iovecs/buffers. En `AF_UNIX` `SOCK_DGRAM`/`SOCK_SEQPACKET` reúne todos los iovecs en un único datagrama (`EMSGSIZE` si supera el límite) y en streams copia el prefijo que cabe; en el resto delega en la ruta por iovec de `io.rs`; `-EINVAL`/`-EFAULT`/`-EBADF` |
| `quotactl_fd` (443) | valida el fd abierto (`EBADF`) y el tipo de cuota del `cmd` (`EINVAL` si `type >= 3`, truncando `fd`/`cmd` a 32 bits); los filesystems sin operaciones de cuota devuelven `-ENOSYS`, igual que Linux sobre tmpfs/ext4 sin cuota |
| `pwrite64` (18) | escribe con `fd_pwrite` en un fichero regular sin mover el cursor; offset negativo `-EINVAL`, fd no escribible `-EBADF`, descriptor de flujo `-ESPIPE`; un offset más allá de EOF extiende con ceros |
| `preadv` (295), `pwritev` (296) | variantes posicionales de `readv`/`writev`; el offset x86_64 es el cuarto argumento completo (glibc pasa 0 en el quinto); validan offset, fd e iovecs antes de transferir, avanzan el offset por iovec y usan `fd_pread`/`fd_pwrite` sin tocar el cursor; transferencia corta termina el bucle |
| `open` (2) | `open(path, flags, mode)`; equivale a `openat(AT_FDCWD, ...)` |
| `close` (3) | cierra cualquier fd abierto, incluidos 0..=2; un fd ya cerrado o fuera de `0..FD_MAX` devuelve `-EBADF` |
| `unlink` (87) | resuelve la ruta contra el cwd y llama a `vfs::unlink`; ext4 devuelve `-EROFS`; en overlay, borrar una entrada lower crea el whiteout `.wh.<name>` en upper; `-ENOENT`/`-EISDIR`/`-EFAULT` |
| `unlinkat` (263) | `(dirfd, path, flags)`: `AT_FDCWD` o un `dirfd` de directorio real (una ruta absoluta ignora el descriptor); `AT_REMOVEDIR` (0x200) llama a `rmdir`, el resto a `unlink`; flags desconocidos `-EINVAL`; fd cerrado `-EBADF`, no directorio `-ENOTDIR`; `-EFAULT`/`-ENOENT`/`-ENOTEMPTY` |
| `mkdir` (83), `mkdirat` (258) | crea un directorio con `mode & 0o7777` (el `umask` no se aplica todavía); `AT_FDCWD` o un `dirfd` de directorio real (una ruta absoluta ignora el descriptor); montaje `RDONLY` `-EROFS`; existente `-EEXIST`, padre inexistente `-ENOENT`, padre no directorio `-ENOTDIR`; `mkdir("/")` `-EEXIST` para que `mkdir -p /` funcione |
| `mknod` (133), `mknodat` (259) | crea un inodo con el tipo de `mode`: `S_IFREG` produce un fichero regular vacío y `S_IFIFO` una FIFO con nombre; `S_IFCHR`/`S_IFBLK`/`S_IFSOCK` devuelven `-EOPNOTSUPP` y otro tipo `-EINVAL`; `mode & 0o7777` conserva los permisos y `dev` se propaga al driver (tmpfs lo ignora); solo tmpfs lo implementa (overlay `-ENOSYS`, ext4 `-EROFS`); el padre debe existir y ser escribible (`-EROFS`), ruta existente `-EEXIST`, padre no directorio `-ENOTDIR`; `mknodat` comparte `resolve_dirfd` (`AT_FDCWD`, `dirfd` real, ruta absoluta que lo ignora, `-EBADF`/`-ENOTDIR`) |
| `rmdir` (84) | elimina un directorio vacío con `vfs::rmdir`; no vacío `-ENOTEMPTY`, fichero `-ENOTDIR`, `/` `-EINVAL`; ext4 `-EROFS`; no pasa por el guard `RDONLY` del VFS |
| `readlink` (89), `readlinkat` (267) | lee el payload de un inodo `S_IFLNK` (sin NUL) y copia hasta `bufsize`; `bufsize == 0` `-EINVAL`; no symlink `-EINVAL`; `AT_FDCWD` o `dirfd` de directorio real (una ruta absoluta ignora el descriptor); fd cerrado `-EBADF`, no directorio `-ENOTDIR`; el path walk no sigue el enlace |
| `symlink` (88), `symlinkat` (266) | crea un symlink con el target copiado; target vacío, con NUL o mayor que `MAX_PATH_LEN` `-EINVAL`; entrada existente `-EEXIST`; tmpfs y overlay lo implementan (overlay escribe en upper y retira el whiteout); ext4 `-EROFS`; montaje `RDONLY` `-EROFS`; `symlinkat` acepta `dirfd` real |
| `link` (86), `linkat` (265) | crea un hard link a un inodo existente; directorio `-EPERM`; tmpfs incrementa `nlink` y revierte la entrada si falla; `AT_SYMLINK_FOLLOW` se acepta pero no se sigue el symlink; otro flag `-EINVAL`; `linkat` acepta `dirfd` reales en ambos lados; tmpfs y overlay (el overlay materializa el target lower con copy-up y los alias lower no copiados no se unifican); ext4 `-EROFS`; cruce de filesystems `-EXDEV` cuando ambos `cache_id` están disponibles |
| `rename` (82), `renameat` (264) | rename con `take_child`/`put_child`: mismo path o dos enlaces al mismo inodo son no-op, destino no directorio se `unlink`a y directorio vacío se `rmdir`a; el origen se restaura si falla la inserción; `renameat` acepta `dirfd` reales; sin ciclos ni validación completa de tipos; tmpfs y overlay de ficheros (el overlay hace copy-up del origen lower-only y deja whiteout del nombre anterior); el rename de directorios en overlay devuelve `-EXDEV`; cruce de filesystems `-EXDEV` cuando ambos `cache_id` están disponibles |
| `chmod` (90), `fchmod` (91), `fchmodat` (268) | fija los bits `mode & 0o7777` conservando el tipo; exige ser owner o `CAP_FOWNER` (`-EPERM`); ruta en montaje `RDONLY` `-EROFS`; `fchmodat` acepta `dirfd` real y una ruta absoluta ignora el descriptor; overlay hace copy-up del fichero, symlink o directorio; `fchmod` usa el inodo del fd y no pasa por el guard de montaje |
| `fchmodat2` (452) | `(dirfd, path, mode, flags)`; admite `AT_EMPTY_PATH` (0x1000) para aplicar `set_mode` sobre el fd de `dirfd` y `AT_SYMLINK_NOFOLLOW` (0x100); flags desconocidos `-EINVAL`; `fchmod_opath` de systemd lo usa para conservar permisos al crear `/etc/group`; la mutación depende de `Inode::set_mode` (tmpfs, overlay y ext4 con override en memoria lo implementan; ext4 RO devuelve `-EROFS`) |
| `chown` (92), `lchown` (94), `fchown` (93), `fchownat` (260) | fija uid/gid; `-1` deja el campo intacto; `lchown` no sigue el enlace final y `fchown` usa el inodo del fd; `fchownat` acepta `AT_SYMLINK_NOFOLLOW` y `dirfd` real; overlay hace copy-up con los mismos metadatos; exige owner o `CAP_CHOWN`/`CAP_FOWNER` (cambiar uid o gid requiere `CAP_CHOWN` o grupo permitido, `-EPERM`); ruta en montaje `RDONLY` `-EROFS`, `fchown` va directo al inodo |
| `utimensat` (280) | fija `atime`/`mtime` desde dos `Timespec`; `UTIME_OMIT` deja el campo y `times == NULL` guarda `{0,0}`; en la forma de ruta `UTIME_NOW` también se guarda como `{0,0}` en esta fase, mientras que `utimensat(fd, NULL, times, 0)` (`futimens`) aplica los tiempos explícitos al inodo abierto; los valores explícitos no validan `tv_nsec`; solo `AT_SYMLINK_NOFOLLOW`; en la forma de ruta, `dirfd` real y ruta absoluta ignora el descriptor; overlay hace copy-up preservando el campo omitido; sin `AT_EMPTY_PATH`; montaje `RDONLY` `-EROFS` |
| `setxattr` (188)…`fremovexattr` (199) | xattrs de inodo; las variantes `l*` no siguen el symlink final y `f*` usan el inodo del fd; nombres vacíos `-EINVAL` y mayores que `NAME_MAX` (255) `-ERANGE`; valor o lista por encima de 64 KiB `-E2BIG`; `XATTR_CREATE`/`XATTR_REPLACE` (ambos o desconocidos `-EINVAL`); `size == 0` consulta la longitud, buffer corto `-ERANGE`, puntero inválido `-EFAULT`; atributo ausente `-ENODATA`; tmpfs (`user.*`, presupuesto de 64 KiB por inodo) y overlay (get/list del backing efectivo; set/remove con copy-up y copia de los xattrs lower en ficheros y symlinks); ext4/cpio/devfs/procfs/sysfs `-EOPNOTSUPP`; `set*`/`remove*` de ruta en montaje `RDONLY` `-EROFS` |
| `stat` (4), `lstat` (6) | resuelven la ruta contra el cwd y escriben `struct stat` (144 bytes); el path walk sigue symlinks en `stat` y en los componentes intermedios, mientras `lstat` deja el enlace final sin resolver; ruta vacía `-EINVAL`, inexistente `-ENOENT`, buffer inválido `-EFAULT` |
| `fstat` (5) | consola/PTY: caracter ficticio `S_IFCHR\|0o620` con ino `fd+1` o número de par, tamaño 0 y metadata por defecto; pipe/epoll y FIFO abierta: FIFO `S_IFIFO\|0o600`, tamaño 0; fichero: `metadata_for(inode)` con uid/gid/nlink/timestamps reales en tmpfs y overlay; fd cerrado `-EBADF` |
| `access` (21) | `vfs::access_path_mode` sobre la ruta resuelta contra el cwd: comprueba existencia y DAC POSIX (R/W/X, root/capabilities) con las credenciales del proceso; devuelve 0 o `-EACCES`/`-ENOENT` |
| `newfstatat` (262) | `(dirfd, path, buf, flags)`: `AT_FDCWD` resuelve contra el cwd, un `dirfd` de directorio real resuelve la ruta relativa contra su ruta absoluta y una ruta absoluta ignora el descriptor; path vacío + `AT_EMPTY_PATH` (0x1000) -> `stat_fd(dirfd)`; fd cerrado `-EBADF`, no directorio `-ENOTDIR`; `AT_SYMLINK_NOFOLLOW` (0x100) usa `lstat_path`; escribe `struct stat` |
| `faccessat` (269) | `(dirfd, path, mode)` con la misma resolución que `newfstatat`, sin buffer; sin flags, path vacío `-ENOENT` |
| `getcwd` (79) | copia el cwd absoluto relativo a la raíz lógica del proceso (sin prefijo `chroot`) + NUL; `size < len+1` `-ERANGE`, buffer inválido `-EFAULT`; devuelve la longitud incluido el NUL |
| `chdir` (80) | resuelve contra cwd, exige `S_IFMT == S_IFDIR` con `vfs::stat_path` y guarda el cwd normalizado; `-ENOTDIR`/`-ENOENT`/`-EFAULT`/`-ENAMETOOLONG` |
| `fchdir` (81) | valida `fd` con `fd_dir_path`: cerrado/fuera de rango `-EBADF`, no directorio `-ENOTDIR`, objeto interno sin ruta `-EINVAL`; `fchdir_target` exige ruta absoluta y descendiente del `chroot` (`-ENOENT` fuera, `-EINVAL` relativa) y guarda el cwd global canónico |
| `mremap` (25) | `(old_address, old_size, new_size, flags, new_address)` sobre la región alta y una única VMA; flags `MAYMOVE`/`FIXED`/`DONTUNMAP`, `FIXED` exige `MAYMOVE` y no solapar el origen, `DONTUNMAP` solo anónimo privado con `new_size == old_size`; crece/encoge en sitio o mueve PTE; `DONTUNMAP` copia a frames nuevos y conserva el origen (sin userfaultfd); errores `EINVAL`/`EFAULT`/`ENOMEM` |
| `splice` (275) | `pipe -> fichero`, `fichero -> pipe` y `pipe -> pipe` en trozos de 4 KiB; ambos ficheros `-EINVAL`; offsets explícitos solo en ficheros (`-ESPIPE` en pipes) y se actualizan al total asentado; flags `MOVE=1`/`NONBLOCK=2`/`MORE=4`/`GIFT=8` (hints); EOF devuelve lo transferido; sin `Pending::Splice`, un pipe bloqueante sin progreso devuelve `-EAGAIN` en vez de dormir; no hay `tee` |
| `ioprio_set` (251), `ioprio_get` (252) | `which` 1 `WHO_PROCESS`, 2 `WHO_PGRP`, 3 `WHO_USER` (`who` con signo; `0` = actual); word `class << 13 \| data`: `NONE` (data 0), `BE`/`RT` niveles `0..=7`, `IDLE` ignora data; `RT` sin `CAP_SYS_ADMIN` `-EPERM`; cambiar otro proceso exige `CAP_SYS_NICE` o uid/euid/suid coincidente `-EPERM`; bits > 16/clase desconocida/selector `-EINVAL`, sin objetivo `-ESRCH`; valor por PID en tabla lateral (por defecto 0) y heredado por `fork`/`clone_thread` con `inherit_priority` |
| `lseek` (8) | `lseek(fd, offset i64, whence)`; `SET`/`CUR`/`END`; fichero VFS; consola y pipes `-ESPIPE`; posición negativa `-EINVAL` |
| `sendfile` (40) | `in_fd` y `out_fd` deben estar abiertos; copia en trozos de 4 KiB con `fd_read`/`fd_write` (consola o fichero según el objeto); `count` limitado a 1 MiB; si `offset != NULL` lee en esa posición, restaura el cursor del descriptor y escribe la nueva posición en `*offset` (i64 LE); si es nulo usa y avanza el cursor; `-EBADF`/`-EFAULT`/`-EINVAL`; tras transferencia parcial devuelve el total |
| `fsync` (74), `fdatasync` (75) | validan el fd con `fd_inode`: un fichero devuelve 0, un fd cerrado `-EBADF` y un descriptor sin inodo (consola, pipe, PTY o socket) `-EINVAL`; no hay flush explícito porque el VFS escribe de forma síncrona y no se envía `Tfsync` al 9p |
| `sync` (162) | devuelve 0: todos los filesystems soportados escriben de forma síncrona y los barriers de ext4 alcanzan el `BlockDevice::flush` (NVMe emite FLUSH); existe para `sync(1)` y fixtures |
| `socket` (41) | `AF_INET` (2): `SOCK_DGRAM` instala `UdpSocket` y `SOCK_STREAM` `TcpSocket`, ambos con `SOCK_CLOEXEC`/`SOCK_NONBLOCK` aplicados al descriptor y al socket; `AF_UNIX` (1): `SOCK_STREAM`, `SOCK_DGRAM` y `SOCK_SEQPACKET` (5), con los mismos flags; `AF_NETLINK` (16): `SOCK_RAW`/`SOCK_DGRAM` con `NETLINK_ROUTE` (0), `NETLINK_KOBJECT_UEVENT` (15) o `NETLINK_GENERIC` (16, controlador mínimo); protocolo o tipo no soportado `-EPROTONOSUPPORT`/`-ESOCKTNOSUPPORT` (tipo UNIX desconocido `-EINVAL`); otra familia `-EAFNOSUPPORT`; devuelve el fd |
| `connect` (42) | `sockaddr_in` de 16 bytes (`sin_family` en orden de host, `sin_port`/`sin_addr` en red); UDP fija el peer y enlaza un puerto efímero si hace falta; TCP hace apertura activa y drena la pila hasta el handshake con un límite acotado (`-EAGAIN`/`-ECONNREFUSED`); longitud corta `-EINVAL`, puntero nulo `-EFAULT`, familia distinta `-EAFNOSUPPORT`, fd no socket `-ENOTSOCK` |
| `accept` (43) | `accept`/`accept4` sobre listeners TCP y `AF_UNIX` stream/seqpacket; `accept4` acepta `SOCK_CLOEXEC`/`SOCK_NONBLOCK` para el descriptor nuevo; cola vacía con listener no bloqueante `-EAGAIN`, bloqueante con `Pending::NetAccept`; `addr` nulo suprime el peer; completion escribe `sockaddr_in` (TCP) o `sockaddr_un` (UNIX); no listener `-EINVAL`, datagrama `-EOPNOTSUPP` |
| `sendto` (44) | UDP: `sockaddr` obligatorio, sin él `-ENOTCONN`; TCP: `sockaddr` nulo escribe en el stream conectado y uno no nulo `-EISCONN`; netlink: `sockaddr_nl` opcional (nulo = kernel), unicast por `nl_pid` (`-ECONNREFUSED` si no existe o se cerró, `-EAGAIN` si la cola está llena) y multicast por `nl_groups` (grupos 1/2/3 en uevent; excluye al emisor; colas llenas descartan); `CAP_NET_ADMIN` salvo destino `(0,0)`; `flags` acepta `MSG_DONTWAIT`/`MSG_NOSIGNAL`; devuelve los bytes enviados |
| `recvfrom` (45) | UDP: devuelve el origen en `sockaddr_in`; TCP: ignora `sockaddr`/`addrlen` y lee el stream; netlink: copia un datagrama y escribe `sockaddr_nl` de origen (`nl_pid` emisor y `nl_groups` del grupo destino; kernel 0/1), cola vacía `-EAGAIN`; `flags` acepta `MSG_DONTWAIT`/`MSG_NOSIGNAL`/`MSG_CMSG_CLOEXEC`; en TCP `MSG_PEEK` copia sin consumir (necesario para wget), y en netlink `MSG_PEEK`/`MSG_PEEK|MSG_TRUNC` devuelven `datagram_len` sin consumir; en UDP/otras familias `MSG_PEEK` y desconocidos `-EINVAL`; valida el buffer antes de dormir |
| `sendmsg` (46) | cableado en `syscall/mod.rs`; `struct msghdr`, iovecs y control. IPv4 TCP: `msg_name` nulo, `SCM_RIGHTS`/`SCM_CREDENTIALS` rechazados (`-EINVAL`), iovecs validados y hasta 256 KiB reunidos; la escritura puede ser parcial (un MSS por llamada). IPv4 UDP: `sockaddr_in` explícito o peer conectado, control sin credenciales/derechos y datagrama de hasta 256 KiB. `AF_UNIX`: datagrama a `sockaddr_un` pathname/abstract (acepta pathname sin NUL final usando todos los bytes de `sun_path`) o peer conectado (`ENOENT`/`EDESTADDRREQ`/`ENOTCONN`/`EPROTOTYPE`/`EINVAL`/`EFAULT`), stream y seqpacket al peer conectado; stream copia como mucho `UNIX_STREAM_CAPACITY` y devuelve escritura parcial (sin tope de 256 KiB), datagrama y seqpacket conservan sus límites (`EMSGSIZE`); `SCM_RIGHTS` clona referencias compartidas del `FdObject` del emisor (sin slots ocultos ni dependencia de su `RLIMIT_NOFILE`; validación `EBADF`, máximo 253, payload vacío/desalineado `-EINVAL`) y las adjunta al datagrama, al mensaje seqpacket o al primer byte del stream para que el receptor las instale (respetando su `RLIMIT_NOFILE`, con `MSG_CTRUNC` si no caben), compartiendo el mismo `FdObject`, también cross-slot; `SCM_CREDENTIALS` explícito se valida contra el emisor y viaja con el mensaje o el primer byte del stream. `AF_NETLINK`: `sockaddr_nl`, unicast/multicast, `SCM_CREDENTIALS` explícito contra el emisor, `SCM_RIGHTS` `-EINVAL` y límite `RECVMSG_MAX_BYTES` (256 KiB) |
| `sendmmsg` (307) | `(fd, msgvec, vlen, flags)`: reutiliza la ruta de `sendmsg` por cada `struct mmsghdr` de 64 bytes (`msghdr` + `msg_len` en offset 56); `vlen` se recorta a `UIO_MAXIOV` (1024), escribe el número de bytes en `msg_len` por mensaje enviado y devuelve la cuenta; el error de la primera entrada se devuelve tal cual y un fallo posterior conserva el lote ya enviado; valida flags, fd y punteros de usuario (`EFAULT`) |
| `recvmsg` (47) | todas las familias: reparte iovecs, escribe el nombre de origen (`sockaddr_nl`, `sockaddr_un`/`sockaddr_in`), valida el control (`controllen > INT_MAX` `-EINVAL`; puntero nulo/inválido `-EFAULT`), añade `SCM_CREDENTIALS` en netlink/AF_UNIX con `SO_PASSCRED`, `SCM_RIGHTS` en `AF_UNIX` (instala hasta los fds que caben en el buffer restante como referencias al mismo `FdObject` compartido, también cross-slot, con `O_CLOEXEC` bajo `MSG_CMSG_CLOEXEC`, marca `MSG_CTRUNC` y cierra los no entregados), cmsgs de timestamp OLD/NEW y `NETLINK_PKTINFO` (`source_groups`) si el socket netlink activa la opción; en netlink `MSG_PEEK`/`MSG_TRUNC` no consumen y devuelven `datagram_len`; en `AF_UNIX` seqpacket consume un mensaje y marca `MSG_TRUNC` si el buffer lo trunca; datos truncados `MSG_TRUNC` |
| `shutdown` (48) | `how` 0 (`SHUT_RD`) descarta la cola y devuelve EOF en streams/seqpacket UNIX; 1/2 (`SHUT_WR`/`SHUT_RDWR`) envían FIN en TCP, marcan EOF/`EPIPE` en streams/seqpacket UNIX y son no-op en UDP; `how > 2` `-EINVAL` |
| `bind` (49) | IPv4 solo `0.0.0.0` o `10.0.2.15`; otra IP `-EADDRNOTAVAIL`; puerto 0 reserva uno efímero; socket ya enlazado `-EINVAL`; puerto ocupado `-EADDRINUSE`. Netlink: guarda `nl_pid`/`nl_groups`; `nl_pid = 0` autobind único no nulo; pid duplicado en otro socket del mismo protocolo `-EADDRINUSE`; rebind con pid 0 conserva el pid; `KOBJECT_UEVENT` acepta máscaras 1/2/3 y rechaza otros bits con `-EINVAL`; al incluir el grupo 1 reproduce el snapshot de inventario |
| `listen` (50) | listeners TCP y `AF_UNIX` stream/seqpacket (previa `bind` UNIX); backlog recortado; la notificación inotify del nodo Unix se emite al pasar a `LISTEN`; el `rename` de un nodo socket actualiza el registro de nombres; datagrama `-EOPNOTSUPP`, UNIX sin enlazar `-EINVAL` |
| `getsockname` (51) | IPv4 escribe `sockaddr_in` local y `addrlen = 16`; netlink escribe `sockaddr_nl` local (pid/grupos) y `addrlen = 12`; `sockaddr` nulo, `addrlen_ptr` nulo o buffer inválido `-EFAULT`; capacidad corta `-EINVAL` |
| `getpeername` (52) | escribe el peer fijado por `connect`; sin peer `-ENOTCONN`; mismos errores de buffer que `getsockname` |
| `setsockopt` (54) | `SOL_SOCKET` (timestamps OLD/NEW, `SO_TIMESTAMPING` de 4/8 bytes, `SO_PASSRIGHTS`, `SO_PASSPIDFD`, `SO_ATTACH_FILTER`/`SO_DETACH_FILTER`, `SO_RCVBUF`/`SO_SNDBUF` con duplicado y mínimos Linux, `SO_RCVBUFFORCE`/`SO_SNDBUFFORCE` con `CAP_NET_ADMIN`), `IPPROTO_IP`/`IP_TOS`, `IPPROTO_TCP`/`TCP_NODELAY` y `SOL_NETLINK` (`NETLINK_ADD_MEMBERSHIP`/`DROP_MEMBERSHIP` y booleanas `PKTINFO`/`BROADCAST_ERROR`/`NO_ENOBUFS`/`LISTEN_ALL_NSID`/`CAP_ACK`/`EXT_ACK`/`GET_STRICT_CHK`); valida tamaños y punteros y devuelve `EPERM` en `*BUFFORCE` sin capacidad |
| `getsockopt` (55) | `SOL_SOCKET`: `SO_ERROR` (0), `SO_TYPE` (`SOCK_DGRAM`/`SOCK_STREAM`/`SOCK_SEQPACKET`), `SO_DOMAIN` (`AF_INET`/`AF_UNIX`/`AF_NETLINK`), `SO_PROTOCOL`, `SO_ACCEPTCONN`, `SO_RCVBUF`/`SO_SNDBUF` (valor duplicado), opciones guardadas, timestamps OLD/NEW (incluido `SO_TIMESTAMPING` de 8 bytes), `SO_PASSPIDFD`, `SO_PASSRIGHTS`, `SO_PEERCRED` en `AF_UNIX` (`struct ucred` de 12 bytes; ceros si no se conoce el peer) y `SO_PEERGROUPS` (`gid_t` suplementarios, `ERANGE` si el buffer es corto y `ENOTCONN` sin peer); `SOL_NETLINK`: `NETLINK_LIST_MEMBERSHIPS` y booleanas de `setsockopt`; escribe el tamaño exacto y fija `optlen`; nivel/opción desconocidos `-ENOPROTOOPT`, `optlen` corto o inválido `-EINVAL`/`-EFAULT`, fd no socket `-ENOTSOCK` |
| `socketpair` (53) | crea un par `AF_UNIX` conectado `SOCK_STREAM`, `SOCK_DGRAM` o `SOCK_SEQPACKET` con `SOCK_CLOEXEC`/`SOCK_NONBLOCK`; escribe los dos fds en `sv`; dominio/tipo/protocolo inválidos `-EINVAL`/`-EPROTONOSUPPORT`, puntero nulo `-EFAULT` |
| `fallocate` (285) | `(fd, mode, offset, len)`: solo ficheros regulares escribibles (el modo de acceso se fija al abrir el fd; no se revalida DAC tras un `fchmod`); `mode=0` extiende el inode con ceros hasta `offset+len`, `FALLOC_FL_KEEP_SIZE=1` valida y no cambia el tamaño; otros modos `-EOPNOTSUPP`; argumentos negativos/len no positivo `-EINVAL`, fd no regular o de solo lectura `-EBADF`, overflow `-EFBIG` |
| `mount` (165) | `(source, target, fstype, flags, data)`: opera en el namespace de montaje del proceso llamante; `source` nulo -> `""`; `fstype` nulo habilita `MS_BIND`/`MS_REC` (fichero o directorio, tipos coincidentes), `MS_MOVE`, `MS_REMOUNT` (solo flags mutables) y propagación (`MS_SHARED`/`MS_SLAVE`/`MS_PRIVATE`/`MS_UNBINDABLE`, no-op con target existente); sin `fstype` ni operación `-EINVAL`; `data` se copia (máx 4096 bytes) y con `tmpfs` se aplica con `mount_fs_with_data` (`mode=`/`size=`); con `fstype`, `target` absoluto y directorio existente, drivers `proc` (fuerza `RDONLY`), `tmpfs`, `devtmpfs`, `devpts`, `sysfs`, `cgroup2`, `overlay` y `ext4` (fuente `/dev/vda1` o `vda1` en el registro de devfs, siempre `RDONLY`; fuente vacía/extra/no registrada `-ENODEV`); otro `fstype` `-ENODEV`; mapea `MS_RDONLY`(1)/`MS_NOSUID`(2)/`MS_NODEV`(4)/`MS_NOEXEC`(8)/`MS_RELATIME`(1<<21)/`MS_NOATIME`(1024)/`MS_NODIRATIME`(2048)/`MS_SYNCHRONOUS`(16)/`MS_MANDLOCK`(64); target ya montado se sobremonta (último gana, sin `-EEXIST`) |
| `umount2` (166) | `(target, flags)`: `MNT_DETACH` elimina el montaje y sus hijos; `MNT_FORCE` se acepta como umount normal y `UMOUNT_NOFOLLOW` como no-op; flags desconocidos `-EINVAL`; `/` `-EBUSY`, target sin montaje `-ENOENT`, umount normal con hijos `-EBUSY` |
| `open_tree` (428) | `(dfd, path, flags)`: referencia el montaje existente o, con `OPEN_TREE_CLONE=1`, clona un `DetachedMountTree` (requiere `CAP_SYS_ADMIN`) que `move_mount` puede adjuntar; acepta `OPEN_TREE_CLOEXEC`, `AT_RECURSIVE`, `AT_EMPTY_PATH` y `AT_SYMLINK_NOFOLLOW`; flags desconocidos `-EINVAL` |
| `fspick` (433) | devuelve `-EOPNOTSUPP` honesto para que systemd use un fallback clásico |
| `mount_setattr` (442) | `(dfd, path, flags, uattr, usize)`: aplica `MOUNT_ATTR_*` (`RDONLY`, `NOSUID`, `NODEV`, `NOEXEC`, atime, `NOSYMFOLLOW`) con `AT_RECURSIVE`/`AT_EMPTY_PATH`/`AT_SYMLINK_NOFOLLOW`, por ruta o por fd de montaje; `propagation != 0`, `IDMAP`/`userns_fd` y atributos desconocidos se rechazan (`-EINVAL`); `fspick` queda en `-EOPNOTSUPP` |
| `move_mount` (429) | `(from_dfd, from_path, to_dfd, to_path, flags)`: adjunta un montaje de `fsmount`/`open_tree` (fd de montaje + `from_path` vacío + `MOVE_MOUNT_F_EMPTY_PATH=4`) o mueve un montaje existente por ruta; destino resuelto con `to_dfd` (`AT_FDCWD`/dirfd) o `MOVE_MOUNT_T_EMPTY_PATH=0x40`; exige target existente y directorio (`-ENOENT`/`-ENOTDIR`), rechaza `/` y `MOVE_MOUNT_BENEATH`/flags desconocidos con `-EINVAL` (fallback de systemd); el fd de montaje se consume (segundo move `-EINVAL`) |
| `fsopen` (430) | `(fs_name, flags)`: acepta `"tmpfs"`, `"proc"` y `"sysfs"` (`-ENODEV` para otro); `FSOPEN_CLOEXEC=1`; requiere `CAP_SYS_ADMIN`; devuelve fd de contexto `FdObject::FsContext`; `-EFAULT`/`-EINVAL` |
| `fsconfig` (431) | `(fd, cmd, key, value, aux)`: enum Linux `SET_FLAG=0`/`SET_STRING=1`/`SET_BINARY=2`/`SET_PATH=3`/`SET_PATH_EMPTY=4`/`SET_FD=5`/`CMD_CREATE=6`/`CMD_RECONFIGURE=7`/`CMD_CREATE_EXCL=8`; valida punteros (`-EFAULT`) y opciones de `tmpfs` (`mode`/`size`/`uid`/`gid`/`nr_inodes`/flags) o `proc` (`hidepid`/`gid`/`subset`/flags); `CMD_CREATE` realiza el superbloque con las opciones de cadena aplicadas y `CMD_RECONFIGURE` las reaplica y actualiza flags de los montajes ya creados; tolera el número comprimido legado (5=create, 6=reconfigure) |
| `fsmount` (432) | `(fs_fd, flags, ms_flags)`: exige contexto listo; `FSMOUNT_CLOEXEC=1`; `ms_flags` con bits `MOUNT_ATTR_*` (`RDONLY=1`, `NOSUID=2`, `NODEV=4`, `NOEXEC=8`, atime y `NOSYMFOLLOW`; desconocidos/`IDMAP`/combinación inválida `-EINVAL`); crea un `FdObject::Mount` sobre la raíz realizada del contexto (tmpfs o proc) con un target interno oculto hasta `move_mount` |
| `mmap` (9) | anónimo privado o fichero en la región alta (`0x10_0000_0000..+4 GiB`, tabla de hasta 65536 VMAs bajo demanda con fusión de adyacentes compatibles); `MAP_FIXED` solo ahí; anónimo exige `MAP_PRIVATE\|MAP_ANONYMOUS` y acepta `PROT_WRITE\|PROT_EXEC` (compatibilidad Linux con libffi/`ctypes`/JIT); `MAP_SHARED\|MAP_ANONYMOUS` `-EINVAL`; fichero admite `MAP_PRIVATE` RO/RX/RW (copia privada) y `MAP_SHARED` RO/RW si el inodo declara `shared_writable` (tmpfs), rechaza `MAP_SHARED` escribible en otros inodos y rechaza W+X en fichero con `-EINVAL`; RO/RX de un inodo con `cache_sharable` y `MAP_SHARED` de tmpfs comparten página y pin por PTE; crece hacia abajo desde `USER_HIGH_MMAP_TOP` hasta `USER_HIGH_MMAP_FLOOR` (el límite del main alto), con la guard page reservada bajo la pila; `len == 0`/offset no alineado o fuera del fichero `-EINVAL`, sin hueco/frames `-ENOMEM` |
| `mprotect` (10) | valida VMA y PTEs en la región alta, materializa `PROT_NONE` si hace falta y divide VMAs; admite `PROT_WRITE\|PROT_EXEC` solo sobre VMAs anónimas privadas (RW->RWX, RX->RW y `PROT_NONE`->RWX; libffi/`ctypes`/JIT) y lo rechaza con `-EINVAL` si algún segmento es de fichero o dispositivo (sin cambios parciales); un mapeo privado pinned que pasa a RW se privatiza (copia y unpin); un `MAP_SHARED` de tmpfs a RW conserva pin y PTE `SHARED` y marca dirty; en otros inodos `MAP_SHARED` a RW `-EINVAL`; el rango bajo sigue siendo no-op |
| `msync` (26) | valida uno de `MS_SYNC`/`MS_ASYNC`, rechaza bits desconocidos/alineación y acepta `MS_INVALIDATE` no-op; hace writeback síncrono de los rangos `MAP_SHARED` sucios (tmpfs) y devuelve `-ENOMEM` si el rango alto no está cubierto por VMAs; el rango bajo es no-op |
| `munmap` (11) | desmapea la región alta, libera frames privados, suelta los pins de las VMAs retiradas y recorta/divide VMAs; el rango bajo sigue siendo no-op |
| `brk` (12) | `0` devuelve el break actual; crece con páginas zeroed RW\|USER\|NX; sin hueco devuelve el break actual sin error; decrecer desmapea y libera las páginas completamente por encima del nuevo break (conserva la página parcial) |
| `getdents` (78) | empaqueta `struct linux_dirent` (cabecera 18 bytes, nombre NUL, relleno a 8) desde el mismo offset del `File` que `getdents64`; 0 al final; `-ENOTDIR` sobre ficheros |
| `getdents64` (217) | empaqueta `struct linux_dirent64` desde el offset del `File`; 0 al final; `-ENOTDIR` sobre ficheros |
| `statx` (332) | misma resolución que `newfstatat`; escribe 256 bytes con `STATX_BASIC_STATS` (`stx_mask=0x7ff`), `stx_blksize=4096`, `stx_nlink`/`stx_uid`/`stx_gid` y timestamps desde el inodo (tmpfs con reloj de pared y overlay reales; cpio/ext4/devfs/procfs mantienen los defaults 0/0/1/cero), modo/ino/tamaño/bloques reales y device 0. `stx_mnt_id` es el `MountPoint::id` del montaje que cubre la ruta cuando el `mask` pide `STATX_MNT_ID` (0x1000) o `STATX_MNT_ID_UNIQUE` (0x4000); ambos bits comparten valor porque los IDs no se reciclan y solo se añaden a `stx_mask` si se piden. `STATX_ATTR_MOUNT_ROOT` (0x2000) se reporta cuando la ruta es el target del montaje. El primer campo de `/proc/self/mountinfo` y el `mnt_id:` de `fdinfo` publican el mismo `MountPoint::id()`. `AT_SYMLINK_NOFOLLOW` se respeta; buffer inválido `-EFAULT` |
| `fcntl` (72) | `F_GETFD`/`F_SETFD` modelan `FD_CLOEXEC`; `F_DUPFD`/`F_DUPFD_CLOEXEC` duplican desde `arg`; `F_GETFL`/`F_SETFL` devuelven el modo de acceso (`O_RDONLY`/`O_WRONLY`/`O_RDWR`) y consultan/fijan `O_NONBLOCK` en pipes, PTY, eventfd, sockets de red, consola y dispositivos de carácter (los ficheros regulares exponen sus flags de apertura); `F_SETLK`/`F_SETLKW`/`F_GETLK` y `F_OFD_GETLK`/`F_OFD_SETLK`/`F_OFD_SETLKW` validan fd y `struct flock` (32 bytes) y `*_GETLK` responde `F_UNLCK` sin tabla de conflictos todavía (las variantes OFD desbloquean el lock de `systemd-sysusers`); fd cerrado `-EBADF`; resto `-EINVAL` |
| `flock` (73) | advisory lock por open-file-description: `LOCK_SH`/`LOCK_EX`/`LOCK_UN` con `LOCK_NB`; la clave es estable por inodo (`cache_id` si existe, `filesystem_id + ino` en 9P y dominio sintético `MOUNT_KEY_FLAG \| mount_id` + `ino` en devtmpfs/procfs/sysfs/overlay/... sin identidad propia, sin colisiones entre filesystems) y el owner vive en el `FileObject`, `CharObject` o extremo de FIFO compartido por `dup`/`fork`; un conflicto sin `LOCK_NB` duerme con `Pending::Flock` y se reintenta al liberar; `LOCK_UN` o el cierre del último duplicado libera; están soportados ficheros, nodos de carácter como `/dev/console` y FIFOs con nombre; pipes anónimos, sockets, eventfd, epoll, PTY, signalfd, timerfd, inotify y contextos de montaje devuelven `-EINVAL`; conflicto con `LOCK_NB` `-EAGAIN`; la conversión `SH`/`EX` del mismo owner actualiza el modo |
| `poll` (7) | `nfds <= 1024`; valida el array de `pollfd` de 8 bytes (`-EFAULT`); `fd_poll` informa de consola en la dirección permitida, ficheros en `POLLIN`/`POLLOUT`, pipes según datos/espacio/EOF/peer cerrado (`POLLIN`/`POLLOUT`/`POLLHUP`/`POLLERR`), eventfd con `POLLIN` si el contador no es cero y `POLLOUT` si no está lleno, pidfd con `POLLIN` si el proceso es zombie o ya no existe, fd cerrado `POLLNVAL` y negativo ignorado; `timeout` en ms redondeado a ticks (`0` sondeo, negativo infinito); si no hay nadie listo duerme con `Pending::Poll`; `-EINVAL`/`-EFAULT`/`-EINTR` |
| `ppoll` (271) | como `poll` con timeout `timespec` (nulo = infinito; `tv_sec < 0` o `tv_nsec` fuera de `0..1e9` `-EINVAL`); un puntero `sigmask` no nulo instala esa máscara durante la espera (`begin_wait_sigmask`), se restaura al volver o al entregar el handler, y una señal entregable cancela con `-EINTR` |
| `epoll_create` (213), `epoll_create1` (291) | `epoll_create(size)` exige `size > 0` (`EINVAL` si no) y delega en `epoll_create1(0)`; `epoll_create1` crea un fd `FdObject::Epoll` con `EpollState` compartido por `dup`/`fork`, solo acepta `EPOLL_CLOEXEC` (0o2000000); otro flag `-EINVAL`; devuelve el fd |
| `epoll_ctl` (233) | `ADD` (1)/`DEL` (2)/`MOD` (3) sobre la lista `(fd, events, data, token)` con estado por registro (`edge_seen`, `last_revents`, `last_counter`, `oneshot_disabled`); si el fd se cerró y su número se reutilizó, el interés obsoleto se purga antes de aplicar la operación (`ADD` nuevo lo reemplaza y `DEL`/`MOD` dan `-ENOENT`); lee `struct epoll_event` packed de 12 bytes (`events: u32`, `data: u64`); `EPOLLET` (0x80000000) es edge-triggered por registro y se rearma al perder readiness o con `MOD`; `EPOLLONESHOT` (0x40000000) desarma tras entregar y solo rearma con `MOD`; el contador de pipe/eventfd distingue datos nuevos; un eventfd/timerfd/socket/inotify se registra como cualquier pipe/PTY, los ficheros regulares/directorios/O_PATH dan `-EPERM` salvo mountinfo/hostname; fd no epoll `-EINVAL`, fd cerrado `-EBADF`, duplicado vivo `-EEXIST`, ausente `-ENOENT`, operación desconocida `-EINVAL`; no permite observar el propio epfd |
| `epoll_wait` (232), `epoll_pwait` (281) | `maxevents` 1..=1024; `epoll_collect` recoge intereses listos y descarta fds cerrados o con token distinto (fd reciclado); con `EPOLLET` solo entrega un borde nuevo (transición o contador creciente con `POLLIN`/decreciente con `POLLOUT`) y con `EPOLLONESHOT` salta el interés hasta `MOD`; escribe eventos packed y devuelve el número; si no hay ninguno duerme con `Pending::Epoll`; timeout en ms o `timespec` (en `pwait`), `sigmask` ignorada; `-EINVAL`/`-EFAULT`/`-EINTR` |
| `epoll_pwait2` (441) | como `epoll_pwait` pero el timeout es un `timespec` de usuario: NULL espera indefinidamente, `tv_sec < 0` o `tv_nsec` fuera de `0..1e9` `-EINVAL`, y un intervalo cero solo sondea; `maxevents` se valida antes de leer el puntero; `-EINVAL`/`-EFAULT`/`-EINTR` |
| `clock_gettime` (228) | soporta REALTIME(0), MONOTONIC(1), PROCESS/THREAD_CPUTIME(2/3), MONOTONIC_RAW(4), COARSE(5/6) y BOOTTIME(7); lee el reloj monótono calibrado (`arch::monotonic_nanos()`) y escribe `Timespec` con resolución de nanosegundos; clockid desconocido `-EINVAL`, puntero inválido `-EFAULT` |
| `clock_getres` (229) | informa del periodo del TSC calibrado (1 ns típico), de un tick nominal de 10 ms si falla la calibración (`TIMER_TICKS_PER_SEC = 100`) y de 1 ms para los `*_COARSE`; desconocido `-EINVAL` |
| `gettimeofday` (96) | escribe `Timeval` con el reloj REALTIME (epoch del RTC + monótono calibrado); el timezone no se lee |
| `time` (201) | devuelve los segundos REALTIME (epoch del RTC + monótono calibrado) y escribe `i64` si `tloc != NULL`; puntero inválido `-EFAULT` |
| `nanosleep` (35), `clock_nanosleep` (230) | validan clockid/flags/timespec y duermen con deadline monótono usando `Pending::Poll` con `nfds=0` (sin busy-wait); `clock_nanosleep` soporta `TIMER_ABSTIME` convirtiendo desde el reloj pedido; un `timespec` de valor 0 devuelve 0; señal entregable devuelve `-EINTR` y el restante se escribe en `remain` (relativo) al volver del handler; `remain` inválido `-EFAULT`, `timespec`/flags inválidos `-EINVAL` |
| `timer_create` (222), `timer_settime` (223), `timer_gettime` (224), `timer_getoverrun` (225), `timer_delete` (226) | timers POSIX en tabla fija de 64 entradas por tgid: `sigev` `SIGEV_SIGNAL`/`SIGEV_NONE`/`SIGEV_THREAD_ID` (`SIGEV_THREAD` `-EINVAL`), sigevent nulo = `SIGALRM`, `timer_t` de 32 bits, `TIMER_ABSTIME`, intervalo periódico con rearme y overrun, `SI_TIMER` en `siginfo` y limpieza de dueños muertos; `timer_gettime` informa restante relativo e intervalo; IDs inválidos `-EINVAL`, tabla llena `-EAGAIN` |
| `ioperm` (173), `get_mempolicy` (239) | `ioperm` comprueba el rango de puertos (`0..=65536`, `-EINVAL` fuera) y devuelve `-EPERM` porque no hay bitmap de E/S; `get_mempolicy` valida flags (`MPOL_F_NODE`/`MPOL_F_ADDR`/`MPOL_F_MEMS_ALLOWED`) y máscara (<=1024 bits), escribe `MPOL_DEFAULT` y máscara de un nodo (vacía salvo `MPOL_F_MEMS_ALLOWED` con bit 0) |
| `getitimer` (36), `setitimer` (38), `alarm` (37) | `ITIMER_REAL` por PID con deadline en nanosegundos monótonos del reloj calibrado; `alarm` reutiliza el mismo timer, devuelve segundos restantes redondeados hacia arriba y `0` lo desarma; `setitimer`/`getitimer` usan `struct itimerval` (`Timeval` en microsegundos), validan punteros y soportan intervalo; `ITIMER_VIRTUAL`/`ITIMER_PROF` `-EINVAL`; `take_expired_timers` compara contra el reloj monótono y encola `SIGALRM`/vence POSIX timers desde `on_timer`/`on_syscall_exit`/idle, y `next_alarm_deadline` convierte el restante usando el periodo de tick calibrado una vez contra el TSC |
| `getpriority` (140), `setpriority` (141) | validan `which` (`PRIO_PROCESS=0`, `PRIO_PGRP=1`, `PRIO_USER=2`), `who==0` como llamador, `ESRCH` sin coincidencias y nice `-20..=19` (`EINVAL` fuera); `getpriority` devuelve `20 - nice` (20 por defecto); tabla lateral por PID heredada por `fork`/`clone_thread`; sin comprobación de `CAP_SYS_NICE` y con peso del scheduler aún en `NICE_0_LOAD` |
| `vhangup` (153) | no-op controlado que devuelve 0; el `TTYVHangup` de systemd usa `ioctl(TIOCVHANGUP)` |
| `keyctl` (250) | stub mínimo para `pam_keyinit`: `GET_KEYRING_ID`/`JOIN_SESSION_KEYRING` y `REVOKE`/`LINK` devuelven 0 (sin keyring real) y el resto `-ENOSYS`; no lee argumentos ni persiste keyrings |
| `openat` (257) | `AT_FDCWD` (-100) o un `dirfd` de directorio real; una ruta absoluta ignora el descriptor; fd cerrado `-EBADF`, no directorio `-ENOTDIR`; valida flags y modo antes de copiar la ruta |
| `getpid` (39), `gettid` (186) | PID del proceso actual |
| `getppid` (110) | PPID del proceso actual (0 para PID 1) |
| `getuid` (102), `geteuid` (107), `getgid` (104), `getegid` (108) | 0 |
| `umask` (95) | guarda `mask as u32` en el proceso (inicial `0o022`) y devuelve la anterior; `-EAGAIN` sin tabla |
| `rt_sigaction` (13) | `sig` 1..=64 y `sigsetsize == 8`; lee el `struct sigaction` kernel de 32 bytes (`handler`@0, `flags`@8, `restorer`@16, `mask`@24), guarda la acción por proceso/slot y escribe la anterior en `oldact`; `SIGKILL`/`SIGSTOP` no capturables (`-EINVAL` si `handler > SIG_IGN`); `-EFAULT`/`-EAGAIN` |
| `rt_sigprocmask` (14) | `how` 0=BLOCK/1=UNBLOCK/2=SETMASK, `sigsetsize == 8`; lee `set` u64, aplica sobre `sig_blocked` (limpia el bit de `SIGKILL`) y escribe `oldset`; `-EINVAL`/`-EFAULT`/`-EAGAIN` |
| `rt_sigpending` (127) | escribe `pending & !blocked` (máscara u64); puntero inválido `-EFAULT` |
| `rt_sigsuspend` (130) | `sigsetsize == 8`; lee `mask` (o 0 si es nulo), guarda la anterior e instala la nueva; con cualquier señal entregable pendiente devuelve 0 sin dormir; si no, deja el proceso `Blocked` y devuelve 0 (el hook guarda el frame y cambia); `-EINVAL`/`-EFAULT` |
| `rt_sigreturn` (15) | restaura el frame y la máscara guardados por `signals::deliver` para cualquier señal; acepta pila baja o región alta; exige el magic en `user_rsp+176`; devuelve el `rax` salvado o `-EFAULT` |
| `kill` (62) | `sig == 0`: existencia por PID o pgrp (`pid > 0`, `pid == 0` = pgrp actual, `pid < 0` = `-pid`); `1..=64`: pending y despierta un `Blocked` que no bloquee la señal; `SIGSTOP`/`SIGTSTP`/`SIGTTIN`/`SIGTTOU` paran el grupo, `SIGCONT` lo reanuda y `SIGKILL` despierta grupos parados; `-ESRCH`/`-EINVAL` |
| `tgkill` (234) | `tgid` debe existir y `tid` puede ser cualquier hilo del grupo; `sig == 0` comprueba existencia; `1..=64` encola solo en ese hilo; la entrega aplica stop/reanudación; `-ESRCH`/`-EINVAL` |
| `pidfd_open` (434) | crea un descriptor de proceso con `O_CLOEXEC` opcional; flags desconocidos o PID no positivo `-EINVAL`, PID sin proceso (incluidos zombies) `-ESRCH`, tabla llena `-EMFILE`; admite `dup`/`close`/`F_GETFD`/`poll` |
| `pidfd_send_signal` (424) | `info` y `flags` deben ser nulos (`-EINVAL`); un fd cerrado o que no es pidfd `-EBADF`; delega en `kill` (`sig == 0` comprueba existencia, `1..=64` encola y un PID ya cosechado da `-ESRCH`) |
| `getpgrp` (111) | `pgid` del proceso actual |
| `getpgid` (121) | `pgid` de `pid` (0 = actual); PID desconocido `-ESRCH` |
| `setpgid` (109) | mueve el actual o un hijo directo dentro de la misma sesión; `pgid == 0` usa el PID objetivo; repetir el mismo `pgid` es no-op; líder de grupo o grupo inexistente `-EPERM`; PID desconocido `-ESRCH`; simplificación: no se comprueba si el hijo hizo `execve` |
| `setsid` (112) | crea sesión con `pgid = sid = pid` y limpia el terminal de control de la sesión; si ya es líder (`pgid == pid`) `-EPERM` |
| `getsid` (124) | `sid` de `pid` (0 = actual); PID desconocido `-ESRCH` |
| `vfork` (58) | igual que `fork` (el hijo no comparte address space y el padre no se suspende); `clone`/`clone3` con `CLONE_VFORK` sí bloquean al padre con `Pending::Vfork` hasta el `execve`/exit del hijo |
| `clone` (56) | sin `CLONE_THREAD` se sirve con `fork`; `CLONE_NEWUTS` crea un hijo con un namespace UTS nuevo copiado del padre (exige `CAP_SYS_ADMIN`); `CLONE_THREAD\|CLONE_VM` crea un hilo con slot líder, pila/TLS propios y `ptid`/`ctid`; el resto de flags de namespace `-EINVAL` |
| `clone3` (435) | lee `struct clone_args` de 64/80/88 bytes (VER0/VER1/VER2) y despacha al mismo `clone`/`fork`; `CLONE_NEWUTS` se admite en el camino de fork (`CAP_SYS_ADMIN`, prohibido con `CLONE_THREAD`), mientras el resto de namespaces (incluido `CLONE_NEWNS`), `set_tid_size != 0`, `cgroup != 0`/`CLONE_INTO_CGROUP`, `stack_size` sin `stack` y `exit_signal > 64` `-EINVAL` (el fork existente sigue notificando con `SIGCHLD`); `size < 64` o `> 88` `-EINVAL` y puntero inválido `-EFAULT`; `CLONE_PIDFD` crea un pidfd `O_CLOEXEC`, lo escribe como `int` en `args.pidfd` y exige el campo no nulo; `CLONE_SETTLS`/`CLONE_PARENT_SETTID`/`CLONE_CHILD_SETTID`/`CLONE_CHILD_CLEARTID` solo se aceptan con `CLONE_THREAD`; `CLONE_CLEAR_SIGHAND` se acepta pero no resetea acciones (el `execve` posterior lo hace) |
| `unshare` (272), `setns` (308) | namespaces de montaje (`CLONE_NEWNS=0x20000`) y UTS (`CLONE_NEWUTS=0x04000000`); requieren `CAP_SYS_ADMIN`; `unshare` clona el namespace actual del llamante y `setns` lo sustituye por un clon del referenciado por `/proc/.../ns/{mnt,uts}` exigiendo que `nstype` sea 0 o coincida con el tipo del descriptor; `unshare(0)` devuelve 0 y cualquier otro bit de namespace o `nstype` no soportado devuelve `-EINVAL` |
| `sethostname`/`setdomainname` (170/171), `uname` (63) | fijan/leen hostname y domainname del namespace UTS actual (`0..=64` bytes, `CAP_SYS_ADMIN`, `-EINVAL`/`-EFAULT`); `uname` rellena nodename/domainname desde ese namespace |
| `settimeofday` (164), `fadvise64` (221), `copy_file_range` (326) | `settimeofday` valida `timeval`/`timezone`, exige `CAP_SYS_TIME` y ajusta el epoch de segundos (limitado a tiempos ≥ origen monótono); `fadvise64` valida fd/advice/offsets y es no-op en ficheros/directorios (`-ESPIPE`/`-EINVAL` en otros); `copy_file_range` copia ficheros regulares con offsets explícitos o cursores (`flags != 0`/fd no regular `-EINVAL`, permisos `-EBADF`) en trozos de hasta 1 MiB con `pread`/`pwrite` y búfer en heap, lo que activa el bypass de page cache en lecturas grandes y una sola actualización de inodo/extents por trozo |
| `openat2` (437), `setxattrat` (463) | `openat2` acepta `open_how` v0 con la máscara `RESOLVE_*` 0x3f (rechaza bits desconocidos y `RESOLVE_BENEATH\|RESOLVE_IN_ROOT` juntos) y la delega a `openat`/path walker con contención best-effort; `setxattrat` acepta `xattr_args` v0 (`AT_EMPTY_PATH`/`AT_SYMLINK_NOFOLLOW`) y reutiliza la lógica de `setxattr` |
| `add_key` (248), `name_to_handle_at` (303), `bpf` (321), `rseq` (334) | validan punteros/tamaños/flags y devuelven `-EOPNOTSUPP` para operaciones válidas no soportadas (registro `rseq` incluido); el desregistro `rseq` válido devuelve 0; no usan el log genérico de `ENOSYS` |
| `seccomp` (317) | `SET_MODE_STRICT`; `SET_MODE_FILTER` con BPF clásico verificado (`seccomp_data`, saltos forward, hasta 4096 instrucciones), acciones `KILL_PROCESS`/`KILL_THREAD`/`TRAP`/`ERRNO`/`LOG`/`ALLOW`, flags `TSYNC`/`LOG`/`SPEC_ALLOW`/`TSYNC_ESRCH` (el filtro se hereda en fork/exec y se evalúa antes del dispatcher); `GET_ACTION_AVAIL`; `NEW_LISTENER`/notificación de usuario y `GET_NOTIF_SIZES` devuelven `-EOPNOTSUPP`; exige `no_new_privs` o `CAP_SYS_ADMIN` |
| `capget` (125), `capset` (126) | versiones 1 (`0x1998_0330`, 1 entrada de 12 bytes), 2 (`0x2007_1026`) y 3 (`0x2008_0522`, 2 entradas para bits 0..31/32..63); `capget` resuelve PID 0/actual al slot llamante y otro PID con `credentials_of` (sin mediación de permisos, documentado), rellena effective/permitted/inheritable y escribe 1 o 2 entradas según versión (v1 no toca la segunda), no reescribe el header en éxito, devuelve 0 con `data == NULL`, y con versión desconocida escribe de vuelta `LINUX_CAPABILITY_VERSION_3` en `version` (preservando `pid`; `EFAULT` si falla el writeback) antes de `-EINVAL`; `capset` lee 1 o 2 entradas (v1 deja la palabra alta a 0), exige effective ⊆ permitted, permitted ⊆ old.permitted y ⊆ bounding, restringe inheritable a `old.inheritable \| old.permitted` sin `CAP_SETPCAP` y a `old.inheritable \| old.bounding` siempre, permite activar en effective bits ya en permitted, escribe únicamente el llamante (`-EPERM`/`-ESRCH` para otro PID) y recorta el ambient a permitted ∩ inheritable; puntero inválido `-EFAULT`, bits > `CAP_LAST_CAP` truncados |
| `uname` (63) | copia 390 bytes de `struct utsname` usando `abi_linux::identity` (identidad de producto reexportada de `kavrion-abi` más `SYSNAME="Linux"`): `SYSNAME="Linux"` (compatibilidad glibc/systemd/userland), nodename/domainname del namespace UTS actual (por defecto `kavrion` y `(none)`), `RELEASE="0.1.0-kavrion"`, `VERSION="#1 Kavrion 0.1.0"` y `MACHINE="x86_64"`; puntero inválido `-EFAULT`. `/proc/version` usa `VERSION_LINE` (`Kavrion version 0.1.0-kavrion (Kavrion) #1 Kavrion 0.1.0`) y `/proc/sys/kernel/{osrelease,version}` usan `OS_RELEASE`/`VERSION_SYSCTL`; la identidad de `/proc` se instala desde `abi-linux/src/linux_views/` con `ProcIdentity`/`set_proc_identity` (`ostype` `Kavrion` en nativo y `Linux` en compat) |
| `sysinfo` (99) | `struct sysinfo` x86_64 de 112 bytes (`uptime`@0, `loads`@8, `totalram`@32, `freeram`@40, `sharedram`@48, `bufferram`@56, `totalswap`@64, `freeswap`@72, `procs`@80, `totalhigh`@88, `freehigh`@96, `mem_unit`@104); uptime en segundos del reloj monótono calibrado, memoria del frame allocator, `sharedram` del page cache, `procs` del snapshot y `mem_unit = 1`; loads/swap/high/buffer a 0; puntero nulo o corto `-EFAULT` |
| `getrusage` (98) | `(who, usage)`: acepta `RUSAGE_SELF` (0), `RUSAGE_CHILDREN` (-1) y `RUSAGE_THREAD` (1); otro selector `-EINVAL`; escribe un `struct rusage` de 144 bytes con `ru_utime`/`ru_stime` en microsegundos desde la contabilidad por proceso (ticks de timer en modo usuario y nanosegundos de dispatch de syscalls en modo kernel); `RUSAGE_CHILDREN` queda a cero; puntero inválido `-EFAULT` |
| `syslog` (103) | `(type, bufp, len)`: `OPEN`/`CLOSE` no-op; `READ_ALL` copia el texto del ring del kernel, `READ` devuelve una línea con cursor, `READ_CLEAR`/`CLEAR` vacían el ring con `CAP_SYSLOG`, `SIZE_UNREAD`/`SIZE_BUFFER` devuelven tamaños y `CONSOLE_OFF`/`ON`/`LEVEL` validan el nivel 1..=8 con `CAP_SYSLOG`; tipo desconocido `-EINVAL`, búfer inválido `-EFAULT` |
| `sched_get_priority_max` (146), `sched_get_priority_min` (147) | `sched_get_priority_max`/`min`: `SCHED_OTHER`/`BATCH`/`IDLE`/`DEADLINE`/`EXT` -> `0`/`0`; `SCHED_FIFO`/`RR` -> `99`/`1`; política desconocida `-EINVAL` |
| `prctl` (157) | `PR_GET_DUMPABLE` (3) devuelve 1; no-ops `PR_SET_NAME` (15), `PR_SET_DUMPABLE` (4), `PR_SET_NO_NEW_PRIVS` (38), `PR_SET_PDEATHSIG` (1) y `PR_SET_CHILD_SUBREAPER` (36); `PR_SET`/`GET_KEEPCAPS` (8/9), `PR_SET`/`GET_SECUREBITS` (28/27) con `*_LOCKED` que no se pueden limpiar (`-EPERM`), `PR_CAPBSET_READ`/`DROP` (23/24, >63/>40 `-EINVAL`, DROP exige `CAP_SETPCAP`) y `PR_CAP_AMBIENT` (47: `IS_SET`/`RAISE`/`LOWER`/`CLEAR_ALL`, RAISE exige permitted+inheritable y `!SECBIT_NO_CAP_AMBIENT_RAISE`); resto `-EINVAL`; las de credenciales sin tabla `-EAGAIN` |
| `arch_prctl` (158) | `ARCH_SET_FS` (0x1002) actualiza `fs_base` y el MSR; `ARCH_GET_FS` (0x1003) escribe el valor como `u64` LE; `ARCH_SET_GS`/`ARCH_GET_GS` y códigos desconocidos `-EINVAL`; puntero de salida inválido `-EFAULT` |
| `set_tid_address` (218) | PID actual, sin leer el puntero |
| `set_robust_list` (273) | valida `len == 24` (`-EINVAL`), `head == 0` o dentro de la ventana de usuario (`-EFAULT`) y guarda `head`/`len` en el proceso; no recorre la lista al salir |
| `get_robust_list` (274) | `(pid, head_ptr, len_ptr)`: solo `pid == 0` o el PID actual (`-ESRCH` para otro); valida ambos punteros de salida antes de escribir y devuelve los dos `u64` LE guardados (`-EFAULT`/`-EAGAIN`) |
| `futex` (202) | `(uaddr, op, val, timeout, uaddr2, val3)`: `FUTEX_WAIT`/`WAKE`, `WAIT_BITSET`/`WAKE_BITSET`, con `FUTEX_PRIVATE_FLAG` (0x80) opcional, y PI `LOCK_PI`/`LOCK_PI2`/`TRYLOCK_PI`/`UNLOCK_PI` (0x87 de glibc incluido). `WAIT` lee el `u32` de `uaddr` (`-EFAULT`); si no vale `val`, `-EAGAIN`; si vale, bloquea con `Pending::Futex` y devuelve 0 al despertar; acepta timeout relativo y devuelve `-ETIMEDOUT` si vence antes. `WAIT_BITSET` exige `val3 != 0` (`-EINVAL`) y usa deadline absoluto monótono (o realtime con `FUTEX_CLOCK_REALTIME`). `WAKE`/`WAKE_BITSET` no leen `uaddr`: despiertan hasta `val` waiters `Blocked` de la clave `(tgid, uaddr)`, los marcan `Runnable` y devuelven la cuenta. `LOCK_PI`/`TRYLOCK_PI` escriben el TID del llamante en los bits bajos (preservando `FUTEX_WAITERS`), devuelven `EDEADLK` si ya lo posee y `EAGAIN` en trylock tomado; en contienda `LOCK_PI` marca `FUTEX_WAITERS` y duerme con `Pending::Futex`; `UNLOCK_PI` exige ser propietario (`EPERM` si no, también en la sonda sobre palabra 0) y transfiere el TID al primer waiter bloqueado o limpia la palabra. `REQUEUE`/`CMP_REQUEUE`/`WAKE_OP`/`FD` y `WAIT_REQUEUE_PI`/`CMP_REQUEUE_PI` y flags desconocidos son `-ENOSYS`; `uaddr2` se ignora; no hay futex compartido entre procesos |
| `getrandom` (318) | acepta `GRND_NONBLOCK` (1), `GRND_RANDOM` (2) y `GRND_INSECURE` (4) porque el PRNG de respaldo siempre tiene entropía; bits desconocidos `-EINVAL`, `len == 0` 0 y buffer inválido `-EFAULT`; intenta `virtio_rng::fill_random` y, si no hay dispositivo o falla, rellena con xorshift64*; devuelve `len` |
| `fork` (57) | clona la ventana de usuario y la pila de kernel; 0 en el hijo, PID en el padre |
| `execve` (59) | `(path, argv, envp)`: copia `argv` (hasta 128) y `envp` (hasta 256) con cadenas de 4096 B a `Vec` en heap (`E2BIG`/`ENOMEM`), busca el programa en el initramfs, reemplaza la imagen y reinicia el frame; ver `02-procesos-scheduler-senales.md` |
| `wait4` (61) | `(pid, status, options, rusage)`: `pid > 0` exacto, `pid == -1` cualquiera, `pid == 0` el pgrp del llamador y `pid < -1` el grupo `-pid`; cosecha un zombie y copia el wait status POSIX crudo (exit `(code & 0xff) << 8`, señal `sig`/`sig\|0x80`); `WUNTRACED` reporta una parada (`sig << 8 \| 0x7f`) y `WCONTINUED` una reanudación (`0xffff`) sin cosechar; con hijos vivos y `WNOHANG` devuelve 0, sin `WNOHANG` bloquea con `Pending::Wait` y devuelve 0 (el hook completa con el PID y el estado), `-ECHILD` sin hijos, `-EFAULT` con puntero de estado inválido; `rusage` se ignora |
| `waitid` (247) | `P_ALL`/`P_PID`/`P_PGID`/`P_PIDFD`; `P_PIDFD` resuelve el fd a su PID (`-EBADF` si no es pidfd) y reutiliza el escaneo de `P_PID`; idtype desconocido `-EINVAL`; exige `WEXITED`/`WSTOPPED`/`WCONTINUED`; escribe `siginfo_t` de 128 bytes, `WNOHANG` sin evento deja `si_pid=0` y `WNOWAIT` no cosecha; bloquea con `Pending::WaitId`; `-EFAULT`/`-ECHILD` |
| `sched_yield` (24) | `process::yield_current()` carga un quantum (`advance(vruntime, 1, weight)`) y devuelve 0; el hook de salida elige al mínimo |
| `exit` (60), `exit_group` (231) | marca el proceso zombie; PID 1 escribe `kernel: userland exit status=<status>` una vez |
| resto | `-ENOSYS`; log único `kernel: enosys <nr>` (bitset 0..=511) |

## Reglas de dispatch

- `-ENOSYS` para no implementado; nunca éxito falso. El dispatcher registra
  `kernel: enosys <nr>\n` una sola vez por número mediante un bitset estático
  de 8 `AtomicU64` (0..=511); los números mayores se registran sin deduplicar.
  El retorno sigue siendo `-ENOSYS`.
- Los punteros de usuario se validan contra la unión de la ventana baja
  (`0x0040_0000..0x4000_0000`) y la región alta
  (`0x10_0000_0000..+4 GiB`), sin overflow en `ptr + len`, con puntero no nulo
  y page walk por PTE (`USER` presente y escritura si aplica). Huecos
  supervisores, huge pages y cruces entre regiones devuelven `-EFAULT`.
- Los sockets usan `sockaddr_in` de 16 bytes (`sin_family` host, `sin_port`
  y `sin_addr` red), `sockaddr_un` (formato Linux, pathname/abstract con o sin
  NUL final) o `sockaddr_nl` (12 bytes). `sendto`/`recvfrom`/`sendmsg`/
  `sendmmsg`/`recvmsg` aceptan
  `MSG_DONTWAIT`, `MSG_NOSIGNAL` y `MSG_CMSG_CLOEXEC`; en TCP un `sockaddr`
  nulo usa el stream conectado; `getsockname`/`getpeername` devuelven el
  nombre local/peer. `AF_UNIX` soporta stream, datagram y `SOCK_SEQPACKET`
  (conexión, límites de mensaje, truncado con `MSG_TRUNC` y colas acotadas por
  conexión/dirección). `sendmsg` AF_UNIX acepta `sockaddr_un` o peer conectado y
  `SCM_RIGHTS`; `recvmsg` instala en el receptor la misma referencia compartida
  del `FdObject` (también entre slots distintos), conserva las opciones de
  socket, `accept`/`listen`, `getsockname`/`getpeername`, `shutdown`, el cursor
  de ficheros y los flags de pipes, y cierra los fds no entregados por truncado. `getsockopt`/`setsockopt` cubren `SOL_SOCKET` (timestamps,
  `SO_PASSCRED`/`SO_PASSPIDFD`, `SO_PEERCRED`, `SO_PEERGROUPS`, buffers duplicados y
  `*BUFFORCE`), `IPPROTO_IP`/`IPPROTO_TCP` y `SOL_NETLINK`
  (`NETLINK_ADD_MEMBERSHIP`, `NETLINK_DROP_MEMBERSHIP`,
  `NETLINK_LIST_MEMBERSHIPS` y booleanas `PKTINFO`/`BROADCAST_ERROR`/
  `NO_ENOBUFS`/`LISTEN_ALL_NSID`/`CAP_ACK`/`EXT_ACK`/`GET_STRICT_CHK`).
- Las cadenas de usuario (`user_cstr`) se copian con límite explícito: se exige
  NUL dentro de la ventana, se rechaza un cruce de `USER_LIMIT` (`-EFAULT`) y
  una cadena sin NUL en el límite (`-ENAMETOOLONG`). UTF-8 inválido devuelve
  `-EINVAL`. Las rutas usan `MAX_PATH_LEN` (4096) y los argumentos de `execve`
  hasta `MAX_EXEC_STRING` = 4096 bytes por cadena; una cadena de `argv`/`envp`
  más larga se traduce a `-E2BIG` en `execve`.
- `user_string_array`/`read_string_array` leen un array de punteros `u64`
  terminado en NULL; un puntero nulo es un array vacío. `execve` aplica
  `MAX_EXEC_ARGS` = 128 a `argv` y `MAX_EXEC_ENVP` = 256 a `envp`; exceder el
  límite devuelve `-E2BIG`, un fallo de reserva `-ENOMEM`, UTF-8 inválido
  `-EINVAL` y punteros fuera de ventana `-EFAULT`. La recolección se hace en
  `Vec<String>` de heap con reserva fallible, no en la pila del kernel; el
  constructor del stack SysV añade el `-E2BIG` si el frame no cabe en 16 KiB
  (estático) u 8 MiB (dinámico).
- `getrandom` acepta `GRND_NONBLOCK`/`GRND_RANDOM`/`GRND_INSECURE` (1/2/4)
  porque ambos caminos pueden surtir la petición; solo los bits desconocidos
  devuelven `-EINVAL`. Prefiere el dispositivo virtio-rng (ver
  [`06-virtio/02-rng.md`](06-virtio/02-rng.md)); sin él mantiene un estado xorshift64* estático
  (`AtomicU64`) sembrado una vez con `rdtsc() ^ current_pid() ^ puntero` y una
  semilla de reserva no nula. Ninguno de los dos caminos usa `RDRAND`; el
  fallback es un generador de relleno, no un CSPRNG.
- `uname` escribe campo a campo (`[u8; 65]` por nombre) en el buffer de
  usuario desde `abi_linux::identity` (`SYSNAME`, `RELEASE`, `VERSION`,
  `MACHINE`; el producto viene reexportado de `kavrion-abi`), sin copiar la
  representación interna del struct; la identidad
  verificada en VM es `Linux kavrion 0.1.0-kavrion #1 Kavrion 0.1.0 x86_64
  GNU/Linux` (`hostnamectl`: `Operating System: Kavrion`, `Kernel: Linux
  0.1.0-kavrion`). `arch_prctl` sólo implementa FS; GS no está soportado y
  devuelve `-EINVAL`.
- `open` sin `CREAT` sobre una ruta inexistente devuelve `-ENOENT`; con `CREAT`
  el VFS crea el fichero cuando el walk devuelve `ENOENT` (tmpfs y el 9p RW lo
  soportan; un montaje `RDONLY` responde `-EROFS`). `CREAT|EXCL` sobre una
  existente devuelve `-EEXIST`; `TRUNC` solo trunca si el modo de acceso permite
  escritura. Abrir una FIFO no usa `InodeFile`:
  `fd_open` entrega el inodo a `fd/fifo.rs`, que devuelve `PipeRead`,
  `PipeWrite` o `PipeDual` según `O_RDONLY`, `O_WRONLY` u `O_RDWR` (este último
  es lector y escritor del mismo `Pipe`, nunca bloquea y respeta
  `O_NONBLOCK`); `O_ACCMODE == 3` se rechaza con `-EINVAL`. `KernelError::as_errno()`
  produce el valor final.
- Las variantes `*at` y `openat` usan `resolve_dirfd`: `AT_FDCWD` resuelve
  contra el cwd, un `dirfd` de directorio real aporta su ruta absoluta como
  base y una ruta absoluta ignora el descriptor aunque sea inválido. Un fd
  cerrado devuelve `-EBADF`, un descriptor que no es directorio `-ENOTDIR` y un
  `FileObject` interno sin ruta `-EINVAL`. La ruta se guarda al abrir, así que
  un rename de directorio o un cambio de montaje puede dejarla obsoleta.
- Las mutaciones de ruta nuevas (`mkdir`, `mknod`, `symlink`, `link`, `rename`,
  `chmod`, `chown`, `set_times`) comprueban `MountFlags::RDONLY` y devuelven
  `-EROFS` antes de tocar el inodo. `unlink`/`rmdir` no usan ese guard y
  dependen del driver (`ext4` `-EROFS`, overlay con whiteout). `mkdir("/")`
  devuelve `-EEXIST` para que `mkdir -p /` de busybox funcione.
- `fork`/`wait4`/`exit` operan sobre la tabla de procesos y el hook de salida
  de la entrada nativa. `int 0x80` no ejecuta ese hook, así que no planifica.
- `wait4` bloquea de verdad: con hijos vivos y sin `WNOHANG` el proceso pasa a
  `Blocked`, guarda `Pending::Wait { status_ptr, pid, options }` y devuelve 0;
  el hook de planificación termina la syscall cuando el hijo sale, se para o
  continúa, según `WUNTRACED`/`WCONTINUED`. Un despertar espurio vuelve a
  `Blocked` y reselecciona, y una señal entregable la cancela con `-EINTR` (sin
  `SA_RESTART`).
- Las copias de usuario validan la PTE antes de tocar memoria; una página de
  fault de ring 3 se convierte en `SIGSEGV` (handler o terminación) y una de
  ring 0 sigue siendo un `halt` de diagnóstico.
- `brk` sigue en la ventana baja y no devuelve error al crecer: si no cabe
  responde con el break anterior. `mmap` anónimo y file-backed vive en la región
  alta, con `munmap`/`mprotect` reales y páginas compartidas cuando el inodo es
  inmutable; se detalla en `03-memoria-y-page-cache.md`.

## I/O vectorizado y fcntl

`readv` (19) y `writev` (20) usan el `struct iovec` de Linux x86_64:

```text
offset 0: iov_base u64
offset 8: iov_len  u64
tamaño:   16 bytes
```

Procedimiento común:

1. `iovcnt > 1024` devuelve `-EINVAL`; `iovcnt == 0` devuelve 0 antes de validar
   el descriptor.
2. `fd` se resuelve en la tabla del proceso actual con `fd_access`: un fd
   cerrado o con la dirección incorrecta (leer un 1/2 sin redirigir, escribir
   un 0) devuelve `-EBADF`; el objeto decide si es consola o fichero, de modo
   que `dup2` cambia el destino sin tocar el número de fd.
3. Cada `iovec` se lee con `read_user_u64` (dos lecturas de 8 bytes), con
   `index * 16` y `array + offset` comprobados; un puntero nulo, fuera de
   `USER_BASE..USER_LIMIT` o que cruza `USER_LIMIT` devuelve `-EFAULT`.
4. Se validan todos los buffers no vacíos antes de transferir (`user_slice` o
   `user_slice_mut`, que también comprueban `base + len`). Un `iov_len == 0` se
   salta sin tocar `iov_base`.
5. Si el descriptor es un socket, `writev` reúne los iovecs en un solo mensaje
   (`collect_*`) y `readv` lee un mensaje y lo esparce por los iovecs; así un
   datagrama de `uid`/`gid`/nombre de unidad de systemd no se divide en tres
   datagramas. Para el resto de descriptores se recorren en orden acumulando
   con `checked_add`; si una escritura o lectura devuelve menos que `len`, el
   bucle corta y se devuelve el total. En `readv`, un 0 en la primera lectura
   es el único caso que devuelve 0.

`fcntl` (72) mantiene el bit close-on-exec de cada descriptor. `flock` (73) es
una llamada aparte con su propia tabla por open-file-description (incluye
inodos no regulares de devtmpfs como `/dev/console` y FIFOs con nombre); los locks
POSIX de `fcntl` (`F_SETLK`/`F_SETLKW`/`F_GETLK`) validan el descriptor y el
`struct flock` de 32 bytes (`l_type`/`l_whence`) y `F_GETLK` informa `F_UNLCK`,
sin conflictos entre procesos todavía; así libc utmp/wtmp y `lckpwdf` no fallan
con `-EINVAL`.
`F_GETFL`/`F_SETFL` actualizan `O_NONBLOCK` en pipes (incluido el extremo dual
`O_RDWR` de un FIFO, que lo aplica a ambas direcciones), PTY, eventfd,
sockets de red, consola (`FdObject::Console`) y ficheros regulares
(`FileObject`); el flag vive en la descripción abierta y se comparte por
`dup`/`fork`, y `FIONBIO` (0x5421) usa el mismo camino. Un `read` no bloqueante
sobre pipe/consola sin datos devuelve `-EAGAIN`.

| cmd | valor | resultado |
|---|---|---|
| `F_DUPFD` | 0 | duplica en el menor fd >= `arg` |
| `F_GETFD` | 1 | 0 o `FD_CLOEXEC` (1) |
| `F_SETFD` | 2 | fija `FD_CLOEXEC` con `arg & 1`; resto de bits ignorados |
| `F_GETFL` | 3 | flags de estado; `O_NONBLOCK` en pipes/PTY/eventfd/sockets/consola/ficheros; `-EBADF` si no |
| `F_SETFL` | 4 | fija `O_NONBLOCK` en pipes/PTY/eventfd/sockets/consola/ficheros; `-EBADF` si no |
| `F_DUPFD_CLOEXEC` | 1030 | como `F_DUPFD`, con CLOEXEC en el nuevo fd |
| `F_GETLK` | 5 | lee y valida `struct flock`; escribe `l_type = F_UNLCK` (sin conflictos) |
| `F_SETLK` / `F_SETLKW` | 6 / 7 | leen y validan `struct flock`; devuelven 0 sin bloquear ni crear locks |
| `F_OFD_GETLK` | 36 | como `F_GETLK` para locks OFD; escribe `F_UNLCK` |
| `F_OFD_SETLK` / `F_OFD_SETLKW` | 37 / 38 | leen y validan `struct flock`; devuelven 0 (sin tabla de conflictos OFD todavía) |
| otro | | `-EINVAL` |

`arg` se usa como `min` en `F_DUPFD*` y como máscara en `F_SETFD`; en los
locks POSIX es un puntero a `struct flock` de 32 bytes que se valida con los
helpers de usuario. No hay conflictos POSIX reales, leases ni flags avanzados;
`flock` (73) tiene una tabla aparte y se documenta en
`05-vfs-y-descriptores.md`.
La mecánica de `poll`/`ppoll`/`epoll` y sus deadlines se detalla en
`04-ipc-terminal-proc.md`.

## ioctl, termios y terminal

`ioctl` (16) atiende los descriptores de consola, los nodos devtmpfs
`console`/`tty` y los PTY. El estado de la consola es global
(`crate::console`); cada `PtyPair` guarda su propio `Termios`, `WinSize`, pgrp
y sesión. Un fd de fichero normal devuelve `-ENOTTY` y uno cerrado `-EBADF`.

`TIOCGWINSZ` (0x5413) escribe 8 bytes del `WinSize` real (24x80 por defecto) y
`TIOCSWINSZ` (0x5414) lo reemplaza; si algún campo cambia, se encola `SIGWINCH`
al pgrp de primer plano (`pgrp > 0`):

```text
ws_row u16=24  ws_col u16=80  ws_xpixel u16=0  ws_ypixel u16=0
```

`TCGETS` (0x5401) escribe el `struct termios` x86_64 de 60 bytes vigente:

```text
offset 0   c_iflag  u32  = 0x100 (ICRNL)
offset 4   c_oflag  u32  = 0x1   (OPOST)
offset 8   c_cflag  u32  = 0
offset 12  c_lflag  u32  = 0x803b (ISIG|ICANON|ECHO|ECHOE|ECHOK|IEXTEN)
offset 16  c_line   u8   = 0
offset 17  c_cc     [u8;32] con VMIN=1, VTIME=0 y el resto 0
offset 52  c_ispeed u32  = 0x0f (B38400)
offset 56  c_ospeed u32  = 0x0f (B38400)
```

`TCSETS`/`TCSETSW`/`TCSETSF` (0x5402/0x5403/0x5404) validan 60 bytes y
reemplazan el estado. `TCGETS2`/`TCSETS2`/`TCSETSW2`/`TCSETSF2`
(0x802c542a/0x402c542b/0x402c542c/0x402c542d) usan `termios2`, el ABI de 44
bytes que esperan glibc y bash:

```text
offset 0   c_iflag u32   offset 4   c_oflag u32
offset 8   c_cflag u32   offset 12  c_lflag u32
offset 16  c_line  u8    offset 17  c_cc[19]
offset 36  c_ispeed u32  offset 40  c_ospeed u32
```

`TCSETSF`/`TCSETSF2` vacían además la entrada. `TCFLSH` (0x540B) acepta los
selectores `TCIFLUSH`/`TCOFLUSH`/`TCIOFLUSH` (0/1/2): en consola es no-op y en
PTY vacía la cola de entrada, la de salida o ambas; otro valor `-EINVAL`.
`TIOCGPGRP` (0x540F) escribe el pgrp de primer plano como `i32` y `TIOCSPGRP`
(0x5410) lo fija (`pgrp > 0`); en un PTY con sesión asignada se exige que el
llamador pertenezca a esa sesión y que el pgrp exista en ella, o `-EPERM`.
`TIOCGSID` (0x5429) devuelve el `sid` del terminal (`-ENOTTY` si no tiene
sesión) en consola y PTY. `TIOCSCTTY` (0x540E) exige que el llamador sea líder
de sesión o `arg == 1` con `CAP_SYS_ADMIN`; asigna el par (o la consola) como
terminal de control y con otro `sid` ya asignado solo se acepta `arg == 1`.
`TIOCNOTTY` (0x5422) lo retira (en consola limpia `pgrp`/`sid` si el llamador
es líder de la sesión dueña; en el resto es no-op). `TIOCVHANGUP` (0x5437) es
no-op aceptado para `TTYVHangup=` de systemd. `TIOCGPTN`/`TIOCSPTLCK` operan
sobre el maestro. `/dev/tty` se resuelve en `fd_open` contra la tabla `CTTY` de
`src/process/tty.rs` (indexada por el slot del líder de sesión) y cae al nodo
de consola si la sesión no tiene PTY; `setsid` limpia la entrada.

La consola aplica la disciplina canónica de terminal (`ICANON`/`ECHO`/`ECHOE`/
`ECHOK`/`ICRNL`/`ISIG`, `VMIN=1`, `VTIME=0`): la lectura edita la línea en el
kernel, hace eco, consume `VINTR`/`VQUIT`/`VSUSP` y, si no hay bytes listos,
duerme con `Pending::ConsoleRead` mientras el sondeo UART la despierta. Los
nodos de devtmpfs `console`, `tty`, `tty0` (`4:0`), `tty1` (`4:1`) y `ttyS0`
(`4:64`) comparten callbacks y estado de termios, de modo que `getty@tty1`
puede abrir su alias.

La semántica de `ISIG`, las reglas de fondo del esclavo y el job control PTY
se detallan en `04-ipc-terminal-proc.md`.

## Metadatos VFS y `struct stat`

`abi-linux` define `Stat` con el layout Linux x86_64 exacto (144 bytes,
alineación 8), con `Timespec` reexportado del contrato neutral:

```text
0   st_dev u64       8   st_ino u64       16  st_nlink u64
24  st_mode u32      28  st_uid u32       32  st_gid u32
36  __pad0 u32       40  st_rdev u64      48  st_size i64
56  st_blksize i64   64  st_blocks i64    72  st_atim Timespec
88  st_mtim Timespec 104 st_ctim Timespec 120 __unused [i64; 3]
```

`vfs::Metadata` es el subconjunto portable
`{ ino, mode, size, uid, gid, nlink, atime, mtime, ctime }` que produce
`kernel-fs`. `stat_path(path)`:

1. rechaza el path vacío con `InvalidArgument` (`-EINVAL`);
2. resuelve la ruta con `kernel_fs::path::resolve_at("/", path)` para las
   llamadas directas y tests; el dispatcher ya entrega rutas absolutas
   resueltas contra el cwd del proceso;
3. resuelve el path absoluto con el `Vfs` global y devuelve `metadata_for`:
   `ino/mode/size`, uid/gid/nlink y los tres timestamps del `Inode` (el modo
   incluye los bits `S_IF*`).

tmpfs implementa los getters con `FileMeta` y devuelve valores reales; overlay
los delega en upper o lower; cpio, ext4, devfs y procfs heredan los defaults del
trait (`uid = gid = 0`, `nlink = 1`, timestamps `{0,0}`). `stat_fd(fd)` no toma
el lock del VFS:
resuelve el fd en la tabla del proceso actual; consola/PTY devuelven
`S_IFCHR | 0o620` con la metadata sintética, pipe/epoll `S_IFIFO | 0o600`, y un
fichero lee `metadata_for(&**file.inode())`. Un fd cerrado o fuera de rango
devuelve `-EBADF`. `access_path_mode` resuelve el path con las credenciales del
proceso y aplica DAC POSIX (R/W/X, root/capabilities). La vista de `fstat` por
tipo de descriptor se completa en `05-vfs-y-descriptores.md`.

`newfstatat` y `faccessat` comparten `metadata_at(dirfd, path, flags)`.
Además, `stat`/`lstat`, `readlink`, `access` y `access_path_mode` reconocen los paths
mágicos `/proc/{self,<pid>}/ns/{mnt,uts}` antes del path walk normal (incluido
`AT_FDCWD`), con metadata de symlink y target `mnt:[id]`/`uts:[id]`;
`AT_FDCWD` cubre cualquier ruta, un `dirfd` de directorio real resuelve la ruta
relativa contra su ruta absoluta y una ruta absoluta ignora el descriptor. Un
fd cerrado devuelve `-EBADF` y uno que no es directorio `-ENOTDIR`; un
`FileObject` interno sin ruta cae en `-EINVAL`. Con el path vacío, `newfstatat`
exige `AT_EMPTY_PATH` (0x1000) y hace `stat_fd(dirfd)`; sin el flag devuelve
`-ENOENT`. `faccessat` no tiene flags, así que el path vacío también es
`-ENOENT`. El path walk sí resuelve symlinks (`MAX_SYMLINKS = 40`): `stat`
sigue el enlace final, `lstat`/`AT_SYMLINK_NOFOLLOW` no, y `statx` reporta el
inodo del enlace solo con `AT_SYMLINK_NOFOLLOW`. La ruta del descriptor se copia al abrir y puede quedar obsoleta tras un
rename de directorio o un cambio de montaje.

`stat_to_abi(meta)` construye el `Stat`: `st_ino`, `st_mode` (tipo incluido),
`st_size`, `st_nlink`/`st_uid`/`st_gid` y `st_atim`/`st_mtim`/`st_ctim` desde
`Metadata`, `st_blksize = 4096`, `st_blocks = (size + 511) / 512`,
`st_dev`/`st_rdev = 0` y `__unused` a cero. `statx_to_abi` aplica el mismo
criterio a `stx_nlink`, `stx_uid`, `stx_gid` y los tres `stx_*time`. La
escritura usa `user_slice_mut(size_of::<Stat>())` y
`core::ptr::write_unaligned`, porque el buffer de usuario solo garantiza
alineación a byte.

## Relojes y tiempo monótono

Las syscalls de tiempo leen `kernel_core::arch::monotonic_nanos()`: el TSC
calibrado una vez contra el PIT canal 2 durante `timer::init` (API de
`kernel_core::arch::init_clock`/`monotonic_duration`), legible con `IF=0`. Si la
calibración falla cae al fallback de `timer::ticks()` con
`TIMER_TICKS_PER_SEC = 100` (nominal, no medida). El reloj calibrado no se
congela en syscalls ni en ventanas con interrupciones enmascaradas.

- `CLOCK_REALTIME` (0) y `CLOCK_REALTIME_COARSE` (5) suman al reloj monótono el
  epoch Unix instalado en el arranque desde el CMOS RTC
  (`kernel_core::time::set_realtime_epoch`) con precisión de nanosegundos; si
  el RTC falta o es inválido queda el epoch de respaldo `1_767_225_600`
  (2026-01-01T00:00:00Z);
- `CLOCK_MONOTONIC` (1), `MONOTONIC_RAW` (4), `MONOTONIC_COARSE` (6),
  `BOOTTIME` (7), `PROCESS_CPUTIME_ID` (2) y `THREAD_CPUTIME_ID` (3) parten de
  0; los dos últimos son una aproximación con el mismo reloj global, no tiempo
  de CPU real;
- `clock_getres` informa del periodo del TSC calibrado (normalmente 1 ns), de
  un tick nominal (10 ms) en el fallback y de 1 ms para los `*_COARSE`;
- `gettimeofday` y `time` derivan del mismo reloj REALTIME;
- `nanosleep`/`clock_nanosleep` validan clockid, flags (`0` o `TIMER_ABSTIME`)
  y `timespec` (`tv_sec >= 0`, `0 <= tv_nsec < 1e9`), bloquean con un deadline
  monótono sobre `Pending::Poll` con `nfds=0` y devuelven 0 al vencer o `-EINTR`
  con el restante escrito en `remain` (los relativos) al volver del handler.
- `timer_create`/`timer_settime`/`timer_gettime`/`timer_getoverrun`/
  `timer_delete` implementan timers POSIX en una tabla fija por tgid; su
  vencimiento se procesa en `take_expired_timers` (hook de timer y de salida)
  y `next_alarm_deadline` incluye el deadline más cercano para el idle.

Los `timerfd`, `ITIMER_REAL`/`alarm`, `sysinfo` y `/proc/uptime` usan el mismo
reloj monótono calibrado. Los timeouts de `poll`/`epoll`, el quantum del
scheduler y el contador `timer::ticks()` siguen en ticks nominales del LAPIC:
`timerfd::next_tick_deadline` y `next_alarm_deadline` convierten el restante en
nanosegundos a ticks solo en esa frontera de despertar. El tiempo real por
tick LAPIC se mide una vez con 32 ticks contra el TSC; antes, los 100 Hz
nominales hacían que `nanosleep`/`poll` despertaran ~6 veces antes en KVM.
`nanosleep` y `clock_nanosleep` duermen con esa misma infraestructura de
deadlines sin busy-wait.
