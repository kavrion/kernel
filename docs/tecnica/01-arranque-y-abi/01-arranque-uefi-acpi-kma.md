# Arranque: propósito, UEFI, ACPI y KMA

[← Índice](../01-arranque-y-abi.md) · [Siguiente: Entrada y syscalls →](02-entrada-y-syscalls.md)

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
[`repos/libs/docs/tecnica.md`](../../../../libs/docs/tecnica.md) §6 y el
constructor reproducible en
[`repos/tests/qemu/build-kbi.sh`](../../../../tests/qemu/build-kbi.sh).

El initramfs oficial de `kernel-packaging` (`initramfs/init.c`) completa el
arranque tras montar el root ext4: copia `/etc/resolv.conf` del initramfs a
`/mnt/etc/resolv.conf` (para que el rootfs tenga la DNS activa), monta
proc/sysfs/cgroup2/devtmpfs/devpts/tmpfs, hace `chroot("/mnt")` y ejecuta
systemd con un `argv` terminado en NULL. El defecto anterior sin terminador
NULL causaba `execve` rc=-14.

## Inventario ACPI y DMAR (F5)

`repos/services/src/acpi.rs` es el único consumidor de ACPI del arranque. `kernel_main`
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
ATSR, `include_pci_all`, segmentos y device scopes; `repos/services/src/iommu.rs` programa VT-d
con dominio identidad, tablas de contexto/segundo nivel, fault records, IOTLB
por QI, interrupt remapping y dominios por BDF (`kernel: iommu remap ok`,
`kernel: iommu ir ok`, `kernel: iommu domains=N`). Faltan ATS, aislamiento DMA
estricto por dispositivo, reserva efectiva de RMRR y liberación dinámica de
dominios. El gate de QEMU es `qemu/iommu-smoke.py` (inventario/remap con y sin
`-device intel-iommu`) e `iommu-ir-smoke.py` (IR y dominios por BDF con e1000e);
`IOMMU=1` los añade a la matriz.

## KMA-M0..M3 en el arranque

`repos/services/src/kma.rs` embebe `demo.kmod`, `demo-imports.kmod` y `demo-bad.kmod`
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
`repos/core/docs/tecnica/06-kma-m3.md`; el smoke es
`repos/tests/qemu/kma-smoke.py`.
