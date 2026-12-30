# 08 — Drivers y red

> Tras el split (2026-12-28), los adaptadores de drivers y red (`virtio_*`,
> `e1000e`, `nvme`, `ahci`, `pci`, `acpi`, `iommu`, `net`, `mmio_mapper`) viven
> en `repos/services/src/` (`kernel-services`, reexportado por `kernel`); los
> protocolos puros en `repos/drivers/src/`, `repos/net/src/` y `repos/fs/src/`;
> el ABI Linux de sockets/netlink en `repos/abi-linux/src/dispatch/`.

El detalle canónico de los drivers virtio, del block layer y de la pila de red
está en [tecnica/06-virtio.md](tecnica/06-virtio.md), con una subpágina por
driver ([blk](tecnica/06-virtio/01-blk.md), [rng](tecnica/06-virtio/02-rng.md),
[9p](tecnica/06-virtio/03-9p.md), [net](tecnica/06-virtio/04-net.md) y
[gpu](tecnica/06-virtio/05-gpu.md)), en
[repos/fs/docs/README.md](../../fs/docs/README.md) y en
[repos/net/docs/README.md](../../net/docs/README.md). La deuda de red
vive en [tecnica/08-proximos-pasos.md](tecnica/08-proximos-pasos.md).

## ACPI y DMAR (F5)

`repos/services/src/acpi.rs` (reexportado por `kernel`) sustituye el recorrido
ACPI manual de `init.rs` sin cambiar
el contrato de timer/APs. Recibe el RSDP del `BootInfo`, lee 20 o 36 bytes
según la revisión y valida cada tabla con `read_table` (cabecera, longitud
≤ 1 MiB y checksum) antes de usarla:

- **MADT/MCFG/FACP**: se conserva el recorrido histórico. La MADT sigue
  aportando `apic_base` y la lista de CPUs habilitadas a `smp::park`; MCFG y
  FACP mantienen sus líneas `kernel: acpi mcfg entries=` y
  `kernel: acpi fadt ok`.
- **Inventario**: `AcpiTables::parse(rsdp, |addr| read_table(addr))` publica
  `kernel: acpi tables=N dsdt=yes|no ssdt=N`. El DSDT se resuelve por
  `X_DSDT`, el DSDT legacy o una entrada de raíz. `AmlMachine::parse_lenient`
  construye un namespace mínimo (`Name`, `Scope`, `Device`, `Method`,
  `Package`, `Buffer`, enteros/strings) y publica
  `kernel: acpi aml objects=N s5=yes|no`; el escaneo dirigido tolera términos
  de firmware no interpretados.
- **DMAR/VT-d**: el parser de `kernel-drivers` valida DRHD/RMRR/ATSR, segmentos,
  `include_pci_all` y device scopes. El arranque escribe
  `kernel: iommu dmar units=<DRHD>` o `kernel: iommu dmar none`.
- **Remapping**: `repos/services/src/iommu.rs` mapea cada DRHD, construye root/context
  tables y un SLPT identidad de 48 bits con hojas de 4 KiB/2 MiB, programa
  `RTADDR`/`SRTP`/`TE` y espera `TES`; los logs son `kernel: iommu remap ok
  unit=N domain=0 ranges=N faults=0` o `kernel: iommu remap error <tag>`.
  `repos/drivers/src/vtd.rs` expone además fault records, `disable`,
  invalidación IOTLB por QI e interrupt remapping (IRTE/IRTA/IRE) cuando
  `CAP.CM` está activo (QEMU `caching-mode=on`); `iommu-ir-smoke.py` lo valida.
  e1000e/NVMe/xHCI reciben dominios por BDF; desde el cierre 2026-12-30
  `services::iommu::restrict_device_dma_areas` instala dominios estrictos con
  SLPT limitado a sus buffers DMA antes de habilitar bus master, con context
  tables clonadas por bus, polling de faults, log de RMRR/ATSR y prueba manual
  xHCI/NVMe; ATS sigue pendiente.

Un fallo de parseo se registra como `kernel: acpi error tables <tag>` (más
`kernel: iommu error dmar` si había una entrada DMAR) y nunca detiene el
arranque; sin RSDP se escribe `kernel: acpi none` e `kernel: iommu dmar none`.
La verificación es `repos/tests/qemu/iommu-smoke.py`, que arranca QEMU
q35 con y sin `-device intel-iommu` y exige el inventario, `remap ok` y
`units>0` en el primer caso y `none`/ausencia en el segundo; `IOMMU=1` lo añade
a la matriz. `nvme-smoke.py` acepta `IOMMU_DEV=1` y la matriz ejecuta el paso
`nvme+iommu` para comprobar DMA real a través de la traducción.

## AML, poweroff y MSI-X (cierre F5)

`repos/drivers/src/acpi/aml.rs` implementa el subconjunto AML usado por el
arranque: parser acotado, namespace, objetos y evaluador con `Return`,
`If`/`Else`, `While`, locales, argumentos y aritmética/lógica. `\_S5` alimenta
`repos/services/src/acpi.rs::poweroff`, que escribe `SLP_TYP|SLP_EN` en PM1a/PM1b; el
`reboot(2)` de Linux (169) expone poweroff/restart/halt y el builtin
`poweroff` del userland lo usa. `aml-poweroff-smoke.py` exige `s5=yes` y que
QEMU termine.

`repos/drivers/src/pci/msix.rs` decodifica la capability, valida tabla/PBA
contra los BARs y programa entradas con accesos de 32 bits. e1000e enciende
MSI-X (tabla en BAR3, vector 0x50, IVAR/EIAC/IAME) y el kernel registra el
handler en `arch/x86_64/msi.rs`; el smoke exige `kernel: e1000e msix=1` y
`kernel: e1000e irq=N` con N>0. NVMe (vector 0x51) y xHCI (0x52) también usan
MSI-X con IRQ real y polling de respaldo; `nvme-smoke`/`xhci-input-smoke`
exigen `msix=1` e `irq>0`.

## virtio-blk legacy

`virtio_blk::init()` se ejecuta en `kernel_main` justo después de `paging
active` y antes de crear procesos o entrar en userland. Nunca bloquea el boot:
si no hay dispositivo, `NotFound` se traduce en `kernel: virtio-blk none`; un
dispositivo moderno (`1AF4:1042`) o un BAR no utilizable se registra como
`kernel: virtio-blk error`.

El driver:

- escanea el bus 0 (dispositivos 0..32 y funciones 0..8 si `header_type` tiene
  el bit de multifunción) con `LegacyPciConfig` y busca `vendor=0x1AF4`,
  `device=0x1001`;
- exige BAR0 de I/O (`bit0=1`), toma la base `bar & !3` y activa I/O space y bus
  master en el registro `command` (`0x04`);
- resetea el dispositivo, hace `ACKNOWLEDGE|DRIVER`, lee e ignora las features
  del dispositivo, negocia features de driver 0 y no usa `FEATURES_OK` (no
  existe en legacy);
- selecciona la cola 0, lee su tamaño máximo y publica el PFN del `DmaBuffer`
  de 4 páginas (`phys >> 12`), reserva además un búfer bulk opcional de hasta 256
  páginas (1 MiB, con fallback 2048/1024/512/256/128/64/32/16/8) para peticiones de hasta 16 MiB, lee la capacidad en sectores de 512
  bytes y escribe `DRIVER_OK`;
- usa un layout de cola dimensionado con el `Queue Size` del dispositivo. QEMU
  reporta 256 entradas para virtio-blk legacy y el transporte legacy no permite
  negociar un tamaño menor, así que las 4 páginas se reparten como descriptor
  table en `0`, avail ring tras `size*16` alineada a 2, used ring alineada a
  4096, header de 16 bytes, área de datos de 4 KiB y status de 1 byte, todo sin
  solapes (14.369 bytes para 256 descriptores);
- por petición escribe la cadena `header -> data -> status`
  (`NEXT`, `NEXT|WRITE` solo en lectura, `WRITE`), el header
  `{type, reserved=0, sector}`, copia los datos solo en escritura, publica
  `avail.idx`, hace fence, notifica la cola 0 y hace polling del `used.idx`
  con un límite de 200M iteraciones (`spin_loop`), sin IRQ; el descriptor de
  datos apunta al área inline de 4 KiB o al búfer bulk de hasta 16 MiB;
- interpreta el status `0=OK`, `1=IOERR`, `2=UNSUPP`;
- `register_block_devices(capacity)` publica `vda` y las particiones primarias
  `vdaN` en devfs, con `vda` primero para que un disco sin tabla siga visible.

API pública: `init() -> KernelResult<(bus, device, capacity_sectors)>`
(idempotente), `read_sectors(sector, &mut [u8])`,
`write_sectors(sector, &[u8])`, `capacity_sectors()` y
`register_block_devices(capacity) -> KernelResult<Vec<String>>`, todas sobre
`SpinLock<Option<VirtioBlk>>`. Las transferencias exigen múltiplos de 512 bytes
y rango válido dentro de la capacidad; el máximo es 16 MiB (32768 sectores) con el
búfer bulk completo (o el bulk menor conseguido) o 4 KiB (8 sectores) sin él, y `VirtioBlockDevice` trocea rangos
mayores. El self-test de `init` lee el sector 0 y registra
`kernel: virtio-blk sector0=<hex>` con sus primeros cuatro bytes; después el
registro lee MBR/GPT y el driver no escribe nunca automáticamente.

Limitaciones: sin IRQ (polling), protocolo legacy exclusivamente (no modern
transport), solo LBA/sectores de 512, sin block layer genérico (ext4 usa el
adaptador `VirtioBlockDevice` y sus cachés propias), sin flush/ro/segmentos,
una petición en vuelo y los `DmaBuffer` no se liberan (no hay API de free de
frames todavía). El polling de `used.idx` usa una carga alineada de 16 bits y
solo ejecuta el fence al observar el cambio, sin dos `mfence` por vuelta. Los
nodos de bloque son de solo lectura, sin major/minor real ni eventos hotplug.

## NVMe (F5)

`kernel::nvme::init()` busca la clase PCI `01:08:02` en el bus 0, mapea BAR0
(64 bits, cache-disabled) con `ActivePageTablesMapper` y arranca
`NvmeController` sobre tres `DmaBuffer` contiguos (admin 2 páginas, I/O 2
páginas y data 17 páginas). El controlador programa reset, `AQA`/`ASQ`/`ACQ`,
Identify Controller/Namespace, crea la I/O CQ/SQ (QID 1, depth 16) y expone
`read`/`write`/`flush` síncronos con PRP1/PRP2/PRP list simple y polling con
timeout. El detalle canónico está en [tecnica/09-nvme.md](tecnica/09-nvme.md).

El namespace 1 se publica como `/dev/nvme0n1` (sectores de 512 bytes,
`BlockDevice` escribible, peticiones troceadas a 64 KiB) mediante el registro
de devtmpfs. `mount -t ext4 /dev/nvme0n1 /mnt` usa exactamente el mismo camino
del VFS que virtio-blk. Los logs de arranque son `kernel: nvme bus=...`,
`kernel: nvme namespace ...`, `kernel: nvme ready`, `kernel: nvme capacity=...`
y `kernel: nvme block devices nvme0n1`; sin dispositivo, `kernel: nvme none`.

Limitaciones: MSI-X activo con polling de respaldo, sin SGL, un namespace, bloques
de 512 bytes, una petición en vuelo y DMA no liberado. El smoke
`nvme-smoke.py` arranca QEMU con `-device nvme,serial=...`, monta la imagen
ext4, hace `ls`/`cat`/`write`/`sync`/`umount` y verifica el huésped con
`debugfs` y `e2fsck -fn`; la matriz lo activa con `NVME=1`.

## ext4 read-only sobre virtio-blk

F3 integra `libs/ext4-ro` como filesystem real de solo lectura:

- `kernel-fs` expone `block::BlockDevice` y el adaptador `Ext4Fs`; el parser
  `ext4-ro` se compila como miembro del workspace raíz.
- `VirtioBlockDevice` implementa `BlockDevice` sobre el driver global: 512
  bytes por bloque, valida múltiplo/overflow y trocea la lectura en peticiones
  de hasta 16 MiB (32768 sectores); el driver las reduce al bulk disponible o a 4 KiB si no pudo
  reservar el búfer bulk.
- El adaptador `Ext4Device` de `kernel-fs` mantiene una caché de bloques de
  4 KiB por montaje (512 entradas LRU, 2 MiB) con read-ahead de 8 bloques
  (32 KiB), bypass directo para lecturas/escrituras >= 64 KiB y escritura
  diferida en caché que `barrier` vuelca coalesciendo bloques contiguos al
  final de cada operación; las mutaciones usan las APIs por inodo de
  `ext4-ro` y la caché de directorios es perezosa (`Ready`/`Pending`); cada
  `Ext4Inode` cachea su inodo parseado
  en un `InodeSlot` compartido por los handles vivos, actualizado tras
  `write`/`truncate`. Las lecturas normales de ficheros regulares por
  descriptor pasan por el page cache read-through de `kernel`
  (`fd_read`/`fd_pread`) si son menores de 128 KiB, o directas del inodo
  (`LARGE_READ_BYPASS`) si son mayores o iguales.
- `vfs::mount_ext4(device)` monta la raíz ext4 (`ino` 2) en `/mnt` con
  `MountFlags::RDONLY`; `mount_ext4_disk` escanea MBR/GPT y prueba cada
  partición antes de caer al disco completo. `vfs::mount` también acepta
  `-t ext4 /dev/vda1 /dir` (o `vda1`) y resuelve la fuente en el registro de
  devfs. La validación y el I/O ocurren antes de tomar el lock del VFS; el
  `SpinLock` del parser protege dispositivo y metadatos.
- `init` lo intenta justo después de `virtio_blk::init()` y antes de
  `virtio_rng`/procesos: `kernel: ext4 mounted` (o `... mounted partition=N`) en
  éxito, `kernel: ext4 none` sin disco o con imagen no ext4, `kernel: ext4
  error` para fallos de I/O, timeout o memoria. Nunca bloquea el arranque.
- `ls /mnt`, `cat`, `stat`, `getdents` y `open` funcionan por el VFS normal;
  `write`/`create`/`mkdir`/`unlink`/`rmdir`/`truncate` devuelven `-EROFS`.

Limitaciones: el ext4 RW de `kernel-fs` no tiene journal replay; la caché de
bloques es directa y acotada a 2 MiB (read-ahead de 32 KiB) y la de inodos solo
mantiene slots de handles vivos, sin dentry cache. El auto-mount usa un solo
dispositivo y una sola imagen, aunque `mount -t ext4` puede montar otra fuente
registrada. El overlay es un driver aparte (`repos/fs/src/overlay.rs` y
`overlay/{copy,links,xattr}.rs`), no una capa sobre ext4. El smoke
`repos/tests/qemu/ext4-smoke.py` crea una imagen real de 16 MiB con
`mkfs.ext4 -d` y verifica `hello.txt`/`subdir` y `cat /mnt/hello.txt`.

## 9p read-write sobre virtio-9p

`virtio_9p::init()` busca el dispositivo legacy `1AF4:1009` (el moderno
`1AF4:1049` se rechaza), negocia `F_MOUNT_TAG`, lee el tag del device config y
publica una cola split de 7 páginas DMA con dos descriptores (request y
response) en polling. `kernel_fs::NinePFs` implementa el cliente 9P2000.L
read-write en `ninep.rs` (fachada), `ninep/proto.rs` (mensajes, reader/writer y
fids temporales), `ninep/wire.rs` (constantes 9P2000.L y tabla `wire_error`
aisladas como codec de protocolo documentado) y `ninep/inode.rs`
(`NinePInode`). Cubre
`Tversion`/`Tattach`/`Twalk`/`Tlopen`/`Tread`/`Treaddir`/`Tgetattr`/`Tclunk` y
las mutaciones `Tlcreate`, `Tsymlink`, `Tmknod`, `Treadlink`, `Tsetattr`,
`Tfsync`, `Tlink`, `Tmkdir`, `Trenameat`, `Tunlinkat` y `Twrite`, con `msize`
máximo 8192, fids temporales y errores `Rlerror`. Cada `Twrite` se trocea a
`msize - 23` bytes y cada `Tread` a `msize - 11`. El kernel monta la raíz en
`/host` con `MountFlags::empty`, de modo que el VFS reenvía creates, writes,
metadatos y rename al share. Sobre `/host`, `mount_persistent_overlay()` crea
`/host/root/{lower,upper,work}` (ignora `EEXIST`) y monta un `OverlayFs` en
`/persist`; el adaptador `OverlayBackingInode` normaliza `Abi(ENOENT)`/
`Abi(EEXIST)` a `NotFound`/`AlreadyExists` y trata `list_xattrs` no soportado
como lista vacía. El smoke `persist` arranca QEMU dos veces con el mismo share:
la primera escritura de `/persist/file.txt` aparece en `root/upper/file.txt` del
host y el segundo arranque la lee de vuelta.

`NinePInode` implementa `create`, `mkdir`, `mknod` (solo `S_IFREG` y `S_IFIFO`),
`unlink`, `rmdir`, `symlink`/`readlink`, `hard_link`, `rename`, `write`,
`truncate`, `set_mode`, `set_owner` y `set_times`; los xattrs siguen en
`NotSupported`. `rename` usa `Trenameat` y el par `filesystem_id` (el `fs_id`
del cliente) para devolver `EXDEV` fuera del montaje; `hard_link` usa `Tlink`.
La ruta de un `NinePInode` se captura al construir el wrapper: un rename no
reescribe los handles anteriores, que a partir de ahí fallan con `ENOENT` o
alcanzan el nombre nuevo si el servidor lo reutiliza (no hay dentry cache).

Logs: `kernel: 9p mounted rw tag=<tag>`, `kernel: 9p none` (sin dispositivo),
`kernel: 9p mount error`, `kernel: 9p error`, `kernel: persist overlay ok`,
`kernel: persist overlay error` y `kernel: persist overlay none`. Nunca bloquea
el arranque. Límites: sin xattrs nativos (el listado no soportado se ve como
vacío), `mknod` solo REG/FIFO, un fid por operación (sin caché de fids),
`UTIME_NOW` fija la época porque el VFS lo traduce a `{0,0}`, `fsync`/`fdatasync`
validan el fd y devuelven 0 sin enviar `Tfsync` al servidor (solo
`NinePFs::sync` lo hace sobre la raíz), sin page cache (`cache_id = None`,
`cache_sharable = false`) y sin virtio-fs. El smoke
`repos/tests/qemu/9p-smoke.py` primero lista y lee el share y después
entra en ash para crear `rw.txt`, `rwdir`, un symlink, un hard link, una FIFO y
`trunc.txt`, renombrar, aplicar `chmod 600` y `touch -d @1234567890`; al cerrar
QEMU verifica en el host el contenido, modo, mtime, `nlink`, la FIFO, el
directorio y la ausencia de los nombres viejos.

## virtio-rng legacy

`virtio_rng::init()` se ejecuta justo después de `virtio_blk::init()` y antes
de `process::init`/userland. Nunca bloquea el boot: sin dispositivo registra
`kernel: virtio-rng none`; un dispositivo moderno (`1AF4:1044`) o un BAR/cola
no utilizables se registran como `kernel: virtio-rng error` (el moderno deja
además `kernel: virtio-rng modern not supported`). El éxito se anuncia con
`kernel: virtio-rng ok`.

El driver:

- escanea el bus 0 con `LegacyPciConfig` buscando `vendor=0x1AF4`,
  `device=0x1005`; `0x1044` devuelve `NotSupported` con log y la ausencia de
  ambos devuelve `NotFound`;
- exige BAR0 de I/O (`bit0=1`), activa I/O space y bus master, resetea el
  dispositivo, hace `ACKNOWLEDGE|DRIVER`, lee e ignora las features del
  dispositivo, negocia features de driver 0 y selecciona la cola 0;
- lee el `Queue Size` real (debe ser potencia de dos y caber en el layout) y
  publica el PFN de un `DmaBuffer` contiguo de 2 páginas (8 KiB), con
  descriptor table en `0`, avail ring alineado a 2, used ring alineado a 4096
  y un buffer de datos de 256 bytes después del used ring, sin solapes
  (128 descriptores ocupan hasta el byte 5392);
- por petición escribe el descriptor 0 como `addr=data`, `len<=256`,
  `WRITE` y sin `NEXT`, publica `avail.ring[avail_idx % size] = 0`,
  incrementa `avail.idx`, hace fence, notifica la cola 0 y hace polling de
  `used.idx` con un límite de 10M iteraciones; al completar exige
  `used.len == len` e `id == 0` y copia los datos al buffer del llamante;
- `fill_random(&mut [u8])` trocea en peticiones de 256 bytes, mantiene
  `avail_idx`/`last_used` y devuelve `NotFound` si no se inicializó.

`getrandom` (318) intenta primero `virtio_rng::fill_random`; si el dispositivo
no existe o falla, usa el xorshift64* de siempre. No cambian `flags`, `EFAULT`
ni el caso `len == 0`.

Limitaciones: protocolo legacy exclusivamente (no `0x1044`/virtio 1.0), sin
IRQ (polling), una sola petición en vuelo (el `SpinLock` global serializa),
sin reutilización concurrente de la cola, sin CSPRNG certificado y el
`DmaBuffer` de 2 páginas no se libera (no hay API de free de frames todavía).

## Red: virtio-net, e1000e, pila IPv4 y sockets

`virtio_net::init()` se ejecuta después de `virtio_rng::init()` y antes de
`net::init`/procesos. Busca `1AF4:1000` en el bus 0; un dispositivo moderno
(`1AF4:1041`) registra `kernel: virtio-net modern not supported` y devuelve
`NotSupported`. Exige BAR0 de I/O y bus master, negocia solo `VIRTIO_NET_F_MAC`,
publica dos `DmaBuffer` de 4 páginas (cola 0 RX, cola 1 TX) y lee la MAC de los
seis primeros bytes del device config. `init()` es idempotente. El wiring
registra `kernel: virtio-net mac=...`, `kernel: virtio-net none` o
`kernel: virtio-net error`; nunca bloquea el arranque.

El fallback F5 es Intel 82574L (`e1000e`, `8086:10d3/10f6/150c`).
`e1000e::init()` (en `repos/services/src/e1000e.rs`) solo se ejecuta cuando virtio-net
devolvió `Ok(None)`: escanea el bus 0 con `LegacyPciConfig`, exige BAR0 de
memoria de 128 KiB, activa `COMMAND.MEMORY|BUS_MASTER` antes de tocar el
dispositivo, mapea la BAR con `ActivePageTablesMapper`/`MmioRegion`, reserva 17
frames DMA contiguos (`DmaBuffer`) y arranca
`E1000e::init_with_options(..., allow_link_down())`. El adaptador `E1000eNet`
usa un `SpinLock` y expone `eth0` como `NetDevice` (MAC de `RAL0/RAH0`, MTU
1500, `UP|BROADCAST|MULTICAST|RUNNING`); `recv` llama a `service()` para
reciclar TX y refrescar el link, y `send` reintenta una vez tras `QueueFull`.
Los logs son `kernel: e1000e mac=<mac> link=up|down`, `kernel: e1000e none` o
`kernel: e1000e error stage=...`, y `kernel: net device=virtio|e1000e`.

La integración corrigió dos defectos del módulo: `STATUS.LU` es el bit 1
(`0x2`, no `0x4`) y `TDBAL0/TDBAH0` apuntan a `dma.phys + 0x100`, no a la base
compartida con el anillo RX. Sin esas correcciones QEMU reportaba link abajo y
leía descriptores RX como TX.

El driver virtio es síncrono y sin IRQ:

- la cabecera virtio-net legacy es de 10 bytes y se escribe a cero (sin
  offloads, GSO ni checksum);
- `send` publica un descriptor TX, notifica la cola 1 y hace polling del used
  ring con un límite de 10M iteraciones; un timeout marca `FAILED`;
- `recv` consulta el used ring RX, copia la trama sin los 10 bytes de cabecera,
  rearma el descriptor y notifica la cola 0; un buffer corto no detiene la cola;
- MTU 1500 y `MAX_FRAME_SIZE = 1514`; el layout se dimensiona con el Queue Size
  real (QEMU anuncia 256) y una sola operación está en vuelo por el `SpinLock`.

`net::init()` selecciona virtio-net primero y e1000e después, envuelve el
dispositivo en el enum `Nic` (que implementa `NetDevice` despachando a
`VirtioNet` o `E1000eNet`) y construye una única `NetStack<Nic>`. La sonda
DHCP usa el mismo `NetStack` genérico y la configuración de QEMU user-mode
(`10.0.2.15/24`, gateway `10.0.2.2`, DNS `10.0.2.3`). `kernel: net device=...`
identifica el driver activo; `kernel: net ok` indica pila publicada,
`kernel: net none` que no hay NIC y `kernel: net error` que la inicialización
falló. La pila (en `kernel-net`)
resuelve ARP, responde ICMP echo y ofrece sockets ICMP ping/raw (id/checksum
en ping, cabecera IP en raw, loopback local), mantiene colas UDP de 16 datagramas/64 KiB y
conexiones TCP activas y pasivas; `repos/services/src/net.rs` añade `UdpSocket`/
`TcpSocket`/`NetSocket`, puerto efímero, peer, listeners, handles aceptados y
`Drop` que libera el puerto/handle. La pila de `kernel-net` usa el modelo
neutral `kernel_net::network` (flags `LinkFlags`/`NetdevFlags` con bits
internos propios, `RouteTable`/`RouteScope`/etc. semánticos) y
`netlink::route` solo conserva estado y proveedor; los números wire rtnetlink
viven en `abi-linux/src/dispatch/net/netlink/route/linux.rs` y se conserva la
semántica de protocolo hardware/IANA (`IPPROTO`, Ethernet/ARP/IP/TCP/UDP).

Las syscalls 41-55 y 307 cubren `socket`, `socketpair`, `bind`, `connect`,
`listen`, `accept`/`accept4`, `sendto`, `recvfrom`, `sendmsg`/`sendmmsg`/`recvmsg`,
`shutdown`, `getsockname`, `getpeername`, `setsockopt` y `getsockopt` sobre
`AF_INET`, `AF_UNIX` (stream/datagram/`SOCK_SEQPACKET`) y `AF_NETLINK`;
`sendmsg`/`sendmmsg`/`recvmsg` están cableados en `syscall/mod.rs` y recorren
iovecs/control en todas las familias (`sendmmsg` reutiliza `sendmsg` por cada
`mmsghdr`, escribe `msg_len` y recorta `vlen` a 1024), con
`SCM_CREDENTIALS` (netlink/AF_UNIX con `SO_PASSCRED`), `SCM_RIGHTS` en `AF_UNIX`
(incluido seqpacket; fds instalados como el mismo `FdObject` compartido también
cross-slot, con `MSG_CMSG_CLOEXEC` y cierre de los no entregados)
y cmsgs de timestamp (`SO_TIMESTAMP*`, `SO_TIMESTAMPNS*`, `SO_TIMESTAMPING*`
OLD/NEW). `sendmsg` AF_UNIX datagram acepta un `sockaddr_un` pathname/abstract
(con o sin NUL final) o el peer conectado (errores `ENOENT`, `EDESTADDRREQ`,
`ENOTCONN`, `EPROTOTYPE`, `EINVAL`/`EFAULT`), stream y seqpacket encolan al
peer; stream copia como mucho la capacidad del canal y devuelve escritura
parcial (sin tope de 256 KiB), y seqpacket conserva el límite de mensaje con
una cola acotada por conexión y dirección (128
mensajes/64 KiB, máximo 64 KiB por mensaje), trunca al buffer del receptor con
`MSG_TRUNC` y soporta `socketpair`, pathname/abstract, `bind`/`listen`/
`connect`/`accept`/`accept4`, `getsockname`/`getpeername`, `SO_TYPE`
(`SOCK_SEQPACKET=5`) y `SO_ACCEPTCONN`. `recvmsg` del stream entrega los
derechos y las credenciales del primer byte; seqpacket los entrega por
mensaje. Las lecturas que drenan capacidad llaman a `wake_net_waiters` (fuera
de la ruta de finalización) para despertar `poll`/`epoll` de escritura. `SO_PASSRIGHTS` y `SO_PASSPIDFD` se almacenan,
`SO_PEERCRED` devuelve el peer `AF_UNIX`, `SO_PEERGROUPS` sus grupos
suplementarios, `SO_RCVBUF`/`SO_SNDBUF` duplican el
valor con topes Linux y `SO_RCVBUFFORCE`/`SO_SNDBUFFORCE` exigen
`CAP_NET_ADMIN`; `SO_ATTACH_FILTER`/`SO_DETACH_FILTER` validan la estructura del
filtro y `SOL_NETLINK` implementa ADD/DROP/LIST_MEMBERSHIPS.
Sobre TCP, `sendto`/`recvfrom` con dirección nula usan el stream conectado
(`sendto` no nula da `EISCONN`); `MSG_PEEK` copia sin consumir y
`MSG_DONTWAIT` devuelve `EAGAIN`. `recv`/`read` bloquean con
`Pending::NetRead` y `accept` con `Pending::NetAccept`; `send`/`write` aceptan
datos en la cola TCP (128 KiB o `SO_SNDBUF`) y aplican backpressure. El TCP de
`kernel-net` es fiable (retransmisión SYN/datos/FIN, RTT/RTO, reensamblado
fuera de orden, ventana dinámica y `window scale` del peer, congestión mínima,
keepalive, `TIME_WAIT`, errores ICMP a sockets); `net/dhcp_runtime.rs` renueva
y aplica leases (IP/máscara/gateway/DNS) y `services/net/route.rs` aplica
semánticamente las mutaciones de enlace/address/route/neighbor del wire
rtnetlink traducido en `abi-linux/src/dispatch/net/netlink/route/linux.rs`
sobre la pila/FIB/ARP viva. `setsockopt`/`getsockopt` aplican además
`SO_KEEPALIVE`/`TCP_KEEP*`, `SO_RCVBUF`/`SO_SNDBUF`, `SO_BINDTODEVICE`,
`SO_PRIORITY`, `SO_RCVTIMEO`/`SO_SNDTIMEO`, `IP_TOS`,
`IP_RECVTTL`/`IP_RETOPTS`/`IP_PKTINFO` y `SO_ERROR`. `kernel::net::poll` drena
la NIC y ejecuta temporizadores/DHCP desde el timer, la salida de syscall y el
idle del scheduler, y `wake_net_waiters` despierta
`NetRead`/`NetAccept`/`Poll`/`Epoll`; las escrituras y lecturas de streams y
seqpacket `AF_UNIX` despiertan ambos extremos cuando cambian datos o capacidad.

Limitaciones de red: una sola interfaz (virtio-net o e1000e, nunca ambas),
con `O_NONBLOCK`/`SOCK_NONBLOCK` y `MSG_DONTWAIT` en sockets de red, sin SACK
selectivo/SYN cookies/PMTU, `window scale` del peer con nuestro campo sin
escalar, sin IPv6, sin reensamblado de fragmentos IPv4 ni timestamps de
hardware; `SO_RCVTIMEO` usa un bucle acotado de poll y `SO_PRIORITY` no tiene
qdisc; el DNS externo se actualiza en `NetConfig` pero `/etc/resolv.conf` no
se reescribe en renovaciones; `ping_group_range` ya es el sysctl
`/proc/sys/net/ipv4/ping_group_range` (0644, escritura validada que actualiza
el rango efectivo vía `icmp_socket`); `ping` funciona con `SOCK_DGRAM` (usuario
`x` y root) y `SOCK_RAW` (root), y un rango `low > high` deniega con `EACCES`
sin `CAP_NET_RAW`; el DNS externo no se puede verificar en el entorno. `SCM_PIDFD`, los
filtros BPF reales siguen pendientes; `SCM_RIGHTS` comparte el mismo
open-file-description también entre slots; `ping_group_range` se movió a
`abi-linux/src/dispatch/net/ping_group_range.rs` (services conserva el estado neutral); `getsockopt` cubre
`SOL_SOCKET` y `SOL_NETLINK`. e1000e usa MSI-X (vector 0x50) con contador de
IRQ; sin VLAN, offloads, EEPROM/PHY avanzado, jumbo ni varias colas, y su DMA
pasa por el IOMMU. El `DmaBuffer` de 17 frames no se libera. La deuda detallada
está en `docs/tecnica/08-proximos-pasos.md`.


## F6: netlink de uevents y coherencia del used ring

`kernel_net::netlink` mantiene una cola acotada por socket (64 mensajes/64 KiB),
un registro global `Weak` por `(protocolo, pid)` con poda en `Drop`, autobind,
`EADDRINUSE` y envío usuario-usuario no bloqueante (`send_message`): unicast por
`nl_pid` (`-ECONNREFUSED` si el destino no existe o se cerró, `-EAGAIN` si su
cola está llena) y multicast por `nl_groups` (excluye al emisor; colas llenas
descartan el mensaje nuevo y cuentan overflow). `KOBJECT_UEVENT` acepta las
máscaras 1 (kernel), 2 (udev) y 3, usa payloads crudos (sin `nlmsghdr`) y
entrega los uevent del kernel **solo** al grupo 1 con `source_pid = 0`,
`source_groups = 1` y credenciales 0/0/0; el grupo 2 transporta los eventos
procesados que envían manager/worker y `libudev` (contrastado con systemd 262:
manager en grupo 1, worker en grupo 0 para unicast, monitor libudev en grupo
2). Al hacer bind con grupo 1, `repos/abi-linux/src/dispatch/net/netlink/uevent.rs` reproduce el
inventario de devfs (block, char dinámicos, tty y red) como eventos `add` con
DEVPATH `/devices/virtual/...`; `recvfrom`/`recvmsg` escriben el `sockaddr_nl`
real de origen y `recvmsg` entrega `SCM_CREDENTIALS` (`struct ucred`
pid/uid/gid del emisor; 0/0/0 para el kernel) cuando el socket tiene
`SO_PASSCRED`, con validación del buffer de control (`EFAULT`/`EINVAL`,
`MSG_CTRUNC`, `MSG_CMSG_CLOEXEC`). `recvmsg` añade también cmsgs de
timestamp (`SCM_TIMESTAMP*`/`SCM_TIMESTAMPING*` OLD/NEW); los writes
sintéticos a `/sys/.../uevent` se reenvían al grupo 1 mediante el hook
instalado en `net::init`/creación del socket uevent. `sendmsg` (46) y
`sendmmsg` (307) están cableados en `syscall/mod.rs`; además de netlink cubren
`AF_UNIX` datagram/stream con destino `sockaddr_un` (con o sin NUL)/peer,
escritura parcial de streams grandes y `SCM_RIGHTS`, y `recvmsg` instala la
misma referencia compartida del `FdObject` (también cross-slot) con
`MSG_CMSG_CLOEXEC`, marca `MSG_CTRUNC` y cierra los no entregados. Las opciones soportadas incluyen
`SO_ATTACH_FILTER`/`SO_DETACH_FILTER`, `SO_PASSRIGHTS`, `SO_PASSPIDFD`,
`SO_PEERCRED`, timestamps, `SO_RCVBUF`/`SO_SNDBUF` duplicados, `*BUFFORCE` con
`CAP_NET_ADMIN` y `SOL_NETLINK` ADD/DROP/LIST_MEMBERSHIPS, con `IFINDEX` también en el snapshot
`KOBJECT_UEVENT` y en `/sys/class/net/*/uevent`.
`ROUTE` comparte bind/cola/entrega usuario-usuario y el kernel instala un
`RouteProvider` neutral (`kernel_net::network`, con estado en
`kernel_net::netlink::route` y adaptador semántico en
`repos/services/src/net/route.rs`) con inventario de `lo` (ifindex 1, tipo
loopback), la interfaz activa (`eth0`, ifindex 2), direcciones, rutas
derivadas de la configuración de arranque (subred y default) y vecinos de la
caché ARP; la conversión wire/números rtnetlink (`ARPHRD_*`, `RT_SCOPE_*`,
`RTPROT_*`, `RTN_*`, `RT_TABLE_*`, `AF_*`, `IF_OPER_*`) está en
`abi-linux/src/dispatch/net/netlink/route/linux.rs`. `RTM_GETLINK`/`GETADDR`/`GETROUTE`/`GETNEIGH` responden con
`NLM_F_MULTI` y `NLMSG_DONE` (los dumps no emiten ACK adicional),
`RTM_NEWLINK`/`SETLINK`/`NEWADDR`/`DELADDR`/`NEWROUTE`/`DELROUTE`/`NEWNEIGH`/
`DELNEIGH` se validan con ACK/errores (`ENODEV`/`EINVAL`/`EEXIST`/`ESRCH`/
`ENOENT`/`EOPNOTSUPP`), el ACK replica el `nlmsg_pid` del emisor y las
mutaciones difunden multicast a `RTNLGRP_LINK`, `RTNLGRP_IPV4_IFADDR`,
`RTNLGRP_IPV6_IFADDR`, `RTNLGRP_IPV4_ROUTE`, `RTNLGRP_IPV6_ROUTE` y
`RTNLGRP_NEIGH`. El dispatch tolera padding de ceros y un último frame no
alineado (iproute2); Ethernet físico ya no publica `IFLA_INFO_KIND=ether`. El
provider real mantiene `lo` modificable mediante overlay y valida el enlace en
las mutaciones de la interfaz activa con ACK; el snapshot sigue derivado de la
NIC y no hay FIB mutable con persistencia de rutas/vecinos añadidos.
`SOL_NETLINK` añade `NETLINK_PKTINFO` (cmsg con el grupo de destino),
`BROADCAST_ERROR`, `NO_ENOBUFS`, `LISTEN_ALL_NSID`, `CAP_ACK`, `EXT_ACK` y
`GET_STRICT_CHK`; `recvfrom`/`recvmsg` netlink admiten `MSG_PEEK|MSG_TRUNC`
(devuelve `datagram_len` sin consumir). `NETLINK_GENERIC` (16) existe con
soporte mínimo de controlador (dump vacío con `NLMSG_DONE`, `ENOENT` al buscar
familias y `EOPNOTSUPP` para el resto) para que NetworkManager no falle al
abrir sus sockets. Límites: sin FIB mutable, rutas multipath/`RTA_VIA`/
`RTA_SRC`, TLVs de ACK extendido, rings RX/TX ni familias nl80211/ethtool.
En sysfs (vistas Linux en `abi-linux/src/linux_views/sysfs/`), `/sys/class/net/lo`
y `/sys/class/net/eth0` publican `INTERFACE` e `IFINDEX` (`1` y `2`) en su
`uevent`; el snapshot `NETLINK_KOBJECT_UEVENT` incluye también `IFINDEX` para
`lo` y la interfaz activa. `abi-linux/src/dispatch/net/netlink/uevent.rs`
reproduce el inventario de devfs al unir el grupo 1; el parser de escrituras
`uevent` Linux está en `abi-linux/src/linux_views/sysfs/uevent.rs` y
`fs/src/sysfs/uevent.rs` solo conserva el modelo neutral con hook `emit`.

La lectura de `used.idx` del virtqueue legacy pasó a ser una carga de 16 bits
alineada en `kernel_core::dma`; la lectura byte a byte se conserva solo para
offsets impares. La ruta alineada no emite fences por iteración: los llamadores
ejecutan `fence(SeqCst)` al observar el cambio (o tras el bucle), de modo que el
polling no paga dos `mfence` por vuelta. Esto elimina el tear que corrompía
ext4 y page cache bajo carga.
