# 06 — virtio y red

Drivers legacy virtio-blk, virtio-rng, virtio-net y virtio-9p, cola split,
peticiones por polling, API, registro `vda`/`vdaN`, integración con ext4/9p/VFS
y con la pila IPv4; límites.

## virtio-blk legacy (`virtio_blk.rs`)

### Alcance

Driver mínimo para el dispositivo legacy virtio-blk 0.9 sobre PCI
(`vendor=0x1AF4`, `device=0x1001`), el que expone QEMU con
`-device virtio-blk-pci,disable-modern=on`. Se inicializa en `kernel_main`
después de `paging active` y antes de `process::init`/userland, cuando la
identidad y el direct map ya están activos y `DmaBuffer` puede tocar los frames.
No hay IRQ ni block layer con buffer cache; el driver se integra con devfs
(registro de nodos de bloque) y con el VFS (ext4 read-only/read-write y montaje
por fuente).

### Descubrimiento y configuración

1. `LegacyPciConfig` escanea el bus 0 (dispositivos 0..32). Para cada función
   presente lee `vendor_id` y `header_type`; si el bit 7 de `header_type` está
   activo recorre las 8 funciones. Un `device` con `0x1AF4:0x1001` es el
   objetivo; `0x1AF4:0x1042` (moderno) registra
   `kernel: virtio-blk modern not supported` y devuelve `NotSupported`. Sin
   coincidencia devuelve `NotFound`.
2. Lee BAR0 (`0x10`): exige que sea I/O (`bit0=1`) y toma `base = bar & !3`.
   Comprueba que `base + 0x1C` cabe en los 16 bits de puertos.
3. Lee `command` (`0x04`) y activa I/O space (`bit0`) y bus master (`bit2`) sin
   tocar el resto de bits.
4. Asigna antes de tocar el dispositivo un `DmaBuffer` contiguo de 4 páginas
   (16 KiB) con `DmaBuffer::alloc`; si falla devuelve `NoMemory` y el
   dispositivo queda intacto.
5. Secuencia legacy: status `0` (reset), `ACKNOWLEDGE|DRIVER`, lectura e
   ignorado de las features del dispositivo, features de driver `0`, selección
   de la cola 0, lectura del `Queue Size`, PFN del buffer
   (`dma.phys() >> 12`), capacidad de sectores y `DRIVER_OK`. Nunca se escribe
   `FEATURES_OK`: no existe en el transporte legacy.
6. `init()` guarda el dispositivo en `SpinLock<Option<VirtioBlk>>` y es
   idempotente; las llamadas posteriores devuelven `(bus, device, capacity)`
   sin reescanear PCI ni repetir el self-test.

### Layout de la cola

El transporte legacy no negocia el tamaño de cola: el dispositivo calcula los
offsets de avail/used a partir de su propio `Queue Size`. QEMU reporta 256
entradas para virtio-blk legacy, así que el layout debe dimensionarse con 256
(y no con 128) para que el device encuentre el avail ring. Las 4 páginas
alcanzan justo:

| Región | Offset | Bytes |
|---|---:|---:|
| descriptor table | 0 | 4096 (`256 * 16`) |
| available ring | 4096 | 518 (`6 + 2*256`) |
| used ring | 8192 | 2054 (`6 + 8*256`) |
| header de request | 10256 | 16 |
| datos | 10272 | 4096 (8 sectores) |
| status | 14368 | 1 |
| fin | 14369 | `<= 16384` |

El descriptor table empieza en el PFN; avail se alinea a 2 y used a 4096
(`PAGE_SIZE`). Las regiones de header/datos/status se colocan después del used
ring, alineadas a 16, y una función pura (`RingLayout::for_size`) rechaza
cualquier tamaño que no sea potencia de dos entre 8 y 256 o que no quepa en el
buffer. Para 128 descriptores los offsets son 2048/4096/5136/5152/9248.

### Peticiones

Cada `read_sectors(sector, out)` o `write_sectors(sector, data)` valida que la
longitud sea distinta de cero, múltiplo de 512, `<= 4096` y que
`sector + sectores` no desborde ni supere `capacity`. Después:

1. escribe tres descriptores: 0 header (`NEXT`, `next=1`), 1 datos
   (`NEXT|WRITE` solo si el dispositivo escribe, es decir, en lectura) y 2
   status (`WRITE`, `next=0`);
2. escribe el header `type=REQ_IN/REQ_OUT`, `reserved=0`, `sector` y copia los
   datos de entrada en el área DMA;
3. pone el status a `0`, publica `avail.idx` incrementado y
   `avail.ring[avail_idx % size] = 0`, ejecuta `fence(SeqCst)` y notifica la
   cola 0;
4. hace polling de `used.idx` con `core::hint::spin_loop` y un máximo de
   200.000.000 iteraciones (presupuesto amplio para escrituras del host); al
   completar lee el ISR (read-to-clear) y el status:
   `0` OK, `1` `KernelError::Io`, `2` `NotSupported`, otro `Corrupted`. En
   timeout marca `FAILED` y devuelve `Timeout`.

`last_used` conserva el último `used.idx` observado. Solo hay una petición en
vuelo, así que un único descriptor chain es suficiente.

### Self-test y logs

`init()` lee el sector 0 (512 bytes) y registra
`kernel: virtio-blk sector0=<hex>` con los primeros cuatro bytes en
little-endian, o `kernel: virtio-blk read error` si falla. Después,
`register_block_devices` lee la tabla MBR/GPT para publicar `vdaN`; el boot
solo lee y el primer escrito lo provoca un montaje RW explícito. El wiring de `kernel_main` registra:

- `kernel: virtio-blk capacity=<sectores>` si `init()` devuelve `Ok`;
- `kernel: virtio-blk none` si no hay dispositivo (`NotFound`);
- `kernel: virtio-blk error` para cualquier otro error (moderno, BAR no I/O,
  cola inválida, sin memoria, etc.);
- `kernel: block devices <nombres>` tras registrar `vda`/`vdaN`;
- `kernel: block partition table error` si el registro conserva solo el disco
  completo porque MBR/GPT no se pudo parsear.

Ningún fallo bloquea el boot.

### API

- `pub fn init() -> KernelResult<(u16, u16, u64)>`: `(bus, device, capacity)`.
- `pub fn read_sectors(sector: u64, out: &mut [u8]) -> KernelResult<()>`.
- `pub fn write_sectors(sector: u64, data: &[u8]) -> KernelResult<()>`.
- `VirtioBlockDevice`: adaptador `kernel_fs::block::BlockDevice` en
  `virtio_blk/block.rs`; trocea en <= 8 sectores, valida rango, expone
  `is_writable() = true` y usa `REQ_OUT` para `write_blocks`. `flush` es no-op
  porque no se negocia `VIRTIO_BLK_F_FLUSH`; el host persiste la imagen al
  cerrar QEMU.
- `pub fn capacity_sectors() -> KernelResult<u64>`.
- `pub fn register_block_devices(capacity: u64) -> KernelResult<Vec<String>>`:
  publica `vda` y sus particiones primarias `vdaN` en devfs y devuelve los
  nombres registrados en orden.
- `pub struct VirtioBlockDevice`: implementa
  `kernel_fs::block::BlockDevice` con bloques de 512 bytes. `read_blocks`
  rechaza buffers vacíos o no alineados, valida `first * 512`, trocea en
  peticiones de <= 8 sectores y delega en `read_sectors`.

`VirtioBlk` y el global `VIRTIO_BLK` son privados; las funciones públicas
devuelven `NotFound` mientras no se haya inicializado el driver.

### Nodos de bloque y montaje por fuente (F3.3-a)

Tras `virtio_blk::init()`, `kernel_main` llama a `register_block_devices` con la
capacidad en sectores. El registro publica primero el disco completo `vda` y
después cada partición primaria leída de MBR/GPT (`vda1`, `vda3`, ...), cada una
como `PartitionDevice` sobre el mismo `Arc<dyn BlockDevice>`. Un disco sin tabla
sigue exponiendo `/dev/vda`; un error al parsear la tabla registra
`kernel: block partition table error` y conserva el nodo del disco completo. Los
nodos son de solo lectura (`read_only = true`). El log de éxito es
`kernel: block devices vda vda1 ...`; `register_block_devices` devuelve los
nombres para ese log.

`vfs::mount` resuelve la fuente ext4 con `block_device_from_source`: acepta
`/dev/vda1` y el nombre desnudo `vda1`, rechaza rutas con componentes extra y
devuelve `ENODEV` si el nombre no está registrado. `mount -t ext4 /dev/vda1
/dir` usa esta ruta, monta siempre `RDONLY` y no depende del auto-mount de
`/mnt`. `mount_ext4_disk` sigue escaneando MBR/GPT y monta la primera partición
ext4 válida en `/mnt`; si no hay tabla o ninguna partición sirve, cae al disco
completo (`mount_ext4`). `Ext4Fs::new` valida superbloque y descriptores mediante
`libs/ext4-ro`; el I/O de montaje ocurre antes de tomar el lock del VFS. El
parser y el dispositivo quedan bajo un `SpinLock` propio y los inodos ext4
(`ino`, `mode`, `size`, ruta absoluta) implementan `lookup`, `readdir` y `read`;
las mutaciones devuelven `EROFS`.

`kernel: ext4 mounted` indica éxito; `kernel: ext4 mounted partition=N` cuando se
usó una partición; `kernel: ext4 none` cubre un disco ausente o una imagen sin
superbloque ext4 válido; `kernel: ext4 error` cubre fallos de I/O, timeout o
memoria. Ninguno altera el arranque normal.

### Limitaciones

- Sin IRQ: todo es polling síncrono con un límite de iteraciones.
- Solo transporte PCI legacy 0.9; no se soporta `0x1042`/virtio 1.0, MMIO ni
  MSI-X.
- Solo LBA con sectores de 512 bytes; MBR/GPT se parsean para publicar
  `vdaN`, pero no hay block layer genérico con buffer cache, flush ni
  writeback (ext4 usa el adaptador directo `VirtioBlockDevice`).
- Sin caché ni segmentos múltiples; ext4 solo lee.
- Los nodos de bloque no tienen major/minor reales ni eventos hotplug; el
  registro de devfs es de solo lectura para ellos.
- Una petición en vuelo y sin reutilización concurrente de la cola.
- El `DmaBuffer` de 4 páginas no se libera: `kernel-core` todavía no tiene una
  API de liberación de frames para DMA.

## virtio-rng legacy (`virtio_rng.rs`)

### Alcance

Driver mínimo para el dispositivo legacy virtio-rng 0.9 sobre PCI
(`vendor=0x1AF4`, `device=0x1005`), el que expone QEMU con
`-device virtio-rng-pci,disable-modern=on`. Se inicializa en `kernel_main`
justo después de `virtio_blk::init()` y antes de `process::init`/userland.
Alimenta la syscall `getrandom`; no hay IRQ, entropía acumulada ni CSPRNG.

### Descubrimiento y configuración

1. `LegacyPciConfig` escanea el bus 0 (dispositivos 0..32, funciones 0..8 si el
   bit 7 de `header_type` está activo). Un `0x1AF4:0x1005` es el objetivo;
   `0x1AF4:0x1044` (moderno) registra `kernel: virtio-rng modern not supported`
   y devuelve `NotSupported`. Sin coincidencia devuelve `NotFound`.
2. Lee BAR0 (`0x10`): exige I/O (`bit0=1`), toma `base = bar & !3` y comprueba
   que `base + 0x1C` cabe en los 16 bits de puertos.
3. Lee `command` (`0x04`) y activa I/O space (`bit0`) y bus master (`bit2`).
4. Asigna antes de tocar el dispositivo un `DmaBuffer` contiguo de 2 páginas
   (8 KiB); si falla devuelve `NoMemory` y el dispositivo queda intacto.
5. Secuencia legacy: status `0` (reset), `ACKNOWLEDGE|DRIVER`, lectura e
   ignorado de las features del dispositivo, features de driver `0`, selección
   de la cola 0 y lectura del `Queue Size`. El tamaño debe ser potencia de dos
   y `<= 128`; después publica el PFN (`dma.phys() >> 12`) y escribe
   `ACKNOWLEDGE|DRIVER|DRIVER_OK`.
6. `init()` guarda el dispositivo en `SpinLock<Option<VirtioRng>>` y es
   idempotente: las llamadas posteriores devuelven `Ok(())` sin reescanear PCI.

### Layout de la cola

El transporte legacy deriva los offsets de avail/used del `Queue Size` del
dispositivo. QEMU reporta 8 entradas para virtio-rng legacy; el driver acepta
hasta 128 porque el used ring debe quedar alineado a una página y el buffer de
datos de 256 bytes debe caber en la segunda página. Para 8 descriptores:

| Región | Offset | Bytes |
|---|---:|---:|
| descriptor table | 0 | 128 (`8 * 16`) |
| available ring | 128 | 22 (`6 + 2*8`) |
| used ring | 4096 | 70 (`6 + 8*8`) |
| datos aleatorios | 4176 | 256 |
| fin | 4432 | `<= 8192` |

`RingLayout::for_size` rechaza tamaños cero, no potencia de dos, `> 128` o que
no quepan en el buffer; avail se alinea a 2, used a 4096 y los datos a 16,
siempre sin solapes. Para 64 descriptores los offsets son 1024/4096/4624 y para
128 son 2048/4096/5136.

### Peticiones

`fill_random(buffer)` trocea el buffer en bloques de como máximo 256 bytes. Por
cada bloque:

1. escribe el descriptor 0 con `addr = phys(data)`, `len = bloque`, flags
   `WRITE` y `next = 0` (sin `NEXT`);
2. publica `avail.ring[avail_idx % size] = 0`, incrementa `avail.idx`, ejecuta
   `fence(SeqCst)` y notifica la cola 0;
3. hace polling de `used.idx` con `spin_loop` y un máximo de 10.000.000
   iteraciones; si expira marca `FAILED` y devuelve `Timeout`;
4. lee el elemento `used.ring[last_used % size]`, exige `id == 0` y
   `len == bloque` (`Corrupted` si no), avanza `last_used` y copia los datos del
   área DMA al buffer del llamante. El ISR se lee para limpiarlo aunque no haya
   IRQ.

Solo hay una petición en vuelo: el `SpinLock` global serializa las llamadas y
`last_used`/`avail_idx` conservan los índices entre bloques.

### Logs y API

`init()` no hace self-test. El wiring de `kernel_main` registra:

- `kernel: virtio-rng ok` si `init()` devuelve `Ok`;
- `kernel: virtio-rng none` si no hay dispositivo (`NotFound`);
- `kernel: virtio-rng error` para cualquier otro error (moderno, BAR no I/O,
  cola inválida, sin memoria, etc.).

Ningún fallo bloquea el boot. API pública:

- `pub fn init() -> KernelResult<()>`: idempotente.
- `pub fn fill_random(buffer: &mut [u8]) -> KernelResult<()>`: vacío es
  `Ok(())`; sin dispositivo devuelve `NotFound`.

`VirtioRng` y `VIRTIO_RNG` son privados. `getrandom` (318) llama a
`fill_random` después de validar flags y el buffer; si devuelve error, usa el
xorshift64* existente sin cambiar el valor de retorno (`len`) ni `EFAULT`.

### Limitaciones

- Sin IRQ: polling síncrono con un límite de 10M iteraciones por bloque.
- Solo transporte PCI legacy 0.9; no se soporta `0x1044`/virtio 1.0, MMIO ni
  MSI-X.
- Una petición en vuelo; el lock global serializa todos los llamantes.
- Sin entropía acumulada, sin `RDRAND` y sin certificación de CSPRNG.
- El `DmaBuffer` de 2 páginas no se libera: no hay API de liberación de frames
  para DMA.

## virtio-net legacy (`virtio_net.rs`)

### Alcance

Driver mínimo para el dispositivo legacy virtio-net 0.9 sobre PCI
(`vendor=0x1AF4`, `device=0x1000`), el que expone QEMU con
`-device virtio-net-pci,disable-modern=on` y `-netdev user`. Se inicializa en
`kernel_main` después de `virtio_rng::init()` y antes de `net::init`/procesos.
Expone la interfaz `eth0` como `kernel_net::NetDevice`; no hay IRQ, offloads ni
pila dentro del driver.

### Descubrimiento y configuración

1. `LegacyPciConfig` escanea el bus 0 (dispositivos 0..32, funciones 0..8 si el
   bit 7 de `header_type` está activo). Un `0x1AF4:0x1000` es el objetivo;
   `0x1AF4:0x1041` (moderno) registra
   `kernel: virtio-net modern not supported` y devuelve `NotSupported`. Sin
   coincidencia devuelve `NotFound`.
2. Lee BAR0 (`0x10`): exige I/O (`bit0=1`), toma `base = bar & !3` y comprueba
   que la ventana de 0x1C bytes cabe en los 16 bits de puertos.
3. Activa I/O space y bus master en `command` (`0x04`).
4. Reserva antes de tocar el dispositivo dos `DmaBuffer` contiguos de 4 páginas
   (16 KiB): uno para RX y otro para TX. Un fallo devuelve `NoMemory` y el
   dispositivo queda reseteado.
5. Secuencia legacy: status `0`, `ACKNOWLEDGE|DRIVER`, lectura de features y
   negociación de `VIRTIO_NET_F_MAC` (`1 << 5`) si el dispositivo la ofrece.
6. Lee el `Queue Size` de las colas 0 (RX) y 1 (TX). Debe ser potencia de dos
   entre 8 y 256; QEMU legacy anuncia 256. Publica el PFN de cada buffer y lee
   la MAC de los dos primeros dwords del device config (`MAC_OFFSET = 0`, seis
   bytes bajos en little-endian). Escribe `DRIVER_OK` y publica el primer
   descriptor RX antes de volver.
7. `init()` guarda el dispositivo en `SpinLock<Option<Arc<VirtioNet>>>` y es
   idempotente: las llamadas posteriores devuelven el mismo `Arc` sin
   reescanear PCI ni rearmar las colas.

### Layout de las colas

Cada cola tiene su propio `DmaBuffer` de 4 páginas. El tamaño se toma del
dispositivo y el layout no se negocia:

| Tamaño | Descriptores | Available | Used | Datos | Fin |
|---:|---:|---:|---:|---:|---:|
| 8 | 0 | 128 | 4096 | 4176 | 6224 |
| 128 | 0 | 2048 | 4096 | 5136 | 7184 |
| 256 | 0 | 4096 | 8192 | 10256 | 12304 |

La tabla de descriptores empieza en el PFN, available se alinea a 2, used a
4096 (`PAGE_SIZE`) y el buffer de datos a 16. El buffer de datos es de 2048
bytes y debe caber en la ventana de 16 KiB; `RingLayout::for_size` rechaza
tamaños no potencia de dos, fuera de `8..=256` o que no quepan.

### Cabecera virtio-net

La cabecera legacy sin buffers fusionables mide 10 bytes y se escribe a cero
(sin offloads, GSO ni checksum):

```text
flags u8   gso_type u8   hdr_len u16   gso_size u16   csum_start u16   csum_offset u16
```

`NetHeader::ZERO` produce `[0u8; 10]`; el test fija offsets y tamaño. El
dispositivo entrega en RX una trama completa precedida por esa cabecera; el
driver copia solo la trama.

### TX y RX

- **TX**: `Queue::submit_tx` valida `1..=MTU+14` (hasta 1514 bytes), escribe la
  cabecera y la trama en el buffer, publica el descriptor 0 (sin `WRITE` ni
  `NEXT`) y notifica la cola 1. `DeviceState::send` hace fence, notifica y hace
  polling de `used.idx` con un límite de 10M iteraciones; exige `id == 0`. Un
  timeout marca el dispositivo `FAILED` y devuelve `Timeout`.
- **RX**: `Queue::take_rx` compara `used.idx` con `last_used`; una diferencia
  distinta de 1 es `Corrupted`. `DeviceState::recv` valida que la longitud del
  used esté entre 10 y 2048, copia la trama desde `data + 10` y rearma el
  descriptor RX **antes** de devolver, incluso si el buffer del llamador era
  corto o el completion malformado. Después hace fence y notifica la cola 0.
- Ambas direcciones leen el ISR (read-to-clear) aunque no haya IRQ. El
  `SpinLock` del `DeviceState` serializa el driver: solo hay una operación en
  vuelo.

### API e integración

- `pub fn init() -> KernelResult<Option<Arc<VirtioNet>>>`: idempotente;
  `Ok(None)` sin dispositivo legacy y error para moderno/BAR/cola inválidos.
- `VirtioNet` implementa `NetDevice`: `name() = "eth0"`, MAC de configuración,
  `mtu() = 1500`, flags `UP | BROADCAST | RUNNING`, `send` y `recv`
  sincrónicos.
- `format_mac(mac, &mut [u8; 17])` es `pub(crate)` y lo usa el wiring para
  imprimir `kernel: virtio-net mac=aa:bb:cc:dd:ee:ff`.

Logs del arranque:

- `kernel: virtio-net mac=<mac>` si `init()` devuelve un dispositivo;
- `kernel: virtio-net none` si no hay dispositivo (`NotFound`);
- `kernel: virtio-net error` para cualquier otro error (moderno, BAR no I/O,
  cola inválida, sin memoria, etc.).

Ningún fallo bloquea el boot.

`net::init()` toma el `Arc<VirtioNet>` y construye una única
`NetStack<VirtioNet>` con `10.0.2.15/24`, gateway `10.0.2.2` y DNS
`10.0.2.3`. Los logs son `kernel: net ok`, `kernel: net none` o
`kernel: net error`. Sobre esa pila, `kernel/src/net.rs` implementa
`UdpSocket`/`TcpSocket`/`NetSocket`, las syscalls 41-53 y 55, los flags de
`socket` (`SOCK_CLOEXEC`/`SOCK_NONBLOCK`) e `IPPROTO_TCP`/`IPPROTO_UDP`;
`getsockopt` cubre `SOL_SOCKET` y `sendto`/`recvfrom` sobre TCP con dirección
nula usan el stream conectado. El bloqueo sigue siendo `Pending::NetRead` (ver
`04-ipc-terminal-proc.md` y `05-vfs-y-descriptores.md`). El smoke `net-smoke.py`
valida UDP echo, `tcp-smoke.py` el cliente TCP y `xpm-net-smoke.py` la
sincronización/búsqueda HTTP de `xpm` con QEMU user-mode networking.

### Limitaciones

- Solo transporte PCI legacy 0.9; no se soporta `0x1041`/virtio 1.0, MMIO ni
  MSI-X.
- Sin IRQ: TX hace polling síncrono con un límite de 10M iteraciones y RX
  consulta el used ring.
- Una operación en vuelo por dirección y una sola cola RX/TX; sin buffers RX
  fusionables, GSO, checksum offload ni control de link.
- MTU fija de 1500 y una sola interfaz; la configuración IP es estática.
- Los dos `DmaBuffer` de 4 páginas no se liberan: no hay API de liberación de
  frames para DMA.

## virtio-9p legacy (`virtio_9p.rs`)

### Alcance

Driver mínimo para el dispositivo legacy virtio-9p 0.9 sobre PCI
(`vendor=0x1AF4`, `device=0x1009`), el que expone QEMU con
`-device virtio-9p-pci,disable-modern=on,mount_tag=host0`. Se inicializa en
`kernel_main` después de virtio-net y de la pila de red, y monta el share en
`/host`. No hay IRQ, caché de páginas ni transporte moderno; el cliente 9P vive
en `kernel-fs/src/ninep.rs` (fachada), `ninep/proto.rs` (mensajes y fids) y
`ninep/inode.rs` (`NinePInode`), y este módulo solo implementa el canal.

### Descubrimiento y configuración

1. `LegacyPciConfig` escanea el bus 0 (dispositivos 0..32, funciones 0..8 si el
   bit 7 de `header_type` está activo). Un `0x1AF4:0x1009` es el objetivo;
   `0x1AF4:0x1049` (moderno) registra
   `kernel: virtio-9p modern not supported` y devuelve `NotSupported`. Sin
   coincidencia devuelve `NotFound`.
2. Lee BAR0 (`0x10`): exige I/O (`bit0=1`), toma `base = bar & !3` y comprueba
   que la ventana hasta el mount tag máximo (`0x14 + 2 + 256`) cabe en los 16
   bits de puertos.
3. Activa I/O space y bus master en `command` (`0x04`).
4. Reserva antes de tocar el dispositivo un `DmaBuffer` contiguo de 7 páginas
   (28 KiB); si falla devuelve `NoMemory` y el dispositivo queda intacto.
5. Secuencia legacy: status `0`, `ACKNOWLEDGE|DRIVER`, lectura de features y
   negociación de `VIRTIO_9P_MOUNT_TAG` (`F_MOUNT_TAG = 1 << 0`). Si el
   dispositivo no ofrece el bit, registra
   `kernel: virtio-9p mount tag feature missing`, resetea y devuelve
   `NotSupported`.
6. Lee el `Queue Size` de la cola 0. Debe ser potencia de dos entre 8 y 256;
   QEMU legacy anuncia 128. Publica el PFN (`dma.phys() >> 12`) y escribe
   `ACKNOWLEDGE|DRIVER|DRIVER_OK`.
7. Lee el mount tag de la configuración: `tag_len` en el offset 0 y el tag en el
   offset 2, little-endian, no vacío, de como mucho 256 bytes y UTF-8 válido.
   Un tag ausente o inválido devuelve `NotSupported`.
8. `init()` guarda el dispositivo en `SpinLock<Option<Arc<Virtio9p>>>` y es
   idempotente: `Ok(None)` sin dispositivo legacy y error para moderno,
   BAR/cola/tag inválidos o falta de memoria. Las llamadas posteriores
   devuelven el mismo `Arc` sin reescanear PCI.

### Layout de la cola

El transporte legacy deriva los offsets de avail/used del `Queue Size` del
dispositivo. El layout de 7 páginas reserva request y response de `MAX_MSIZE`
(8192) cada uno. Para 128 descriptores:

| Región | Offset | Bytes |
|---|---:|---:|
| descriptor table | 0 | 2048 (`128 * 16`) |
| available ring | 2048 | 262 (`6 + 2*128`) |
| used ring | 4096 | 1030 (`6 + 8*128`) |
| request 9P | 5136 | 8192 |
| response 9P | 13328 | 8192 |
| fin | 21520 | `<= 28672` |

Para 256 descriptores los offsets son 4096/8192/10256/18448 y el fin 26640.
`RingLayout::for_size` rechaza tamaños que no sean potencia de dos entre 8 y
256 o que no quepan en el buffer.

### Peticiones

`Virtio9p` implementa `kernel_fs::NinePChannel`. Cada `request`:

1. valida que request y response no estén vacíos y no superen `MAX_MSIZE`
   (`InvalidArgument`);
2. escribe dos descriptores encadenados: 0 request (legible por el dispositivo,
   `NEXT`, `next=1`) y 1 response (escribible, `WRITE`, `next=0`);
3. copia el mensaje 9P al área DMA, publica `avail.ring[avail_idx % size] = 0`,
   incrementa `avail.idx`, ejecuta `fence(SeqCst)` y notifica la cola 0;
4. hace polling de `used.idx` con `spin_loop` y un máximo de 10.000.000
   iteraciones; un timeout marca el dispositivo `FAILED` y devuelve `Timeout`;
5. exige que el used ring avance exactamente una entrada, que el `id` sea 0
   (cabeza de la cadena) y que `len` no supere el buffer de response ni
   `MAX_MSIZE`; cualquier otra cosa es `Corrupted`;
6. lee el ISR (read-to-clear) y copia la respuesta al buffer del llamador.

El `SpinLock` del estado serializa el driver: solo hay una petición en vuelo.
El DMA de 7 páginas no se libera porque `kernel-core` todavía no tiene una API
de liberación de frames para `DmaBuffer`.

### Montaje e integración con 9P

`kernel_main` llama a `virtio_9p::init()` y, si devuelve un dispositivo, toma su
mount tag y llama a `vfs::mount_9p(device, tag)`. Esa función construye
`kernel_fs::NinePFs` y monta la raíz en `/host` con `MountFlags::empty`, así que
el VFS reenvía creates, writes, metadatos y rename al share. El cliente negocia
`Tversion` (`9P2000.L`, `msize` acotado a 8192), adjunta la raíz con `Tattach` y
resuelve cada operación con fids temporales: `Twalk`/`Tlopen`/`Tread`/
`Treaddir`/`Tgetattr`/`Tclunk` para lectura y `Tlcreate`, `Tmkdir`, `Tmknod`,
`Tsymlink`, `Treadlink`, `Tsetattr`, `Tfsync`, `Tlink`, `Trenameat`,
`Tunlinkat` y `Twrite` para las mutaciones. `Twrite` se trocea a `msize - 23` y
`Tread` a `msize - 11`; los detalles del protocolo están en la documentación de
`kernel-fs`.

Si el montaje RW termina bien, `kernel_main` llama a
`vfs::mount_persistent_overlay`: crea `/host/root/{lower,upper,work}` (ignorando
`EEXIST`) y monta un `OverlayFs` en `/persist`. El adaptador
`OverlayBackingInode` normaliza `Abi(ENOENT)`/`Abi(EEXIST)` a
`NotFound`/`AlreadyExists` y trata el listado de xattrs no soportado como lista
vacía. El smoke `persist` arranca dos veces sobre el mismo share y verifica que
`root/upper/file.txt` del host contiene `persist-ok` y que el segundo arranque
lo lee por `/persist`.

Logs del arranque:

- `kernel: 9p mounted rw tag=<tag>` si el montaje termina bien;
- `kernel: 9p none` si no hay dispositivo legacy (`Ok(None)`);
- `kernel: 9p mount error` si `NinePFs::new` o `mount_9p` fallan;
- `kernel: 9p error` para moderno/BAR/cola/tag inválidos o falta de memoria;
- `kernel: persist overlay ok`/`error`/`none` para el overlay de `/persist`.

Ningún fallo bloquea el boot.

### Limitaciones

- Solo transporte PCI legacy 0.9; no se soporta `0x1049`/virtio 1.0, MMIO ni
  MSI-X, ni virtio-fs.
- Sin IRQ: polling síncrono con un límite de 10M iteraciones y una petición en
  vuelo.
- El cliente es read-write para datos y namespace: cubre create/mkdir/mknod
  (solo REG/FIFO), unlink/rmdir, symlink/readlink, hard links, rename,
  write/truncate y `set_mode`/`set_owner`/`set_times`; los xattrs siguen
  devolviendo `NotSupported`/`EOPNOTSUPP` (el adaptador del overlay persistente
  ve una lista vacía) y `mknod` de char/block/socket `EOPNOTSUPP`.
- `msize` máximo 8192 y `Twalk` limitado a 16 componentes por mensaje; cada
  operación abre un fid temporal y no hay caché de fids entre llamadas.
- `rename` usa `Trenameat` y `EXDEV` por `filesystem_id`; los wrappers creados
  antes del rename conservan la ruta antigua y fallan con `ENOENT` (o actúan
  sobre el nombre nuevo si el servidor lo reutiliza).
- `UTIME_NOW` de la forma de ruta llega como época porque el VFS lo traduce a
  `{0,0}`; `futimens` aplica tiempos explícitos al inodo del descriptor.
  `fsync`/`fdatasync` validan el fd y devuelven 0 sin enviar `Tfsync` (solo
  `NinePFs::sync` lo hace sobre la raíz), y no hay page cache
  (`cache_id = None`, `cache_sharable = false`).
- Sin números de dispositivo ni hotplug.
- El `DmaBuffer` de 7 páginas no se libera.

## virtio-gpu moderno y DRM (F4.1b)

### Alcance

Conecta el dispositivo moderno `1af4:1050` (QEMU
`-device virtio-gpu-pci,disable-legacy=on`) con el nodo `/dev/dri/card0` de
F4.1. El backend de memoria sigue siendo el fallback y conserva su semántica
exacta; cuando el sondeo termina, `DrmBackendOps` selecciona el backend
virtio-gpu y los ioctls, `mmap` y el ciclo de vida de `DrmFile` no cambian.

Piezas nuevas:

- `kernel/src/mmio_mapper.rs`: implementación de `MmioMapper` sobre las tablas
  de páginas activas.
- `kernel/src/virtio_gpu.rs`: sondeo PCI/capabilities, layout DMA, adaptador
  `GpuQueue` y transporte moderno.
- `kernel/src/drm/backend/ops.rs`: seam `DrmBackendOps` que implementan el
  backend de memoria y el de virtio-gpu.
- `kernel/src/drm/virtio.rs`: backend DRM sobre `VirtioGpu2D`.

### Mapeo MMIO

`ActivePageTablesMapper::new` toma el PML4 de CR3 (mascarando los bits bajos) y
`map_mmio` reserva un rango en la ventana `0xFFFF_A000_0000_0000` (slot PML4
`0x140`), reabre el árbol activo con
`PageTableBuilder::with_root(IdentityPageMemory, &mut allocator, root)` y mapea
cada página con `READ|WRITE|CACHE_DISABLE` (sin `EXEC`/`USER`). Antes de
escribir ningún PTE comprueba que el rango físico sea válido (alineado, no
nulo, dentro de los 52 bits físicos) y que ninguna hoja virtual exista ya en el
destino; después ejecuta `flush_tlb_range`. Los frames de tablas intermedias no
se liberan (no hay ruta de liberación) y una ventana reservada no se reutiliza.

El validador de BAR usa `kernel_drivers::pci::read_bars`, que decodifica los
BAR de 64 bits con su dword alto y valida tamaño potencia de dos, base alineada
y ventana de la capability (`offset + length <= BAR size`). Una segunda pasada
rechaza BAR que no sean memoria, con tamaño cero o cuyo fin supere `2^52`.

### DMA y cola de control

El sondeo negocia `VIRTIO_F_VERSION_1`; el subconjunto GPU soportado es vacío
(no VIRGL/EDID/UUID/blob/context/blob-alignment). Reserva una ventana DMA
contigua con `DmaBuffer::alloc` (2 frames como máximo) que contiene:

| Región | Alineación | Bytes |
|---|---:|---:|
| descriptor table | 16 | `size * 16` |
| available ring | 2 | `6 + 2*size` |
| used ring | 4 | `6 + 8*size` |
| comando | 16 | 160 (`MAX_COMMAND_BYTES`) |
| respuesta | 16 | 408 (`MAX_RESPONSE_BYTES`) |

El tamaño de cola es la potencia de dos menor o igual a `min(device_max, 64)` y
>= 8. `GpuQueueAdapter` publica dos descriptores (comando legible, respuesta
escribible), actualiza `avail.idx`, notifica con el `notify_off` de la
capability y sondea `used.idx`; `read_response` copia la respuesta DMA al
buffer del driver antes de decodificarla. Solo hay un comando en vuelo y el
límite de sondeo es 10M iteraciones.

El `DmaBuffer` no se libera: no existe todavía una API de liberación de frames
para DMA. Los frames de los dumb buffers sí vuelven al allocator al destruir el
buffer, una vez que el recurso virtio-gpu se ha liberado.

### Backend DRM

`CREATE_DUMB` reutiliza `DumbMemory` (frames contiguos), crea un recurso
`RESOURCE_CREATE_2D` con formato `B8G8R8X8_UNORM` (XRGB8888), ancho
`pitch / 4` (el pitch DRM está alineado a 64) y alto del framebuffer, y adjunta
el rango físico con `RESOURCE_ATTACH_BACKING`. `ADDFB2`/`ADDFB` garantizan que
el recurso exista; `SETCRTC` valida la geometría como el backend de memoria,
programa `SET_SCANOUT` en el scanout 0 y hace `RESOURCE_FLUSH` del rectángulo
visible; `PAGE_FLIP` repite el flush. `RMFB` libera el recurso cuando ya no
queda ningún framebuffer que use el handle y `DESTROY_DUMB` lo libera antes de
devolver los frames (`RESOURCE_UNREF`). Si un framebuffer se vuelve a añadir
tras un `RMFB`, el recurso se recrea de forma perezosa.

Logs del arranque:

- `kernel: virtio-gpu ok width=<w> height=<h>` si el sondeo y
  `GET_DISPLAY_INFO` terminan bien;
- `kernel: virtio-gpu none` si no hay `1af4:1050`;
- `kernel: virtio-gpu error` si el dispositivo existe pero falla el mapeo, la
  negociación, el DMA o el primer comando;
- `kernel: drm backend=memory|virtio-gpu` y `kernel: drm ok` en todos los casos.

La selección se hace después de `paging active`, de los subsistemas virtio y
del VFS, y nunca bloquea el arranque: cualquier error cae al backend de
memoria.

### Limitaciones

- Polling síncrono; sin MSI-X/IRQ, IOMMU, packed rings ni más de una cola.
- Un solo scanout, sin 3D/virgl, EDID, blobs, cursor ni transferencias 3D.
- El recurso 2D no tiene stride explícito: se crea con ancho `pitch / 4`, así
  que un framebuffer cuyo ancho no sea múltiplo de 16 puede mostrar hasta 15
  píxeles de relleno a la derecha.
- La ventana MMIO y las tablas de páginas intermedias quedan mapeadas para
  siempre; el DMA de la cola también se filtra.
- `SETCRTC`/`PAGE_FLIP` esperan al `used` del dispositivo, por lo que un
  dispositivo que no completa bloquea el ioctl hasta el límite de sondeo.
