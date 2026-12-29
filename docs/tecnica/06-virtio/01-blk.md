# virtio-blk legacy (`virtio_blk.rs`)

Índice: [06 — virtio y red](../06-virtio.md).

## Alcance

Driver mínimo para el dispositivo legacy virtio-blk 0.9 sobre PCI
(`vendor=0x1AF4`, `device=0x1001`), el que expone QEMU con
`-device virtio-blk-pci,disable-modern=on`. Se inicializa en `kernel_main`
después de `paging active` y antes de `process::init`/userland, cuando la
identidad y el direct map ya están activos y `DmaBuffer` puede tocar los frames.
No hay IRQ ni block layer genérico; el driver dispone de un búfer DMA extra
opcional (hasta 4096 páginas, 16 MiB, con fallback 2048/1024/512/256/128/64/32/16/8 páginas) para peticiones de hasta 16 MiB y se integra con devfs (registro de
nodos de bloque) y con el VFS (ext4 read-only/read-write y montaje por
fuente). Las cachés de bloques e inodos de ext4 viven en `kernel-fs`.

## Descubrimiento y configuración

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
   (16 KiB) con `DmaBuffer::alloc` para anillos, header y datos inline; si
   falla devuelve `NoMemory` y el dispositivo queda intacto. Después intenta
   reservar un segundo `DmaBuffer` opcional de hasta 4096 páginas contiguas (1 MiB, con fallback)
   para payloads mayores; si falla, el driver sigue funcionando con peticiones
   de 4 KiB.
5. Secuencia legacy: status `0` (reset), `ACKNOWLEDGE|DRIVER`, lectura e
   ignorado de las features del dispositivo, features de driver `0`, selección
   de la cola 0, lectura del `Queue Size`, PFN del buffer
   (`dma.phys() >> 12`), capacidad de sectores y `DRIVER_OK`. Nunca se escribe
   `FEATURES_OK`: no existe en el transporte legacy.
6. `init()` guarda el dispositivo en `SpinLock<Option<VirtioBlk>>` y es
   idempotente; las llamadas posteriores devuelven `(bus, device, capacity)`
   sin reescanear PCI ni repetir el self-test.

## Layout de la cola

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
buffer. Para 128 descriptores los offsets son 2048/4096/5136/5152/9248. El
búfer bulk opcional es independiente del layout de anillos: solo cambia la
dirección física que se publica en el descriptor de datos cuando la petición
supera 4 KiB, y los offsets de `RingLayout` no cambian.

## Peticiones

Cada `read_sectors(sector, out)` o `write_sectors(sector, data)` valida que la
longitud sea distinta de cero, múltiplo de 512 y que `sector + sectores` no
desborde ni supere `capacity`; las peticiones internas admiten hasta 16 MiB
(2048 sectores) si el búfer bulk completo está disponible (o el bulk menor
conseguido) y 4 KiB (8 sectores) si no.
`VirtioBlk::read_sectors`/`write_sectors` trocean rangos mayores en tantas
peticiones como haga falta. Cada petición:

1. escribe tres descriptores: 0 header (`NEXT`, `next=1`), 1 datos
   (`NEXT|WRITE` solo si el dispositivo escribe, es decir, en lectura) y 2
   status (`WRITE`, `next=0`); el descriptor de datos apunta al área inline de
   4 KiB o al inicio del búfer bulk;
2. escribe el header `type=REQ_IN/REQ_OUT`, `reserved=0`, `sector` y, solo en
   escritura, copia los datos de entrada en el búfer DMA elegido (las lecturas
   no copian datos de entrada; el dispositivo sobrescribe todo el payload);
3. pone el status a `0`, publica `avail.idx` incrementado y
   `avail.ring[avail_idx % size] = 0`, ejecuta `fence(SeqCst)` y notifica la
   cola 0;
4. hace polling de `used.idx` con `core::hint::spin_loop` y un máximo de
   200.000.000 iteraciones (presupuesto amplio para escrituras del host). La
   carga de `used.idx` es una única carga `volatile` de 16 bits alineada en
   `DmaBuffer::read_u16`, sin fences por iteración; al observar el cambio se
   ejecuta `fence(SeqCst)` antes de leer el anillo used, el ISR
   (read-to-clear) y el status: `0` OK, `1` `KernelError::Io`, `2`
   `NotSupported`, otro `Corrupted`. En timeout marca `FAILED` y devuelve
   `Timeout`.

`last_used` conserva el último `used.idx` observado. Solo hay una petición en
vuelo, así que un único descriptor chain es suficiente. Eliminar los dos
`fence(SeqCst)` de cada iteración de espera evita dos `mfence` por vuelta
mientras el dispositivo tarda en completar; la corrección del tear se mantiene
porque el índice se lee con una carga alineada de 16 bits y el fence se emite
al detectar el cambio.

## Self-test y logs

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

## API

- `pub fn init() -> KernelResult<(u16, u16, u64)>`: `(bus, device, capacity)`.
- `pub fn read_sectors(sector: u64, out: &mut [u8]) -> KernelResult<()>`.
- `pub fn write_sectors(sector: u64, data: &[u8]) -> KernelResult<()>`.
- `VirtioBlockDevice`: adaptador `kernel_fs::block::BlockDevice` en
  `virtio_blk/block.rs`; trocea en peticiones de hasta 16 MiB (32768 sectores) que
  el driver reduce al búfer bulk disponible (o 4 KiB si no hay), valida rango, expone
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

## Nodos de bloque y montaje por fuente (F3.3-a)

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
parser y el dispositivo quedan bajo un `SpinLock` propio; el dispositivo lleva
una caché de bloques LRU de 4 KiB por montaje (512 entradas, 2 MiB, read-ahead
de 32 KiB; las lecturas y escrituras grandes >=64 KiB saltan la caché de
metadatos y van directas al dispositivo en una petición bulk). Las escrituras
pequeñas se aplican a la caché y se marcan sucias; el `barrier()` de fin de
operación ext4 las vuelca juntas, coalesciendo bloques contiguos en una
petición, y tras cada operación el dispositivo queda actualizado. La caché de
directorios usa entradas `Pending` y las mutaciones de ext4 usan las APIs por
inodo de `ext4-ro`, que reutiliza el último bloque de tabla de inodos. Los
inodos comparten un `InodeSlot` cacheado con su tamaño atómico. Las lecturas
regulares por descriptor pasan por el page cache read-through de `kernel`.

`kernel: ext4 mounted` indica éxito; `kernel: ext4 mounted partition=N` cuando se
usó una partición; `kernel: ext4 none` cubre un disco ausente o una imagen sin
superbloque ext4 válido; `kernel: ext4 error` cubre fallos de I/O, timeout o
memoria. Ninguno altera el arranque normal.

## Limitaciones

- Sin IRQ: todo es polling síncrono con un límite de iteraciones.
- Solo transporte PCI legacy 0.9; no se soporta `0x1042`/virtio 1.0, MMIO ni
  MSI-X.
- Solo LBA con sectores de 512 bytes; MBR/GPT se parsean para publicar
  `vdaN`, pero no hay block layer genérico con flush ni writeback (ext4 usa el
  adaptador directo `VirtioBlockDevice` y sus cachés en `kernel-fs`).
- Sin segmentos múltiples; el payload máximo es 16 MiB con el búfer bulk completo
  (4096 páginas; o el bulk conseguido, con fallback 2048/1024/512/256/128/64/32/16/8)
  y 4 KiB si no se pudo reservar.
- Los nodos de bloque no tienen major/minor reales ni eventos hotplug; el
  registro de devfs es de solo lectura para ellos.
- Una petición en vuelo y sin reutilización concurrente de la cola.
- Los `DmaBuffer` (4 páginas de anillos y hasta 4096 del bulk) no se liberan:
  `kernel-core` todavía no tiene una API de liberación de frames para DMA.

## Guía de uso

La guía por tareas, los logs y los smokes están en
[08 — drivers y red](../../08-drivers-y-red.md#virtio-blk-legacy) y
[ext4 read-only sobre virtio-blk](../../08-drivers-y-red.md#ext4-read-only-sobre-virtio-blk);
el registro de nodos y el montaje por fuente, en
[05 — VFS y descriptores](../05-vfs-y-descriptores/01-vfs-montajes-y-nodos.md#nodos-de-bloque-en-dev).
