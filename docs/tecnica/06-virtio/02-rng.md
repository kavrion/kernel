# virtio-rng legacy (`virtio_rng.rs`)

Índice: [06 — virtio y red](../06-virtio.md).

## Alcance

Driver mínimo para el dispositivo legacy virtio-rng 0.9 sobre PCI
(`vendor=0x1AF4`, `device=0x1005`), el que expone QEMU con
`-device virtio-rng-pci,disable-modern=on`. Se inicializa en `kernel_main`
justo después de `virtio_blk::init()` y antes de `process::init`/userland.
Alimenta la syscall `getrandom`; no hay IRQ, entropía acumulada ni CSPRNG.

## Descubrimiento y configuración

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

## Layout de la cola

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

## Peticiones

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

## Logs y API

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

## Limitaciones

- Sin IRQ: polling síncrono con un límite de 10M iteraciones por bloque.
- Solo transporte PCI legacy 0.9; no se soporta `0x1044`/virtio 1.0, MMIO ni
  MSI-X.
- Una petición en vuelo; el lock global serializa todos los llamantes.
- Sin entropía acumulada, sin `RDRAND` y sin certificación de CSPRNG.
- El `DmaBuffer` de 2 páginas no se libera: no hay API de liberación de frames
  para DMA.

## Guía de uso

La guía de uso y los smokes están en
[08 — drivers y red](../../08-drivers-y-red.md#virtio-rng-legacy); el contrato
de `getrandom`, en
[01 — arranque y ABI](../01-arranque-y-abi/02-entrada-y-syscalls.md#tabla-de-syscalls).
