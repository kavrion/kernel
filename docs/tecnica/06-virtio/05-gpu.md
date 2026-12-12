# virtio-gpu moderno y DRM (F4.1b)

Índice: [06 — virtio y red](../06-virtio.md).

## Alcance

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

## Mapeo MMIO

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

## DMA y cola de control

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

## Backend DRM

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

## Limitaciones

- Polling síncrono; sin MSI-X/IRQ, IOMMU, packed rings ni más de una cola.
- Un solo scanout, sin 3D/virgl, EDID, blobs, cursor ni transferencias 3D.
- El recurso 2D no tiene stride explícito: se crea con ancho `pitch / 4`, así
  que un framebuffer cuyo ancho no sea múltiplo de 16 puede mostrar hasta 15
  píxeles de relleno a la derecha.
- La ventana MMIO y las tablas de páginas intermedias quedan mapeadas para
  siempre; el DMA de la cola también se filtra.
- `SETCRTC`/`PAGE_FLIP` esperan al `used` del dispositivo, por lo que un
  dispositivo que no completa bloquea el ioctl hasta el límite de sondeo.

## Guía de uso

La integración con el nodo `/dev/dri/card0`, los ioctls DRM y los nodos de
carácter están en
[05 — VFS y descriptores](../05-vfs-y-descriptores.md#nodos-de-carácter-dinámicos-y-devdricard0);
la tabla de módulos del crate, en
[03 — arquitectura](../../03-arquitectura.md#módulos).
