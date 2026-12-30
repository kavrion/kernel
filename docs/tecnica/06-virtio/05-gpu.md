# virtio-gpu moderno y DRM (F4.1b)

Índice: [06 — virtio y red](../06-virtio.md).

## Alcance

Conecta el dispositivo moderno `1af4:1050` (QEMU
`-device virtio-gpu-pci,disable-legacy=on`) con el nodo `/dev/dri/card0` de
F4.1. El backend de memoria sigue siendo el fallback y conserva su semántica
exacta; cuando el sondeo termina, `DrmBackendOps` selecciona el backend
virtio-gpu y los ioctls, `mmap` y el ciclo de vida de `DrmFile` no cambian.

Piezas nuevas:

- `repos/services/src/mmio_mapper.rs`: implementación de `MmioMapper` sobre las tablas
  de páginas activas.
- `repos/services/src/virtio_gpu.rs`: sondeo PCI/capabilities, layout DMA, adaptador
  `GpuQueue` y transporte moderno.
- `repos/services/src/drm/backend/ops.rs`: seam `DrmBackendOps` que implementan el
  backend de memoria y el de virtio-gpu.
- `repos/services/src/drm/virtio.rs`: backend DRM sobre `VirtioGpu2D`.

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

## DRM/KMS extendido (2026-12-15)

Sobre el contrato de F4.1 se añadieron los ioctls y la validación que usan
libdrm/wlroots/Mesa (ver `repos/services/src/drm/{events,props}.rs`,
`repos/services/src/drm/backend/{gem,props,atomic}.rs`,
`repos/services/src/drm/file/{handles,modeset}.rs` y el dispatcher Linux en
`repos/abi-linux/src/dispatch/io/drm/`). El servicio DRM es neutral: master,
auth, permisos de render y revocación por VT viven en
`repos/abi-linux/src/dispatch/io/drm/master.rs`; `services/src/drm/mod.rs`
expone hooks de open/close/VT y números de nodo configurables
(`set_node_numbers`), instalados por `abi-linux/src/dispatch/io/drm/mod.rs`
desde `install_kernel_hooks()`/`io::install_device_policy()`. Las rutas
`dri/card0`/`dri/renderD128` y el formateo sysfs de conectores/DPMS siguen en
services como residual documentado.

- **Nodos:** `/dev/dri/card0` (226:0 por defecto, master posible) y
  `/dev/dri/renderD128` (226:128 por defecto, nunca master). Ambos comparten
  el backend; el render node solo admite core/GEM/dumb/ADDFB y devuelve
  `EACCES` para modeset, master y auth. Varios fds (y `dup`/`fork`) comparten
  el mismo backend.
- **Core y GEM:** `VERSION`, `GET_CAP` (`DRM_CAP_DUMB_BUFFER=1`,
  `DRM_CAP_PRIME=IMPORT|EXPORT`, `DRM_CAP_TIMESTAMP_MONOTONIC=1`,
  `DRM_CAP_CRTC_IN_VBLANK_EVENT=1`), `GET_UNIQUE`, `SET_UNIQUE`/`DROP_UNIQUE`
  (solo limpiar con `unique_len=0`; otro valor `EOPNOTSUPP`),
  `GET_MAGIC`/`AUTH_MAGIC` (solo el master autentica; `magic=0` devuelve
  `EINVAL` y un fd no-master `EACCES`, semántica que usa `drmIsMaster()`),
  `SET_MASTER`/`DROP_MASTER` (master único; conflicto `EACCES`), `SET_CLIENT_CAP`/`GET_CLIENT_CAP` (universal planes, atomic,
  aspect ratio; `GET_CLIENT_CAP` es extensión Kavrion), `SET_CLIENT_NAME`
  (≤ 64 B), `GEM_CLOSE`/`GEM_FLINK`/`GEM_OPEN` con refcounts de
  handles/fbs/blobs y `PRIME_HANDLE_TO_FD`/`PRIME_FD_TO_HANDLE` con dma-buf
  reales en la tabla de fds del proceso (export/import entre fds y entre
  `card0`/`renderD128`, `mmap` compartido y `lseek(SEEK_END)`).
- **KMS:** `GETRESOURCES`, `GETCRTC`/`SETCRTC`, `GETENCODER`, `GETCONNECTOR`
  (patrón de dos llamadas), `GETFB`/`ADDFB`/`ADDFB2`/`GETFB2`/`RMFB`,
  `CREATE_DUMB`/`MAP_DUMB`/`DESTROY_DUMB`, `DIRTYFB` (valida flags,
  cliprects/FB y completa como no-op: los dumb buffers son coherentes con CPU y
  el flush lo hace el flip/atomic), `GETPLANERESOURCES`, `GETPLANE`, `SETPLANE`
  y `PAGE_FLIP` con `PAGE_FLIP_EVENT`.
- **Propiedades y blobs:** `GETPROPERTY`, `GETPROPBLOB`, `CREATEPROPBLOB`,
  `DESTROYPROPBLOB`, `OBJ_GETPROPERTIES`, `OBJ_SETPROPERTY`, `SETPROPERTY`
  (legacy). Catálogo de 16 propiedades (`DPMS`, `CRTC_ID`, `ACTIVE`,
  `MODE_ID`, `type`, `FB_ID`, `CRTC_X/Y/W/H`, `SRC_X/Y/W/H` y
  `GAMMA_LUT_SIZE`/`DEGAMMA_LUT_SIZE` inmutables a 0 para que los clientes
  detecten que no hay LUT sin tratar la propiedad ausente como error), ids de
  objeto `CRTC`/`CONNECTOR`/`ENCODER` = 1 y plano primario = 2.
- **Atomic:** `MODE_ATOMIC` exige `CAP` atomic activo; valida flags
  (`TEST_ONLY`, `NONBLOCK`, `ALLOW_MODESET`, `PAGE_FLIP_EVENT`; `ASYNC` y
  desconocidos `EINVAL`) y aplica de forma coherente: objetos ≤ 32, props ≤ 128,
  CRTC/connector/plano con sus propiedades conocidas, FB y modo compatibles. Un
  commit `TEST_ONLY` valida sin aplicar; el resto actualiza scanout, propiedades
  y secuencia vblank. En virtio-gpu un commit activo rehace siempre
  `TRANSFER_TO_HOST_2D` + `RESOURCE_FLUSH`, incluso si reutiliza el mismo fb
  (el cliente puede haber redibujado el buffer).
- **Eventos:** `read` sobre el fd DRM entrega `drm_event_vblank` de 32 bytes
  (tipo `VBLANK`/`FLIP_COMPLETE`, `user_data`, `tv_sec`/`tv_usec` monótonos,
  `sequence`, `crtc_id`) de una cola acotada de 32; `poll` informa `POLLIN` si
  hay eventos. La cola llena descarta el evento nuevo y cuenta el drop. El
  flip se completa síncronamente en el backend (`pages`/`flush` hechos antes de
  volver del ioctl), así que varios commits seguidos con `PAGE_FLIP_EVENT`
  (incluido `MODE_ATOMIC | NONBLOCK`) se aceptan sin `EBUSY` mientras haya
  eventos sin leer y dejan un `FLIP_COMPLETE` FIFO por commit; `TEST_ONLY` no
  encola eventos.
- **Formatos:** `ADDFB2` acepta `XRGB8888` y `ARGB8888` (el plano anuncia
  ambos) y `DRM_MODE_FB_MODIFIERS` con `modifier = LINEAR (0)`; sin el flag
  ignora `modifier[]` como Linux. Los handles importados por PRIME de un bo GBM
  pasan `ADDFB2` igual que un dumb local (mismas dimensiones/pitch). `ADDFB`
  legacy sigue siendo XRGB8888 con `bpp=32`.
- **Límites honestos:** un solo CRTC/connector/plano primario a pantalla
  completa; sin cursor, plano overlay, flip asíncrono, modifiers con tiling,
  syncobj, leases ni fences. El flip sigue siendo síncrono (el evento se encola
  al completar) y los ids históricos de CRTC/connector/encoder se mantienen en 1.

## Guía de uso

La integración con el nodo `/dev/dri/card0`, los ioctls DRM y los nodos de
carácter están en
[05 — VFS y descriptores](../05-vfs-y-descriptores/01-vfs-montajes-y-nodos.md#nodos-de-carácter-dinámicos-y-devdricard0);
la tabla de módulos del crate, en
[03 — arquitectura](../../03-arquitectura.md#módulos-propios-de-kernel).

## Escritorio, VT y GOP (2026-12-19)

- **Backend GOP/simple-framebuffer:** si no hay virtio-gpu, `select_backend()`
  usa `SimpleFramebufferBackend` cuando `gfx::fbcon` registró el framebuffer
  UEFI (`scanout_geometry`). Los dumb buffers viven en memoria normal y cada
  `SETCRTC`/`PAGE_FLIP`/commit atómico (y `DIRTYFB` por clips) copia el
  rectángulo visible al framebuffer de firmware mediante `fbcon::blit_rect`;
  DPMS off lo borra a negro. El backend conserva toda la semántica del backend
  de memoria (GEM/PRIME, propiedades, blobs, cursor).
- **Plano cursor y LUT:** se exponen dos planos (`PRIMARY_PLANE_ID=2`,
  `CURSOR_PLANE_ID=3`); el cursor acepta `ARGB8888`/`XRGB8888` con
  `CRTC_X/Y` como hotspot y `CRTC_W/H` como tamaño. `GAMMA_LUT_SIZE`/
  `DEGAMMA_LUT_SIZE` valen 256 y los blobs `GAMMA_LUT`/`DEGAMMA_LUT` de
  1536 B se validan y guardan (no se aplican aún al scanout software). También
  se implementan los ioctls legacy `MODE_GETGAMMA`/`MODE_SETGAMMA` con una rampa
  de 256 entradas RGB por CRTC (`DrmModeCrtcLut`, 32 B).
- **IN_FORMATS/EDID/DPMS:** el plano publica `IN_FORMATS` con el modificador
  LINEAR para XRGB8888/ARGB8888; el conector publica `EDID` (blob 1.3 de
  128 B sintetizado para el modo actual) y `DPMS`. El backend virtio-gpu
  desactiva el scanout con DPMS off y lo reprograma al volver a On.
- **Syncobj:** se implementan create/destroy/signal/reset/query/wait/
  timeline_wait/timeline_signal/transfer con puntos monótonos síncronos; la
  exportación/importación como sync_file y `EVENTFD` devuelven
  `EOPNOTSUPP`. `DRM_CAP_SYNCOBJ`/`_TIMELINE` se anuncian a 1.
- **DIRTYFB parcial:** los clips se decodifican en los ioctls y el backend
  virtio-gpu hace `TRANSFER_TO_HOST_2D`+`RESOURCE_FLUSH` por rectángulo; el
  backend GOP copia solo los clips.
- **VT y master:** `console::set_console_vt_active` notifica al hook de VT de
  `services::drm` (`set_vt_switch_hook`), que el adaptador Linux conecta a
  `revoke_master` de `abi-linux/src/dispatch/io/drm/master.rs`; también vacía
  la cola de teclado pendiente. El compositor antiguo pierde los ioctls
  privilegiados y puede volver a adquirir master con `SET_MASTER` al retomar su
  VT; un nuevo abridor de `card0` también puede ser master mientras no haya
  otro.
- **Sysfs/DRM:** el hook de `sysfs` publica el conector como
  `card0-<Tipo>-<id>` con `status`, `modes`, `edid` binario, `enabled`,
  `dpms`, `uevent` (`HOTPLUG=1`) y enlace de clase; `/sys/class/tty/tty0/active`
  refleja el VT activo real.
- **Límites:** el cursor no se compone en scanout software; no hay hotplug
  dinámico de conectores ni modo múltiple; sync_file/eventfd de syncobj y
  `DMA_BUF_IOCTL_SYNC` (manejado en `syscall/io.rs`) quedan como deuda.
