# 06 — virtio y red

Drivers legacy virtio-blk, virtio-rng, virtio-net y virtio-9p, cola split,
peticiones por polling, API, registro `vda`/`vdaN`, integración con ext4/9p/VFS
y con la pila IPv4; límites. El detalle vive en las subpáginas de `06-virtio/`;
este archivo solo enlaza cada tema y las guías de uso.

> **Ubicación tras el split (2026-12-28):** los adaptadores y la integración
> (`virtio_blk`, `virtio_rng`, `virtio_net`, `virtio_9p`, `virtio_gpu`,
> `virtio_modern`, `e1000e`, `net`, `loop_device`, `nvme`, `ahci`, `pci`,
> `mmio_mapper`) viven en `repos/services/src/` (`kernel-services`, reexportado
> por `kernel`); los protocolos puros están en `repos/drivers/src/` y
> `repos/net/src/`; el ABI Linux de sockets está en
> `repos/abi-linux/src/dispatch/net.rs` (feature `abi-linux`).

## Subpáginas

| Archivo | Contenido |
|---|---|
| [`06-virtio/01-blk.md`](06-virtio/01-blk.md) | virtio-blk legacy 0.9: descubrimiento PCI, layout de 4 páginas, peticiones, self-test, API, nodos `vda`/`vdaN` y montaje ext4 por fuente |
| [`06-virtio/02-rng.md`](06-virtio/02-rng.md) | virtio-rng legacy 0.9: layout de 2 páginas, `fill_random`, logs, API y fallback de `getrandom` |
| [`06-virtio/03-9p.md`](06-virtio/03-9p.md) | virtio-9p legacy 0.9: cola de 7 páginas, peticiones, mount tag, cliente 9P2000.L, overlay `/persist` y límites |
| [`06-virtio/04-net.md`](06-virtio/04-net.md) | virtio-net legacy 0.9: colas RX/TX, cabecera, TX/RX, `NetDevice` y composición de la pila IPv4 |
| [`06-virtio/05-gpu.md`](06-virtio/05-gpu.md) | virtio-gpu moderno y DRM: mapeo MMIO, cola de control, backend DRM, `CREATE_DUMB`/`SETCRTC` y límites |

## Relación con las guías de uso

- [08 — drivers y red](../08-drivers-y-red.md): resumen por tareas, logs de
  arranque y smokes de virtio-blk, virtio-rng, virtio-9p y virtio-net.
- [05 — VFS y descriptores](05-vfs-y-descriptores.md): nodos de bloque,
  montajes ext4/9p y nodos de carácter de `/dev/dri/card0`.
- [04 — IPC, terminal y /proc](04-ipc-terminal-proc.md): bloqueo
  `Pending::NetRead`, wake de red y multiplexación.
- [`kernel-fs`](../../../fs/docs/README.md): cliente 9P2000.L, ext4 y
  registro de nodos de bloque.
- [`kernel-net`](../../../net/docs/README.md): pila IPv4, ARP, UDP/TCP y
  contrato `NetDevice`.

## Mantenimiento

Cada subpágina conserva el texto del bloque 06 original; solo se promovieron los
encabezados y se añadieron la línea de índice y la sección de guía de uso. Al
añadir o mover contenido, actualiza la tabla de arriba, el índice
[`../tecnica.md`](../tecnica.md) y la guía de uso correspondiente.
