# 11 — entrada evdev y xHCI

Volver al [índice](../tecnica.md) · Ver también
[10 — xHCI y teclado USB](10-xhci-input.md).

## 1. Alcance

`kernel::input::init()` publica hasta 32 nodos `/dev/input/event0..event31`
(major 13, minor 64+N, modo `0600`) a partir de:

1. virtio-input moderno (`1af4:1052`, cola split sobre DMA);
2. si no hay teclado virtio, el fallback xHCI (`qemu-xhci`/`usb-kbd` o xHCI
   real, teclado boot HID de 8 bytes);
3. si tampoco hay dispositivo, el nodo no existe y el arranque continúa.

El protocolo y el controlador xHCI se detallan en
[`10-xhci-input.md`](10-xhci-input.md). El backend comparte la cola
`kernel_gfx::input::EventQueue` y la metadata evdev; el driver es polling
(timer, salida de syscall, `read` y `poll`). virtio-input no usa MSI-X/IRQ; el
fallback xHCI habilita MSI-X opcional (0x52) con IRQ real y sigue sondeando el
event ring.

## 2. Estado por descriptor y metadata

- `InputInfo` guarda nombre (hasta 128 B), `phys` (64 B), `uniq` (64 B),
  `EV_BITS`, `INPUT_PROP_BITS`, bitmaps por tipo (`REL`/`ABS`/`MSC`/`SW`/`LED`/
  `SND`, 8 B cada uno; `KEY` 96 B para `KEY_MAX = 0x2ff`), `input_absinfo` de
  24 B por eje (`ABS_CNT = 64`) y los ids de dispositivo (8 B). `EV_BITS` se
  reconstruye desde los bitmaps por tipo.
- `EvdevState` mantiene el estado vivo `KEY`/`LED`/`SW`/`SND`/ABS que
  devuelven `EVIOCGKEY`/`GLED`/`GSW`/`GSND`/`GABS`; cada evento del backend se
  pliega con `observe_event`. Los tipos `EV_REL`, `EV_ABS`, `EV_SW`, `EV_MSC`,
  `EV_LED` y `EV_SND` se reenvían a userland cuando el backend los reporta.
- Cada apertura crea un `InputFile` con id único, grab opcional y reloj de
  timestamps (`CLOCK_MONOTONIC` por defecto, o `CLOCK_REALTIME` vía
  `EVIOCSCLOCKID`). `dup`/`fork` comparten el descriptor; cerrar el último
  descriptor del dueño del grab libera el grab. El dispositivo, la cola y la
  metadata son globales y compartidos.

## 3. Ioctls soportados

| Ioctl | Comportamiento |
|---|---|
| `EVIOCGVERSION` | devuelve `EV_VERSION = 0x00010001` (4 B). |
| `EVIOCGID` | `bustype`/`vendor`/`product`/`version` (8 B). |
| `EVIOCGNAME(len)`, `EVIOCGPHYS(len)`, `EVIOCGUNIQ(len)` | longitud variable hasta 256 B; copia con NUL y relleno; `len == 0` `EINVAL`; `EFAULT` en puntero inválido. |
| `EVIOCGPROP(len)` | bitmap de propiedades (8 B de datos, hasta 32 B de ventana). |
| `EVIOCGBIT(type, len)` | bitmap por tipo (`EV_SYN/KEY/REL/ABS/MSC/SW/LED/SND/FF`); tipo desconocido `EINVAL`; el tamaño se recorta al máximo disponible. |
| `EVIOCGREP`/`EVIOCSREP` | lee/escribe `[delay_ms, period_ms]` del repeat software (por defecto 250/33 ms; periodo 0 `EINVAL`). |
| `EVIOCGMTSLOTS(len)` | devuelve los valores por slot de un código `ABS_MT_*` (10 slots, códigos `0x2f..=0x3d`); código no MT `EINVAL`. |
| `EVIOCSFF`/`EVIOCRMFF`/`EVIOCGEFFECTS` | sube/borra hasta 4 efectos `ff_effect` opacos (id asignado en bytes 2..4) solo si el dispositivo anuncia `EV_FF`; `EVIOCGEFFECTS` devuelve 4 o 0. |
| `EVIOCGKEY`, `EVIOCGLED`, `EVIOCGSW`, `EVIOCGSND` | estado vivo enmascarado al tamaño pedido. |
| `EVIOCGABS(axis)` | `input_absinfo` de 24 B; eje no anunciado `EINVAL`. |
| `EVIOCSABS(axis)` | sobrescribe la info del eje (conserva `value`), solo si está anunciado. |
| `EVIOCGRAB` | `arg != 0` toma el grab exclusivo (`EBUSY` si ya hay un grab activo, aunque sea el propio); `arg == 0` suelta solo el grab propio (`EINVAL` si no es dueño). |
| `EVIOCSCLOCKID` | acepta `CLOCK_REALTIME=0` y `CLOCK_MONOTONIC=1`; otro `EINVAL`. |

`write(2)` sobre el nodo acepta eventos `EV_LED`/`EV_SND` (actualizan el estado
vivo), `EV_SYN` y `EV_FF`; cualquier otro tipo o una longitud no múltiplo de 24
devuelve `EINVAL`.

Los ioctls de tipo distinto a `'E'`, número desconocido o tamaño/dirección
incorrectos devuelven `ENOTTY`/`EINVAL` sin tocar memoria de usuario. El
dispatcher usa `UserCopy` (producción sobre `syscall/user`, tests con ventana
simulada en `tests_ioctl.rs`).

## 4. Límites

- Hasta 32 nodos (`event0..event31`); no hay hotplug dinámico de dispositivos
  virtio/xHCI (los nodos se publican en el arranque) ni namespace de eventos
  por sesión más allá de la cola por descriptor abierto.
- virtio-input se sondea sin IRQ/MSI-X; el fallback xHCI habilita MSI-X
  opcional (0x52) con IRQ y sigue sondeando el event ring. Hay repeat
  software (250/33 ms configurables), salida LED/SND por `write`, force
  feedback básico (4 efectos) y 10 slots multitouch; los efectos FF no se
  envían a hardware real y no hay `EVIOCGMASK`/`EVIOCSMASK`.
- El fallback xHCI solo cubre un teclado boot en un puerto root, sin hubs ni
  hot-unplug (ver `10-xhci-input.md`).
- Las teclas de un dispositivo de teclado sin grab se traducen con `terminal_key`
  de `repos/services/src/console/keymap.rs` (keymap US movido desde
  `kernel-gfx` con tests: CR para Enter/Enter numérico, DEL para Backspace,
  bytes de control con Ctrl y secuencias de escape para
  flechas/navegación/funciones) y la secuencia completa se encola de forma
  atómica en `console.rs` (`push_keyboard_bytes`) para el lector de consola/VT
  (`abi-linux/src/dispatch/io.rs`). La uAPI Linux (`input_event`, `EVIOC*`,
  `EV_*`, HID→evdev) vive en `abi-linux/src/dispatch/io/input/`; el
  `services/src/input/model.rs` es solo un modelo interno neutral de
  metadatos/capacidades y los drivers HID/virtio/PS2 emiten
  `kernel_gfx::input::InputEvent` neutral.
- La cola de entrada es la `EventQueue` de `kernel-gfx` (capacidad 256, overflow
  con `SYN_DROPPED`); el nodo informa `POLLIN` cuando hay eventos.
- `services/src/input` mantiene módulos por responsabilidad (`evdev`, `ops`,
  `probe`, `queue`, `xhci`, `ps2`, `clients`, `test_support`); los ioctls
  Linux ya no viven en services.

## Publicación sysfs

El driver registra `sysfs_input_devices` con
`kernel_fs::sysfs::set_input_devices_hook` al inicializar: el contenedor neutral
sysfs consulta el hook en cada `lookup`/`readdir` de la clase `input`, y el
perfil Linux implementa la vista completa en
`repos/abi-linux/src/linux_views/sysfs/input.rs` publicando
`/sys/class/input/event0..event31` con `dev`, `uevent`, `name`, `phys`, `uniq`,
`properties`, `capabilities/{ev,key,rel,abs,msc,sw,led,snd,ff}` e
`id/{bustype,vendor,product,version}` reales. El fallback `sysfs/fallback.rs`
de `kernel-fs` es una raíz neutral vacía; los tests de vistas Linux viven en
`abi-linux`.
