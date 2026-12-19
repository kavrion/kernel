# 11 — entrada evdev y xHCI

Volver al [índice](../tecnica.md) · Ver también
[10 — xHCI y teclado USB](10-xhci-input.md).

## 1. Alcance

`kernel::input::init()` publica como máximo un nodo `/dev/input/event0`
(major 13, minor 64, modo `0600`) a partir de:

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
| `EVIOCGBIT(type, len)` | bitmap por tipo (`EV_SYN/KEY/REL/ABS/MSC/SW/LED/SND`); tipo desconocido `EINVAL`; el tamaño se recorta al máximo disponible. |
| `EVIOCGKEY`, `EVIOCGLED`, `EVIOCGSW`, `EVIOCGSND` | estado vivo enmascarado al tamaño pedido. |
| `EVIOCGABS(axis)` | `input_absinfo` de 24 B; eje no anunciado `EINVAL`. |
| `EVIOCSABS(axis)` | sobrescribe la info del eje (conserva `value`), solo si está anunciado. |
| `EVIOCGRAB` | `arg != 0` toma el grab exclusivo (`EBUSY` si ya hay un grab activo, aunque sea el propio); `arg == 0` suelta solo el grab propio (`EINVAL` si no es dueño). |
| `EVIOCSCLOCKID` | acepta `CLOCK_REALTIME=0` y `CLOCK_MONOTONIC=1`; otro `EINVAL`. |

Los ioctls de tipo distinto a `'E'`, número desconocido o tamaño/dirección
incorrectos devuelven `ENOTTY`/`EINVAL` sin tocar memoria de usuario. El
dispatcher usa `UserCopy` (producción sobre `syscall/user`, tests con ventana
simulada en `tests_ioctl.rs`).

## 4. Límites

- Un solo nodo y un solo dispositivo (`/dev/input/event0`); no hay namespace de
  eventos múltiple.
- virtio-input se sondea sin IRQ/MSI-X; el fallback xHCI habilita MSI-X
  opcional (0x52) con IRQ y sigue sondeando el event ring; sin timer de
  repetición, cola de salida LED, force feedback ni slots multitouch. No hay
  `EVIOCSFF`, `EVIOCGREP`/`EVIOCSREP` ni `EVIOCGEFFECTS`.
- El fallback xHCI solo cubre un teclado boot en un puerto root, sin hubs ni
  hot-unplug (ver `10-xhci-input.md`).
- La cola de entrada es la `EventQueue` de `kernel-gfx` (capacidad 256, overflow
  con `SYN_DROPPED`); el nodo informa `POLLIN` cuando hay eventos.
- `evdev.rs` y `ioctl.rs` están por debajo del límite blando; el módulo se
  mantiene dividido por responsabilidad (`evdev`, `ioctl`, `probe`, `queue`,
  `xhci`, `tests`).

## Publicación sysfs

El driver registra `sysfs_input_devices` con
`kernel_fs::sysfs::set_input_devices_hook` al inicializar: sysfs consulta el
hook en cada `lookup`/`readdir` de la clase `input` y publica
`/sys/class/input/event0..event7` con `dev`, `uevent`, `name`, `phys`, `uniq`,
`properties`, `capabilities/{ev,key,rel,abs,msc,sw,led,snd}` e
`id/{bustype,vendor,product,version}` reales. Sin hook (tests host) queda el
fallback de laboratorio `event0`/`event1`.
