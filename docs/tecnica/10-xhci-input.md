# xHCI y teclado USB (F5)

Volver al [índice](../tecnica.md) · Superficie evdev común:
[11 — entrada evdev y xHCI](11-input-evdev.md).

## 1. Contrato

`kernel::input::init()` mantiene el nodo evdev existente
`/dev/input/event0` (mayor 13, menor 64, modo `0600`). El orden de probe es:

1. virtio-input moderno (`1af4:1052`); si aparece, su nodo y su cola no
   cambian;
2. xHCI como *fallback* cuando virtio-input no publica nada: se busca la clase
   PCI `0c:03:30` en el bus 0, se valida BAR0 de 64 bits, se activan *memory
   space* y *bus master* y se mapea BAR0 con
   `mmio_mapper::ActivePageTablesMapper` (MMIO supervisor, writable,
   cache-disabled);
3. si tampoco hay xHCI, el arranque sigue sin nodo y sin errores fatales.

La implementación del controlador vive en
`kernel_drivers::xhci::controller` y el decodificador HID en
`kernel_drivers::xhci::hid`. El adaptador del kernel
(`kernel/src/input/xhci.rs`) construye la metadata evdev (`xhci-kbd`,
`EV_SYN|EV_KEY`, bitmap `KEY_*`, ids USB reales) y publica la misma cola
`kernel_gfx::input::EventQueue` y el mismo `InputNode` que usa virtio-input.

## 2. Secuencia del controlador

`XhciController::start(regs, dma)`:

1. valida `CAPLENGTH`, `HCSPARAMS1/2`, `HCCPARAMS`, `DBOFF`, `RTSOFF` y que
   los bloques de registros usados quepan en el BAR0;
2. resetea (`USBCMD.RST`, espera `USBSTS.CNR=0`);
3. programa `CONFIG`, `DCBAAP`, `CRCR` con `RCS=1`, el `DCBAA`, el scratchpad
   array (si `HCSPARAMS2` lo exige), una ERST de un segmento de 256 TRB y el
   interrupter 0 (`IMAN.IE=0`, `ERSTSZ=1`, `ERSTBA`, `ERDP=base|EHB`);
4. arranca (`USBCMD.RUN=1`, espera `USBSTS.HCH=0`) y ejecuta un `No Op`.

Después enumera el primer puerto root conectado:

- reset de puerto (`PORTSC.PR`, espera `PR=0` y limpia `PRC`);
- `Enable Slot` (slot id en `control[31:24]` del evento);
- `Address Device` (slot + EP0, `MAX_PACKET=8`, slot id en el TRB);
- `GET_DESCRIPTOR` de 8 B, `Evaluate Context` con `bMaxPacketSize0` real y
  `GET_DESCRIPTOR` de 18 B;
- `GET_DESCRIPTOR` de configuración (cabecera + blob de hasta 512 B), que debe
  contener una interfaz HID boot (clase 3, subclase 1, protocolo 1) con un
  endpoint interrupt IN;
- `SET_CONFIGURATION`, `SET_PROTOCOL` HID boot, `GET_DESCRIPTOR` del HID
  report descriptor (63 B en QEMU; se valida su lectura) y `Configure Endpoint`
  para añadir el endpoint (DCI `2*endpoint+1`; EP1 IN = 3);
- deja armado un `NORMAL` TRB de 8 B con `IOC` en el anillo EP1.

`poll_events(sink)` consume el event ring respetando el bit de ciclo, reconoce
cada evento escribiendo `ERDP` con `EHB`, decodifica el reporte boot de 8 B y
emite `EV_KEY` press/release más `EV_SYN`/`SYN_REPORT` solo si el reporte
cambió. Un reporte sin cambios no genera eventos. Un error de transferencia
(STALL, transacción, etc.) detiene el teclado y deja de consumir polling.

## 3. Logs

Sin virtio-input y con xHCI + usb-kbd el arranque produce:

```text
kernel: virtio-input none
kernel: xhci bus=0 device=3 function=0 bar=0x000000c000000000 ports=8 slots=64 scratchpads=0
kernel: xhci keyboard vendor=0x0000000000000627 product=0x0000000000000001 endpoint=0x0000000000000081 port=5 speed=3 report=63
kernel: xhci ready
```

Sin controlador o sin teclado boot: `kernel: xhci none` (el probe devuelve
`NotFound`). Cualquier fallo de BAR, mapeo, DMA, reset, comando o transferencia
se registra como
`kernel: xhci error stage=<etapa> reason=<motivo>` con `trb_type`/`code` o
`endpoint`/`code` cuando aplica; el smoke falla si aparece esa línea.

## 4. Límites

- MSI-X opcional (vector 0x52) con IRQ real cuando la función lo expone; el
  event ring también se sondea desde el hook de timer y el hook de salida de
  syscall (100 Hz); un único TRB de interrupt IN en vuelo;
- un solo teclado boot en un puerto root; sin hubs, sin varios dispositivos y
  sin hot-unplug recovery;
- contexto de 32 o 64 B, un segmento ERST, un interrupter; sin streams,
  isochronous, SGL ni IOMMU;
- protocolo boot de 8 B (modificadores + 6 usages); sin LEDs propios ni
  repeat timer; el nodo evdev sí expone `EVIOCGRAB` y el resto de ioctls de la
  superficie común descrita en [`11-input-evdev.md`](11-input-evdev.md);
- el DMA se asigna en el kernel y no se libera (no hay free de frames).

## 5. Comandos

```bash
cargo test --workspace --offline
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo clippy -p kernel-drivers -p kernel --target x86_64-unknown-none --offline -- -D warnings
cargo clippy -p kernel --target x86_64-unknown-uefi --features uefi --offline -- -D warnings
cargo xtask image
python3 repos/kernel-tests/qemu/input-smoke.py esp          # virtio-input
python3 repos/kernel-tests/qemu/xhci-input-smoke.py esp     # xHCI fallback
XHCI=1 SMP=1 KMA=1 NVME=1 bash repos/kernel-tests/qemu/matrix-smoke.sh esp
```

`xhci-input-smoke.py` arranca `qemu-xhci` + `usb-kbd` (sin
`virtio-keyboard-pci`), exige `kernel: virtio-input none`, `kernel: xhci ready`,
`input: name=xhci-kbd`, inyecta `sendkey a` por el monitor y comprueba
`input: key ok`, `input: ok` e `input: status=0`, además de rechazar
`kernel: xhci error` e `input: fail`. En la matriz se activa con `XHCI=1`
(desactivado por defecto para no alargar la matriz).
