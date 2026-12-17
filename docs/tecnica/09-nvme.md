# NVMe sobre QEMU (F5)

Volver al [índice](../tecnica.md).

## 1. Contrato

`kernel::nvme::init()` se ejecuta en `kernel_main` después de virtio-blk y
antes del montaje automático de ext4. Busca en el bus PCI 0 la clase
`01:08:02` (mass storage / NVM express / interfaz NVMe), valida BAR0 de 64 bits
y activa *memory space* y *bus master*. BAR0 se mapea con
`mmio_mapper::ActivePageTablesMapper` como MMIO supervisor, writable y
cache-disabled.

El controlador (`kernel_drivers::nvme::NvmeController`) recibe tres regiones
DMA contiguas, asignadas con `DmaBuffer`:

| Región | Páginas | Uso |
|---|---:|---|
| `admin` | 2 | Admin SQ (página 0) y admin CQ (página 1) |
| `io` | 2 | I/O SQ (página 0) e I/O CQ (página 1) |
| `data` | 17 | 16 páginas de payload (64 KiB) + 1 página de PRP list |

El arranque del controlador hace reset (`CC.EN=0` → `CSTS.RDY=0`), programa
`AQA`/`ASQ`/`ACQ`, habilita con `IOSQES=6`/`IOCQES=4`, ejecuta Identify
Controller (`CNS=1`) e Identify Namespace (`CNS=0`, `NSID=1`), exige
`LBADS=9` (512 bytes) y crea la I/O CQ/SQ (`QID=1`, depth 16, sin
interrupciones).

Los logs de arranque son estables y se usan en el smoke:

```text
kernel: nvme bus=0 device=3 function=0 bar=0x000000c000000000 serial=deadbeef model=QEMU NVMe Ctrl
kernel: nvme namespace nsid=1 blocks=32768 block_size=512 sectors=32768
kernel: nvme ready
kernel: nvme capacity=32768
kernel: nvme block devices nvme0n1
```

Sin dispositivo se registra `kernel: nvme none`; con un BAR o namespace no
soportado, `kernel: nvme error`. Ningún fallo detiene el arranque.

## 2. Block device y montaje

`register_block_devices(capacity)` publica `/dev/nvme0n1` en el registro de
bloque de devtmpfs con `read_only=false`. El adaptador `NvmeBlockDevice`
implementa `kernel_fs::block::BlockDevice` con:

- tamaño de bloque 512 bytes;
- `read_blocks`/`write_blocks` validan alineación, overflow y capacidad;
- las peticiones se trocean en tandas de `MAX_IO_BYTES` (64 KiB);
- `is_writable() = true` y `flush()` emite el comando NVMe FLUSH.

El montaje usa el camino existente del VFS, que resuelve la fuente por el
registro de devfs:

```sh
mount /dev/nvme0n1 /mnt ext4
ls /mnt
cat /mnt/hello.txt
write /mnt/nvme-smoke.txt nvme smoke write
sync
umount /mnt
```

`mount` sin `MS_RDONLY` adjunta ext4 en lectura/escritura porque el
dispositivo declara escritura; `sync` (syscall 162) devuelve éxito: todos los
filesystems soportados escriben de forma síncrona y los barriers de ext4
llegan al `flush()` del bloque.

## 3. PRP, comandos y errores

La ventana de 16 páginas se describe con PRP simple:

- una página: `PRP1` = base;
- dos páginas: `PRP1` = base y `PRP2` = base + 4 KiB;
- más páginas: `PRP2` apunta a la página de lista reservada después del
  payload; cada entrada contiene la dirección física de una página.

`read(offset, buf)`/`write(offset, data)` codifican el LBA en
`cdw10`/`cdw11` y `NLB-1` en `cdw12[15:0]`. `flush()` usa el opcode `0x00`.
Las completions se sondean con el bit de fase de la CQ y un presupuesto de 50M
iteraciones; cada 16384 iteraciones se consulta `CSTS.CFS`. Los errores son
tipados (`NvmeError`) y se convierten a `KernelError` para el bloque.

## 4. Límites y deuda

- MSI-X (vector 0x51) con IRQ real cuando la función lo expone y polling de respaldo;
- DMA traducido por el IOMMU del kernel (`kernel/src/iommu.rs`); el controlador usa direcciones físicas/direct map como backend;
- sin SGL ni listas PRP de varias páginas;
- un solo namespace (`NSID=1`) y solo bloques de 512 bytes;
- una petición en vuelo, máximo 64 KiB por comando;
- sin escaneo de particiones en `/dev/nvme0n1` (el disco completo es el
  dispositivo);
- los `DmaBuffer` no se liberan porque `kernel-core` aún no tiene free de
  frames;
- sin hotplug, reset en caliente ni recuperación tras timeout;
- BAR0 debe caer fuera del identity map (QEMU/OVMF lo asigna en
  `0xc000000000`, por encima de los 4 GiB): un BAR de 32 bits dentro del rango
  ya mapeado por páginas grandes haría falta dividir el huge page con
  atributos UC y no está soportado en este gate.

## 5. Validación

Host:

```bash
cargo test --workspace --offline
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo clippy -p kernel-drivers --target x86_64-unknown-none --offline -- -D warnings
cargo clippy -p kernel --target x86_64-unknown-none --offline -- -D warnings
cargo clippy -p kernel --target x86_64-unknown-uefi --features uefi --offline -- -D warnings
```

QEMU/OVMF:

```bash
cargo xtask image
python3 repos/kernel-tests/qemu/nvme-smoke.py esp
SMP=1 KMA=1 NVME=1 TIMEOUT=90 bash repos/kernel-tests/qemu/matrix-smoke.sh esp
```

El smoke crea una imagen ext4 real con `mkfs.ext4 -d`, la adjunta como
`-device nvme,serial=deadbeef,drive=...`, exige detección y bloque, monta,
lista, lee, escribe, sincroniza y desmonta; después valida en el host con
`debugfs` y `e2fsck -fn`.
