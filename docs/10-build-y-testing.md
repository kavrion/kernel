# 10 — Build y testing

La cobertura detallada, la matriz de smokes y los criterios de aceptación están
en [tecnica/07-testing-y-panic.md](tecnica/07-testing-y-panic.md); los
requisitos de QEMU/OVMF y los fixtures, en
[kernel-tests/qemu/README.md](../../kernel-tests/qemu/README.md).

## Build y test

```bash
source scripts/env.sh

# Host (lib + tests; el recuento vigente se obtiene con cargo test)
cargo test -p kernel

# Kernel bare-metal (librería)
cargo check -p kernel --target x86_64-unknown-none
cargo clippy -p kernel --target x86_64-unknown-none -- -D warnings

# Stub UEFI + imagen + QEMU
cargo xtask uefi
cargo xtask image
cargo xtask run

# KBI: initramfs embebido en la sección .kavrion del propio PE
repos/kernel-tests/qemu/build-kbi.sh esp/EFI/BOOT/BOOTX64.EFI \
  repos/kernel-tests/userland/build/initramfs.cpio /tmp/kbi.efi
mkdir -p /tmp/kbi-esp/EFI/BOOT
cp /tmp/kbi.efi /tmp/kbi-esp/EFI/BOOT/BOOTX64.EFI
repos/kernel-tests/qemu/boot-smoke.sh /tmp/kbi-esp
```

El arranque KBI no necesita `initramfs.cpio` en la ESP: el stub copia la
sección `.kavrion` a su heap antes de `ExitBootServices` y el kernel registra
`kernel: initrd len=<n>`. Sin sección embebida se mantiene el camino anterior
(`EFI\BOOT\initramfs.cpio`, con `initrd: file size=<n>` en serie). El contrato
completo y el comando `objcopy` con VMA ajustada están en
[`kernel-libs/docs/tecnica.md`](../../kernel-libs/docs/tecnica.md) §6 y en
[`kernel-tests/qemu/README.md`](../../kernel-tests/qemu/README.md).

El boot smoke está en `../../kernel-tests/qemu/boot-smoke.sh ../../../esp`; el de la
consola de framebuffer, que exige `kernel: fbcon ok`, `kernel> ` y el eco de
`clear` + `echo FBCON_PROBE_12345`, en
`python3 ../../kernel-tests/qemu/fbcon-smoke.py ../../../esp` (la matriz lo ejecuta
por defecto con `FBCON=1` y lo omite con `FBCON=0`). La prueba interactiva
(ls, cat, pid, fork/wait, fork/exec/wait y exit) en
`python3 ../../kernel-tests/qemu/interactive-smoke.py ../../../esp`, el smoke ext4
en `python3 ../../kernel-tests/qemu/ext4-smoke.py ../../../esp`, el de UDP sobre
virtio-net en `python3 ../../kernel-tests/qemu/net-smoke.py ../../../esp`, el fallback
e1000e sin virtio-net en `python3 ../../kernel-tests/qemu/e1000e-smoke.py
../../../esp` (`E1000E=1` en la matriz), el de TCP
cliente en `python3 ../../kernel-tests/qemu/tcp-smoke.py ../../../esp`, el de
`poll`/`epoll` en `python3 ../../kernel-tests/qemu/poll-smoke.py ../../../esp`, el de
overlay en
`python3 ../../kernel-tests/qemu/overlay-smoke.py ../../../esp` (copy-up, symlinks y
metadatos, hard links/NLINK, rename de ficheros y setfattr/removexattr), el de
metadatos y enlaces en `python3 ../../kernel-tests/qemu/fsmeta-smoke.py ../../../esp`,
el de `dirfd` real en `python3 ../../kernel-tests/qemu/fsat-smoke.py ../../../esp`, el
de xattrs y `flock` en `python3 ../../kernel-tests/qemu/xattrflock-smoke.py
../../../esp`, el de `mknod`/FIFOs en
`python3 ../../kernel-tests/qemu/mknod-smoke.py ../../../esp` y el de región alta en
`python3 ../../kernel-tests/qemu/high-smoke.py ../../../esp`,
el de ficheros mapeados en `python3 ../../kernel-tests/qemu/filemap-smoke.py
../../../esp` (exige `filemap: share ok` cuando el `CpioFs` está montado), el
dinámico en `dyn-smoke.py`, bash en `bash-smoke.py`, PTY en `pty-smoke.py`, job
control en `job-smoke.py` y `ptyjob-smoke.py`, pthread en `pthread-smoke.py`,
particiones MBR/GPT en `partition-smoke.py` y 9p RW en `9p-smoke.py` (fase de
lectura más create/mkdir/symlink/hard link/FIFO/rename/chmod/truncate y
verificación del share en el host). El smoke local de `xpm` (`xpm-smoke.py`)
instala un paquete pequeño en `/tmp/xpmsmoke/root` y exige `xpm 0.1.1`,
`XPM-VERSION=0`, `XPM-INSTALL=0`, el symlink y el payload; el binario, las libs
y el paquete viven en la caché externa del workspace, no en este repo. El smoke
HTTP (`xpm-net-smoke.py`) sirve un repositorio temporal por HTTP en
`0.0.0.0:45680`, ejecuta `xpm -Sy` (descarga `xaudit.db`) y
`xpm -Ss xaudit-hello`, y exige la entrada `xaudit/xaudit-hello 1.0.0-1`; la
descarga/instalación de paquetes `.xp` por HTTP está integrada (F3.2-b) y se
valida con los smokes de `xpm`/`xpm-net`. El de persistencia (`persist-smoke.py`) arranca QEMU dos veces sobre
el mismo share 9p y verifica `root/upper/file.txt` en el host y su lectura tras
el reinicio. La matriz ejecuta `net`, `tcp`, `fsmeta`, `fsat`, `xattrflock`,
`mknod`, `9p`, `xpm`, `xpm-net` y `persist` por defecto (`NET=1`, `TCP=1`,
`FSMETA=1`, `FSAT=1`, `XATTRFLOCK=1`, `MKNOD=1`, `NINEP=1`, `XPM=1`,
`XPMNET=1`, `PERSIST=1`); `E1000E=1` añade el smoke e1000e sin virtio-net
(por defecto 0 para no alargar la matriz); el valor `0` omite cada uno. La última matriz
funcional completa (TCG y arranque KVM, incluidos `xpm`, `xpm-net`, `persist`,
`net`, `tcp` y `9p`) quedó en verde; la captura de pantalla se valida aparte.

## Validación local de la oleada (2026-12-17)

```bash
source scripts/env.sh

cargo test --workspace --offline
cargo fmt --check
cargo clippy -p kernel --target x86_64-unknown-none -- -D warnings
# clippy de host sobre el workspace, además del target UEFI
cargo clippy --workspace --offline -- -D warnings
# tests de packaging (kernel-packaging/tests/run.sh y kernel-sync-test.sh)
```

Resultado: `cargo test --workspace --offline`, `cargo fmt --check`, clippy
host+UEFI y los tests de packaging terminaron sin errores. El arranque final
QEMU/OVMF con la imagen release (KVM) llega a Multi-User en ~41 s, con 0
unidades fallidas, sin crash GLib y solo `kernel: enosys 467` como diagnóstico
benigno. Artefactos de laboratorio: imagen `cache/live-test/target.qcow2` y log
`cache/live-test/final3-serial.log`.
