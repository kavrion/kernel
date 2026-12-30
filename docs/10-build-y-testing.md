# 10 — Build y testing

La cobertura detallada, la matriz de smokes y los criterios de aceptación están
en [tecnica/07-testing-y-panic.md](tecnica/07-testing-y-panic.md); los
requisitos de QEMU/OVMF y los fixtures, en
[repos/tests/qemu/README.md](../../tests/qemu/README.md).

## Build y test

```bash
source scripts/env.sh

# Host (lib + tests; el recuento vigente se obtiene con cargo test)
cargo test -p kernel                                  # native-only, 5 tests
cargo test -p kernel --features abi-linux             # compat, 5 tests

# Kernel bare-metal: native-only (default) y perfil Arch-compat
cargo check -p kernel --target x86_64-unknown-none
cargo clippy -p kernel --target x86_64-unknown-none -- -D warnings
cargo check -p kernel --target x86_64-unknown-none --features abi-linux
cargo clippy -p kernel --target x86_64-unknown-none --features abi-linux -- -D warnings
cargo tree -p kernel                                  # sin abi-linux por defecto
cargo tree -p kernel --features abi-linux             # incluye abi-linux

# Stub UEFI (compat: kernel-services + abi-linux + kernel), imagen y QEMU
cargo xtask uefi --release --offline
cargo xtask image
cargo xtask run
# El stub native-only se comprueba con:
cargo check -p kernel --target x86_64-unknown-uefi --features uefi --bin kernel-uefi --offline

# KBI: initramfs embebido en la sección .kavrion del propio PE
# (construir antes los fixtures Linux con KAVRION_ABI=linux bash repos/tests/userland/build.sh)
repos/tests/qemu/build-kbi.sh esp/EFI/BOOT/BOOTX64.EFI \
  repos/tests/userland/build/initramfs.cpio /tmp/kbi.efi
mkdir -p /tmp/kbi-esp/EFI/BOOT
cp /tmp/kbi.efi /tmp/kbi-esp/EFI/BOOT/BOOTX64.EFI
repos/tests/qemu/boot-smoke.sh /tmp/kbi-esp
```

`cargo xtask uefi` construye con `--features uefi,abi-linux` (perfil
Arch-compat; lo usan también `scripts/build-iso-online.sh` y
`repos/packaging/PKGBUILD`). El build nativo por defecto de `kernel` no incluye
`abi-linux` y ejecuta `src/native.rs`; sin `abi-linux`, `init.rs` no inicializa
el userland Linux y muestra el init nativo KNA-1. Los fixtures Linux x86_64 de
`repos/tests/userland/linux/` están gateados: `build.sh` sin
`KAVRION_ABI=linux` o `KAVRION_BUILD_LINUX_FIXTURES=1` sale con rc=2 (por
defecto); con `KAVRION_ABI=linux` compila/empaqueta el initramfs. El detalle
de composición está en [03-arquitectura.md](03-arquitectura.md) y
[04-arranque-y-abi.md](04-arranque-y-abi.md).

## Validación local vigente (2026-12-30, cierre A–E)

- 3251 tests host (0 failed, 7 ignored); `abi-linux` 880 (60 contrato + 820 adaptador), `kernel-core` 252 lib + 29 arquitectura, `kernel-services` 773, `kernel-fs` 289, `kernel-net` 169, `kernel-gfx` 91, `kernel-drivers` 406, `kernel-libs` 62.
- fmt/clippy host/bare-metal/UEFI, builds release native-only/`abi-linux`/UEFI, cargo tree y packaging/userland OK; QEMU boot 8G/compositor/IOMMU-IR/IOMMU y libvirt `live`/`auto`/`installed` verdes con ISO `out/kavrion-online-final5/` (SHA-256 `d25cac3d...`, reproducible `final6`, SBOM 203 packages).

## Validación histórica del corte (2026-12-29, extracción/neutralización de semántica Linux residual y KNA-1 ampliada)

`cargo test --workspace --offline --no-fail-fast -- --test-threads=1` =
3251 passed, 0 failed, 7 ignored (`kavrion-abi` 37; `abi-native` 3;
`abi-linux` 880 = 60 contrato + 820 adaptador y 60 standalone; `kernel-core`
252 lib + 29 de arquitectura; `kernel-services` 773; `kernel-fs` 289;
`kernel-net` 169 = 82 unit + 87 integración; `kernel-gfx` 91 = 65 unit + 26
integración; `kernel-drivers` 406; `kernel-user` 22; `kernel-tools` 6;
`kernel` 5 por defecto y 5 con `--features abi-linux`; `kernel-boot` 3;
`kernel-libs` 62; `ext4-ro` 120; `free-list-alloc` 15; `kna` 88 + 1 doctest).
`cargo fmt --check`, clippy host (`--workspace --all-targets`), clippy
bare-metal (default y con `abi-linux`) y clippy UEFI (`--features uefi,abi-linux
--bin kernel-uefi`) pasaron sin avisos; build release del kernel para
`x86_64-unknown-none` OK y para `x86_64-unknown-uefi` con
`--features uefi,abi-linux` OK; `cargo tree -p kernel` no incluye `abi-linux`
por defecto y sí con `--features abi-linux`;
`repos/packaging/tests/run.sh` OK (`kernel-packaging: ok`);
`repos/tests/userland/build.sh` por defecto sale rc=2 (gate) y con
`KAVRION_ABI=linux` build+cpio OK. En el cierre 2026-12-30 se ejecutaron smokes QEMU/libvirt/E2E y se construyó la ISO reproducible `out/kavrion-online-final5/`/`final6` (ver HANDOFF). Los cambios de código de esta pasada están commiteados y pusheados a `dev` (mergeado a `main` mediante PR) en abi-linux, core, drivers, fs, gfx, net, services y tests.
`repos/core/tests/architecture.rs` tiene 29/29 tests en verde y
`repos/core/src/policy.rs` usa `WriteExecutePolicy::Strict` por defecto
(`AllowUser` solo lo instala `abi-linux`).

Las páginas de este repo citan módulos de servicio por su ruta lógica
(`process`, `fd`, `vfs`, etc.); tras el split su código físico vive en
`repos/services/src/` y se reexporta desde `kernel`. Las ejecuciones de smokes
y los conteos de las secciones siguientes son históricos de cortes anteriores.

El arranque KBI no necesita `initramfs.cpio` en la ESP: el stub copia la
sección `.kavrion` a su heap antes de `ExitBootServices` y el kernel registra
`kernel: initrd len=<n>`. Sin sección embebida se mantiene el camino anterior
(`EFI\BOOT\initramfs.cpio`, con `initrd: file size=<n>` en serie). El contrato
completo y el comando `objcopy` con VMA ajustada están en
[`repos/libs/docs/tecnica.md`](../../libs/docs/tecnica.md) §6 y en
[`repos/tests/qemu/README.md`](../../tests/qemu/README.md).

El boot smoke está en `../../tests/qemu/boot-smoke.sh ../../../esp`; el de la
consola de framebuffer, que exige `kernel: fbcon ok`, `kernel> ` y el eco de
`clear` + `echo FBCON_PROBE_12345`, en
`python3 ../../tests/qemu/fbcon-smoke.py ../../../esp` (la matriz lo ejecuta
por defecto con `FBCON=1` y lo omite con `FBCON=0`). La prueba interactiva
(ls, cat, pid, fork/wait, fork/exec/wait y exit) en
`python3 ../../tests/qemu/interactive-smoke.py ../../../esp`, el smoke ext4
en `python3 ../../tests/qemu/ext4-smoke.py ../../../esp`, el de UDP sobre
virtio-net en `python3 ../../tests/qemu/net-smoke.py ../../../esp`, el fallback
e1000e sin virtio-net en `python3 ../../tests/qemu/e1000e-smoke.py
../../../esp` (`E1000E=1` en la matriz), el de TCP
cliente en `python3 ../../tests/qemu/tcp-smoke.py ../../../esp`, el de
`poll`/`epoll` en `python3 ../../tests/qemu/poll-smoke.py ../../../esp`, el de
overlay en
`python3 ../../tests/qemu/overlay-smoke.py ../../../esp` (copy-up, symlinks y
metadatos, hard links/NLINK, rename de ficheros y setfattr/removexattr), el de
metadatos y enlaces en `python3 ../../tests/qemu/fsmeta-smoke.py ../../../esp`,
el de `dirfd` real en `python3 ../../tests/qemu/fsat-smoke.py ../../../esp`, el
de xattrs y `flock` en `python3 ../../tests/qemu/xattrflock-smoke.py
../../../esp`, el de `mknod`/FIFOs en
`python3 ../../tests/qemu/mknod-smoke.py ../../../esp` y el de región alta en
`python3 ../../tests/qemu/high-smoke.py ../../../esp`,
el de ficheros mapeados en `python3 ../../tests/qemu/filemap-smoke.py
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
# tests de packaging (repos/packaging/tests/run.sh y kernel-sync-test.sh)
```

Resultado: `cargo test --workspace --offline` OK (kernel 940 tests lib,
kernel-fs 340, kernel-abi 45, ext4-ro 31), `cargo fmt --check` y clippy
workspace+UEFI limpios, y los tests de packaging sin errores. El arranque final
QEMU/OVMF con la imagen release (KVM) sobre imagen instalada baja de ~41 s a
~28 s de pared; línea final de systemd: `Startup finished in 250ms (kernel) +
24.897s (userspace) = 25.148s` (kernel ~0.25 s, userspace dominante). Fases
medidas: firmware load 0.506s, kernel-uefi start 0.633s, kernel boot ok 0.640s,
entering userland 0.816s, systemd start 1.163s, local-fs target 11.793s,
sysinit target 22.375s, basic target 22.881s, multi-user target 25.879s, login
prompt 26.288s. Con validación post-instalación superada (`polkit.service` falla
en el perfil `core` mínimo, limitación conocida), sin crash GLib y solo
`kernel: enosys 467` benigno; la identidad verificada es `Linux kavrion
0.1.0-kavrion #1 Kavrion 0.1.0 x86_64 GNU/Linux` (`hostnamectl`: `Operating
System: Kavrion`, `Kernel: Linux 0.1.0-kavrion`). Artefactos de laboratorio:
imagen `cache/live-test/install-target.qcow2` y log
`cache/live-test/final4-serial.log` (ignorados por git). La mejora de arranque
viene de `repos/fs/src/ext4_fs/dir_cache.rs` (16384 entradas LRU, invalidación
en mutaciones) y de `readdir_inode` en `ext4-ro`; en VM, `os.stat /usr/bin/ls`
pasa de 1.004 ms a 0.068 ms y `scandir+stat` de `/usr/bin` de 1365.6 ms a 186.7
ms. El Warning/taint old-kernel de systemd sigue apareciendo por la versión
numérica `0.1.0` (< 5.14), en modo benigno.
