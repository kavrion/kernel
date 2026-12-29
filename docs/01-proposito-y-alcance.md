# 01 — Propósito y alcance

Composition root delgado del kernel: secuencia de arranque (`init.rs`),
registro y enrutado de personalidades ABI (`abi.rs`), init nativo KNA-1
(`native.rs`), stub UEFI (`bin/uefi.rs`) y `panic.rs`. Reexporta los módulos de
`kernel-services` (`repos/services`), donde viven los servicios neutrales
(procesos, fd, VFS, consola, red, DRM, input, almacenamiento y drivers
integrados); el dispatcher Linux vive en `repos/abi-linux/src/dispatch` y solo
se enlaza con la feature `abi-linux`.

## Workspace

This repository (`repos/kernel`, package `kernel`) is part of the Kavrion kernel
workspace. Cross-repo crates use sibling path dependencies (`../abi`,
`../abi-linux`, `../abi-native`, `../services`, `../boot`, `../core`, ...);
check out the full workspace to build.

La tabla de módulos y dependencias está en
[03-arquitectura.md](03-arquitectura.md); el árbol físico, las reglas de qué
entra en el repo y dónde añadir código están en
[estructura.md](estructura.md); el estado por fases, en
[02-estado-y-hitos.md](02-estado-y-hitos.md).
