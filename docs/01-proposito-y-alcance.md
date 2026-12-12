# 01 — Propósito y alcance

Composition root del kernel: init, scheduler, despacho de syscalls, consola y
stub UEFI.

## Workspace

This repository is part of the Kavrion kernel workspace. Cross-repo crates use
sibling path dependencies (`../kernel-*`); check out the full workspace to build.

La tabla de módulos y dependencias está en
[03-arquitectura.md](03-arquitectura.md); el árbol físico, las reglas de qué
entra en el repo y dónde añadir código están en
[estructura.md](estructura.md); el estado por fases, en
[02-estado-y-hitos.md](02-estado-y-hitos.md).
