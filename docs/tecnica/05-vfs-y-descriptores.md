# 05 — VFS y descriptores

Registro de montajes, tabla de descriptores por proceso, metadatos, enlaces,
mutaciones locales, `stat` desde descriptor, `getdents`, límites del VFS y deuda
de modularización.

> **Ubicación tras el split (2026-12-28):** `vfs/`, `fd/`, `page_cache` y
> `process/pending` viven en `repos/services/src/` (`kernel-services`,
> reexportado por `kernel`); los filesystems están en `repos/fs/src/`. El
> dispatcher Linux de VFS/FS/xattrs/`flock`/`stat` está en
> `repos/abi-linux/src/dispatch/{fs,fs_extra,xattr,flock,user}.rs` y solo se
> enlaza en `kernel` con la feature `abi-linux`.

## Subpáginas

| Subpágina | Contenido |
|---|---|
| [`05-vfs-y-descriptores/01-vfs-montajes-y-nodos.md`](05-vfs-y-descriptores/01-vfs-montajes-y-nodos.md) | VFS, montajes y nodos: «Estado del VFS» |
| [`05-vfs-y-descriptores/02-mutaciones-dirfd-xattrs-flock.md`](05-vfs-y-descriptores/02-mutaciones-dirfd-xattrs-flock.md) | Mutaciones, dirfd, xattrs y flock: «Mutaciones, enlaces y metadatos», «dirfd real», «xattrs», «flock» |
| [`05-vfs-y-descriptores/03-eventfd-timerfd-locks.md`](05-vfs-y-descriptores/03-eventfd-timerfd-locks.md) | eventfd, timerfd y orden de locks: «eventfd», «timerfd», «Orden de locks» |
| [`05-vfs-y-descriptores/04-descriptores-sockets-fifos.md`](05-vfs-y-descriptores/04-descriptores-sockets-fifos.md) | Descriptores, sockets y FIFOs: «Tabla de descriptores por proceso», «Sockets de red como descriptores», «FIFOs con nombre», «fstat y getdents» |
| [`05-vfs-y-descriptores/05-limites-deuda-f6.md`](05-vfs-y-descriptores/05-limites-deuda-f6.md) | Límites, deuda y F6: «Límites y heap», «Deuda de modularización», «F6: inotify, memfd, epoll y mkdir» |

## Cómo leer

1. [`01-vfs-montajes-y-nodos.md`](05-vfs-y-descriptores/01-vfs-montajes-y-nodos.md): estado del VFS, montajes, nodos de bloque, nodos de carácter dinámicos y `/dev/dri/card0`.
2. [`02-mutaciones-dirfd-xattrs-flock.md`](05-vfs-y-descriptores/02-mutaciones-dirfd-xattrs-flock.md): mutaciones/enlaces/metadatos, `dirfd` real, xattrs y `flock`.
3. [`03-eventfd-timerfd-locks.md`](05-vfs-y-descriptores/03-eventfd-timerfd-locks.md): `eventfd`, `timerfd` y orden de locks.
4. [`04-descriptores-sockets-fifos.md`](05-vfs-y-descriptores/04-descriptores-sockets-fifos.md): tabla de descriptores, sockets de red, FIFOs con nombre y `fstat`/`getdents`.
5. [`05-limites-deuda-f6.md`](05-vfs-y-descriptores/05-limites-deuda-f6.md): límites y heap, deuda de modularización y bloque F6.

El índice técnico completo está en [`../tecnica.md`](../tecnica.md).
