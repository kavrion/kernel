# 03 — Memoria y page cache

Ventanas de usuario, `brk`, `mmap`/VMAs, `munmap`/`mprotect`, `PROT_NONE`,
page cache compartida con pins por PTE, PTEs `SHARED` y loader dinámico.

## Ventanas de usuario

`user::LoadedUser` incluye `brk`, calculado al cargar el ELF como el fin del
mayor segmento `LOAD` (`max(p_vaddr + p_memsz)`) redondeado a 4 KiB, o
`USER_BASE` si no hay segmentos. `load_elf` rechaza la imagen si el break
resultante supera `USER_STACK_BOTTOM`.

Cada `Process` conserva `brk` y `mmap_base` para la ventana baja. El break
sigue creciendo hacia arriba en `USER_BASE..USER_STACK_BOTTOM`; los mappings
nuevos y los mains `ET_DYN` grandes viven en la región alta, cuyo tamaño fija
`kernel-core::user_space::USER_HIGH_SIZE` en 256 MiB:

```text
USER_HIGH_BASE 0x0000_0010_0000_0000 (región de 256 MiB)
  ventana del intérprete dinámico (8 MiB)
USER_HIGH_INTERP_LIMIT 0x0000_0010_0080_0000
USER_HIGH_MAIN_BASE 0x0000_0010_0100_0000
  ventana del main ET_DYN grande (16 MiB)
USER_HIGH_MAIN_LIMIT / USER_HIGH_MMAP_FLOOR 0x0000_0010_0200_0000
  mmap anónimo, de fichero y MAP_FIXED -> crece hacia abajo con guard page
USER_HIGH_MMAP_TOP 0x0000_0010_0F7F_F000
USER_HIGH_STACK_BOTTOM 0x0000_0010_0F80_0000 (pila dinámica de 8 MiB)
USER_HIGH_LIMIT 0x0000_0010_1000_0000
```

La ventana baja es de 4 MiB (imagen pequeña y `brk`); la región alta de 256 MiB
reparte 8 MiB de intérprete, un hueco de 8 MiB, 16 MiB de main grande, el tramo
de `mmap` desde `USER_HIGH_MMAP_FLOOR` hasta `USER_HIGH_MMAP_TOP` (~216 MiB menos
una guard page), una guard page y 8 MiB de pila dinámica. `mmap` anónimo crece
hacia abajo y nunca baja del límite del main. Un `ET_DYN` que no cabe en la
ventana baja se sesga a `USER_HIGH_MAIN_BASE` y conserva `brk = USER_BASE` para
que `malloc`/`brk` sigan creciendo abajo.

## brk, mmap, munmap y mprotect

`brk(12)` mantiene el comportamiento Linux: `0` consulta, crecer mapea páginas
zeroed RW|USER|NX, decrecer solo mueve el puntero y una petición que no cabe
devuelve el break actual. `brk` sigue en la ventana baja y no devuelve error al
crecer: si no cabe responde con el break anterior. El rango bajo de `mmap`,
`munmap` y `mprotect` conserva el comportamiento no-op anterior para no romper
ash/busybox.

`process::mmap(address, length, protection, flags, fd, offset)` implementa la
ABI de seis argumentos:

- Anónimo: exige `MAP_PRIVATE|MAP_ANONYMOUS`, `offset == 0`; rechaza
  `MAP_SHARED`. Inserta una `Vma::anon` y materializa páginas zeroed.
- Fichero: `fd` se resuelve con `vfs::fd_inode`, debe ser un fichero regular
  con `cache_id` y `offset` alineado a 4 KiB y menor que el tamaño. Se admiten
  `MAP_PRIVATE` RO/RX/RW y `MAP_SHARED` RO; `MAP_SHARED` escribible devuelve
  `EINVAL`. La VMA guarda `(fs_id, ino)`, `file_offset`, `pinned` y `shared`.
- Sin `MAP_FIXED` busca el hueco más alto en
  `[USER_HIGH_MMAP_FLOOR, USER_HIGH_MMAP_TOP]` con guard page y lo inserta en la
  misma sección crítica de `VMA_TABLES`, de modo que dos `mmap` concurrentes no
  reservan el mismo hueco; la materialización posterior ocurre fuera del lock.
  `MAP_FIXED` exige dirección alineada dentro de la región alta, desmapea lo
  anterior, suelta los pins de las VMAs retiradas y recorta las VMAs.
- `PROT_NONE` crea la VMA sin frames (y sin pin). `mprotect` posterior
  materializa cada página según el kind: zero para anónimo, contenido desde el
  page cache para fichero.
- Un inodo con `Inode::cache_sharable() == true` (CpioFs y ext4 RO) comparte
  la página física en mapeos RO/RX y `MAP_SHARED` RO: `pin_page` fija la
  entrada, `user::map_page_phys` mapea la dirección física con
  `PageFlags::SHARED` y el pin cuenta un PTE. Los inodos mutables (tmpfs,
  overlay, devtmpfs, procfs) devuelven `false` y usan `read_page` +
  `map_page_bytes` con copia privada.
- `fork` clona los PTEs; las hojas `SHARED` conservan la página física y
  `pin_forked_file_pages` añade un `pin_existing` por página. Las hojas
  `PROT_NONE` altas se copian como datos del proceso.
- `mprotect` a RW sobre un mapeo privado `pinned` privatiza: lee cada página
  del cache, la mapea en un frame privado, actualiza la VMA a `pinned = false`
  y suelta los pins; si falla a mitad, desmapea lo nuevo, remapea las hojas
  `SHARED` y devuelve el error. Un `MAP_SHARED` a RW devuelve `EINVAL` porque
  no hay writeback. `mprotect` `PROT_NONE` -> RO comparte si el inodo es
  compartible; `PROT_NONE` -> RW materializa copias privadas.
- Si la asignación o la protección fallan, se liberan las páginas parciales,
  se sueltan los pins tomados y se retira la VMA. Al terminar se ejecuta
  `flush_tlb_range`.

`process::munmap` y `process::mprotect` trabajan sobre las VMAs altas:
`munmap` limpia PTEs (las `SHARED` sin liberar la página), libera frames
privados, suelta pins con `unpin_removed` y parte/elimina VMAs; `mprotect`
exige cobertura completa, actualiza VMA y PTEs, rechaza W^X, materializa
`PROT_NONE` y conserva `kind/file/file_offset/pinned/shared` al dividir.

`user::map_anon`/`map_zero_page`/`map_page_bytes` asignan un frame por página,
lo zeroan o copian el contenido, y lo mapean con los flags pedidos;
`user::map_page_phys` mapea una página del page cache con `SHARED`. Los frames
liberados por `munmap`, `exec` o el reaping vuelven al `BitmapFrameAllocator`;
las páginas del cache las posee `PageBuf` y solo se desenlazan del PTE.

## Page cache compartida y pins

`page_cache` (en `kernel`) indexa `PageBuf` de 4 KiB alineados por `(fs_id,
ino, page_index)`. `PageBuf` usa una asignación propia `#[repr(C, align(4096))]`
para que `physical_address()` sea la página física que se mapea en userland a
través del identity map. `PageFlags::SHARED` (bit 7) se traduce en el bit
software `PageTableEntry::SOFTWARE_SHARED` (bit 9), que distingue una hoja
compartida de una hoja privada o `PROT_NONE`. La capacidad por defecto es 2048
páginas (8 MiB) y la evicción LRU solo considera entradas con `pins == 0`; una
entrada pinned nunca se desaloja ni se invalida, así que el mapa puede superar
la capacidad.

API y contabilidad:

- `read_page(id, inode, page)` rellena si falta y devuelve la página sin pin.
- `pin_page` rellena si falta y suma un pin; `pin_existing` exige que la
  página ya esté residente (fork) y devuelve `NotFound` si la invariante se
  rompe; `unpin`/`unpin_range` descuentan y cuentan underflows.
- `register_inode`/`inode` permiten resolver un `CacheId` a su inodo para
  materializar un `PROT_NONE` y para `mprotect`.
- `invalidate`/`invalidate_all` descartan solo entradas sin pin y cuentan los
  saltos; el hook de modificación de tmpfs sigue invalidando su inodo.
- `CacheStats` expone páginas, bytes, páginas pinned, referencias, hits,
  misses, fills, evictions, pin/unpin y skips. `/proc/meminfo` publica
  `PageCachePages`, `PageCachePinned` y `PageCacheRefs` (y `Cached` en KiB).

El lock global `PAGE_CACHE` se toma solo para probar, fijar e insertar; el
relleno llama a `Inode::read` sin el lock (orden `PAGE_CACHE -> inode/FS ->
block device`). No hay estado `Loading` ni cola de espera porque el kernel es
mono-CPU; SMP lo necesitará. No hay páginas sucias, writeback ni COW, y
`MAP_SHARED` escribible no está soportado: por eso solo los filesystems
inmutables declaran `cache_sharable`.

Ciclo de vida de una hoja `SHARED`:

- `mmap` RO/RX de un inodo compartible hace `pin_page` y mapea la página con
  `SHARED`; un fallo posterior en la materialización suelta el rango pinned y
  deshace VMA/PTEs.
- `fork`/`clone` copia la hoja por dirección y conserva la página física;
  `pin_forked_file_pages` añade un pin por PTE y lo revierte si el hijo no llega
  a publicarse. `clone_thread` no duplica pins.
- `mprotect` privado pinned -> RW copia a frames privados y suelta los pins;
  `mprotect` a `PROT_NONE` mantiene la hoja present (sin `USER`) para que una
  protección posterior la restaure. `MAP_SHARED` -> RW se rechaza con `EINVAL`.
- `munmap`, `MAP_FIXED` y el reaping llaman a `unpin_removed`/`reset_slot`;
  `clear_user_space` limpia las hojas `SHARED` sin liberar la página. `exec`
  destruye el root viejo y suelta sus pins tras activar el nuevo.
- Las hojas `PROT_NONE` altas que no son `SHARED` se copian y liberan como
  datos del proceso; las supervisoras de la ventana baja nunca se tocan.

Límites: 256 VMAs por proceso (`MAX_VMAS`), sin COW, sin writeback y sin
`MAP_SHARED` escribible; la pila dinámica de la región alta llega con
`PT_INTERP`/ld.so. Los tests usan `MAX_VMAS` en vez de un 64 literal, y las 256
entradas cubren los más de 64 mappings que reqwest/tokio crean con sus hilos.

## Loader dinámico

`dynamic` extiende el loader con `PT_INTERP`. El ejecutable principal puede ser
`ET_EXEC` (bias 0) o `ET_DYN`. Un `ET_DYN` intenta primero el sesgo bajo
`USER_BASE - align_down(min_vaddr)`; si el rango no cabe bajo
`USER_STACK_BOTTOM`, usa `USER_HIGH_MAIN_BASE - align_down(min_vaddr)`, exige
que todos los `PT_LOAD` queden en
`USER_HIGH_MAIN_BASE..USER_HIGH_MAIN_LIMIT` y marca `MainPlan.high`. Es la vía
del binario `xpm` 0.1.1 de 8.5 MiB; un `ET_DYN` pequeño mantiene el camino bajo.
Los `PT_LOAD` se mapean con permisos finales y el BSS se zeroa. Un main alto
conserva `brk = USER_BASE` para que `malloc`/`brk` sigan creciendo en la ventana
baja. El intérprete se resuelve por VFS (`/lib64/ld-linux-x86-64.so.2`), debe
ser `ET_DYN` sin `PT_INTERP` propio y se mapea en
`USER_HIGH_BASE..USER_HIGH_INTERP_LIMIT` (8 MiB), por debajo del main y del área
de mmap. La entrada es `interp_bias + e_entry`.

El stack dinámico ocupa 8 MiB en `USER_HIGH_STACK_BOTTOM..TOP`, con guard page
bajo `USER_HIGH_MMAP_TOP`. El auxv incluye `AT_PHDR`, `AT_PHENT`, `AT_PHNUM`,
`AT_PAGESZ`, `AT_BASE`, `AT_FLAGS`, `AT_ENTRY`, credenciales, `AT_HWCAP`
conservador (FPU/TSC/CMOV/FXSR/SSE/SSE2), `AT_SECURE=0`, `AT_RANDOM` (16 bytes
de virtio-rng con fallback), `AT_EXECFN`, `AT_CLKTCK=100` y `AT_NULL`. Las VMAs
de los `PT_LOAD` del main alto, el intérprete y la pila se registran para que
`ld.so` pueda aplicar RELRO con `mprotect`; el main bajo conserva el break.

Syscalls añadidas para glibc/ld.so: `pread64`, `madvise`, `readlink`/
`readlinkat`, `getrlimit`/`prlimit64`, `sched_getaffinity`, `select`/`pselect6`.
`rseq` sigue devolviendo `ENOSYS` (glibc lo tolera).

El ELF se valida con `Elf64Header::validate_image`; los segmentos deben quedar
dentro de la ventana elegida (baja o main alta) y no solapar la pila. Se cargan
con un `UserSink` que asigna frames, los zeroa y los mapea primero RW|USER;
después se aplican los
permisos finales (W^X: RW y EX no pueden coexistir). El mapeo usa
`user::map_page`, una versión out-of-line de `PageTableBuilder::map` que recorre
las tablas con `PageTableMemory`/`FrameSource` y zeroa las tablas nuevas entrada
a entrada. La pila de kernel por proceso es de 64 KiB y varios
`PageTable::new()` de 4 KiB alineados en el mismo frame la desbordaban.

## Límites de memoria

- `munmap`/`mprotect` son reales en la región alta; `brk` al decrecer no libera
  frames. Sin COW, sin writeback, sin `MAP_SHARED` escribible y sin page faults
  de demanda.
- `execve` carga ELF estáticos y dinámicos (`PT_INTERP`); un `ET_DYN` que no
  cabe en la ventana baja usa la ventana alta de main de 16 MiB (`xpm`), el
  intérprete dispone de 8 MiB y no hay COW.
- `envp` se copia a la pila; la shell pasa `NULL`, pero la closure dinámica
  construye un entorno mínimo.
- La página de page cache se comparte solo con inodos inmutables
  (`cache_sharable`); tmpfs, overlay, devtmpfs y procfs usan copia privada en
  los mapeos RO.
- El page cache se usa en mappings file-backed; las lecturas normales de ext4
  no pasan por él (ver [`06-virtio/01-blk.md`](06-virtio/01-blk.md)).
