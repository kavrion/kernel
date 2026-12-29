# 03 — Memoria y page cache

Ventanas de usuario, `brk`, `mmap`/VMAs, `munmap`/`mprotect`, `PROT_NONE`,
page cache compartida con pins por PTE, PTEs `SHARED` y loader dinámico.

> **Ubicación tras el split (2026-12-28):** el código de `process/mm`,
> `process/vma`, `page_cache`, `user`, `dynamic`, `exec` y el dispatcher de
> memoria Linux vive en `repos/services/src/` (`kernel-services`, reexportado
> por `kernel`), salvo el ABI Linux (`repos/abi-linux/src/dispatch/mm.rs` y
> `process.rs`) que requiere la feature `abi-linux` en `kernel`.

## Ventanas de usuario

`user::LoadedUser` incluye `brk`, calculado al cargar el ELF como el fin del
mayor segmento `LOAD` (`max(p_vaddr + p_memsz)`) redondeado a 4 KiB, o
`USER_BASE` si no hay segmentos. `load_elf` rechaza la imagen si el break
resultante supera `USER_STACK_BOTTOM`.

Cada `Process` conserva `brk` y `mmap_base` para la ventana baja. El break
sigue creciendo hacia arriba en `USER_BASE..USER_STACK_BOTTOM` (1 GiB); los
mappings nuevos y los mains `ET_DYN` grandes viven en la región alta, cuyo
tamaño fija `kernel_core::user_space::USER_HIGH_SIZE` en 4 GiB:

```text
USER_BASE 0x0000_0000_0040_0000
  imagen ET_EXEC fija / ET_DYN <= ~8 MiB y brk -> crece hacia arriba
USER_LOW_DYN_LIMIT 0x0000_0000_007F_0000
USER_STACK_BOTTOM / pila SysV estática de 64 KiB 0x0000_0000_3FFF_0000
USER_LIMIT 0x0000_0000_4000_0000

USER_HIGH_BASE 0x0000_0010_0000_0000 (región de 4 GiB)
  ventana del intérprete dinámico (8 MiB)
USER_HIGH_INTERP_LIMIT 0x0000_0010_0080_0000
USER_HIGH_MAIN_BASE 0x0000_0010_0100_0000
  ventana del main ET_DYN grande (256 MiB)
USER_HIGH_MAIN_LIMIT / USER_HIGH_MMAP_FLOOR 0x0000_0010_1100_0000
  mmap anónimo, de fichero y MAP_FIXED -> crece hacia abajo, fusionando adyacentes compatibles
USER_HIGH_MMAP_TOP 0x0000_0010_FF7F_F000
USER_HIGH_STACK_BOTTOM 0x0000_0010_FF80_0000 (pila dinámica de 8 MiB)
USER_HIGH_LIMIT 0x0000_0011_0000_0000
```

La ventana baja es de 1 GiB: acepta binarios fijos `ET_EXEC` (como `cc1` de
GCC, ~54 MiB), su `brk` y la pila estática de 64 KiB; los `ET_DYN` de hasta
~8 MiB (`USER_LOW_DYN_LIMIT`) se colocan bajos para conservar el comportamiento
histórico. La región alta de 4 GiB reparte 8 MiB de intérprete, un hueco de
8 MiB, 256 MiB de main grande, el tramo de `mmap` desde `USER_HIGH_MMAP_FLOOR`
hasta `USER_HIGH_MMAP_TOP` (~3816 MiB menos una guard page), una guard page bajo la pila y
8 MiB de pila dinámica. `mmap` anónimo crece hacia abajo y nunca baja del
límite del main. Un `ET_DYN` que no cabe en la ventana PIE de ~8 MiB se sesga a
`USER_HIGH_MAIN_BASE` y conserva `brk = USER_BASE` para que `malloc`/`brk`
sigan creciendo abajo (hasta ~1 GiB). El loader estático y el dinámico usan
reservas fallibles: agotar heap o frames devuelve `ENOMEM` en lugar de provocar
un panic, y el `.bss` del camino `ET_EXEC` se zeroa página a página sin un
buffer intermedio del tamaño del segmento.

## brk, mmap, munmap y mprotect

`brk(12)` mantiene el comportamiento Linux: `0` consulta, crecer mapea páginas
zeroed RW|USER|NX, decrecer desmapea y libera las páginas completamente por
encima del nuevo break (conservando la página parcial) y una petición que no
cabe devuelve el break actual. `brk` sigue en la ventana baja y no devuelve error al
crecer: si no cabe responde con el break anterior. El rango bajo de `mmap`,
`munmap` y `mprotect` conserva el comportamiento no-op anterior para no romper
ash/busybox.

`process::mmap(address, length, protection, flags, fd, offset)` implementa la
ABI de seis argumentos:

- Anónimo: exige `MAP_PRIVATE|MAP_ANONYMOUS`, `offset == 0`; rechaza
  `MAP_SHARED` (incluido `MAP_SHARED|MAP_ANONYMOUS`). Inserta una `Vma::anon` y
  materializa páginas zeroed. Acepta `PROT_WRITE|PROT_EXEC` (y cualquier
  combinación de R/W/X) para compatibilidad Linux con libffi, `ctypes`, Python
  `_ctypes` y JITs.
- Fichero: `fd` se resuelve con `vfs::fd_inode`, debe ser un fichero regular
  con `cache_id` y `offset` alineado a 4 KiB y menor que el tamaño. Se admiten
  `MAP_PRIVATE` RO/RX/RW y `MAP_SHARED` RO/RW; un `MAP_SHARED` escribible exige
  `Inode::shared_writable()` y devuelve `EINVAL` si el inodo no lo declara.
  `PROT_WRITE|PROT_EXEC` en un mapeo de fichero (privado o compartido) devuelve
  `EINVAL`. La VMA guarda `(fs_id, ino)`, `file_offset`, `pinned`, `shared` y
  `shared_dirty`.
- Sin `MAP_FIXED` busca el hueco más alto en
  `[USER_HIGH_MMAP_FLOOR, USER_HIGH_MMAP_TOP]` y lo inserta en la
  misma sección crítica de `VMA_TABLES`, de modo que dos `mmap` concurrentes no
  reservan el mismo hueco; la materialización posterior ocurre fuera del lock.
  Las VMAs anónimas contiguas con la misma protección (o de fichero con el
  mismo inodo y offsets contiguos) se fusionan en una sola entrada, también al
  aplicar `mprotect` o `munmap`, evitando la explosión de mappings que sufre
  rustc al usar allocadores con miles de `mmap`.
  `MAP_FIXED` exige dirección alineada dentro de la región alta, desmapea lo
  anterior, suelta los pins de las VMAs retiradas y recorta las VMAs.
- `PROT_NONE` crea la VMA sin frames (y sin pin). `mprotect` posterior
  materializa cada página según el kind: zero para anónimo, contenido desde el
  page cache para fichero.
- Un inodo con `Inode::cache_sharable() == true` (CpioFs y ext4 RO) comparte
  la página física en mapeos RO/RX (privados o compartidos): `pin_page` fija la
  entrada, `user::map_page_phys` mapea la dirección física con
  `PageFlags::SHARED` y el pin cuenta un PTE. Los inodos mutables que no
  declaran `shared_writable` (overlay, devtmpfs, procfs) usan `read_page` +
  `map_page_bytes` con copia privada.
- Un fichero tmpfs declara `shared_writable() == true` y `cache_sharable() ==
  false`: los mapeos `MAP_SHARED` (RO o RW) comparten las páginas pinneadas del
  page cache con PTEs `SHARED` y protección según `prot`; los `MAP_PRIVATE`
  siguen copiando a frames privados. `MAP_SHARED|PROT_READ` también se fija en
  el page cache para que un `mprotect` posterior a RW conserve la compartición
  sin cambiar la página física; la VMA marca `shared_dirty` en cuanto se
  concede escritura y lo conserva si luego se retira. Los inodos sin
  `shared_writable` mantienen el rechazo de `MAP_SHARED` a RW con `EINVAL`.
- `fork` clona los PTEs; las hojas `SHARED` conservan la página física y
  `pin_forked_file_pages` añade un `pin_existing` por página. Las hojas
  `PROT_NONE` altas se copian como datos del proceso.
- `mprotect` a RW sobre un mapeo privado `pinned` privatiza: lee cada página
  del cache, la mapea en un frame privado, actualiza la VMA a `pinned = false`
  y suelta los pins; si falla a mitad, desmapea lo nuevo, remapea las hojas
  `SHARED` y devuelve el error. Sobre un mapeo `MAP_SHARED` de un inodo
  `shared_writable`, `mprotect` a RW conserva `pinned`, mantiene el PTE
  `SHARED` y solo actualiza los bits de protección (y `shared_dirty`); en otros
  inodos `MAP_SHARED` a RW devuelve `EINVAL`. `mprotect` `PROT_NONE` -> RO/RW
  comparte y fija las páginas si el inodo es compartible/`shared_writable`;
  `PROT_NONE` -> RW en un mapeo privado de un inodo no compartible materializa
  copias privadas.
- Si la asignación o la protección fallan, se liberan las páginas parciales,
  se sueltan los pins tomados y se retira la VMA. Al terminar se ejecuta
  `flush_tlb_range`.
- Las lecturas normales de ficheros regulares (`fd_read`/`fd_pread`/`preadv` en
  `repos/services/src/fd/ops/mod.rs`) usan el mismo page cache para inodos con `cache_id` y
  `file_type == File` (tmpfs, ext4 y CpioFs) mientras la longitud solicitada sea
  menor que `LARGE_READ_BYPASS = 128 * 1024`: se leen páginas de 4 KiB con
  `page_cache::read_page_limited`, cuyo read-ahead se limita a las páginas que
  necesita el buffer (un `read` de 256 B no arrastra 1 MiB), se copia el rango
  solicitado y se respeta EOF (`offset >= size` devuelve 0 sin pedir páginas).
  Las lecturas de `>= 128 KiB` hacen bypass del page cache y llaman directamente
  a `Inode::read` sobre el rango recortado por EOF, sin insertar páginas
  (aprovechan `read_inode_at` por runs, read-ahead y bulk DMA de hasta 16 MiB).
  En ambas rutas se respetan las lecturas
  parciales, el cursor y los límites `i64`; `fd_read` avanza el cursor del
  fichero y `fd_pread`/`preadv` no lo tocan. Los descriptores solo de escritura,
  directorios, symlinks y dispositivos siguen el camino genérico `File::read`.
  `read_page` no registra el inodo en el mapa `CacheId -> InodeRef` (los
  llamadores de `mmap` lo hacen explícitamente con `register_inode`), evitando
  retener inodos por cada lectura; la invalidación por `notify_modified` en
  `write`/`truncate` descarta las páginas no pinneadas.

Los fallos de página de un VMA de fichero privado (`process/mm/fault.rs`) usan
búsqueda binaria en la tabla ordenada de VMAs, ventana adaptativa por slot
(1 página + read-ahead de 8 al primer acceso; 8/32, 16/64 y finalmente 32/256
páginas cuando los fallos avanzan página a página) y `user::map_pages_bytes`
para copiar la ventana en un solo lock; el flush de TLB de páginas de usuario
es local (`flush_local_range`) porque los APs aparcados no ejecutan el espacio
de usuario del proceso, evitando un IPI por ventana. Los fault-in de buffers de
syscall (`fault_in_user_range`) reutilizan la misma ventana. `on_page_fault`
recarga la imagen SSE del scratch de entrada sin tomar `PROCESSES`; el estado
del proceso se actualiza en la siguiente preempción o salida lenta de syscall.

`process::munmap` y `process::mprotect` trabajan sobre las VMAs altas:
`munmap` limpia PTEs (las `SHARED` sin liberar la página), libera frames
privados, escribe de vuelta las páginas sucias de las VMAs `MAP_SHARED` de
inodos `shared_writable`, suelta pins con `release_vma` y parte/elimina VMAs;
`mprotect` exige cobertura completa, actualiza VMA y PTEs, aplica la política
W^X de usuario descrita abajo, materializa `PROT_NONE` y conserva
`kind/file/file_offset/pinned/shared/shared_dirty` al dividir. `reset_slot`
(reaping/exec/fin de hilo) copia las VMAs, vacía la tabla, suelta el lock y
llama a `release_vma`, de modo que el writeback y el unpin no corren con
`VMA_TABLES` tomado.

### Política W^X de memoria de usuario

`repos/core/src/policy.rs` usa `WriteExecutePolicy::Strict` por defecto;
`AllowUser` solo lo instala `abi-linux/src/linux_entry.rs` en el perfil Linux.
La regla por VMA es el hook neutral `process::vma::set_exec_map_policy`
(`ExecMapPolicyHook = fn(VmaKind, bool) -> bool`, con
`allows_write_execute_for`/`allows_write_execute`): por defecto rechaza todo
W+X y `abi-linux/src/dispatch/process/exec/mod.rs` instala la política Linux,
que permite `PROT_WRITE|PROT_EXEC` en mapeos anónimos privados;
libffi/CPython `_ctypes` pide `mmap(NULL, 4096, PROT_READ|PROT_WRITE|PROT_EXEC,
MAP_PRIVATE|MAP_ANONYMOUS, -1, 0)` y los JIT alternan RW/RX o usan RWX. El
perfil Linux aplica esta política compatible:

- `mmap` con `PROT_WRITE|PROT_EXEC` se acepta solo si el hook lo permite
  (anónimo privado). Cualquier mapeo de fichero o de dispositivo con W+X
  devuelve `EINVAL`.
- `mprotect` a `PROT_WRITE|PROT_EXEC` consulting el mismo hook; con la regla
  Linux se acepta solo si todos los segmentos cubiertos son VMAs anónimas
  privadas (`VmaKind::Anon`, `!shared`); si se mezcla un VMA de fichero o de
  dispositivo devuelve `EINVAL` sin modificar PTEs ni VMAs. Las transiciones
  RW->RWX, RX->RW, RX->RWX y `PROT_NONE`->RWX sobre anónimo privado funcionan.
  Los mapeos de dispositivo siguen sin admitir `PROT_EXEC`.
- Las páginas de kernel y los mapeos `MAP_SHARED` de fichero nunca admiten
  W+X: `PageFlags::is_wx()` se sigue rechazando en `paging` para mapeos sin
  `USER`, `mmio` y el cargador ELF mantienen su W^X, y el VMA compartido de
  fichero no puede pasar a RWX.
- `MAP_SHARED|MAP_ANONYMOUS` sigue devolviendo `EINVAL` en `mmap` (limitación
  previa del kernel; Linux lo permitiría). Las guard pages, la validación de
  rangos/alineación, `EFAULT` y la liberación de frames no cambian.

W^X estricto para procesos de usuario queda como hardening opcional del espacio
de usuario (por ejemplo `seccomp`/políticas del runtime), no como rechazo del
kernel a llamadas Linux válidas.

## mremap

`mremap` (25) opera sobre la región alta y la tabla de VMAs
(`repos/services/src/process/mm/mremap.rs`, entrada `VmaTable::mremap`) y mueve PTE hoja
reales, así que conserva contenido, permisos y pins del page cache sin copiar
páginas:

- Valida alineación de `old_address` (y `new_address` con `MREMAP_FIXED`),
  `old_size != 0`, `new_size != 0`, `DONTUNMAP` solo con `MAYMOVE` y sin
  `FIXED`, `new_len == old_len` bajo `DONTUNMAP`; rango antiguo fuera de la
  región alta `EFAULT`, `new_len` mayor que la ventana `ENOMEM`, `FIXED` que
  solapa el origen `EINVAL`. El rango debe estar cubierto por una única VMA
  (`EFAULT` si no).
- Sin cambio de tamaño y sin `FIXED` devuelve la misma dirección. Encoge en
  sitio la VMA, desmapea y libera los frames/pins de la cola. Crece en sitio si
  la VMA termina en `old_end` y el hueco `[old_end, new_end)` está libre dentro
  de `USER_HIGH_LIMIT`; materializa la extensión según el tipo
  (`map_zero_page` para anónimo, page cache para fichero, `map_page_phys` para
  dispositivo) y revierte si falla la publicación en la tabla.
- Si no cabe en sitio, con `MREMAP_MAYMOVE` busca hueco top-down en
  `[USER_HIGH_MMAP_FLOOR, USER_HIGH_MMAP_TOP]`; con `MREMAP_FIXED` usa
  `new_address`, reemplaza las VMAs destino (suelta pins/frames) y desmapea ese
  rango. Mueve los PTE presentes y libera el resto del origen; si el nuevo
  tamaño es menor que el origen, desmapea la cola y suelta su backing.
- `MREMAP_DONTUNMAP` (solo anónimo privado; compartido o no-anónimo `EINVAL`,
  `FIXED` prohibido) coloca una VMA nueva con `place_top_down`, copia las
  páginas a frames frescos (`copy_anon_pages`) y **mantiene el mapeo origen**
  apuntando a sus páginas (sin userfaultfd no hay forma de retirarlo con la
  semántica Linux de fallo hasta tocar).
- Todas las rutas hacen `flush_user_tlb` y liberan backing con `release_vma`
  (writeback/unpin de `MAP_SHARED` incluido). Devuelven la dirección nueva o
  `ENOMEM` si no hay hueco/PTE. El movimiento reubica las PTE hoja existentes
  sin volver a validar permisos; las extensiones usan la política `prot` de la
  VMA (`page_flags`/`materialize_file`) y no crean páginas ejecutables si el
  mapeo original no lo era.

`user::map_anon`/`map_zero_page`/`map_page_bytes` asignan un frame por página,
lo zeroan o copian el contenido, y lo mapean con los flags pedidos;
`user::map_page_phys` mapea una página del page cache con `SHARED`. Los frames
liberados por `munmap`, `exec` o el reaping vuelven al `BitmapFrameAllocator`;
las páginas del cache las posee `PageBuf` y solo se desenlazan del PTE.

## Page cache compartida y pins

`page_cache` (en `kernel`) indexa `PageBuf` de 4 KiB alineados por `(fs_id,
ino, page_index)`. `PageBuf` referencia una ranura dentro de un `PageSlab`
(`Vec<UnsafeCell<PageData>>` con `#[repr(C, align(4096))]`), de modo que una
ventana de read-ahead paga el relleno de alineación del allocator una vez por
lote y no una vez por página; `physical_address()` sigue siendo la dirección
física mapeable por el identity map. Cada cache mantiene un `SlabPool` propio
con mapa de bits de ranuras libres por slab: al liberar el último `Arc<PageBuf>`
de una ranura, esta vuelve al slab y se reutiliza antes de pedir un slab nuevo
de 4 páginas (16 KiB); cuando el slab queda vacío sale del pool y su bloque vuelve al
heap. Así el heap solo paga los slabs que respaldan buffers vivos y no crece
con la rotación de la LRU. `PageFlags::SHARED` (bit 7) se traduce en
el bit software `PageTableEntry::SOFTWARE_SHARED` (bit 9), que distingue una
hoja compartida de una hoja privada o `PROT_NONE`. La capacidad por defecto es
`DEFAULT_CAPACITY = 40960` páginas (160 MiB), presupuesto configurable con
`capacity_for_memory()`/`set_capacity()` (1/16 de la RAM usable, entre 1024 y
40960 páginas; con el heap de 1 GiB el coste real es ~5.1 KiB/página (slabs pequeños para no depender de bloques contiguos grandes en un heap fragmentado) más el
`Arc<PageBuf>`), y la evicción LRU solo considera entradas con `pins == 0`; una
entrada pinned nunca se desaloja ni se invalida, así que el mapa puede superar
la capacidad. Los fallos de página y `mmap` rellenan ventanas alineadas de
hasta `READAHEAD_PAGES = 256` páginas (1 MiB, el máximo bulk de virtio-blk) con
una sola llamada a `Inode::read`; `read_page_limited` reduce la ventana al
tamaño de lecturas pequeñas. `read_pages_window`/`read_pages_window_with`
devuelven una ventana contigua de páginas con un solo lock de cache (las
páginas posteriores a la primera se consultan sin tocar el índice LRU para no
pagar dos operaciones de árbol por página), y `user::map_pages_bytes` mapea la
ventana con un solo lock de frames y un solo `PageTableBuilder`. El relleno
reutiliza un `scratch` de hasta 1 MiB y el pool de slabs de cada cache. Si una
asignación grande del heap falla, el stub UEFI llama a
`page_cache::reclaim(bytes)` antes de devolver `NULL`: evicta hasta ese importe
en páginas sin pin (con `try_lock` para no bloquear si el lock del cache ya
está tomado), de modo que la cache de 160 MiB es memoria reclamable y los
buffers transitorios (`exec`, memfds) no agotan la arena. El mapa `entries:
BTreeMap<Key, Entry>` se complementa con un índice `evictable:
BTreeSet<(last_used, Key)>` que contiene exactamente las entradas sin pin
ordenadas por uso: las operaciones de hit (`probe`/`probe_shared`),
`pin_existing`, `unpin`, `insert_filled` e `invalidate` mantienen ese índice en
`O(log n)` y la expulsión toma el primer elemento con `pop_first` en
`O(log n)`, sin recorrer el mapa en cada inserción. Las claves vivas no se
pisan: un key existente con pins devuelve la página actual y cuenta
`pinned_skips`.

API y contabilidad:

- `read_page(id, inode, page)` rellena si falta y devuelve la página sin pin;
  no añade el inodo al registro `CacheId -> InodeRef`, de modo que puede usarse
  como read-through de `read(2)`/`pread(2)` sin crecimiento ilimitado del mapa
  de inodos.
- `pin_page` rellena si falta y suma un pin; `pin_existing` exige que la
  página ya esté residente (fork) y devuelve `NotFound` si la invariante se
  rompe; `unpin`/`unpin_range` descuentan y cuentan underflows.
- `register_inode`/`inode` permiten resolver un `CacheId` a su inodo para
  materializar un `PROT_NONE`, para `mprotect` y para el writeback; `mmap` los
  usa al crear la VMA. `pin_page` también registra el inodo.
- `resident_page(id, page)` devuelve la página residente sin rellenar ni tocar
  pines; el writeback la usa para leer el `PageBuf` y llamar a `Inode::write`
  con el lock del page cache liberado.
- `invalidate`/`invalidate_all` descartan solo entradas sin pin, las retiran
  del índice `evictable` y cuentan los saltos; `invalidate` recorre únicamente
  el rango `Key { id, .. }` del `BTreeMap` (O(log n + k), sin `Vec` temporal ni
  recorrido completo) para que las escrituras de ext4 no asignen memoria bajo
  el lock del page cache; el hook de modificación de tmpfs sigue invalidando su
  inodo.
- `CacheStats` expone capacidad, páginas, bytes, páginas pinned, referencias,
  hits, misses, fills, evictions, pin/unpin, skips y contadores de read-ahead
  (`readahead_windows`/`readahead_pages`). `/proc/meminfo` publica
  `PageCachePages`, `PageCachePinned` y `PageCacheRefs` (y `Cached` en KiB).

El lock global `PAGE_CACHE` se toma solo para probar, fijar, insertar y
consultar páginas residentes; el relleno llama a `Inode::read` y el writeback a
`Inode::write` sin el lock (orden `PAGE_CACHE -> inode/FS -> block device`). No
hay estado `Loading` ni cola de espera porque el kernel es mono-CPU; SMP lo
necesitará. No hay páginas sucias por página ni COW: la VMA `shared_dirty`
indica que un mapeo compartido puede tener escrituras y el writeback se hace al
desmapear, al reapear o en `msync`.

Writeback y coherencia de mapeos compartidos escribibles:

- `release_vma` escribe cada página del rango con `Inode::write(offset, data)`
  antes de `unpin_range`; el `len` se recorta al tamaño actual del inodo para
  no extender el fichero con ceros. Antes de escribir una página toda a ceros
  lee el rango existente del inodo y lo omite si también era cero, para no
  materializar páginas cero de un fichero disperso (por ejemplo los memfds de
  64 MiB de PulseAudio) y mantener el ahorro de memoria; si el inodo tenía
  datos no nulos, el cero se persiste igual. Después de soltar los pins invalida el
  inodo para descartar páginas obsoletas que la invalidación anterior hubiera
  saltado por estar pinned. Los errores de writeback en teardown se ignoran
  porque `munmap`/`exit` no pueden fallar; `msync` sí los propaga.
- `msync(addr, len, flags)` (syscall 26) valida que haya exactamente uno de
  `MS_SYNC`/`MS_ASYNC`, rechaza bits desconocidos y direcciones no alineadas,
  acepta `MS_INVALIDATE` como no-op (las páginas pinneadas por VMAs vivas no se
  pueden invalidar) y hace el writeback síncrono de los rangos sucios. El rango
  bajo es no-op; un rango alto no cubierto por VMAs devuelve `ENOMEM`.
- Varios mapeos `MAP_SHARED` del mismo fichero comparten la página física del
  page cache y ven las escrituras entre sí. `write(2)`/`ftruncate(2)` sobre
  tmpfs actualizan el inodo y llaman `notify_modified`, pero `invalidate` salta
  las páginas pinneadas: el mapeo puede seguir viendo la página antigua y un
  writeback posterior puede sobrescribir el cambio de `write(2)`. El truncado
  está acotado porque el writeback se recorta al tamaño actual. No hay
  seguimiento de páginas sucias ni bloqueo por página; los mapeos `MAP_PRIVATE`
  y las copias de overlay/devfs/procfs mantienen la semántica privada.

Ciclo de vida de una hoja `SHARED`:

- `mmap` RO/RX de un inodo compartible y `MAP_SHARED` (RO/RW) de un inodo
  `shared_writable` hacen `pin_page` y mapean la página con `SHARED`; un fallo
  posterior en la materialización suelta el rango pinned y deshace VMA/PTEs.
- `fork`/`clone` copia la hoja por dirección y conserva la página física;
  `pin_forked_file_pages` añade un pin por PTE y lo revierte si el hijo no llega
  a publicarse. `clone_thread` no duplica pins.
- `mprotect` privado pinned -> RW copia a frames privados y suelta los pins;
  `mprotect` a `PROT_NONE` mantiene la hoja present (sin `USER`) para que una
  protección posterior la restaure. `mprotect` de `MAP_SHARED` -> RW conserva
  pin y PTE `SHARED` si el inodo es `shared_writable`; en otro caso devuelve
  `EINVAL`.
- `munmap`, `MAP_FIXED` y el reaping llaman a `release_vma`/`reset_slot`:
  writeback de páginas sucias antes del `unpin_range` y liberación de pins;
  `clear_user_space` limpia las hojas `SHARED` sin liberar la página. `exec`
  destruye el root viejo y suelta sus pins tras activar el nuevo.
- Las hojas `PROT_NONE` altas que no son `SHARED` se copian y liberan como
  datos del proceso; las supervisoras de la ventana baja nunca se tocan.

Límites: 65536 VMAs por proceso (`MAX_VMAS`), sin COW; los mapeos privados de
fichero son bajo demanda con ventana secuencial y los RO/RX de inodos
`cache_sharable` comparten página; compartir páginas RO privadas sobre ext4
escribible queda pendiente porque la invalidación actual no puede retirar
páginas pinneadas ni mantener coherencia con `write(2)` sin un ledger de pins
por VMA y un COW real;
la tabla `VmaTable` crece bajo demanda con `try_reserve` (un proceso típico paga
solo unos pocos KiB en vez de la tabla completa) y `reset_slot`/`reset` devuelve
la asignación al heap al reapear o en `execve`. El writeback de `MAP_SHARED`
escribible existe solo para inodos `shared_writable` (tmpfs) y se ejecuta al
desmapear, al reapear o en `msync`, sin páginas sucias por página ni coherencia
fuerte con `write(2)`/`truncate(2)` concurrentes. La pila dinámica de la región
alta llega con `PT_INTERP`/ld.so. Los tests usan `MAX_VMAS` en vez de un literal;
la tabla fusiona VMAs adyacentes compatibles en `insert` y tras
`mprotect`/`munmap`, de modo que rustc (miles de `mmap` pequeños) y Mesa
llvmpipe (`libLLVM`, `libgallium` y su clausura) caben con holgura en el tope de
65536 entradas.

## Loader dinámico y static PIE

`dynamic` (dividido en `repos/services/src/dynamic/mod.rs` y `repos/services/src/dynamic/stack.rs`) extiende
el loader con `PT_INTERP` y soporta static PIE (`ET_DYN` sin `PT_INTERP`). El
ejecutable principal puede ser `ET_EXEC` (bias 0), `ET_DYN` dinámico o `ET_DYN`
static PIE. Un `ET_DYN` intenta primero el sesgo bajo
`USER_BASE - align_down(min_vaddr)`; si el rango no cabe bajo
`USER_LOW_DYN_LIMIT` (~8 MiB), usa `USER_HIGH_MAIN_BASE - align_down(min_vaddr)`, exige
que todos los `PT_LOAD` queden en
`USER_HIGH_MAIN_BASE..USER_HIGH_MAIN_LIMIT` y marca `MainPlan.high`. Es la vía
del binario `xpm` 0.1.1 de 8.5 MiB y de `/usr/bin/ldconfig` (static PIE de
~1.2 MiB que queda en la ventana baja); un `ET_DYN` pequeño mantiene el camino
bajo. Los `PT_LOAD` se mapean con permisos finales W^X y el BSS se zeroa. Un
main alto conserva `brk = USER_BASE` para que `malloc`/`brk` sigan creciendo en
la ventana baja. Un `ET_EXEC` fijo con `PT_INTERP` (por ejemplo `cc1`) se mapea en la ventana baja de 1 GiB y usa la pila dinámica alta. El intérprete se resuelve por VFS
(`/lib64/ld-linux-x86-64.so.2`), debe ser `ET_DYN` sin `PT_INTERP` propio y se
mapea en `USER_HIGH_BASE..USER_HIGH_INTERP_LIMIT` (8 MiB), por debajo del main
y del área de mmap. La entrada es `interp_bias + e_entry`; un static PIE no
tiene intérprete y entra por `bias + e_entry` de la imagen principal.

El stack dinámico (también para static PIE) ocupa 8 MiB en
`USER_HIGH_STACK_BOTTOM..TOP`, con guard page bajo `USER_HIGH_MMAP_TOP`. El
auxv incluye `AT_PHDR`, `AT_PHENT`, `AT_PHNUM`, `AT_PAGESZ`, `AT_BASE`,
`AT_FLAGS`, `AT_ENTRY`, credenciales, `AT_HWCAP` conservador
(FPU/TSC/CMOV/FXSR/SSE/SSE2), `AT_SECURE=0`, `AT_RANDOM` (16 bytes de
virtio-rng con fallback), `AT_EXECFN`, `AT_CLKTCK=100` y `AT_NULL`. En
dinámicos `AT_BASE` es el bias del intérprete; en static PIE es 0 porque no hay
intérprete, mientras `AT_PHDR`/`AT_ENTRY` describen la imagen principal ya
sesgada (`plan.phdr`, `bias + e_entry`) para que el arranque static-PIE de
glibc se auto-relocalice con su `PT_DYNAMIC`/RELR. Las VMAs de los `PT_LOAD`
del main alto, el intérprete opcional y la pila se registran para que `ld.so` o
glibc static-PIE puedan aplicar RELRO con `mprotect`; el main bajo conserva el
break y su `mprotect` sigue siendo no-op como en el resto de mapeos bajos.

Syscalls añadidas para glibc/ld.so: `pread64`, `madvise`, `readlink`/
`readlinkat`, `getrlimit`/`prlimit64`, `sched_getaffinity`, `select`/`pselect6`.
`rseq` valida registro/desregistro y devuelve `EOPNOTSUPP` al registrar (glibc
lo trata como no disponible), sin el log genérico de `ENOSYS`.

Los mapeos anónimos y los privados de fichero (no fijados a página caché) se
materializan bajo demanda en el fallo de página: cero para anónimos y copia
privada de la página de caché para ficheros. `madvise(MADV_DONTNEED)` y
`MADV_FREE` liberan las páginas privadas presentes sin borrar la VMA, y
`mincore` informa de la residencia por página. La validación de buffers de
syscall (y los caminos de finalización con `PROCESSES` tomado) materializa las
páginas perezosas antes de copiar; los mapeos compartidos/fijados siguen
materializándose al crear la VMA.

`execve` (`repos/services/src/exec/mod.rs`) es neutral: la imagen la parsea y
valida el hook `ImageFormat` instalado por `abi-linux` (ELF64 en
`repos/abi-linux/src/dispatch/process/exec/linux_elf.rs`, que clasifica
`ET_DYN` sin `PT_INTERP` como static PIE); services la planifica con
`dynamic::plan_main_image(&ImageInfo)`/`dynamic::load` y `ET_EXEC` sin
intérprete conserva `user::load_elf` y su pila baja de 16 KiB. No hay wrapper
`plan_main(&Elf64Header, ...)`/`image_info_from_elf` en producción. En `dynamic`,
los segmentos deben quedar dentro de la ventana elegida (baja o main alta) y no
solapar la pila: `load_image` agrupa páginas por dirección final, copia el
contenido desde `p_offset + (vaddr - p_vaddr)` (soporta `p_vaddr - p_offset`
distinto de cero, como el último `PT_LOAD` de `ldconfig`), zeroa el BSS, une
permisos por página y aplica la política W^X (strict para kernel; el hook VMA
de services decide W+X de usuario) antes de mapear con `user::map_page`, una
versión out-of-line de `PageTableBuilder::map` que recorre las tablas con
`PageTableMemory`/`FrameSource` y zeroa las tablas nuevas entrada a entrada.
`user::load_elf` mantiene su `UserSink` para los `ET_EXEC` fijos. La pila de
kernel por proceso es de 128 KiB y varios `PageTable::new()` de 4 KiB alineados
en el mismo frame la desbordaban.

## Límites de memoria

- `munmap`/`mprotect` son reales en la región alta; `brk` al decrecer también
  desmapea y libera frames de las páginas completamente por encima del break.
  Sin COW; los mapeos privados usan page faults de demanda con ventana secuencial; el writeback de `MAP_SHARED`
  escribible se limita a tmpfs (`shared_writable`) y se hace al desmapear/`exit`
  o en `msync`.
- `execve` carga ELF `ET_EXEC` estáticos, dinámicos con `PT_INTERP` y static
  PIE (`ET_DYN` sin `PT_INTERP`, con bias y auxv `AT_BASE=0`); un `ET_DYN` que
  no cabe en la ventana PIE de ~8 MiB usa la ventana alta de main de 256 MiB (`xpm`, `Hyprland`, `xwww`), el
  intérprete dispone de 8 MiB y no hay COW. En la ventana baja `mprotect` sigue
  siendo no-op, así que el RELRO de un main o static PIE bajo no se aplica; sí
  se aplica en la ventana alta con las VMAs registradas.
- `argv`/`envp` se copian a `Vec<String>` en heap con límites de 128 `argv` y
  256 `envp` (4096 B por cadena) y luego al stack inicial (16 KiB estático u
  8 MiB dinámico); la shell pasa `NULL`, pero systemd/udev pueden pasar
  entornos grandes sin desbordar la pila del kernel y un frame que no cabe
  devuelve `E2BIG`.
- La página de page cache se comparte con inodos inmutables (`cache_sharable`)
  en mapeos RO/RX y con tmpfs (`shared_writable`) en mapeos `MAP_SHARED` RO/RW;
  los `MAP_PRIVATE` de tmpfs y los mapeos de overlay, devtmpfs y procfs usan
  copia privada.
- El page cache se usa en mappings file-backed y en las lecturas normales de
  ficheros regulares con `cache_id` menores de 128 KiB (`fd_read`/`fd_pread`);
  las lecturas de `>= LARGE_READ_BYPASS` (128 KiB) van directas a
  `Inode::read` sin poblar el page cache; las páginas pinned por un mapping vivo
  no se invalidan, así que `write(2)`/`truncate(2)` concurrentes sobre tmpfs o
  ext4 comparten la limitación de coherencia ya descrita. Los inodos sin
  `cache_id` o que no son ficheros regulares siguen yendo directos al inodo.
