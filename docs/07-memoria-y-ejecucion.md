# 07 — Memoria y ejecución

El detalle canónico del loader, la pila SysV y la memoria de usuario está en
[tecnica/03-memoria-y-page-cache.md](tecnica/03-memoria-y-page-cache.md); el de
`execve` y el stack inicial, en
[tecnica/02-procesos-scheduler-senales.md](tecnica/02-procesos-scheduler-senales.md).

## execve y stack SysV

El initramfs contiene `init` (shell) en la raíz, el directorio `bin`,
`bin/echo` (el binario de `echo`) y, cuando el fixture busybox está presente,
`bin/busybox` más los symlinks de applets (`bin/ls`, `bin/sh`, ...). `execve(59)`
copia `path` (hasta 4096 bytes) y los arrays `argv` (hasta 128 entradas) y
`envp` (hasta 256 entradas) del usuario, con cadenas de hasta 4096 bytes, a
`Vec<String>` en heap con reserva fallible (`-E2BIG` al exceder un límite,
`-ENOMEM` si falla la reserva, `-EFAULT`/`-EINVAL` en punteros/UTF-8); después
normaliza la ruta quitando el `/` inicial y resuelve la entrada en el archivo
cpio. Si la entrada es un symlink, su payload se decodifica como UTF-8 y se
construye el siguiente nombre: un target absoluto se normaliza tal cual y uno
relativo se une al directorio del link; en ambos casos
`kernel_fs::path::normalize` trabaja sobre una ruta con `/` inicial, de modo que
`..` se acota en la raíz del initramfs y nunca escapa de ella. El bucle sigue
como máximo 8 links (`-ELOOP` al noveno). Una entrada inexistente devuelve
`-ENOENT`, un directorio `-EACCES`, otra entrada no regular `-ENOEXEC`, un
payload de symlink no UTF-8 `-EINVAL` y un `argv`/`envp` que no cabe en la pila
(16 KiB estática o 8 MiB dinámica) `-E2BIG`.

Flujo de una ejecución con éxito:

1. Se lee el root actual con `process::current_root()` y se clona con
   `init::clone_address_space` (hojas USER a frames nuevos, kernel compartido).
2. `clear_user_window` borra la ventana del clon.
3. `PageTableBuilder::with_root` reutiliza el root clonado. Un `ET_EXEC` sin
   intérprete usa `user::load_elf` (valida el ELF, carga los segmentos con W^X,
   mapea cuatro páginas de pila baja y escribe el stack inicial). Un `ET_DYN`
   (dinámico con `PT_INTERP` o static PIE sin él) usa `dynamic::plan_main` y
   `dynamic::load`: aplica bias, mapea W^X, carga el intérprete opcional, monta
   el stack alto de 8 MiB con auxv completo y para un static PIE entra por
   `bias + e_entry` con `AT_BASE = 0` para que glibc se auto-relocalice.
4. Solo si todo lo anterior funciona: `process::set_current_root(new_root)`,
   `cpu::switch_address_space(new_root)` (flush de TLB),
   `process::set_current_fs_base(0)` (la imagen nueva arranca sin TLS) y
   `reset_frame_for_exec(frame, entry, rsp)` dejan `rip = entry`,
   `rsp = stack`, `cs = 0x23`, `ss = 0x1b`, `rflags = 0x202` y `rax = 0`.
5. El dispatcher devuelve 0 e `iretq` entra en la nueva imagen. Cualquier
   fallo anterior deja el root viejo intacto y devuelve `-errno`.

El stack inicial x86_64 que construye `load_elf` (16 KiB en
`USER_LIMIT - 16 KiB..USER_LIMIT`, RW|USER) es:

```text
rsp + 0                    argc (u64)
rsp + 8                    argv[0] ... argv[argc-1], NULL
                           envp[0] ... envp[n-1], NULL
                           auxv: AT_NULL (0), 0
                           padding
                           cadenas argv/envp (NUL-terminadas)
```

`rsp` queda alineado a 16 bytes y todos los punteros apuntan a la misma pila
de usuario, nunca a memoria del kernel. La shell invoca
`execve("/bin/echo", ["echo", "hello", "from", "exec"], NULL)` en el hijo y el
padre imprime el wait status.

## Memoria de usuario: brk, mmap y page cache compartida

Cada proceso conserva el `brk` bajo y usa la región alta para `mmap` e imágenes
dinámicas grandes:

```text
0x0040_0000  USER_BASE
             imagen ELF pequeña (ET_EXEC o ET_DYN) y brk -> crece hacia arriba
0x007F_C000  USER_STACK_BOTTOM / pila SysV
0x0080_0000  USER_LIMIT

0x0010_0000_0000  USER_HIGH_BASE (región de 1 GiB; intérprete de 8 MiB)
0x0010_0080_0000  USER_HIGH_INTERP_LIMIT
0x0010_0100_0000  USER_HIGH_MAIN_BASE (main ET_DYN grande, ventana de 16 MiB)
0x0010_0200_0000  USER_HIGH_MAIN_LIMIT / USER_HIGH_MMAP_FLOOR
                  mmap anónimo/file-backed -> crece hacia abajo desde MMAP_TOP
0x0010_3F7F_F000  USER_HIGH_MMAP_TOP (guard page bajo la pila)
0x0010_3F80_0000  USER_HIGH_STACK_BOTTOM (pila dinámica de 8 MiB)
0x0010_4000_0000  USER_HIGH_LIMIT
```

Un `ET_DYN` que no cabe en la ventana baja se coloca con bias
`USER_HIGH_MAIN_BASE - align_down(min_vaddr)` y todos sus `PT_LOAD` deben quedar
en la ventana de main; es el caso del binario `xpm` 0.1.1 de 8.5 MiB. El main
alto conserva `brk = USER_BASE` para que `malloc`/`brk` sigan creciendo en la
ventana baja; un `ET_DYN` pequeño mantiene el camino bajo. Un static PIE
(`ET_DYN` sin `PT_INTERP`, como `/usr/bin/ldconfig`) usa la misma política de
bias/ventana, W^X y stack alto, pero sin intérprete: `AT_BASE = 0`,
`AT_PHDR`/`AT_ENTRY` describen la imagen principal y `execve` entra por
`bias + e_entry`. `MainPlan.high` transporta la decisión y `register_vmas`
registra los `PT_LOAD` del main alto, el intérprete opcional y la pila para que
`ld.so` o glibc static-PIE puedan aplicar RELRO con `mprotect` (el RELRO de un
main bajo no se aplica porque `mprotect` bajo sigue siendo no-op).

`brk(12)` mantiene el comportamiento Linux: `0` consulta, crecer mapea páginas
zeroed RW|USER|NX, decrecer desmapea y libera las páginas por encima del nuevo
break y una petición que no cabe
devuelve el break actual. `mmap(9)` admite anónimo privado y fichero en la
región alta, con `MAP_FIXED` y offset alineado; `munmap` y `mprotect` son reales
allí y los rangos bajos siguen siendo no-op. W^X se rechaza en `mmap` y
`mprotect`. La colocación top-down y la inserción de la VMA ocurren bajo el
mismo lock de la tabla (`with_table`), así que dos `mmap` concurrentes no
reservan el mismo hueco; la materialización posterior queda fuera del lock y
revierte la VMA si falla.

Para ficheros, `CpioFs` y ext4 read-only declaran `Inode::cache_sharable`:
los mapeos RO/RX comparten la página física del page cache y la fijan con un pin
por PTE. tmpfs declara `Inode::shared_writable = true` (con `cache_sharable =
false`): sus mapeos `MAP_SHARED` RO/RW comparten las páginas pinneadas y el
kernel escribe de vuelta al inodo al desmapear, al reapear y en `msync`,
recortando al tamaño actual. Los inodos sin `shared_writable` rechazan
`MAP_SHARED|PROT_WRITE` con `-EINVAL`; los `MAP_PRIVATE` de tmpfs, overlay,
devtmpfs y procfs usan copia privada del page cache. `fork` duplica el pin de
cada hoja `SHARED`; un `mprotect` a RW sobre un mapeo privado pinned copia la
página a un frame privado y suelta el pin, mientras que sobre un `MAP_SHARED`
de tmpfs conserva el pin y el PTE `SHARED`. No hay COW ni demand paging.

La page cache (`src/page_cache.rs`) indexa `PageBuf` de 4 KiB alineados por
`(fs_id, ino, página)`, con capacidad por defecto de 4096 páginas (16 MiB,
`DEFAULT_CAPACITY`) y LRU O(log n) mediante un `BTreeSet` de entradas sin pin
ordenadas por uso; solo desaloja entradas sin pin. `read_page` sirve tanto las
copias privadas de mappings como las lecturas normales de ficheros regulares
con `cache_id` menores de 128 KiB (`fd_read`/`fd_pread` en `fd/ops.rs`,
respetando EOF y el cursor); las lecturas de al menos `LARGE_READ_BYPASS`
(128 KiB) leen directamente del inodo sin insertar en el page cache.
`pin_page` rellena y fija, `pin_existing` fija una página ya residente (fork),
`unpin`/`unpin_range` sueltan referencias; la invalidación por `notify_modified`
en `write`/`truncate` también respeta los pins. `read_page` no retiene el inodo
en el registro de `CacheId -> InodeRef`, que `mmap` registra explícitamente con
`register_inode`. `/proc/meminfo` expone `PageCachePages`, `PageCachePinned` y
`PageCacheRefs` además de `Cached`.

Límites: sin COW, sin páginas sucias por página y sin coherencia fuerte de
`write(2)`/`truncate(2)` concurrentes con páginas pinneadas; el writeback de
`MAP_SHARED` escribible existe para tmpfs vía `shared_writable` y se hace al
desmapear/`exit` o en `msync`. La ventana baja es de 4 MiB, la región alta de
1 GiB, el intérprete tiene
8 MiB, el main alto 16 MiB y `mmap` crece desde `USER_HIGH_MMAP_FLOOR` hasta
`USER_HIGH_MMAP_TOP` (~984 MiB menos una guard page), con una guard page bajo la
pila dinámica. La tabla de VMAs es de 1024 entradas (`MAX_VMAS`): los tests usan
esa constante y el tamaño cubre los mappings de Mesa llvmpipe (`libLLVM`,
`libgallium` y su clausura). El crecimiento de `brk` sigue limitado a la ventana baja.
