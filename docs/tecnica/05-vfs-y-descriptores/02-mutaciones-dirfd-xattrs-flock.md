# Mutaciones, dirfd, xattrs y flock

[← Índice](../05-vfs-y-descriptores.md) · [Anterior: VFS, montajes y nodos](01-vfs-montajes-y-nodos.md) · [Siguiente: eventfd, timerfd y orden de locks →](03-eventfd-timerfd-locks.md)

## Mutaciones, enlaces y metadatos

`Metadata` (`repos/services/src/vfs/state.rs`) contiene `{ dev, rdev, ino, mode,
size, uid, gid, nlink, atime, mtime, ctime }`; `dev`/`rdev` usan el
empaquetado neutral `kernel_fs::vfs::device_number` y el perfil Linux los
traduce a `st_dev`/`st_rdev` en `abi-linux/src/dispatch/fs/meta.rs`.
`metadata_for(inode)` consulta los getters del trait
`kernel_fs::vfs::Inode`; tmpfs los guarda en su `FileMeta` y overlay los delega
en upper o lower, mientras que cpio, ext4, devfs y procfs conservan los
defaults (`0/0/1/cero`).

El VFS expone las mutaciones locales que consume `xpm`:

| Función | Comportamiento |
|---|---|
| `mkdir(path, mode)` | resuelve el padre y crea el directorio; `/` devuelve `-EEXIST` para que `mkdir -p /` funcione; `mode` se recorta a `0o7777`; el `umask` lo aplica el adaptador Linux (`abi-linux/src/dispatch/fs/mod.rs`) antes de llamar al VFS |
| `mknod(path, mode, dev)` | resuelve el padre y delega en `Inode::mknod`; tmpfs acepta `S_IFREG` (fichero vacío) y `S_IFIFO` y devuelve `-EOPNOTSUPP` para `S_IFCHR`/`S_IFBLK`/`S_IFSOCK`; overlay hereda `NotSupported` (`-ENOSYS`) y ext4 corta antes con `-EROFS`; el guard `RDONLY` se aplica en `mutable_parent` |
| `rmdir(path)` / `unlink(path)` | delegan en `Vfs::rmdir`/`Vfs::unlink`; no pasan por el guard `RDONLY` del VFS y dependen del driver |
| `symlink(target, link)` | crea un symlink en tmpfs; overlay lo crea en upper (y retira el whiteout) con copy-up del directorio padre; el target se copia tal cual (vacío, NUL o longitud > `MAX_PATH_LEN` -> `-EINVAL`) |
| `link(old, new)` | crea un hard link al inodo de `old`; directorios `-EPERM`; tmpfs incrementa `nlink` y revierte la entrada si falla; overlay materializa el target lower con copy-up y los alias lower que nunca se copiaron no se unifican; el VFS compara `filesystem_id` y devuelve `-EXDEV` fuera del montaje; 9p usa `Tlink` |
| `rename(old, new)` | el VFS resuelve ambos padres y delega en `Inode::rename`; el default compone `take_child`/`put_child` (mismo path o dos enlaces al mismo inodo son no-op, el destino no directorio se `unlink`a y el directorio vacío se `rmdir`a, con restauración del origen si falla la inserción); overlay devuelve `-EXDEV` para directorios; 9p usa un único `Trenameat` y `EXDEV` por `filesystem_id`; sin ciclos ni validación completa de tipos |
| `readlink(path)` | exige un inodo `S_IFLNK`, lee su payload y lo acota a `MAX_PATH_LEN`; no sigue el enlace |
| `chmod(path, mode)` | fija los permisos conservando los bits de tipo |
| `chown(path, uid, gid)` | fija uid/gid; el llamador ya resolvió `-1` como “sin cambio” |
| `set_times(path, atime, mtime)` | fija los tiempos indicados; `None` deja el campo intacto |

`target_for_mutation`/`mutable_parent` comprueban `MountFlags::RDONLY` antes de
llegar al driver en `mkdir`, `mknod`, `symlink`, `link`, `rename`, `chmod`,
`chown` y `set_times`, y devuelven `-EROFS`. `unlink`/`rmdir` quedan fuera de
ese guard. `fchmod`/`fchown` operan sobre el inodo de un fd y tampoco pasan por
el guard. Overlay implementa `symlink`, `hard_link`, `take_child`/`put_child`
(rename de ficheros) y `set_mode`/`set_owner`/`set_times` con copy-up de datos,
metadatos y xattrs; el rename de directorios devuelve `-EXDEV`. Ext4 hereda el
default `NotSupported` y, al estar montado `RDONLY`, las rutas de mutación se
cortan antes con `-EROFS`. 9p implementa `create`, `mkdir`, `mknod` (solo
`S_IFREG`/`S_IFIFO`), `unlink`, `rmdir`, `symlink`, `hard_link`, `rename`,
`write`, `truncate`, `set_mode`, `set_owner` y `set_times`; sus xattrs siguen en
`NotSupported` y cada operación usa un fid temporal. `open_file` acepta `O_CREAT`
cuando el walk devuelve `ENOENT` y crea el inodo en el filesystem (tmpfs y 9p);
`rename` ya no compone el VFS: llama a `Inode::rename` para que el driver use una
transacción nativa (`Trenameat` en 9p).

tmpfs inicializa `atime`/`mtime`/`ctime` con el reloj de pared de `kernel-core`
(`realtime_epoch` + `monotonic_nanos`) al crear cada nodo y actualiza
`mtime`/`ctime` en `write`/`truncate`, `ctime` en `set_mode`/`set_owner`/
`add_link`/`drop_link`, y `mtime`/`ctime` del padre en altas, bajas y rename;
`set_times` guarda los `Some` y actualiza `ctime` con la hora actual si se pasó
alguno. La forma de ruta con `times == NULL`/`UTIME_NOW` sigue dejando
`{0,0}` porque el VFS convierte `UTIME_NOW` en `{0,0}` antes de llamar al
driver (9p también fija la época); queda como deuda del glue de syscalls. La
forma `futimens` (`utimensat(fd, NULL, times, 0)`) aplica los tiempos explícitos
al inodo del descriptor sin pasar por el path walk. Overlay copia al upper el
modo, owner y `atime`/`mtime` del lower y conserva el campo omitido por
`UTIME_OMIT`; `ctime` es el que genera la operación en upper. El copy-up también copia los xattrs del lower y, si esa
copia falla, retira la entrada superior para no dejar metadatos a medias. El
path walk sí resuelve symlinks (`MAX_SYMLINKS = 40`): `open`/`stat` siguen el
enlace final y `lstat`/`readlink`/`O_NOFOLLOW` no. Los locks POSIX de `fcntl`
(`F_SETLK`/`F_SETLKW`/`F_GETLK`) validan fd y `struct flock` pero aún no
mantienen conflictos (`F_GETLK` responde `F_UNLCK`); `mknod`/FIFOs, `flock` y
los xattrs se describen a continuación.

## dirfd real

`fd_open` envuelve cada fichero VFS en un `FileObject` con la ruta absoluta
normalizada que se usó para abrirlo. `fd_dir_path(slot, fd)` devuelve esa ruta
si el descriptor es un fichero y su inodo es un directorio; un fd cerrado da
`-EBADF`, un objeto que no es fichero o no es directorio `-ENOTDIR` y un
`FileObject` interno sin ruta se traduce a `-EINVAL`.

`syscall/fs/mod.rs` centraliza la resolución en `resolve_dirfd`:

1. una ruta vacía es `-ENOENT` (los llamadores de `AT_EMPTY_PATH` la tratan
   antes);
2. una ruta absoluta se normaliza y no inspecciona el descriptor, igual que
   Linux, aunque el `dirfd` sea inválido;
3. `AT_FDCWD` resuelve contra el cwd del proceso;
4. un `dirfd` real se convierte a `u64`, se resuelve con `fd_dir_path` y se une
   a la ruta relativa con `kernel_fs::path::resolve_at`.

`decode_dirfd` sign-extiende el argumento de 32 bits antes de compararlo, porque
glibc pasa `AT_FDCWD` con la mitad alta a cero. `openat`, `newfstatat`, `statx`,
`faccessat`, `unlinkat`, `readlinkat`, `mkdirat`, `symlinkat`, `linkat`,
`renameat`, `fchmodat`, `fchownat` y `utimensat` de ruta usan esta resolución. La ruta
se guarda al abrir: si el directorio se renombra o se mueve el montaje después,
la resolución relativa puede quedar obsoleta. `openat2` acepta `open_how` v0
con la máscara `RESOLVE_*` 0x3f (rechaza bits desconocidos y
`RESOLVE_BENEATH|RESOLVE_IN_ROOT` juntos) y la delega a `openat`/path walker con
contención best-effort; `faccessat2`/`fchmodat2` existen y no hay resolución
por dentry.

Los paths mágicos `/proc/{self,<pid>}/ns/{mnt,uts}` se resuelven antes del path
walk en `stat_path`/`lstat_path`, `readlink` y `access_path_mode` (también
`access`/`faccessat`/`faccessat2`): la metadata es de symlink con ino del
namespace, `readlink` devuelve `mnt:[id]`/`uts:[id]` y `fd_open` crea un
`FdObject::Namespace(NamespaceFd)` para `setns`; `/proc/<pid>/ns` lista `mnt` y
`uts`.

## xattrs

`kernel_fs::vfs::Inode` expone `get_xattr`, `set_xattr`, `list_xattrs` y
`remove_xattr`; el default de las cuatro es `EOPNOTSUPP`. tmpfs las implementa
con un `BTreeMap<String, Arc<[u8]>>` por inodo, separado de `NodeData` para que
`write`/`truncate`/`chmod` no toquen los atributos y para que los hard links
compartan el mismo `Arc<TmpInode>`. Overlay las delega en el backing efectivo:
`get`/`list` leen el upper si ya está materializado y, si no, el lower;
`set`/`remove` fuerzan copy-up. El copy-up de ficheros y symlinks copia todos
sus xattrs lower y aborta si el backing no los soporta; la cadena de
directorios sube con `ensure_upper` (modo, owner y tiempos) sin copiar los
xattrs del directorio lower.

Reglas de tmpfs:

| Regla | Comportamiento |
|---|---|
| Namespace | solo `user.*`; `trusted.*`, `security.*`, `system.*` y prefijos desconocidos `-EOPNOTSUPP` |
| Nombre | vacío o con NUL `-EINVAL`; más de 255 bytes (`NAME_MAX`) `-ERANGE` |
| Valor | máximo 64 KiB (`SIZE_MAX`); por encima `-E2BIG` |
| Presupuesto | la suma de valores del inodo, sin contar el reemplazado, no puede pasar de 64 KiB; si no cabe `-ENOSPC` |
| Flags | solo `XATTR_CREATE` y `XATTR_REPLACE`; ambos o bits desconocidos `-EINVAL`; crear existente `-EEXIST`; reemplazar ausente `-ENODATA` |
| Ausencia | `get`/`remove` de un atributo inexistente `-ENODATA` |

Las syscalls 188-199 están completas. `setxattr`/`lsetxattr`/`fsetxattr`,
`getxattr`/`lgetxattr`/`fgetxattr`, `listxattr`/`llistxattr`/`flistxattr` y
`removexattr`/`lremovexattr`/`fremovexattr` comparten la validación de nombre y
tamaño; las variantes `l*` equivalen a las de ruta porque el path walk no sigue
el symlink final, y las `f*` usan `fd_inode`. `size == 0` devuelve la longitud
necesaria, un buffer corto `-ERANGE`, una lista por encima de 64 KiB `-E2BIG` y
un puntero inválido `-EFAULT`. `set*`/`remove*` de ruta pasan por
`target_for_mutation`, así que un montaje `RDONLY` devuelve `-EROFS`; `get*` y
`list*` funcionan en solo lectura. Un overlay sobre un backing sin xattrs
(ext4, cpio, devfs, procfs o sysfs) hereda `-EOPNOTSUPP`; devfs, procfs y sysfs
no las implementan.

## flock

`fd/flock.rs` mantiene una tabla global `SpinLock<Vec<Entry>>` con
`{ key: CacheId, owner: u64, exclusive: bool }`. La clave es estable por inodo:
`key_for_inode` usa el `cache_id` `(fs_id, ino)` cuando el inodo lo expone
(tmpfs, ext4, cpio), `filesystem_id() + ino` si el driver sólo publica la
identidad de filesystem (9P), y para los pseudofilesystems sin ninguna de las
dos (devtmpfs, procfs, sysfs, devpts, cgroup2, overlay) reserva un dominio
sintético `(MOUNT_KEY_FLAG | mount_id, ino)` obtenido del montaje que cubre la
ruta. Los dominios sintéticos llevan el bit alto y no colisionan con los
`fs_id` reales ni entre filesystems distintos con números de inodo repetidos
(por ejemplo `/dev/console` y `/dev/pts/ptmx`). El owner es un token del
open-file-description: vive en `FileObject`, en `CharObject` o en los extremos
de un FIFO con nombre (`PipeReadEnd`/`PipeWriteEnd`/`PipeDualEnd`); `dup` y
`fork` comparten el objeto del descriptor, así que comparten owner y lock,
mientras que dos `open` separados compiten. El `Drop` de `FileObject` o de
`FdObject` llama a `release_owner` al cerrar el último duplicado.

`flock(73)` acepta `LOCK_SH`, `LOCK_EX`, `LOCK_UN` y el bit `LOCK_NB`; una
combinación sin operación o con bits desconocidos devuelve `-EINVAL`. La tabla
solo implementa el intento: si hay conflicto con otro owner y el lock solicitado
es exclusivo o el existente ya era exclusivo, devuelve `WouldBlock`; sin
`LOCK_NB` la syscall bloquea con `Pending::Flock` y el hook de planificación
reintenta al despertar, con `-EINTR` si hay una señal entregable. Un mismo owner
puede convertir `SH` a `EX` o al revés si no hay otros tenedores. `LOCK_UN`
libera la entrada y despierta a los waiters.

Están soportados los ficheros regulares y demás inodos con identidad
(tmpfs/ext4/cpio/9P), los nodos de carácter devtmpfs como `/dev/console`
abiertos como `FdObject::File` o `FdObject::CharDevice`, y las FIFOs con nombre;
`/dev/console` y el resto de nodos de devtmpfs funcionan aunque no tengan
`cache_id`. Los descriptores sin inodo asociado (pipes anónimos, sockets,
eventfd, epoll, PTY, signalfd, timerfd, inotify, contextos de montaje) devuelven
`-EINVAL`. `fcntl` acepta y valida `F_GETLK`/`F_SETLK`/`F_SETLKW` como no-op
sin tabla de conflictos; no hay leases ni `flock` por proceso: el owner es el
open-file-description, no el PID.
