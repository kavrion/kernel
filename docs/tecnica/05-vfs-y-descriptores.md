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

## Estado del VFS

El módulo `vfs` mantiene el registro de mounts y delega los descriptores en
`fd`:

```text
VFS: SpinLock<Vfs>                        registro de mounts (kernel-fs)
FD_TABLES: SpinLock<[Option<Box<FdTable>>; 256]>  una tabla de 512 fds en heap por slot
FdTable { slots: [Option<FdSlot>; 512] }
FdSlot { object: Arc<SpinLock<FdObject>>, cloexec: bool }
FdObject = Console { read, write } | File(FileObject) | CharDevice(CharObject)
         | PipeRead(Arc<PipeReadEnd>) | PipeWrite(Arc<PipeWriteEnd>)
         | PipeDual(Arc<PipeDualEnd>)
         | PtyMaster(PtyEnd) | PtySlave(PtyEnd) | Epoll(Arc<EpollState>)
         | Eventfd(Arc<Eventfd>) | Timerfd(Arc<Timerfd>) | Socket(Arc<NetSocket>)
         | FsContext(FsContext) | Mount(MountFd)
FileObject { file: Box<dyn File>, path: Option<String>, flock_owner: Option<u64>,
             flock_key: Option<CacheId>, mountinfo_seen: u64 }
```

La implementación vive en `fd/`: `table.rs` (objetos, tabla y helpers),
`ops.rs` (init/copy/close/open/read/write/lseek/getdents/stat/dup/cloexec,
`fd_dir_path`, `fd_flock_target`), `mount.rs` (`FsContext`/`MountFd` y la API
nueva de montaje), `pipe.rs` (buffer y extremos), `fifo.rs`
(registro de FIFOs con nombre), `poll.rs` (readiness), `epoll.rs` (intereses y
recogida), `eventfd.rs` (contador y wake), `timerfd.rs` (expiraciones
monótonas), `flock.rs` (tabla global de advisory locks) y `tests.rs` (host).
`mod.rs` solo declara, re-exporta y documenta el orden de locks. Las syscalls
de xattrs y `flock` viven en `syscall/xattr.rs` y `syscall/flock.rs`; la
resolución `*at` en `syscall/fs/mod.rs`.

`vfs::init()` es idempotente (`kernel_core::sync::Once`): monta un `Tmpfs` en
`/`, crea `/etc`, `/tmp`, `/bin`, `/overlay`, `/persist` y `/host`, monta el
devtmpfs estático en `/dev`, deja `/proc` y `/mnt` como targets para los
montajes bajo demanda y monta la demo overlay de `/overlay` (lower tmpfs con
`hello.txt` y `dir/a`, upper/work tmpfs) con `OverlayFs::new`; el resultado se
registra como
`kernel: overlay ok` o `kernel: overlay error`. Antes del primer montaje
instala los callbacks de consola de devtmpfs (`write` hacia
`EARLY_CONSOLE`, `read` hacia `syscall::console_read`, que envuelve
`serial_read`); si la instalación falla se registra
`kernel: devfs console error` y el arranque continúa. En `kernel_main` se llama
antes de activar las page tables de usuario y de entrar en ring 3; si falla
solo se registra `kernel: vfs error` y el arranque continúa.

| Ruta | Tipo | Modo | Contenido |
|---|---|---|---|
| `/` | directorio | 0o755 | raíz del tmpfs |
| `/hello.txt` | fichero | 0o644 | `hello from tmpfs\n` |
| `/motd` | fichero | 0o644 | `welcome to kavrion\n` |
| `/etc`, `/tmp` | directorio | 0o755 | vacíos |
| `/bin` | directorio | 0o755 | metadatos ejecutables vacíos de busybox y sus applets; el ELF real se carga del initramfs |
| `/usr`, `/lib`, `/lib64` | cpio | 0o755 | initramfs read-only (`CpioFs`); incluye la closure dinámica mínima si `cache/rootfs` está disponible |
| `/dev` | devtmpfs | 0o755 | nodos fijos `null`, `zero`, `full`, `random`, `urandom`, `console`, `tty`, `tty0`, `tty1`, `ttyS0`, `ptmx`, `pts/`, `shm`, nodos de bloque del registro global (`vda`, `vda1`, ...) y nodos de carácter dinámicos (`dri/card0`) |
| `/proc` | directorio | 0o555 | target de montaje; el `ProcFs` se adjunta con `mount` |
| `/mnt` | directorio | 0o555 | target del ext4 read-only sobre virtio-blk (`vfs::mount_ext4`/`mount_ext4_disk`) |
| `/host` | directorio | 0o755 | target del share 9P2000.L read-write (`vfs::mount_9p` con `MountFlags::empty`), montado al arrancar si hay virtio-9p |
| `/persist` | overlay | 0o755 | overlay persistente sobre `/host/root/{lower,upper,work}`, montado por `vfs::mount_persistent_overlay` cuando `/host` es 9p RW |
| `/overlay` | overlay | 0o755 | demo read/write (`lower` + `upper` + `work` tmpfs) con `hello.txt` y `dir/a` en lower |

`/dev` es primero un directorio tmpfs que sirve de target; el devtmpfs lo
oculta al montarse justo después del root. Los nodos de carácter son estáticos:
`null` lee EOF y descarta escrituras, `zero` rellena con ceros, `full` devuelve
`ENOSPC` al escribir, `random`/`urandom` usan xorshift64* (no criptográfico) y
`console`/`tty` delegan en los callbacks; `tty0` (`4:0`), `tty1` (`4:1`) y
`ttyS0` (`4:64`) son alias de consola con los mismos callbacks y estado de
termios, para que `getty@tty1` y `serial-getty` abran su nodo. Los nodos son
`S_IFCHR | 0o666` (salvo consola y alias, `0o600`) y su tamaño es 0.

### Nodos de bloque en `/dev`

Los dispositivos de bloque no forman parte del árbol fijo de `DevFs`: viven en
un registro global independiente del montaje. Registrarlos antes o después de
montar `/dev` publica el mismo nodo, y `unregister_block_device` lo retira de
inmediato porque `lookup` y `readdir` consultan el registro vivo.

| API (`kernel_fs::devfs`) | Comportamiento |
|---|---|
| `register_block_device(name, device, size_bytes, read_only)` | crea `/dev/<name>`; nombre inválido `InvalidArgument`; duplicado o nombre de nodo fijo `AlreadyExists` |
| `unregister_block_device(name)` | retira el nodo; nombre ausente `NotFound` |
| `block_device(name)` | devuelve un `Arc<dyn BlockDevice>` propio para no hacer E/S bajo el candado del registro |
| `block_device_names()` | lista ordenada de nombres registrados |
| `reset_block_devices()` | vacía el registro y reinicia el contador de inodos (tests y limpieza) |

El nodo es `S_IFBLK | 0o660`, con inodo estable desde 256 y `size` tomado de
`size_bytes`. Un `read` de buffer vacío devuelve 0; en caso contrario exige
offset y longitud múltiplos de 512 y dentro del tamaño si es distinto de cero;
reenvía a `BlockDevice` mediante
`read_sectors` (admite dispositivos con bloque lógico mayor). `write` devuelve
`EROFS` si el registro es de solo lectura y `EOPNOTSUPP` si es escribible;
`truncate` devuelve `EROFS`. El nombre debe ser no vacío, de un solo
componente, sin NUL y de como mucho 255 bytes (`NAME_MAX`); no puede coincidir
con `null`, `zero`, `full`, `random`, `urandom`, `console`, `tty`, `ptmx` ni
`pts`. No hay eventos hotplug ni `uevent`: el registro cambia el árbol de forma
inmediata pero el kernel no notifica a userland. Tampoco hay números de
dispositivo reales (`st_dev`/`st_rdev` siguen en 0).

### Nodos de carácter dinámicos y `/dev/dri/card0`

Además de los nodos fijos, devtmpfs resuelve un registro global de carácter
(`kernel_fs::char`, reexportado por `kernel_fs::devfs`). El nombre es una ruta
relativa a `/dev` con hasta cuatro componentes; `register_char_device` crea los
directorios intermedios en el registro y `unregister_char_device` los retira
cuando desaparece el último hijo. Los nodos son `S_IFCHR | 0o600` (sólo root),
con inodo estable desde 512 y `size` 0. `lookup`/`readdir` consultan el registro
vivo, así que registrar antes o después del montaje publica el mismo nodo.

| API (`kernel_fs::devfs`) | Comportamiento |
|---|---|
| `register_char_device(name, major, minor, device)` | publica `/dev/<name>`; nombre inválido `InvalidArgument`; colisión con nodo fijo, bloque o carácter `AlreadyExists` |
| `unregister_char_device(name)` | retira el nodo y los directorios vacíos; ausente `NotFound` |
| `char_device(name)` | devuelve el `Arc<dyn CharDevice>` |
| `char_device_names()` | lista ordenada de nombres registrados |
| `reset_char_devices()` | vacía el registro y reinicia inodos (tests) |

El contrato `kernel_fs::char::CharDevice` es object-safe: `read(offset, buf)`,
`write(offset, data)`, `ioctl(request, arg)`, `poll(events)`,
`mmap(offset, length)`, `open()` e `is_tty()`. `ioctl` recibe el tercer
argumento crudo y la implementación del kernel lo valida con
`read_user`/`write_user`/`user_slice*` antes de tocar memoria. `open()` permite
crear estado por descriptor; si devuelve `None` se comparte el nodo registrado.
`Inode::char_device()` conecta el inodo de devtmpfs con `fd/ops/mod.rs`: al abrir un
nodo dinámico, el descriptor pasa a ser `FdObject::CharDevice(CharObject)` y
`read`, `write`, `ioctl`, `poll` y `mmap` se enrutan al driver con el objeto
por fichero. `fstat` conserva el inodo y el modo capturados al abrir.

El arranque llama a `kernel::drm::init()` tras montar el VFS. Registra
`dri/card0` (major 226, minor 0) y `dri/renderD128` (major 226, minor 128) con
un backend DRM de memoria o virtio-gpu; los nodos sólo existen después de esa
llamada y comparten el mismo backend. `renderD128` nunca es master (modeset,
master y auth devuelven `EACCES`; solo core/GEM/dumb/ADDFB están en su
allowlist). Varios fds y `dup`/`fork` comparten el backend. `kernel/src/drm`
divide la implementación en backend (`backend.rs` + `backend/*`: dumb buffers
en frames contiguos, handles GEM/FLINK/OPEN con refcounts, propiedades/blobs y
validación atómica), estado por descriptor (`file.rs` + `file/{handles,modeset}.rs`),
propiedades/blobs (`props.rs`), eventos vblank (`events.rs`) y dispatcher
(`ioctl.rs` + `ioctl/{gem,kms,props,atomic,user,wire}.rs`).

Ioctls soportados: VERSION, GET_CAP (`DRM_CAP_DUMB_BUFFER=1`,
`DRM_CAP_PRIME=IMPORT|EXPORT`, `DRM_CAP_TIMESTAMP_MONOTONIC=1`,
`DRM_CAP_CRTC_IN_VBLANK_EVENT=1`), GET_UNIQUE, SET_UNIQUE/DROP_UNIQUE (solo
limpiar con `unique_len = 0`; otro valor `EOPNOTSUPP`), GET_MAGIC, AUTH_MAGIC
(solo el master puede autenticar; `magic = 0` da `EINVAL` y un fd no-master da
`EACCES`, como espera `drmIsMaster()` de libdrm), SET_MASTER, DROP_MASTER, SET_CLIENT_CAP/GET_CLIENT_CAP (extensión Kavrion),
SET_CLIENT_NAME, GEM_CLOSE/GEM_FLINK/GEM_OPEN,
PRIME_HANDLE_TO_FD/PRIME_FD_TO_HANDLE (dma-buf real en la tabla de fds del
proceso, con `mmap`, refcounts y compartición entre fds y entre card0 y
renderD128), GETRESOURCES, GETCRTC/SETCRTC, GETENCODER, GETCONNECTOR,
GETFB/ADDFB/ADDFB2/GETFB2/RMFB/CLOSEFB (`ADDFB2` admite
`DRM_MODE_FB_MODIFIERS` con `modifier = LINEAR (0)` y handles PRIME de GBM),
CREATE_DUMB/MAP_DUMB/DESTROY_DUMB, PAGE_FLIP (con `PAGE_FLIP_EVENT`),
CRTC_GET_SEQUENCE, DIRTYFB,
GETPLANERESOURCES/GETPLANE/SETPLANE, GETPROPERTY/GETPROPBLOB/CREATEPROPBLOB/
DESTROYPROPBLOB/OBJ_GETPROPERTIES/OBJ_SETPROPERTY/SETPROPERTY, MODE_ATOMIC
(`TEST_ONLY`/`NONBLOCK`/`ALLOW_MODESET`/`PAGE_FLIP_EVENT`; `ASYNC` y flags
desconocidos `EINVAL`), LIST_LESSEES (lista vacía) y CREATE/GET/REVOKE_LEASE
(`EOPNOTSUPP`; Aquamarine cae a reabrir el nodo primario). El resto devuelve
`ENOTTY`. Un CRTC, un connector y un plano primario (id 2, ids históricos de
CRTC/connector/encoder = 1); formatos `XRGB8888` y `ARGB8888`.
`OBJ_GETPROPERTIES` con `DRM_MODE_OBJECT_ANY` resuelve el id entre CRTC,
connector, encoder y plano y fusiona sus propiedades si los ids legacy
coinciden; el CRTC publica además `GAMMA_LUT_SIZE`/`DEGAMMA_LUT_SIZE` a 0.
`read`/`poll` del fd DRM entregan `drm_event_vblank` de 32 bytes desde una
cola acotada de 32. El flip se completa síncronamente en el backend y cada
commit con `PAGE_FLIP_EVENT` encola su `FLIP_COMPLETE` aunque haya eventos
anteriores sin leer (sin `EBUSY`; `NONBLOCK` aceptado y `TEST_ONLY` sin
eventos). Límites: sin cursor, plano overlay, flip asíncrono, modifiers con
tiling, syncobj, leases operativas ni más plano que el primario a pantalla
completa.

`mmap` de un descriptor DRM usa `MAP_SHARED` y sólo acepta `PROT_READ`/
`PROT_WRITE` (nunca `PROT_EXEC`): `MAP_DUMB` devuelve `handle << PAGE_SHIFT` y
el offset 0 se acepta como alias legacy del handle 1. `fd_char_mmap` adquiere
las páginas del driver y `process::mmap` registra un token en
`kernel_fs::char`. La VMA es `VmaKind::Device`, guarda el token y el offset en
el campo `file`/`file_offset`, y materializa PTEs `USER|READ|WRITE|SHARED` sin
liberar los frames al desmapear. `munmap`, `exec`, `exit` y las copias de
`fork` ajustan el contador con `release_vma`/`copy_slot`; `mprotect` de una VMA
de dispositivo sólo cambia permisos y conserva `SHARED`. `DESTROY_DUMB`
devuelve `EBUSY` mientras queden mappings o framebuffers, igual que Linux; al
cerrar el último descriptor, los handles sin mappings se destruyen y los que
aún tienen VMAs se marcan para liberar frames cuando llegue el último
`release`. Los frames salen del asignador contiguo del boot y se devuelven en
`DumbMemory::drop`.

`vfs::mount_with_data(target, source, fstype, flags, data)` implementa la
semántica clásica de `mount(2)` sobre el namespace de montaje del proceso
llamante (`vfs/namespace.rs`: los slots sin celda comparten el namespace
inicial; `unshare(CLONE_NEWNS)` instala una celda privada, `fork`/`clone` la
heredan, `execve` la conserva y `setns` la sustituye por un clon). El handler
de la syscall copia `data` (máximo 4096 bytes) y `fstype`/`data` nulos llegan
como `None`/cadena vacía:

- `MS_BIND` con `fstype` nulo clona el subárbol de `source` sobre el target
  existente. Admite fichero y directorio; los tipos deben coincidir o devuelve
  `-ENOTDIR`. `MS_REC` clona además los montajes hijos y remapea sus targets
  bajo el nuevo punto de montaje.
- `MS_MOVE` mueve el montaje exacto de `source` a un target existente y
  conserva su `id` (el `statx`/`fdinfo` del montaje no cambia).
- `MS_REMOUNT` cambia los flags mutables (`RDONLY`, `NOSUID`, `NODEV`,
  `NOEXEC`, `RELATIME`, `NOATIME`, `NODIRATIME`, `SYNCHRONOUS`, `MANDLOCK`).
  Con `MS_BIND` aplica solo los flags pedidos y conserva el resto; sin
  `MS_BIND` reemplaza el conjunto mutable, de modo que una petición vacía
  vuelve a lectura/escritura.
- `MS_SHARED`/`MS_SLAVE`/`MS_PRIVATE`/`MS_UNBINDABLE` (con `MS_REC`) validan
  que el target exista y se aceptan como no-op controlado: la propagación entre
  pares sigue siendo no-op aunque cada proceso pueda tener su propio namespace
  de montaje.
- Un target ya montado se sobremonta: el último montaje gana y el anterior deja
  de ser visible. La tabla es plana, así que no se apila el montaje viejo para
  restaurarlo al desmontar.
- `umount2(MNT_DETACH)` elimina el montaje y todos sus montajes hijos;
  `MNT_FORCE` se acepta como un umount normal, `UMOUNT_NOFOLLOW` se acepta
  como no-op y cualquier otro bit devuelve `-EINVAL`. Un umount normal de un
  punto con montajes hijos devuelve `-EBUSY`, igual que `/`.

Con `fstype` no nulo se conserva el comportamiento previo: `mount` valida que
el target sea absoluto y un directorio existente (`stat_path`), elige el driver
(`proc` fuerza `MountFlags::RDONLY`, `tmpfs`, `devtmpfs`, `devpts`, `sysfs`,
`cgroup2`, `overlay`, `ext4`; otro `-ENODEV`) y llama a `Vfs::mount_fs`. Un
target ya montado también se reemplaza en esta ruta (no hay `-EEXIST`). El
el montaje clásico `mount(2)` reenvía `data` con `mount_fs_with_data` y aplica
`tmpfs mode=`/`size=` (`Tmpfs::with_mount_data`/`apply_mount_options`);
`fsopen`/`fsconfig` (`fd/mount.rs`) acepta `tmpfs`, `proc` y `sysfs` y aplica
en `CMD_CREATE`/`CMD_RECONFIGURE` las opciones de cadena `mode=`, `size=`, `uid=`,
`gid=` y `nr_inodes=` (y valida `hidepid`/`gid`/`subset` en `proc` y `sysfs`).

Cada `MountPoint` recibe un `id` monotónico al construirse (nunca 0 y nunca
reutilizado); `kernel_fs::mount::covering_mount` elige el target más largo y
`mount_id_for_path` expone el ID al kernel para `statx`, `fdinfo` y el primer
campo de `/proc/self/mountinfo` (con padres calculados sobre los montajes
visibles y el mismo orden/visibilidad de `mount_table`/`mount_table_try`).
`devtmpfs`
construye el árbol descrito; `ext4` resuelve `source` en el registro de devfs
(`/dev/vda1` o el nombre desnudo `vda1`), monta siempre `RDONLY` y devuelve
`-ENODEV` si la fuente está vacía, tiene componentes extra o no está
registrada. `vfs::mount_9p(channel, tag)` construye `NinePFs` y monta la raíz 9P
en `/host` con `MountFlags::empty`, de modo que el VFS reenvía las mutaciones
al share; es una ruta de arranque, no una opción de `mount(2)`. El log de éxito
es `kernel: 9p mounted rw tag=<tag>`. Sobre ese montaje,
`vfs::mount_persistent_overlay` crea `/host/root/{lower,upper,work}` (ignorando
`EEXIST`) y monta un `OverlayFs` en `/persist`; si `/host` no es un montaje 9p
devuelve `NotFound`. El adaptador `OverlayBackingInode` normaliza
`Abi(ENOENT)`/`Abi(EEXIST)` a `NotFound`/`AlreadyExists` y trata el listado de
xattrs no soportado como lista vacía. Los logs son `kernel: persist overlay ok`,
`kernel: persist overlay error` o `kernel: persist overlay none`.
`vfs::umount(target)` delega en `Vfs::umount`; `vfs::umount_with_flags` aplica
`MNT_DETACH`. El montaje de `proc` adjunta el backend real de `/proc` cuando
está instalado y conserva el árbol estático de respaldo en caso contrario (ver
documentación de `kernel-fs`).


### API nueva de montaje

`syscall/mount_api.rs` y `fd/mount.rs` implementan el subconjunto mínimo que
necesita systemd 262 para el credentials fs y los montajes de unidades:

- `fsopen(name, flags)` (430): acepta `"tmpfs"`, `"proc"` y `"sysfs"` (`-ENODEV`
  para cualquier otro `fstype`); `FSOPEN_CLOEXEC = 1`; devuelve un
  `FdObject::FsContext` con el bit close-on-exec indicado.
- `fsconfig(fd, cmd, key, value, aux)` (431): sigue el enum Linux
  `SET_FLAG=0`, `SET_STRING=1`, `SET_BINARY=2`, `SET_PATH=3`,
  `SET_PATH_EMPTY=4`, `SET_FD=5`, `CMD_CREATE=6`, `CMD_RECONFIGURE=7` y
  `CMD_CREATE_EXCL=8`. Valida los punteros de usuario (`user_cstr`/`user_slice`,
  máximos 256/4096/64 KiB) y los nombres de opción tmpfs (`source`, `size`,
  `mode`, `uid`, `gid`, `nr_inodes`, `nr_blocks`, `noswap`, `ro`/`rw`,
  `nosuid`/`nodev`/`noexec`, variantes de atime, etc.); `proc` y `sysfs` validan
  `hidepid`/`gid`/`subset` y el resto de flags; un nombre desconocido
  devuelve `-EINVAL` (la sonda `mount_option_supported` de systemd lo usa). Los
  flags de montaje (`ro`, `nosuid`, `nodev`, `noexec`, atime) se registran en el
  contexto; el resto de opciones se valida y se ignora, como en `mount(2)`
  clásico. `CMD_CREATE` crea el superbloque (`Tmpfs`, `ProcFs` o `SysFs`) y
  marca el contexto listo; `CMD_RECONFIGURE` aplica los flags actuales a los
  montajes ya creados por `fsmount`. Se tolera el número comprimido legado
  (`5` = create con punteros nulos, `6` = reconfigure tras crear).
- `fsmount(fs_fd, flags, ms_flags)` (432): exige un contexto listo; valida
  `FSMOUNT_CLOEXEC = 1` y los bits `MOUNT_ATTR_*` (`RDONLY=1`, `NOSUID=2`,
  `NODEV=4`, `NOEXEC=8`, `NOATIME=0x10`, `STRICTATIME=0x20`, `NODIRATIME=0x80`,
  `NOSYMFOLLOW` aceptado; `IDMAP` y bits desconocidos `-EINVAL`, y
  `NOATIME|STRICTATIME` juntos `-EINVAL`). Crea un `FdObject::Mount` sobre la
  raíz del filesystem realizado (`tmpfs`, `proc` o `sysfs`).
- `move_mount(from_dfd, from_path, to_dfd, to_path, flags)` (429): el origen
  normal es el fd de montaje con `from_path` vacío y `MOVE_MOUNT_F_EMPTY_PATH`
  (4); también acepta un origen por ruta. El destino se resuelve con
  `AT_FDCWD`/`dirfd` o con `MOVE_MOUNT_T_EMPTY_PATH` (0x40), debe existir y ser
  directorio (`-ENOENT`/`-ENOTDIR`), y no puede ser `/` ni un target interno.
  `MOVE_MOUNT_BENEATH`, `MOVE_MOUNT_SET_GROUP` y bits desconocidos devuelven
  `-EINVAL` para que systemd use su fallback de umount + move. El mount
  conserva su `MountPoint::id` y el descriptor lo consume: un segundo
  `move_mount` devuelve `-EINVAL` y un fd cerrado `-EBADF`.
- `open_tree` (428) referencia el montaje existente o clona un
  `DetachedMountTree` con `OPEN_TREE_CLONE` (`CAP_SYS_ADMIN`), con
  `OPEN_TREE_CLOEXEC`, `AT_RECURSIVE`, `AT_EMPTY_PATH` y
  `AT_SYMLINK_NOFOLLOW`; `mount_setattr` (442) aplica `MOUNT_ATTR_*` por ruta o
  fd de montaje (con recursión/`AT_EMPTY_PATH`/`AT_SYMLINK_NOFOLLOW`) y rechaza
  `propagation`, `IDMAP`/`userns_fd` y atributos desconocidos con `-EINVAL`.
  `fspick` (433) devuelve `-EOPNOTSUPP` honesto para que systemd use su
  fallback clásico.

Hasta que `move_mount` adjunta el montaje, el descriptor de `fsmount` vive en un
target interno de un solo componente (`/@kavrion-mnt-<n>`, reservado por el
kernel). Así `openat(mount_fd, ".", O_DIRECTORY)` y `fchmod`/`fstat` sobre el
directorio de credenciales funcionan antes del montaje visible, mientras que
`mount_table()`/`mount_table_try()` filtran esos targets para que
`/proc/mounts`, `statx` y `fdinfo` no los vean. Al cerrar el último descriptor
sin moverlo, `MountFd::drop` retira el montaje oculto; tras `move_mount` el
montaje pasa a la tabla visible con sus flags y `fd_dir_path` del descriptor
apunta al target final. `fd_fs_class` clasifica `Mount` como `Mount` y
`FsContext` como `FsContext` (`anon_inodefs` en `fstatfs`), `fd_inode` expone el
root tmpfs para `fchmod`/`fchown`/`futimens`, y ninguno de los dos tiene
readiness de `poll` (el epoll los rechaza con `-EPERM`).

El `mount(2)` clásico y `umount2(2)` de `syscall/fs/mod.rs` resuelven ahora sus
rutas en el root lógico del proceso (`chroot` + cwd), igual que `openat`; solo
las fuentes de `MS_BIND`/`MS_MOVE` se traducen, mientras que etiquetas y
dispositivos (`tmpfs`, `/dev/vda1`) se dejan intactos. `umount2` acepta
`MNT_DETACH`, `MNT_FORCE` y `UMOUNT_NOFOLLOW` (no-op de resolución final sin
seguir el enlace).

`vfs/state.rs` mantiene además `MOUNT_GENERATION`, una generación monótona que sube
en cada alta, baja, movimiento, bind, remount o cambio de flags visible. Los
descriptores de `/proc/self/mountinfo` guardan en `FileObject::mountinfo_seen`
la última generación observada y `fd_poll` reporta `POLLIN` una sola vez por
cambio (comportamiento edge-triggered que usa el monitor de libmount 2.42);
`epoll_ctl` acepta ese fichero concreto y sigue rechazando el resto de
ficheros regulares/directorios con `-EPERM` para evitar bucles de sondeo. El
monitor de libmount crea un epoll propio; al recibir `SIGCHLD`, systemd drena
ese epoll, ve el cambio de generación y relee `/proc/self/mountinfo` para
detectar montajes de unidades como `tmp.mount`. El primer campo de cada línea
es el `MountPoint::id()` que también devuelve `statx(STX_MNT_ID)`, de modo que
las comprobaciones de identidad de systemd como `dev_is_devtmpfs()` comparan
el mismo valor.

`vfs::unlink`/`vfs::rmdir` resuelven la ruta contra `/` y delegan en
`Vfs::unlink`/`Vfs::rmdir`; el dispatcher ya entrega la ruta absoluta resuelta
contra el cwd. En ext4 devuelven `EROFS`; en overlay, `unlink` crea el whiteout
si la entrada solo existe en lower y `rmdir` exige un directorio vacío en la
vista fusionada. El montaje ext4 y la demo overlay se detallan en
[`06-virtio/01-blk.md`](06-virtio/01-blk.md) y la documentación de `kernel-fs`.

## Mutaciones, enlaces y metadatos

`Metadata` (`src/vfs/state.rs`) contiene `{ ino, mode, size, uid, gid, nlink, atime,
mtime, ctime }`. `metadata_for(inode)` consulta los getters del trait
`kernel_fs::vfs::Inode`; tmpfs los guarda en su `FileMeta` y overlay los delega
en upper o lower, mientras que cpio, ext4, devfs y procfs conservan los
defaults (`0/0/1/cero`).

El VFS expone las mutaciones locales que consume `xpm`:

| Función | Comportamiento |
|---|---|
| `mkdir(path, mode)` | resuelve el padre y crea el directorio; `/` devuelve `-EEXIST` para que `mkdir -p /` funcione; `mode` se recorta a `0o7777` y no se aplica `umask` |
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

## eventfd

`eventfd` (284) y `eventfd2` (290) instalan un `FdObject::Eventfd(Arc<Eventfd>)`
en el menor fd libre del slot del líder del grupo. `eventfd` equivale a
`eventfd2` con `flags = 0`; `eventfd2` acepta `EFD_SEMAPHORE` (1),
`EFD_NONBLOCK` (0o4000) y `EFD_CLOEXEC` (0o2000000), y cualquier otro bit
devuelve `-EINVAL`. El descriptor es close-on-exec solo con `EFD_CLOEXEC`.

El objeto guarda un contador `u64` bajo `SpinLock`, el flag `semaphore` y el
flag `O_NONBLOCK` (mutable con `fcntl(F_SETFL)`). `dup`/`dup2`/`dup3`/`fork`
comparten el mismo `Arc`, así que comparten contador y flags; cerrar un
duplicado no afecta a los demás.

Reglas de I/O:

| Operación | Comportamiento |
|---|---|
| `read` | exige un buffer de al menos 8 bytes (`-EINVAL` si es menor); escribe exactamente 8 bytes little-endian. Sin `EFD_SEMAPHORE` devuelve el contador y lo pone a 0; con `EFD_SEMAPHORE` devuelve 1 y resta 1. Un buffer mayor solo recibe 8 bytes. |
| `read` con contador 0 | con `EFD_NONBLOCK`/`O_NONBLOCK` devuelve `-EAGAIN`; si no, bloquea con `Pending::EventfdRead` y el completion reintenta con el CR3 del destino. |
| `write` | exige al menos 8 bytes (`-EINVAL` si es menor) y suma los 8 primeros little-endian. Si el resultado supera `u64::MAX - 1`, devuelve `-EAGAIN` incluso en un descriptor bloqueante. |
| `poll`/`epoll` | `POLLIN` mientras el contador sea distinto de cero; `POLLOUT` mientras no haya llegado a `u64::MAX - 1`. Escribir despierta a los lectores bloqueados y a los waiters de `poll`/`epoll`; leer puede volver a marcar el descriptor escribible. |

`lseek` devuelve `-ESPIPE`, `getdents` `-ENOTDIR` y `flock` `-EINVAL` (no es
`FdObject::File`). En un descriptor de carácter dinámico `ioctl` se enruta al
driver (`CharDevice::ioctl`); en el resto de descriptores no tty sigue
devolviendo `-ENOTTY`. El contador no se hereda por `fork` como copia: el hijo
comparte el `Arc` del descriptor, igual que un pipe o un socket.

## timerfd

`timerfd_create` (283), `timerfd_settime` (286) y `timerfd_gettime` (287)
instalan y operan un `FdObject::Timerfd(Arc<Timerfd>)` compartido por
`dup`/`fork`. Los clockid aceptados son `CLOCK_REALTIME`, `CLOCK_MONOTONIC` y
`CLOCK_BOOTTIME`; en `create` solo se admiten `TFD_CLOEXEC`/`TFD_NONBLOCK` y en
`settime` `TFD_TIMER_ABSTIME`/`TFD_TIMER_CANCEL_ON_SET` (este último reservado
a `CLOCK_REALTIME`). El estado guarda el próximo vencimiento y el intervalo en
nanosegundos; el reloj base es `arch::monotonic_nanos()` (TSC calibrado,
legible con `IF=0`, con fallback nominal) y `CLOCK_REALTIME` suma el epoch del
RTC. Un `read` de 8 bytes devuelve el número acumulado de expiraciones
(little-endian) y reprograma el deadline; sin expiraciones devuelve `-EAGAIN` o
bloquea con `Pending::TimerfdRead`. `poll`/`epoll` marcan `POLLIN` si ya venció.
El `next_tick_deadline` que consume el scheduler redondea el restante en
nanosegundos a ticks nominales del LAPIC (`TIMER_TICKS_PER_SEC = 100`) para
compartir el despertar de `poll`/`epoll`.

## Orden de locks

Orden estricto, sin anidarlos:

1. `open`/`stat` toman `VFS` solo para clonar el `MountPoint` con
   `Vfs::mount_snapshot`; el walk (`kernel_fs::vfs::walk_mount`) y el I/O del
   filesystem ocurren ya sin el lock global. Así ext4 no lee el disco con el
   registro de montajes bloqueado. `create` sigue tomando `VFS` porque solo
   aplica a tmpfs.
2. Después toma `FD_TABLES` para asignar el descriptor.
3. `read`/`write`/`lseek`/`close`/`getdents64` clonan el `Arc` bajo
   `FD_TABLES`, sueltan la tabla y toman el lock del objeto; los locks por
   inodo de `kernel-fs` quedan siempre por debajo.
4. `stat_path`/`access_path` toman solo `VFS`; `stat_fd` toma solo la tabla y,
   como mucho, el lock del objeto. Nunca se anidan VFS y la tabla de fds en la
   misma operación de metadatos. `process::current_index()` se consulta y se
   suelta antes de tocar `FD_TABLES`.
5. `flock` resuelve primero la clave del inodo y el owner del objeto
   (tabla y lock del descriptor), suelta ambos y solo entonces toma `LOCKS` en
   `fd/flock.rs`; la
   liberación tampoco anida `LOCKS` con `FD_TABLES`.

### Excepción del walk con raíz lógica

`resolve_root_path` mantiene `VFS` mientras el walker resuelve la ruta contra
el root lógico del proceso (`chroot`). Es la única ruta que lo hace: `open`,
`stat` y el resto de operaciones clonan el `MountPoint` con
`Vfs::mount_snapshot` y caminan después sin el lock global.

Por eso ningún callback de filesystem invocado desde el walker puede volver a
tomar `VFS`. El caso real es procfs: al resolver
`/proc/<pid>/fdinfo/<fd>`, `fdinfo_lookup_with` consulta al backend, que
necesita la tabla de montajes para calcular `mnt_id`. Si esa consulta llamara a
`mount_table` se reintroduciría el lock y, como el syscall corre con `IF=0`, el
CPU giraría para siempre mientras el timer LAPIC queda pendiente. Los callbacks
que pueden ejecutarse dentro de un walk usan `mount_table_try`, que devuelve
`None` en reentrada y un `mnt_id` placeholder; la lectura de contenido, fuera
del walk, sigue viendo la tabla viva y reporta el id real.

## Tabla de descriptores por proceso

| Rango | Uso |
|---|---|
| 0..=2 | consola inicial (0 lectura, 1/2 escritura); cerrables y duplicables |
| 3..=511 | ficheros, pipes, sockets, pidfds y duplicados; se asigna el menor fd libre, incluidos 0..=2 |
| >= 512 | inválido (`-EBADF`) |

La tabla creció de 64 a 512 entradas porque servicios de systemd agotan 64
descriptores al mantener abiertos unit files, sockets de journal, timers y
pidfds. Las tablas son dinámicas: `FD_TABLES` guarda en BSS un array de
`MAX_PROCESSES` punteros opcionales (256 × 8 B = 2 KiB) y `table_mut` asigna
en el heap la tabla de `FD_MAX * 16` = 8 KiB la primera vez que el slot
instala o clona descriptores; los slots sin usar no cuestan tabla. Cada
`FdSlot`
ocupa 16 bytes: `Arc`, flags CLOEXEC y un token `u32` de vida del slot
(`next_slot_token`); `fd_slot_token` lo consulta y `fd_copy` copia el token de
cada slot heredado para que los intereses de `epoll` sigan siendo válidos.
Cerrar y reabrir un número asigna otro token, así que `epoll_ctl` y
`epoll_collect` purgan intereses obsoletos en lugar de devolver `EEXIST` o
notificar eventos de un fd reciclado.

Los hilos no tienen tabla propia: `active_slot`/`current_resource_slot`
resuelven el slot del líder, así que `poll`, `epoll_create1`, `eventfd` y los
wrappers sin slot usan la misma tabla que el resto del grupo. `fd_init(slot)`
instala 0..=2; `fd_copy(parent, child)` clona Arcs y CLOEXEC en un hijo vacío;
`fd_close_all(slot)` limpia slots al salir; `fd_close_cloexec` se ejecuta tras un
`execve` correcto. `open` usa el menor hueco libre y devuelve `-EMFILE` si no
queda ninguno. `dup`, `dup2` y `dup3` comparten el objeto (y por tanto la ruta,
el owner de `flock`, el contador de eventfd, el offset o el extremo de pipe);
`dup2` cierra el destino y es la base de las redirecciones de ash (`>`, `>>`,
`2>`, `> /dev/null`). `fd_dup_from(source_slot, source_fd, destination_slot,
cloexec)` realiza la misma clonación del `Arc<SpinLock<FdObject>>` entre dos
slots bajo un único `FD_TABLES`, sin tomar el lock por objeto y guardando
`CLOEXEC` solo en el slot destino; la usa la entrega `SCM_RIGHTS` cross-slot.
`pipe`/`pipe2` instalan ambos extremos en los dos huecos
más bajos; `fork` comparte los objetos abiertos, no la tabla. Al cerrar
o reemplazar un descriptor, el `FdSlot` removido se dropea **después** de
soltar `FD_TABLES`, porque el `Drop` del último `Arc` de un pipe puede
despertar waiters y tomar `PROCESSES`, y el `Drop` del último `FileObject`
libera su owner de `flock` cuando se destruye el objeto del descriptor.

`pidfd_open` (434) instala un descriptor de proceso en el menor fd libre. El
objeto no es legible ni escribible, comparte identidad con `dup`/`fork` y su
`ino` codifica el PID con un marcador privado; el resto de operaciones usan las
rutas genéricas de `FdObject::CharDevice`. `O_CLOEXEC` es el único flag
aceptado; un PID no positivo o un flag desconocido da `EINVAL`, un PID sin
proceso (incluidos zombies) da `ESRCH` y una tabla llena `EMFILE`. `poll`
informa `POLLIN` cuando el proceso es zombie o ya no existe y cero mientras
vive; la sonda usa `PROCESSES::try_lock` porque puede ejecutarse desde la
finalización de un `Pending`. `pidfd_send_signal` (424) exige `info`/`flags`
nulos, rechaza con `EBADF` los descriptores que no son pidfd y delega en
`send_signal`, conservando `EINVAL`/`ESRCH`. `waitid(P_PIDFD)` resuelve el fd a
su PID antes de tomar `PROCESSES` y reutiliza el escaneo de `P_PID`. La muerte
del proceso no emite un wake propio hacia `poll`/`epoll`: una espera bloqueada
solo reevalúa la readiness cuando otro evento o su deadline la despierta.

La semántica de bloqueo, wake y completado de los pipes está en
`04-ipc-terminal-proc.md`; aquí solo se describe su representación como
descriptor.

## Sockets de red como descriptores

`fd_socket_alloc`, `fd_tcp_socket_alloc`, `fd_icmp_socket_alloc` y
`fd_unix_socket_alloc` instalan un `FdObject::Socket(Arc<NetSocket>)` en el
menor fd libre del líder del grupo; `NetSocket` envuelve UDP, ICMP ping/raw,
TCP, UNIX o netlink. Un descriptor recibido por
`SCM_RIGHTS` comparte exactamente el mismo `FdObject` que el emisor (también
cross-slot), de modo que `SO_DOMAIN`/`SO_TYPE`/`SO_PROTOCOL`/`SO_ACCEPTCONN`/
`SO_PEERCRED`, `accept`/`accept4`, `listen`, `getsockname`/`getpeername`,
`shutdown`, `read`/`write` y `poll` operan sobre el socket real. `socket`
(41) crea `AF_INET` + `SOCK_DGRAM` (UDP o `IPPROTO_ICMP` ping), `SOCK_RAW`
(`IPPROTO_ICMP`, con `CAP_NET_RAW`) o `SOCK_STREAM` (TCP), `AF_UNIX` +
`SOCK_STREAM`/`SOCK_DGRAM`/`SOCK_SEQPACKET` (local) y `AF_NETLINK` con
`SOCK_RAW`/`SOCK_DGRAM`. Acepta `SOCK_CLOEXEC` y `SOCK_NONBLOCK` en `type`;
el no-bloqueo se guarda en los sockets UNIX/netlink (UDP/TCP conservan su
política de espera). `fd_socket(slot, fd)` clona el `Arc` y devuelve `-EBADF`
para un fd cerrado o `-ENOTSOCK` si el objeto no es un socket.

`UdpSocket` y `TcpSocket` guardan `{ port: Option<u16>, peer:
Option<(Ipv4Addr, u16)> }` bajo su propio `SpinLock`. El puerto se reserva con
`bind` (0 elige uno efímero) o de forma automática en el primer `send`/`connect`;
`Drop` lo libera con `udp_unbind`/`tcp_unbind`. `dup`/`dup2`/`dup3`/`fork`
comparten el mismo `Arc`, así que comparten puerto, peer y cola; cerrar el
último duplicado libera el puerto. Un `bind` doble devuelve `-EINVAL`, un
puerto ocupado `-EADDRINUSE` y una IP distinta de `0.0.0.0`/`10.0.2.15`
`-EADDRNOTAVAIL`.

Operaciones sobre el descriptor:

| Operación | Comportamiento |
|---|---|
| `read`/`write` | `fd_read`/`fd_write` delegan en `NetSocket::read`/`write`; `read` sin datos duerme con `Pending::NetRead`, TCP devuelve 0 tras FIN/RST y `write` TCP acepta un MSS; UDP `write` usa el peer conectado |
| `recvfrom`/`sendto` | UDP: el primero devuelve el origen y el segundo exige `sockaddr`; TCP: dirección nula usa el stream conectado y `sendto` no nula da `-EISCONN`; AF_UNIX soporta pathname/abstract/`socketpair` y `SOCK_SEQPACKET` (conexión con límites de mensaje, `sendto` con dirección en seqpacket da `-EISCONN`), netlink usa `sockaddr_nl`; `flags` acepta `MSG_DONTWAIT`/`MSG_NOSIGNAL`/`MSG_CMSG_CLOEXEC`; en netlink `MSG_PEEK`/`MSG_PEEK|MSG_TRUNC` no consumen y devuelven `datagram_len` |
| `recvmsg`/`sendmsg` | iovecs y control en todas las familias; `sendmsg` AF_UNIX datagram/stream/seqpacket con `sockaddr_un` o peer y `SCM_RIGHTS` (seqpacket adjunta metadatos a cada mensaje); `recvmsg` entrega `SCM_CREDENTIALS` (netlink/AF_UNIX con `SO_PASSCRED`; en streams son las credenciales del primer byte), `SCM_RIGHTS` (instala el mismo `FdObject` compartido, también cross-slot, `MSG_CMSG_CLOEXEC`, cierra no entregados y marca `MSG_CTRUNC`), cmsgs de timestamp OLD/NEW y `NETLINK_PKTINFO` en netlink; `MSG_PEEK`/`MSG_TRUNC` netlink no consumen y reportan `datagram_len`; `MSG_TRUNC`/`MSG_CTRUNC` (seqpacket consume el mensaje y marca `MSG_TRUNC` si no cabe) |
| `setsockopt`/`getsockopt` | `SOL_SOCKET` (timestamps OLD/NEW, `SO_PASSRIGHTS`, `SO_PASSPIDFD`, `SO_ATTACH_FILTER`/`SO_DETACH_FILTER` estructurales, `SO_RCVBUF`/`SO_SNDBUF` duplicados con topes y mínimos Linux, `SO_RCVBUFFORCE`/`SO_SNDBUFFORCE` con `CAP_NET_ADMIN`, `SO_PEERCRED` y `SO_PEERGROUPS` en `AF_UNIX`, con `ERANGE`/`EFAULT`/`ENOTCONN` como Linux), `IPPROTO_IP`/`TCP_NODELAY` y `SOL_NETLINK` ADD/DROP/LIST más booleanas `PKTINFO`/`BROADCAST_ERROR`/`NO_ENOBUFS`/`LISTEN_ALL_NSID`/`CAP_ACK`/`EXT_ACK`/`GET_STRICT_CHK`; `SO_TYPE` devuelve `SOCK_SEQPACKET` en UNIX seqpacket, `SO_ACCEPTCONN` refleja `listen`; tamaños/punteros inválidos `-EINVAL`/`-EFAULT`, opción desconocida `-ENOPROTOOPT` |
| `lseek` | `-ESPIPE` (no hay cursor) |
| `ioctl` | `-ENOTTY` (no es tty) |
| `getdents` | `-ENOTDIR` |
| `fstat` | `S_IFSOCK \| 0o600`, tamaño 0, metadata sintética |
| `poll`/`epoll` | `NetSocket::readable`/`writable`: UDP e ICMP con datagramas/mensajes/pila, TCP con datos/EOF y `Established`, UNIX con cola/EOF/listener pendiente (stream y seqpacket) y netlink con cola |
| `fcntl`/`flock` | `F_GETFD`/`F_SETFD`, `F_DUPFD*` y `F_GETFL`/`F_SETFL` funcionan; `O_NONBLOCK` se guarda en el socket compartido (UDP/TCP/UNIX/ICMP/netlink); `flock` devuelve `-EINVAL` porque no es `File` |

`setsockopt` (54) y `getsockopt` (55) resuelven el socket y la opción antes de
tocar memoria de usuario para las opciones conocidas; `getsockopt` exige un
`socklen_t` legible con capacidad suficiente, escribe el tamaño exacto (4 u 8
bytes según la opción) y fija `optlen`; nivel/opción desconocidos devuelven
`-ENOPROTOOPT` y un fd no socket `-ENOTSOCK`. La semántica de bloqueo y wake de
`NetRead` está en `04-ipc-terminal-proc.md`; la pila y el driver, en
[`06-virtio/04-net.md`](06-virtio/04-net.md) y en la documentación de `kernel-net`.

## FIFOs con nombre

Una FIFO es un inodo de tmpfs (`S_IFIFO`) sin buffer propio. Todas las
aperturas del mismo inodo comparten un único `Pipe` de 4 KiB, gestionado por
`fd/fifo.rs`:

```text
FIFOS: SpinLock<BTreeMap<CacheId, Entry>>
Entry { pipe: Weak<Pipe>, read: Weak<PipeReadEnd>, write: Weak<PipeWriteEnd> }
```

El registro solo guarda referencias débiles, así que nunca mantiene vivo un
`Pipe`. `fd_open` detecta `FileType::Fifo` después de `vfs::open_file` y llama a
`fifo::open`; no envuelve la FIFO en `InodeFile`. La clave es el `cache_id` del
inodo, que tmpfs expone por inodo. Reglas:

| Caso | Comportamiento |
|---|---|
| `O_RDONLY`/`O_WRONLY` | se traduce a `FdObject::PipeRead`/`PipeWrite`; el modo de acceso `O_ACCMODE == 3` devuelve `-EINVAL` |
| `O_RDWR` | instala un `FdObject::PipeDual(Arc<PipeDualEnd>)` que cuenta a la vez como lector y escritor del mismo `Pipe`; la apertura nunca bloquea, admite `O_NONBLOCK` y mantiene vivos ambos extremos mientras el descriptor siga abierto (sin EOF ni `EPIPE` prematuros al cerrar otros pares) |
| Primer `open` | crea un `Pipe::create` y registra la entrada; el extremo no solicitado se libera fuera del lock del registro, de modo que un lector sin escritores ve EOF y un escritor sin lectores recibe `-EPIPE`; en `O_RDWR` se adjunta el extremo dual y se liberan los dos originales, dejando un lector y un escritor vivos |
| `open` posterior | reutiliza el `Pipe` vivo y adjunta un extremo con `Pipe::attach_read_fifo`/`attach_write_fifo`/`attach_dual_fifo`; los contadores de readers/writers suben y el flag `O_NONBLOCK` es independiente por apertura |
| `O_NONBLOCK` | se guarda en cada extremo (en el dual se actualiza en ambos con `F_SETFL`); `read`/`write` sobre un FIFO usan `Pending::PipeRead`/`PipeWrite` como los pipes anónimos y devuelven `-EAGAIN` si el extremo es no bloqueante |
| Cierre | el `Drop` del último extremo libera el `Pipe`; la siguiente apertura crea uno nuevo y el registro descarta las entradas muertas con `retain`; cerrar un dual decrementa ambos contadores y despierta a los waiters correspondientes |
| EOF/`EPIPE` | sin escritores, `read` devuelve 0; sin lectores, `write` devuelve `-EPIPE` y encola `SIGPIPE`; el dual cuenta como escritor y lector, así que nunca ve EOF ni `EPIPE` por sus propios extremos |
| `fstat` | al ser `PipeRead`/`PipeWrite`/`PipeDual`, reporta `S_IFIFO \| 0o600` sintético con tamaño 0; el inodo conserva su modo real para `stat` |
| `poll`/`epoll` | reutilizan `fd_poll` sobre el `Pipe`: datos, espacio libre, EOF y peer cerrado; el dual informa `POLLIN`/`POLLOUT` según el buffer compartido |

`open` no bloquea esperando al otro extremo: la primera apertura instala el
extremo y sigue. `lseek` devuelve `-ESPIPE` y `getdents` `-ENOTDIR`, igual que
en un pipe anónimo. Los extremos de FIFO con nombre guardan la clave `flock`
del inodo (`cache_id`), así que `flock` funciona sobre ellos; un pipe anónimo
sigue devolviendo `-EINVAL`.

## fstat y getdents

`stat_fd(fd)` no toma el lock del VFS: resuelve el fd en la tabla del proceso
actual. Consola/PTY devuelven un caracter ficticio `S_IFCHR | 0o620` con ino
`fd + 1` (o el número de par) y metadata por defecto; pipe/epoll y una FIFO
abierta devuelven FIFO `S_IFIFO | 0o600`; un socket devuelve
`S_IFSOCK | 0o600`; un fichero usa
`metadata_for(&**file.inode())`, con uid/gid/nlink/timestamps reales en tmpfs y
overlay; un fd cerrado o fuera de rango devuelve `-EBADF`. La resolución de
rutas, `Metadata` y `statx` se detallan en `01-arranque-y-abi.md`.

`GETDENTS64` usa el offset del `File` como índice del listado: cada llamada
empaqueta los registros que caben, actualiza el offset con `seek` y devuelve
los bytes escritos, o 0 cuando ya no quedan entradas. Si el buffer no admite ni
el primer registro devuelve `-EINVAL`. `GETDENTS` (78) usa el mismo cursor y
las mismas reglas con la cabecera clásica de 18 bytes. El camino de syscall
(`syscall/fs/io.rs`) lee el snapshot compartido de `Inode::readdir_cached()`
(ext4 mantiene el `Arc<Vec<DirEntry>>` en su `DirCache` y lo invalida en cada
mutación; tmpfs usa generación + snapshot; el default envuelve `readdir`) y
empaqueta directamente desde el índice actual sin reconstruir ni clonar el
directorio. Para `/usr/lib` (3598 entradas) el `getdents` cacheado baja de
~386 ms a 0-1 ms en la VM. El registro de `getdents64` es el de Linux x86_64:

| Offset | Campo | Tipo |
|---|---|---|
| 0 | `d_ino` | `u64` |
| 8 | `d_off` | `i64` (índice de la siguiente entrada) |
| 16 | `d_reclen` | `u16` (múltiplo de 8) |
| 18 | `d_type` | `u8` |
| 19 | `d_name` | C-string con NUL, rellenado con ceros |

`d_type`: directorio 4, fichero 8, symlink 10, carácter 2, bloque 6, FIFO 1,
socket 12, desconocido 0. El registro clásico omite `d_type`: `d_ino @0`,
`d_off @8`, `d_reclen @16` y nombre NUL desde 18, rellenado a 8.

## Límites y heap

Límites actuales: 512 descriptores por proceso, sin fds >= 512; los hilos usan
la tabla del líder. `fcntl` modela `FD_CLOEXEC`, `F_DUPFD*` y `O_NONBLOCK` de
pipes, PTY, eventfd y sockets de red, y valida `F_GETLK`/`F_SETLK`/`F_SETLKW`
como no-op sin conflictos POSIX; `flock` cubre `SH`/`EX`/`UN`/`NB` con bloqueo real, pero no
hay leases ni flags avanzados.
Los sockets son descriptores sin cursor: una sola interfaz virtio-net, `recv`
bloquea con `Pending::NetRead`, `send` no bloquea y TCP acepta un MSS. Existen
`listen`/`accept`/`accept4`, `socketpair`, `sendmsg`/`recvmsg`, `setsockopt`/
`getsockopt` con timestamps, `SCM_CREDENTIALS`, `SCM_RIGHTS`, `SO_PEERCRED`,
`SO_PEERGROUPS`, `SO_PASSPIDFD`, buffers duplicados `SO_RCVBUF`/`SO_SNDBUF`, `*BUFFORCE` con
`CAP_NET_ADMIN`, filtros estructurales y `SOL_NETLINK`; el no-bloqueo general
(`O_NONBLOCK`/`MSG_DONTWAIT`) se modela en UDP/TCP, UNIX, ICMP, netlink y
`accept4`; `sendmsg`/`recvmsg` cubren IPv4 y UNIX/netlink (TCP puede devolver
escritura parcial y UDP datagrama). `SCM_RIGHTS` conserva el mismo open-file-description
también cross-slot: sockets, pipes y ficheros mantienen opciones, `accept`/
`listen`, cursor, `fstat`/`lseek` y flags; `SCM_PIDFD` sigue pendiente. Un eventfd transfiere
8 bytes y comparte contador/flags entre duplicados. Los permisos POSIX DAC se
aplican con las credenciales del proceso (puente en `kernel/src/vfs/permissions.rs`),
en `open(2)` y en mutaciones por ruta; los descriptores regulares ya abiertos
conservan su modo de acceso tras un `fchmod(0)` (patrón SHM de Wayland:
`fchmod(fd,0)` + `ftruncate`), aunque el `umask` sigue sin aplicarse; y el
page cache se usa en mappings file-backed y en `fd_read`/`fd_pread` de ficheros
regulares con `cache_id` (tmpfs, ext4, CpioFs) por debajo de 128 KiB; las
lecturas de `>= LARGE_READ_BYPASS` (128 KiB) van directas a `Inode::read` sin
insertar páginas. tmpfs
crea symlinks, hard links, xattrs `user.*`, ficheros regulares y FIFOs con
`mknod`; overlay implementa symlink, hard links, rename de ficheros y xattrs
con copy-up, pero el rename de directorios devuelve `-EXDEV` y los alias lower
no copiados no se unifican. El path walk de `kernel-fs` sí resuelve symlinks
(`MAX_SYMLINKS = 40`, `ELOOP`, variantes `nofollow`); el `dirfd` real guarda la
ruta del `FileObject`, que puede quedar obsoleta tras un rename de directorio o
un cambio de montaje. Los FIFOs admiten `O_RDWR` y `mknod` no
crea nodos char/block/socket; los nodos de bloque solo llegan por
`register_block_device`, son de solo lectura y no tienen major/minor real ni
hotplug. 9p se monta únicamente en `/host` al arrancar y es read-write; cubre
create/mkdir/mknod (REG/FIFO), unlink/rmdir, symlink/readlink, hard links,
rename, write/truncate y metadatos, pero no tiene xattrs nativos (el adaptador
del overlay persistente trata el listado no soportado como vacío) ni envía
`Tfsync`: `fsync`/`fdatasync` validan el fd y devuelven 0. Cada
operación usa un fid temporal, `UTIME_NOW` fija la época y la ruta de los
wrappers creados antes de un rename queda obsoleta. `faccessat2` y
`fchmodat2` ya están implementados; `openat2` acepta `open_how` v0 con
`RESOLVE_*` best-effort (sin dentry cache). Los límites
de pipes, terminal e IPC están en `04-ipc-terminal-proc.md`.

El heap es una arena estática de 1 GiB gestionada por el crate
`libs/free-list-alloc`: lista libre ordenada por dirección, first-fit, split del
sobrante y coalescing con los vecinos; `dealloc` devuelve los bloques a la
lista. Está dimensionado para leer el initramfs completo con el fixture opcional
de busybox (~1.2 MB), las pilas de kernel asignadas perezosamente y liberadas
al cosechar (128 KiB por slot vivo, hasta 256 MiB con 2048 slots), las tablas de
descriptores (8 KiB por slot con tabla) y las estructuras del VFS.
`getdents` (78) empaqueta el mismo listado con la cabecera clásica de 18 bytes
(`d_ino`, `d_off`, `d_reclen`, nombre desde 18, sin `d_type`).

La demo `/overlay` compone un lower y un upper `Tmpfs`; el workdir se valida
pero no se usa. El overlay mantiene la ruta lower de cada directorio, crea la
cadena upper con `ensure_upper`, copia datos, metadatos y xattrs en el copy-up y
soporta symlink, hard links, rename de ficheros y
`set_mode`/`set_owner`/`set_times`; el rename de directorios devuelve `-EXDEV`
y siguen sin soporte opaque dirs, `redirect_dir`, ACLs y el workdir
transaccional. La implementación vive en `kernel-fs/src/overlay.rs` con los
módulos `overlay/copy.rs`, `overlay/links.rs` y `overlay/xattr.rs`. El overlay
persistente de `/persist` reutiliza `OverlayFs` sobre inodos 9p a través de
`OverlayBackingInode`, que normaliza `ENOENT`/`EEXIST` y el listado de xattrs no
soportado. Los límites de terminal y de IPC están en
`04-ipc-terminal-proc.md`.

## Deuda de modularización

`fd/` está dividido en `table`, `mount`, `ops`, `char`, `dirent`, `dup`, `wrappers`,
`pipe`, `fifo`, `poll`, `epoll`, `eventfd`, `timerfd`, `flock` y `tests`; `kernel-fs`
dividió el overlay en `overlay/{copy,links,xattr}.rs` y devtmpfs en
`devfs/tests.rs`. F4.1 añadió `drm/` y `process/mm_device.rs`; el bloque F6
dividió DRM en `drm/{backend,backend/*,file,file/*,ioctl,ioctl/*,props,events}.rs`,
la entrada en `input/{evdev,ioctl,tests_ioctl}.rs` y `syscall/f6*_tests.rs`.
`process/mm/mremap.rs` añade 702 líneas al dominio mm. `fd/inotify.rs` tiene
786 líneas. El VFS de `kernel` quedó partido en `src/vfs/{mod,state,mount,path,mutate,permissions,namespace,security,tests}.rs`
(`namespace.rs` implementa namespaces de montaje por proceso y `security.rs`
almacena `security.capability` y magics de namespace); `kernel-fs` separa VFS/mount/tmpfs
en carpetas. Siguen por encima `syscall/io.rs` (~884),
`syscall/fs/` (~918), `fd/tests.rs` (~1.1k) y `syscall/tests.rs`; `fd/ops/`
(~1.4k) suma el read-through y el bypass de lecturas grandes; el dispatcher ya
está dividido en `syscall/fs/{mod,path,meta,mutate,io,tests}.rs`.
`syscall/xattr.rs` (~306) y `syscall/flock.rs` (~42) ya están separados por
dominio. `process/pending.rs` separó `pending/complete.rs`,
`pending/deadline.rs`, `pending/accept.rs`, `pending/signal_wait.rs` y
`pending/tests.rs`. Siguen por encima del límite duro `syscall/tests.rs`
(~1.9k), `process/tests.rs` (~1.36k), `fd/ops/` (~1.4k), `signals.rs`
(~894), `syscall/io.rs` (~884) y `process/vma/tests.rs` (~803); se dividirán al
tocarlos en `process/tests/{table,wait,sched,signal}.rs`,
`syscall/tests/{io,fs,poll,process,signal}.rs` y
`signals/{action,frame,delivery}.rs`. `page_cache` ya quedó dividido en
`page_cache.rs`, `page_cache/global.rs` y `page_cache/tests*.rs`. El resto de
dominios ya usa `mod.rs` +
submódulos por responsabilidad.


## F6: inotify, memfd, epoll y mkdir

- `fd/inotify.rs` implementa `inotify_init`/`init1`, `add_watch` y `rm_watch`
  con una tabla `wd -> watch` por descriptor, cola acotada de 256 eventos,
  `IN_Q_OVERFLOW` (descarta el más antiguo y deja `wd = -1`), merge de máscaras
  (`IN_MASK_ADD`, `IN_MASK_CREATE` con `EEXIST`), `IN_ONLYDIR` (`ENOTDIR` si no
  es directorio), `IN_DONT_FOLLOW`, `IN_EXCL_UNLINK` y `IN_ONESHOT` (entrega
  una vez y añade `IN_IGNORED`). Los watches se identifican por la identidad
  estable `(fs_key, ino)` del VFS, no por ruta: un rename conserva el watch y
  un hard link reutiliza el mismo `wd`; las rutas con `DONT_FOLLOW` vigilan el
  inodo del symlink. `read` serializa `{wd, mask, cookie, len, name}` con
  padding a 4 y bloquea con `Pending::InotifyRead`; `poll` solo reporta
  `POLLIN`; un buffer menor que la cabecera (16 B) o que el primer registro da
  `EINVAL`.
- Los hooks de `vfs/`/`fd/ops/mod.rs` emiten `CREATE` (con `IN_ISDIR`),
  `DELETE`/`DELETE_SELF`, `MOVED_FROM`/`MOVED_TO` con cookie, `MOVE_SELF`,
  `MODIFY` (incluido `ftruncate`), `ATTRIB` y `CLOSE_WRITE` al cerrar el último
  descriptor escribible (también en `fd_close_all`/`fd_close_cloexec` y al
  ejecutar `execve`). `rmdir` emite `DELETE_SELF`+`IN_IGNORED`; `umount` emite
  `UNMOUNT`+`IN_IGNORED`; el hook de cgroup2 sintetiza `IN_MODIFY` sobre
  `cgroup.events` al cambiar `populated`/`frozen`; `cgroup2::rmdir` avisa
  `Removed` para que el VFS emita los eventos de directorio. Los eventos se
  entregan por identidad de padre (hijos, con nombre) o del objeto (sin
  nombre).
- Límites de inotify: `IN_OPEN`, `IN_ACCESS` e `IN_CLOSE_NOWRITE` no están
  implementados; `close_range`, `dup2`/`dup3` sobre un destino abierto no
  emiten `IN_CLOSE_WRITE`, y los caminos por fd (`fchmod`, `fchown`,
  `futimens`, `fsetxattr`) no pasan por los hooks de ruta `IN_ATTRIB` (sí lo
  hacen las variantes por ruta). El shim de laboratorio que sustituía inotify
  por eventfd ya no es necesario.
- `memfd_create` instala un fichero tmpfs privado con `FdObject::File`; el
  descriptor soporta `read`/`write`/`lseek`/`ftruncate` y `F_ADD_SEALS`/
  `F_GET_SEALS` (`F_SEAL_WRITE` bloquea escrituras y `SHRINK`/`GROW` bloquean
  truncados). `MFD_HUGETLB` es `EINVAL`.
- `epoll_ctl` devuelve `EPERM` para ficheros regulares, directorios y `O_PATH`,
  como Linux; solo los ficheros anónimos de memfd se aceptan. Sin esta regla
  systemd añadía `/proc/self/mountinfo` a epoll y giraba al ser siempre
  legible.
- `EPOLLET` (bit 31 de `events`) es edge-triggered por registro: cada interés
  guarda `edge_seen`, `last_revents` y `last_counter` (bytes de pipe o contador
  de eventfd vía `PollState`/`fd_poll_state`), sin época global. El borde se
  entrega una vez, se rearma cuando `fd_poll_state` deja de ver readiness o con
  `EPOLL_CTL_MOD`; actividad en otro fd no lo rearma, y un contador que crece
  (pipe/eventfd con `POLLIN`) o decrece (con `POLLOUT`) cuenta como actividad
  nueva. `EPOLLONESHOT` desarma el interés tras entregar (aunque la readiness
  siga) y solo se rearma con `EPOLL_CTL_MOD`; el rearme por `MOD` borra el edge
  previo y reporta la readiness actual una vez. `epoll_create` (213) está
  implementado como `epoll_create1(0)` tras validar `size > 0`;
  `EPOLLEXCLUSIVE` y el anidamiento siguen sin implementar.
- `fchdir` (81) resuelve un `dirfd` real con `fd_dir_path`, exige directorio
  (`ENOTDIR`), rechaza fds cerrados (`EBADF`) o internos sin ruta (`EINVAL`),
  valida que la ruta quede dentro del `chroot` vigente (`ENOENT` fuera) y fija
  el cwd con la ruta global canónica.
- `splice` (275) mueve bytes entre `pipe -> fichero`, `fichero -> pipe` y
  `pipe -> pipe` en trozos de 4 KiB. Acepta `SPLICE_F_MOVE`/`NONBLOCK`/`MORE`/
  `GIFT` (los hints no copian menos); dos ficheros `EINVAL`; offsets explícitos
  solo en ficheros (`ESPIPE` en pipes), se actualizan junto con las posiciones
  y no avanzan si la transferencia falla; EOF devuelve lo asentado. Como
  `Pending` aún no tiene variante `Splice`, un pipe bloqueante que no puede
  progresar devuelve `EAGAIN` en vez de dormir; `tee` y `F_SETPIPE_SZ` siguen
  fuera.
- `mkdir` comprueba primero si el destino ya existe y devuelve `EEXIST`,
  incluida la raíz de un montaje (systemd hace `mkdir` sobre
  `/sys/fs/cgroup`). Así no consulta el montaje padre, que puede ser de solo
  lectura (sysfs).
- La API nueva de montaje (`fsopen`/`fsconfig`/`fsmount`/`move_mount` y
  `open_tree`/`mount_setattr`; `fsopen` acepta `tmpfs`/`proc`/`sysfs`) permite a
  `systemd-executor` montar el tmpfs de
  credenciales (`/run/credentials/<unit>`) con `nosuid,nodev,noexec`, aplicar
  `ro` con `CMD_RECONFIGURE`, abrir el directorio con
  `openat(mount_fd, ".")` antes de moverlo y consumir el fd en `move_mount`;
  `fspick` queda en `-EOPNOTSUPP`.
