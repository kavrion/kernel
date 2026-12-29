# VFS, montajes y nodos

[← Índice](../05-vfs-y-descriptores.md) · [Siguiente: Mutaciones, dirfd, xattrs y flock →](02-mutaciones-dirfd-xattrs-flock.md)

## Estado del VFS

El módulo `vfs` mantiene el registro de mounts y delega los descriptores en
`fd`:

```text
VFS: SpinLock<Vfs>                        registro de mounts (kernel-fs)
FD_TABLES: SpinLock<[Option<Box<FdTable>>; MAX_PROCESSES=2048]>
FdTable { slots: [Option<FdSlot>; FD_MAX=4096] }   tabla en heap por slot
FdSlot { object: Arc<SpinLock<FdObject>>, cloexec: bool }
FdObject = Console { read, write } | File(FileObject) | CharDevice(CharObject)
         | PipeRead(Arc<PipeReadEnd>) | PipeWrite(Arc<PipeWriteEnd>)
         | PipeDual(Arc<PipeDualEnd>)
         | PtyMaster(PtyEnd) | PtySlave(PtyEnd) | Epoll(Arc<EpollState>)
         | Eventfd(Arc<Eventfd>) | Timerfd(Arc<Timerfd>) | Socket(Arc<NetSocket>)
         | FsContext(FsContext) | Mount(MountFd) | Namespace(NamespaceFd)
FileObject { file: Box<dyn File>, path: Option<String>, flock_owner: Option<u64>,
             flock_key: Option<CacheId>, mountinfo_seen: u64 }
```

La implementación de servicios vive en `repos/services/src/fd/`: `table.rs`
(objetos, tabla, `SealSet`/`SealCodec` y helpers), `ops/` (init/copy/close/open/
read/write/lseek/stat/dup/cloexec, `fd_dir_path`, `fd_flock_target`), `mount.rs`
(`FsContext`/`MountFd` y la API nueva de montaje), `char.rs` (`fd_block_device`),
`namespace.rs` (`NamespaceKind`, `fd_setns`), `pipe.rs` (buffer y
extremos), `fifo.rs` (registro de FIFOs con nombre), `poll.rs` (readiness),
`epoll.rs` (intereses y recogida), `eventfd.rs` (`EventfdFlags`, contador y
wake), `timerfd.rs` (expiraciones monótonas), `flock.rs` (tabla global de
advisory locks) y `tests.rs` (host). `mod.rs` solo declara, re-exporta y
documenta el orden de locks. Las syscalls de xattrs y `flock` viven en el
dispatcher Linux (`repos/abi-linux/src/dispatch/xattr.rs` y `dispatch/flock.rs`);
la resolución `*at` en `repos/abi-linux/src/dispatch/fs/mod.rs`; el empaquetado
`getdents`/`dirent` está en `abi-linux/src/dispatch/fs/io.rs` (no existe
`fd/dirent.rs` en services).

`vfs::init()` es idempotente (`kernel_core::sync::Once`): monta un `Tmpfs` en
`/` (modo raíz neutral `TMPFS_DEFAULT_ROOT_MODE = 0o755`), crea el layout
neutral (`/etc`, `/tmp`, `/run`, `/bin`, `/overlay`, `/persist`, `/usr`, `/lib`,
`/lib64`, `/host`), monta el devtmpfs estático en `/dev`, deja `/proc` y `/mnt`
como targets para los montajes bajo demanda y monta la demo overlay de
`/overlay` (lower tmpfs con `hello.txt` y `dir/a`, upper/work tmpfs) con
`OverlayFs::new`; el resultado se registra como `kernel: overlay ok` o
`kernel: overlay error`. El layout Linux de arranque (dirs `/proc`, `/sys/fs/cgroup`,
applets, etc.), el montaje de FS virtuales y la inyección `mode=1777` en tmpfs
se instalan con `vfs::set_root_layout_hook`/`set_virtual_mount_hook` desde
`abi-linux/src/dispatch/fs/mount.rs`; el catálogo de nodos Linux de host de
tests vive en `services/src/vfs/state/test_support.rs` (producción vacía).
Antes del primer montaje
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
`pts`. No hay eventos hotplug ni `uevent` en el contenedor neutral: el registro
cambia el árbol de forma inmediata y la vista Linux de `/sys`/devfs publica sus
eventos. Los números de dispositivo fijos/dinámicos se consultan con
`fixed_device_numbers`/`char_device_numbers`/`block_device_numbers`, y
`stat`/`statx` de Linux codifican `st_dev`/`st_rdev` desde el empaquetado
neutral `kernel_fs::vfs::device_number` mediante `encode_linux_dev` de
`abi-linux/src/dispatch/fs/meta.rs`.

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
`dri/card0` (major 226, minor 0 por defecto) y `dri/renderD128` (major 226,
minor 128 por defecto) con un backend DRM de memoria o virtio-gpu; los nodos
sólo existen después de esa llamada y comparten el mismo backend. Los números
de nodo son configurables con `drm::set_node_numbers` y el perfil Linux los
instala desde `abi-linux/src/dispatch/io/drm/mod.rs`; master/auth, permisos de
render y revocación por VT viven en `abi-linux/src/dispatch/io/drm/master.rs`
con hooks neutrales de open/close/VT de `DrmFile`. `renderD128` nunca es master
(modeset, master y auth devuelven `EACCES`; solo core/GEM/dumb/ADDFB están en
su allowlist). Varios fds y `dup`/`fork` comparten el backend. Las rutas
`dri/card0`/`dri/renderD128` y el formateo sysfs de conectores/DPMS siguen en
`repos/services/src/drm/` (residual documentado). `repos/services/src/drm`
divide la implementación en backend (`backend.rs` + `backend/*`: dumb buffers
en frames contiguos, handles GEM/FLINK/OPEN con refcounts, propiedades/blobs y
validación atómica), estado por descriptor (`file.rs` + `file/{handles,modeset}.rs`),
propiedades/blobs (`props.rs`) y eventos vblank (`events.rs`); el dispatcher de
ioctls Linux vive en `repos/abi-linux/src/dispatch/io/drm/` (`gem`, `kms`,
`props`, `atomic`, `uapi`, `user`, `wire`, `syncobj`).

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
`MNT_DETACH` y `vfs::set_unmount_hook` permite al adaptador Linux limpiar
cgroup/fscontext. El montaje de `proc`/`sysfs`/`cgroup2`/`devpts`/`devtmpfs`
lo resuelven los hooks neutrales (`set_virtual_mount_hook`,
`set_mount_authorization_hook`, `set_mknod_authorization_hook`,
`set_capability_gate_hook`) implementados en `abi-linux/src/dispatch/fs/mount.rs`;
las vistas Linux completas viven en `abi-linux/src/linux_views/` y los
contenedores/fallbacks neutrales de `kernel-fs` quedan vacíos o mínimos.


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
[`06-virtio/01-blk.md`](../06-virtio/01-blk.md) y la documentación de `kernel-fs`.
