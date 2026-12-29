# Histórico: F6, login serie y oleada de red

[← Índice](../11-deuda-y-limites.md) · [Anterior: Limitaciones actuales](02-limitaciones-actuales.md)

## F6: arranque de systemd y deuda viva (2026-12-13)

Cerrado:

- El EIO intermitente de virtio-blk era una lectura no atómica de `used.idx`:
  `DmaBuffer::read_u16` hacía dos cargas de byte y el tear desincronizaba la
  cola, corrompiendo metadatos y datos. Ahora la lectura es una única carga
  `volatile` de 16 bits alineada; la ruta alineada no emite fences por
  iteración y los llamadores ejecutan `fence(SeqCst)` al ver el cambio o tras
  el bucle, mientras el camino byte a byte solo queda para offsets impares.
  Stress de 10 rondas por virtio (KVM) y NVMe limpios. virtio-blk admite
  además peticiones de hasta 16 MiB mediante un búfer bulk opcional (layout de
  anillos intacto) y el adaptador ext4 cachea bloques de 4 KiB con read-ahead,
  inodos con `Weak<InodeSlot>` y directorios por montaje (`dir_cache.rs`, LRU de
  16384 entradas invalidada en mutaciones); las lecturas regulares por descriptor usan el page cache read-through si son
  menores de 128 KiB con read-ahead adaptativo y leen directas del inodo si son
  mayores o iguales (`LARGE_READ_BYPASS`), sin poblar el page cache.
- systemd 262 monta `/proc`, `/sys`, `/dev`, `/dev/pts`, `/dev/shm`, `/run` y
  cgroup2; `inotify`, `waitid`, `memfd_create` + `ftruncate` + `F_ADD_SEALS`,
  netlink `KOBJECT_UEVENT`, `epoll_ctl` con `EPERM` para ficheros regulares y
  `mkdir` con `EEXIST` sobre montajes están cubiertos.
- La cadena de ejecución ya funciona: capabilities/ambient caps, credenciales,
  `close_range`, `clone3` con pidfd y `vfork` con pila. Los generadores salen
  con 0 y `systemd-executor` executa `/proc/self/fd/9`. Antes de estos cambios
  los servicios morían en `EINVAL` antes de arrancar.

Estado del arranque (2026-12-14, imagen **release**; histórico: el corte
2026-12-17 baja a ~28 s de pared con `ext4_fs/dir_cache.rs`):

- `systemd 262` alcanza **Multi-User System** en KVM (~42 s de pared en
  contenedor) y `serial-getty@ttyS0` da login autologin root con shell
  interactiva en `/dev/ttyS0` en `F6_SYSTEMD_NOCONTAINER=1` (~60 s de pared).
  `filemap-smoke.py` es verde. El cuelgue del executor era un auto-deadlock del
  VFS en `fdinfo` (corregido con `mount_table_try`), y el del getty una espera
  de consola con `IF=0` (ahora `Pending::ConsoleRead` + sondeo UART).
- La imagen **release** es necesaria para el arranque completo: el perfil debug
  compila el kernel sin optimizar y multiplica por ~3 el tiempo de arranque.
- Se corrigieron ademas `st_dev`/`st_rdev` de `stat`/`statx`, `/dev/char` y
  `/dev/block` sinteticos en devtmpfs, `rt_sigqueueinfo`/`rt_tgsigqueueinfo`,
  `fchownat`/`utimensat` con `AT_EMPTY_PATH`, y las caches de inodos/bloques
  ext4 y el bulk DMA de virtio-blk.

Validado en las oleadas posteriores (release KVM, logs en `cache/f6/logs/`):

- **Servicios de usuario:** `dbus-broker`, `dm-event.socket`,
  `systemd-coredump.socket`, `/dev/log`, `ldconfig -X`, el lock de consola y el
  reloj/uptime calibrado funcionan; `shadow.service` dejó de fallar al añadir
  `ioprio_set/get`. `settimeofday` (164), `fadvise64` (221), `add_key` (248),
  `name_to_handle_at` (303), `bpf` (321), `copy_file_range` (326), `rseq`
  (334), `openat2` (437) y `setxattrat` (463) ya están despachados con
  validación y errores honestos (sin log de `ENOSYS`). Límites: `openat2`
  acepta `RESOLVE_*` de forma best-effort (sin resolución por dentry);
  `rseq` no registra estado real
  (`-EOPNOTSUPP`), `bpf`/`add_key`/`name_to_handle_at` responden
  `-EOPNOTSUPP`; `settimeofday` ajusta el epoch con granularidad de segundos y
  rechaza tiempos anteriores al origen monótono; `copy_file_range` trabaja solo
  entre ficheros regulares; `setxattrat` hereda la resolución de xattrs
  existente.
- **Sandbox real de systemd:** namespace de montaje por proceso
  (`unshare`/`setns` de `CLONE_NEWNS`), `open_tree` y `mount_setattr`, seccomp
  BPF clásico, `security.capability`/file capabilities y permisos POSIX DAC en
  VFS; `fsconfig` aplica `tmpfs mode=`/`size=`/`uid=`/`gid=`/`nr_inodes=`.
  UTS (`CLONE_NEWUTS`, `unshare`/`setns`, `/proc/.../ns/uts`,
  `sethostname`/`setdomainname`, hostname/domainname por namespace en
  `/proc/sys/kernel/`) está soportado; quedan `fspick` en `-EOPNOTSUPP`,
  propagación de montajes no-op, otros namespaces
  (`user`/`pid`/`net`/`ipc`/`cgroup`/`time`) `EINVAL`, `IDMAP`/user namespaces
  sin soporte y notificación de usuario de seccomp (`NEW_LISTENER`
  `-EOPNOTSUPP`).
- **cgroup2:** `memory.*`/`pids.*`/`cpu.*` basicos existen; el driver guarda
  owner/modo por directorio y atributo (delegación de systemd), filtra PIDs
  muertos/zombis en `cgroup.procs`, `pids.current` y `populated`, migra PIDs
  entre nodos, publica `0::<ruta>` en `/proc/<pid>/cgroup` (`PidCgroupHook` +
  `proc_backend`) con herencia por `ppid`; `cgroup.events` emite transiciones
  `populated`/`frozen` por hook (`set_event_hook`) y `rmdir` avisa `Removed`
  antes de soltar el nodo; los límites no se aplican y `cpu.stat` solo refleja
  contadores de `CgroupHandle` o el hook de CPU. `MAX_PROCESSES=256` y el
  aviso de `SIGCHLD` a signalfd evitan el agotamiento de la tabla con muchos
  servicios de usuario (p. ej. dbus-broker/pipewire).
- **inotify:** watches por identidad `(fs_key, ino)` con
  `DELETE_SELF`/`MOVE_SELF`/`IGNORED`/`UNMOUNT`/`Q_OVERFLOW`, `ONESHOT`/
  `EXCL_UNLINK`/`MASK_ADD`/`MASK_CREATE`/`ONLYDIR`/`DONT_FOLLOW`,
  `CLOSE_WRITE` en cierres (incluidos `close_all`/`close_cloexec`) y
  `ftruncate` como `MODIFY`. Faltan `IN_OPEN`/`IN_ACCESS`/`IN_CLOSE_NOWRITE`,
  `CLOSE_WRITE` en `close_range` y `dup2`/`dup3` sobre destino abierto, y
  `fchmod`/`fchown`/`futimens`/`fsetxattr` por fd no emiten `IN_ATTRIB` de
  ruta. El shim de laboratorio ya no es necesario (`F6_SYSTEMD_SHIM=0` y
  `WAYLAND_SMOKE_SHIM=0` por defecto).
- **Netlink:** `NETLINK_ROUTE` tiene provider conectado en
  `repos/services/src/net/route.rs` con inventario `lo` (ifindex 1, `ARPHRD_LOOPBACK`) +
  la NIC activa (`eth0`, ifindex 2), direcciones, rutas derivadas de la
  configuración de arranque y vecinos ARP; GETLINK/GETADDR/GETROUTE/GETNEIGH
  con filtros, ACK/DONE y ACK con el `nlmsg_pid` del emisor; NEW/SET/DEL de
  enlace/dirección/ruta/vecino con multicast a los grupos rtnetlink; el dispatch
  tolera padding de ceros y un último frame no alineado (iproute2); Ethernet
  físico ya no publica `IFLA_INFO_KIND=ether`; `SOL_NETLINK` booleano y
  `NETLINK_PKTINFO`/cmsg, `MSG_PEEK|MSG_TRUNC` y `NETLINK_GENERIC` mínimo de
  controlador; `IFINDEX` aparece en `/sys/class/net/*/uevent` y en el snapshot
  `NETLINK_KOBJECT_UEVENT`. El provider mantiene `lo` con overlay de flags y
  valida el enlace de la interfaz activa en las mutaciones, aunque el snapshot
  sigue derivado de la NIC y no hay FIB mutable con persistencia de rutas ni
  varias interfaces; sin multipath/`RTA_VIA`/`RTA_SRC`, TLVs de ACK extendido,
  rings RX/TX, `NETLINK_AUDIT` ni familias genéricas reales; la cola descarta
  el mensaje nuevo al llenarse; los sockets ICMP `SOCK_DGRAM`/`SOCK_RAW` ya
  funcionan (ping validado en QEMU); el sysctl
  `/proc/sys/net/ipv4/ping_group_range` (0644, `"low high"` en
  `0..=0x7fffffff`, por defecto `0 2147483647`) actualiza el rango efectivo;
  quedan los errores ICMP completos, el DNS externo verificable en el entorno
  y fuzzers.
- **DRM/KMS:** `/dev/dri/card0` y `/dev/dri/renderD128` (no master) con GEM,
  PRIME/dma-buf (`DRM_CAP_PRIME=IMPORT|EXPORT`, fds reales, mmap y handles
  compartidos), propiedades/blobs con `DRM_MODE_OBJECT_ANY`, plano primario,
  `MODE_ATOMIC`, `MODE_CLOSEFB`, `CRTC_GET_SEQUENCE`, `LIST_LESSEES` vacío y
  eventos vblank; `ADDFB2` acepta `DRM_MODE_FB_MODIFIERS` con `LINEAR (0)` y
  handles PRIME de GBM, el CRTC expone `GAMMA_LUT_SIZE`/`DEGAMMA_LUT_SIZE` a 0
  y los flips completados síncronamente encolan su `FLIP_COMPLETE` aunque haya
  eventos anteriores sin leer; sin cursor, flip asíncrono, modifiers con
  tiling, syncobj, leases operativas ni más de un plano primario a pantalla
  completa.
- **Entrada:** hasta ocho nodos `/dev/input/event0..7` (teclado, puntero y
  resto), cada descriptor abierto con su propia cola (los eventos se
  difunden a todos los clientes sin que un lector robe eventos a otro);
  virtio-input usa polling sin MSI-X y el fallback xHCI habilita MSI-X opcional
  (0x52) con IRQ y sondeo del event ring; evdev cubre `EVIOCGNAME/PHYS/UNIQ`,
  `PROP`, `GBIT` por tipo, estado key/LED/SW/SND/ABS, grab/ungrab y
  `EVIOCSCLOCKID`; sin repeat timer, LED output ni multitouch. El sysfs
  sintético de `kernel-fs` todavía publica solo `event0`/`event1` con
  capacidades fijas, por lo que dispositivos extra (p. ej. tableta) no se
  anuncian a udev/libinput.
- **Resto:** memfd sin hugetlb/`MFD_EXEC` real; KMA-M3 está integrado en el
  arranque y TPM 2.0 CRB tiene driver (`ACPI TPM2`, PCR 16, `/dev/tpm0`,
  `/sys/class/tpm/tpm0`); quedan hardware real, scheduler SMP real, aislamiento
  DMA estricto y CI del workspace. Secure Boot/TPM tienen smokes en QEMU/OVMF
  (`secureboot-smoke.py`, `tpm-smoke.py`); TPM 1.2, TIS, `/dev/tpmrm0`, log de
  eventos y sellado/atestación quedan fuera. Mesa y Wayland pasan en el
  laboratorio sin shim; no están cableados en `matrix-smoke.sh`.

## Login serie (`serial-getty@ttyS0`): hallazgos y estado (2026-12-14)

Preparación del camino de login serie con el drop-in
`serial-getty@ttyS0.service.d/autologin.conf` (`agetty --autologin root
--noreset --noclear --keep-baud ... - ${TERM}`). El inventario del rootfs, el
mapa de PAM/NSS y la verificación planificada están en
`repos/tests/docs/login-serie.md`.

Cubierto en este cambio (archivos permitidos):

- `repos/services/src/console.rs` + `repos/abi-linux/src/dispatch/io.rs`: la consola guarda
  `pgrp` y `sid`, implementa `TIOCSCTTY` (líder de sesión o `arg == 1` con
  `CAP_SYS_ADMIN`), `TIOCGSID`, `TIOCNOTTY` condicionado a la sesión dueña y
  `TCFLSH` validado; `TIOCVHANGUP` se acepta como no-op para
  `TTYVHangup=yes` de systemd.
- `repos/services/src/pty.rs` + `repos/abi-linux/src/dispatch/io.rs`: `flush_output`, `TCFLSH`
  (entrada/salida/ambas), `TIOCGSID`, `TIOCVHANGUP` y robo de `TIOCSCTTY` con
  `arg == 1` y `CAP_SYS_ADMIN`.
- `repos/abi-linux/src/dispatch/io.rs`: `fcntl(F_GETLK/F_SETLK/F_SETLKW)` valida fd y
  `struct flock` de 32 bytes (`l_type`/`l_whence`), y `F_GETLK` responde
  `F_UNLCK`; libc utmp/wtmp y `lckpwdf` dejan de fallar con `-EINVAL`. No hay
  tabla de conflictos POSIX; es una aproximación documentada.
- Vistas Linux en `repos/abi-linux/src/linux_views/proc/` (`mod.rs`,
  `process.rs`, `node_impl.rs`; contenedor neutral en `repos/fs/src/procfs.rs`):
  nodos sintéticos `/proc/<pid>/loginuid` (lectura `4294967295`, escritura
  decimal/`-1`, `truncate(0)`), `/proc/<pid>/uid_map` (contenido exacto del
  namespace inicial) y `/proc/<pid>/limits` (16 filas coherentes con
  `rlimit_for`). Limitación: `loginuid` guarda solo el último PID escritor
  (suficiente para una consola/pam_loginuid; una tabla por PID necesitaría un
  hook en `ProcBackend`).

Seguimiento (2026-12-14): cubierto en host

1. **devtmpfs `set_mode`/`set_owner`** (`repos/fs/src/devfs/mod.rs`): `DeviceMeta`
   con `AtomicU32` para `mode`/`uid`/`gid`; `set_mode` conserva los bits de tipo
   (`S_IFCHR`/`S_IFBLK`/`S_IFDIR`) y aplica `0o7777`, `set_owner` guarda
   `uid`/`gid`, y `mode()`/`uid()`/`gid()` los leen. Aplica a `DevInode`,
   `BlockInode` (compartido en `BlockEntry`), `CharInode` y `DevDirectory`
   (mapas `CHAR_META`/`CHAR_DIR_META` con limpieza en retirada/reset). Con esto
   `fchown`/`fchmod` de `agetty`/`login` sobre `/dev/ttyS0` no devuelven
   `ENOSYS`; el resto de mutaciones sigue en solo lectura (`write`/`truncate`
   `EROFS`, `create`/`mkdir`/`unlink`/`rmdir` `NotSupported`). Tests host en
   `devfs::tests` (19 tests).
2. **`PR_GET_DUMPABLE` (3)** (`syscall/misc.rs` + `syscall/mod.rs`): devuelve
   `1`; `PR_SET_DUMPABLE` sigue siendo no-op (no se modela el flag todavía).
3. **`getpriority`/`setpriority` (140/141)** (`syscall/process.rs` +
   `syscall/mod.rs`): validan `which` (`PRIO_PROCESS=0`, `PRIO_PGRP=1`,
   `PRIO_USER=2`), `who == 0` como el llamador, `ESRCH` sin coincidencias y
   `EINVAL` para selector o nice fuera de `-20..=19`; `getpriority` devuelve
   `20 - nice` (20 por defecto). El nice vive en una tabla lateral acotada de
   16 entradas por PID (para no cambiar `Process` en archivos fuera del
   alcance) y `fork`/`clone_thread` lo heredan con `inherit_priority`. No hay
   comprobación de `CAP_SYS_NICE` y el peso del scheduler sigue fijo en
   `NICE_0_LOAD`.
4. **`alarm`/`getitimer`/`setitimer` (37/36/38)** (`syscall/time.rs` +
   `syscall/mod.rs` + `process/sched.rs`): `ITIMER_REAL` por PID con deadline en
   nanosegundos monótonos del reloj calibrado (legible con `IF=0`) y tabla
   acotada de 16 entradas; `alarm(segundos)` reutiliza el mismo `ITIMER_REAL` y
   devuelve los segundos restantes redondeados hacia arriba;
   `setitimer`/`getitimer` usan `struct itimerval` (microsegundos), validan
   punteros y soportan intervalo. El periodo real de tick LAPIC se calibra una
   vez contra el reloj monótono para que los deadlines no despierten ~6x antes.
   `take_expired_timers` compara contra el reloj monótono y lo llaman `on_timer`
   (solo frame ring 3), `on_syscall_exit` y el bucle idle (que combina el
   deadline de alarma convertido a ticks nominales por `next_alarm_deadline`
   con `next_io_deadline`), y `mark_expired_alarms` encola `SIGALRM` directamente
   en la tabla sin asignar memoria en IRQ. `ITIMER_VIRTUAL`/`ITIMER_PROF` y otros
   selectores devuelven `EINVAL`; los timers no se heredan en `fork` (los
   one-shot se eliminan al vencer; un periódico de un PID muerto sigue
   rearmándose sin efecto visible en `mark_expired_alarms`).
5. **`vhangup` (153)** (`syscall/process.rs` + `syscall/mod.rs`): devuelve 0
   como no-op controlado; systemd ya usaba `ioctl(TIOCVHANGUP)`.
6. **`keyctl` (250)** (`syscall/misc.rs` + `syscall/mod.rs`): stub mínimo para
   `pam_keyinit`: `KEYCTL_GET_KEYRING_ID` y `KEYCTL_JOIN_SESSION_KEYRING`
   devuelven 0 (éxito sin keyring); `KEYCTL_REVOKE` y `KEYCTL_LINK` devuelven
   0; el resto `-ENOSYS`. No se dereferencian argumentos ni se persisten
   keyrings.

Pendiente para login serie (no bloqueante para autologin root):

- `PR_SET_DUMPABLE` no guarda el valor; `getpriority` no aplica permisos ni
  actualiza el peso del scheduler; los intervalos `ITIMER_VIRTUAL`/`ITIMER_PROF`
  no existen y un `alarm` mientras la tarea está bloqueada en una lectura de
  consola en ring 0 solo se entrega al volver a ring 3 o en el siguiente tick
  de usuario/idle.
- `devtmpfs` no comparte metadata entre montajes distintos (cada `DevFs::mount`
  reconstruye los nodos fijos) y sigue sin `create`/`mkdir`/`unlink`/`rmdir`;
  `/proc/sys/kernel/random/boot_id` ya existe; `libaudit` usa `NETLINK_AUDIT` y
  la consola ya aplica la disciplina canónica `ICANON`/`ECHO`/`ISIG` (incluido
  `Pending::ConsoleRead`), por lo que un login sin `--autologin` dispone de
  edición de línea y eco.

Verificación: `cargo test -p kernel --offline`, `cargo test -p kernel-fs
--offline` y `repos/tests/docs/login-serie.md` (comandos exactos de
`f6-rootfs-smoke.py` y smoke planificado de login).

## Oleada de red/arranque/integración: límites y pendientes (2026-12-17)

Cerrado en esta oleada:

- Netlink/route: dumps, ACK/DONE, mutaciones, grupos, opciones y
  `NETLINK_GENERIC`, ACK con el `nlmsg_pid` del emisor, provider de la NIC
  activa, tolerancia al padding de ceros/último frame no alineado de iproute2
  y retirada de `IFLA_INFO_KIND=ether` en Ethernet físico.
- Sysfs/uevent: `lo` (ifindex 1, `ARPHRD_LOOPBACK`) y `eth0` (ifindex 2) con
  `IFINDEX` en `/sys/class/net/*/uevent` y en el snapshot
  `NETLINK_KOBJECT_UEVENT`.
- Poll/epoll en hilos: `complete.rs`/`deadline.rs` usan `resource_slot_for`
  para resolver el líder; desaparecen el crash GLib/NetworkManager
  (`iks->is_bored`) y los falsos `POLLNVAL`.
- initramfs: `init.c` copia `/etc/resolv.conf` del initramfs a
  `/mnt/etc/resolv.conf` y fija el terminador NULL de `argv` (antes `execve`
  rc=-14).
- Consola/login/UTS/syscalls: disciplina canónica de consola (`ICANON`/`ECHO`/
  `ISIG`, `Pending::ConsoleRead`), `getrusage` (98), `openat2` con `RESOLVE_*`
  best-effort, namespaces UTS/mnt en `/proc/<pid>/ns`, resolución de paths
  mágicos/`access`, `/dev/tty0`, `fsopen` de `sysfs`, `getty@tty1`, hwdb
  pregenerado/enmascarado, branding Kavrion en `os-release`/`issue`/systemd y
  login x/kavrion con `zsh`.

Límites vigentes:

- `ping -c 1 127.0.0.1` y `ping -c 1 10.0.2.2` funcionan con sockets ICMP
  `SOCK_DGRAM` (usuario `x` y root) y `SOCK_RAW` (root);
  `/proc/sys/net/ipv4/ping_group_range` permite restringir o deshabilitar
  (`low > high`, p. ej. `1 0`) los sockets ping sin `CAP_NET_RAW`; quedan los
  errores ICMP completos y el DNS externo no se puede verificar en el entorno.
- LUKS y btrfs quedan fuera del MVP.
- `uname`/`hostnamectl` ya muestran Kavrion (`SYSNAME="Linux"`, release
  `0.1.0-kavrion`, `hostnamectl`: `Operating System: Kavrion`, `Kernel: Linux
  0.1.0-kavrion`; `uname -a` -> `Linux kavrion 0.1.0-kavrion #1 Kavrion 0.1.0
  x86_64 GNU/Linux`); systemd conserva el Warning/taint old-kernel benigno por
  la versión numérica `0.1.0` (< 5.14), con `sysname` fijo en `Linux` por
  compatibilidad.
- polkit y las ACL de journal tienen limitaciones.
- `getrusage` y `/proc/<pid>/stat` usan contabilidad aproximada: `utime` suma un
  tick calibrado en cada interrupción de timer en modo usuario y `stime` suma el
  tiempo de dispatch de cada syscall; `RUSAGE_CHILDREN`/`cutime`/`cstime` quedan a
  cero y no hay contabilidad por hilo separada del grupo. El log del kernel es un
  ring en RAM de 256 registros de 256 B sin persistencia; `/proc/kmsg` devuelve una
  foto no destructiva (journald usa `/dev/kmsg`), las escrituras de usuario en
  `/dev/console` no se capturan y `dmesg_restrict` está fijo en 0 para permitir
  `dmesg` sin privilegios. `journalctl -k` funciona como root (journald importa
  `/dev/kmsg`); el usuario sin grupo `systemd-journal`/ACL sigue sin permiso de
  lectura de los ficheros de journal hasta que packaging ajuste grupos o se
  soporte `system.posix_acl_access`. `openat2` aplica `RESOLVE_*` de forma best-effort y sin
  dentry cache global (ext4 tiene `DirCache` por montaje).
- Validación local: `cargo test --workspace --offline` (kernel 940, kernel-fs
  340, kernel-abi 45, ext4-ro 31), `cargo fmt --check`, clippy host+UEFI y tests
  de packaging OK; QEMU/OVMF final ~28 s hasta Multi-User, validación
  post-instalación superada (`polkit.service` falla en el perfil `core` mínimo
  por falta de `polkitd`, limitación conocida), sin crash GLib y solo
  `kernel: enosys 467` benigno (imagen
  `cache/live-test/install-target.qcow2`, log `cache/live-test/final4-serial.log`,
  ignorados por git); línea final de systemd `Startup finished in 250ms (kernel)
  + 24.897s (userspace) = 25.148s`.

Pendientes obligatorios del propietario:

1. Identidad del kernel: cerrada el 2026-12-17 (histórico: entonces en
   `kernel-abi/src/identity.rs`, hoy `repos/abi/src/identity.rs`; identidad de
   producto en `kavrion-abi` y `SYSNAME="Linux"` en
   `repos/abi-linux/src/identity.rs`).
2. Reducir el tiempo de arranque del kernel: cerrado el 2026-12-17 con la caché
   de directorios de ext4 (`repos/fs/src/ext4_fs/dir_cache.rs`, 16384 entradas
   LRU, invalidación en mutaciones; `Weak<InodeSlot>` y `readdir_inode`); QEMU
   pasa de ~41 s a ~28 s de pared (kernel ~0.25 s, userspace dominante).
3. Garantizar que `xinstall` instale todo lo que contempla (paquetes,
   servicios, bootloader, usuario, NetworkManager, perfiles/autoinstall) sin
   fallos silenciosos y con validación post-instalación: cerrado el 2026-12-17
   con `installer/validate.sh`, fallos fatales, NetworkManager por defecto y E2E
   `core` + autoinstalación `cidata` superadas.
