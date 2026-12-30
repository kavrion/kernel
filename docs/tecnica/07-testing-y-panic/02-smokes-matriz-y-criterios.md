# Smokes, matriz y criterios

[← Índice](../07-testing-y-panic.md) · [Anterior: Panic y tests de host](01-panic-y-tests-host.md)

## Smokes de guest y matriz

### Boot, virtio y filesystems

- Boot test en QEMU/OVMF que espera `kernel: boot ok`, `kernel: syscall ok`,
  `kernel: processes ok` y `kernel: entering userland`; sin disco exige
  `kernel: virtio-blk none` y `kernel: virtio-rng none`.
- Smoke de la consola de framebuffer (`fbcon-smoke.py`): exige
  `kernel: fbcon ok width=... height=... cols=... rows=...` y el prompt
  `kernel> `, ejecuta `clear` y `echo FBCON_PROBE_12345` y comprueba el
  marcador de salida. No muestrea píxeles: la banda la cubren los tests de
  `kernel-gfx` y la línea media `cargo xtask screenshot`. La matriz lo ejecuta
  con `FBCON=1` y lo omite con `FBCON=0`, sin `python3` o si la entrada no es
  una ESP.
- Smoke virtio en QEMU/OVMF (`virtio-smoke.py`): añade un disco temporal de
  1 MiB (`KERNEL0!`) y `-device virtio-rng-pci,disable-modern=on`; exige
  `kernel: virtio-blk capacity=2048`,
  `kernel: virtio-blk sector0=0x000000004e52454b` y
  `kernel: virtio-rng ok`, y verifica que el disco no cambió.
- Smoke UDP sobre virtio-net (`net-smoke.py`): arranca QEMU/OVMF con
  `-device virtio-net-pci,disable-modern=on` y `-netdev user`, levanta un
  servidor UDP en `10.0.2.2:45678`, ejecuta el builtin `net` (bind efímero,
  `ping`) y exige `net: ok` y `net: status=0`. No necesita busybox.
- Smoke TCP cliente (`tcp-smoke.py`): mismo dispositivo y user-mode networking,
  servidor TCP de eco en `10.0.2.2:45679`; el fixture conecta, escribe `ping`,
  lee `pong` y exige `tcp: ok` y `tcp: status=0`. No necesita busybox.
- Adapter/ext4 en host: `block::BlockDevice` se prueba con un dispositivo de
  ceros (tamaño de bloque y forwarding) y `Ext4Fs::new` sobre una imagen no
  ext4 devuelve `Corrupted`; el mapeo `ext4_ro::Error -> KernelError` cubre
  `NotFound`, `ENOTDIR`, `EISDIR`, `NotSupported`, `Corrupted` y `NoMemory`.
- Smoke ext4 en QEMU/OVMF (`ext4-smoke.py`): crea una imagen de 16 MiB con
  `mkfs.ext4 -d` (`hello.txt` = `hello from ext4`, `subdir/`), arranca con
  `-device virtio-blk-pci,disable-modern=on,drive=disk`, exige
  `kernel: ext4 mounted`, `ls /mnt` (`hello.txt`, `subdir`),
  `cat /mnt/hello.txt` y `exit` (`kernel: userland exit status=0`). Si falta
  `mkfs.ext4`, se omite con aviso.
- Smoke de particiones (`partition-smoke.py`): crea dos imágenes de 32 MiB, MBR
  (`sfdisk`, tipo 83 en el sector 2048) y GPT (`sgdisk -n 1:2048:32767`), las
  formatea ext4 in-place con `mkfs.ext4 -E offset` y arranca con virtio-blk
  legacy. Exige `ls /mnt`, `cat /mnt/hello.txt` (`hello from partition`) y
  `partition-smoke: MBR OK`/`GPT OK`. Con busybox añade `bb stat -c %F
  /dev/vda1` (`block special file`), `bb stat -c %t:%T /dev/vda1` (0:0 es
  válido), `bb mount -n -t ext4 /dev/vda1 /mnt2` (montaje por fuente), `cat
  /mnt2/hello.txt` y `umount`; sin busybox omite solo esos checks. Requiere
  `sfdisk`, `sgdisk` y `mkfs.ext4`; si faltan, se omite con aviso.
- Smoke 9p RW (`9p-smoke.py`): arranca QEMU/OVMF con
  `virtio-9p-pci,disable-modern=on,mount_tag=host0` y un directorio temporal
  con `hello.txt` y `subdir/nested.txt`; la fase de lectura exige `ls /host`,
  `cat /host/hello.txt` (`hello from 9p`), `bb stat -c %F /host/hello.txt`
  (`regular file`), `cat /host/subdir/nested.txt` y el marcador `9p-ok`. Después
  entra en ash y crea `rw.txt`, `rwdir`, un symlink, un hard link, una FIFO y
  `trunc.txt`, renombra `rw.txt` a `moved.txt`, aplica `chmod 600` y
  `touch -d @1234567890`. Al cerrar QEMU verifica en el host el contenido `rw`,
  el modo `600`, el mtime `1234567890`, `nlink = 2` en el hard link, la FIFO, el
  directorio, `trunc.txt` vacío y la ausencia de `rw.txt`, `rm.txt` y `rwdir`.
  Necesita busybox (`bb` y `bb sh`); sin él el paso falla (no se omite).
- Smoke overlay en QEMU/OVMF (`overlay-smoke.py`): valida la demo `/overlay`
  (lower tmpfs read-only con `hello.txt` y `dir/a`, upper/work tmpfs). Exige
  `ls /overlay` (`hello.txt`, `dir`), `cat /overlay/hello.txt`
  (`hello from overlay`), copy-up con `echo new > /overlay/new.txt` y
  `cat /overlay/new.txt` (`new`), `ln -s hello.txt /overlay/link` con
  `readlink`/`stat -c %F` (`hello.txt`, `symbolic link`), `chmod 640` y
  `chown 1000:1000` sobre el fichero lower con `stat -c %a` (`640`) y
  `stat -c %u:%g` (`1000:1000`), `touch -d @1234567890 /overlay/dir/a` con
  mtime visible en `stat`, `busybox setfattr -n user.k -v v` y
  `setfattr -x user.k` (`xattr-ok`) tras copy-up, `ln /overlay/hello.txt
  /overlay/hard` con `stat -c %h` (`2` y luego `1` tras `rm`),
  `mv /overlay/new.txt /overlay/moved` con `cat` del nuevo nombre y ausencia
  del anterior (`rename-ok`), whiteout con `rm /overlay/hello.txt` y
  `cat /overlay/hello.txt` con ENOENT, y el cierre de ash/shell con
  `bb: status=0` y `kernel: userland exit status=0`. Necesita el fixture
  busybox (`bb sh`); si falta, se omite con aviso. Limitaciones del driver:
  sin ACLs, opaque dirs, redirect ni workdir real; el rename de directorios
  devuelve `EXDEV` y los alias lower no copiados no se unifican. El copy-up
  cubre datos, modo, owner, `atime`/`mtime` y xattrs de ficheros y symlinks;
  la cadena de directorios copia modo, owner y tiempos, pero no sus xattrs.
- Smoke de metadatos y enlaces (`fsmeta-smoke.py`): con busybox ejecuta
  `mkdir -p`, `dd`, `ln`, `ln -s`, `chmod 600`, `chown 1000:1000`, `mv`,
  `stat -c %a:%u:%g:%h`, `stat -c %F`, `readlink` y `touch -d @1234567890`
  sobre `/tmp/fsmeta`; exige `600:1000:1000:2`, `symbolic link`, el target `a`
  y `1234567890`. Necesita busybox y se ejecuta por defecto en la matriz
  (`FSMETA=1`).
- Smoke de `dirfd` real (`fsat-smoke.py`): el fixture `/bin/fsat` abre `/tmp`
  con `O_RDONLY|O_DIRECTORY` y ejecuta `openat`, `newfstatat`, `mkdirat`,
  `symlinkat`, `readlinkat`, `linkat`, `renameat`, `fchmodat`, `fchownat`,
  `utimensat` y `unlinkat` relativos a ese descriptor; comprueba `EBADF` con
  el fd cerrado, `ENOTDIR` con un fichero y que una ruta absoluta ignora un
  `dirfd` inválido. Exige `fsat: ok` y `fsat: status=0`; se ejecuta por
  defecto (`FSAT=1`).
- Smoke de xattrs y `flock` (`xattrflock-smoke.py`): el fixture
  `/bin/xattrflock` ejercita `fsetxattr`/`fgetxattr`/`flistxattr`/
  `fremovexattr` y las variantes de ruta, `CREATE`/`REPLACE`, `ENODATA`,
  `LOCK_SH`/`LOCK_EX`/`LOCK_NB`/`LOCK_UN`, el `dup` que conserva el owner y el
  bloqueo real de un hijo que despierta cuando el padre libera. Exige
  `xattrflock: ok` y `xattrflock: status=0`; se ejecuta por defecto
  (`XATTRFLOCK=1`).
- Smoke de `mknod`/FIFOs (`mknod-smoke.py`): el builtin `mknod` hace fork de
  `/bin/mknod`, que crea `/tmp/mknod`, una FIFO y ficheros regulares, comprueba
  los tipos con `newfstatat` y hace I/O no bloqueante sobre la FIFO. Exige
  `mknod: ok` y `mknod: status=0`; se ejecuta por defecto en la matriz
  (`MKNOD=1`) y no necesita busybox.

### xpm y overlay persistente

- Smoke local de `xpm` (`xpm-smoke.py`): ejecuta
  `bb sh /usr/opt/xpm/xpm-local.sh`, que instala un paquete `.xp` pequeño
  generado por xpkq en `/tmp/xpmsmoke/root` y exige `xpm 0.1.1`,
  `XPM-VERSION=0`, `XPM-INSTALL=0`, el symlink
  `xaudit-link -> xaudit-hello` y el payload. Usa el binario `xpm` 0.1.1 prístino
  (8.5 MiB, `ET_DYN` PIE) y valida el camino de `fsync`; el binario, las libs y
  el paquete viven en la caché externa del workspace (`cache/xpm/xpm-local`), no
  se versionan. Se ejecuta por defecto (`XPM=1`) y se omite con aviso si falta la
  caché.
- Smoke HTTP de `xpm` (`xpm-net-smoke.py`, F3.2-a): genera un repositorio
  temporal desde `cache/xpm/xpm-local`, lo sirve por HTTP en
  `0.0.0.0:45680`, arranca QEMU/OVMF con virtio-net legacy y user-net e inyecta
  `usr/opt/xpm/xpm-net.sh` en una copia temporal del initramfs. El guest ejecuta
  `xpm -Sy` (descarga `xaudit.db`) y `xpm -Ss xaudit-hello`, y el smoke exige
  `XPM-NET-SYNC=0`, `XPM-NET-SEARCH=0`, la entrada
  `xaudit/xaudit-hello 1.0.0-1` y `XPM-NET-SMOKE-DONE`. Requiere busybox y el
  bundle `cache/xpm/xpm-local`; se ejecuta por defecto (`XPMNET=1`) y se omite
  con aviso si falta alguno. No cubre la descarga/instalación de paquetes, que
  sigue fallando después de la extracción, ni TLS/GPG.
- Smoke de overlay persistente (`persist-smoke.py`): arranca QEMU dos veces
  contra el mismo directorio exportado por virtio-9p; la primera sesión escribe
  `persist-ok` en `/persist/file.txt` con `bb sh` y la segunda lo lee de vuelta.
  Entre ambas, el host comprueba `root/upper/file.txt` y que `root/lower` no
  cambió. Exige `kernel: persist overlay ok`, `persist-ok` y `ls /persist`;
  necesita busybox y se ejecuta por defecto (`PERSIST=1`), omitiéndose con aviso
  si falta el fixture.

### Multiplexación, memoria y job control

- Smoke `poll`/`epoll` en QEMU/OVMF (`poll-smoke.py`): ejecuta el fixture
  `/bin/polltest`, que crea un pipe, deja al hijo girando en ring 3 y se
  bloquea en `poll(read_fd, POLLIN, -1)` hasta la escritura; verifica el
  payload y repite con `epoll_create1`/`epoll_ctl(ADD)`/`epoll_wait(-1)`
  comprobando `events` y `data`. Exige `poll ok`, `epoll ok` y
  `poll: status=0`; no necesita busybox. Limitaciones: timeout en ticks sin
  calibrar, sin `EPOLLEXCLUSIVE` ni anidamiento (`epoll_create` sí está);
  `EPOLLET` y
  `EPOLLONESHOT` están cubiertos por tests host (`fd/epoll.rs`,
  `syscall/f6_tests.rs`, `syscall/f6_epoll_tests.rs`); `ppoll` aplica la
  máscara temporal y la restaura, con tests unitarios de cambio/restauración y
  de `complete_poll` (las señales cancelan con `EINTR`). Eventfd tiene tests de
  host propios y no se añade al fixture `polltest`.
- Smoke `filemap` en QEMU/OVMF (`filemap-smoke.py`): mapea `/hello.txt`
  (tmpfs) y `/usr/bin/hello-dyn` (`CpioFs`) con `mmap` file-backed; exige
  `filemap: ok`, `filemap: status=0` y, cuando el `CpioFs` está presente,
  `filemap: share ok` (las páginas RO de `CpioFs` se comparten desde la page
  cache). El fixture histórico `filemap.rs` aún espera `EINVAL` de
  `MAP_SHARED|PROT_WRITE` sobre `/hello.txt` (tmpfs), por lo que debe
  actualizarse en `kernel-tests` ahora que tmpfs declara `shared_writable`.
- Smoke `job` en QEMU/OVMF (`job-smoke.py`): el fixture `/bin/job` para un hijo
  girando con `SIGSTOP`, lo reporta con `wait4(WUNTRACED)`, lo reanuda con
  `SIGCONT`, comprueba `WCONTINUED`, lo vuelve a parar y lo mata con `SIGKILL`.
  Exige `job: ok` y `job: status=0`.
- Smoke `ptyjob` en QEMU/OVMF (`ptyjob-smoke.py`): abre `/dev/ptmx`, desbloquea
  y numera el esclavo, ejecuta `bash -i` tras `setsid` + `TIOCSCTTY` y maneja
  Ctrl-Z, `jobs`, `bg`, `fg`, Ctrl-C, `SIGWINCH` y `exit`; exige
  `ptyjob: ok` y `ptyjob: status=0`. Necesita la closure de bash en la imagen.

### Shell interactiva y ash

- Smoke interactivo en QEMU/OVMF (`interactive-smoke.py`): `ls`,
  `cat /hello.txt`, `pid` (pid 1), `fork` (child pid 2 y
  `wait pid=2 status=7`), `run` (`hello from exec` y `run: status=0`) y `exit`
  (`kernel: userland exit status=0`). Con `BUSYBOX=1`: banner, `bb echo hello`,
  `bb cat /hello.txt` y `bb ls /` pasan; `bb ls /` imprime
  `dev etc hello.txt motd tmp` y termina con `bb: status=0`. El diagnóstico
  interactivo `bb sh` comprueba `ls /`, `cat /hello.txt`, `pwd`, `cd /tmp`,
  `pwd` y `exit` (`bb: status=0` + `kernel> `); el flujo de applets ya no
  registra `sendfile` (40). `build.sh` instala cada applet útil como symlink
  relativo a busybox (`bin/ls -> busybox`, `bin/cat -> busybox`, ...) y
  `execve` los resuelve. El camino corto `ls /` de ash sigue respondiendo
  `sh: ls: not found`: este BusyBox no lleva `FEATURE_SH_STANDALONE` y ash
  busca el comando en el `PATH` con `stat` contra el VFS/tmpfs, que no expone
  `/bin`; el initramfs solo se consulta en `execve`. Tras `/bin/ls /` ash
  recupera el prompt porque el hijo exit marca `SIGCHLD`, el padre se despierta
  de `rt_sigsuspend`, el handler de busybox se ejecuta y `rt_sigreturn`
  restaura el contexto. El builtin `bb ls /` de la shell del kernel también
  lista `hello.txt` porque ejecuta el applet directamente. `ash-smoke.py`
  añade las redirecciones
  `echo redir > /tmp/redir`, `cat /tmp/redir`, `echo x > /dev/null`,
  `cat /dev/null` (sin salida), `ls -l /hello.txt` (modo `-rw-r--r--` y
  tamaño 17) y `ls /dev` (`null` y `zero`); además falla si ash imprime el
  aviso de tty. Con `mount -t proc proc /proc` + `umount /proc` ya no aparece
  `kernel: enosys 89`: `readlink` (89/267) está implementado.

### Matriz de smokes

| Smoke | Cobertura principal | Marcador exigido |
|---|---|---|
| `boot-smoke.sh` | Arranque UEFI, framebuffer, memoria, paging, ACPI/APIC, timer y prompt | `kernel: boot ok`, `kernel: syscall ok`, `kernel: processes ok`, `kernel: entering userland` |
| `interactive-smoke.py` | Shell, VFS, `fork`/`wait`, `execve`; con `BUSYBOX=1`, busybox y ash | `kernel> `, `run: status=0`, `kernel: userland exit status=0`, `bb: status=0` |
| `ash-smoke.py` | Ash con job control, redirecciones, `ls -l`, pipes, `/dev/null` y procfs | Salida esperada de ash y ausencia del aviso de tty |
| `signal-smoke.py` | Handler, `rt_sigreturn`, `SIG_IGN`, `kill` y Ctrl-C sobre ash | Código de salida 0 |
| `poll-smoke.py` | `poll` bloqueante y `epoll_create1`/`epoll_ctl`/`epoll_wait` | `poll ok`, `epoll ok`, `poll: status=0` |
| `preempt-smoke.py` | Preempción por timer con un bucle de usuario sin syscalls | Código de salida 0 |
| `fpu-smoke.py` | Estado FPU/SSE2 por tarea a través de syscalls y preempción | Código de salida 0 |
| `high-smoke.py` | Región alta de 4 GiB, `mmap`/`mprotect`/`munmap`, W+X anónimo privado y transiciones `mprotect`, `EFAULT` y `SIGSEGV` | Código de salida 0 |
| `filemap-smoke.py` | `mmap` file-backed de tmpfs y `CpioFs` | `filemap: ok`, `filemap: status=0`, `filemap: share ok` con `CpioFs` |
| `dyn-smoke.py` | `PT_INTERP`/ld.so con `/usr/bin/hello-dyn` | Código de salida 0 |
| `bash-smoke.py` | Bash y coreutils dinámicos con pipes | Código de salida 0 |
| `pty-smoke.py` | `/dev/ptmx`, `/dev/pts/N` y `bash -i` | Código de salida 0 |
| `job-smoke.py` | `SIGSTOP`, `WUNTRACED`, `SIGCONT`, `WCONTINUED` y `SIGKILL` | `job: ok`, `job: status=0` |
| `ptyjob-smoke.py` | Job control PTY con `bash -i`, Ctrl-Z, `jobs`, `bg`, `fg`, Ctrl-C y `SIGWINCH` | `ptyjob: ok`, `ptyjob: status=0` |
| `pthread-smoke.py` | `pthread_create`/join, mutex y condición con glibc | Código de salida 0 |
| `virtio-smoke.py` | virtio-blk legacy de lectura y virtio-rng | `kernel: virtio-blk capacity=2048`, `kernel: virtio-blk sector0=0x000000004e52454b`, `kernel: virtio-rng ok` |
| `net-smoke.py` | virtio-net legacy, pila ARP/IPv4/UDP y socket UDP contra QEMU user-mode | `net: ok`, `net: status=0` |
| `tcp-smoke.py` | cliente TCP (handshake, datos y FIN/RST) contra un servidor de eco de QEMU user-mode | `tcp: ok`, `tcp: status=0` |
| `ext4-smoke.py` | ext4 read-only real en `/mnt` | `kernel: ext4 mounted`, `ls /mnt`, `cat /mnt/hello.txt`, `kernel: userland exit status=0` |
| `9p-smoke.py` | virtio-9p legacy y 9P2000.L RW en `/host`: lectura, create/mkdir/symlink/hard link/FIFO/rename/chmod/truncate y verificación en el host | `hello from 9p`, `nested`, `regular file`, `9p-ok`; host con `moved.txt`, modo `600`, mtime `1234567890`, `nlink = 2` y sin nombres viejos |
| `partition-smoke.py` | MBR/GPT, `PartitionDevice` y ext4 en la primera partición; con busybox, `/dev/vda1` como block special file y montaje por fuente en `/mnt2` | `partition-smoke: MBR OK`, `partition-smoke: GPT OK`, `hello from partition`; con busybox `block special file` y `0:0` |
| `overlay-smoke.py` | Overlay en `/overlay`: copy-up, edición, symlink, chmod/chown/touch, xattrs, hard links/`nlink`, rename de ficheros y whiteout | `ls /overlay`, `cat /overlay/hello.txt`, `symbolic link`, `640`, `1000:1000`, `xattr-ok`, `2`/`1` (`%h`), `rename-ok`, `bb: status=0`, `kernel: userland exit status=0` |
| `fsmeta-smoke.py` | tmpfs: `mkdir -p`, `dd`, `ln`, `ln -s`, `chmod`, `chown`, `mv`, `stat`, `readlink` y `touch` | `600:1000:1000:2` (chmod/chown/hard link), `symbolic link`, `a` (readlink), `1234567890` (utimensat) |
| `mknod-smoke.py` | `mknod`/`mknodat` y FIFOs: fichero regular vacío, FIFO, `newfstatat` e I/O no bloqueante | `mknod: ok`, `mknod: status=0` |
| `fsat-smoke.py` | `dirfd` real: `openat`/`newfstatat`/`mkdirat`/`symlinkat`/`readlinkat`/`linkat`/`renameat`/`fchmodat`/`fchownat`/`utimensat`/`unlinkat` | `fsat: ok`, `fsat: status=0` |
| `xattrflock-smoke.py` | xattrs `user.*` y `flock` con `LOCK_NB`, `dup` y wake padre/hijo | `xattrflock: ok`, `xattrflock: status=0` |
| `xpm-smoke.py` | Instalación local con el binario `xpm` 0.1.1 en `/tmp/xpmsmoke/root`: versión, `install`, symlink y payload | `xpm 0.1.1`, `XPM-VERSION=0`, `XPM-INSTALL=0`, `xaudit-link -> xaudit-hello`, `payload` |
| `xpm-net-smoke.py` | HTTP xpm: `-Sy` descarga `xaudit.db` y `-Ss` busca `xaudit-hello` contra un mirror local en QEMU user-net; no cubre instalar paquetes | `XPM-NET-SYNC=0`, `XPM-NET-SEARCH=0`, `xaudit/xaudit-hello 1.0.0-1`, `XPM-NET-SMOKE-DONE` |
| `persist-smoke.py` | Overlay persistente `/persist` sobre 9p RW: escritura en el primer arranque, comprobación en `root/upper/file.txt` y lectura tras el reinicio | `kernel: persist overlay ok`, `persist-ok`, `ls /persist` |
| `iommu-smoke.py` | Inventario ACPI y DMAR: arranque q35 con `-device intel-iommu` y segundo arranque sin él | `kernel: acpi tables=N dsdt=yes|no ssdt=N`, `kernel: iommu dmar units>0` con IOMMU y `none`/ausencia sin él; sin `acpi error`/`iommu error` |
| `matrix-smoke.sh` | Orquesta todos los anteriores (TCG, KVM si existe; la captura de pantalla se valida aparte) | Resultado agregado de la matriz |

La matriz completa de scripts, variables (`NET`, `TCP`, `EXT4`, `PARTITION`,
`DYN`, `BASH`, `PTY`, `PTYJOB`, `PTHREAD`, `FSMETA`, `FSAT`, `XATTRFLOCK`,
`MKNOD`, `NINEP`, `XPM`, `XPMNET`, `PERSIST`, etc.), fixtures y requisitos de
QEMU/OVMF vive en
[`repos/tests/qemu/README.md`](../../../../tests/qemu/README.md). Los fixtures
fuente Linux x86_64 están en `repos/tests/userland/linux/`;
`repos/tests/userland/build.sh` está gateado: por defecto sale con rc=2 y solo
compila/empaqueta con `KAVRION_ABI=linux` o
`KAVRION_BUILD_LINUX_FIXTURES=1`. En la última pasada (2026-12-29) no se
re-ejecutaron smokes QEMU/libvirt/E2E, ISO, `mkxiso` ni `xpm`/`xpkg`/`xpm-aur`;
sí se verificó el gate rc=2 y el build explícito con `KAVRION_ABI=linux`.

## Criterios de aceptación

- `cargo test -p kernel` pasa; el workspace mantiene sus tests de
  `kernel-core` para `clone`/`clear` con hojas `SHARED` y `PROT_NONE` altas.
- El boot test encuentra `kernel: boot ok`, `kernel: syscall ok`,
  `kernel: processes ok` y `kernel: entering userland`; sin disco exige
  `kernel: virtio-blk none` y `kernel: virtio-rng none`, sin NIC
  `kernel: virtio-net none` y `kernel: net none`, y sin 9p `kernel: 9p none`.
- `net-smoke.py` exige `net: ok`/`net: status=0` y `tcp-smoke.py`
  `tcp: ok`/`tcp: status=0`, con los puertos 45678/45679 libres en el host.
  `9p-smoke.py` exige los marcadores de `/host` y la verificación del share en
  el host tras QEMU; `partition-smoke.py` exige `MBR OK`/`GPT OK` y, con
  busybox, `block special file`.
- Los smokes de cada dominio exigen sus marcadores explícitos; la matriz
  omite con aviso los pasos cuyo fixture opcional falta (`pthread`,
  `mkfs.ext4`, `sfdisk`/`sgdisk`, `cache/xpm`, etc.). Sin busybox, `overlay`,
  `xpm-net` y `persist` se omiten pero `fsmeta` y `9p` fallan; `partition` omite
  solo los checks de `/dev/vda1`. `net`, `tcp`, `fsmeta`, `fsat`, `xattrflock`,
  `mknod`, `partition`, `9p`, `xpm`, `xpm-net` y `persist` se ejecutan por
  defecto (`NET=1`, `TCP=1`, `FSMETA=1`, `FSAT=1`, `XATTRFLOCK=1`, `MKNOD=1`,
  `PARTITION=1`, `NINEP=1`, `XPM=1`, `XPMNET=1`, `PERSIST=1`) y se omiten con el
  valor `0`.
- `xpm-smoke.py` exige los marcadores de versión, instalación, symlink y
  payload; `xpm-net-smoke.py` exige `XPM-NET-SYNC=0`, `XPM-NET-SEARCH=0`, la
  entrada `xaudit/xaudit-hello 1.0.0-1` y `XPM-NET-SMOKE-DONE` (sin cubrir la
  instalación de paquetes por HTTP); `persist-smoke.py` exige
  `kernel: persist overlay ok` y la lectura del fichero tras el segundo arranque.
  `iommu-smoke.py` exige `kernel: acpi tables=`, `kernel: iommu dmar units>0`
  con `-device intel-iommu` y `none`/ausencia sin él, sin `acpi error` ni
  `iommu error`; con `IOMMU=1` la matriz lo ejecuta.
  La última matriz funcional completa (TCG y arranque KVM, incluidos `xpm`,
  `xpm-net`, `persist`, `NET`, `TCP` y `NINEP`) quedó en verde; la captura de
  pantalla se valida aparte.
- `dyn`, `bash`, `pty` y `ptyjob` fallan con un mensaje claro si la imagen no
  lleva la closure dinámica.
- Los tests de host no tocan UART, CR3 ni frames reales; los smokes se
  ejecutan fuera de este repo con la ESP preparada.
- Siguen pendientes los tests de syscall en guest y el stress de 24 h.
