# eventfd, timerfd y orden de locks

[← Índice](../05-vfs-y-descriptores.md) · [Anterior: Mutaciones, dirfd, xattrs y flock](02-mutaciones-dirfd-xattrs-flock.md) · [Siguiente: Descriptores, sockets y FIFOs →](04-descriptores-sockets-fifos.md)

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
