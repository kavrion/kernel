# 04 — IPC, terminal y /proc

Multiplexación de descriptores, futex privado, pipes bloqueantes, PTY con job
control, `/dev/tty` y `/proc` dinámico.

## poll, ppoll y epoll

`poll` (7), `ppoll` (271) y la familia `epoll` básica comparten `fd_poll`. El
array de `poll` es una secuencia de `struct pollfd` x86_64 de 8 bytes (`fd:
i32`, `events: i16`, `revents: i16`); `nfds > 1024` devuelve `-EINVAL` y un
array fuera de la ventana `-EFAULT`.

Readiness por objeto:

| Objeto | `revents` |
|---|---|
| consola | `POLLIN` si el fd tiene `read`, `POLLOUT` si tiene `write` |
| fichero/directorio/dispositivo de carácter | los bits `POLLIN`/`POLLOUT` solicitados: nunca bloquean |
| pipe de lectura | `POLLIN` si hay datos o EOF (sin writers) y `POLLHUP` si no quedan writers |
| pipe de escritura | `POLLOUT` si hay espacio y readers, `POLLERR`/`POLLHUP` si no quedan readers |
| fd cerrado | `POLLNVAL` |
| fd negativo | se ignora (`revents = 0`) |
| epoll anidado | no reporta readiness propia |

`POLLERR`/`POLLHUP` se reportan aunque no se pidieran. Un `poll`/`ppoll` sin
descriptores listos valida el deadline y bloquea el proceso con
`Pending::Poll`; `ppoll` ignora la máscara de señales. Un `epoll_create1` crea
un `FdObject::Epoll` con una lista de intereses `(fd, events, data)`; `dup` y
`fork` comparten el `Arc<EpollState>`, y `epoll_ctl` aplica `ADD`/`DEL`/`MOD`
con los errores `EBADF`/`EEXIST`/`ENOENT`/`EINVAL`. `epoll_wait`/`epoll_pwait`
recogen hasta `maxevents` (1..=1024), descartan los fds cerrados y escriben
`struct epoll_event` packed de 12 bytes; si no hay eventos duermen con
`Pending::Epoll`.

Los deadlines se expresan en ticks absolutos del LAPIC: `timeout` positivo se
redondea hacia arriba a ticks (`TIMER_TICKS_PER_SEC = 100`), `0` solo sondea y
un valor negativo espera indefinidamente. `process::pending::next_io_deadline`
permite al hook de salida mantener la CPU en `hlt` con interrupciones hasta el
primer vencimiento cuando no hay otra tarea `Runnable`, y
`wake_expired_io` despierta a los waiters al llegar el tick. En la finalización,
la readiness tiene prioridad sobre el deadline vencido: si llegaron datos
mientras se planificaba, se devuelven; si no, el deadline vencido devuelve 0 y
un wake espurio vuelve a `Blocked`. Cualquier señal entregable, incluidas las
que llegan mientras el proceso duerme en `poll`/`epoll`, cancela con `-EINTR`
antes de ejecutar el handler.

## futex privado y robust list

`syscall/futex.rs` implementa el subconjunto mínimo:

- `FUTEX_WAIT` valida `uaddr` con `read_user::<u32>` (ventana de usuario, sin
  desreferenciar fuera de ella), compara el valor con `val` y solo bloquea si
  coincide. La comparación pura (`futex_wait_on`) es testeable sin memoria de
  usuario real.
- La clave del waiter es `(slot del proceso, uaddr)`. El slot identifica el
  address space; `fork` da al hijo otro slot y copia las páginas, de modo que
  padre e hijo no comparten futex. Los hilos del mismo `tgid` sí comparten
  dominio. No hay futex compartido entre procesos distintos ni `MAP_SHARED`
  escribible.
- `FUTEX_WAKE` no necesita que el llamador comparta ni mapee `uaddr`: recorre
  `Pending::Futex` con la misma clave, despierta como máximo `val` slots
  `Blocked` (`val == 0` no despierta), los marca `Runnable` y devuelve cuántos
  cambió. Un waiter ya `Runnable` por un wake anterior no se cuenta dos veces.
- `WAIT_BITSET` exige `val3 != 0` (`EINVAL`) y acepta el timeout pero no lo
  usa; `WAKE_BITSET` usa el mismo wake que `WAKE`. `timeout != 0` en `WAIT`,
  `REQUEUE`/`CMP_REQUEUE`/`WAKE_OP`/`FD`, prioridad heredada y flags
  desconocidos devuelven `-ENOSYS`; `uaddr2` se ignora. No hay hrtimers.
- El wake no completa la syscall: el hook de planificación llama a
  `complete_pending`, que fija `rax = 0` o `-EINTR` y limpia el pending.

`set_robust_list(head, len)` valida `len == 24` (tamaño de
`struct robust_list_head` en x86_64), acepta `head == 0` y, si no es nulo,
comprueba que los 24 bytes caen en la ventana de usuario. Guarda `RobustList {
head, len }` en `Process`. `get_robust_list(pid, head_ptr, len_ptr)` solo
atiende al proceso actual (`pid == 0` o su PID), valida ambos punteros de salida
y escribe `head`/`len`. El fork deja la lista del hijo vacía. La lista **no se
recorre en `exit`**: los robust mutexes no se marcan como `EOWNERDEAD` todavía y
`set_tid_address` sigue siendo un stub que devuelve el PID.

## Pipes bloqueantes

Un `Pipe` se comparte con `Arc` y guarda `SpinLock<PipeState>`:

```text
buffer: VecDeque<u8>   capacidad PIPE_CAPACITY = 4096
readers: usize         extremos de lectura vivos
writers: usize         extremos de escritura vivos
closed: bool           readers == 0 && writers == 0
```

`FdObject` añade `PipeRead(Arc<PipeReadEnd>)` y
`PipeWrite(Arc<PipeWriteEnd>)`. Los FIFOs con nombre reutilizan estos mismos
objetos: `fd/fifo.rs` mantiene un registro por `CacheId` y adjunta extremos al
`Pipe` vivo (`Pipe::attach_read`/`attach_write`) o crea uno nuevo; el detalle
está en `05-vfs-y-descriptores.md`. `readers`/`writers` cuentan objetos de
extremo, no descriptores: `dup`/`dup2`/`dup3`/`fork` clonan el mismo `Arc` y el
`Drop` del último `Arc` decrementa el contador y despierta a los waiters del
otro lado. `O_NONBLOCK` vive en el extremo (equivalente a la open file
description): los duplicados lo comparten y `fcntl(F_SETFL)` lo actualiza.
`fd_stat` reporta `S_IFIFO|0o600`, `lseek` da `-ESPIPE`, `ioctl` `-ENOTTY` (no
es tty), `getdents` `-ENOTDIR` y `fd_access` informa de la dirección.

Flujo de bloqueo, wake y completado:

1. `sys_read` valida `ptr/len` y llama a `fd_read`. En un pipe vacío con
   writers, `PipeReadEnd::read` devuelve `WouldBlock` después de soltar el lock
   de la tabla y el del objeto. Si el extremo es no bloqueante, el syscall
   devuelve `-EAGAIN`; si no, `process::block_on_pipe_read` guarda
   `Pending::PipeRead { end, ptr, len }`, marca el proceso `Blocked` y el
   syscall devuelve 0. El hook de salida guarda el frame y elige otra tarea.
2. `sys_write` es simétrico con `Pending::PipeWrite` cuando el buffer está
   lleno y hay readers. Un write sin readers no bloquea: `fd_write` devuelve
   `-EPIPE` y encola `SIGPIPE` para el proceso actual.
3. Al escribir datos, `PipeWriteEnd::write` libera el lock del pipe y llama a
   `wake_pipe_waiters(pipe, Read)`, que toma `PROCESSES -> PENDING`, recorre la
   tabla por slot y marca `Runnable` los `Pending::PipeRead` cuyo
   `Arc::ptr_eq(end.pipe_arc(), pipe)` coincide. Al leer y liberar espacio (o
   al cerrar un extremo) se despierta el lado simétrico. Los waiters no se
   eliminan: el scheduler reintenta la operación.
4. `complete_pending` corre con `PROCESSES` bloqueada y CR3 del destino activo.
   Para `PipeRead`/`PipeWrite` comprueba primero una señal entregable
   (`pending_deliverable`) y cancela con `frame.rax = -EINTR`; si no, valida el
   buffer de usuario y reintenta la lectura/escritura. Con progreso fija
   `frame.rax` (bytes) y deja el proceso `Running`; EOF fija 0; `EPIPE` fija
   `-EPIPE` y encola `SIGPIPE` con `send_signal_in`; si sigue vacío/lleno,
   vuelve a `Blocked`, restaura el `Pending` y el scheduler elige otra tarea
   (bucle de `on_syscall_exit`/`on_timer`).
5. La variante de completion no llama al wake normal (tomaría `PROCESSES` de
   nuevo y se autobloquearía): usa `wake_pipe_waiters_locked` con la tabla ya
   bloqueada. Tras el progreso despierta al lado contrario para que su propio
   `complete_pending` pueda avanzar.

## PTY, job control y /dev/tty

`pty` implementa pares maestros/esclavos con `/dev/ptmx` y `/dev/pts/N`
(interceptados en `fd_open`). Cada par tiene dos colas de 4 KiB, `termios`,
`winsize`, `pgrp`, `sid`, modo canónico con eco, `ISIG`, EOF, `TOSTOP` y poll
readiness. `TIOCGPTN`/`TIOCSPTLCK` gestionan el maestro; `TIOCSCTTY` asigna el
par como terminal de control de la sesión y `TIOCNOTTY` lo retira. La E/S
bloqueante usa `Pending::PtyRead/PtyWrite`; el wake marca también `Poll`/
`Epoll`, que reevalúan readiness. Un `select`/`pselect6` traduce `fd_set` a
`fd_poll` (no bloquea; `poll`/PTY blocking cubren la espera). Los layouts de
`termios`/`termios2` y los códigos `ioctl` están en
`01-arranque-y-abi.md`.

Job control del esclavo:

- `/dev/tty` se resuelve en `fd_open` contra `process::current_tty()`, que
  consulta la tabla `CTTY` (`src/process/tty.rs`) indexada por el líder de la
  sesión; sin PTY cae al nodo de consola.
- Una lectura de fondo (sesión distinta o pgrp distinto del de primer plano)
  encola `SIGTTIN`; una escritura de fondo solo encola `SIGTTOU` si `TOSTOP`
  está activo. Si la señal está bloqueada o ignorada, la lectura devuelve
  `-EIO` y la escritura continúa.
- `TIOCSPGRP` exige que el pgrp pertenezca a la sesión del par; `TIOCSWINSZ`
  emite `SIGWINCH` al pgrp de primer plano si el tamaño cambió.
- `ISIG` consume `VINTR`/`VQUIT`/`VSUSP` y encola la señal al pgrp del par;
  `Ctrl-Z` detiene el grupo con `SIGTSTP`, y `jobs`/`bg`/`fg` de bash funcionan
  sobre `wait4(WUNTRACED|WCONTINUED)` y `SIGCONT`.
- `setsid` limpia el terminal de control; `TIOCSCTTY` exige ser líder de
  sesión y no robar un par asignado a otra sesión salvo `arg == 1`.

La consola con `ISIG` consume `0x03`/`0x1c`/`0x1a` y envía
`SIGINT`/`SIGQUIT`/`SIGTSTP` al pgrp de consola (fallback al proceso actual);
el byte no se devuelve y `read` falla con `-EINTR`, que el hook de salida usa
para entregar la señal. `Ctrl-C` mata un `cat` por defecto y ash recupera el
prompt con su handler.

## /proc dinámico

`ProcFs` consulta un `ProcBackend` registrado por el kernel para uptime,
meminfo, mounts, procesos, VMA, fds, cmdline, `exe` y `fd/N`; `/proc/self` es
un alias de directorio al pid actual. Sin backend mantiene el árbol estático de
fallback. `meminfo` usa frames libres y page cache (`PageCachePages`,
`PageCachePinned`, `PageCacheRefs`); algunos contadores (`PageTables`, `Buffers`,
`starttime`, RSS) son aproximados o cero.

## Límites de IPC y terminal

- `futex` solo cubre `WAIT`/`WAKE` y bitsets privados: sin futex compartido,
  `REQUEUE`, `WAKE_OP`, prioridad heredada ni timeouts (no hay hrtimers). La
  robust list se guarda pero no se procesa en `exit`; los hilos del mismo
  `tgid` comparten dominio, pero dos procesos distintos no.
- `poll`/`ppoll`/`epoll` bloquean con deadline, pero el timeout se mide en
  ticks del LAPIC sin calibrar (redondeo hacia arriba y hasta un tick de
  retraso); no hay `poll` con `POLLPRI`; `ppoll`/`epoll_pwait` ignoran la
  máscara de señales. La familia `epoll` es básica: sin `epoll_create` (213),
  `EPOLLET`, `EPOLLONESHOT`, `EPOLLEXCLUSIVE`, `eventfd` ni anidamiento; solo
  `epoll_create1`, `epoll_ctl` y `epoll_wait`/`epoll_pwait`.
- Los pipes usan un buffer único de 4 KiB (no `PIPE_BUF` atómico por
  escritor), contadores de extremos, `Pending::PipeRead`/`PipeWrite` y
  escrituras parciales; `readv`/`writev` no duermen sobre pipes, mientras que
  `poll`/`epoll` sí informan de datos y espacio libre. No hay `splice`/`tee`
  ni `F_SETPIPE_SZ`; los FIFOs con nombre reutilizan el mismo `Pipe` por inodo
  y no admiten `O_RDWR`. La tabla de 64 descriptores
  (`FD_MAX`, sin fds > 63) y los objetos de descriptor se detallan en
  `05-vfs-y-descriptores.md`.
- La consola y cada PTY tienen `winsize`, `termios`/`termios2`, `ISIG` y pgrp
  de primer plano reales, y la sesión tiene terminal de control
  (`src/process/tty.rs`). Ash/bash entran en job control sin el aviso
  `can't access tty`. `SIGTSTP` para el grupo y `SIGCONT` lo reanuda, así que
  `jobs`/`bg`/`fg` funcionan sobre `wait4(WUNTRACED|WCONTINUED)`. Las reglas de
  `setpgid` siguen simplificadas: no se comprueba que el hijo haya hecho
  `execve`. `/dev/pts/N` no aparece dinámicamente en readdir y no hay
  `siginfo` para las señales de control; el resto del ciclo (Ctrl-Z, `jobs`,
  `bg`, `fg`, Ctrl-C y `SIGWINCH`) está cubierto por `ptyjob`.
