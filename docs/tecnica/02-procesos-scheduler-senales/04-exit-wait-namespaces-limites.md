# exit, wait, namespaces y límites

[← Índice](../02-procesos-scheduler-senales.md) · [Anterior: execve, TLS y stack SysV](03-execve-tls-stack.md)

## exit y wait4

`exit(status)` marca el proceso actual como `Zombie`, guarda el estado neutral
`ProcessExitStatus::Exited { code }` (el truncado POSIX `(status & 0xff) << 8`
se aplica en `abi-linux/src/dispatch/process.rs`), limpia su `Pending` y pone
`SIGCHLD` pendiente en el padre (por PPID). Si el padre está `Blocked` en `rt_sigsuspend`, tiene
handler real y `SIGCHLD` no está bloqueado, pasa a `Runnable`; también despierta
un `Pending::SignalWait` de `rt_sigtimedwait` cuyo `mask` incluye `SIGCHLD`.
Además, si el
padre tiene `Pending::Wait` y su filtro de PID acepta al hijo que salió, también
se despierta. El zombie no se cosecha aquí. La muerte por señal hace lo mismo,
guarda `señal` en los 7 bits bajos (`+0x80` si core), limpia pending/acciones,
`Pending` y el terminal de control del slot, y suelta los pins de sus VMAs con
`reset_slot`. PID 1 escribe una sola vez
`kernel: userland exit status=<status>` con el código original. El hook detecta
el zombie, cierra sus fds fuera del lock y cambia de tarea; si PID 1 sale y no
queda nadie, el CPU se detiene.

Dos reglas POSIX evitan la acumulación de zombis:

- Si el padre fijó `SIGCHLD` explícitamente a `SIG_IGN` o incluyó
  `SA_NOCLDWAIT` (como hace Hyprland para sus `exec_cmd`), el hijo no se
  conserva como zombi: `discard_slot` libera el slot, devuelve su pila al heap,
  suelta los pins de VMA y encola el root para destruirlo tras el cambio de CR3
  (`DEFERRED_ACTIVE_REAP`). Los fds de una muerte por señal se cierran en el
  hook de planificación mediante `DEFERRED_FD_CLOSE`. El `SIGCHLD` por defecto
  no auto-cosecha: solo la acción explícita `SIG_IGN` o `SA_NOCLDWAIT`.
- Al terminar el grupo de un padre, `reparent_children` pasa sus hijos vivos (y
  zombis pendientes) a PID 1; los zombis reparentados reciben el aviso normal
  para que `wait4`/`waitid` de systemd los coseche. Así los nietos de un
  proceso que muere sin esperar no quedan huérfanos con un `ppid` ya inexistente.

`wait4(pid, status, options, rusage)` solo considera hijos del proceso actual:

- `pid > 0` el exacto, `pid == -1` cualquiera, `pid == 0` el pgrp del llamador
  y `pid < -1` el grupo `-pid`.
- Si encuentra un zombie, valida `status_ptr`, libera el slot, suelta los pins
  de sus VMAs, encola o destruye su address space (según la ruta) y escribe el
  wait status crudo en 4 bytes little-endian; devuelve el PID.
- Con `WUNTRACED` y un hijo `Stopped` no reportado, devuelve
  `señal << 8 | 0x7f` y marca `stop_reported`; el hijo sigue vivo.
- Con `WCONTINUED` y `continue_pending`, devuelve `0xffff` y consume el evento.
- Si solo hay hijos vivos y se pasa `WNOHANG`, devuelve 0 sin bloquear.
- Si solo hay hijos vivos y no se pasa `WNOHANG`, marca el proceso `Blocked`,
  guarda `Pending::Wait { status_ptr, pid, options }` en la tabla por slot y
  devuelve 0. El hook de salida guarda el frame y elige otro proceso.
- Sin hijos devuelve `ECHILD`. `rusage` se ignora.

La tabla `Pending` (`SpinLock<[Option<Pending>; MAX_PROCESSES]>`, 2048 × 48 B)
contiene `Wait`, `WaitId`, `Vfork`, `ConsoleRead`, `SignalWait`, `Futex`,
`PipeRead`, `PipeWrite`, `EventfdRead`, `SignalfdRead`, `InotifyRead`,
`TimerfdRead`, `PtyRead`, `PtyWrite`, `NetRead`, `NetAccept`, `Poll`, `Epoll`
y `Flock`. Se vacía al reapear, en
`exit`/muerte por señal y
al reutilizar un
slot en `fork`, para que un slot reutilizado no herede una espera. Los servicios
usan `ProcessExitStatus` neutral sin máscaras y hooks `WaitStatusWriter`/
`WaitIdWriter`; la serialización POSIX/Linux del wait status y `siginfo_t` está
en `abi-linux/src/dispatch/process.rs`.
`complete_pending(slot, frame)` se llama después de `activate_target`
(CR3/FS/GS del destino ya activos) y antes de `deliver_pending`. Para `Wait`:

- Repite primero `wait_child_event` (stop/continue); si hay evento, escribe el
  estado, pone `frame.rax = pid` y deja el slot `Running`.
- Si hay un zombie que coincide, lo cosecha, escribe `status_ptr` (0 = no
  escribir), pone `frame.rax = pid` y limpia el pending.
- Si no hay evento ni zombie y hay una señal entregable (`SIGKILL` o pending no
  bloqueado con acción distinta de `SIG_IGN`), cancela con `frame.rax = -EINTR`,
  limpia el pending y deja que `deliver_pending` ejecute el handler o termine el
  proceso. No hay `SA_RESTART`.
- Si no hay evento, zombie ni señal, es un despertar espurio: restaura el
  pending, vuelve a `Blocked` y el hook reselecciona sin devolver el frame. Si
  no queda nadie, `hlt`.

Los sleeps de pipes, PTY, eventfd, `poll`/`epoll`, red y futex usan la misma
tabla; su finalización específica se describe en `04-ipc-terminal-proc.md` y
`05-vfs-y-descriptores.md`. `waitid` reutiliza la misma tabla con
`Pending::WaitId` y añade los selectores `P_ALL`/`P_PID`/`P_PGID`/`P_PIDFD`
(ver F6); los eventos `WUNTRACED`/`WCONTINUED` siguen viviendo en `wait.rs`.

## Namespaces UTS

`process/uts.rs` mantiene una tabla lateral por slot como la de montajes: los
slots sin celda comparten el namespace inicial (`kavrion` / `(none)`), de modo
que PID 1 conserva el comportamiento previo. `unshare(CLONE_NEWUTS)` y
`clone(CLONE_NEWUTS)` (también en `clone3` por el camino de fork) exigen
`CAP_SYS_ADMIN` y crean una celda con hostname/domainname copiados e id nuevo;
`fork`/`clone_thread` heredan la misma celda (compartida hasta que uno hace
`unshare`) y `execve` la conserva; `exit`/`wait4`/`waitid` olvidan la celda del
slot. `setns` sobre `/proc/.../ns/uts` instala un clon privado como en montajes.
Los paths mágicos `/proc/{self,<pid>}/ns/{mnt,uts}` se resuelven en `stat`/
`lstat`, `readlink` y `access`/`faccessat` con target `mnt:[id]`/`uts:[id]` y
`open` devuelve un descriptor de namespace; `/proc/<pid>/ns` aparece en
`readdir` con `mnt` y `uts`.
`sethostname(2)`/`setdomainname(2)` y las escrituras en
`/proc/sys/kernel/{hostname,domainname}` actualizan el namespace del llamante y
exigen `CAP_SYS_ADMIN`; `uname` lee nodename/domainname del mismo namespace.
Los namespaces user/pid/net/ipc/cgroup/time siguen sin soporte (`EINVAL`).

## Límites de procesos y señales

Los límites del scheduler están al final de la sección de fórmulas CFS-like.

- La tabla admite 2048 procesos/hilos (PID 1 en el slot 0 y 2047 hijos/hilos). No se
  aplica `RLIMIT_NPROC` (se informa `RLIM_INFINITY`); cuando la tabla está
  llena, `fork`/`clone` devuelven `-ENOMEM` y un slot cosechado se reutiliza.
- El aviso de `SIGCHLD` al padre (`notify_parent` en `wait.rs`) actualiza la
  caché de readiness de sus signalfds y despierta lecturas/`poll`/`epoll` de
  signalfd. El completion corre con `PROCESSES` tomado y no puede volver a
  consultar la tabla; sin esa notificación un padre que espera `SIGCHLD` por
  signalfd (el despachador de systemd) perdía el aviso y acumulaba zombis.
- `vfork` se sirve como `fork`; `clone` sin `CLONE_THREAD` también copia el
  address space, mientras que `CLONE_THREAD|CLONE_VM` crea un hilo real que
  comparte root y VMAs del líder. No hay compartición de address space entre
  procesos ni suspensión del padre en `vfork`.
- Las señales 1..=64 tienen pending, máscara, acciones reales y
  stop/reanudación por grupo, pero el modelo es un subconjunto: no hay
  `siginfo`, `sigaltstack`, señales síncronas de hardware ni `SA_RESTART`.
  `kill`/`tgkill` ya entregan; el `sa_mask` del handler es simplificado (solo
  se restaura la máscara guardada) y la pila de señal se valida contra la
  ventana de usuario baja o alta, no contra las páginas mapeadas. Ash sale de
  `while (!got_sigchld && !pending_sig) sigsuspend()` porque el handler de
  busybox se ejecuta de verdad.
- `arch_prctl` solo cubre FS; GS no está soportado.
- Los zombies se recogen con `wait4`/`waitid`; un padre con `SIG_IGN` o
  `SA_NOCLDWAIT` en `SIGCHLD` los auto-cosecha al salir, y los hijos de un
  proceso que termina se reparentan a PID 1 para que systemd los recoja. Sin
  padre que espere y sin auto-reap, el slot queda ocupado. El reaping y
  `execve` liberan el root, los frames privados y la pila de kernel del slot;
  las hojas `SHARED` solo se desenlazan porque las posee el page cache. Un
  `execve` fallido destruye el root clonado y devuelve `ENOMEM` si el heap no
  puede reservar la imagen o la pila inicial en vez de abortar el kernel.
- `wait4` bloquea sobre `Pending::Wait`; `waitid` sobre `Pending::WaitId`; no
  hay restart con `SA_RESTART` (una señal entregable devuelve `-EINTR`).
  `wait4` acepta `WUNTRACED` y `WCONTINUED`; los filtros de pgrp (`pid <= 0`)
  comparan el `pgid` actual del hijo.
- `waitid` (247) reutiliza la tabla de procesos y el bloqueo de `wait4`.
  Soporta `P_ALL`, `P_PID`, `P_PGID` y `P_PIDFD`; el selector pidfd se
  resuelve con `fd_pidfd_pid` antes de tomar `PROCESSES` y luego se comporta
  como `P_PID`. Un fd cerrado o que no es pidfd da `EBADF`; un idtype
  desconocido `EINVAL`. Exige al menos uno de
  `WEXITED`/`WSTOPPED`/`WCONTINUED` y escribe un `siginfo_t` de 128 bytes con
  `SIGCHLD`, `CLD_*`, `si_pid`, `si_uid` y `si_status`. `WNOHANG` sin evento
  pone `si_pid=0` y devuelve 0; sin hijos que casen devuelve `ECHILD`;
  `WNOWAIT` informa sin cosechar. El bloqueo usa `Pending::WaitId` y lo
  despiertan las transiciones de estado del hijo.
- `int 0x80` no planifica ni soporta `fork`/`execve`/`exit` con cambio de
  tarea.


## F6: waitid

`waitid` (247) reutiliza la tabla de procesos y el bloqueo de `wait4`.
Soporta `P_ALL`, `P_PID`, `P_PGID` y `P_PIDFD`: el selector pidfd se resuelve
a su PID con `fd_pidfd_pid` antes de tomar `PROCESSES` y a partir de ahí usa el
mismo escaneo que `P_PID`. Un fd cerrado o que no es pidfd da `EBADF`; un
idtype desconocido, `EINVAL`. Exige al menos uno de
`WEXITED`/`WSTOPPED`/`WCONTINUED` y escribe un `siginfo_t` de 128 bytes con
`SIGCHLD`, `CLD_*`, `si_pid`, `si_uid` y `si_status`. `WNOHANG` sin evento
pone `si_pid=0` y devuelve 0; sin hijos que casen devuelve `ECHILD`;
`WNOWAIT` informa sin cosechar. El bloqueo usa `Pending::WaitId` y lo
despiertan las transiciones de estado del hijo.
