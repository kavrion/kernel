# 06 — Procesos, scheduler y señales

> Tras el split (2026-12-28), `process`, `signals`, `sched`, `exec`, `dynamic`
> y `user` viven en `repos/services/src/` (`kernel-services`, reexportado por
> `kernel`); el dispatcher Linux de procesos/señales está en
> `repos/abi-linux/src/dispatch/`.

El detalle canónico de la tabla de procesos, la planificación, las señales y
`wait4` está en
[tecnica/02-procesos-scheduler-senales.md](tecnica/02-procesos-scheduler-senales.md);
el estado de las esperas y de los grupos, en
[tecnica/04-ipc-terminal-proc.md](tecnica/04-ipc-terminal-proc.md).

## Procesos y scheduler con preempción por timer

`process` mantiene una tabla global `SpinLock<ProcessTable>` con 2048 slots
(`MAX_PROCESSES`, PID 1 en el slot 0 y 2047 hijos/hilos; los hilos consumen slots).
Cada `Process` guarda `pid`, `ppid`, el estado
(`kernel_core::task::TaskState`), el `Frame` raíz de sus page tables, el tope de
su pila de kernel, el `InterruptFrame` guardado **por valor** (`Process::user`),
el `fs_base` (base del segmento FS, puntero TLS), el estado FPU/SSE por tarea
(`FpuState`, 512 bytes FXSAVE), el `vruntime` (`u64`, inicia en 0), la
contabilidad de CPU `utime_ns`/`stime_ns` (`u64`, inician en 0) y el peso
(`weight: u32`, inicia en `DEFAULT_WEIGHT = 1024`), el cwd inline (`Cwd`), la máscara
de señales bloqueadas (`sig_blocked: u64`), la máscara de pendientes
(`sig_pending: u64`, señal `n` = bit `n-1`), el estado de `rt_sigsuspend`
(`in_sigsuspend` y `sigsuspend_old_mask`), el `umask` (servicio neutral
`DEFAULT_UMASK = 0`; el perfil Linux instala `0o022`) y el estado de salida
neutral (`ProcessExitStatus`, sin máscaras POSIX). Las acciones (`SigAction`) viven en una tabla global por
slot (`SpinLock<[[SigAction; 64]; MAX_PROCESSES]>`) para no inflar `Process` y
las comparten `fork` (copia), `execve` (handlers capturados a `SIG_DFL`,
`SIG_IGN` se conserva, pending a 0) y `exit` (limpia).
PID 1 se crea en `process::init` con el root de arranque y una pila de kernel
de 128 KiB asignada en el heap; cada slot reserva su pila de 128 KiB de forma
perezosa la primera vez que la usa (`KERNEL_STACKS` guarda la caja; hasta
256 MiB en la arena de 1 GiB) y la devuelve al heap al cosechar el slot. Las
pilas estáticas de 16 KiB de `kernel-core`
(una pila de syscall y un pool fijo de 31 pilas hijas,
`CHILD_STACK_PROCESS_LIMIT = 256`) quedan como respaldo de la entrada
temprana, pero el planificador ya no las
usa: `clone_address_space` es demasiado profundo para ellas y desbordaba la
zona GS adyacente.

El coste estático de las tablas por proceso es de unos 7.88 MiB de BSS con
`MAX_PROCESSES = 2048`: `PROCESSES` 3 342 336 B (2048 × 1 632 B), `FD_TABLES`
16 384 B de índice (las tablas de 64 KiB van al heap bajo demanda),
`VMA_TABLES` 49 152 B (cabeceras; los slots VMA van al heap), `SIG_ACTIONS`
4 MiB (2048 × 64 × 32), `PENDING` 98 304 B (2048 × 48) y `KERNEL_STACKS`
32 768 B, más 512 KiB del pool estático de `kernel-core` (31 × 16 KiB + pila de
syscall). Las pilas de 128 KiB se asignan perezosamente en el heap; 2048 slots e hilos comparten el límite y dejan margen
para systemd, journald, udevd, NetworkManager, logind y una sesión Wayland con
sus servicios auxiliares. El detalle está en
[tecnica/02-procesos-scheduler-senales/01-tabla-scheduler-fpu.md](tecnica/02-procesos-scheduler-senales/01-tabla-scheduler-fpu.md#tabla-de-procesos).

El scheduler combina dos hooks. `on_syscall_exit`, registrado con
`set_syscall_exit_hook`, se ejecuta al final de cada syscall nativa. Incluye un
fast path para el caso común (tarea `Running` sin señales, `Pending`, alarma
vencida ni otro `Runnable` con menor `vruntime`): actualiza el frame, recarga
el FPU y vuelve sin locks de `PENDING`; los sondeos de red/entrada/consola se
limitan a una vez cada 250 µs y los despertadores se descubren por bitmask
atómica en `pending.rs`.
`on_timer`, registrado con `set_timer_hook`, se ejecuta en cada tick del LAPIC
(vector 32) que interrumpió ring 3; el handler ya envió el EOI. Ambos copian el
contexto actual a `Process::user`, eligen el proceso `Runnable` con menor
`(vruntime, índice)` y, si cambia, actualizan `current`, copian `target.user`
sobre el frame vivo con `write_frame`, escriben CR3 con el root del destino,
programan `IA32_FS_BASE` con su `fs_base`, ajustan `TSS.RSP0` y `GS:8` a su
pila de kernel y entregan las señales pendientes del destino. Antes de elegir destino
guardan el estado FPU del proceso actual desde el scratch de la entrada y, al
final y también cuando `next == current`, restauran el `FpuState` del destino
con `FXRSTOR`; el kernel pudo usar SSE entre ambos puntos. Si el destino tiene
una operación en la tabla `Pending`, `complete_pending` la termina justo
después de activar CR3/TSS/FS y antes de `deliver_pending`: `wait4` cosecha al
hijo y escribe el estado en la memoria del padre (CR3 ya activo) o cancela con
`-EINTR`. El completion de `poll`/`epoll` resuelve el slot de recursos del
líder con `resource_slot_for` (`process/table.rs`) en lugar del slot del hilo,
tanto en `process/pending/complete.rs` como en `deadline.rs`; así un hilo
observa los fds del grupo sin falsos `POLLNVAL` ni el crash GLib/NetworkManager.
Si el despertar era espurio el destino vuelve a `Blocked` y el hook
repite la selección con `next_runnable`; nunca devuelve el frame de un proceso
bloqueado ni entra en busy-loop. Si la entrega
mata al destino (acción por defecto terminante o `SIGKILL`), el hook lo deja
`Zombie`, despierta al padre y elige otro proceso antes de devolver un frame;
si no queda nadie, la salida de syscall detiene la CPU en `hlt` (el timer
también detiene si no hay destino). Antes de aceptar un cambio, `on_timer`
comprueba que
`target.user` sea un contexto ring 3 con RIP/RSP dentro de
`USER_BASE..USER_LIMIT`; si no lo es, no cambia de tarea.

### CFS-like por `vruntime`

`services/src/sched.rs` define los niveles/pesos neutrales `DEFAULT_WEIGHT =
1024`, `PRIORITY_LEVELS = 40`, `DEFAULT_PRIORITY_LEVEL = 20`,
`default_weight_for_priority`/`weight_for_priority` y el hook
`PriorityWeightHook`/`set_priority_weight_hook`/`clear_priority_weight_hook`;
`process/priority.rs` guarda el nivel neutral por PID. La tabla CFS Linux
(`CFS_WEIGHTS`, nice -20..=19), la traducción `nice_for_pid`/`set_nice_for_pid`
y la instalación del hook viven en
`abi-linux/src/dispatch/process/priority.rs` (el perfil Linux la instala; en
nativo rige el mapeo neutral por defecto). El coste virtual de un tick es:

```text
delta = ticks * DEFAULT_WEIGHT / max(weight, 1)   // en u128, satura a u64
vruntime = vruntime.saturating_add(max(delta, 1))  // si ticks > 0 y weight > 0
```

Así un peso mayor (prioridad menor) avanza más despacio y recibe más CPU. El tick
del timer carga exactamente 1 unidad (`on_timer`); la salida de syscall no
carga nada (el coste de las syscalls no se mide) y `sched_yield` carga 1 unidad
antes de planificar. `sched::pick_next` considera solo `Runnable`, incluye al
actual si lo está y desempata por índice (menor primero), de modo que los
empates son estables y el llamador decide si merece la pena cambiar. `fork`
hereda `weight` y `vruntime` del padre; como el padre tiene índice menor, gana
el empate y no se produce un cambio inútil al crear al hijo. Esta política es
CFS-like, no EEVDF: no hay deadline, slice objetivo, `min_vruntime` global ni
medición precisa del tiempo de CPU; el quantum es un tick del LAPIC y el
`vruntime` solo se actualiza en timer, `sched_yield` y (heredado) `fork`;
`utime_ns` suma un tick calibrado por cada preempción de timer en ring 3 y
`stime_ns` suma el tiempo medido alrededor de `dispatch` (el hook de salida no lo
carga en `vruntime`). `getrusage` y `/proc/<pid>/stat` convierten ambos a
`timeval`/ticks `USER_HZ=100`; `RUSAGE_CHILDREN`/`cutime`/`cstime` siguen a cero. La
inanición está acotada porque toda tarea `Runnable` con menor `vruntime` gana
en la siguiente selección, pero no hay garantía de latencia.

El quantum del LAPIC no está calibrado: `TIMER_INITIAL_COUNT = 100_000` con
divide-by-16 deja el tick en decenas de milisegundos en QEMU/TCG. El reloj
visible de usuario (`clock_gettime`, `sysinfo`, `/proc/uptime`, `timerfd` y
`ITIMER_REAL`) usa el reloj monótono calibrado por TSC de `kernel-core`, que
sigue avanzando con `IF=0`; el quantum del scheduler y los timeouts de
`poll`/`epoll` continúan en ticks nominales del LAPIC. Las primeras
8 preempciones de un arranque se registran como
`kernel: preempt <n> from=<pid> to=<pid>`; `process::preemptions()` expone el
contador total. En el smoke `spin`, el padre llama `sched_yield` en el bucle de
`wait4(WNOHANG)`; el quantum cargado al padre deja correr al hijo (que heredó su
`vruntime`) y el timer devuelve la CPU al padre, por lo que ambos alternan y la
línea `kernel: preempt` sigue apareciendo.

`fork` copia la ventana de usuario con `paging::clone_user_window` (hojas USER a
frames nuevos, kernel compartido), hereda el `fs_base` del padre, busca slot y
pila, copia el contexto del padre por valor con `rax = 0` (`child_context`) y
publica el hijo como `Runnable`. El padre recibe el PID
en rax; el hijo continúa tras el `syscall` con rax = 0. Los recursos se eligen
antes de ocupar el slot: sin slot se devuelve `-ENOMEM` (`free_slot` mapea a
`NoMemory`, no `EAGAIN`) y sin frames o pila también `-ENOMEM`; no quedan
procesos a medias y un slot reapeado se reutiliza en el siguiente `fork`.

`vfork` (58) se sirve con el mismo `process::fork`: el hijo recibe una copia
privada del address space y ejecuta enseguida. `clone` (56) solo se acepta si
incluye `CLONE_VM` (`0x100`) o `CLONE_VFORK` (`0x4000`) y no incluye
`CLONE_THREAD` (`0x10000`); en ese caso también se usa `process::fork` y se
ignoran `child_stack`, `ptid`, `ctid` y `tls`. Los hilos y el resto de
combinaciones devuelven `-ENOSYS`.

### Subconjunto POSIX de señales

Se modelan las señales 1..=64. Cada proceso guarda `sig_pending: u64` (señal
`n` = bit `n-1`) y la `sig_blocked` existente; las acciones viven en una tabla
global indexada por slot y `sig-1`. `rt_sigaction` acepta cualquier señal del
rango con el `struct sigaction` kernel de 32 bytes (`handler`@0, `flags`@8,
`restorer`@16, `mask`@24), escribe la acción anterior en `oldact` y rechaza
capturar `SIGKILL`/`SIGSTOP` (`handler > SIG_IGN` -> `-EINVAL`). `fork` copia
las acciones y hereda `sig_blocked`, pero el hijo empieza con `sig_pending = 0`;
`execve` convierte los handlers capturados en `SIG_DFL`, conserva `SIG_IGN`,
limpia el pending y el estado de `sigsuspend`; `exit` y la muerte por señal
limpian la tabla del slot. La entrega solo considera
`sig_pending & !sig_blocked`; `SIGKILL` se fuerza aunque estuviera bloqueado y
`rt_sigprocmask`/`rt_sigsuspend`/`rt_sigreturn` limpian su bit de la máscara.

Acciones por defecto:

| Señales | Acción |
|---|---|
| `SIGHUP`, `SIGINT`, `SIGKILL`, `SIGPIPE`, `SIGTERM` | terminar |
| `SIGQUIT`, `SIGILL`, `SIGTRAP`, `SIGABRT`, `SIGBUS`, `SIGFPE`, `SIGSEGV`, `SIGXCPU`, `SIGXFSZ`, `SIGSYS` | terminar con core (`+0x80` en el wait status) |
| `SIGCHLD`, `SIGCONT`, `SIGWINCH`, `SIGURG` | ignorar |
| `SIGSTOP`, `SIGTSTP`, `SIGTTIN`, `SIGTTOU` | parar el grupo (`Stopped`) hasta `SIGCONT`; `SIGKILL` también lo termina |
| resto del rango | terminar |

`kill(pid, sig)` implementa los tres selectores POSIX: `pid > 0` un proceso,
`pid == 0` el process group del llamador y `pid < 0` el grupo `-pid`
(`kill(-1)` se interpreta como el grupo 1, no como "todos"). Con `sig == 0` solo
comprueba existencia y devuelve `-ESRCH` si no hay ningún destino. Con
`1..=64` escribe el bit de pending en todos los destinos y pasa a `Runnable`
cualquier destino `Blocked` que no bloquee esa señal. `tgkill(tgid, tid, sig)`
localiza el hilo `tid` dentro del grupo `tgid` y encola la señal solo en él.

El grupo de stop (`SIGSTOP`/`SIGTSTP`/`SIGTTIN`/`SIGTTOU`) se aplica cuando la
disposición efectiva es `Stop`: todos los hilos vivos del grupo pasan a
`TaskState::Stopped` y el líder guarda `stop_signal`/`stop_reported`; el padre
recibe `SIGCHLD`. Un hilo `Running` se para en el siguiente hook de entrega
(posee el frame vivo), no desde el emisor. `SIGCONT` limpia los stop pendientes,
mueve los `Stopped` a `Runnable`, marca `continue_pending` y notifica al padre.
`SIGKILL` despierta un grupo parado para que la entrega pueda terminarlo.
`wait4` consume estos eventos con `WUNTRACED` y `WCONTINUED`.

La entrega se hace al volver a ring 3, después de activar CR3/TSS/FS/GS del
destino, en `on_syscall_exit` y `on_timer`, y también cuando el destino sigue
siendo el proceso actual. Los servicios exponen señales neutrales y hooks de
frame (`set_signal_frame_hooks`, `SignalDelivery`); el codec Linux del frame
(`rt_sigframe`/`ucontext`/`siginfo`) vive en `abi-linux/src/signal_frame.rs`.
Una acción `SIG_IGN` o un `SIG_DFL` que ignora limpia
el bit; un handler real escribe el frame Linux en la pila de usuario y deja que
`rt_sigreturn` restaure el contexto:

```text
sig_rsp + 0     restorer de musl (u64)
sig_rsp + 8     InterruptFrame guardado, orden de memoria r15..ss (22 * u64)
sig_rsp + 184   FRAME_MAGIC
sig_rsp + 192   máscara a restaurar en rt_sigreturn
                (200 bytes usados, 256 reservados)
```

`sig_rsp = ((user_rsp - 256) & !15) | 8`; se exige
`sig_rsp + 200 <= user_rsp` y que el rango caiga en la ventana baja
(`USER_BASE..USER_LIMIT`) o en la región alta (`USER_HIGH_BASE..USER_HIGH_LIMIT`).
El handler arranca con `rip = handler`, `cs = 0x23`, `ss = 0x1b`,
`rsp = sig_rsp`, `rflags = 0x202`, `rdi = señal`, `rax = 0` y el resto de GPRs
a cero. `rt_sigreturn` reconstruye el frame, valida el magic en `+176`,
comprueba con `valid_saved_context` que `cs`/`ss` son de usuario, que RIP/RSP
caen en la ventana baja o alta y que RFLAGS no trae IOPL/NT/VM, restaura la
máscara de `+184` y devuelve el `rax` salvado. Si el handler no tiene restorer
se registra una vez `kernel: signal no restorer`; si la entrega falla, el
pending se conserva. `rt_sigsuspend` considera entregable cualquier pending no
bloqueado, recuerda la máscara anterior en `sigsuspend_old_mask` y bloquea el
proceso si no hay ninguno.

Si la disposición efectiva termina el proceso, el hook marca el destino
`Zombie`, guarda el estado neutral (`ProcessExitStatus::Signaled { signal,
core }`; el código POSIX de 7 bits y `+0x80` lo codifica el adaptador
`abi-linux/src/dispatch/process.rs`), despierta al padre con `SIGCHLD` y vuelve a elegir otro
`Runnable` antes de devolver el frame; nunca devuelve el contexto del muerto.
Si no queda nadie runnable, la CPU se detiene en `hlt`. El padre recibe
`SIGCHLD` pendiente tanto con handler como con `SIG_IGN`; solo se despierta de
`rt_sigsuspend` cuando tiene un handler real y el bit no está bloqueado (y un
`Pending::SignalWait` de `rt_sigtimedwait` cuyo `mask` incluye `SIGCHLD`), lo que
conserva el ciclo actual de ash.

La consola aplica la disciplina canónica (`ICANON`/`ECHO`/`ECHOE`/`ECHOK`/
`ICRNL`) y `ISIG` cuando el termios global lo habilita: `0x03` (`Ctrl-C`) envía
`SIGINT` al pgrp de consola (o al proceso actual si no hay), `0x1c` (`Ctrl-\`)
envía `SIGQUIT` y `0x1a` (`Ctrl-Z`) envía `SIGTSTP`. El byte de control nunca
se devuelve al lector: `read` termina con `-EINTR` (`KernelError::Interrupted`)
y el hook de salida entrega la señal; sin bytes disponibles el lector duerme en
`Pending::ConsoleRead` con sondeo UART desde los hooks. Un `cat`
muere por `SIGINT` con la acción por defecto; ash, que instala handler, ejecuta
su handler y recupera el prompt.

Limitaciones de este subconjunto: no hay `siginfo`/`siginfo_t`, `sigaltstack`,
señales síncronas de hardware (las excepciones no se traducen a `SIGSEGV`/
`SIGFPE`) ni `SA_RESTART`; el `sa_mask` del handler es simplificado (solo se
restaura la máscara guardada) y la pila de señal se valida contra la ventana de
usuario (baja o alta), no contra las páginas realmente mapeadas. Un `wait4`
bloqueado se cancela con `-EINTR` cuando llega una señal entregable (no
bloqueada y con acción distinta de `SIG_IGN`), antes de ejecutar el handler o
terminar; no hay `SA_RESTART`.

`exit` marca el proceso como `Zombie`, guarda el estado neutral
`ProcessExitStatus::Exited { code }` y publica `SIGCHLD` pendiente en el padre;
el truncado POSIX `(status & 0xff) << 8` y la codificación de muerte por señal
(`señal`/`+0x80` core) viven en `abi-linux/src/dispatch/process.rs`. PID 1 escribe
una sola vez `kernel: userland exit status=<status>` con el código original.
`wait4(pid, status, options, rusage)` busca hijos del proceso actual:
`pid > 0` el exacto, `pid == -1` cualquiera, `pid == 0` el process group del
llamador y `pid < -1` el grupo `-pid`. Si hay un zombie lo cosecha (libera el
slot) y copia el wait status crudo tal cual en los 4 bytes indicados, sin
volver a desplazarlo. Con `WUNTRACED` reporta una parada (`señal << 8 | 0x7f`)
y con `WCONTINUED` una reanudación (`0xffff`) sin cosechar el hijo; cada evento
se consume una vez. Con solo hijos vivos y `WNOHANG` devuelve 0; sin `WNOHANG`
el proceso pasa a `Blocked`, guarda `Pending::Wait` y devuelve 0, y el hook de
planificación termina la syscall (PID en `rax` y estado escrito) cuando el hijo
sale, se para o continúa. Sin hijos devuelve `-ECHILD`. Un puntero de estado
nulo no escribe; uno fuera de la ventana devuelve `-EFAULT` antes de cosechar.
Los builtins de ash que decodifican `status >> 8` siguen funcionando para exits
normales; una muerte por señal se ve como el número de señal en los bits bajos.

El despertar del padre lo hace `exit`/la muerte por señal: además de poner
`SIGCHLD` pendiente, si el proceso tiene `Pending::Wait` y el filtro de PID
acepta al hijo que salió, lo marca `Runnable`. Si el padre no espera, el zombie
permanece en la tabla hasta `wait4`. Una señal entregable cancela la espera con
`-EINTR` (sin `SA_RESTART`); `SIGKILL` termina el proceso y limpia el pending.
La tabla `Pending` está indexada por slot (`SpinLock<[Option<Pending>; MAX_PROCESSES]>`, `MAX_PROCESSES` = 2048) y
contiene `Wait`, `WaitId`, `Vfork`, `ConsoleRead`, `SignalWait`, `PipeRead`,
`PipeWrite`, `EventfdRead`, `SignalfdRead`, `InotifyRead`, `TimerfdRead`,
`PtyRead`, `PtyWrite`, `NetRead`, `NetAccept`, `Poll`, `Epoll`, `Futex` y
`Flock`; se vacía al reapear, en `exit`/muerte por señal y al reutilizar un slot
en `fork`, para que un slot reutilizado no herede una espera.

`futex(uaddr, op, val, timeout, uaddr2, val3)` implementa `WAIT`/`WAKE`,
sus variantes `WAIT_BITSET`/`WAKE_BITSET` (con o sin `FUTEX_PRIVATE_FLAG`) y
las operaciones PI `LOCK_PI`/`LOCK_PI2`/`TRYLOCK_PI`/`UNLOCK_PI` (el TID
propietario ocupa los 30 bits bajos; `UNLOCK_PI` valida dueño y transfiere la
propiedad al primer waiter bloqueado, y `LOCK_PI` duerme con `Pending::Futex`
en contienda; glibc usa `UNLOCK_PI` sobre 0 como sonda y espera `EPERM`). El
waiter se indexa por `(tgid, uaddr)`: los hilos del mismo proceso comparten el
dominio; `fork` crea otro tgid y páginas privadas. `WAIT` lee el `u32` de
`uaddr` (`-EFAULT`), devuelve `-EAGAIN` si ya no vale `val` y, si coincide,
duerme con `Pending::Futex`; al despertar `complete_pending` pone `rax = 0`,
salvo una señal entregable, que cancela con `-EINTR` como `wait4`/pipes.
`WAIT` acepta un timeout relativo y `WAIT_BITSET` exige `val3 != 0`
(`-EINVAL`) y usa un deadline absoluto monótono (o realtime con
`FUTEX_CLOCK_REALTIME`); ambos devuelven `-ETIMEDOUT` si vence antes de un
wake, comprobado en el timer/los hooks existentes (sin hrtimers dedicados).
`WAKE`/`WAKE_BITSET` no leen el puntero, despiertan hasta `val` waiters
`Blocked` de la misma clave (`val == 0` no despierta a nadie), los marcan
`Runnable` y devuelven cuántos despertó. No hay `REQUEUE`, `WAKE_OP` ni
requeue PI para condvar; las operaciones PI de mutex están cubiertas.
`set_robust_list` guarda `head`/`len` (24) en el proceso y `get_robust_list`
los devuelve; la lista no se recorre al salir, así que los robust mutexes aún
no se liberan al morir.

La shell demuestra el ciclo completo:

```text
kernel> fork
child pid 2
wait pid=2 status=7
kernel> run
hello from exec
run: status=0
kernel> exit
kernel: userland exit status=0
```

## FS base por proceso (TLS)

`fs_base` es la base del segmento FS que usa el userland para TLS (glibc y
musl la programan con `arch_prctl(ARCH_SET_FS, ...)`). `kernel-core` expone
`cpu::read_fs_base()`/`cpu::write_fs_base(base)`, que en bare metal leen y
escriben el MSR `IA32_FS_BASE` (0xC000_0100) con `rdmsr`/`wrmsr` y en host son
no-op/0.

La tabla de procesos arranca PID 1 con `fs_base = 0` y programa el MSR en
`process::init`. `fork` hereda el `fs_base` del padre. El hook de cambio de
tarea escribe `IA32_FS_BASE` con el valor del proceso destino, de modo que cada
proceso conserva su TLS al ser reanudado. `execve` resetea la base a 0 después
de activar el nuevo root: la imagen nueva no hereda el TLS de la anterior.
