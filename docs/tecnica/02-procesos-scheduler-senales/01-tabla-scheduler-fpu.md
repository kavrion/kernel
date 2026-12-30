# Tabla, scheduler y FPU

[← Índice](../02-procesos-scheduler-senales.md) · [Siguiente: fork, cwd, señales y credenciales →](02-fork-cwd-senales-cred.md)

## Tabla de procesos

`process` es la capa de procesos del crate `kernel`:

```text
MAX_PROCESSES = 2048
KERNEL_STACK_SIZE = 128 KiB
CWD_MAX = 256
PROCESSES: SpinLock<ProcessTable>
  slots: [Option<Process>; 2048]
  current: usize
  next_pid: u64
Process { pid, ppid, pgid, sid, tgid, group_leader, is_thread,
          state: TaskState, stop_signal: u64, stop_reported: bool,
          continue_pending: bool, root: Frame, kstack_top,
          user: InterruptFrame, fs_base: u64, fpu: FpuState,
          vruntime: u64, utime_ns: u64, stime_ns: u64, weight: u32,
          brk: u64, mmap_base: u64, cwd: Cwd,
          sig_blocked: u64, sig_pending: u64,
          in_sigsuspend: bool, sigsuspend_old_mask: u64,
          umask: u32, cred: Credentials, robust_list: RobustList,
          exit_status: i32 }
SIG_ACTIONS: SpinLock<[[SigAction; 64]; 2048]>  // por slot y señal-1
CTTY: SpinLock<[Option<Arc<PtyPair>>; 2048]>   // por slot del líder de sesión
Cwd { bytes: [u8; CWD_MAX], len: usize }   // absoluto, sin NUL, Copy
Credentials { uid/euid/suid, gid/egid/sgid, fsuid/fsgid, groups, ngroups,
              caps: CapabilitySets, keepcaps, securebits }
CapabilitySets { effective, permitted, inheritable, ambient, bounding }
```

Huella estática con `MAX_PROCESSES = 2048` (medida con Rust 1.100.0, x86_64):

| Tabla | Tamaño por slot | Total |
|---|---|---|
| `PROCESSES` (`Option<Process>` = 1 632 B) | 1 632 B | 3 342 336 B en BSS |
| `FD_TABLES` (`FD_MAX = 4096`, `Option<FdSlot>` = 16 B) | índice de 8 B apuntando a una tabla de 65 536 B en heap | 16 384 B en BSS; 64 KiB de heap por slot con tabla asignada |
| `VMA_TABLES` (`MAX_VMAS = 65536`, cabecera `Option<VmaTable>` = 24 B) | 24 B en BSS + heap perezoso | 49 152 B en BSS |
| `PENDING` (`Option<Pending>` = 48 B) | 48 B | 98 304 B en BSS |
| `SIG_ACTIONS` (`64 × SigAction` de 32 B) | 2 048 B | 4 194 304 B = 4 MiB en BSS |
| `KERNEL_STACKS` (índice de `Option<Box<[u128]>>`) | 16 B | 32 768 B en BSS |
| `CHILD_STACKS` + `SYSCALL_STACK` (`kernel-core`) | 31 × 16 KiB + 16 KiB | 512 KiB en BSS (pool temprano fijo) |
| pilas de kernel del scheduler | 128 KiB asignadas perezosamente por slot usado | hasta 256 MiB en la arena de 1 GiB (no BSS) |

La suma de las tablas estáticas listadas es 8 257 536 B (≈ 7.88 MiB, sin
contar los bytes de los spinlocks ni las tablas de descriptores del heap),
frente a los ~2.6 MiB del corte con 256 slots. Con 32 slots la sesión completa con systemd,
journald, udevd, NetworkManager, logind, hilos de dbus/wireplumber y Hyprland
con su autostart agotaba la tabla; 2048 slots (procesos e hilos comparten
límite, igual que las tareas de Linux) dejan margen para el escritorio y sus
servicios auxiliares sin inflar el BSS: las pilas, las tablas de fds y los
VMAs se asignan bajo demanda.

- PID 1 se crea en `process::init(root, bootstrap_stack, brk)` con el root de
  arranque y el break del loader; `mmap_base` arranca en `USER_STACK_BOTTOM`,
  `vruntime` en 0 y `weight` en `DEFAULT_WEIGHT` (1024). `KERNEL_STACKS` guarda un
  `Option<Box<[u128]>>` por slot; `kernel_stack_top(slot)` reserva la pila de
  128 KiB alineada a 16 bytes en el heap la primera vez que el slot la necesita
  y la guarda en la caja. Si `try_reserve_exact` falla, `fork`/`clone`
  devuelven `ENOMEM` sin abortar. Al cosechar un hijo o liberar un hilo no
  actual, `release_kernel_stack(slot)` devuelve la pila al heap, de modo que
  una ráfaga de hijos cortos no deja 128 KiB retenidos por cada slot tocado.
  PID 1 y los hijos usan esas pilas. La pila estática de 64 KiB y el pool fijo
  de 31 pilas hijas de 16 KiB de `kernel-core` (`CHILD_STACK_COUNT = 31`,
  `CHILD_STACK_PROCESS_LIMIT = 256`) quedan como respaldo de la entrada
  temprana; `kernel-core` limita ese pool fijo a 256 slots aunque
  `MAX_PROCESSES` sea 2048. `clone_address_space` es demasiado profundo
  para las pilas estáticas y desbordaba el área GS adyacente.
- `init` es idempotente (`Once`), no crea nada sin root, pila o `brk` válidos
  (`USER_BASE..=USER_STACK_BOTTOM`) y registra `on_syscall_exit` con
  `set_syscall_exit_hook` y `on_timer` con `set_timer_hook`; después deja
  `TSS.RSP0` y `GS:8` apuntando a la pila de PID 1.
- `current_pid()`/`current_ppid()` devuelven 1/0 como fallback antes de
  inicializar.
- `current_root()` devuelve el `Frame` raíz del slot actual (o `None` antes de
  `init`) y `set_current_root(root)` valida que sea no nulo y esté alineado a
  4 KiB antes de actualizarlo. `execve` los usa para reemplazar el root.
- `current_fs_base()` devuelve el `fs_base` del slot actual (0 antes de
  `init`) y `set_current_fs_base(base)` actualiza el slot y programa
  `IA32_FS_BASE`; antes de `init` devuelve `WouldBlock` (`-EAGAIN`). El hook de
  cambio de tarea escribe el MSR del destino sin pasar por el setter (ya tiene
  la tabla bloqueada).
- `current_brk()`/`set_current_brk(brk)` y
  `current_mmap_base()`/`set_current_mmap_base(base)` consultan o actualizan el
  slot actual. Antes de `init` los getters devuelven `USER_BASE` y
  `USER_STACK_BOTTOM`; los setters devuelven `WouldBlock`. `set_current_brk`
  acepta cualquier valor dentro de `USER_BASE..=USER_STACK_BOTTOM` (el break es
  byte-granular) y `set_current_mmap_base` exige además alineación a 4 KiB.
- `current_cwd()` devuelve un `Cwd` copiado del slot (o `/` antes de `init`) y
  `set_current_cwd(path)` valida ruta absoluta, ausencia de NUL y tamaño
  `<= CWD_MAX`; antes de `init` devuelve `WouldBlock`. `Cwd::as_str()` no
  reserva memoria y `Cwd::set()` copia el `&str` en el array inline.
- `current_sig_blocked()`/`set_current_sig_blocked(mask)` leen y escriben la
  máscara de 64 bits (el setter limpia `SIGKILL`); `current_sig_pending()`
  devuelve `pending & !blocked`; `signal_mask_after(current, set, how)`
  implementa BLOCK/UNBLOCK/SETMASK como función pura. `signal_action(sig)` y
  `set_signal_action(sig, action)` acceden a la tabla global del slot actual y
  rechazan handlers para `SIGKILL`/`SIGSTOP`. `reset_signals_for_exec()` pone
  la máscara y el pending a 0 y resetea handlers capturados a `SIG_DFL`
  conservando `SIG_IGN`; `fork` copia las acciones y deja el pending del hijo a
  0; `exit` limpia la tabla del slot.
- `current_umask()`/`set_current_umask(mask)` devuelven o reemplazan el
  `umask`; el valor inicial de PID 1 y el fallback antes de `init` es el
  neutral `DEFAULT_UMASK = 0`; el perfil Linux instala `0o022` con
  `set_default_umask`. `set_current_umask` devuelve la máscara anterior.
- `pid_exists(pid)` responde a `kill(pid, 0)`: `pid > 0` busca el PID,
  `pid == 0` el pgrp del actual y `pid < 0` el grupo `-pid`; `send_signal`
  implementa `kill` (pending, wake de `Blocked` y stop/continue de grupos) y
  `send_console_signal` entrega al pgrp de consola con fallback al proceso
  actual. `tgkill` localiza el hilo `tid` dentro del grupo `tgid` y encola solo
  allí.

## Planificación

Hay dos puntos de planificación y ambos usan la misma tabla y el mismo
contexto, que vive **por valor** en `Process::user` (un `InterruptFrame` de
22 u64), no en punteros a pilas de frames hijas:

- `on_syscall_exit(frame)` corre al final de cada syscall nativa.
- `on_timer(frame)` corre en la IRQ 32 después del EOI, solo cuando el frame
  interrumpido es de ring 3 (`cs & 3 == 3`). Así una tarea que nunca hace
  syscalls también se desaloja.

`on_syscall_exit`:

0. Fast path: si el slot actual sigue `Running`, no tiene `sig_pending` ni
   operación en `Pending` (bitmask atómica de `pending.rs`), no ha vencido
   ningún `ITIMER_REAL`, no hay despertar de red/entrada/consola en este pase y
   ningún otro `Runnable` gana por `(vruntime, índice)`, el hook solo actualiza
   `process.user`, guarda/recarga la imagen FPU y vuelve sin tomar el lock de
   `PENDING` ni recorrer el bucle de selección. Los drenajes de roots/fds
   diferidos llevan un `AtomicBool` que los convierte en un load en el caso
   vacío. `net::poll`/`input::poll` (este último solo con waiters de
   `poll`/`epoll`/`select`) y la comprobación de consola se hacen como máximo
   una vez cada 250 µs (`BACKGROUND_POLL_INTERVAL_NS`); el hook de timer, el
   bucle idle y las syscalls bloqueantes siguen sondeando explícitamente.
   `next_runnable` recorre los slots directamente sin construir arrays de
   estado/`vruntime` en la pila.
1. `read_frame(frame)` copia el contexto actual. Si el proceso está `Running`,
   pasa a `Runnable` y guarda `process.user`; si está `Blocked` (recién salido
   de `rt_sigsuspend`) también lo guarda, sin cambiar el estado. En ambos casos
   `fpu::save_scratch_to(&mut process.fpu)` persiste el estado x87/SSE que la
   entrada guardó en el scratch.
2. `next_runnable(table)` recorre los slots y elige el `Runnable` con menor
   `(vruntime, índice)` (orden equivalente a `sched::pick_next`), con el
   actual incluido si quedó `Runnable`. La salida de syscall **no** carga
   `vruntime`; el tiempo de dispatch sí se acumula aparte en `stime_ns` mediante
   `process_table_ready()` y `account_system_nanos()` alrededor del dispatcher, y
   se convierte a ticks `USER_HZ=100` en `/proc/<pid>/stat` y `getrusage`.
3. Si el elegido es el actual, lo vuelve a marcar `Running`. Si tiene una
   operación en `Pending`, llama a `complete_pending` antes de entregar
   señales: `wait4` cosecha/escribe/cancela y `Pending::Vfork` deja al padre
   bloqueado hasta que el hijo hace `execve` o sale (`released`); entonces
   completa con el pid del hijo. Un despertar espurio deja el proceso
   `Blocked` y obliga a repetir el paso 2 sin devolver su frame.
4. Si es otro, `activate_target` lo marca `Running`, actualiza `current`, copia
   `target.user` sobre el frame vivo con `write_frame`, escribe CR3 con
   `kernel_core::cpu::switch_address_space(root)`, programa `IA32_FS_BASE` con
   `kernel_core::cpu::write_fs_base(target.fs_base)` y ajusta `TSS.RSP0` y
   `GS:8` a su pila. Con CR3 ya activo, `complete_pending` termina o cancela la
   operación pendiente (la escritura del wait status usa la memoria del padre).
   Después entrega las señales pendientes en el frame ya copiado, restaura
   `target.fpu` desde la tabla y lo devuelve (nunca nulo).
5. `deliver_pending` limpia acciones ignoradas, construye el frame del handler
   o mata al destino (`Zombie`, wait status crudo, `SIGCHLD` al padre). Tras
   una muerte, el hook vuelve al paso 2 y elige otro proceso; lo mismo ocurre
   cuando `complete_pending` devuelve `PendingOutcome::Blocked`. Si no queda
   ninguno, suelta el lock, cierra los fds de los muertos y queda en `hlt`.

El completion de `poll`/`epoll` resuelve el slot de descriptores del líder con
`resource_slot_for(table, slot)` (`process/table.rs`) tanto en
`pending/complete.rs` como en `pending/deadline.rs`; antes usaba el slot del
hilo y provocaba falsos `POLLNVAL` y el crash GLib/NetworkManager
(`iks->is_bored`).

`on_timer` aplica la misma política mediante `timer_select`:

1. Ignora punteros nulos, frames de kernel y la llamada antes de `init`.
2. Con la tabla bloqueada, si el proceso actual existe y está `Running`, primero
   carga un tick de `vruntime` (`sched::advance(vruntime, 1, weight)`) y suma
   `calibrated_nanos_per_tick()` a `utime_ns`, después
   guarda `process.user` y su `fpu` desde el scratch, y lo pasa a `Runnable`;
   si no está `Running` pero sigue vivo (`Blocked`), el estado FPU también se
   guarda y no se carga `vruntime`; un frame de ring 3 solo puede pertenecer al
   slot en ejecución.
3. `next_runnable` elige el `Runnable` con menor `(vruntime, índice)`. Sin
   candidato o con `next == current`, restaura `Running` y, si el destino tiene
   `Pending`, ejecuta `complete_pending`; un despertar espurio pasa a `Blocked`
   y entra en el bucle de reselección. Si sigue `Ready`, entrega las señales
   pendientes en el frame vivo; un handler o un pending ignorado devuelve el
   frame, y una muerte entra en el bucle de reselección.
4. Antes de cambiar, `signals::valid_user_context` exige selectores ring 3 y
   RIP/RSP dentro de `USER_BASE..USER_LIMIT`. Si el destino no es válido, no se
   cambia de tarea y el actual sigue `Running`.
5. Con destino válido `activate_target` copia `target.user` sobre el frame vivo
   (con `vector = 32`), cambia CR3, `IA32_FS_BASE`, `TSS.RSP0` y `GS:8`. Con
   CR3 activo ejecuta `complete_pending` si el destino tiene una operación;
   un `Blocked` reselecciona, un `Ready` sigue a la entrega de señales. Después
   restaura `target.fpu` desde la tabla y devuelve el frame. Si la señal mata
   al destino, vuelve a elegir otro `Runnable` (o `hlt` si no queda ninguno).
   Cada cambio incrementa un contador `AtomicU64`; las primeras 8 preempciones
   se registran como `kernel: preempt <n> from=<pid> to=<pid>`.
   `process::preemptions()` expone el total.

El frame copiado vive en la pila de kernel de la tarea actual; el stub lo
restaura con `iretq`. La pila de kernel propia del destino (`kstack_top`) se
programa en `TSS.RSP0`/`GS:8` para su **próxima** entrada al kernel (IRQ o
syscall). Al cambiar CR3, el kernel sigue visible porque `clone_user_window`
comparte todas las entradas fuera de la ventana de usuario. El quantum usa
`TIMER_INITIAL_COUNT = 100_000` con divide-by-16; no está calibrado y solo
busca que el tick sea corto en QEMU/TCG. El reloj visible de usuario
(`clock_gettime`, `sysinfo`, `/proc/uptime`, `timerfd` y `ITIMER_REAL`) usa el
reloj monótono calibrado por TSC de `kernel-core`, que sigue avanzando con
`IF=0`; el quantum del scheduler y los timeouts de `poll`/`epoll` continúan en
ticks nominales del LAPIC.

## Fórmulas CFS-like

`sched` es puro y no toca la tabla de procesos:

```text
DEFAULT_WEIGHT = 1024
PRIORITY_LEVELS = 40
DEFAULT_PRIORITY_LEVEL = 20
default_weight_for_priority(level) = mapeo neutral por tramos (0..39)
weight_for_priority(level) = hook instalado o default_weight_for_priority
// El perfil Linux instala en abi-linux/src/dispatch/process/priority.rs:
// CFS_WEIGHTS[-20..=19] (tabla Linux, 1024 en nice 0) y nice <-> nivel

vruntime_delta(ticks, weight) =
    min((ticks * DEFAULT_WEIGHT) / max(weight, 1), u64::MAX)
    y, si ticks > 0 y weight > 0, como mínimo 1
advance(vruntime, ticks, weight) =
    vruntime.saturating_add(vruntime_delta(ticks, weight))

pick_next(states, vruntimes, current) =
    argmin sobre los índices Runnable de (vruntime, índice)
```

`vruntime_delta` usa `u128` para no desbordar antes de saturar y trata
`weight == 0` como 1 para que la división siempre esté definida. `pick_next`
no aplica preferencia por `current`: el empate va al índice menor y el hook
decide si `next == current` evita el cambio de contexto. `fork` ejecuta
`child_scheduling`: el hijo hereda `weight` y `vruntime` del padre; como el
padre suele tener un índice menor, gana el empate y no se cambia de tarea al
crear al hijo. El primer tick del timer que interrumpa al hijo lo adelanta un
quantum y devuelve la CPU al padre. Los smokes `spin` y `fpu` siguen usando
`wait4(WNOHANG)` + `sched_yield` para alternar explícitamente; ash y los
comandos externos usan `wait4` bloqueante con `Pending`. `sched_yield` también
carga un quantum (`process::yield_current`), de modo que un padre con el mismo
`vruntime` que su hijo le cede el turno explícitamente.

`kernel_core::task::Scheduler` ya no se usa en `kernel`; la interfaz de
servicios no tiene todavía una implementación fair genérica. La política vive
en `sched`/`process` porque necesita los `InterruptFrame`, la tabla, el FPU y
el cambio de CR3.

Limitaciones de esta versión: no hay EEVDF (sin deadline, slice objetivo ni
`min_vruntime` global); `getpriority`/`setpriority` (140/141) traducen el nice
a nivel neutral por PID en `abi-linux/src/dispatch/process/priority.rs` y el
hook `set_priority_weight_hook` instala la tabla CFS Linux, pero no hay
medición precisa del tiempo de CPU (1 tick = 1 unidad y las syscalls no
cargan), el quantum es fijo (un tick del LAPIC), no hay runqueue por CPU ni
balanceo SMP, y la inanición solo está acotada por `vruntime`, no por una
garantía de latencia. Las propuestas de evolución están en
`08-proximos-pasos.md`.

## FPU/SSE por tarea

Cada `Process` guarda un `FpuState` de 512 bytes (`#[repr(C, align(16))]`, la
imagen arquitectónica de `FXSAVE`). No hay XSAVE/AVX: `kernel_core::fpu::init()`
se ejecuta dentro de `arch::init()` (después de GDT/IDT), limpia `CR0.EM`/`TS`,
activa `CR0.MP`, activa `CR4.OSFXSR` y `CR4.OSXMMEXCPT` y limpia
`CR4.OSXSAVE`, de modo que una instrucción AVX provoca `#UD` en vez de perder
las mitades altas de YMM.

El estado se guarda en la **entrada** y se restaura en la **salida**:

- el stub `syscall` ejecuta `FXSAVE [rip + fpu_user_scratch]` tras cambiar a la
  pila de kernel y antes de cualquier código Rust;
- `isr_common` guarda en `fpu_user_scratch` si el `CS` interrumpido es ring 3 o
  en `fpu_kernel_scratch` si es ring 0, antes de `exception_dispatch`;
- al volver, `isr_common` restaura el scratch de kernel para un frame ring 0 y
  el de usuario para `int 0x80` ring 3 (vector 128); para el timer ring 3
  (vector 32) no hace `FXRSTOR` porque el hook ya restauró la tarea destino;
- `on_syscall_exit` y `on_timer` hacen `fpu::save_scratch_to(&mut current.fpu)`
  antes de elegir destino (solo `Running`/`Blocked`) y `fpu::restore(&target.fpu)`
  al final, después de CR3/TSS/FS/GS y de `deliver_pending`, también cuando
  `next == current`; el kernel pudo usar SSE entre la entrada y la salida. El
  fast path de `on_syscall_exit` mantiene la misma pareja save/restore y
  `on_page_fault` solo recarga `fpu::scratch_state()` porque no cambia de tarea;
  el estado por proceso se persiste en la siguiente preempción o salida lenta.

`fork` copia el estado vivo del padre (`fpu::scratch_state()`, ya guardado por
la entrada) al hijo; `execve` hace `fpu::reset_scratch()` y deja el
`process.fpu` en `default_state()`, así que la imagen nueva no hereda x87/XMM.
En el timer, el frame destino se marca con `vector = 32` antes de entregar
señales: si el destino se guardó por última vez en una syscall, su vector sería
128 y `isr_common` pisaría con el scratch del proceso interrumpido el estado que
el hook acaba de restaurar. El `vector` no lo consume `iretq`.

El kernel conserva su propio SSE porque una IRQ en ring 0 usa el scratch de
kernel y lo restaura al salir. Los hooks restauran desde la tabla de procesos
(no desde un `FpuState` local) para no añadir 512 bytes a la pila de kernel;
del mismo modo, `fork` copia solo los campos pequeños del padre.
