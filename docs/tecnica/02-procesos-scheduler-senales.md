# 02 — Procesos, scheduler y señales

Tabla de procesos, planificación fair, FPU por tarea, `fork`/`clone`, señales,
`execve`, TLS, stack SysV, `exit`/`wait4` e hilos.

> **Ubicación tras el split y la extracción de semántica Linux residual
> (2026-12-29):** este comportamiento vive en `repos/services/src/process/` y
> `repos/services/src/{signals,sched,exec,dynamic,user}.rs` (`kernel-services`,
> 705 tests), reexportado por `kernel`; los servicios exponen APIs/hooks ABI
> neutrales (`process::result`, `process::policy`, señales `SignalOrigin`/
> `MaskOperation`, wait `WaitSelector`/`WaitOptions`/`Wait4Options`/
> `ProcessExitStatus`, RLIMIT `Resource`/`ResourceLimit`, file caps
> `FilePrivilege`/`ExecImage`/`ExecPolicy`/`ExecPolicyHook`/`FilePrivilegeReader`,
> exec `ImageFormat`/`AuxvProfile`/`ScriptInvocationHook`, cache `CURRENT_ABI`)
> y feature `test-support`. El ABI de syscalls Linux, el motor seccomp
> (`src/seccomp/`), el codec de frame de señal (`src/signal_frame.rs`),
> `security_uapi/`, el formato de ejecución Linux (`dispatch/process/exec/`),
> `dispatch/process/rlimit.rs` y el dispatcher (`src/dispatch/`) están en
> `repos/abi-linux` (feature `kernel-adapter`) y solo se enlazan en
> `kernel --features abi-linux`. El build por defecto es native-only
> (`AbiId::NATIVE` en `kernel-services`). El scheduler usa `NICE_TO_WEIGHT` como
> política neutral.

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
| `FD_TABLES` (`FD_MAX = 512`, `Option<FdSlot>` = 16 B) | índice de 8 B apuntando a una tabla de 8 192 B en heap | 16 384 B en BSS; 8 KiB de heap por slot con tabla asignada |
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
  `vruntime` en 0 y `weight` en `NICE_0_LOAD`. `KERNEL_STACKS` guarda un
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
  `umask`; el valor inicial de PID 1 y el fallback antes de `init` es
  `DEFAULT_UMASK = 0o022`. `set_current_umask` devuelve la máscara anterior.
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
NICE_0_LOAD = 1024
PRIO_TO_WEIGHT[-20..=19] = tabla Linux prio_to_weight (1024 en nice 0)
weight_for_nice(nice) = PRIO_TO_WEIGHT[clamp(nice, -20, 19) + 20]

vruntime_delta(ticks, weight) =
    min((ticks * NICE_0_LOAD) / max(weight, 1), u64::MAX)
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

`kernel-core::task::Scheduler` ya no se usa en `kernel`; la interfaz de
servicios no tiene todavía una implementación fair genérica. La política vive
en `sched`/`process` porque necesita los `InterruptFrame`, la tabla, el FPU y
el cambio de CR3.

Limitaciones de esta versión: no hay EEVDF (sin deadline, slice objetivo ni
`min_vruntime` global), `getpriority`/`setpriority` (140/141) aceptan y guardan
un nice por PID (con herencia en `fork`/`clone_thread`) pero todavía no lo
aplican al peso del scheduler (todos los pesos son `NICE_0_LOAD`), el tiempo de
CPU no se mide con precisión (1 tick = 1 unidad y
las syscalls no cargan), el quantum es fijo (un tick del LAPIC), no hay
runqueue por CPU ni balanceo SMP, y la inanición solo está acotada por
`vruntime`, no por una garantía de latencia. Las propuestas de evolución están
en `08-proximos-pasos.md`.

## FPU/SSE por tarea

Cada `Process` guarda un `FpuState` de 512 bytes (`#[repr(C, align(16))]`, la
imagen arquitectónica de `FXSAVE`). No hay XSAVE/AVX: `kernel-core::fpu::init()`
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

## fork y hilos

1. `current_frame()` obtiene el frame de la syscall en curso y
   `read_frame(frame)` lo copia.
2. `child_context(&parent)` conserva RIP/RFLAGS/RSP/GPR (incluidos `rcx` y
   `r11` reales) y pone `rax = 0`.
3. Con la tabla bloqueada se copian solo los campos pequeños del `Process`
   actual (`root`, `pid`, `fs_base`, `brk`, `mmap_base`, `cwd`, `sig_blocked`,
   `umask`) y se reserva un slot libre con `reserve_child_slot`/`free_slot`
   (nunca el 0, reservado a PID 1). Sin slot: `NoMemory` y `fork`/`clone`
   devuelven `-ENOMEM`; el `WouldBlock` (`EAGAIN`) queda solo para la falta
   de frame/estado de syscall, no para la tabla llena. Un slot reapeado vuelve
   a ser el siguiente candidato. No se copia el `Process` entero para no
   añadir su `FpuState` de 512 bytes a la pila de kernel.
4. `init::clone_address_space(root)` bloquea `FRAME_ALLOCATOR` y llama
   `user_space::clone_user_space`: copia la ventana baja y la región alta a
   frames nuevos, comparte las hojas supervisoras y el kernel, y libera todo lo
   asignado si falla. Las hojas altas marcadas `SOFTWARE_SHARED` conservan su
   página física; las `PROT_NONE` altas se copian como datos del proceso.
   Después copia la tabla de VMAs del padre al slot hijo.
5. `pin_forked_file_pages` recorre las VMAs `pinned` del padre y llama una vez
   a `page_cache::pin_existing` por página; el hijo hereda los mismos PTEs
   `SHARED` con su propio refcount. Si falla, suelta los pins ya tomados y
   destruye el address space clonado. La tabla de fds se copia antes y también
   se limpia en cualquier fallo.
6. Se elige la pila de kernel del hijo (`kernel_stack_top`) y se publica el hijo
   `Runnable` con un PID nuevo, el contexto copiado y los mismos `fs_base`,
   `cwd`, `sig_blocked` y `umask` del padre. El `fpu` del hijo se escribe
   directamente en la tabla desde `fpu::scratch_state()` (el estado vivo que
   guardó la entrada), no desde el campo `parent.fpu`, que puede estar
   desactualizado. Tras soltar la tabla, `proc_backend::inherit_command` copia
   la entrada de cmdline/exe del padre al hijo (también en `clone_thread`) para
   que `/proc/<pid>/exe` funcione antes del `execve`. El padre recibe el PID;
   el hijo continúa tras el `syscall` con 0.

Los recursos se reservan antes de ocupar el slot, así que un fallo no deja
procesos a medias. Sin slot, frames o pila se devuelve `ENOMEM`; los errores
del clonador se propagan como `-errno`. Ya no existe `fork_frame` ni copia del
frame a la pila hija. `free_slot` también se aplica en `clone_thread`, de modo
que ambos caminos comparten el mismo error y reutilizan el menor hueco libre
cuando se cosecha un zombie.

Los hilos usan `clone(CLONE_THREAD|CLONE_VM)`: `clone_thread` reserva un slot
con el líder del grupo, pila y TLS propios, y comparte `tgid`, root, VMAs y
tabla de fds del líder; no duplica los pins de page cache. Las syscalls sin slot
(`poll`, `epoll_create1`, `eventfd`, sockets y los wrappers de `fd`) resuelven la
tabla con `current_resource_slot`, así que un hilo ve los mismos descriptores
que su líder. `tgkill` puede dirigirse a cualquier `tid` del grupo y
`exit_group` termina el grupo completo.
Los detalles de `tgid`/`group_leader` viven en la tabla de procesos; el estado
de señales se mantiene por slot. El máximo es de 2048 slots (PID 1 más 2047
procesos/hilos; los hilos de un proceso consumen slots como en Linux) y `exec`
solo se permite desde el líder.

## cwd por proceso

`Cwd` es un array inline de `CWD_MAX = 256` bytes más `len`, `Copy` y sin
allocación. `Cwd::root()` construye `/` en tiempo de compilación, `set()` exige
ruta absoluta, sin NUL y de longitud `<= CWD_MAX` (`ENAMETOOLONG` si no cabe) y
`as_str()` devuelve la vista UTF-8 (o `/` si la invariante se rompiera).

- PID 1 arranca en `/`; `fork` copia el cwd y `execve` lo conserva.
- El dispatcher resuelve toda ruta de usuario con `resolve_path`, que llama a
  `kernel_fs::path::resolve_at(cwd, path)`. Aplica a `open`/`openat` (solo
  `AT_FDCWD`), `stat`/`lstat`/`access`, `newfstatat`/`faccessat` y `execve`.
  Las rutas relativas se normalizan (`//`, `.`, `..`) sin escapar de `/`.
- `chdir` resuelve contra el cwd, comprueba con `vfs::stat_path` que el modo
  tenga `S_IFMT == S_IFDIR` y guarda la ruta normalizada; `ENOTDIR`, `ENOENT`,
  `EFAULT` y `ENAMETOOLONG` se propagan.
- `getcwd` exige `size >= len + 1` (`ERANGE`), valida el buffer (`EFAULT`) y
  escribe el cwd y un NUL; devuelve la longitud incluido el NUL como Linux.
- `fchdir` (81) resuelve un `dirfd` real (directorio obligatorio, `EBADF`/`ENOTDIR`/`EINVAL`, prefijo de chroot validado con `ENOENT`) y fija el cwd canónico; ver `05-vfs-y-descriptores.md`.

## Señales, umask y grupos

Se modelan las señales 1..=64 con pending de 64 bits (señal `n` = bit `n-1`)
y una tabla global de acciones por slot y `sig-1`
(`SIG_ACTIONS: SpinLock<[[SigAction; 64]; 32]>`). `Process::sig_blocked` se
hereda con `fork`; el hijo empieza con `sig_pending = 0`. `execve` pone la
máscara y el pending a 0, convierte handlers capturados a `SIG_DFL` y conserva
`SIG_IGN` (`reset_signals_for_exec`); `exit` y la muerte por señal limpian la
tabla del slot. La entrega usa `pending & !blocked`; `SIGKILL` se fuerza aunque
estuviera bloqueado.

- `rt_sigaction` (13) valida `sig` en 1..=64 y `sigsetsize == 8`. Lee 32 bytes
  del `struct sigaction` kernel (`handler`@0, `flags`@8, `restorer`@16,
  `mask`@24), guarda la acción en la tabla del slot actual y escribe la
  anterior en `oldact` si no es nulo. `SIGKILL` y `SIGSTOP` no se pueden
  capturar: `handler > SIG_IGN` devuelve `-EINVAL`. `-EFAULT`/`-EAGAIN` son los
  otros errores posibles.
- `rt_sigprocmask` (14) valida `how` (0 `BLOCK`, 1 `UNBLOCK`, 2 `SETMASK`) y
  `sigsetsize == 8`; lee el `set` u64, aplica
  `signal_mask_after(current, set, how)`, limpia el bit de `SIGKILL`, actualiza
  el proceso y escribe la máscara previa en `oldset` si no es nulo.
- `rt_sigpending` (127) escribe `pending & !blocked`. `kill` (62) usa los tres
  selectores POSIX (`pid > 0`, `pid == 0` = pgrp actual, `pid < 0` = grupo
  `-pid`; `kill(-1)` es el grupo 1), con `sig == 0` solo comprueba existencia.
  Con `1..=64` escribe el bit de pending en todos los destinos y pasa a
  `Runnable` un `Blocked` que no bloquee la señal. `tgkill` (234) localiza el
  hilo `tid` dentro del grupo `tgid` y encola solo en él; la entrega aplica las
  mismas reglas de stop/reanudación.
- `rt_sigsuspend` (130) valida `sigsetsize == 8` y lee `mask` (0 si es nulo);
  guarda la máscara anterior en `sigsuspend_old_mask`, instala la nueva, limpia
  pending ignorados, marca `in_sigsuspend` y comprueba si queda alguna señal
  entregable. En ese caso devuelve 0 sin bloquear y el hook construye el frame;
  si no, deja el proceso `Blocked` y devuelve 0.
- `rt_sigreturn` (15) lee el frame actual, toma `user_rsp = frame.user_rsp()`,
  valida el magic en `user_rsp+176`, reconstruye el `InterruptFrame` desde los
  22 u64 en `user_rsp..+176` y la máscara en `+184`, escribe el frame
  restaurado y devuelve `(saved.rax, saved_mask)`; el dispatcher actualiza
  `sig_blocked` y escribe `saved.rax` en `rax`. Un frame ausente, una pila
  fuera de la ventana baja o alta, o un magic distinto devuelven `-EFAULT`.
  Antes de restaurar, `valid_saved_context` exige `cs = 0x23`, `ss = 0x1b`,
  RIP/RSP dentro de `USER_BASE..USER_LIMIT` o
  `USER_HIGH_BASE..USER_HIGH_LIMIT`, el bit reservado de RFLAGS y ningún bit
  IOPL/NT/VM: como el retorno es `iretq`, un frame de señal forjado no puede
  volver a ring 0.
- `signals::deliver` sirve para cualquier señal: exige `handler > 1`,
  `restorer != 0` y el bit desbloqueado; calcula
  `sig_rsp = ((user_rsp - 256) & !15) | 8`, valida
  `sig_rsp + SIGNAL_FRAME_LEN (200) <= user_rsp` dentro de la ventana baja o
  de la región alta y escribe en la pila de usuario el restorer (`+0`),
  los 22 u64 del frame (`+8..+184`), `FRAME_MAGIC` (`+184`) y la máscara a
  restaurar (`+192`): 200 bytes usados, 256 reservados por debajo de la pila
  interrumpida. El frame del handler deja `rip = handler`, `cs = 0x23`,
  `ss = 0x1b`, `rsp = sig_rsp`, `rflags = 0x202`, `rdi = señal`, `rax = 0` y
  el resto de GPRs a cero (también `vector`/`error_code`). Si falta el restorer
  se registra una vez `kernel: signal no restorer`; si la entrega falla, el
  pending se conserva.
- Las acciones por defecto terminan `SIGHUP`, `SIGINT`, `SIGQUIT`, `SIGILL`,
  `SIGTRAP`, `SIGABRT`, `SIGBUS`, `SIGFPE`, `SIGKILL`, `SIGSEGV`, `SIGPIPE`,
  `SIGTERM`, `SIGXCPU`, `SIGXFSZ` y `SIGSYS` (con core para los síncronos y
  `SIGQUIT`), ignoran `SIGCHLD`, `SIGCONT`, `SIGWINCH` y `SIGURG`, y paran el
  grupo con `SIGSTOP`/`SIGTSTP`/`SIGTTIN`/`SIGTTOU`. El resto del rango
  termina. Una acción terminante marca el destino `Zombie`, guarda `señal`
  (`+0x80` si core), despierta al padre con `SIGCHLD` y el hook reselecciona
  antes de devolver un frame; un `SIGCHLD` pendiente con `SIG_IGN` también se
  despierta solo si hay handler real, conservando el ciclo de ash.
- `stop_group` se aplica cuando la disposición efectiva es `Stop` (los
  `SIG_IGN`/handler de `SIGTSTP`/`SIGTTIN`/`SIGTTOU` no paran). Marca el líder
  con `stop_signal`/`stop_reported`, pasa a `Stopped` los hilos
  `Runnable`/`Blocked`/`Sleeping` y deja que un `Running` se pare en su
  siguiente hook de entrega porque su frame pertenece a la CPU; limpia los
  stop pendientes del grupo y notifica al padre con `SIGCHLD`.
  `resume_group` (`SIGCONT`) limpia los stop pendientes, pasa los `Stopped` a
  `Runnable`, marca `continue_pending` y notifica al padre. `SIGKILL`
  despierta (`wake_stopped_group`) un grupo parado para que la entrega pueda
  terminarlo. `wait4` consume la parada con `WUNTRACED`
  (`señal << 8 | 0x7f`, una vez por parada) y la reanudación con `WCONTINUED`
  (`0xffff`, una vez por `SIGCONT`).
- La consola y el esclavo PTY aplican `ISIG` y las reglas de job control; el
  detalle de bytes de control, `SIGTTIN`/`SIGTTOU`, `TOSTOP` y terminal de
  control está en `04-ipc-terminal-proc.md`.
- `umask` (95) guarda `mask as u32` en el proceso (inicial `0o022`) y devuelve
  la anterior. El valor se conserva en `fork` y `execve`, y `syscall/fs` lo
  aplica a `open(O_CREAT)`/`creat`, `mkdir`/`mkdirat` y `mknod`/`mknodat`
  (`mode & 0o7777 & !umask` salvo los bits de tipo de `mknod`, que se
  conservan); `chmod` no lo aplica.
- Cada proceso guarda `pgid` y `sid`; PID 1 arranca en 1/1, `fork` los hereda
  y `execve` los conserva. `getpgrp`/`getpgid`/`getsid` consultan la tabla y
  `setpgid`/`setsid` los actualizan; `setpgid` repetido es no-op y `setsid`
  limpia el terminal de control de la sesión. Las reglas de `setpgid` siguen
  simplificadas: no se comprueba si el hijo hizo `execve`. El terminal de
  control vive en `CTTY` (`src/process/tty.rs`), indexado por el slot del líder
  de sesión, y lo instalan `TIOCSCTTY` o lo retiran `TIOCNOTTY`/`setsid`.

Limitaciones: no hay `siginfo`, `sigaltstack`, señales síncronas de hardware
ni `SA_RESTART`; el `mask` del handler es simplificado (solo se restaura la
máscara guardada). La pila de señal se valida contra las PTEs de la ventana
baja o alta, no contra las páginas realmente mapeadas. Los page faults de
ring 3 se entregan como `SIGSEGV` (`process::on_page_fault`); los de ring 0
siguen parando el CPU. `wait4` bloqueado se cancela con `-EINTR` ante una
señal entregable (no bloqueada y con acción distinta de `SIG_IGN`) antes de
ejecutar el handler o terminar; no hay `SA_RESTART`.

## Credenciales y capabilities

`src/process/cred.rs` modela la identidad POSIX y los capability sets Linux
por slot. `Credentials` es `Copy` y sin asignación: IDs real/efectivo/salvado
(`uid`/`euid`/`suid` y `gid`/`egid`/`sgid`), IDs de filesystem
(`fsuid`/`fsgid`), hasta `MAX_GROUPS = 32` grupos suplementarios con
`ngroups`, el flag `keepcaps` y `securebits`. `CapabilitySets` guarda los
cinco conjuntos de 64 bits (effective, permitted, inheritable, ambient y
bounding); `ALL_KNOWN = (1 << 41) - 1` cubre `CAP_LAST_CAP = 40` y
`root()` los llena en bounding/permitted/effective, dejando inheritable y
ambient vacíos.

- PID 1 se crea con `Credentials::root()`: todos los IDs a 0 y
  `CapabilitySets::root()`. `fork` y `clone_thread` copian la credencial del
  padre llamante (`child_credentials`).
- Las constantes `SECBIT_NOROOT`, `NOROOT_LOCKED`, `NO_SETUID_FIXUP`,
  `NO_SETUID_FIXUP_LOCKED`, `KEEP_CAPS`, `KEEP_CAPS_LOCKED`,
  `NO_CAP_AMBIENT_RAISE` y `NO_CAP_AMBIENT_RAISE_LOCKED` conservan los valores
  Linux.
- `has_cap_effective`/`has_cap_permitted` aplican el atajo de Linux
  (`euid == 0` concede todo) salvo que `SECBIT_NOROOT` esté puesto. Los
  números por encima de `CAP_LAST_CAP` nunca conceden nada y los helpers de
  bits los ignoran.
- La API pública es `current_credentials`, `set_current_credentials`,
  `credentials_of(pid)`, `set_credentials_of(pid, creds)` y los getters
  `current_uid`/`euid`/`gid`/`egid`/`fsuid`/`fsgid`. Los getters y setters
  actuales devuelven `WouldBlock` antes de `init`; los que reciben un PID
  devuelven `ESRCH` si no existe. Un `ngroups` fuera de rango en un setter se
  rechaza con `EINVAL` y no modifica el slot.
- `syscall/caps.rs` implementa `capget`/`capset` versiones 1, 2 y 3: header de
  8 bytes y una o dos `CapUserData` de 12 bytes (v1 solo la palabra baja 0..31;
  v2/v3 dos para 0..31 y 32..63). `capget` resuelve PID 0/actual al slot
  llamante y cualquier otro PID con `credentials_of`; no hay mediación de
  permisos, así que leer otro proceso está permitido (simplificación
  documentada). Copia solo las entradas de la versión pedida (v1 no toca la
  segunda), no reescribe el header en éxito y con `data == NULL` devuelve 0;
  con una versión desconocida escribe de vuelta `LINUX_CAPABILITY_VERSION_3` en
  el campo `version` (preservando `pid`, comprobando `EFAULT`) antes de
  devolver `-EINVAL`, como hace `cap-ng` al sondear el kernel. `capset` solo escribe el llamante (otro PID existente
  `-EPERM`, desconocido `-ESRCH`), exige effective ⊆ permitted, permitted ⊆
  old.permitted y ⊆ bounding, permite activar en effective bits ya presentes
  en permitted y aplica las reglas Linux de inheritable (`old.inheritable |
  old.permitted` sin `CAP_SETPCAP`; siempre `old.inheritable | old.bounding`).
  Los bits por encima de `CAP_LAST_CAP` se truncan, el ambient se recorta a
  permitted ∩ inheritable y el resultado se guarda con
  `set_current_credentials`.
- `syscall/misc.rs` implementa `prctl`: `PR_CAP_AMBIENT` (`IS_SET`, `RAISE`,
  `LOWER`, `CLEAR_ALL`), `PR_CAPBSET_READ`/`DROP` (DROP exige `CAP_SETPCAP`),
  `PR_SET`/`GET_KEEPCAPS` y `PR_SET`/`GET_SECUREBITS` (los `*_LOCKED` no se
  pueden limpiar y un cambio exige `CAP_SETPCAP`). En este modelo `keepcaps`
  y `SECBIT_KEEP_CAPS` son campos separados, a diferencia del único bit
  Linux. Los no-ops históricos se conservan.
- Las transiciones viven en `Credentials`: `apply_setuid`/`apply_setgid`
  (real/efectivo/salvado con privilegio; solo el efectivo si el ID coincide
  con real/efectivo/salvado), `apply_setreuid`/`apply_setregid` y
  `apply_setresuid`/`apply_setresgid` (sentinel `None` para `-1`, reglas
  Linux y actualización del salvado), `apply_setfsuid`/`apply_setfsgid`
  (siempre devuelven el ID anterior y nunca fallan por permisos) y
  `after_exec`. `syscall/cred.rs` solo decodifica los argumentos, copia la
  lista de grupos con los helpers de usuario y guarda el resultado.
- Fixup de capabilities en cambios de UID: se omite con
  `SECBIT_NO_SETUID_FIXUP`; si `uid` o `euid` dejan 0 se limpian permitted y
  effective salvo `keepcaps`/`SECBIT_KEEP_CAPS`; si `euid` deja 0 se limpia
  effective y si `euid` vuelve a 0 se copia permitted en effective. La
  transición de `euid` o `fsuid` a distinto de 0 limpia ambient. Los cambios
  de GID no alteran capabilities. Simplificación consciente: Linux exige que
  los tres IDs dejen 0 y en `setfsuid` solo retira los bits de filesystem de
  effective; aquí se aplica por campo y se limpia ambient.
- Divergencia consciente: Linux comparte la estructura de credenciales entre
  los hilos de un grupo y permite `NGROUPS_MAX` (65536) grupos. Aquí cada slot
  conserva su propia copia, de modo que una actualización solo afecta al slot
  seleccionado, y la lista de grupos se limita a 32 para mantener el tipo
  `Copy`. Las syscalls de identidad actualizan solo al llamante.
- En un `execve` correcto se leen `security.capability` y los bits
  setuid/setgid del ejecutable (`process/file_caps.rs`) y se aplican las reglas
  Linux: setuid/setgid ignoran file capabilities; una file capability que eleva
  `permitted` limpia ambient salvo que `no_new_privs` la suprima; sin file
  capabilities se conserva el atajo de root (`euid == 0` y no
  `SECBIT_NOROOT` deja permitted/effective = bounding | ambient). También se
  limpia `SECBIT_KEEP_CAPS` y `keepcaps`.

## execve

`execve(path, argv, envp)` vive en el módulo `exec` y usa el initramfs que
`init::kernel_main` guarda en un `SpinLock<Option<&'static [u8]>>`
(`init::initramfs()`). El frame allocator se presta con
`init::with_frames(|frames| ...)`, que mantiene `FRAME_ALLOCATOR` bloqueado
durante la operación: el closure no puede volver a entrar en `execve`,
`clone_address_space` ni el loader.

`sys_execve` copia `path`, `argv` y `envp` de memoria de usuario antes de
llamar a `exec::execve`: acepta hasta 128 entradas de `argv`
(`MAX_EXEC_ARGS`) y 256 de `envp` (`MAX_EXEC_ENVP`), con cadenas de hasta
4096 bytes cada una (`MAX_EXEC_STRING`). `user_string_array`/`read_string_array`
construyen `Vec<String>` en heap con reserva fallible, así que la pila del
kernel solo contiene estado escalar; exceder cualquiera de los límites devuelve
`E2BIG`, un fallo de reserva `ENOMEM`, un puntero inválido `EFAULT` y UTF-8
inválido `EINVAL`. Después el constructor del stack SysV decide si el frame
cabe: 16 KiB para binarios estáticos y 8 MiB de pila alta para dinámicos; si
no cabe devuelve `E2BIG`.

Flujo:

1. `current_frame()` (si no hay, `EINVAL`) y `process::current_root()`.
2. `CpioArchive::parse` del initramfs; el dispatcher ya resolvió la ruta
   contra el cwd y `exec` le quita los `/` iniciales. `resolve_executable`
   busca la entrada y, si es un symlink `S_IFLNK`, sigue su payload: un target
   absoluto se normaliza tal cual y uno relativo se une al directorio del link;
   `kernel_fs::path::normalize` trabaja sobre una ruta con `/` inicial, así que
   `..` se acota en la raíz y no escapa del initramfs. El bucle permite como
   máximo 8 links (`ELOOP` al noveno) y rechaza payloads no UTF-8 (`EINVAL`).
   Entrada inexistente `ENOENT`; directorio `EACCES`; otra entrada no regular
   `ENOEXEC`. El initramfs puede incluir `bin/busybox` (fixture opcional
   empaquetado por `kernel-tests/userland/build.sh`), que además crea los
   symlinks de applets (`bin/ls -> busybox`, `bin/sh -> busybox`, ...); el
   builtin `bb` de la shell ejecuta `bin/busybox` con
   `argv = ["busybox", NULL]`.
3. `user::initial_stack_size` valida el tamaño antes de tocar memoria;
   `argv`/`envp` que no caben en la pila de 16 KiB devuelven `E2BIG` (los
   límites de número de entradas y longitud de cadena ya se aplicaron en
   `sys_execve`; los binarios dinámicos usan el stack alto de 8 MiB con
   `dynamic::stack_size`/`build_stack`).
4. `clone_address_space(old_root)` copia ambas regiones a frames nuevos y
   comparte el kernel; las hojas `SHARED` conservan su página física.
   `user_space::clear_user_space` libera las hojas USER y los PT privados del
   clon (ventana baja y región alta) sin tocar las compartidas.
5. `PageTableBuilder::with_root(IdentityPageMemory, &mut frames, new_root)`
   reutiliza el root y `user::load_elf` carga el ELF y el stack. Un fallo de
   carga destruye el root nuevo y devuelve `ENOEXEC` sin activar nada; el root
   viejo y sus pins siguen intactos.
6. `process::set_current_root(new_root)`, `cpu::switch_address_space(new_root)`,
   `init::destroy_address_space(old_root)` libera el address space anterior ya
   inactivo (las hojas `SHARED` solo se desenlazan), `process::reset_slot(current)`
   limpia las VMAs altas y suelta sus pins de page cache y
   `process::set_current_brk(loaded.brk)`,
   `process::set_current_mmap_base(USER_STACK_BOTTOM)`,
   `process::set_current_fs_base(0)`, `process::reset_signals_for_exec()`,
   `kernel_core::fpu::reset_scratch()`, `process::reset_fpu_for_exec()` y
   `reset_frame_for_exec(frame, entry, rsp)`. El reset de FS evita que la
   imagen nueva herede el TLS de la anterior; el reset de FPU evita que herede
   x87/XMM (el scratch queda en la plantilla y `process.fpu` en el default).
   El break y la región anónima tampoco se heredan. El cwd y el `umask` sí se
   conservan; la máscara de señales bloqueadas vuelve a 0. La ruta de éxito de
   `sys_execve` llama después a `Credentials::after_exec` para recalcular
   permitted/effective sobre ambient (o bounding | ambient si `euid == 0`).
   `reset_frame_for_exec` deja `rip = entry`, `rsp = rsp`, `cs = 0x23`,
   `ss = 0x1b`, `rflags = 0x202`, `rax = 0` y limpia GPR, `vector` y
   `error_code`. Si algún paso posterior al cambio de root fallara, el kernel
   se detiene.

`process` expone `current_root() -> Option<Frame>` y
`set_current_root(root) -> KernelResult<()>`; el setter valida root no nulo y
alineado a 4 KiB y actualiza el slot actual. También expone
`current_fs_base() -> u64`, `set_current_fs_base(base) -> KernelResult<()>`,
`current_brk() -> u64`, `set_current_brk(brk) -> KernelResult<()>`,
`current_mmap_base() -> u64`, `set_current_mmap_base(base) ->
KernelResult<()>`, `current_cwd() -> Cwd`, `set_current_cwd(path) ->
KernelResult<()>`, `current_sig_blocked() -> u64`,
`set_current_sig_blocked(mask) -> KernelResult<()>`,
`signal_mask_after(current, set, how) -> KernelResult<u64>`,
`reset_signals_for_exec() -> KernelResult<()>`,
`reset_fpu_for_exec() -> KernelResult<()>`, `current_umask() -> u32`,
`set_current_umask(mask) -> KernelResult<u32>` y `pid_exists(pid) -> bool`.
Los tests usan una tabla fake.

## FS base (TLS) por proceso

`kernel-core` expone `cpu::read_fs_base()` y `cpu::write_fs_base(base)`. En
bare metal usan `rdmsr`/`wrmsr` sobre `IA32_FS_BASE` (MSR `0xC000_0100`, CPL0);
en host devuelven 0 o ignoran el valor. No se usa `FSGSBASE`, así que el
userland debe programar TLS con `arch_prctl(ARCH_SET_FS, ...)`.

- PID 1 se crea con `fs_base = 0` y `process::init` escribe el MSR.
- `fork` hereda el `fs_base` del padre (el hijo ve el mismo TLS hasta que lo
  cambie).
- El hook de salida de syscall escribe `IA32_FS_BASE` con el valor del proceso
  destino justo después de cambiar CR3.
- `execve` pone la base a 0 después de activar el nuevo root.
- `arch_prctl` soporta `ARCH_SET_FS` (0x1002) y `ARCH_GET_FS` (0x1003); el
  `ARCH_GET_FS` escribe un `u64` little-endian en el puntero de usuario y
  devuelve `-EFAULT` si es nulo o cae fuera de la ventana. GS no está
  implementado: `ARCH_SET_GS`/`ARCH_GET_GS` y los códigos desconocidos
  devuelven `-EINVAL`.

## Stack inicial SysV

`user::load_elf` mapea cuatro páginas (16 KiB) en
`USER_LIMIT - 16 KiB..USER_LIMIT` con `READ|WRITE|USER` y construye:

```text
rsp + 0                    argc (u64)
rsp + 8                    argv[0] ... argv[argc-1], NULL
                           envp[0] ... envp[n-1], NULL
                           auxv: AT_NULL (0), 0
                           padding
                           cadenas argv/envp (NUL-terminadas)
```

El tamaño se redondea a 16 bytes, el padding queda por encima de las cadenas y
`rsp` apunta al inicio del frame, por lo que está alineado a 16. Todos los
punteros caen en la misma pila de usuario; nunca se escribe un puntero del
kernel. Si el frame no cabe en 16 KiB, `load_elf` devuelve `None` y el caller
decide (`E2BIG` en `execve`).

La validación ELF, la carga W^X, el mapeo out-of-line y el loader dinámico
(`PT_INTERP`, auxv, `ld.so`) se detallan en `03-memoria-y-page-cache.md`.

## exit y wait4

`exit(status)` marca el proceso actual como `Zombie`, guarda el wait status
POSIX `(status & 0xff) << 8`, limpia su `Pending` y pone `SIGCHLD` pendiente en
el padre (por PPID). Si el padre está `Blocked` en `rt_sigsuspend`, tiene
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
slot en `fork`, para que un slot reutilizado no herede una espera.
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
