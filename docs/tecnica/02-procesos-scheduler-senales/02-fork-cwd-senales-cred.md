# fork, cwd, señales y credenciales

[← Índice](../02-procesos-scheduler-senales.md) · [Anterior: Tabla, scheduler y FPU](01-tabla-scheduler-fpu.md) · [Siguiente: execve, TLS y stack SysV →](03-execve-tls-stack.md)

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
- `umask` (95) guarda `mask as u32` en el proceso y devuelve la anterior; el
  servicio neutral arranca con `DEFAULT_UMASK = 0` y el perfil Linux instala
  `0o022` con `set_default_umask`. El valor se conserva en `fork` y `execve`,
  y `abi-linux/src/dispatch/fs` lo aplica a `open(O_CREAT)`/`creat`,
  `mkdir`/`mkdirat` y `mknod`/`mknodat` (`mode & 0o7777 & !umask` salvo los
  bits de tipo de `mknod`, que se conservan); `chmod` no lo aplica.
- Cada proceso guarda `pgid` y `sid`; PID 1 arranca en 1/1, `fork` los hereda
  y `execve` los conserva. `getpgrp`/`getpgid`/`getsid` consultan la tabla y
  `setpgid`/`setsid` los actualizan; `setpgid` repetido es no-op y `setsid`
  limpia el terminal de control de la sesión. Las reglas de `setpgid` siguen
  simplificadas: no se comprueba si el hijo hizo `execve`. El terminal de
  control vive en `CTTY` (`repos/services/src/process/tty.rs`), indexado por el slot del líder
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

`repos/services/src/process/cred.rs` modela la identidad POSIX neutral y los
capability sets por slot. `Credentials` es `Copy` y sin asignación: IDs
real/efectivo/salvado (`uid`/`euid`/`suid` y `gid`/`egid`/`sgid`), IDs de filesystem
(`fsuid`/`fsgid`), hasta `MAX_GROUPS = 32` grupos suplementarios con
`ngroups`, el flag `keepcaps` y `securebits`. Las transiciones Linux
(`apply_setuid`/`apply_setgid`/`apply_setreuid`/`apply_setregid`/
`apply_setresuid`/`apply_setresgid`/`apply_setfsuid`/`apply_setfsgid` y los
fixups de capabilities) ya no viven en services: están en el trait
`CredentialTransitions` de `repos/abi-linux/src/dispatch/cred.rs`.
`CapabilitySets` guarda los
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
- Las transiciones Linux viven en `abi-linux/src/dispatch/cred.rs`
  (`CredentialTransitions`): `apply_setuid`/`apply_setgid`
  (real/efectivo/salvado con privilegio; solo el efectivo si el ID coincide
  con real/efectivo/salvado), `apply_setreuid`/`apply_setregid` y
  `apply_setresuid`/`apply_setresgid` (sentinel `None` para `-1`, reglas
  Linux y actualización del salvado), `apply_setfsuid`/`apply_setfsgid`
  (siempre devuelven el ID anterior y nunca fallan por permisos); services
  conserva el modelo neutral y los helpers de copies/capabilities.
  El dispatch de credenciales decodifica los argumentos, copia la lista de
  grupos con los helpers de usuario y guarda el resultado.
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
- En un `execve` correcto, a través de los hooks neutrales
  `FilePrivilegeReader`/`ExecPolicyHook`, se leen las marcas de privilegio del
  ejecutable (`process/file_caps.rs`) y el adaptador Linux
  (`abi-linux/src/security_uapi/`) aporta la lectura de `security.capability` y
  los bits setuid/setgid aplicando las reglas Linux: setuid/setgid ignoran file
  capabilities; una file capability que eleva
  `permitted` limpia ambient salvo que `no_new_privs` la suprima; sin file
  capabilities se conserva el atajo de root (`euid == 0` y no
  `SECBIT_NOROOT` deja permitted/effective = bounding | ambient). También se
  limpia `SECBIT_KEEP_CAPS` y `keepcaps`.
