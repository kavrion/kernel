# 02 — Procesos, scheduler y señales

Tabla de procesos, planificación fair, FPU por tarea, `fork`/`clone`, señales,
`execve`, TLS, stack SysV, `exit`/`wait4` e hilos.

> **Ubicación tras el split y la extracción de semántica Linux residual
> (2026-12-29):** este comportamiento vive en `repos/services/src/process/` y
> `repos/services/src/{signals,sched,exec,dynamic,user}.rs` (`kernel-services`,
> 773 tests), reexportado por `kernel`; los servicios exponen APIs/hooks ABI
> neutrales (`process::result`, `process::policy`, señales `SignalOrigin`/
> `MaskOperation`, wait `WaitSelector`/`WaitOptions`/`Wait4Options`/
> `ProcessExitStatus` sin máscaras POSIX, RLIMIT `Resource`/`ResourceLimit`,
> file caps `FilePrivilege`/`ExecImage`/`ExecPolicy`/`ExecPolicyHook`/
> `FilePrivilegeReader`, exec `ImageFormat`/`AuxvProfile`/`ScriptInvocationHook`,
> scheduler `DEFAULT_WEIGHT`/`weight_for_priority`/`set_priority_weight_hook`,
> VMA `set_exec_map_policy`, umask neutral `set_default_umask`, fachada
> `kernel_core::arch::TaskFrame`, cache `CURRENT_ABI`) y feature
> `test-support`. El ABI de syscalls Linux, el motor seccomp
> (`src/seccomp/`), el codec de frame de señal (`src/signal_frame.rs`),
> `security_uapi/`, el formato de ejecución Linux y ELF64
> (`dispatch/process/exec/{linux_elf.rs,auxv.rs}`), la tabla CFS/nice y
> prioridad (`dispatch/process/priority.rs`), las transiciones de credenciales
> (`dispatch/cred.rs`), `dispatch/process/rlimit.rs` y el dispatcher
> (`src/dispatch/`) están en `repos/abi-linux` (feature `kernel-adapter`) y
> solo se enlazan en `kernel --features abi-linux`. El build por defecto es
> native-only (`AbiId::NATIVE` en `kernel-services`). El scheduler usa niveles y
> pesos neutrales con hook; el perfil Linux instala la tabla CFS.

## Subpáginas

| Subpágina | Contenido |
|---|---|
| [`02-procesos-scheduler-senales/01-tabla-scheduler-fpu.md`](02-procesos-scheduler-senales/01-tabla-scheduler-fpu.md) | Tabla, scheduler y FPU: «Tabla de procesos», «Planificación», «Fórmulas CFS-like», «FPU/SSE por tarea» |
| [`02-procesos-scheduler-senales/02-fork-cwd-senales-cred.md`](02-procesos-scheduler-senales/02-fork-cwd-senales-cred.md) | fork, cwd, señales y credenciales: «fork y hilos», «cwd por proceso», «Señales, umask y grupos», «Credenciales y capabilities» |
| [`02-procesos-scheduler-senales/03-execve-tls-stack.md`](02-procesos-scheduler-senales/03-execve-tls-stack.md) | execve, TLS y stack SysV: «execve», «FS base (TLS) por proceso», «Stack inicial SysV» |
| [`02-procesos-scheduler-senales/04-exit-wait-namespaces-limites.md`](02-procesos-scheduler-senales/04-exit-wait-namespaces-limites.md) | exit, wait, namespaces y límites: «exit y wait4», «Namespaces UTS», «Límites de procesos y señales», «F6: waitid» |

## Cómo leer

1. [`01-tabla-scheduler-fpu.md`](02-procesos-scheduler-senales/01-tabla-scheduler-fpu.md): tabla de procesos, planificación, fórmulas CFS-like y FPU/SSE por tarea.
2. [`02-fork-cwd-senales-cred.md`](02-procesos-scheduler-senales/02-fork-cwd-senales-cred.md): `fork`/hilos, cwd, señales/umask/grupos y credenciales/capabilities.
3. [`03-execve-tls-stack.md`](02-procesos-scheduler-senales/03-execve-tls-stack.md): `execve`, FS base (TLS) y stack inicial SysV.
4. [`04-exit-wait-namespaces-limites.md`](02-procesos-scheduler-senales/04-exit-wait-namespaces-limites.md): `exit`/`wait4`, namespaces UTS, límites y `waitid`.

El índice técnico completo está en [`../tecnica.md`](../tecnica.md).
