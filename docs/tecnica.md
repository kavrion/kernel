# kernel — documentación técnica

## 1. Propósito

Ser el punto de composición: inicializa el core, conecta los servicios y expone
la entrada de syscalls. No implementa VFS, red ni drivers; solo los orquesta.

## 2. Flujo de arranque (objetivo)

```
loader → kernel_main(BootInfo)
  → validate()
  → arch::early_init()
  → console
  → mm (frames, page tables, heap)
  → irq/timers
  → scheduler
  → fs/net/drivers (initcalls)
  → execve(/init) o rdinit
  → idle
```

Hoy `kernel_main` valida el `BootInfo`, imprime `kernel: boot ok`, dibuja un
patrón de bandas en el framebuffer GOP, inicializa el frame allocator bitmap y
parsea FADT/MADT/MCFG; después entra en `hlt`. El stub UEFI
(`src/bin/uefi.rs`, feature `uefi`) produce el `BootInfo` a partir del mapa de
memoria, GOP y RSDP de UEFI, y llama `ExitBootServices`.

## 3. Syscalls

`dispatch` recibe los registros crudos y devuelve un `i64` (valor o `-errno`).
Orden de implementación:

1. `getpid`, `getuid`, `gettid`, `uname`, `exit`.
2. `write` a fd 1/2 con validación de punteros y consola.
3. L0 completo (ver `kernel-abi`).
4. L1/L2 por área.

Reglas:

- `-ENOSYS` para no implementado; nunca éxito falso.
- Validar punteros con `copy_from_user` (cuando exista).
- Señales pendientes antes de volver a userland.

## 4. Scheduler

`RoundRobin` implementa `kernel_core::task::Scheduler`. Sustitución prevista:

- EEVDF-like con vruntime y `nice`.
- Runqueue per-CPU.
- Tickless.
- IPI de reschedule.

## 5. Panic

En bare metal: escribe `kernel: panic: ...` en COM1 y `hlt` en bucle. En host no se
compila el handler (evita conflicto con `std`).

## 6. Testing

- Unit tests de scheduler y dispatcher en host.
- Boot test en QEMU/OVMF (F0) que espera `kernel: boot ok`.
- Syscall tests en guest (F1+).
- 24 h stress (F2+).

## 7. Próximos pasos

1. Entry real de syscalls en `kernel-core/arch/x86_64`.
2. `copy_from_user`/`copy_to_user`.
3. Inicialización ordenada de servicios (initcalls).
4. Scheduler fair y SMP.
5. `execve` de `/init`.
