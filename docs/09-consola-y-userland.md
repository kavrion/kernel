# 09 — Consola y userland

> Tras el split (2026-12-28), `console`, `console_io`, `gfx/fbcon`, `input` y
> `drm` viven en `repos/services/src/` (`kernel-services`, reexportado por
> `kernel`); el init nativo KNA-1 está en `repos/kernel/src/native.rs` y el
> userland Linux/Arch solo se arranca con la feature `abi-linux`.

El detalle canónico de la consola de framebuffer está en
[tecnica/01-arranque-y-abi.md](tecnica/01-arranque-y-abi.md) y en
[estructura.md](estructura.md); los fixtures y los smokes, en
[repos/tests/qemu/README.md](../../tests/qemu/README.md) y en
[tecnica/07-testing-y-panic.md](tecnica/07-testing-y-panic.md).

## Consola de framebuffer (F4.0 preview)

`repos/services/src/gfx/fbcon.rs` monta una consola de texto sobre toda la pantalla del
framebuffer GOP. `init(BootInfo.framebuffer, format)` valida 32 bpp RGB/BGR y
la geometría (`stride >= width * 4`), reclama la ventana con `kernel_core::fb::FbMem`,
calcula `cols = min(width / 8, MAX_COLS)` y `rows = min(height / 16, MAX_ROWS)`,
pinta el fondo completo y publica `kernel: fbcon ok width=<w> height=<h>
cols=<c> rows=<r>`; también fija `TIOCGWINSZ` con esa geometría. El framebuffer
se limpia a negro al arrancar (`clear_framebuffer`), sin patrón de bandas. Un
formato, geometría o claim inválido deja la consola en serie y registra
`kernel: fbcon off reason=<motivo>` (`unsupported-format`, `invalid-geometry`,
`fbmem-claimed` o `no-framebuffer`).

El `KernelConsole` global escribe primero COM1 y después llama a
`fbcon::write`, que usa `try_lock`, no asigna memoria, no registra logs y
descarta el espejo si el framebuffer está ocupado; la salida serie y su orden
de bytes no cambian. El mismo camino hace que el `panic_handler` sea
serie-primero y que no pueda bloquearse si el pánico ocurre con el lock de
fbcon tomado. `TextGrid` interpreta `ESC[2J`/`ESC[J`/`ESC[H]`, movimiento de
cursor, borrado de línea, cursor `?25h/?25l`, guardar/restaurar cursor,
cadenas OSC/DCS y UTF-8 común, mientras que un shadow de celdas redibuja solo
lo que cambia. La consola ocupa toda la pantalla y es monocroma; no quedan
bandas de color y `cargo xtask screenshot` valida píxeles de texto sin color.

Límites de esta vista previa: sin parpadeo de cursor, sin colores por celda ni
SGR real, sin escalado de fuente, sin scrollback fuera de la pantalla y sin
redibujado fuera de `write` (la pantalla se queda con el último estado impreso).

## Consola canónica, login y userland del rootfs

La consola serie usa la disciplina canónica (`ICANON`/`ECHO`/`ECHOE`/`ECHOK`/
`ICRNL`/`ISIG`, `VMIN=1`, `VTIME=0`): edita la línea en el kernel, devuelve los
bytes al completar la línea y convierte `Ctrl-C`/`Ctrl-\`/`Ctrl-Z` en
`SIGINT`/`SIGQUIT`/`SIGTSTP`; sin bytes disponibles el lector duerme en
`Pending::ConsoleRead` y el sondeo UART lo despierta. `/dev/console`, `/dev/tty`
y los alias `/dev/tty0`, `/dev/tty1` y `/dev/ttyS0` comparten los mismos
callbacks y estado de termios, por lo que `getty` puede abrir el alias que
espere.

El teclado local (virtio-input, xHCI o PS/2) entra en la misma cola de consola
que la UART: `route_console_event` aplica modifiers y `terminal_key`
(`repos/services/src/console/keymap.rs`, movido desde `kernel-gfx`) traduce
Enter y Enter numérico a CR (`\r`), Backspace a DEL (`0x7f`), Ctrl a bytes de
control (incluido `Ctrl-C` `0x03`) y flechas/Home/End/PgUp/PgDn/Insert/Delete/
Backtab/F1-F12 a secuencias xterm. La disciplina canónica conserva `ICRNL`
(CR -> NL para shells), `ISIG`, eco y edición; las aplicaciones en modo raw
reciben CR y las secuencias, y la cola inserta cada secuencia completa de forma
atómica.

`KernelConsole` captura en `console/klog.rs` las líneas completas con prefijo
`kernel:` (ring de 256 registros × 256 B, sin asignaciones) y las publica en
`/dev/kmsg` (character device 1:11 registrado por
`abi-linux/src/linux_views/kmsg.rs` al instalar las vistas Linux, formato
`priority,seq,usec,flags;mensaje`), `/proc/kmsg` (texto plano 0400 root) y vía
`syslog(2)` (103); así journald importa los `kernel: ...` del boot y
`journalctl -k`/`dmesg` dejan de estar vacíos. Las líneas de usuario escritas en
`/dev/console` no se registran; `/proc/kmsg` es una foto no destructiva y el log
vive solo en RAM.

En la imagen instalada, `xinstall` deja `getty@tty1` habilitado, el login de
x/kavrion con `zsh`, el branding Kavrion en `os-release`/`issue`/systemd y el
hwdb pregenerado con `systemd-hwdb-update.service` enmascarado. QEMU/OVMF
alcanza Multi-User con validación post-instalación superada (`polkit.service`
falla en el perfil `core` mínimo, limitación conocida) y sin crash GLib; el único
diagnóstico `kernel: enosys` es el 467 benigno.

## Fixture busybox opcional

`repos/tests/userland/linux/` contiene los fixtures Linux x86_64 (incluido
`compositor.rs` con su uAPI DRM local); `repos/tests/userland/build.sh` está
gateado: por defecto sale rc=2 y solo compila/empaqueta con
`KAVRION_ABI=linux` o `KAVRION_BUILD_LINUX_FIXTURES=1`. Al ejecutarse con el
gate activo empaqueta `build/busybox` como `bin/busybox` cuando el binario está
presente (no se versiona: `build/` está ignorado). La shell lo lanza con el builtin `bb` (`fork` +
`execve("/bin/busybox", ["busybox", NULL], NULL)`) y espera con
`wait4(WNOHANG)` + `sched_yield`; busybox sin argumentos imprime
`BusyBox v1.35.0 ...`, el marcador que exige `interactive-smoke.py` con
`BUSYBOX=1`. El heap real de 1 GiB del stub cubre el cpio resultante (~1.2 MiB
frente a los ~35 KiB del fixture base).

Con `arch_prctl`, `brk`, `mmap`, los metadatos VFS, los relojes, `ioctl`,
`fcntl` y `writev` implementados, busybox imprime su banner
(`BusyBox v1.35.0 ...`), y `bb echo hello`, `bb cat /hello.txt` y `bb ls /`
terminan con `bb: status=0`. `bb ls /` ya imprime el listado
(`dev  etc  hello.txt  motd  tmp`), porque busybox escribe las entradas con
`writev` (20) y ahora la llamada llega a la consola.

Con la tabla de fds por proceso, `dup`/`dup2`/`dup3` (32/33/292) están
implementados y `dup2` (33) ya no aparece en la secuencia de
`kernel: enosys <nr>` del smoke con `BUSYBOX=1`. `sendfile` (40) tampoco
aparece: `bb cat /hello.txt` copia con `sendfile` y termina con
`bb: status=0`. Tampoco aparecen `ioctl` (16), `writev` (20), `fcntl` (72),
`rt_sigaction` (13), `rt_sigprocmask` (14) ni `getcwd` (79). `bb ls /` sigue
siendo diagnóstico en `interactive-smoke.py`, pero sus marcadores
(`hello.txt` y `bb: status=0`) están presentes. En el flujo manual `bb sh` +
`mount`/`umount` ya no aparece `kernel: enosys 89`: `readlink` (89/267) está
implementado, así que busybox puede consultar los enlaces de `/etc/mtab`; el
montaje y el desmontaje terminan bien.

`poll`/`ppoll` (7/271) y la familia `epoll` básica usan `fd_poll`: la consola
está lista en la dirección permitida, los ficheros regulares en ambas, y los
pipes informan de datos, espacio libre, EOF y peer cerrado. Si no hay ningún
descriptor listo, la llamada duerme con `Pending::Poll`/`Pending::Epoll` hasta
que un pipe cambia o vence el deadline; una señal entregable cancela con
`-EINTR`. Esto cubre el editor de línea de ash, que ya no depende de que el
`read` posterior bloquee.

Con el subconjunto de señales y el `SIGCHLD` real, ash interactivo ya completa
el ciclo de un applet externo: `bb sh` muestra `# `, `ls /` imprime el listado y vuelve al
prompt, `cat /hello.txt` imprime `hello from tmpfs`, `pwd` responde `/`,
`cd /tmp` + `pwd` responde `/tmp` y `exit` devuelve `bb: status=0` y
`kernel> `. El hijo llama a `rt_sigsuspend`; al exit del applet el padre recibe
el `SIGCHLD` pendiente, se despierta, ejecuta el handler de busybox, hace
`sigreturn` y `wait4` cosecha el zombie. El flujo de `bb sh` ya no registra
`sendfile` (40): `cat /hello.txt` copia con `sendfile`.

Con el gate activo (`KAVRION_ABI=linux`), `build.sh` instala además cada applet
útil como symlink relativo a busybox (`bin/ls -> busybox`, `bin/cat ->
busybox`, ...). `execve` resuelve esos
symlinks dentro del initramfs, así que `/bin/ls /` ejecuta de verdad el applet y
busybox imprime el listado (`dev etc hello.txt motd tmp`). El camino corto
`ls /` de ash sigue respondiendo `sh: ls: not found`: ash busca `ls` en el
`PATH` con `stat` contra el VFS/tmpfs, que solo expone el árbol de demostración
y no `/bin`; el initramfs solo se consulta en `execve`.

Con un applet externo, ash recupera el prompt como se describió arriba: el
bucle `while (!got_sigchld && !pending_sig) sigsuspend()` sale porque el kernel
entrega `SIGCHLD` y ejecuta el handler de busybox; `rt_sigreturn` restaura el
contexto. Al ejecutar un comando externo, ash usa `wait4` sin `WNOHANG` y queda
`Blocked` hasta que el hijo sale, sin polling ni busy-loop. `Ctrl-C`/`kill` ya
entregan `SIGINT`/`SIGTERM` y matan al applet por defecto; ash con handler
recupera el prompt. `Ctrl-Z` sobre un PTY detiene el grupo con `SIGTSTP` y
`jobs`/`bg`/`fg` funcionan sobre `wait4(WUNTRACED|WCONTINUED)`; `TIOCSWINSZ`
entrega `SIGWINCH`. No hay `siginfo`.
