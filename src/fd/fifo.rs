//! Registro compartido de FIFOs con nombre.
//!
//! Un FIFO es un inodo de tmpfs sin buffer propio: todas las aperturas del
//! mismo inodo deben compartir un único [`Pipe`]. Este módulo mantiene un
//! `BTreeMap` indexado por [`CacheId`] cuyas entradas sólo guardan referencias
//! débiles. El registro nunca mantiene vivo un `Pipe`: cuando el último
//! descriptor cierra su extremo, el `Arc<Pipe>` desaparece y el siguiente
//! `open` crea un pipe nuevo. Eso conserva `EOF` (sin escritores) y `EPIPE`
//! (sin lectores) sin ningún estado extra.
//!
//! Una apertura `O_RDWR` crea un [`PipeDualEnd`] que cuenta a la vez como
//! lector y escritor del mismo pipe. Mientras ese descriptor siga abierto sus
//! dos extremos mantienen vivos los contadores, así que otros cierres no
//! provocan EOF ni `EPIPE` prematuros.
//!
//! Orden de bloqueo: el registro se toma por encima del estado interno de
//! [`Pipe`] y se libera antes de soltar extremos huérfanos, porque el `Drop` de
//! un extremo despierta waiters a través de `PROCESSES`. Sólo se guardan
//! `Weak`, así que reemplazar una entrada nunca destruye un `Pipe` bajo el
//! candado del registro.

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};

use kernel_abi::Errno;
use kernel_abi::flags::OpenFlags;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::vfs::{CacheId, Inode};

use super::pipe::{Pipe, PipeReadEnd, PipeWriteEnd};
use super::table::FdObject;

/// Máscara del modo de acceso (`O_ACCMODE`).
const ACCESS_MASK: u32 = 0o3;
const ACCESS_RDONLY: u32 = 0o0;
const ACCESS_WRONLY: u32 = 0o1;
const ACCESS_RDWR: u32 = 0o2;

/// Entrada débil de un FIFO abierto al menos una vez.
struct Entry {
    pipe: Weak<Pipe>,
    read: Weak<PipeReadEnd>,
    write: Weak<PipeWriteEnd>,
}

impl Entry {
    fn new(read: &Arc<PipeReadEnd>, write: &Arc<PipeWriteEnd>) -> Self {
        Self {
            pipe: Arc::downgrade(read.pipe_arc()),
            read: Arc::downgrade(read),
            write: Arc::downgrade(write),
        }
    }

    /// Una entrada es basura cuando ni el pipe ni sus extremos siguen vivos.
    ///
    /// El conteo del pipe es el criterio real; los extremos se comprueban para
    /// no descartar una entrada cuyo pipe aún no ha sido liberado.
    fn is_dead(&self) -> bool {
        self.pipe.strong_count() == 0
            && self.read.strong_count() == 0
            && self.write.strong_count() == 0
    }
}

/// FIFOs abiertos, indexados por la identidad estable del inodo.
static FIFOS: SpinLock<BTreeMap<CacheId, Entry>> = SpinLock::new(BTreeMap::new());

/// Abre el extremo de un FIFO con nombre.
///
/// `O_RDONLY`, `O_WRONLY` y `O_RDWR` se resuelven aquí; el resto de la capa de
/// descriptores ya rechazó el modo de acceso inválido. `O_RDWR` abre un
/// descriptor dual que es lector y escritor del mismo `Pipe` y nunca bloquea,
/// como en Linux. El `O_NONBLOCK` de la apertura se guarda en cada extremo.
pub(crate) fn open(inode: &dyn Inode, flags: OpenFlags) -> KernelResult<FdObject> {
    let id = inode
        .cache_id()
        .ok_or(KernelError::Abi(Errno::EOPNOTSUPP))?;
    let nonblock = flags.contains(OpenFlags::NONBLOCK);
    match flags.bits() & ACCESS_MASK {
        ACCESS_RDONLY => Ok(open_read(id, nonblock)),
        ACCESS_WRONLY => Ok(open_write(id, nonblock)),
        ACCESS_RDWR => Ok(open_dual(id, nonblock)),
        _ => Err(KernelError::InvalidArgument),
    }
}

fn open_read(id: CacheId, nonblock: bool) -> FdObject {
    let (end, orphan) = {
        let mut registry = FIFOS.lock();
        registry.retain(|_, entry| !entry.is_dead());
        match registry.get(&id).and_then(|entry| entry.pipe.upgrade()) {
            Some(pipe) => {
                let end = Pipe::attach_read_fifo(Arc::clone(&pipe), nonblock, id);
                if let Some(entry) = registry.get_mut(&id) {
                    entry.read = Arc::downgrade(&end);
                }
                (end, None)
            }
            None => {
                let (read, write) = Pipe::create(nonblock);
                let end = Pipe::attach_read_fifo(Arc::clone(read.pipe_arc()), nonblock, id);
                let _ = registry.insert(id, Entry::new(&end, &write));
                (end, Some((read, write)))
            }
        }
    };
    // El extremo no solicitado no debe mantener vivo el Pipe ni sus contadores
    // de escritores; se libera fuera del candado del registro.
    drop(orphan);
    FdObject::PipeRead(end)
}

fn open_write(id: CacheId, nonblock: bool) -> FdObject {
    let (end, orphan) = {
        let mut registry = FIFOS.lock();
        registry.retain(|_, entry| !entry.is_dead());
        match registry.get(&id).and_then(|entry| entry.pipe.upgrade()) {
            Some(pipe) => {
                let end = Pipe::attach_write_fifo(Arc::clone(&pipe), nonblock, id);
                if let Some(entry) = registry.get_mut(&id) {
                    entry.write = Arc::downgrade(&end);
                }
                (end, None)
            }
            None => {
                let (read, write) = Pipe::create(nonblock);
                let end = Pipe::attach_write_fifo(Arc::clone(write.pipe_arc()), nonblock, id);
                let _ = registry.insert(id, Entry::new(&read, &end));
                (end, Some((read, write)))
            }
        }
    };
    drop(orphan);
    FdObject::PipeWrite(end)
}

fn open_dual(id: CacheId, nonblock: bool) -> FdObject {
    let (end, orphan) = {
        let mut registry = FIFOS.lock();
        registry.retain(|_, entry| !entry.is_dead());
        match registry.get(&id).and_then(|entry| entry.pipe.upgrade()) {
            Some(pipe) => {
                let end = Pipe::attach_dual_fifo(Arc::clone(&pipe), nonblock, id);
                (end, None)
            }
            None => {
                let (read, write) = Pipe::create(nonblock);
                let end = Pipe::attach_dual_fifo(Arc::clone(read.pipe_arc()), nonblock, id);
                let _ = registry.insert(id, Entry::new(&read, &write));
                (end, Some((read, write)))
            }
        }
    };
    drop(orphan);
    FdObject::PipeDual(end)
}
