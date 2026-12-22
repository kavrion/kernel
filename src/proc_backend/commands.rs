//! Command line, cgroup membership and thread-group tracking helpers.

use super::*;

/// Record a successful `execve` argument vector for the running process.
///
/// Arguments are joined with NUL bytes and truncated to [`CMDLINE_MAX`];
/// `/proc/<pid>/cmdline` reads the stored bytes verbatim.
pub fn set_current_cmdline(argv: &[String]) {
    let mut bytes = [0u8; CMDLINE_MAX];
    let len = encode_cmdline(argv, &mut bytes);
    update_command(crate::process::current_pid(), Some(&bytes[..len]), None);
}

/// Record a successful `execve` path for `/proc/<pid>/exe`.
pub fn set_current_exe(path: &str) {
    update_command(crate::process::current_pid(), None, Some(path.as_bytes()));
}

/// Record that `pid` belongs to the cgroup at hierarchy-relative `path`.
///
/// Called from the cgroup2 driver when a PID is written to `cgroup.procs` or
/// `cgroup.threads`. Dead entries are pruned before inserting so the table
/// stays bounded by the process-table size; the path is normalized to begin
/// with `/`.
pub fn set_process_cgroup(pid: u64, path: &str) {
    let normalized = if path.starts_with('/') {
        String::from(path)
    } else {
        let mut text = String::from("/");
        text.push_str(path);
        text
    };
    let mut table = PROCESS_CGROUPS.lock();
    table.retain(|(tracked, _)| {
        *tracked == pid
            || process::process_info(*tracked)
                .is_some_and(|info| !matches!(info.state, TaskState::Zombie | TaskState::Dead))
    });
    if let Some(entry) = table.iter_mut().find(|(tracked, _)| *tracked == pid) {
        entry.1 = normalized;
        return;
    }
    if table.len() >= CGROUP_SLOTS {
        table.remove(0);
    }
    table.push((pid, normalized));
}

/// Drop every tracked cgroup assignment (used when the hierarchy unmounts).
pub fn clear_process_cgroups() {
    PROCESS_CGROUPS.lock().clear();
}

/// Hierarchy-relative cgroup path of `pid`, or `/` when unknown.
///
/// Membership follows `fork`/`clone` in Linux, so a PID without an explicit
/// `cgroup.procs` write inherits its parent's recorded path. That keeps
/// `/proc/<pid>/cgroup` correct for children such as login shells spawned by
/// a session leader.
pub(super) fn process_cgroup_path(pid: u64) -> String {
    const MAX_DEPTH: usize = 64;
    let mut current = pid;
    for _ in 0..MAX_DEPTH {
        if let Some(path) = PROCESS_CGROUPS
            .lock()
            .iter()
            .find(|(tracked, _)| *tracked == current)
            .map(|(_, path)| path.clone())
        {
            return path;
        }
        let Some(info) = process::process_info(current) else {
            break;
        };
        if info.ppid == 0 || info.ppid == current {
            break;
        }
        current = info.ppid;
    }
    String::from("/")
}

/// Clear command entries whose PID is no longer live.
///
/// An all-empty snapshot means the process table is not initialized yet (early
/// boot or host tests); entries seeded in that window are kept.
pub(super) fn prune_dead(
    commands: &mut [Command; COMMAND_SLOTS],
    snapshot: &[Option<ProcessInfo>],
) {
    if snapshot.iter().all(Option::is_none) {
        return;
    }
    for command in commands.iter_mut() {
        if command.pid == 0 {
            continue;
        }
        let alive = snapshot.iter().flatten().any(|info| {
            info.pid == command.pid && !matches!(info.state, TaskState::Zombie | TaskState::Dead)
        });
        if !alive {
            *command = Command::EMPTY;
        }
    }
}

/// Slot that should hold `pid`: its existing entry, a free entry, or the
/// oldest entry when the table is full.
pub(super) fn command_index(commands: &mut [Command; COMMAND_SLOTS], pid: u64) -> usize {
    commands
        .iter()
        .position(|command| command.pid == pid)
        .or_else(|| commands.iter().position(|command| command.pid == 0))
        .unwrap_or_else(|| {
            commands
                .iter()
                .enumerate()
                .min_by_key(|(_, command)| command.stamp)
                .map_or(0, |(index, _)| index)
        })
}

pub(super) fn update_command(pid: u64, argv: Option<&[u8]>, exe: Option<&[u8]>) {
    let snapshot = process::process_snapshot();
    let stamp = NEXT_STAMP.fetch_add(1, Ordering::Relaxed);
    let mut commands = COMMANDS.lock();
    prune_dead(&mut commands, &snapshot);
    let index = command_index(&mut commands, pid);
    let command = &mut commands[index];
    if command.pid != pid {
        *command = Command::EMPTY;
        command.pid = pid;
    }
    command.stamp = stamp;
    if let Some(argv) = argv {
        command.argv = [0; CMDLINE_MAX];
        command.argv_len = copy_into(&mut command.argv, argv);
    }
    if let Some(exe) = exe {
        command.exe = [0; EXE_MAX];
        command.exe_len = copy_into(&mut command.exe, exe);
    }
}

/// Copy the parent command entry (argv and executable path) to a new child.
///
/// `fork` and `CLONE_THREAD` children inherit the parent's `/proc/<pid>/exe`
/// before any `execve`; without this a freshly forked child reports `ENOENT`
/// on `/proc/self/exe`. Dead entries are pruned first so live parents are not
/// evicted by stale PIDs.
pub fn inherit_command(parent_pid: u64, child_pid: u64) {
    if parent_pid == 0 || child_pid == 0 || parent_pid == child_pid {
        return;
    }
    let snapshot = process::process_snapshot();
    let stamp = NEXT_STAMP.fetch_add(1, Ordering::Relaxed);
    let mut commands = COMMANDS.lock();
    prune_dead(&mut commands, &snapshot);
    let Some(parent) = commands
        .iter()
        .find(|command| command.pid == parent_pid)
        .copied()
    else {
        return;
    };
    let index = command_index(&mut commands, child_pid);
    let mut child = Command::EMPTY;
    child.pid = child_pid;
    child.stamp = stamp;
    child.argv_len = parent.argv_len;
    child.exe_len = parent.exe_len;
    child.argv = parent.argv;
    child.exe = parent.exe;
    commands[index] = child;
    drop(commands);
    // `CLONE_THREAD` copies the leader's parent PID, whereas `fork` sets the
    // child's parent to the calling PID. Use that to record thread-group
    // membership for `/proc/<pid>/task` even without changing ProcessInfo.
    if let (Some(parent), Some(child)) = (
        process::process_info(parent_pid),
        process::process_info(child_pid),
    ) && child.ppid != parent_pid
        && child.ppid == parent.ppid
    {
        let tgid = process::current_tgid();
        let mut groups = THREAD_GROUPS.lock();
        if !groups.iter().any(|(tid, _)| *tid == child_pid) {
            if groups.len() >= 256 {
                groups.remove(0);
            }
            groups.push((child_pid, tgid));
        }
    }
}

pub(super) fn command_for(pid: u64) -> Option<Command> {
    COMMANDS
        .lock()
        .iter()
        .find(|command| command.pid == pid)
        .copied()
}

pub(super) fn encode_cmdline(argv: &[String], out: &mut [u8]) -> usize {
    let mut len = 0;
    for arg in argv {
        let bytes = arg.as_bytes();
        let room = out.len().saturating_sub(len).saturating_sub(1);
        let count = bytes.len().min(room);
        out[len..len + count].copy_from_slice(&bytes[..count]);
        len += count;
        if len < out.len() {
            out[len] = 0;
            len += 1;
        }
        if len == out.len() || count < bytes.len() {
            break;
        }
    }
    len
}

pub(super) fn copy_into(destination: &mut [u8], source: &[u8]) -> usize {
    let len = destination.len().min(source.len());
    destination[..len].copy_from_slice(&source[..len]);
    len
}
