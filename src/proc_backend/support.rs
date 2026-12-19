//! Formatting and command-name helpers for the kernel procfs backend.

use super::*;

/// Store a task command name from kernel syscall glue (`prctl(PR_SET_NAME)`).
pub fn set_task_comm(pid: u64, name: &[u8]) -> kernel_core::KernelResult<()> {
    if name.contains(&0) {
        return Err(kernel_core::KernelError::InvalidArgument);
    }
    let len = name.len().min(THREAD_COMM_MAX);
    let mut stored = [0u8; THREAD_COMM_MAX];
    stored[..len].copy_from_slice(&name[..len]);
    let mut table = THREAD_COMMS.lock();
    if let Some(entry) = table.iter_mut().find(|(tid, _, _)| *tid == pid) {
        entry.1 = stored;
        entry.2 = len;
    } else {
        if table.len() >= 256 {
            table.remove(0);
        }
        table.push((pid, stored, len));
    }
    Ok(())
}

/// Store the calling task's command name (`prctl(PR_SET_NAME)`).
pub fn set_current_comm(name: &[u8]) -> kernel_core::KernelResult<()> {
    set_task_comm(process::current_pid(), name)
}

/// Return the stored command name of the calling task, truncated at NUL.
pub fn current_comm() -> alloc::vec::Vec<u8> {
    let pid = process::current_pid();
    THREAD_COMMS
        .lock()
        .iter()
        .find(|(tid, _, _)| *tid == pid)
        .map(|(_, name, len)| name[..*len].to_vec())
        .unwrap_or_default()
}

/// Display name for `/proc/<pid>/sched` and `comm` fallbacks.
pub(super) fn display_process_name(pid: u64, _process: &ProcProcess) -> String {
    if let Some((_, name, len)) = THREAD_COMMS
        .lock()
        .iter()
        .find(|(tid, _, _)| *tid == pid)
        .cloned()
    {
        return String::from_utf8_lossy(&name[..len]).into_owned();
    }
    if let Some(command) = command_for(pid) {
        if command.argv_len != 0 {
            let argv = &command.argv[..command.argv_len];
            if let Some(arg) = argv.split(|byte| *byte == 0).find(|arg| !arg.is_empty()) {
                let base = arg.rsplit(|byte| *byte == b'/').next().unwrap_or(arg);
                let text: String = base
                    .iter()
                    .filter(|byte| byte.is_ascii_graphic() && **byte != b'(' && **byte != b')')
                    .take(15)
                    .map(|byte| char::from(*byte))
                    .collect();
                if !text.is_empty() {
                    return text;
                }
            }
        }
        if command.exe_len != 0 {
            let exe = &command.exe[..command.exe_len];
            let base = exe.rsplit(|byte| *byte == b'/').next().unwrap_or(exe);
            let text: String = base
                .iter()
                .filter(|byte| byte.is_ascii_graphic() && **byte != b'(' && **byte != b')')
                .take(15)
                .map(|byte| char::from(*byte))
                .collect();
            if !text.is_empty() {
                return text;
            }
        }
    }
    String::from("kernel")
}

/// Build `/proc/stat` from the process table and calibrated monotonic clock.
pub(super) fn proc_stat_text() -> Vec<u8> {
    const USER_HZ_TICK_NS: u64 = 10_000_000;
    let snapshot = process::process_snapshot();
    let mut user_ns = 0u64;
    let mut system_ns = 0u64;
    let mut running = 0usize;
    let mut blocked = 0usize;
    let mut max_pid = 1u64;
    for info in snapshot.iter().flatten() {
        max_pid = max_pid.max(info.pid);
        if let Some((user, system)) = process::cpu_time_ns(info.pid) {
            user_ns = user_ns.saturating_add(user);
            system_ns = system_ns.saturating_add(system);
        }
        match info.state {
            TaskState::Running | TaskState::Runnable => running += 1,
            TaskState::Blocked | TaskState::Sleeping => blocked += 1,
            _ => {}
        }
    }
    let uptime_ns = kernel_core::arch::monotonic_nanos();
    let user_ticks = user_ns / USER_HZ_TICK_NS;
    let system_ticks = system_ns / USER_HZ_TICK_NS;
    let total_ticks = uptime_ns / USER_HZ_TICK_NS;
    let idle_ticks = total_ticks.saturating_sub(user_ticks.saturating_add(system_ticks));
    let uptime_seconds = i64::try_from(uptime_ns / 1_000_000_000).unwrap_or(i64::MAX);
    let btime = kernel_core::time::realtime_epoch().saturating_sub(uptime_seconds);
    let cpu_line = format!("cpu  {user_ticks} 0 {system_ticks} {idle_ticks} 0 0 0 0 0 0\n");
    let mut text = String::new();
    text.push_str(&cpu_line);
    text.push_str(&cpu_line.replacen("cpu ", "cpu0 ", 1));
    text.push_str("intr 0\nctxt 0\n");
    text.push_str(&format!("btime {btime}\n"));
    text.push_str(&format!("processes {max_pid}\n"));
    text.push_str(&format!("procs_running {}\n", running.max(1)));
    text.push_str(&format!("procs_blocked {blocked}\n"));
    text.push_str("softirq 0 0 0 0 0 0 0 0 0 0 0\n");
    text.into_bytes()
}

/// Build `/proc/cpuinfo` for the single scheduler-visible BSP.
pub(super) fn cpuinfo_text() -> Vec<u8> {
    let mut text = String::new();
    text.push_str("processor\t: 0\n");
    text.push_str("vendor_id\t: GenuineIntel\n");
    text.push_str("cpu family\t: 6\n");
    text.push_str("model\t\t: 158\n");
    text.push_str("model name\t: Kavrion Virtual CPU\n");
    text.push_str("stepping\t: 10\n");
    text.push_str("cpu MHz\t\t: 1000.000\n");
    text.push_str("cache size\t: 0 KB\n");
    text.push_str("physical id\t: 0\n");
    text.push_str("siblings\t: 1\n");
    text.push_str("core id\t\t: 0\n");
    text.push_str("cpu cores\t: 1\n");
    text.push_str("apicid\t\t: 0\n");
    text.push_str("initial apicid\t: 0\n");
    text.push_str("fpu\t\t: yes\n");
    text.push_str("fpu_exception\t: yes\n");
    text.push_str("cpuid level\t: 13\n");
    text.push_str("wp\t\t: yes\n");
    text.push_str("flags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 syscall nx lm\n");
    text.push_str("bogomips\t: 2000.00\n");
    text.push_str("clflush size\t: 64\n");
    text.push_str("address sizes\t: 40 bits physical, 48 bits virtual\n\n");
    text.into_bytes()
}

pub(super) fn ipv4_route_hex(ip: crate::net::Ipv4Addr) -> String {
    format!("{:08X}", u32::from_le_bytes(ip.octets()))
}

pub(super) fn route_prefix_mask(prefix_len: u8) -> String {
    let prefix = prefix_len.min(32);
    let mask = if prefix == 0 {
        0u32
    } else {
        u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0)
    };
    format!("{:08X}", u32::from_le_bytes(mask.to_be_bytes()))
}

pub(super) fn mac_text(mac: crate::net::MacAddr) -> String {
    let bytes = mac.octets();
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    )
}

pub(super) fn proc_net_text(name: &str) -> Option<Vec<u8>> {
    let snapshot = crate::net::route_snapshot();
    let mut text = String::new();
    match name {
        "dev" => {
            text.push_str(
                "Inter-|   Receive                                                |  Transmit\n",
            );
            text.push_str(" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n");
            for link in &snapshot.links {
                text.push_str(&format!(
                    "{:>6}: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
                    link.name
                ));
            }
            Some(text.into_bytes())
        }
        "route" => {
            text.push_str("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n");
            for route in &snapshot.routes {
                let crate::net::RouteIp::V4(destination) = route.destination else {
                    continue;
                };
                let gateway = match route.gateway {
                    Some(crate::net::RouteIp::V4(address)) => ipv4_route_hex(address),
                    _ => String::from("00000000"),
                };
                let device = snapshot.link_name(route.ifindex).unwrap_or("eth0");
                let mut flags = 0x1u32;
                if route.gateway.is_some() {
                    flags |= 0x2;
                }
                if route.prefix_len == 32 {
                    flags |= 0x4;
                }
                let mask = route_prefix_mask(route.prefix_len);
                text.push_str(&format!(
                    "{device}\t{}\t{gateway}\t{flags:04X}\t0\t0\t{}\t{mask}\t0\t0\t0\n",
                    ipv4_route_hex(destination),
                    route.priority,
                ));
            }
            Some(text.into_bytes())
        }
        "arp" => {
            text.push_str(
                "IP address       HW type     Flags       HW address            Mask     Device\n",
            );
            for neighbor in &snapshot.neighbors {
                let crate::net::RouteIp::V4(address) = neighbor.destination else {
                    continue;
                };
                let device = snapshot.link_name(neighbor.ifindex).unwrap_or("eth0");
                text.push_str(&format!(
                    "{:<16} 0x1         0x2         {:<21} *        {device}\n",
                    address,
                    mac_text(neighbor.link_address)
                ));
            }
            Some(text.into_bytes())
        }
        "tcp" | "tcp6" => {
            text.push_str("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n");
            Some(text.into_bytes())
        }
        "udp" | "udp6" => {
            text.push_str("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n");
            Some(text.into_bytes())
        }
        "unix" => {
            text.push_str("Num       RefCount Protocol Flags    Type St Inode Path\n");
            Some(text.into_bytes())
        }
        "protocols" => {
            text.push_str("protocol  size sockets  memory press maxhdr  slab module     cl co di ac io in de sh ss gs se re sp bi br ha uh gp em\n");
            text.push_str("IP        1280      0       0   NI       0   yes  kernel      n  n  n  n  n  n  n  n  n  n  n  n  n  n  n  n  n  n  n\n");
            text.push_str("TCP       1984      0       0   NI      20   yes  kernel      y  y  y  n  n  y  y  y  y  y  y  n  y  y  n  n  n  n  n\n");
            text.push_str("UDP       1088      0       0   NI       0   yes  kernel      y  y  y  n  n  y  y  y  y  y  y  n  y  y  n  n  n  n  n\n");
            text.push_str("UNIX      1024      0       0   NI       0   yes  kernel      n  n  n  n  n  n  n  n  n  n  n  n  n  n  n  n  n  n  n\n");
            Some(text.into_bytes())
        }
        _ => None,
    }
}

/// Live CPU accounting for a cgroup v2 `cpu.stat` read.
///
/// Sums the calibrated per-process user/system nanoseconds of every live task
/// whose recorded cgroup path is the requested directory or a descendant.
pub(super) fn cgroup_cpu_stat_hook(path: &str, _ino: u64) -> Option<kernel_fs::cgroup2::CpuTimes> {
    let normalized = if path.is_empty() {
        "/"
    } else if path.starts_with('/') {
        path
    } else {
        // Callers pass hierarchy-relative paths; normalise without leaking.
        return Some(sum_cgroup_times(&alloc::format!("/{path}")));
    };
    Some(sum_cgroup_times(normalized))
}

fn sum_cgroup_times(path: &str) -> kernel_fs::cgroup2::CpuTimes {
    let mut times = kernel_fs::cgroup2::CpuTimes::default();
    let snapshot = process::process_snapshot();
    for info in snapshot.iter().flatten() {
        let member = process_cgroup_path(info.pid);
        let member = member.as_str();
        let in_scope = path == "/"
            || member == path
            || member
                .strip_prefix(path)
                .is_some_and(|rest| rest.starts_with('/'));
        if !in_scope {
            continue;
        }
        if let Some((user, system)) = process::cpu_time_ns(info.pid) {
            times.user_ns = times.user_ns.saturating_add(user);
            times.system_ns = times.system_ns.saturating_add(system);
            times.usage_ns = times.usage_ns.saturating_add(user.saturating_add(system));
        }
    }
    times
}
