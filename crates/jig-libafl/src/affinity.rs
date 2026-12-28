/* SPDX-License-Identifier: MIT */
//! Topology-aware worker placement on Linux.
//!
//! Logical CPUs are ranked so that the fastest physical cores come first, one
//! hardware thread per physical core, before any SMT sibling or slower core.
//! Speed is taken from `cpufreq/cpuinfo_max_freq`, which separates
//! performance cores from efficiency cores and preferred cores from the rest
//! on hybrid parts. Only CPUs in the current affinity mask are considered.

use std::fs;

#[derive(Clone, Debug)]
struct Cpu {
    id: usize,
    max_khz: u64,
    package: i64,
    core: i64,
}

fn read_i64(path: String) -> Option<i64> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

#[cfg(target_os = "linux")]
fn allowed_cpus() -> Vec<usize> {
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set) };
    let n = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    if rc != 0 {
        return (0..n).collect();
    }
    (0..libc::CPU_SETSIZE as usize)
        .filter(|&i| unsafe { libc::CPU_ISSET(i, &set) })
        .collect()
}

#[cfg(not(target_os = "linux"))]
fn allowed_cpus() -> Vec<usize> {
    let n = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    (0..n).collect()
}

/// Logical CPUs in placement order: fastest physical cores first, one thread
/// per core, then SMT siblings, then slower cores.
pub fn placement_order() -> Vec<usize> {
    let mut cpus = Vec::new();
    for id in allowed_cpus() {
        let base = format!("/sys/devices/system/cpu/cpu{id}");
        let max_khz = read_i64(format!("{base}/cpufreq/cpuinfo_max_freq"))
            .map(|v| v.max(0) as u64)
            .unwrap_or(0);
        let core = read_i64(format!("{base}/topology/core_id")).unwrap_or(id as i64);
        let package = read_i64(format!("{base}/topology/physical_package_id")).unwrap_or(0);
        cpus.push(Cpu {
            id,
            max_khz,
            package,
            core,
        });
    }
    // Fastest first; within a speed class, lowest CPU id first.
    cpus.sort_by(|a, b| b.max_khz.cmp(&a.max_khz).then(a.id.cmp(&b.id)));
    let mut primary = Vec::new();
    let mut siblings = Vec::new();
    let mut seen: Vec<(i64, i64)> = Vec::new();
    for cpu in cpus {
        let key = (cpu.package, cpu.core);
        if seen.contains(&key) {
            siblings.push(cpu.id);
        } else {
            seen.push(key);
            primary.push(cpu.id);
        }
    }
    primary.extend(siblings);
    primary
}

/// Pin the calling thread to one logical CPU chosen for worker `index`.
/// Returns the CPU it was pinned to.
#[cfg(not(target_os = "linux"))]
pub fn pin_worker(_index: usize) -> Option<usize> {
    // Thread affinity APIs used on Linux are not available here.
    None
}

#[cfg(target_os = "linux")]
pub fn pin_worker(index: usize) -> Option<usize> {
    let order = placement_order();
    if order.is_empty() {
        return None;
    }
    let cpu = order[index % order.len()];
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    unsafe {
        libc::CPU_ZERO(&mut set);
        libc::CPU_SET(cpu, &mut set);
    }
    let rc = unsafe { libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set) };
    if rc == 0 {
        Some(cpu)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placement_order_lists_each_allowed_cpu_once() {
        let order = placement_order();
        let mut sorted = order.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), order.len());
        assert!(!order.is_empty());
    }
}
