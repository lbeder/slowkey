//! Runtime detection of hybrid CPUs and best-effort placement of KDF threads
//! onto performance cores.
//!
//! Homogeneous machines keep the default scheduler policy. Detection failures
//! are ignored so key derivation still runs.

use std::{cell::Cell, sync::OnceLock};

thread_local! {
    static APPLIED: Cell<bool> = const { Cell::new(false) };
}

static TOPOLOGY: OnceLock<Topology> = OnceLock::new();

#[derive(Clone, Debug, Eq, PartialEq)]
struct Topology {
    hybrid: bool,
    performance_cpus: Vec<u32>,
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    performance_cpu_set_ids: Vec<u32>,
}

/// Ask the current thread to run on performance cores when the host CPU is hybrid.
pub fn prefer_performance_cores() {
    APPLIED.with(|applied| {
        if applied.get() {
            return;
        }
        applied.set(true);
        apply_performance_preference(topology());
    });
}

fn topology() -> &'static Topology {
    TOPOLOGY.get_or_init(detect_topology)
}

fn detect_topology() -> Topology {
    detect_platform_topology().unwrap_or(Topology {
        hybrid: false,
        performance_cpus: Vec::new(),
        performance_cpu_set_ids: Vec::new(),
    })
}

fn apply_performance_preference(topology: &Topology) {
    if !topology.hybrid {
        return;
    }

    apply_platform_preference(topology);
}

#[cfg(target_os = "macos")]
fn detect_platform_topology() -> Option<Topology> {
    macos::detect_topology()
}

#[cfg(target_os = "macos")]
fn apply_platform_preference(topology: &Topology) {
    macos::apply_preference(topology);
}

#[cfg(target_os = "linux")]
fn detect_platform_topology() -> Option<Topology> {
    linux::detect_topology()
}

#[cfg(target_os = "linux")]
fn apply_platform_preference(topology: &Topology) {
    linux::apply_preference(topology);
}

#[cfg(target_os = "windows")]
fn detect_platform_topology() -> Option<Topology> {
    windows::detect_topology()
}

#[cfg(target_os = "windows")]
fn apply_platform_preference(topology: &Topology) {
    windows::apply_preference(topology);
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn detect_platform_topology() -> Option<Topology> {
    None
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn apply_platform_preference(_topology: &Topology) {}

#[cfg(any(target_os = "linux", test))]
fn hybrid_from_scores(scores: &[(u32, u64)]) -> Topology {
    let Some(max_score) = scores.iter().map(|(_, score)| *score).max() else {
        return Topology {
            hybrid: false,
            performance_cpus: Vec::new(),
            performance_cpu_set_ids: Vec::new(),
        };
    };
    let min_score = scores.iter().map(|(_, score)| *score).min().unwrap_or(max_score);
    let performance_cpus = scores
        .iter()
        .filter(|(_, score)| *score == max_score)
        .map(|(cpu, _)| *cpu)
        .collect::<Vec<_>>();

    Topology {
        hybrid: min_score < max_score && !performance_cpus.is_empty() && performance_cpus.len() < scores.len(),
        performance_cpus,
        performance_cpu_set_ids: Vec::new(),
    }
}

#[cfg(any(target_os = "linux", test))]
fn parse_cpu_list(list: &str) -> Vec<u32> {
    let mut cpus = Vec::new();

    for part in list.trim().split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }

        if let Some((start, end)) = part.split_once('-') {
            let Ok(start) = start.trim().parse::<u32>() else {
                continue;
            };
            let Ok(end) = end.trim().parse::<u32>() else {
                continue;
            };
            if start <= end {
                cpus.extend(start..=end);
            }
        } else if let Ok(cpu) = part.parse::<u32>() {
            cpus.push(cpu);
        }
    }

    cpus.sort_unstable();
    cpus.dedup();
    cpus
}

#[cfg(target_os = "macos")]
mod macos {
    use super::Topology;
    use std::ffi::CString;

    pub(super) fn detect_topology() -> Option<Topology> {
        let levels = sysctl_u32("hw.nperflevels")?;
        if levels < 2 {
            return Some(Topology {
                hybrid: false,
                performance_cpus: Vec::new(),
                performance_cpu_set_ids: Vec::new(),
            });
        }

        // Apple numbers performance levels from 0, with 0 the fastest class.
        let performance = sysctl_u32("hw.perflevel0.logicalcpu").unwrap_or(0);
        let mut others = 0u32;
        for level in 1..levels {
            others = others.saturating_add(sysctl_u32(&format!("hw.perflevel{level}.logicalcpu")).unwrap_or(0));
        }

        Some(Topology {
            hybrid: performance > 0 && others > 0,
            performance_cpus: (0..performance).collect(),
            performance_cpu_set_ids: Vec::new(),
        })
    }

    pub(super) fn apply_preference(_topology: &Topology) {
        // Apple Silicon does not reliably expose a public hard-affinity CPU list.
        // USER_INTERACTIVE is the supported hint that keeps work on performance cores.
        unsafe {
            libc::pthread_set_qos_class_self_np(libc::qos_class_t::QOS_CLASS_USER_INTERACTIVE, 0);
        }
    }

    pub(super) fn sysctl_u32(name: &str) -> Option<u32> {
        let c_name = CString::new(name).ok()?;
        let mut value = 0u32;
        let mut size = std::mem::size_of_val(&value);
        let rc = unsafe {
            libc::sysctlbyname(
                c_name.as_ptr(),
                (&mut value as *mut u32).cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        (rc == 0 && size == std::mem::size_of_val(&value)).then_some(value)
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{hybrid_from_scores, parse_cpu_list, Topology};
    use std::{fs, mem::size_of, path::Path};

    pub(super) fn detect_topology() -> Option<Topology> {
        if let Some(topology) = detect_intel_hybrid() {
            return Some(topology);
        }

        let scores = linux_cpu_scores()?;
        Some(hybrid_from_scores(&scores))
    }

    pub(super) fn apply_preference(topology: &Topology) {
        if topology.performance_cpus.is_empty() {
            return;
        }

        unsafe {
            let mut set: libc::cpu_set_t = std::mem::zeroed();
            libc::CPU_ZERO(&mut set);
            for cpu in &topology.performance_cpus {
                libc::CPU_SET(*cpu as usize, &mut set);
            }
            libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &set);
        }
    }

    fn detect_intel_hybrid() -> Option<Topology> {
        let cores = read_cpu_list("/sys/devices/cpu_core/cpus")?;
        let atoms = read_cpu_list("/sys/devices/cpu_atom/cpus")?;
        if cores.is_empty() || atoms.is_empty() {
            return None;
        }

        Some(Topology {
            hybrid: true,
            performance_cpus: cores,
            performance_cpu_set_ids: Vec::new(),
        })
    }

    fn linux_cpu_scores() -> Option<Vec<(u32, u64)>> {
        let mut scores = Vec::new();
        let entries = fs::read_dir("/sys/devices/system/cpu").ok()?;

        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_str()?;
            let Some(cpu) = name.strip_prefix("cpu").and_then(|id| id.parse::<u32>().ok()) else {
                continue;
            };

            if let Some(score) = cpu_score(cpu) {
                scores.push((cpu, score));
            }
        }

        (!scores.is_empty()).then_some(scores)
    }

    fn cpu_score(cpu: u32) -> Option<u64> {
        read_u64(&format!("/sys/devices/system/cpu/cpu{cpu}/cpu_capacity"))
            .or_else(|| read_u64(&format!("/sys/devices/system/cpu/cpu{cpu}/cpufreq/cpuinfo_max_freq")))
    }

    fn read_cpu_list(path: &str) -> Option<Vec<u32>> {
        let list = fs::read_to_string(path).ok()?;
        let cpus = parse_cpu_list(&list);
        (!cpus.is_empty()).then_some(cpus)
    }

    fn read_u64(path: &str) -> Option<u64> {
        fs::read_to_string(Path::new(path)).ok()?.trim().parse().ok()
    }
}

#[cfg(target_os = "windows")]
mod windows {
    use super::Topology;
    use std::mem::size_of;

    const CPU_SET_INFORMATION: u32 = 0;

    #[repr(C)]
    struct SystemCpuSetInformation {
        size: u32,
        kind: u32,
        id: u32,
        group: u16,
        logical_processor_index: u8,
        core_index: u8,
        last_level_cache_index: u8,
        numa_node_index: u8,
        efficiency_class: u8,
        all_flags: u8,
        reserved: u32,
        allocation_tag: u64,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut core::ffi::c_void;
        fn GetCurrentThread() -> *mut core::ffi::c_void;
        fn GetSystemCpuSetInformation(
            information: *mut core::ffi::c_void, buffer_length: u32, returned_length: *mut u32,
            process: *mut core::ffi::c_void, flags: u32,
        ) -> i32;
        fn SetThreadSelectedCpuSets(
            thread: *mut core::ffi::c_void, cpu_set_ids: *const u32, cpu_set_id_count: u32,
        ) -> i32;
    }

    pub(super) fn detect_topology() -> Option<Topology> {
        let entries = cpu_sets()?;
        if entries.is_empty() {
            return None;
        }

        let min_efficiency = entries.iter().map(|entry| entry.efficiency_class).min()?;
        let max_efficiency = entries.iter().map(|entry| entry.efficiency_class).max()?;
        let performance = entries
            .iter()
            .filter(|entry| entry.efficiency_class == min_efficiency)
            .collect::<Vec<_>>();

        Some(Topology {
            hybrid: min_efficiency < max_efficiency && !performance.is_empty() && performance.len() < entries.len(),
            performance_cpus: performance
                .iter()
                .map(|entry| u32::from(entry.logical_processor_index))
                .collect(),
            performance_cpu_set_ids: performance.iter().map(|entry| entry.id).collect(),
        })
    }

    pub(super) fn apply_preference(topology: &Topology) {
        if topology.performance_cpu_set_ids.is_empty() {
            return;
        }

        unsafe {
            SetThreadSelectedCpuSets(
                GetCurrentThread(),
                topology.performance_cpu_set_ids.as_ptr(),
                topology.performance_cpu_set_ids.len() as u32,
            );
        }
    }

    fn cpu_sets() -> Option<Vec<CpuSet>> {
        unsafe {
            let mut needed = 0u32;
            GetSystemCpuSetInformation(std::ptr::null_mut(), 0, &mut needed, GetCurrentProcess(), 0);
            if needed == 0 {
                return None;
            }

            let mut buffer = vec![0u8; needed as usize];
            if GetSystemCpuSetInformation(buffer.as_mut_ptr().cast(), needed, &mut needed, GetCurrentProcess(), 0) == 0
            {
                return None;
            }

            let mut offset = 0usize;
            let mut sets = Vec::new();
            while offset + size_of::<u32>() * 2 <= buffer.len() {
                let info = buffer.as_ptr().add(offset).cast::<SystemCpuSetInformation>();
                let size = (*info).size as usize;
                if size < size_of::<SystemCpuSetInformation>() || offset + size > buffer.len() {
                    break;
                }
                if (*info).kind == CPU_SET_INFORMATION {
                    sets.push(CpuSet {
                        id: (*info).id,
                        logical_processor_index: (*info).logical_processor_index,
                        efficiency_class: (*info).efficiency_class,
                    });
                }
                offset += size;
            }

            Some(sets)
        }
    }

    struct CpuSet {
        id: u32,
        logical_processor_index: u8,
        efficiency_class: u8,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cpu_list_expands_ranges_and_singletons() {
        assert_eq!(parse_cpu_list("0-3,8,10-11"), vec![0, 1, 2, 3, 8, 10, 11]);
        assert_eq!(parse_cpu_list(""), Vec::<u32>::new());
        assert_eq!(parse_cpu_list("3,1,1,2"), vec![1, 2, 3]);
        assert_eq!(parse_cpu_list("x,4-2,5"), vec![5]);
    }

    #[test]
    fn hybrid_from_scores_selects_the_fastest_class() {
        let topology = hybrid_from_scores(&[(0, 100), (1, 100), (2, 40), (3, 40)]);
        assert!(topology.hybrid);
        assert_eq!(topology.performance_cpus, vec![0, 1]);

        let homogeneous = hybrid_from_scores(&[(0, 100), (1, 100)]);
        assert!(!homogeneous.hybrid);
    }

    #[test]
    fn topology_detection_and_preference_do_not_panic() {
        let detected = topology();
        prefer_performance_cores();
        if detected.hybrid {
            assert!(!detected.performance_cpus.is_empty());
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn apple_silicon_detects_performance_and_efficiency_cores() {
        let detected = topology();
        let levels = macos::sysctl_u32("hw.nperflevels").unwrap_or(1);
        let performance = macos::sysctl_u32("hw.perflevel0.logicalcpu").unwrap_or(0);
        let efficiency = if levels >= 2 {
            (1..levels)
                .map(|level| macos::sysctl_u32(&format!("hw.perflevel{level}.logicalcpu")).unwrap_or(0))
                .sum::<u32>()
        } else {
            0
        };

        // Physical Apple Silicon exposes P and E cores. GitHub's macos-latest
        // VM reports Apple M1 (Virtual) with homogeneous vCPUs, so hybrid
        // detection must follow the topology the guest actually sees.
        if performance > 0 && efficiency > 0 {
            assert!(detected.hybrid, "expected a hybrid Apple Silicon CPU");
            assert!(!detected.performance_cpus.is_empty());
        } else {
            assert!(
                !detected.hybrid,
                "homogeneous or virtualized Apple Silicon should not be treated as hybrid"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_hybrid_threads_request_user_interactive_qos() {
        if !topology().hybrid {
            return;
        }

        prefer_performance_cores();

        let mut class = libc::qos_class_t::QOS_CLASS_UNSPECIFIED;
        let mut priority = 0;
        let rc = unsafe { libc::pthread_get_qos_class_np(libc::pthread_self(), &mut class, &mut priority) };
        assert_eq!(rc, 0);
        assert_eq!(class as u32, libc::qos_class_t::QOS_CLASS_USER_INTERACTIVE as u32);
    }
}
