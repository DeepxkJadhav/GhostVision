//! Bounded local CPU, memory-pressure, and disk-latency sampling.

use crate::protocol::{CollectionStatus, Confidence, Evidence, ModuleId, ModuleSnapshot};
#[cfg(windows)]
use crate::util::{powershell_value, value_string};
#[cfg(target_os = "linux")]
use crate::util::{linux_read_file, AppResult};
#[cfg(windows)]
use serde_json::Value;

#[cfg(windows)]
const PERFORMANCE_QUERY: &str = "$cpu=Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter \"Name='_Total'\" -ErrorAction SilentlyContinue | Select-Object PercentProcessorTime; $disk=Get-CimInstance Win32_PerfFormattedData_PerfDisk_PhysicalDisk -Filter \"Name='_Total'\" -ErrorAction SilentlyContinue | Select-Object AvgDisksecPerRead,AvgDisksecPerTransfer,CurrentDiskQueueLength; $mem=Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory -ErrorAction SilentlyContinue | Select-Object AvailableMBytes,PagesPersec; [pscustomobject]@{CPU=$cpu;Disk=$disk;Memory=$mem} | ConvertTo-Json -Compress -Depth 3";

#[cfg(windows)]
pub fn collect(sample: bool) -> ModuleSnapshot {
    let mut snapshot = ModuleSnapshot {
        module: ModuleId::Performance,
        status: CollectionStatus::Complete,
        collected_at: crate::protocol::now_rfc3339(),
        evidence: Vec::new(),
        notes: Vec::new(),
    };
    if !sample {
        snapshot
            .notes
            .push("Performance sampling was disabled by request scope.".to_owned());
        return snapshot;
    }

    // Two short samples avoid a long-running counter collection while reducing
    // the chance that a single instantaneous spike becomes a finding.
    for sample_index in 0..2 {
        let value = match powershell_value(PERFORMANCE_QUERY) {
            Ok(value) => value,
            Err(error) => {
                snapshot.status = CollectionStatus::Partial;
                snapshot.notes.push(error.to_string());
                return snapshot;
            }
        };
        let cpu = nested_string(&value, "CPU", "PercentProcessorTime");
        let queue = nested_string(&value, "Disk", "CurrentDiskQueueLength");
        let read_latency = nested_string(&value, "Disk", "AvgDisksecPerRead");
        let available = nested_string(&value, "Memory", "AvailableMBytes");
        let pages = nested_string(&value, "Memory", "PagesPersec");
        snapshot.evidence.push(
            Evidence::new(
                format!("performance-sample-{}", sample_index + 1),
                ModuleId::Performance,
                "Bounded performance sample",
                format!(
                    "CPU utilization={cpu}%, disk queue={queue}, average read latency={read_latency} seconds, available memory={available} MB, pages/sec={pages}."
                ),
                Confidence::Medium,
            )
            .with_fact("sample_index", (sample_index + 1).to_string())
            .with_fact("cpu_percent", cpu)
            .with_fact("disk_queue_length", queue)
            .with_fact("disk_read_latency_seconds", read_latency)
            .with_fact("available_memory_mb", available)
            .with_fact("pages_per_second", pages),
        );
        if sample_index == 0 {
            std::thread::sleep(std::time::Duration::from_millis(750));
        }
    }
    snapshot
}

#[cfg(windows)]
fn nested_string(value: &Value, parent: &str, key: &str) -> String {
    value
        .get(parent)
        .map(|child| value_string(child, key))
        .unwrap_or_default()
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use super::*;
    use std::{
        collections::BTreeMap,
        path::Path,
        time::Instant,
    };

    #[derive(Debug, Clone, Copy, Default)]
    struct CpuTimes {
        total: u64,
        idle: u64,
    }

    #[derive(Debug, Clone, Copy, Default)]
    struct MemorySnapshot {
        total_kb: u64,
        available_kb: u64,
    }

    #[derive(Debug, Clone, Copy, Default)]
    struct DiskCounters {
        reads: u64,
        read_milliseconds: u64,
        weighted_io_milliseconds: u64,
    }

    pub fn collect(sample: bool) -> ModuleSnapshot {
        let mut snapshot = ModuleSnapshot {
            module: ModuleId::Performance,
            status: CollectionStatus::Complete,
            collected_at: crate::protocol::now_rfc3339(),
            evidence: Vec::new(),
            notes: Vec::new(),
        };
        if !sample {
            snapshot
                .notes
                .push("Performance sampling was disabled by request scope.".to_owned());
            return snapshot;
        }

        let mut previous_cpu = match read_cpu_times() {
            Ok(value) => value,
            Err(error) => {
                snapshot.status = CollectionStatus::Partial;
                snapshot.notes.push(error.to_string());
                return snapshot;
            }
        };
        let mut previous_disk = read_disk_counters().unwrap_or_default();
        let mut previous_major_faults = read_major_faults().unwrap_or_default();

        for sample_index in 0..2 {
            std::thread::sleep(std::time::Duration::from_millis(750));
            let started = Instant::now();
            let current_cpu = match read_cpu_times() {
                Ok(value) => value,
                Err(error) => {
                    snapshot.status = CollectionStatus::Partial;
                    snapshot.notes.push(error.to_string());
                    return snapshot;
                }
            };
            let current_disk = read_disk_counters().unwrap_or_default();
            let current_major_faults = read_major_faults().unwrap_or_default();
            let elapsed = started.elapsed().as_secs_f64().max(0.001);

            let cpu_percent = cpu_percent(previous_cpu, current_cpu);
            let memory = read_memory_snapshot().unwrap_or_default();
            let memory_load_percent = memory_load_percent(memory);
            let available_memory_mb = if memory.available_kb == 0 {
                String::new()
            } else {
                (memory.available_kb / 1024).to_string()
            };
            let pages_per_second = if previous_major_faults == 0 && current_major_faults == 0 {
                String::new()
            } else {
                current_major_faults
                    .saturating_sub(previous_major_faults)
                    .saturating_mul(1_000)
                    .checked_div((elapsed * 1_000.0).max(1.0) as u64)
                    .unwrap_or_default()
                    .to_string()
            };
            let disk_metrics = disk_metrics(previous_disk, current_disk, elapsed);
            let uptime_seconds = read_uptime_seconds().unwrap_or_default();

            if memory.total_kb == 0 {
                snapshot.status = CollectionStatus::Partial;
                snapshot
                    .notes
                    .push("Linux memory counters were unavailable during sampling.".to_owned());
            }
            if disk_metrics.is_none() {
                snapshot.status = CollectionStatus::Partial;
                snapshot.notes.push(
                    "Linux physical-disk counters were unavailable during sampling.".to_owned(),
                );
            }
            if uptime_seconds.is_empty() {
                snapshot.status = CollectionStatus::Partial;
                snapshot
                    .notes
                    .push("Linux uptime counters were unavailable during sampling.".to_owned());
            }

            let disk_queue = disk_metrics
                .as_ref()
                .map(|metrics| metrics.queue.to_string())
                .unwrap_or_default();
            let disk_latency = disk_metrics
                .as_ref()
                .map(|metrics| format!("{:.6}", metrics.read_latency_seconds))
                .unwrap_or_default();

            snapshot.evidence.push(
                Evidence::new(
                    format!("performance-sample-{}", sample_index + 1),
                    ModuleId::Performance,
                    "Bounded performance sample",
                    format!(
                        "CPU utilization={cpu_percent}%, disk queue={disk_queue}, average read latency={disk_latency} seconds, available memory={available_memory_mb} MB, pages/sec={pages_per_second}."
                    ),
                    Confidence::Medium,
                )
                .with_fact("sample_index", (sample_index + 1).to_string())
                .with_fact("cpu_percent", cpu_percent.to_string())
                .with_fact("disk_queue_length", disk_queue.clone())
                .with_fact("disk_read_latency_seconds", disk_latency.clone())
                .with_fact("available_memory_mb", available_memory_mb)
                .with_fact("pages_per_second", pages_per_second)
                .with_fact("cpu_load_percent", cpu_percent.to_string())
                .with_fact(
                    "memory_load_percent",
                    memory_load_percent
                        .map(|value| value.to_string())
                        .unwrap_or_default(),
                )
                .with_fact("disk_queue", disk_queue)
                .with_fact("disk_latency_seconds", disk_latency)
                .with_fact("uptime_seconds", uptime_seconds),
            );

            previous_cpu = current_cpu;
            previous_disk = current_disk;
            previous_major_faults = current_major_faults;
        }
        snapshot
    }

    fn read_cpu_times() -> AppResult<CpuTimes> {
        let content = linux_read_file(Path::new("/proc/stat"))
            .map_err(|error| crate::util::app_error(format!("unable to read /proc/stat: {error}")))?;
        parse_cpu_times(&content)
            .ok_or_else(|| crate::util::app_error("/proc/stat did not contain an aggregate CPU line"))
    }

    fn parse_cpu_times(content: &str) -> Option<CpuTimes> {
        let line = content.lines().find(|line| line.starts_with("cpu "))?;
        let values: Vec<u64> = line
            .split_whitespace()
            .skip(1)
            .filter_map(|value| value.parse::<u64>().ok())
            .collect();
        if values.len() < 4 {
            return None;
        }
        let total = values.iter().take(8).copied().sum::<u64>();
        let idle = values[3] + values.get(4).copied().unwrap_or_default();
        Some(CpuTimes { total, idle })
    }

    fn cpu_percent(before: CpuTimes, after: CpuTimes) -> u64 {
        let total = after.total.saturating_sub(before.total);
        let idle = after.idle.saturating_sub(before.idle);
        if total == 0 {
            return 0;
        }
        let busy = total.saturating_sub(idle);
        ((busy.saturating_mul(100)) / total).min(100)
    }

    fn read_memory_snapshot() -> Option<MemorySnapshot> {
        let content = linux_read_file(Path::new("/proc/meminfo")).ok()?;
        parse_memory(&content)
    }

    fn parse_memory(content: &str) -> Option<MemorySnapshot> {
        let values: BTreeMap<&str, u64> = content
            .lines()
            .filter_map(|line| {
                let (key, value) = line.split_once(':')?;
                let value = value.trim().strip_suffix(" kB")?;
                Some((key, value.trim().parse::<u64>().ok()?))
            })
            .collect();
        Some(MemorySnapshot {
            total_kb: *values.get("MemTotal")?,
            available_kb: *values.get("MemAvailable")?,
        })
    }

    fn memory_load_percent(memory: MemorySnapshot) -> Option<u64> {
        if memory.total_kb == 0 || memory.available_kb > memory.total_kb {
            return None;
        }
        Some(
            memory
                .total_kb
                .saturating_sub(memory.available_kb)
                .saturating_mul(100)
                / memory.total_kb,
        )
    }

    fn read_disk_counters() -> Option<DiskCounters> {
        let content = linux_read_file(Path::new("/proc/diskstats")).ok()?;
        parse_disk_counters(&content)
    }

    fn parse_disk_counters(content: &str) -> Option<DiskCounters> {
        let mut counters = DiskCounters::default();
        let mut found = false;
        for line in content.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 14 || !is_physical_disk(parts[2]) {
                continue;
            }
            found = true;
            counters.reads = counters.reads.saturating_add(parts[3].parse().unwrap_or(0));
            counters.read_milliseconds = counters
                .read_milliseconds
                .saturating_add(parts[6].parse().unwrap_or(0));
            counters.weighted_io_milliseconds = counters
                .weighted_io_milliseconds
                .saturating_add(parts[13].parse().unwrap_or(0));
        }
        found.then_some(counters)
    }

    fn is_physical_disk(name: &str) -> bool {
        (name.starts_with("sd") && name.len() > 2)
            || name.starts_with("nvme")
            || name.starts_with("vd")
            || name.starts_with("xvd")
            || name.starts_with("mmcblk")
            || name.starts_with("bcache")
    }

    fn disk_metrics(
        before: DiskCounters,
        after: DiskCounters,
        elapsed_seconds: f64,
    ) -> Option<(u64, f64)> {
        let elapsed_milliseconds = (elapsed_seconds * 1_000.0).max(1.0) as u64;
        let weighted_delta = after
            .weighted_io_milliseconds
            .saturating_sub(before.weighted_io_milliseconds);
        let queue = ((weighted_delta as f64) / elapsed_milliseconds as f64).round() as u64;
        let reads = after.reads.saturating_sub(before.reads);
        let read_milliseconds = after
            .read_milliseconds
            .saturating_sub(before.read_milliseconds);
        let read_latency_seconds = if reads == 0 {
            0.0
        } else {
            read_milliseconds as f64 / reads as f64 / 1_000.0
        };
        Some((queue, read_latency_seconds))
    }

    fn read_major_faults() -> Option<u64> {
        let content = linux_read_file(Path::new("/proc/vmstat")).ok()?;
        content.lines().find_map(|line| {
            let (key, value) = line.split_once(' ')?;
            (key == "pgmajfault").then(|| value.parse::<u64>().ok()).flatten()
        })
    }

    fn read_uptime_seconds() -> Option<String> {
        let content = linux_read_file(Path::new("/proc/uptime")).ok()?;
        let seconds = content.split_whitespace().next()?.parse::<f64>().ok()?;
        Some(seconds.round().to_string())
    }
}

#[cfg(target_os = "linux")]
pub use linux_impl::collect;

#[cfg(all(test, target_os = "linux"))]
mod linux_tests {
    use super::linux_impl::{cpu_percent, parse_cpu_times, parse_disk_counters, parse_memory};

    #[test]
    fn linux_cpu_delta_is_calculated() {
        let before = parse_cpu_times("cpu  100 0 100 800 0 0 0 0\n").expect("cpu line");
        let after = parse_cpu_times("cpu  150 0 150 900 0 0 0 0\n").expect("cpu line");
        assert_eq!(cpu_percent(before, after), 50);
    }

    #[test]
    fn linux_memory_and_disk_counters_are_parsed() {
        let memory = parse_memory("MemTotal: 1000 kB\nMemAvailable: 250 kB\n").expect("memory");
        assert_eq!(memory.total_kb, 1000);
        assert_eq!(memory.available_kb, 250);
        let disk = parse_disk_counters(
            " 8 0 sda 10 0 20 30 0 0 0 0 0 0 40 50\n 1 0 loop0 0 0 0 0 0 0 0 0 0 0 0 0\n",
        )
        .expect("disk");
        assert_eq!(disk.reads, 10);
        assert_eq!(disk.weighted_io_milliseconds, 40);
    }
}
