//! Bounded local CPU, memory-pressure, and disk-latency sampling.

use crate::{
    protocol::{CollectionStatus, Confidence, Evidence, ModuleId, ModuleSnapshot},
    util::{powershell_value, value_string},
};
use serde_json::Value;

const PERFORMANCE_QUERY: &str = "$cpu=Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter \"Name='_Total'\" -ErrorAction SilentlyContinue | Select-Object PercentProcessorTime; $disk=Get-CimInstance Win32_PerfFormattedData_PerfDisk_PhysicalDisk -Filter \"Name='_Total'\" -ErrorAction SilentlyContinue | Select-Object AvgDisksecPerRead,AvgDisksecPerTransfer,CurrentDiskQueueLength; $mem=Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory -ErrorAction SilentlyContinue | Select-Object AvailableMBytes,PagesPersec; [pscustomobject]@{CPU=$cpu;Disk=$disk;Memory=$mem} | ConvertTo-Json -Compress -Depth 3";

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

fn nested_string(value: &Value, parent: &str, key: &str) -> String {
    value
        .get(parent)
        .map(|child| value_string(child, key))
        .unwrap_or_default()
}
