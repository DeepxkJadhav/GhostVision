//! Memory, paging, crash-dump, and dump-inventory evidence.

use crate::{
    protocol::{CollectionStatus, Confidence, Evidence, ModuleId, ModuleSnapshot},
    util::{json_array, powershell_value, value_string},
};

const MEMORY_QUERY: &str = "$page=Get-CimInstance Win32_PageFileUsage -ErrorAction SilentlyContinue | Select-Object Name,AllocatedBaseSize,CurrentUsage,PeakUsage; $dump=Get-ChildItem -LiteralPath \"$env:SystemRoot\\Minidump\" -Filter '*.dmp' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 20 Name,Length,LastWriteTime; $memdump=Get-Item -LiteralPath \"$env:SystemRoot\\MEMORY.DMP\" -ErrorAction SilentlyContinue | Select-Object Name,Length,LastWriteTime; [pscustomobject]@{PageFiles=$page;MiniDumps=$dump;MemoryDump=$memdump} | ConvertTo-Json -Compress -Depth 4";

pub fn collect(include_crash_evidence: bool) -> ModuleSnapshot {
    let mut snapshot = ModuleSnapshot {
        module: ModuleId::MemoryCrash,
        status: CollectionStatus::Complete,
        collected_at: crate::protocol::now_rfc3339(),
        evidence: Vec::new(),
        notes: Vec::new(),
    };

    match native_memory_status() {
        Ok((load, total, available, page_total, page_available)) => {
            snapshot.evidence.push(
                Evidence::new(
                    "memory-native-status",
                    ModuleId::MemoryCrash,
                    "Physical and page-file memory",
                    format!(
                        "Memory load is {load}%; {available} of {total} physical bytes and {page_available} of {page_total} page-file bytes are available."
                    ),
                    Confidence::High,
                )
                .with_fact("memory_load_percent", load.to_string())
                .with_fact("total_physical_bytes", total.to_string())
                .with_fact("available_physical_bytes", available.to_string())
                .with_fact("total_page_file_bytes", page_total.to_string())
                .with_fact("available_page_file_bytes", page_available.to_string()),
            );
        }
        Err(error) => {
            snapshot.status = CollectionStatus::Partial;
            snapshot.notes.push(error.to_string());
        }
    }

    if !include_crash_evidence {
        snapshot
            .notes
            .push("Crash-dump collection was disabled by request scope.".to_owned());
        return snapshot;
    }

    let value = match powershell_value(MEMORY_QUERY) {
        Ok(value) => value,
        Err(error) => {
            snapshot.status = CollectionStatus::Partial;
            snapshot.notes.push(error.to_string());
            return snapshot;
        }
    };

    if let Some(page_files) = value.get("PageFiles") {
        for page in json_array(page_files.clone()) {
            let name = value_string(&page, "Name");
            snapshot.evidence.push(
                Evidence::new(
                    format!("page-file-{}", crate::protocol::new_id("ref")),
                    ModuleId::MemoryCrash,
                    format!("Page file {name}"),
                    format!(
                        "Page file {name} has {} bytes allocated, {} currently used, and {} peak usage.",
                        value_string(&page, "AllocatedBaseSize"),
                        value_string(&page, "CurrentUsage"),
                        value_string(&page, "PeakUsage")
                    ),
                    Confidence::High,
                )
                .with_fact("page_file", name)
                .with_fact("allocated_mb", value_string(&page, "AllocatedBaseSize"))
                .with_fact("current_usage_mb", value_string(&page, "CurrentUsage"))
                .with_fact("peak_usage_mb", value_string(&page, "PeakUsage")),
            );
        }
    }

    if let Some(minidumps) = value.get("MiniDumps") {
        for dump in json_array(minidumps.clone()) {
            let name = value_string(&dump, "Name");
            snapshot.evidence.push(
                Evidence::new(
                    format!("crash-minidump-{}", crate::protocol::new_id("ref")),
                    ModuleId::MemoryCrash,
                    format!("Crash minidump {name}"),
                    "A crash minidump is present. The dump contents require symbol-aware debugger analysis.",
                    Confidence::High,
                )
                .with_fact("dump_name", name)
                .with_fact("dump_size_bytes", value_string(&dump, "Length"))
                .with_fact("dump_time", value_string(&dump, "LastWriteTime")),
            );
        }
    }

    if let Some(memory_dump) = value.get("MemoryDump") {
        if !memory_dump.is_null() {
            snapshot.evidence.push(
                Evidence::new(
                    "crash-memory-dmp",
                    ModuleId::MemoryCrash,
                    "Windows memory dump present",
                    "MEMORY.DMP is present. The dump contents require symbol-aware debugger analysis.",
                    Confidence::High,
                )
                .with_fact("dump_name", value_string(memory_dump, "Name"))
                .with_fact("dump_size_bytes", value_string(memory_dump, "Length"))
                .with_fact("dump_time", value_string(memory_dump, "LastWriteTime")),
            );
        }
    }
    snapshot
}

#[cfg(windows)]
fn native_memory_status() -> Result<(u64, u64, u64, u64, u64), String> {
    use std::mem::size_of;
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    let mut status = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        dwMemoryLoad: 0,
        ullTotalPhys: 0,
        ullAvailPhys: 0,
        ullTotalPageFile: 0,
        ullAvailPageFile: 0,
        ullTotalVirtual: 0,
        ullAvailVirtual: 0,
        ullAvailExtendedVirtual: 0,
    };
    let result = unsafe { GlobalMemoryStatusEx(&mut status) };
    if result == 0 {
        return Err("GlobalMemoryStatusEx failed".to_owned());
    }
    Ok((
        status.dwMemoryLoad as u64,
        status.ullTotalPhys,
        status.ullAvailPhys,
        status.ullTotalPageFile,
        status.ullAvailPageFile,
    ))
}

#[cfg(not(windows))]
fn native_memory_status() -> Result<(u64, u64, u64, u64, u64), String> {
    Err("Windows GlobalMemoryStatusEx is unavailable on this platform".to_owned())
}
