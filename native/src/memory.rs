//! Memory, kernel pools, commit charge, paging, and crash-dump header forensics.

use crate::{
    kernel::{describe_bugcheck, inspect_dump_header, kernel_memory_snapshot, collect_live_kernel_dump_paths},
    protocol::{CollectionStatus, Confidence, Evidence, ModuleId, ModuleSnapshot},
    util::{json_array, powershell_value, value_string, windows_dir},
};

const MEMORY_QUERY: &str = "$page=Get-CimInstance Win32_PageFileUsage -ErrorAction SilentlyContinue | Select-Object Name,AllocatedBaseSize,CurrentUsage,PeakUsage; [pscustomobject]@{PageFiles=$page} | ConvertTo-Json -Compress -Depth 4";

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
            snapshot.notes.push(error);
        }
    }

    if let Ok(kmem) = kernel_memory_snapshot() {
        let nonpaged_mb = kmem.kernel_nonpaged_bytes / (1024 * 1024);
        let paged_mb = kmem.kernel_paged_bytes / (1024 * 1024);
        let kernel_total_mb = kmem.kernel_total_bytes / (1024 * 1024);
        let cache_mb = kmem.system_cache_bytes / (1024 * 1024);
        snapshot.evidence.push(
            Evidence::new(
                "memory-kernel-pools",
                ModuleId::MemoryCrash,
                "Kernel pool, commit charge & handles",
                format!(
                    "Commit charge {}%, kernel nonpaged pool {nonpaged_mb} MB, paged pool {paged_mb} MB, handles {}, threads {}, processes {}, uptime {}h.",
                    kmem.commit_percent,
                    kmem.handle_count,
                    kmem.thread_count,
                    kmem.process_count,
                    kmem.uptime_seconds / 3600
                ),
                Confidence::High,
            )
            .with_fact("kernel_nonpaged_mb", nonpaged_mb.to_string())
            .with_fact("kernel_paged_mb", paged_mb.to_string())
            .with_fact("kernel_total_mb", kernel_total_mb.to_string())
            .with_fact("system_cache_mb", cache_mb.to_string())
            .with_fact("commit_total_bytes", kmem.commit_total_bytes.to_string())
            .with_fact("commit_limit_bytes", kmem.commit_limit_bytes.to_string())
            .with_fact("commit_percent", kmem.commit_percent.to_string())
            .with_fact("handle_count", kmem.handle_count.to_string())
            .with_fact("thread_count", kmem.thread_count.to_string())
            .with_fact("process_count", kmem.process_count.to_string())
            .with_fact("uptime_seconds", kmem.uptime_seconds.to_string()),
        );
    }

    if let Ok(value) = powershell_value(MEMORY_QUERY) {
        if let Some(page_files) = value.get("PageFiles") {
            for page in json_array(page_files.clone()) {
                let name = value_string(&page, "Name");
                if name.is_empty() {
                    continue;
                }
                snapshot.evidence.push(
                    Evidence::new(
                        format!("page-file-{}", crate::protocol::new_id("ref")),
                        ModuleId::MemoryCrash,
                        format!("Page file {name}"),
                        format!(
                            "Page file {name} has {} MB allocated, {} MB currently used, and {} MB peak usage.",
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
    }

    if !include_crash_evidence {
        snapshot
            .notes
            .push("Crash-dump collection was disabled by request scope.".to_owned());
        return snapshot;
    }

    let win_dir = windows_dir();
    let dumps = collect_live_kernel_dump_paths(&win_dir, 20);
    for (dump_path, is_live) in dumps {
        let name = dump_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("dump.dmp")
            .to_owned();
        let size_bytes = std::fs::metadata(&dump_path).map(|m| m.len()).unwrap_or(0);
        let parsed = inspect_dump_header(&dump_path);
        let mut ev = match parsed {
            Some(summary) if summary.bugcheck_code.is_some() => {
                let code = summary.bugcheck_code.unwrap_or(0);
                let (sym, desc) = describe_bugcheck(code);
                let mut item = Evidence::new(
                    format!(
                        "{}-{}",
                        if is_live { "live-kernel-dump" } else { "crash-minidump" },
                        crate::protocol::new_id("ref")
                    ),
                    ModuleId::MemoryCrash,
                    format!(
                        "{}: {name} (0x{code:08X} {sym})",
                        if is_live { "Live kernel report" } else { "Crash minidump" }
                    ),
                    format!("Decoded {} header: Stop 0x{code:08X} ({sym}) — {desc}", summary.format),
                    Confidence::High,
                )
                .with_fact("dump_format", summary.format)
                .with_fact("bugcheck_code", format!("0x{code:08X}"))
                .with_fact("bugcheck_name", sym);
                if !summary.bugcheck_params.is_empty() {
                    item = item.with_fact("bugcheck_params", summary.bugcheck_params.join(", "));
                }
                if let Some(addr) = summary.exception_address {
                    item = item.with_fact("exception_address", format!("0x{addr:016x}"));
                }
                item
            }
            Some(summary) => Evidence::new(
                format!(
                    "{}-{}",
                    if is_live { "live-kernel-dump" } else { "crash-minidump" },
                    crate::protocol::new_id("ref")
                ),
                ModuleId::MemoryCrash,
                format!(
                    "{}: {name}",
                    if is_live { "Live kernel report" } else { "Crash minidump" }
                ),
                format!("Valid {} crash dump header present ({size_bytes} bytes).", summary.format),
                Confidence::High,
            )
            .with_fact("dump_format", summary.format),
            None => Evidence::new(
                format!(
                    "{}-{}",
                    if is_live { "live-kernel-dump" } else { "crash-minidump" },
                    crate::protocol::new_id("ref")
                ),
                ModuleId::MemoryCrash,
                format!(
                    "{}: {name}",
                    if is_live { "Live kernel report" } else { "Crash minidump" }
                ),
                "Crash dump file present; header requires administrator read access or WinDbg.",
                Confidence::Medium,
            ),
        };
        ev = ev
            .with_fact("dump_name", name)
            .with_fact("dump_path", dump_path.display().to_string())
            .with_fact("dump_size_bytes", size_bytes.to_string())
            .with_fact("live_kernel_report", is_live.to_string());
        snapshot.evidence.push(ev);
    }

    let full_dump = win_dir.join("MEMORY.DMP");
    if full_dump.is_file() {
        let size_bytes = std::fs::metadata(&full_dump).map(|m| m.len()).unwrap_or(0);
        let parsed = inspect_dump_header(&full_dump);
        let mut ev = if let Some(summary) = parsed {
            let code_text = summary
                .bugcheck_code
                .map(|c| format!("0x{c:08X} ({})", describe_bugcheck(c).0))
                .unwrap_or_else(|| "unknown stop code".to_owned());
            Evidence::new(
                "crash-memory-dmp",
                ModuleId::MemoryCrash,
                format!("Kernel MEMORY.DMP present ({code_text})"),
                format!("MEMORY.DMP ({}) parsed: {code_text}.", summary.format),
                Confidence::High,
            )
            .with_fact("dump_format", summary.format)
            .with_fact(
                "bugcheck_code",
                summary
                    .bugcheck_code
                    .map(|c| format!("0x{c:08X}"))
                    .unwrap_or_default(),
            )
        } else {
            Evidence::new(
                "crash-memory-dmp",
                ModuleId::MemoryCrash,
                "Windows memory dump present",
                "MEMORY.DMP is present; full call-stack symbols require WinDbg.",
                Confidence::High,
            )
        };
        ev = ev
            .with_fact("dump_name", "MEMORY.DMP")
            .with_fact("dump_size_bytes", size_bytes.to_string());
        snapshot.evidence.push(ev);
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
