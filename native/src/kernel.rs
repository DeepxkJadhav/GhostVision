//! Native Windows kernel-adjacent telemetry, driver enumeration, boot/integrity
//! posture, kernel pool counters, and crash-dump header forensics.

use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedKernelDriver {
    pub base_address: String,
    pub base_name: String,
    pub image_path: String,
    pub is_system32_driver: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelMemorySnapshot {
    pub page_size_bytes: u64,
    pub commit_total_bytes: u64,
    pub commit_limit_bytes: u64,
    pub commit_percent: u64,
    pub physical_total_bytes: u64,
    pub physical_available_bytes: u64,
    pub system_cache_bytes: u64,
    pub kernel_total_bytes: u64,
    pub kernel_paged_bytes: u64,
    pub kernel_nonpaged_bytes: u64,
    pub handle_count: u32,
    pub process_count: u32,
    pub thread_count: u32,
    pub uptime_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BootStartFlags {
    pub raw_options: String,
    pub test_signing: bool,
    pub kernel_debug: bool,
    pub no_integrity_checks: bool,
    pub disable_elam_drivers: bool,
    pub safe_boot: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KernelPosture {
    pub boot_flags: BootStartFlags,
    pub hvci_enabled: Option<bool>,
    pub vbs_enabled: Option<bool>,
    pub vulnerable_driver_blocklist: Option<bool>,
    pub driver_verifier_active: bool,
    pub driver_verifier_targets: String,
    pub driver_verifier_level: Option<u32>,
    pub crash_dump_mode: Option<u32>,
    pub auto_reboot: Option<bool>,
    pub pending_reboot: bool,
    pub pending_reboot_reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DumpHeaderSummary {
    pub format: String,
    pub bugcheck_code: Option<u32>,
    pub bugcheck_name: Option<String>,
    pub bugcheck_params: Vec<String>,
    pub exception_code: Option<u32>,
    pub exception_address: Option<u64>,
}

/// Parse NT kernel `SystemStartOptions` string into normalized posture flags.
pub fn parse_system_start_options(raw: &str) -> BootStartFlags {
    let upper = raw.to_ascii_uppercase();
    let tokens: Vec<&str> = upper.split_whitespace().collect();
    let has_flag = |flag: &str| tokens.iter().any(|t| *t == flag || t.starts_with(&format!("{flag}=")));
    BootStartFlags {
        raw_options: raw.trim().to_owned(),
        test_signing: has_flag("TESTSIGNING"),
        kernel_debug: has_flag("DEBUG") || has_flag("DEBUGPORT") || has_flag("1394DEBUG"),
        no_integrity_checks: has_flag("NOINTEGRITYCHECKS"),
        disable_elam_drivers: has_flag("DISABLE_ELAM_DRIVERS"),
        safe_boot: has_flag("SAFEBOOT"),
    }
}

/// Map a Windows BugCheck stop code to a concise symbolic name and explanation.
pub fn describe_bugcheck(code: u32) -> (&'static str, &'static str) {
    match code {
        0x0000001A => ("MEMORY_MANAGEMENT", "Severe kernel memory-management fault (RAM, pagefile, or driver pool corruption)."),
        0x0000001E => ("KMODE_EXCEPTION_NOT_HANDLED", "A kernel-mode program generated an unhandled exception."),
        0x0000003B => ("SYSTEM_SERVICE_EXCEPTION", "An exception occurred transitioning from user mode to kernel system service."),
        0x00000050 => ("PAGE_FAULT_IN_NONPAGED_AREA", "Invalid system memory referenced (faulty driver, antivirus filter, or RAM)."),
        0x0000007A => ("KERNEL_DATA_INPAGE_ERROR", "Kernel data could not be paged in from disk (storage link, disk sector, or RAM)."),
        0x0000007E => ("SYSTEM_THREAD_EXCEPTION_NOT_HANDLED", "A system kernel thread generated an unhandled exception."),
        0x0000009F => ("DRIVER_POWER_STATE_FAILURE", "A driver failed to complete a sleep/wake/power IRP transition in time."),
        0x000000D1 => ("DRIVER_IRQL_NOT_LESS_OR_EQUAL", "A kernel driver accessed pageable memory at raised IRQL."),
        0x000000EF => ("CRITICAL_PROCESS_DIED", "A critical Windows user/session process terminated unexpectedly."),
        0x00000116 => ("VIDEO_TDR_FAILURE", "GPU display driver stopped responding and timeout detection/recovery failed."),
        0x00000119 => ("VIDEO_SCHEDULER_INTERNAL_ERROR", "Windows video scheduler detected a fatal GPU command/driver error."),
        0x00000124 => ("WHEA_UNCORRECTABLE_ERROR", "Fatal hardware error reported by CPU, PCIe, or memory controller via WHEA."),
        0x00000133 => ("DPC_WATCHDOG_VIOLATION", "A Deferred Procedure Call (DPC) or ISR exceeded the kernel watchdog timeout."),
        0x00000139 => ("KERNEL_SECURITY_CHECK_FAILURE", "Kernel detected corruption of a critical security data structure or stack cookie."),
        0x00000141 => ("VIDEO_ENGINE_TIMEOUT_DETECTED", "Display driver engine failed to respond to a kernel reset probe (LiveKernelReport)."),
        0x00000144 => ("BUGCODE_USB3_DRIVER", "USB 3.0 host-controller/hub driver reported a live kernel diagnostic fault."),
        0x00000154 => ("UNEXPECTED_STORE_EXCEPTION", "Kernel memory-compression store caught an unexpected hardware/storage exception."),
        0x00000192 => ("KERNEL_AUTO_BOOST_LOCK_ACQUISITION_WITH_RAISED_IRQL", "Kernel lock acquisition violated IRQL lock-ordering rules."),
        0xC000021A => ("STATUS_SYSTEM_PROCESS_TERMINATED", "Winlogon or CSRSS terminated unexpectedly, halting the Windows session."),
        _ => ("KERNEL_BUGCHECK", "Windows captured a kernel stop code; inspect with WinDbg for call-stack symbols."),
    }
}

/// Inspect the binary header of a Windows crash dump (`PAGEDU64` or `MDMP`).
pub fn inspect_dump_header(path: &Path) -> Option<DumpHeaderSummary> {
    let mut file = File::open(path).ok()?;
    let mut header = vec![0_u8; 4096];
    let read_len = file.read(&mut header).ok()?;
    header.truncate(read_len);
    parse_dump_header_bytes(&header)
}

/// Parse raw header bytes from a Windows `PAGEDU64` or `MDMP` crash dump.
pub fn parse_dump_header_bytes(bytes: &[u8]) -> Option<DumpHeaderSummary> {
    if bytes.len() >= 0x60 && &bytes[0..8] == b"PAGEDU64" {
        let code = read_u32_le(bytes, 0x38)?;
        let mut params = Vec::with_capacity(4);
        for index in 0..4 {
            if let Some(param) = read_u64_le(bytes, 0x40 + index * 8) {
                params.push(format!("0x{param:016x}"));
            }
        }
        let (name, _) = describe_bugcheck(code);
        return Some(DumpHeaderSummary {
            format: "PAGEDU64".to_owned(),
            bugcheck_code: Some(code),
            bugcheck_name: Some(name.to_owned()),
            bugcheck_params: params,
            exception_code: None,
            exception_address: None,
        });
    }

    if bytes.len() >= 32 && &bytes[0..4] == b"MDMP" {
        let stream_count = read_u32_le(bytes, 8)? as usize;
        let dir_rva = read_u32_le(bytes, 12)? as usize;
        let mut exception_code = None;
        let mut exception_address = None;

        for idx in 0..stream_count.min(64) {
            let entry_offset = dir_rva.checked_add(idx * 12)?;
            if entry_offset + 12 > bytes.len() {
                break;
            }
            let stream_type = read_u32_le(bytes, entry_offset)?;
            let data_size = read_u32_le(bytes, entry_offset + 4)? as usize;
            let data_rva = read_u32_le(bytes, entry_offset + 8)? as usize;
            // ExceptionStream == 6: ThreadId (4) + Alignment (4) + ExceptionRecord { ExceptionCode (u32), ExceptionFlags (u32), ExceptionRecord (u64), ExceptionAddress (u64) }
            if stream_type == 6 && data_size >= 32 && data_rva + 32 <= bytes.len() {
                exception_code = read_u32_le(bytes, data_rva + 8);
                exception_address = read_u64_le(bytes, data_rva + 24);
            }
        }

        let bugcheck_name = exception_code.map(|code| describe_bugcheck(code).0.to_owned());
        return Some(DumpHeaderSummary {
            format: "MDMP".to_owned(),
            bugcheck_code: exception_code,
            bugcheck_name,
            bugcheck_params: Vec::new(),
            exception_code,
            exception_address,
        });
    }

    None
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice: [u8; 4] = bytes.get(offset..offset + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(slice))
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice: [u8; 8] = bytes.get(offset..offset + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(slice))
}

/// Normalize kernel driver NT paths (`\SystemRoot\System32\drivers\foo.sys`, `\??\C:\...`)
/// and indicate whether it resides in the core Windows driver store.
pub fn normalize_driver_path(raw: &str) -> (String, bool) {
    let trimmed = raw.trim();
    let normalized = if let Some(rest) = trimmed.strip_prefix(r"\SystemRoot\") {
        format!(r"{}\{rest}", crate::util::windows_dir().display())
    } else if let Some(rest) = trimmed.strip_prefix(r"\??\") {
        rest.to_owned()
    } else {
        trimmed.to_owned()
    };
    let lower = normalized.to_ascii_lowercase();
    let is_core = lower.contains(r"\windows\system32\drivers\")
        || lower.contains(r"\windows\system32\driverstore\")
        || lower.ends_with("ntoskrnl.exe")
        || lower.ends_with("hal.dll")
        || lower.ends_with("win32k.sys")
        || lower.ends_with("win32kbase.sys")
        || lower.ends_with("win32kfull.sys");
    (normalized, is_core)
}

#[cfg(windows)]
pub fn enumerate_loaded_drivers() -> Result<Vec<LoadedKernelDriver>, String> {
    use std::ffi::c_void;
    use windows_sys::Win32::System::ProcessStatus::{
        K32EnumDeviceDrivers, K32GetDeviceDriverBaseNameW, K32GetDeviceDriverFileNameW,
    };

    let mut needed: u32 = 0;
    let first = unsafe { K32EnumDeviceDrivers(std::ptr::null_mut(), 0, &mut needed) };
    if first == 0 && needed == 0 {
        return Err("K32EnumDeviceDrivers size probe failed".to_owned());
    }
    let count = (needed as usize / std::mem::size_of::<*mut c_void>()).max(64) + 32;
    let mut bases: Vec<*mut c_void> = vec![std::ptr::null_mut(); count];
    let mut bytes_returned: u32 = 0;
    let ok = unsafe {
        K32EnumDeviceDrivers(
            bases.as_mut_ptr(),
            (bases.len() * std::mem::size_of::<*mut c_void>()) as u32,
            &mut bytes_returned,
        )
    };
    if ok == 0 {
        return Err("K32EnumDeviceDrivers enumeration failed".to_owned());
    }
    let actual_count = (bytes_returned as usize / std::mem::size_of::<*mut c_void>()).min(bases.len());
    let mut drivers = Vec::with_capacity(actual_count);
    for &base in &bases[..actual_count] {
        if base.is_null() {
            continue;
        }
        let mut name_buf = [0_u16; 260];
        let name_len =
            unsafe { K32GetDeviceDriverBaseNameW(base, name_buf.as_mut_ptr(), name_buf.len() as u32) };
        let base_name = if name_len > 0 {
            String::from_utf16_lossy(&name_buf[..(name_len as usize).min(name_buf.len())])
        } else {
            String::new()
        };

        let mut path_buf = [0_u16; 520];
        let path_len =
            unsafe { K32GetDeviceDriverFileNameW(base, path_buf.as_mut_ptr(), path_buf.len() as u32) };
        let raw_path = if path_len > 0 {
            String::from_utf16_lossy(&path_buf[..(path_len as usize).min(path_buf.len())])
        } else {
            String::new()
        };
        let (image_path, is_system32_driver) = normalize_driver_path(&raw_path);
        drivers.push(LoadedKernelDriver {
            base_address: format!("0x{:016x}", base as usize),
            base_name,
            image_path,
            is_system32_driver,
        });
    }
    Ok(drivers)
}

#[cfg(not(windows))]
pub fn enumerate_loaded_drivers() -> Result<Vec<LoadedKernelDriver>, String> {
    Err("Windows kernel driver enumeration is unavailable on this platform".to_owned())
}

#[cfg(windows)]
pub fn kernel_memory_snapshot() -> Result<KernelMemorySnapshot, String> {
    use std::mem::size_of;
    use windows_sys::Win32::System::{
        ProcessStatus::{K32GetPerformanceInfo, PERFORMANCE_INFORMATION},
        SystemInformation::GetTickCount64,
    };

    let mut info: PERFORMANCE_INFORMATION = unsafe { std::mem::zeroed() };
    info.cb = size_of::<PERFORMANCE_INFORMATION>() as u32;
    let ok = unsafe { K32GetPerformanceInfo(&mut info, info.cb) };
    if ok == 0 {
        return Err("K32GetPerformanceInfo failed".to_owned());
    }
    let page = info.PageSize as u64;
    let commit_total = (info.CommitTotal as u64).saturating_mul(page);
    let commit_limit = (info.CommitLimit as u64).saturating_mul(page);
    let commit_percent = if commit_limit > 0 {
        ((commit_total as f64 / commit_limit as f64) * 100.0).round() as u64
    } else {
        0
    };
    let uptime_seconds = unsafe { GetTickCount64() } / 1000;
    Ok(KernelMemorySnapshot {
        page_size_bytes: page,
        commit_total_bytes: commit_total,
        commit_limit_bytes: commit_limit,
        commit_percent,
        physical_total_bytes: (info.PhysicalTotal as u64).saturating_mul(page),
        physical_available_bytes: (info.PhysicalAvailable as u64).saturating_mul(page),
        system_cache_bytes: (info.SystemCache as u64).saturating_mul(page),
        kernel_total_bytes: (info.KernelTotal as u64).saturating_mul(page),
        kernel_paged_bytes: (info.KernelPaged as u64).saturating_mul(page),
        kernel_nonpaged_bytes: (info.KernelNonpaged as u64).saturating_mul(page),
        handle_count: info.HandleCount,
        process_count: info.ProcessCount,
        thread_count: info.ThreadCount,
        uptime_seconds,
    })
}

#[cfg(not(windows))]
pub fn kernel_memory_snapshot() -> Result<KernelMemorySnapshot, String> {
    Err("Windows K32GetPerformanceInfo is unavailable on this platform".to_owned())
}

#[cfg(windows)]
pub fn collect_kernel_posture() -> KernelPosture {
    let start_opts = read_hklm_string(
        r"SYSTEM\CurrentControlSet\Control",
        "SystemStartOptions",
    )
    .unwrap_or_default();
    let boot_flags = parse_system_start_options(&start_opts);

    let hvci_enabled = read_hklm_dword(
        r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
        "Enabled",
    )
    .map(|v| v != 0);
    let vbs_enabled = read_hklm_dword(
        r"SYSTEM\CurrentControlSet\Control\DeviceGuard",
        "EnableVirtualizationBasedSecurity",
    )
    .map(|v| v != 0);
    let vulnerable_driver_blocklist = read_hklm_dword(
        r"SYSTEM\CurrentControlSet\Control\CI\Config",
        "VulnerableDriverBlocklistEnable",
    )
    .map(|v| v != 0);

    let verify_drivers = read_hklm_string(
        r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management",
        "VerifyDrivers",
    )
    .unwrap_or_default()
    .trim()
    .to_owned();
    let verify_level = read_hklm_dword(
        r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management",
        "VerifyDriverLevel",
    );
    let driver_verifier_active = !verify_drivers.is_empty() && verify_level.unwrap_or(0) != 0;

    let crash_dump_mode = read_hklm_dword(
        r"SYSTEM\CurrentControlSet\Control\CrashControl",
        "CrashDumpEnabled",
    );
    let auto_reboot = read_hklm_dword(
        r"SYSTEM\CurrentControlSet\Control\CrashControl",
        "AutoReboot",
    )
    .map(|v| v != 0);

    let mut pending_reboot_reasons = Vec::new();
    if hklm_key_exists(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending") {
        pending_reboot_reasons.push("Component Based Servicing (CBS) RebootPending".to_owned());
    }
    if hklm_key_exists(r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired") {
        pending_reboot_reasons.push("Windows Update RebootRequired".to_owned());
    }
    if read_hklm_value_present(
        r"SYSTEM\CurrentControlSet\Control\Session Manager",
        "PendingFileRenameOperations",
    ) {
        pending_reboot_reasons.push("Session Manager PendingFileRenameOperations".to_owned());
    }

    KernelPosture {
        boot_flags,
        hvci_enabled,
        vbs_enabled,
        vulnerable_driver_blocklist,
        driver_verifier_active,
        driver_verifier_targets: verify_drivers,
        driver_verifier_level: verify_level,
        crash_dump_mode,
        auto_reboot,
        pending_reboot: !pending_reboot_reasons.is_empty(),
        pending_reboot_reasons,
    }
}

#[cfg(not(windows))]
pub fn collect_kernel_posture() -> KernelPosture {
    KernelPosture::default()
}

/// Discover crash dump files in `%SystemRoot%\Minidump` and `%SystemRoot%\LiveKernelReports`.
pub fn collect_live_kernel_dump_paths(windows_dir: &Path, limit: usize) -> Vec<(PathBuf, bool)> {
    let mut found: Vec<(PathBuf, bool, std::time::SystemTime)> = Vec::new();

    let minidump_dir = windows_dir.join("Minidump");
    if let Ok(entries) = std::fs::read_dir(minidump_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file()
                && path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("dmp"))
            {
                let modified = entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .unwrap_or(std::time::UNIX_EPOCH);
                found.push((path, false, modified));
            }
        }
    }

    let lkr_dir = windows_dir.join("LiveKernelReports");
    collect_dmp_recursive(&lkr_dir, 0, &mut found);

    found.sort_by_key(|a| std::cmp::Reverse(a.2));
    found
        .into_iter()
        .take(limit)
        .map(|(path, is_live, _)| (path, is_live))
        .collect()
}

fn collect_dmp_recursive(
    dir: &Path,
    depth: usize,
    out: &mut Vec<(PathBuf, bool, std::time::SystemTime)>,
) {
    if depth > 2 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_dmp_recursive(&path, depth + 1, out);
        } else if path.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("dmp"))
        {
            let modified = entry
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(std::time::UNIX_EPOCH);
            out.push((path, true, modified));
        }
    }
}

#[cfg(windows)]
fn to_wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn hklm_key_exists(subkey: &str) -> bool {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
    };
    let wide = to_wide(subkey);
    let mut handle: HKEY = std::ptr::null_mut();
    let status = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide.as_ptr(), 0, KEY_READ, &mut handle) };
    if status == 0 {
        unsafe { RegCloseKey(handle) };
        true
    } else {
        false
    }
}

#[cfg(windows)]
fn read_hklm_value_present(subkey: &str, value_name: &str) -> bool {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
    };
    let subkey_w = to_wide(subkey);
    let value_w = to_wide(value_name);
    let mut handle: HKEY = std::ptr::null_mut();
    if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey_w.as_ptr(), 0, KEY_READ, &mut handle) } != 0 {
        return false;
    }
    let mut size = 0_u32;
    let status = unsafe {
        RegQueryValueExW(
            handle,
            value_w.as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut size,
        )
    };
    unsafe { RegCloseKey(handle) };
    status == 0 && size > 4
}

#[cfg(windows)]
fn read_hklm_dword(subkey: &str, value_name: &str) -> Option<u32> {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD,
    };
    let subkey_w = to_wide(subkey);
    let value_w = to_wide(value_name);
    let mut handle: HKEY = std::ptr::null_mut();
    if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey_w.as_ptr(), 0, KEY_READ, &mut handle) } != 0 {
        return None;
    }
    let mut data = 0_u32;
    let mut size = std::mem::size_of::<u32>() as u32;
    let mut reg_type = 0_u32;
    let status = unsafe {
        RegQueryValueExW(
            handle,
            value_w.as_ptr(),
            std::ptr::null_mut(),
            &mut reg_type,
            (&mut data as *mut u32).cast::<u8>(),
            &mut size,
        )
    };
    unsafe { RegCloseKey(handle) };
    if status == 0 && reg_type == REG_DWORD {
        Some(data)
    } else {
        None
    }
}

#[cfg(windows)]
fn read_hklm_string(subkey: &str, value_name: &str) -> Option<String> {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
        REG_EXPAND_SZ, REG_SZ,
    };
    let subkey_w = to_wide(subkey);
    let value_w = to_wide(value_name);
    let mut handle: HKEY = std::ptr::null_mut();
    if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey_w.as_ptr(), 0, KEY_READ, &mut handle) } != 0 {
        return None;
    }
    let mut size = 0_u32;
    let mut reg_type = 0_u32;
    let probe = unsafe {
        RegQueryValueExW(
            handle,
            value_w.as_ptr(),
            std::ptr::null_mut(),
            &mut reg_type,
            std::ptr::null_mut(),
            &mut size,
        )
    };
    if probe != 0 || size == 0 || (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ) {
        unsafe { RegCloseKey(handle) };
        return None;
    }
    let mut buf = vec![0_u16; (size as usize).div_ceil(2)];
    let status = unsafe {
        RegQueryValueExW(
            handle,
            value_w.as_ptr(),
            std::ptr::null_mut(),
            &mut reg_type,
            buf.as_mut_ptr().cast::<u8>(),
            &mut size,
        )
    };
    unsafe { RegCloseKey(handle) };
    if status != 0 {
        return None;
    }
    let text = String::from_utf16_lossy(&buf);
    Some(text.trim_end_matches('\0').to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_kernel_boot_start_options() {
        let clean = parse_system_start_options("NOEXECUTE=OPTIN  HALDETECT=ACPI");
        assert!(!clean.test_signing);
        assert!(!clean.kernel_debug);
        assert!(!clean.no_integrity_checks);

        let risky = parse_system_start_options("NOEXECUTE=OPTIN TESTSIGNING DEBUG NOINTEGRITYCHECKS");
        assert!(risky.test_signing);
        assert!(risky.kernel_debug);
        assert!(risky.no_integrity_checks);
    }

    #[test]
    fn parses_pagedu64_bugcheck_header() {
        let mut bytes = vec![0_u8; 0x80];
        bytes[0..8].copy_from_slice(b"PAGEDU64");
        bytes[0x38..0x3C].copy_from_slice(&0x00000133_u32.to_le_bytes());
        bytes[0x40..0x48].copy_from_slice(&0x0000000000000001_u64.to_le_bytes());
        let summary = parse_dump_header_bytes(&bytes).expect("PAGEDU64 should parse");
        assert_eq!(summary.format, "PAGEDU64");
        assert_eq!(summary.bugcheck_code, Some(0x133));
        assert_eq!(
            summary.bugcheck_name.as_deref(),
            Some("DPC_WATCHDOG_VIOLATION")
        );
        assert_eq!(summary.bugcheck_params[0], "0x0000000000000001");
    }

    #[test]
    fn parses_mdmp_exception_stream() {
        let mut bytes = vec![0_u8; 128];
        bytes[0..4].copy_from_slice(b"MDMP");
        bytes[8..12].copy_from_slice(&1_u32.to_le_bytes()); // 1 stream
        bytes[12..16].copy_from_slice(&32_u32.to_le_bytes()); // directory at 32
        // Stream entry at 32: type=6 (Exception), size=32, rva=64
        bytes[32..36].copy_from_slice(&6_u32.to_le_bytes());
        bytes[36..40].copy_from_slice(&32_u32.to_le_bytes());
        bytes[40..44].copy_from_slice(&64_u32.to_le_bytes());
        // ExceptionStream at 64: ExceptionCode at 64+8=72, ExceptionAddress at 64+24=88
        bytes[72..76].copy_from_slice(&0x0000009F_u32.to_le_bytes());
        bytes[88..96].copy_from_slice(&0xFFFFF80012345678_u64.to_le_bytes());

        let summary = parse_dump_header_bytes(&bytes).expect("MDMP should parse");
        assert_eq!(summary.format, "MDMP");
        assert_eq!(summary.bugcheck_code, Some(0x9F));
        assert_eq!(
            summary.bugcheck_name.as_deref(),
            Some("DRIVER_POWER_STATE_FAILURE")
        );
        assert_eq!(summary.exception_address, Some(0xFFFFF80012345678));
    }
}
