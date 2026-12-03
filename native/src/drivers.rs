//! Driver inventory and non-running kernel driver evidence.

use crate::protocol::{CollectionStatus, Confidence, Evidence, ModuleId, ModuleSnapshot};

#[cfg(windows)]
use crate::util::{command_output_allow_failure, json_array, powershell_value, system32_dir, value_string};

#[cfg(target_os = "linux")]
use crate::util::{command_output_allow_failure, linux_program, linux_read_file};
#[cfg(target_os = "linux")]
use std::{
    collections::BTreeMap,
    fs,
    path::Path,
};

#[cfg(windows)]
mod windows_impl {
    use super::*;

    const DRIVER_QUERY: &str = "$drivers=Get-CimInstance Win32_SystemDriver | Select-Object Name,DisplayName,State,Status,StartMode,ExitCode,PathName; $signed=Get-CimInstance Win32_PnPSignedDriver | Where-Object {$_.IsSigned -eq $false -and ($_.DeviceName -or $_.InfName)} | Select-Object DeviceName,DriverVersion,Manufacturer,InfName,IsSigned; [pscustomobject]@{Drivers=$drivers;Unsigned=$signed} | ConvertTo-Json -Compress -Depth 4";

    pub fn collect() -> ModuleSnapshot {
        let mut snapshot = ModuleSnapshot {
            module: ModuleId::Drivers,
            status: CollectionStatus::Complete,
            collected_at: crate::protocol::now_rfc3339(),
            evidence: Vec::new(),
            notes: Vec::new(),
        };

        let ring0_loaded = crate::kernel::enumerate_loaded_drivers()
            .ok()
            .filter(|list| !list.is_empty());
        if let Some(loaded) = &ring0_loaded {
            let total_loaded = loaded.len();
            let third_party: Vec<_> = loaded
                .iter()
                .filter(|driver| !driver.is_system32_driver && !driver.base_name.is_empty())
                .collect();
            let sample_names = third_party
                .iter()
                .take(20)
                .map(|driver| format!("{}@{}", driver.base_name, driver.base_address))
                .collect::<Vec<_>>()
                .join(", ");
            let sample_paths = third_party
                .iter()
                .take(15)
                .map(|driver| format!("{} ({})", driver.base_name, driver.image_path))
                .collect::<Vec<_>>()
                .join("; ");
            snapshot.evidence.push(
                Evidence::new(
                    "driver-loaded-kernel-summary",
                    ModuleId::Drivers,
                    "Loaded Ring-0 kernel modules",
                    format!(
                        "Enumerated {total_loaded} loaded kernel modules via EnumDeviceDrivers ({} outside System32\\drivers).",
                        third_party.len()
                    ),
                    Confidence::High,
                )
                .with_fact("loaded_driver_count", total_loaded.to_string())
                .with_fact("non_system32_driver_count", third_party.len().to_string())
                .with_fact("non_system32_drivers", sample_names)
                .with_fact("non_system32_paths", sample_paths),
            );
        }

        collect_minifilters(&mut snapshot);

        let value = match powershell_value(DRIVER_QUERY) {
            Ok(value) => value,
            Err(error) => {
                snapshot.status = CollectionStatus::Partial;
                snapshot.notes.push(error.to_string());
                return snapshot;
            }
        };

        if let Some(drivers) = value.get("Drivers") {
            let all_drivers = json_array(drivers.clone());

            if ring0_loaded.is_none() {
                let mut running_count = 0_usize;
                let mut third_party_running: Vec<(String, String)> = Vec::new();
                for driver in &all_drivers {
                    if !value_string(driver, "State").eq_ignore_ascii_case("Running") {
                        continue;
                    }
                    running_count += 1;
                    let name = value_string(driver, "Name");
                    let raw_path = value_string(driver, "PathName");
                    if !raw_path.is_empty() {
                        let (norm_path, is_core) = crate::kernel::normalize_driver_path(&raw_path);
                        if !is_core && !name.is_empty() {
                            third_party_running.push((name, norm_path));
                        }
                    }
                }
                let sample_names = third_party_running
                    .iter()
                    .take(20)
                    .map(|(name, _)| name.clone())
                    .collect::<Vec<_>>()
                    .join(", ");
                let sample_paths = third_party_running
                    .iter()
                    .take(15)
                    .map(|(name, path)| format!("{name} ({path})"))
                    .collect::<Vec<_>>()
                    .join("; ");
                snapshot.evidence.push(
                    Evidence::new(
                        "driver-loaded-kernel-summary",
                        ModuleId::Drivers,
                        "Running kernel drivers (CIM fallback)",
                        format!(
                            "Detected {running_count} running kernel drivers via Win32_SystemDriver ({} outside core System32\\drivers).",
                            third_party_running.len()
                        ),
                        Confidence::High,
                    )
                    .with_fact("loaded_driver_count", running_count.to_string())
                    .with_fact("non_system32_driver_count", third_party_running.len().to_string())
                    .with_fact("non_system32_drivers", sample_names)
                    .with_fact("non_system32_paths", sample_paths),
                );
                snapshot.notes.push(
                    "Kernel module base addresses (EnumDeviceDrivers) require administrator elevation on this Windows build; fell back to Win32_SystemDriver.".to_owned(),
                );
            }

            let mut benign_stopped_count = 0_usize;
            for driver in all_drivers {
                let state = value_string(&driver, "State");
                let status = value_string(&driver, "Status");
                let start_mode = value_string(&driver, "StartMode");
                let name = value_string(&driver, "Name");
                let exit_code = value_string(&driver, "ExitCode")
                    .parse::<i64>()
                    .unwrap_or(0);
                if name.is_empty() || state.eq_ignore_ascii_case("Running") {
                    continue;
                }
                let is_auto_or_system = matches!(
                    start_mode.to_ascii_lowercase().as_str(),
                    "system" | "auto"
                );
                let benign_exit = matches!(exit_code, 0 | 31 | 50 | 1077 | 3224698910);
                let status_unhealthy = !status.is_empty() && !status.eq_ignore_ascii_case("OK");
                if !is_auto_or_system || (benign_exit && !status_unhealthy) {
                    benign_stopped_count += 1;
                    continue;
                }
                snapshot.evidence.push(
                    Evidence::new(
                        format!("driver-state-{name}"),
                        ModuleId::Drivers,
                        format!("Critical kernel driver {name} reported a fault"),
                        format!(
                            "Driver {name} ({}) reports state {state}, status {status}, start mode {start_mode}, exit code {exit_code}.",
                            value_string(&driver, "DisplayName")
                        ),
                        Confidence::High,
                    )
                    .with_fact("driver_name", name)
                    .with_fact("driver_state", state)
                    .with_fact("start_mode", start_mode)
                    .with_fact("exit_code", exit_code.to_string())
                    .with_fact("driver_critical_stopped", "true")
                    .with_fact("path", value_string(&driver, "PathName")),
                );
            }
            if benign_stopped_count > 0 {
                snapshot.notes.push(format!(
                    "{benign_stopped_count} inactive/demand/boot-only drivers are stopped normally."
                ));
            }
        }

        if let Some(unsigned) = value.get("Unsigned") {
            for driver in json_array(unsigned.clone()) {
                let name = value_string(&driver, "DeviceName");
                let inf_name = value_string(&driver, "InfName");
                if name.is_empty() && inf_name.is_empty() {
                    continue;
                }
                let label = if name.is_empty() { inf_name.clone() } else { name.clone() };
                snapshot.evidence.push(
                    Evidence::new(
                        format!("driver-unsigned-{}", crate::protocol::new_id("ref")),
                        ModuleId::Drivers,
                        "Unsigned driver inventory entry",
                        format!("CIM reports that the driver for {label} is not signed."),
                        Confidence::High,
                    )
                    .with_fact("device_name", label)
                    .with_fact("driver_version", value_string(&driver, "DriverVersion"))
                    .with_fact("inf_name", inf_name),
                );
            }
        }
        snapshot
    }

    fn collect_minifilters(snapshot: &mut ModuleSnapshot) {
        let fltmc = system32_dir().join("fltmc.exe");
        if !fltmc.is_file() {
            return;
        }
        match command_output_allow_failure(&fltmc, &["filters"]) {
            Ok(output) if output.succeeded() => {
                let filters: Vec<String> = output
                    .stdout
                    .lines()
                    .map(str::trim)
                    .filter(|line| {
                        !line.is_empty()
                            && !line.starts_with("Filter Name")
                            && !line.starts_with("---")
                    })
                    .filter_map(|line| {
                        let parts: Vec<&str> = line.split_whitespace().collect();
                        (parts.len() >= 3).then(|| format!("{} (alt {})", parts[0], parts[2]))
                    })
                    .collect();
                snapshot.evidence.push(
                    Evidence::new(
                        "driver-minifilter-stack",
                        ModuleId::Drivers,
                        "Filesystem minifilter stack",
                        format!("Detected {} active filesystem minifilters.", filters.len()),
                        Confidence::High,
                    )
                    .with_fact("minifilter_count", filters.len().to_string())
                    .with_fact(
                        "minifilters",
                        filters.into_iter().take(20).collect::<Vec<_>>().join(", "),
                    ),
                );
            }
            Ok(_) => {
                snapshot
                    .notes
                    .push("Filesystem minifilter altitudes (fltmc) require administrator elevation.".to_owned());
            }
            Err(error) => {
                snapshot.notes.push(format!("fltmc query skipped: {error}"));
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use super::*;

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct LsmodEntry {
        name: String,
        size: String,
        used_by: String,
        state: String,
    }

    pub fn collect() -> ModuleSnapshot {
        let mut snapshot = ModuleSnapshot {
            module: ModuleId::Drivers,
            status: CollectionStatus::Complete,
            collected_at: crate::protocol::now_rfc3339(),
            evidence: Vec::new(),
            notes: Vec::new(),
        };

        let mut lsmod_entries = BTreeMap::new();
        match linux_program("lsmod") {
            Ok(program) => match command_output_allow_failure(&program, &[]) {
                Ok(output) if output.succeeded() => {
                    for entry in parse_lsmod(&output.stdout) {
                        lsmod_entries.insert(entry.name.clone(), entry);
                    }
                }
                Ok(output) => {
                    snapshot.status = CollectionStatus::Partial;
                    snapshot.notes.push(format!(
                        "lsmod exited with {}: {}",
                        output.exit_code,
                        output.stderr.trim()
                    ));
                }
                Err(error) => {
                    snapshot.status = CollectionStatus::Partial;
                    snapshot.notes.push(format!("lsmod query failed: {error}"));
                }
            },
            Err(error) => {
                snapshot.status = CollectionStatus::Partial;
                snapshot.notes.push(error.to_string());
            }
        }

        let mut module_names = Vec::new();
        match fs::read_dir("/sys/module") {
            Ok(entries) => {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if valid_module_name(&name) {
                        module_names.push(name);
                    }
                }
            }
            Err(error) => {
                snapshot.status = CollectionStatus::Partial;
                snapshot
                    .notes
                    .push(format!("unable to enumerate /sys/module: {error}"));
            }
        }
        if module_names.is_empty() {
            module_names = lsmod_entries.keys().cloned().collect();
        }
        module_names.sort();
        module_names.dedup();

        if module_names.is_empty() {
            snapshot.status = CollectionStatus::Partial;
            snapshot
                .notes
                .push("No loaded Linux kernel modules were discovered.".to_owned());
            return snapshot;
        }

        snapshot.evidence.push(
            Evidence::new(
                "driver-loaded-kernel-summary",
                ModuleId::Drivers,
                "Loaded Linux kernel modules",
                format!(
                    "Discovered {} loaded kernel modules through /sys/module and lsmod.",
                    module_names.len()
                ),
                Confidence::High,
            )
            .with_fact("loaded_driver_count", module_names.len().to_string())
            .with_fact(
                "module_names",
                module_names.iter().take(50).cloned().collect::<Vec<_>>().join(", "),
            ),
        );

        for name in &module_names {
            let base = Path::new("/sys/module").join(name);
            let init_state = read_trimmed(&base.join("initstate"));
            let version = read_trimmed(&base.join("version")).unwrap_or_default();
            let description = read_trimmed(&base.join("description")).unwrap_or_default();
            let license = read_trimmed(&base.join("license")).unwrap_or_default();
            let lsmod_state = lsmod_entries.get(name).map(|entry| entry.state.clone());
            let state = init_state
                .filter(|state| !state.is_empty())
                .or(lsmod_state)
                .unwrap_or_else(|| "loaded".to_owned());
            let used_by = lsmod_entries
                .get(name)
                .map(|entry| entry.used_by.clone())
                .unwrap_or_default();
            let size = lsmod_entries
                .get(name)
                .map(|entry| entry.size.clone())
                .unwrap_or_default();

            snapshot.evidence.push(
                Evidence::new(
                    format!("driver-state-{name}"),
                    ModuleId::Drivers,
                    format!("Loaded kernel module {name}"),
                    format!(
                        "Linux reports kernel module {name} in state {state}{}.",
                        if description.is_empty() {
                            String::new()
                        } else {
                            format!(" ({description})")
                        }
                    ),
                    Confidence::High,
                )
                .with_fact("driver_name", name.clone())
                .with_fact("driver_state", state)
                .with_fact("start_mode", "loaded")
                .with_fact("exit_code", "")
                .with_fact("driver_critical_stopped", "false")
                .with_fact("path", base.to_string_lossy().into_owned())
                .with_fact("driver_version", version.clone())
                .with_fact("version", version)
                .with_fact("provider", "Linux kernel")
                .with_fact("status", "loaded")
                .with_fact("device_id", name.clone())
                .with_fact("module_description", description)
                .with_fact("module_license", license)
                .with_fact("module_used_by", used_by)
                .with_fact("module_size", size),
            );
        }

        snapshot
    }

    fn parse_lsmod(output: &str) -> Vec<LsmodEntry> {
        output
            .lines()
            .skip(1)
            .filter_map(|line| {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() < 4 || !valid_module_name(parts[0]) {
                    return None;
                }
                Some(LsmodEntry {
                    name: parts[0].to_owned(),
                    size: parts.get(1).copied().unwrap_or_default().to_owned(),
                    used_by: parts.get(2).copied().unwrap_or_default().to_owned(),
                    state: parts.get(3).copied().unwrap_or_default().to_owned(),
                })
            })
            .collect()
    }

    fn valid_module_name(name: &str) -> bool {
        !name.is_empty()
            && name.len() <= 128
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    }

    fn read_trimmed(path: &Path) -> Option<String> {
        linux_read_file(path)
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
    }
}

#[cfg(windows)]
pub use windows_impl::collect;
#[cfg(target_os = "linux")]
pub use linux_impl::collect;

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::linux_impl::parse_lsmod;

    #[test]
    fn lsmod_parser_reads_module_state() {
        let entries = parse_lsmod(
            "Module                  Size  Used by\n\
             nf_tables             270336  1\n\
             drm                    90112  2  Live 0x0000000000000000\n",
        );
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "nf_tables");
        assert_eq!(entries[1].state, "Live");
        assert_eq!(entries[1].used_by, "2");
    }
}
