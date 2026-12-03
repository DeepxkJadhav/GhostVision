//! Plug and Play device state and conservative device-restart candidates.

use crate::protocol::{CollectionStatus, Confidence, Evidence, ModuleId, ModuleSnapshot};
#[cfg(windows)]
use crate::util::{json_array, powershell_value, value_string};
#[cfg(target_os = "linux")]
use crate::util::{command_output_allow_failure, linux_program, linux_read_file, AppResult};
#[cfg(target_os = "linux")]
use std::{
    collections::BTreeMap,
    fs,
    path::Path,
};
use serde::{Deserialize, Serialize};

const DEVICE_QUERY: &str = "@(Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | Where-Object {$_.Status -ne 'OK'} | Select-Object InstanceId,FriendlyName,Class,Status,Problem) | ConvertTo-Json -Compress";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceCandidate {
    pub instance_id: String,
    pub friendly_name: String,
    pub class: String,
    pub problem_code: String,
}

impl DeviceCandidate {
    pub fn is_valid_instance_id(&self) -> bool {
        valid_instance_id(&self.instance_id)
    }
}

#[cfg(windows)]
pub fn collect() -> ModuleSnapshot {
    let mut snapshot = ModuleSnapshot {
        module: ModuleId::Devices,
        status: CollectionStatus::Complete,
        collected_at: crate::protocol::now_rfc3339(),
        evidence: Vec::new(),
        notes: Vec::new(),
    };

    let value = match powershell_value(DEVICE_QUERY) {
        Ok(value) => value,
        Err(error) => {
            snapshot.status = CollectionStatus::Partial;
            snapshot.notes.push(error.to_string());
            return snapshot;
        }
    };

    for device in json_array(value) {
        let instance_id = value_string(&device, "InstanceId");
        let friendly_name = value_string(&device, "FriendlyName");
        let class = value_string(&device, "Class");
        let problem = value_string(&device, "Problem");
        let status = value_string(&device, "Status");
        if instance_id.is_empty() {
            continue;
        }
        snapshot.evidence.push(
            Evidence::new(
                format!("device-problem-{}", crate::protocol::new_id("ref")),
                ModuleId::Devices,
                format!("Device problem: {friendly_name}"),
                format!("PnP reports status {status}, problem {problem} for {friendly_name}."),
                if problem.is_empty() || problem == "0" {
                    Confidence::Medium
                } else {
                    Confidence::High
                },
            )
            .with_fact("instance_id", instance_id)
            .with_fact("friendly_name", friendly_name)
            .with_fact("device_class", class)
            .with_fact("problem_code", problem)
            .with_fact("status", status),
        );
    }
    snapshot
}

#[cfg(windows)]
pub fn restart_candidates() -> Vec<DeviceCandidate> {
    let value = match powershell_value(DEVICE_QUERY) {
        Ok(value) => value,
        Err(_) => return Vec::new(),
    };
    json_array(value)
        .into_iter()
        .filter_map(|device| {
            let candidate = DeviceCandidate {
                instance_id: value_string(&device, "InstanceId"),
                friendly_name: value_string(&device, "FriendlyName"),
                class: value_string(&device, "Class"),
                problem_code: value_string(&device, "Problem"),
            };
            (candidate.is_valid_instance_id() && has_real_problem(&candidate.problem_code))
                .then_some(candidate)
        })
        .collect()
}

/// A device only qualifies as a restart candidate when it reports a real
/// problem code. Problem code `0` means "no problem" and must not be offered.
pub fn has_real_problem(problem_code: &str) -> bool {
    let code = problem_code.trim();
    !code.is_empty() && code != "0"
}

pub fn valid_instance_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && !value.starts_with('-')
        && value.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '_' | '-' | '.' | '&' | '#' | '(' | ')' | '\\' | ':')
        })
}

#[cfg(test)]
mod tests {
    use super::valid_instance_id;

    #[test]
    fn device_ids_reject_shell_metacharacters() {
        assert!(valid_instance_id(r"PCI\VEN_8086&DEV_1234\4&1234&0&0000"));
        assert!(!valid_instance_id("USB\\ROOT; calc.exe"));
        assert!(!valid_instance_id("-restart-device"));
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use super::*;

    #[derive(Debug, Clone)]
    struct LinuxDeviceRecord {
        candidate: DeviceCandidate,
        device_id: String,
        provider: String,
        version: String,
        status: String,
    }

    pub fn collect() -> ModuleSnapshot {
        let mut snapshot = ModuleSnapshot {
            module: ModuleId::Devices,
            status: CollectionStatus::Complete,
            collected_at: crate::protocol::now_rfc3339(),
            evidence: Vec::new(),
            notes: Vec::new(),
        };

        let (records, notes) = discover_devices();
        for note in notes {
            snapshot.status = CollectionStatus::Partial;
            snapshot.notes.push(note);
        }

        for record in records {
            if !record.candidate.is_valid_instance_id()
                || !has_real_problem(&record.candidate.problem_code)
            {
                continue;
            }
            snapshot.evidence.push(
                Evidence::new(
                    format!("device-problem-{}", crate::protocol::new_id("ref")),
                    ModuleId::Devices,
                    format!("Device problem: {}", record.candidate.friendly_name),
                    format!(
                        "Linux sysfs reports status {} and problem {} for {}.",
                        record.status,
                        record.candidate.problem_code,
                        record.candidate.friendly_name
                    ),
                    Confidence::Medium,
                )
                .with_fact("instance_id", record.candidate.instance_id.clone())
                .with_fact("friendly_name", record.candidate.friendly_name.clone())
                .with_fact("device_class", record.candidate.class.clone())
                .with_fact("problem_code", record.candidate.problem_code.clone())
                .with_fact("status", record.status.clone())
                .with_fact("device_name", record.candidate.friendly_name.clone())
                .with_fact("device_id", record.device_id)
                .with_fact("provider", record.provider)
                .with_fact("version", record.version)
                .with_fact("date", "")
                .with_fact("restart_candidate", "true"),
            );
        }
        snapshot
    }

    pub fn restart_candidates() -> Vec<DeviceCandidate> {
        let (records, _) = discover_devices();
        records
            .into_iter()
            .map(|record| record.candidate)
            .filter(|candidate| {
                candidate.is_valid_instance_id() && has_real_problem(&candidate.problem_code)
            })
            .collect()
    }

    fn discover_devices() -> (Vec<LinuxDeviceRecord>, Vec<String>) {
        let mut notes = Vec::new();
        let pci_names = lspci_names(&mut notes);
        let mut records = Vec::new();

        match fs::read_dir("/sys/bus/pci/devices") {
            Ok(entries) => {
                for entry in entries.flatten() {
                    let path = entry.path();
                    let slot = entry.file_name().to_string_lossy().into_owned();
                    if !valid_sysfs_name(&slot) {
                        continue;
                    }
                    let properties = read_properties(&path.join("uevent"));
                    let driver = fs::read_link(path.join("driver"))
                        .ok()
                        .and_then(|target| {
                            target
                                .file_name()
                                .map(|name| name.to_string_lossy().into_owned())
                        })
                        .unwrap_or_default();
                    let lspci = pci_names.get(&slot).cloned().unwrap_or_default();
                    let friendly_name = if lspci.is_empty() {
                        properties
                            .get("PCI_ID")
                            .cloned()
                            .unwrap_or_else(|| slot.clone())
                    } else {
                        lspci.clone()
                    };
                    let device_class = properties
                        .get("PCI_CLASS")
                        .map(|class| format!("PCI class {class}"))
                        .unwrap_or_else(|| "PCI".to_owned());
                    let version = if driver.is_empty() {
                        String::new()
                    } else {
                        read_trimmed(&path.join("driver/module/version")).unwrap_or_default()
                    };
                    let (status, problem_code) = if driver.is_empty() {
                        ("unbound".to_owned(), "driver-not-bound".to_owned())
                    } else {
                        ("ok".to_owned(), String::new())
                    };
                    records.push(LinuxDeviceRecord {
                        candidate: DeviceCandidate {
                            instance_id: format!("pci-{slot}"),
                            friendly_name,
                            class: device_class,
                            problem_code,
                        },
                        device_id: slot,
                        provider: driver,
                        version,
                        status,
                    });
                }
            }
            Err(error) => notes.push(format!("unable to enumerate PCI devices: {error}")),
        }

        match fs::read_dir("/sys/bus/usb/devices") {
            Ok(entries) => {
                for entry in entries.flatten() {
                    let path = entry.path();
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if !valid_sysfs_name(&name) || name.contains(':') {
                        continue;
                    }
                    let interfaces = fs::read_dir(&path)
                        .map(|entries| {
                            entries
                                .flatten()
                                .filter(|interface| {
                                    interface
                                        .file_name()
                                        .to_string_lossy()
                                        .contains(':')
                                })
                                .map(|interface| interface.path())
                                .collect::<Vec<_>>()
                        })
                        .unwrap_or_default();
                    let unbound_interface = interfaces
                        .iter()
                        .any(|interface| !interface.join("driver").is_symlink());
                    let properties = read_properties(&path.join("uevent"));
                    let product = properties.get("PRODUCT").cloned().unwrap_or_default();
                    let friendly_name = if product.is_empty() {
                        format!("USB device {name}")
                    } else {
                        format!("USB device {product}")
                    };
                    let driver = interfaces
                        .iter()
                        .filter_map(|interface| {
                            fs::read_link(interface.join("driver")).ok().and_then(|target| {
                                target
                                    .file_name()
                                    .map(|driver| driver.to_string_lossy().into_owned())
                            })
                        })
                        .next()
                        .unwrap_or_default();
                    let (status, problem_code) = if unbound_interface {
                        ("unbound".to_owned(), "driver-not-bound".to_owned())
                    } else {
                        ("ok".to_owned(), String::new())
                    };
                    records.push(LinuxDeviceRecord {
                        candidate: DeviceCandidate {
                            instance_id: format!("usb-{name}"),
                            friendly_name,
                            class: "USB".to_owned(),
                            problem_code,
                        },
                        device_id: name,
                        provider: driver,
                        version: String::new(),
                        status,
                    });
                }
            }
            Err(error) => notes.push(format!("unable to enumerate USB devices: {error}")),
        }

        (records, notes)
    }

    fn lspci_names(notes: &mut Vec<String>) -> BTreeMap<String, String> {
        let mut names = BTreeMap::new();
        match linux_program("lspci") {
            Ok(program) => match command_output_allow_failure(&program, &["-D"]) {
                Ok(output) if output.succeeded() => {
                    for line in output.stdout.lines() {
                        let line = line.trim();
                        let Some((slot, description)) = line.split_once(char::is_whitespace) else {
                            continue;
                        };
                        if valid_sysfs_name(slot) && !description.trim().is_empty() {
                            names.insert(slot.to_owned(), description.trim().to_owned());
                        }
                    }
                }
                Ok(output) => notes.push(format!(
                    "lspci exited with {}: {}",
                    output.exit_code,
                    output.stderr.trim()
                )),
                Err(error) => notes.push(format!("lspci query failed: {error}")),
            },
            Err(error) => notes.push(error.to_string()),
        }
        names
    }

    fn read_properties(path: &Path) -> BTreeMap<String, String> {
        let mut properties = BTreeMap::new();
        if let Ok(content) = linux_read_file(path) {
            for line in content.lines() {
                if let Some((key, value)) = line.split_once('=') {
                    properties.insert(key.to_owned(), value.to_owned());
                }
            }
        }
        properties
    }

    fn read_trimmed(path: &Path) -> Option<String> {
        linux_read_file(path)
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
    }

    fn valid_sysfs_name(value: &str) -> bool {
        !value.is_empty()
            && value.len() <= 128
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
    }
}

#[cfg(target_os = "linux")]
pub use linux_impl::{collect, restart_candidates};

#[cfg(all(test, target_os = "linux"))]
mod linux_tests {
    use super::linux_impl::read_properties;

    #[test]
    fn linux_device_properties_are_parsed() {
        let properties = read_properties(std::path::Path::new("/definitely/not/present"));
        assert!(properties.is_empty());
    }
}
