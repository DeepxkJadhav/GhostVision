//! Plug and Play device state and conservative device-restart candidates.

use crate::{
    protocol::{CollectionStatus, Confidence, Evidence, ModuleId, ModuleSnapshot},
    util::{json_array, powershell_value, value_string},
};
use serde::{Deserialize, Serialize};

const DEVICE_QUERY: &str = "Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | Where-Object {$_.Status -ne 'OK'} | Select-Object InstanceId,FriendlyName,Class,Status,Problem | ConvertTo-Json -Compress";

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
