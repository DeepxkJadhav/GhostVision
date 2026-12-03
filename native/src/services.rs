//! Windows service inventory and conservative restart candidates.

use crate::{
    protocol::{CollectionStatus, Confidence, Evidence, ModuleId, ModuleSnapshot},
    util::{json_array, powershell_value, value_string},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const SERVICE_QUERY: &str = "$serviceObjects=Get-Service -ErrorAction SilentlyContinue; Get-CimInstance Win32_Service | Select-Object Name,DisplayName,State,Status,StartMode,ExitCode,StartName,ProcessId,PathName | ForEach-Object { $service=$_; $object=$serviceObjects | Where-Object { $_.Name -eq $service.Name } | Select-Object -First 1; [pscustomobject]@{Name=$service.Name;DisplayName=$service.DisplayName;State=$service.State;Status=$service.Status;ExitCode=$service.ExitCode;StartMode=$service.StartMode;StartName=$service.StartName;ProcessId=$service.ProcessId;PathName=$service.PathName;Dependents=@($object.DependentServices | ForEach-Object { [pscustomobject]@{Name=$_.Name;Status=$_.Status.ToString()} })} } | ConvertTo-Json -Compress -Depth 4";

const SAFE_RESTART_NAMES: &[&str] = &[
    "spooler", "wsearch", "wuauserv", "bits", "cryptsvc", "w32time", "dnscache", "nlasvc",
    "netprofm", "seclogon",
];

/// Windows service exit codes that only describe a service which is not
/// currently running. They are the normal state for manual and trigger-start
/// services and are not evidence of a failure.
const INACTIVE_SERVICE_EXIT_CODES: &[i64] = &[
    1053, // ERROR_SERVICE_NOT_STARTED
    1054, // ERROR_SERVICE_CANNOT_ACCEPT_CTRL
    1060, // ERROR_SERVICE_DISABLED
    1061, // ERROR_SERVICE_CANNOT_START
    1062, // ERROR_SERVICE_NOT_ACTIVE
    1077, // ERROR_SERVICE_NEVER_STARTED
];

/// Decide whether the service controller observed a genuine failure.
///
/// A running service is never a failure. An exit code that only reports that
/// the service is not running (never started, disabled, or not started by the
/// system) is normal for manual and trigger-start services and is not a
/// failure either. Only a service that is not running while the controller
/// reports an error status or a non-zero exit code is treated as a failure.
pub fn is_service_failure(state: &str, status: &str, exit_code: i64) -> bool {
    if state.eq_ignore_ascii_case("running") {
        return false;
    }
    if INACTIVE_SERVICE_EXIT_CODES.contains(&exit_code) {
        return false;
    }
    if exit_code != 0 {
        return true;
    }
    let status = status.trim();
    !status.is_empty()
        && !status.eq_ignore_ascii_case("ok")
        && !status.eq_ignore_ascii_case("unknown")
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceCandidate {
    pub name: String,
    pub display_name: String,
    pub state: String,
    pub exit_code: i32,
    pub start_mode: String,
    pub dependents: Vec<String>,
    pub running_dependents: Vec<String>,
}

impl ServiceCandidate {
    pub fn is_safe_known_service(&self) -> bool {
        SAFE_RESTART_NAMES
            .iter()
            .any(|name| name.eq_ignore_ascii_case(&self.name))
    }

    pub fn has_running_dependents(&self) -> bool {
        !self.running_dependents.is_empty()
    }
}

pub fn collect() -> ModuleSnapshot {
    let mut snapshot = ModuleSnapshot {
        module: ModuleId::Services,
        status: CollectionStatus::Complete,
        collected_at: crate::protocol::now_rfc3339(),
        evidence: Vec::new(),
        notes: Vec::new(),
    };
    let value = match powershell_value(SERVICE_QUERY) {
        Ok(value) => value,
        Err(error) => {
            snapshot.status = CollectionStatus::Partial;
            snapshot.notes.push(error.to_string());
            return snapshot;
        }
    };

    for service in json_array(value) {
        let name = value_string(&service, "Name");
        let state = value_string(&service, "State");
        let status = value_string(&service, "Status");
        let exit_code = value_string(&service, "ExitCode");
        let exit_code_value = exit_code.parse::<i64>().unwrap_or(0);
        let failed = is_service_failure(&state, &status, exit_code_value);
        if !failed || name.is_empty() {
            continue;
        }
        let known = SAFE_RESTART_NAMES
            .iter()
            .any(|candidate| candidate.eq_ignore_ascii_case(&name));
        let (dependents, running_dependents) = dependent_services(&service);
        snapshot.evidence.push(
            Evidence::new(
                format!("service-failure-{name}"),
                ModuleId::Services,
                format!("Service failure: {name}"),
                format!(
                    "Service {name} ({}) reports state {state}, status {status}, exit code {exit_code}; restart candidate: {known}.",
                    value_string(&service, "DisplayName")
                ),
                Confidence::High,
            )
            .with_fact("service_name", name)
            .with_fact("display_name", value_string(&service, "DisplayName"))
            .with_fact("state", state)
            .with_fact("status", status)
            .with_fact("exit_code", exit_code)
            .with_fact("start_mode", value_string(&service, "StartMode"))
            .with_fact("dependents", dependents.join(","))
            .with_fact("running_dependents", running_dependents.join(","))
            .with_fact("restart_candidate", known.to_string()),
        );
    }
    snapshot
}

pub fn restart_candidates() -> Vec<ServiceCandidate> {
    let value = match powershell_value(SERVICE_QUERY) {
        Ok(value) => value,
        Err(_) => return Vec::new(),
    };
    json_array(value)
        .into_iter()
        .filter_map(|service| {
            let status = value_string(&service, "Status");
            let state = value_string(&service, "State");
            let exit_code = value_string(&service, "ExitCode")
                .parse::<i32>()
                .unwrap_or(0);
            let (dependents, running_dependents) = dependent_services(&service);
            let candidate = ServiceCandidate {
                name: value_string(&service, "Name"),
                display_name: value_string(&service, "DisplayName"),
                state: state.clone(),
                exit_code,
                start_mode: value_string(&service, "StartMode"),
                dependents,
                running_dependents,
            };
            let failed = is_service_failure(&state, &status, i64::from(exit_code));
            (failed && candidate.is_safe_known_service()).then_some(candidate)
        })
        .collect()
}

fn dependent_services(service: &Value) -> (Vec<String>, Vec<String>) {
    let mut dependents = Vec::new();
    let mut running_dependents = Vec::new();
    let Some(items) = service.get("Dependents") else {
        return (dependents, running_dependents);
    };
    for item in json_array(items.clone()) {
        let name = value_string(&item, "Name");
        if name.is_empty() {
            continue;
        }
        dependents.push(name.clone());
        if value_string(&item, "Status").eq_ignore_ascii_case("Running") {
            running_dependents.push(name);
        }
    }
    (dependents, running_dependents)
}

pub fn valid_service_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && !value.starts_with('-')
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

#[cfg(test)]
mod tests {
    use super::{is_service_failure, valid_service_name, ServiceCandidate};

    #[test]
    fn a_service_that_never_started_is_not_a_failure() {
        // ERROR_SERVICE_NEVER_STARTED is the normal state of a manual or
        // trigger-start service. Reporting it as a failure would invent a
        // problem and offer a pointless restart.
        assert!(!is_service_failure("Stopped", "OK", 1077));
        assert!(!is_service_failure("Stopped", "UNKNOWN", 1077));
        assert!(!is_service_failure("Stopped", "OK", 1062));
        assert!(!is_service_failure("Stopped", "OK", 1053));
        assert!(!is_service_failure("Stopped", "OK", 1060));
    }

    #[test]
    fn a_running_service_is_never_reported_as_a_failure() {
        assert!(!is_service_failure("Running", "UNKNOWN", 0));
        assert!(!is_service_failure("Running", "OK", 1077));
    }

    #[test]
    fn a_genuine_service_failure_is_detected() {
        // A stopped service that reports a real crash exit code or an error
        // status is a failure worth reporting.
        assert!(is_service_failure("Stopped", "OK", 50));
        assert!(is_service_failure("Stopped", "OK", 1067));
        assert!(is_service_failure("Stopped", "Error", 0));
        assert!(is_service_failure("Stopped", "Degraded", 0));
    }

    #[test]
    fn a_stopped_service_without_any_signal_is_not_a_failure() {
        assert!(!is_service_failure("Stopped", "OK", 0));
        assert!(!is_service_failure("Stopped", "Unknown", 0));
        assert!(!is_service_failure("Stopped", "", 0));
    }

    #[test]
    fn service_candidates_are_restricted_to_the_conservative_allowlist() {
        let candidate = ServiceCandidate {
            name: "Spooler".to_owned(),
            display_name: "Print Spooler".to_owned(),
            state: "Stopped".to_owned(),
            exit_code: 1,
            start_mode: "Auto".to_owned(),
            dependents: vec!["Print Spooler Client".to_owned()],
            running_dependents: Vec::new(),
        };
        assert!(candidate.is_safe_known_service());
        assert!(!candidate.has_running_dependents());
        assert!(valid_service_name("Spooler"));
        assert!(!valid_service_name("Spooler & calc"));
    }
}
