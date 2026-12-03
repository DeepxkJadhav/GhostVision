//! Driver inventory and non-running kernel driver evidence.

use crate::{
    protocol::{CollectionStatus, Confidence, Evidence, ModuleId, ModuleSnapshot},
    util::{json_array, powershell_value, value_string},
};

const DRIVER_QUERY: &str = "$drivers=Get-CimInstance Win32_SystemDriver | Select-Object Name,DisplayName,State,StartMode,PathName; $signed=Get-CimInstance Win32_PnPSignedDriver | Where-Object {$_.IsSigned -eq $false} | Select-Object DeviceName,DriverVersion,Manufacturer,InfName,IsSigned; [pscustomobject]@{Drivers=$drivers;Unsigned=$signed} | ConvertTo-Json -Compress -Depth 4";

pub fn collect() -> ModuleSnapshot {
    let mut snapshot = ModuleSnapshot {
        module: ModuleId::Drivers,
        status: CollectionStatus::Complete,
        collected_at: crate::protocol::now_rfc3339(),
        evidence: Vec::new(),
        notes: Vec::new(),
    };

    let value = match powershell_value(DRIVER_QUERY) {
        Ok(value) => value,
        Err(error) => {
            snapshot.status = CollectionStatus::Partial;
            snapshot.notes.push(error.to_string());
            return snapshot;
        }
    };

    if let Some(drivers) = value.get("Drivers") {
        for driver in json_array(drivers.clone()) {
            let state = value_string(&driver, "State");
            let start_mode = value_string(&driver, "StartMode");
            let name = value_string(&driver, "Name");
            if state != "Running" && !name.is_empty() {
                snapshot.evidence.push(
                    Evidence::new(
                        format!("driver-state-{name}"),
                        ModuleId::Drivers,
                        format!("Driver {name} is not running"),
                        format!(
                            "Driver {name} ({}) reports state {state}, start mode {start_mode}.",
                            value_string(&driver, "DisplayName")
                        ),
                        Confidence::Medium,
                    )
                    .with_fact("driver_name", name)
                    .with_fact("driver_state", state)
                    .with_fact("start_mode", start_mode)
                    .with_fact("path", value_string(&driver, "PathName")),
                );
            }
        }
    }

    if let Some(unsigned) = value.get("Unsigned") {
        for driver in json_array(unsigned.clone()) {
            let name = value_string(&driver, "DeviceName");
            snapshot.evidence.push(
                Evidence::new(
                    format!("driver-unsigned-{}", crate::protocol::new_id("ref")),
                    ModuleId::Drivers,
                    "Unsigned driver inventory entry",
                    format!("CIM reports that the driver for {name} is not signed."),
                    Confidence::High,
                )
                .with_fact("device_name", name)
                .with_fact("driver_version", value_string(&driver, "DriverVersion"))
                .with_fact("inf_name", value_string(&driver, "InfName")),
            );
        }
    }
    snapshot
}
