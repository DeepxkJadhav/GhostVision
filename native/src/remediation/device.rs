//! Device restart remediation. Driver deletion and blind rollback are not
//! implemented by design.

use super::CommandSpec;
use crate::util::{powershell_path, system32_dir};
use std::collections::BTreeMap;

pub fn restart_command(instance_id: &str) -> Result<CommandSpec, String> {
    if !crate::devices::valid_instance_id(instance_id) {
        return Err("invalid PnP instance id".to_owned());
    }
    Ok(CommandSpec {
        program: system32_dir().join("pnputil.exe"),
        args: vec!["/restart-device".to_owned(), instance_id.to_owned()],
        env: BTreeMap::new(),
        timeout_seconds: 120,
    })
}

/// Probe the device after a restart. The probe fails when the device is not
/// reporting `OK`, because `Get-PnpDevice` exits 0 even for a device that is
/// still in an error state.
pub fn verify_command(instance_id: &str) -> Option<CommandSpec> {
    if !crate::devices::valid_instance_id(instance_id) {
        return None;
    }
    let mut env = BTreeMap::new();
    env.insert("WD_DEVICE_INSTANCE_ID".to_owned(), instance_id.to_owned());
    Some(CommandSpec {
        program: powershell_path(),
        args: vec![
            "-NoLogo".to_owned(),
            "-NoProfile".to_owned(),
            "-NonInteractive".to_owned(),
            "-ExecutionPolicy".to_owned(),
            "Bypass".to_owned(),
            "-Command".to_owned(),
            "$device=Get-PnpDevice -InstanceId $env:WD_DEVICE_INSTANCE_ID -ErrorAction Stop; $device | Select-Object InstanceId,Status,Problem | ConvertTo-Json -Compress; if ($device.Status -ne 'OK') { Write-Error ('Device status is ' + $device.Status); exit 1 }".to_owned(),
        ],
        env,
        timeout_seconds: 60,
    })
}
