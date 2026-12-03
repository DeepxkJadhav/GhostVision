//! Fixed Windows system-integrity, disk-scan, and service commands.

use super::CommandSpec;
use crate::util::{powershell_path, system32_dir};
use std::collections::BTreeMap;

pub fn dism_command() -> CommandSpec {
    CommandSpec {
        program: system32_dir().join("Dism.exe"),
        args: vec![
            "/Online".to_owned(),
            "/Cleanup-Image".to_owned(),
            "/RestoreHealth".to_owned(),
        ],
        env: BTreeMap::new(),
        timeout_seconds: 1_800,
    }
}

pub fn dism_verify_command() -> CommandSpec {
    CommandSpec {
        program: system32_dir().join("Dism.exe"),
        args: vec![
            "/Online".to_owned(),
            "/Cleanup-Image".to_owned(),
            "/CheckHealth".to_owned(),
        ],
        env: BTreeMap::new(),
        timeout_seconds: 300,
    }
}

pub fn sfc_command() -> CommandSpec {
    CommandSpec {
        program: system32_dir().join("sfc.exe"),
        args: vec!["/SCANNOW".to_owned()],
        env: BTreeMap::new(),
        timeout_seconds: 1_800,
    }
}

pub fn sfc_verify_command() -> CommandSpec {
    CommandSpec {
        program: system32_dir().join("sfc.exe"),
        args: vec!["/VERIFYONLY".to_owned()],
        env: BTreeMap::new(),
        timeout_seconds: 1_800,
    }
}

pub fn chkdsk_command() -> CommandSpec {
    CommandSpec {
        program: system32_dir().join("chkdsk.exe"),
        args: vec!["C:".to_owned(), "/scan".to_owned()],
        env: BTreeMap::new(),
        timeout_seconds: 1_800,
    }
}

/// Restart one already-validated service using a constant script and an
/// environment variable. The service name is never interpreted as script text.
pub fn service_restart_commands(service_name: &str) -> Vec<CommandSpec> {
    let mut env = BTreeMap::new();
    env.insert("WD_SERVICE_NAME".to_owned(), service_name.to_owned());
    vec![CommandSpec {
        program: powershell_path(),
        args: vec![
            "-NoLogo".to_owned(),
            "-NoProfile".to_owned(),
            "-NonInteractive".to_owned(),
            "-ExecutionPolicy".to_owned(),
            "Bypass".to_owned(),
            "-Command".to_owned(),
            "$service=Get-Service -Name $env:WD_SERVICE_NAME -ErrorAction Stop; $running=@($service.DependentServices | Where-Object { $_.Status -eq 'Running' }); if ($running.Count -gt 0) { throw 'Service has running dependents.' }; Restart-Service -Name $env:WD_SERVICE_NAME -ErrorAction Stop".to_owned(),
        ],
        env,
        timeout_seconds: 120,
    }]
}

/// Probe a service after a restart. The service name is passed only through
/// an environment variable, never interpolated as script text, and the probe
/// fails unless the service is running: `sc.exe query` exits 0 even when the
/// service is stopped.
pub fn service_probe_command(service_name: &str) -> CommandSpec {
    let mut env = BTreeMap::new();
    env.insert("WD_SERVICE_NAME".to_owned(), service_name.to_owned());
    CommandSpec {
        program: powershell_path(),
        args: vec![
            "-NoLogo".to_owned(),
            "-NoProfile".to_owned(),
            "-NonInteractive".to_owned(),
            "-ExecutionPolicy".to_owned(),
            "Bypass".to_owned(),
            "-Command".to_owned(),
            "$service=Get-Service -Name $env:WD_SERVICE_NAME -ErrorAction Stop; $service | Select-Object Name,Status | ConvertTo-Json -Compress; if ($service.Status -ne 'Running') { Write-Error ('Service status is ' + $service.Status); exit 1 }".to_owned(),
        ],
        env,
        timeout_seconds: 30,
    }
}

/// Create a System Restore checkpoint with a fixed script. The description is
/// passed only through an environment variable, never interpolated as script
/// text.
pub fn checkpoint_command() -> CommandSpec {
    let mut env = BTreeMap::new();
    env.insert(
        "WD_CHECKPOINT_DESCRIPTION".to_owned(),
        "Windows System Doctor pre-repair checkpoint".to_owned(),
    );
    CommandSpec {
        program: powershell_path(),
        args: vec![
            "-NoLogo".to_owned(),
            "-NoProfile".to_owned(),
            "-NonInteractive".to_owned(),
            "-ExecutionPolicy".to_owned(),
            "Bypass".to_owned(),
            "-Command".to_owned(),
            "Checkpoint-Computer -Description $env:WD_CHECKPOINT_DESCRIPTION -RestorePointType 'MODIFY_SETTINGS' -ErrorAction Stop".to_owned(),
        ],
        env,
        timeout_seconds: 300,
    }
}
