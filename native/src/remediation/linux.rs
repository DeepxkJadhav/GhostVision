//! Fixed Linux remediation commands.
//!
//! Every command is a direct executable invocation with a fixed argv. Unit
//! names are validated before they are added to the argument vector, and no
//! shell is involved.

use super::CommandSpec;
use std::{collections::BTreeMap, path::PathBuf};

const SYSTEMCTL: &str = "/usr/bin/systemctl";
const RESOLVECTL: &str = "/usr/bin/resolvectl";

/// Restart one observed, conservatively allow-listed systemd service unit.
pub fn service_restart_command(unit: &str) -> Result<CommandSpec, String> {
    validate_unit(unit)?;
    Ok(CommandSpec {
        program: PathBuf::from(SYSTEMCTL),
        args: vec!["restart".to_owned(), unit.to_owned()],
        env: BTreeMap::new(),
        timeout_seconds: 120,
    })
}

/// Prove that the restarted unit is active. `systemctl is-active --quiet`
/// exits non-zero for inactive, failed, or unknown units.
pub fn service_probe_command(unit: &str) -> Result<CommandSpec, String> {
    validate_unit(unit)?;
    Ok(CommandSpec {
        program: PathBuf::from(SYSTEMCTL),
        args: vec![
            "is-active".to_owned(),
            "--quiet".to_owned(),
            unit.to_owned(),
        ],
        env: BTreeMap::new(),
        timeout_seconds: 30,
    })
}

/// Flush the systemd-resolved DNS cache without changing persistent resolver
/// configuration.
pub fn flush_dns_command() -> CommandSpec {
    CommandSpec {
        program: PathBuf::from(RESOLVECTL),
        args: vec!["flush-caches".to_owned()],
        env: BTreeMap::new(),
        timeout_seconds: 60,
    }
}

/// Confirm that the resolver manager remains available after the cache flush.
pub fn dns_verify_command() -> CommandSpec {
    CommandSpec {
        program: PathBuf::from(RESOLVECTL),
        args: vec!["statistics".to_owned()],
        env: BTreeMap::new(),
        timeout_seconds: 60,
    }
}

fn validate_unit(unit: &str) -> Result<(), String> {
    if !unit.ends_with(".service") {
        return Err("Linux service restart action requires a .service unit".to_owned());
    }
    if !crate::services::valid_service_name(unit) {
        return Err("Linux service restart action has an invalid unit name".to_owned());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_units_are_strictly_validated() {
        assert!(validate_unit("NetworkManager.service").is_ok());
        assert!(validate_unit("sshd.service").is_ok());
        assert!(validate_unit("ssh.socket").is_err());
        assert!(validate_unit("sshd.service;id").is_err());
        assert!(validate_unit("--root.service").is_err());
    }
}
