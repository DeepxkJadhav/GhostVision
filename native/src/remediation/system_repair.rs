//! Fixed network and Microsoft Defender remediation commands.

use super::CommandSpec;
use crate::util::{powershell_path, program_data_dir, program_files_dir, system32_dir};
use std::{collections::BTreeMap, path::PathBuf};

pub fn flush_dns_command() -> CommandSpec {
    CommandSpec {
        program: system32_dir().join("ipconfig.exe"),
        args: vec!["/flushdns".to_owned()],
        env: BTreeMap::new(),
        timeout_seconds: 60,
    }
}

pub fn dns_verify_command() -> CommandSpec {
    CommandSpec {
        program: system32_dir().join("ipconfig.exe"),
        args: vec!["/displaydns".to_owned()],
        env: BTreeMap::new(),
        timeout_seconds: 60,
    }
}

pub fn netsh_winsock_command() -> CommandSpec {
    CommandSpec {
        program: system32_dir().join("netsh.exe"),
        args: vec!["winsock".to_owned(), "reset".to_owned()],
        env: BTreeMap::new(),
        timeout_seconds: 300,
    }
}

pub fn netsh_winsock_verify_command() -> CommandSpec {
    CommandSpec {
        program: system32_dir().join("netsh.exe"),
        args: vec![
            "winsock".to_owned(),
            "show".to_owned(),
            "catalog".to_owned(),
        ],
        env: BTreeMap::new(),
        timeout_seconds: 60,
    }
}

pub fn netsh_ip_commands() -> Vec<CommandSpec> {
    vec![
        CommandSpec {
            program: system32_dir().join("netsh.exe"),
            args: vec![
                "interface".to_owned(),
                "ipv4".to_owned(),
                "reset".to_owned(),
            ],
            env: BTreeMap::new(),
            timeout_seconds: 300,
        },
        CommandSpec {
            program: system32_dir().join("netsh.exe"),
            args: vec![
                "interface".to_owned(),
                "ipv6".to_owned(),
                "reset".to_owned(),
            ],
            env: BTreeMap::new(),
            timeout_seconds: 300,
        },
    ]
}

pub fn netsh_ip_verify_commands() -> Vec<CommandSpec> {
    vec![
        CommandSpec {
            program: system32_dir().join("netsh.exe"),
            args: vec![
                "interface".to_owned(),
                "ipv4".to_owned(),
                "show".to_owned(),
                "interfaces".to_owned(),
            ],
            env: BTreeMap::new(),
            timeout_seconds: 60,
        },
        CommandSpec {
            program: system32_dir().join("netsh.exe"),
            args: vec![
                "interface".to_owned(),
                "ipv6".to_owned(),
                "show".to_owned(),
                "interfaces".to_owned(),
            ],
            env: BTreeMap::new(),
            timeout_seconds: 60,
        },
    ]
}

/// Locate the installed Defender command-line scanner from fixed, protected
/// program locations. No path supplied by a user is accepted.
pub fn defender_command() -> Result<CommandSpec, String> {
    let mut candidates = vec![program_files_dir()
        .join("Windows Defender")
        .join("MpCmdRun.exe")];
    let platform_root = program_data_dir()
        .join("Microsoft")
        .join("Windows Defender")
        .join("Platform");
    if let Ok(entries) = std::fs::read_dir(platform_root) {
        let mut versions: Vec<PathBuf> = entries
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .filter(|path| path.is_dir())
            .collect();
        versions.sort_by_key(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default()
                .to_owned()
        });
        versions.reverse();
        for version in versions {
            candidates.push(version.join("MpCmdRun.exe"));
        }
    }
    let executable = candidates
        .into_iter()
        .find(|path| path.is_file())
        .ok_or_else(|| "Microsoft Defender command-line scanner was not found".to_owned())?;
    Ok(CommandSpec {
        program: executable,
        args: vec!["-Scan".to_owned(), "-ScanType".to_owned(), "1".to_owned()],
        env: BTreeMap::new(),
        timeout_seconds: 3_600,
    })
}

pub fn defender_verify_command() -> Option<CommandSpec> {
    Some(CommandSpec {
        program: powershell_path(),
        args: vec![
            "-NoLogo".to_owned(),
            "-NoProfile".to_owned(),
            "-NonInteractive".to_owned(),
            "-ExecutionPolicy".to_owned(),
            "Bypass".to_owned(),
            "-Command".to_owned(),
            "Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,QuickScanStartTime,QuickScanEndTime | ConvertTo-Json -Compress".to_owned(),
        ],
        env: BTreeMap::new(),
        timeout_seconds: 60,
    })
}
