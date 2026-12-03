//! Defender, firewall, TPM, Secure Boot, BitLocker, and update-service state.

use crate::protocol::{CollectionStatus, Confidence, Evidence, ModuleId, ModuleSnapshot};
#[cfg(windows)]
use crate::util::{powershell_value, value_string};
#[cfg(target_os = "linux")]
use crate::util::{command_output_allow_failure, linux_program, linux_read_file, AppResult};
#[cfg(target_os = "linux")]
use std::{
    collections::BTreeMap,
    fs,
    path::Path,
};
#[cfg(windows)]
const SECURITY_QUERY: &str = "$defender=$null; try {$defender=Get-MpComputerStatus -ErrorAction Stop | Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,AntispywareEnabled,BehaviorMonitorEnabled,IoavProtectionEnabled,NISEnabled,QuickScanAge,FullScanAge} catch {}; $firewall=Get-NetFirewallProfile -ErrorAction SilentlyContinue | Select-Object Name,Enabled; $tpm=Get-Tpm -ErrorAction SilentlyContinue | Select-Object TpmPresent,TpmReady,TpmEnabled,TpmActivated; $secureBoot=try {Confirm-SecureBootUEFI -ErrorAction Stop} catch {$null}; $bitlocker=Get-BitLockerVolume -ErrorAction SilentlyContinue | Select-Object MountPoint,VolumeStatus,ProtectionStatus,EncryptionPercentage; $updates=Get-CimInstance Win32_Service -Filter \"Name='wuauserv' OR Name='BITS' OR Name='CryptSvc'\" | Select-Object Name,State,StartMode; [pscustomobject]@{Defender=$defender;Firewall=$firewall;Tpm=$tpm;SecureBoot=$secureBoot;BitLocker=$bitlocker;UpdateServices=$updates} | ConvertTo-Json -Compress -Depth 4";

#[cfg(windows)]
pub fn collect(include_security_status: bool) -> ModuleSnapshot {
    let mut snapshot = ModuleSnapshot {
        module: ModuleId::Security,
        status: CollectionStatus::Complete,
        collected_at: crate::protocol::now_rfc3339(),
        evidence: Vec::new(),
        notes: Vec::new(),
    };
    if !include_security_status {
        snapshot
            .notes
            .push("Security status collection was disabled by request scope.".to_owned());
        return snapshot;
    }

    let value = match powershell_value(SECURITY_QUERY) {
        Ok(value) => value,
        Err(error) => {
            snapshot.status = CollectionStatus::Partial;
            snapshot.notes.push(error.to_string());
            return snapshot;
        }
    };

    if let Some(defender) = value.get("Defender").filter(|v| !v.is_null()) {
        let enabled = value_string(defender, "AntivirusEnabled");
        let realtime = value_string(defender, "RealTimeProtectionEnabled");
        snapshot.evidence.push(
            Evidence::new(
                "security-defender-status",
                ModuleId::Security,
                "Microsoft Defender status",
                format!("Antivirus enabled: {enabled}; real-time protection enabled: {realtime}."),
                Confidence::High,
            )
            .with_fact("antivirus_enabled", enabled)
            .with_fact("realtime_protection_enabled", realtime)
            .with_fact(
                "behavior_monitor_enabled",
                value_string(defender, "BehaviorMonitorEnabled"),
            )
            .with_fact(
                "quick_scan_age_days",
                value_string(defender, "QuickScanAge"),
            )
            .with_fact("full_scan_age_days", value_string(defender, "FullScanAge")),
        );
    } else {
        snapshot
            .notes
            .push("Defender status was unavailable.".to_owned());
    }

    if let Some(profiles) = value.get("Firewall").and_then(|v| v.as_array()) {
        for profile in profiles {
            let name = value_string(profile, "Name");
            let raw_enabled = value_string(profile, "Enabled");
            let enabled = if raw_enabled == "1" || raw_enabled.eq_ignore_ascii_case("true") {
                "true".to_owned()
            } else if raw_enabled == "0" || raw_enabled.eq_ignore_ascii_case("false") {
                "false".to_owned()
            } else {
                raw_enabled
            };
            snapshot.evidence.push(
                Evidence::new(
                    format!("security-firewall-{name}"),
                    ModuleId::Security,
                    format!("Windows Firewall profile {name}"),
                    format!("Firewall profile {name} reports enabled={enabled}."),
                    Confidence::High,
                )
                .with_fact("profile", name)
                .with_fact("enabled", enabled),
            );
        }
    }

    if let Some(tpm) = value.get("Tpm").filter(|v| !v.is_null()) {
        snapshot.evidence.push(
            Evidence::new(
                "security-tpm-status",
                ModuleId::Security,
                "TPM readiness",
                format!(
                    "TPM present={}, ready={}, enabled={}, activated={}.",
                    value_string(tpm, "TpmPresent"),
                    value_string(tpm, "TpmReady"),
                    value_string(tpm, "TpmEnabled"),
                    value_string(tpm, "TpmActivated")
                ),
                Confidence::High,
            )
            .with_fact("tpm_present", value_string(tpm, "TpmPresent"))
            .with_fact("tpm_ready", value_string(tpm, "TpmReady")),
        );
    }

    if let Some(secure_boot) = value.get("SecureBoot").filter(|v| !v.is_null()) {
        snapshot.evidence.push(
            Evidence::new(
                "security-secure-boot",
                ModuleId::Security,
                "Secure Boot state",
                format!("Confirm-SecureBootUEFI returned {secure_boot}."),
                Confidence::High,
            )
            .with_fact("secure_boot", secure_boot.to_string()),
        );
    }

    if let Some(volumes) = value.get("BitLocker").and_then(|v| v.as_array()) {
        for volume in volumes {
            let mount = value_string(volume, "MountPoint");
            snapshot.evidence.push(
                Evidence::new(
                    format!("security-bitlocker-{mount}"),
                    ModuleId::Security,
                    format!("BitLocker status for {mount}"),
                    format!(
                        "BitLocker volume status={}, protection status={}, encryption={}%.",
                        value_string(volume, "VolumeStatus"),
                        value_string(volume, "ProtectionStatus"),
                        value_string(volume, "EncryptionPercentage")
                    ),
                    Confidence::High,
                )
                .with_fact("mount_point", mount)
                .with_fact("volume_status", value_string(volume, "VolumeStatus"))
                .with_fact(
                    "protection_status",
                    value_string(volume, "ProtectionStatus"),
                ),
            );
        }
    }

    if let Some(services) = value.get("UpdateServices").and_then(|v| v.as_array()) {
        for service in services {
            let name = value_string(service, "Name");
            snapshot.evidence.push(
                Evidence::new(
                    format!("security-update-service-{name}"),
                    ModuleId::Security,
                    format!("Windows Update service {name}"),
                    format!(
                        "Service {name} state={}, start mode={}.",
                        value_string(service, "State"),
                        value_string(service, "StartMode")
                    ),
                    Confidence::High,
                )
                .with_fact("service_name", name)
                .with_fact("state", value_string(service, "State"))
                .with_fact("start_mode", value_string(service, "StartMode")),
            );
        }
    }
    snapshot
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use super::*;

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct SystemUnit {
        name: String,
        load_state: String,
        active_state: String,
        sub_state: String,
    }

    const ANTIVIRUS_UNITS: &[(&str, &str)] = &[
        ("clamav-daemon.service", "ClamAV"),
        ("clamd.service", "ClamAV"),
        ("sophos-av.service", "Sophos Antivirus"),
        ("crowdstrike-falcon-sensor.service", "CrowdStrike Falcon"),
    ];
    const FIREWALL_UNITS: &[(&str, &str)] = &[
        ("ufw.service", "ufw"),
        ("firewalld.service", "firewalld"),
    ];
    const UPDATE_UNITS: &[&str] = &[
        "apt-daily.service",
        "apt-daily-upgrade.service",
        "dnf-makecache.service",
        "dnf-makecache.timer",
    ];

    pub fn collect(include_security_status: bool) -> ModuleSnapshot {
        let mut snapshot = ModuleSnapshot {
            module: ModuleId::Security,
            status: CollectionStatus::Complete,
            collected_at: crate::protocol::now_rfc3339(),
            evidence: Vec::new(),
            notes: Vec::new(),
        };
        if !include_security_status {
            snapshot
                .notes
                .push("Security status collection was disabled by request scope.".to_owned());
            return snapshot;
        }

        let systemctl = match linux_program("systemctl") {
            Ok(program) => Some(program),
            Err(error) => {
                snapshot.status = CollectionStatus::Partial;
                snapshot.notes.push(error.to_string());
                None
            }
        };

        collect_antivirus(&mut snapshot, systemctl.as_deref());
        collect_firewall(&mut snapshot, systemctl.as_deref());
        collect_tpm(&mut snapshot);
        collect_secure_boot(&mut snapshot);
        collect_encrypted_volumes(&mut snapshot);
        collect_update_services(&mut snapshot, systemctl.as_deref());
        snapshot
    }

    fn collect_antivirus(snapshot: &mut ModuleSnapshot, systemctl: Option<&Path>) {
        let Some(systemctl) = systemctl else {
            snapshot
                .notes
                .push("Linux antivirus status could not be established without systemctl.".to_owned());
            return;
        };
        let mut detected = Vec::new();
        for (unit, product) in ANTIVIRUS_UNITS {
            if let Some(state) = query_unit(systemctl, unit) {
                if state.load_state != "not-found"
                    && matches!(state.active_state.as_str(), "active" | "activating")
                {
                    detected.push((state, (*product).to_owned(), (*unit).to_owned()));
                }
            }
        }
        let Some((state, product_name, unit)) = detected.into_iter().next() else {
            snapshot.status = CollectionStatus::Partial;
            snapshot.notes.push(
                "No supported Linux endpoint-protection service reported active; antivirus status could not be established."
                    .to_owned(),
            );
            return;
        };
        let version = antivirus_version(&product_name);
        snapshot.evidence.push(
            Evidence::new(
                "security-defender-status",
                ModuleId::Security,
                "Linux endpoint protection status",
                format!(
                    "{} reports state {} (substate {}).",
                    product_name, state.active_state, state.sub_state
                ),
                Confidence::High,
            )
            .with_fact("antivirus_enabled", "true")
            .with_fact("realtime_protection_enabled", "true")
            .with_fact("behavior_monitor_enabled", "unknown")
            .with_fact("quick_scan_age_days", "")
            .with_fact("full_scan_age_days", "")
            .with_fact("product_name", product_name)
            .with_fact("product_version", version.clone())
            .with_fact("status", state.active_state.clone())
            .with_fact("version", version)
            .with_fact("tamper", "unknown")
            .with_fact("real_time", "true")
            .with_fact("service_name", unit),
        );
    }

    fn antivirus_version(product_name: &str) -> String {
        if !product_name.eq_ignore_ascii_case("ClamAV") {
            return String::new();
        }
        let Ok(program) = linux_program("clamd") else {
            return String::new();
        };
        match command_output_allow_failure(&program, &["--version"]) {
            Ok(output) if output.succeeded() => output.stdout.trim().to_owned(),
            _ => String::new(),
        }
    }

    fn collect_firewall(snapshot: &mut ModuleSnapshot, systemctl: Option<&Path>) {
        let Some(systemctl) = systemctl else {
            snapshot
                .notes
                .push("Linux firewall status could not be established without systemctl.".to_owned());
            return;
        };
        let mut active = Vec::new();
        for (unit, profile) in FIREWALL_UNITS {
            if let Some(state) = query_unit(systemctl, unit) {
                if state.load_state != "not-found"
                    && matches!(state.active_state.as_str(), "active" | "activating")
                {
                    active.push((*profile).to_owned());
                }
            }
        }
        if active.is_empty() {
            snapshot.status = CollectionStatus::Partial;
            snapshot.notes.push(
                "No supported Linux firewall manager reported active; host firewall status could not be established."
                    .to_owned(),
            );
            return;
        }
        for profile in active {
            snapshot.evidence.push(
                Evidence::new(
                    format!("security-firewall-{profile}"),
                    ModuleId::Security,
                    format!("Linux firewall manager {profile}"),
                    format!("Firewall manager {profile} reports enabled=true."),
                    Confidence::High,
                )
                .with_fact("profile", profile)
                .with_fact("enabled", "true"),
            );
        }
    }

    fn collect_tpm(snapshot: &mut ModuleSnapshot) {
        let Ok(entries) = fs::read_dir("/sys/class/tpm") else {
            snapshot.status = CollectionStatus::Partial;
            snapshot
                .notes
                .push("Linux TPM status was unavailable from /sys/class/tpm.".to_owned());
            return;
        };
        let mut devices = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.join("tpm_version_major").exists() {
                devices.push(path);
            }
        }
        if devices.is_empty() {
            snapshot.status = CollectionStatus::Partial;
            snapshot
                .notes
                .push("No Linux TPM device was present in /sys/class/tpm.".to_owned());
            return;
        }
        let version = devices
            .first()
            .and_then(|path| read_trimmed(&path.join("tpm_version_major")))
            .unwrap_or_default();
        snapshot.evidence.push(
            Evidence::new(
                "security-tpm-status",
                ModuleId::Security,
                "Linux TPM presence",
                format!("Linux exposes a TPM device (version {version}); readiness is not exposed by sysfs."),
                Confidence::High,
            )
            .with_fact("tpm_present", "true")
            .with_fact("tpm_ready", "unknown")
            .with_fact("tpm_version", version),
        );
    }

    fn collect_secure_boot(snapshot: &mut ModuleSnapshot) {
        let path = Path::new(
            "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c",
        );
        match linux_read_file(path) {
            Ok(value) if value.starts_with('\u{1}') => {
                snapshot.evidence.push(
                    Evidence::new(
                        "security-secure-boot",
                        ModuleId::Security,
                        "Secure Boot state",
                        "Linux EFI variables report Secure Boot enabled.",
                        Confidence::High,
                    )
                    .with_fact("secure_boot", "true"),
                );
            }
            Ok(_) => {
                snapshot.evidence.push(
                    Evidence::new(
                        "security-secure-boot",
                        ModuleId::Security,
                        "Secure Boot state",
                        "Linux EFI variables report Secure Boot disabled.",
                        Confidence::High,
                    )
                    .with_fact("secure_boot", "false"),
                );
            }
            Err(error) => {
                snapshot.status = CollectionStatus::Partial;
                snapshot
                    .notes
                    .push(format!("Linux Secure Boot state was unavailable: {error}"));
            }
        }
    }

    fn collect_encrypted_volumes(snapshot: &mut ModuleSnapshot) {
        let mounts = read_mount_sources();
        let Ok(entries) = fs::read_dir("/sys/class/block") else {
            snapshot.status = CollectionStatus::Partial;
            snapshot
                .notes
                .push("Linux encrypted-volume status was unavailable from /sys/class/block.".to_owned());
            return;
        };
        let mut found = false;
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(uuid) = read_trimmed(&path.join("dm/uuid")) else {
                continue;
            };
            if !uuid.starts_with("CRYPT-LUKS") {
                continue;
            }
            found = true;
            let block_name = entry.file_name().to_string_lossy().into_owned();
            let dm_name = read_trimmed(&path.join("dm/name")).unwrap_or_default();
            let Some(mount) = mounts.iter().find(|(source, _)| {
                source_matches(source, &block_name, &dm_name)
            }) else {
                continue;
            };
            snapshot.evidence.push(
                Evidence::new(
                    format!("security-bitlocker-{}", mount.1),
                    ModuleId::Security,
                    format!("Encrypted volume status for {}", mount.1),
                    format!(
                        "Linux reports an active LUKS volume mounted at {} (UUID type {}).",
                        mount.1, uuid
                    ),
                    Confidence::High,
                )
                .with_fact("mount_point", mount.1.clone())
                .with_fact("volume_status", "encrypted")
                .with_fact("protection_status", "active")
                .with_fact("encryption_percentage", "100"),
            );
        }
        if !found {
            snapshot.status = CollectionStatus::Partial;
            snapshot
                .notes
                .push("No mounted LUKS volume was identified from /sys/class/block.".to_owned());
        }
    }

    fn collect_update_services(snapshot: &mut ModuleSnapshot, systemctl: Option<&Path>) {
        let Some(systemctl) = systemctl else {
            return;
        };
        let mut found = false;
        for unit in UPDATE_UNITS {
            let Some(state) = query_unit(systemctl, unit) else {
                continue;
            };
            if state.load_state == "not-found" {
                continue;
            }
            found = true;
            snapshot.evidence.push(
                Evidence::new(
                    format!("security-update-service-{unit}"),
                    ModuleId::Security,
                    format!("Linux update service {unit}"),
                    format!(
                        "Service {unit} state={}, substate={}, load state={}.",
                        state.active_state, state.sub_state, state.load_state
                    ),
                    Confidence::High,
                )
                .with_fact("service_name", unit.to_string())
                .with_fact("state", state.active_state)
                .with_fact("start_mode", state.load_state),
            );
        }
        if !found {
            snapshot.status = CollectionStatus::Partial;
            snapshot
                .notes
                .push("No supported Linux update service unit was found.".to_owned());
        }
    }

    fn query_unit(systemctl: &Path, unit: &str) -> Option<SystemUnit> {
        let output = command_output_allow_failure(
            systemctl,
            &[
                "show",
                unit,
                "--property=LoadState",
                "--property=ActiveState",
                "--property=SubState",
            ],
        )
        .ok()?;
        parse_unit(unit, &output.stdout)
    }

    fn parse_unit(unit: &str, output: &str) -> Option<SystemUnit> {
        let mut properties = BTreeMap::new();
        for line in output.lines() {
            if let Some((key, value)) = line.split_once('=') {
                properties.insert(key.to_owned(), value.to_owned());
            }
        }
        let load_state = properties.get("LoadState")?.clone();
        Some(SystemUnit {
            name: unit.to_owned(),
            load_state,
            active_state: properties
                .get("ActiveState")
                .cloned()
                .unwrap_or_default(),
            sub_state: properties.get("SubState").cloned().unwrap_or_default(),
        })
    }

    fn read_mount_sources() -> Vec<(String, String)> {
        let Ok(content) = linux_read_file(Path::new("/proc/self/mountinfo")) else {
            return Vec::new();
        };
        content
            .lines()
            .filter_map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                let separator = fields.iter().position(|field| *field == "-")?;
                let source = fields.get(separator + 2)?.to_owned();
                let mount = fields.get(4)?.to_owned();
                Some((source, unescape_mount_path(&mount)))
            })
            .collect()
    }

    fn source_matches(source: &str, block_name: &str, dm_name: &str) -> bool {
        let normalized = normalize_device_source(source);
        normalized == block_name
            || (!dm_name.is_empty() && normalized == format!("mapper/{dm_name}"))
    }

    fn normalize_device_source(source: &str) -> String {
        source
            .split('[')
            .next()
            .unwrap_or(source)
            .trim_start_matches("/dev/")
            .to_owned()
    }

    fn unescape_mount_path(value: &str) -> String {
        value
            .replace("\\040", " ")
            .replace("\\011", "\t")
            .replace("\\012", "\n")
            .replace("\\134", "\\")
    }

    fn read_trimmed(path: &Path) -> Option<String> {
        linux_read_file(path)
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
    }
}

#[cfg(target_os = "linux")]
pub use linux_impl::collect;

#[cfg(all(test, target_os = "linux"))]
mod linux_tests {
    use super::linux_impl::{parse_unit, source_matches};

    #[test]
    fn systemctl_unit_properties_are_parsed() {
        let unit = parse_unit(
            "clamav-daemon.service",
            "LoadState=loaded\nActiveState=active\nSubState=running\n",
        )
        .expect("unit");
        assert_eq!(unit.load_state, "loaded");
        assert_eq!(unit.active_state, "active");
        assert_eq!(unit.sub_state, "running");
    }

    #[test]
    fn encrypted_mount_source_matching_is_exact() {
        assert!(source_matches("/dev/mapper/cryptroot", "dm-0", "cryptroot"));
        assert!(source_matches("/dev/dm-0", "dm-0", "cryptroot"));
        assert!(!source_matches("/dev/sda1", "dm-0", "cryptroot"));
    }
}
