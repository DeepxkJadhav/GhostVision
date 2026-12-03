//! Defender, firewall, TPM, Secure Boot, BitLocker, and update-service state.

use crate::{
    protocol::{CollectionStatus, Confidence, Evidence, ModuleId, ModuleSnapshot},
    util::{powershell_value, value_string},
};

const SECURITY_QUERY: &str = "$defender=$null; try {$defender=Get-MpComputerStatus -ErrorAction Stop | Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,AntispywareEnabled,BehaviorMonitorEnabled,IoavProtectionEnabled,NISEnabled,QuickScanAge,FullScanAge} catch {}; $firewall=Get-NetFirewallProfile -ErrorAction SilentlyContinue | Select-Object Name,Enabled; $tpm=Get-Tpm -ErrorAction SilentlyContinue | Select-Object TpmPresent,TpmReady,TpmEnabled,TpmActivated; $secureBoot=try {Confirm-SecureBootUEFI -ErrorAction Stop} catch {$null}; $bitlocker=Get-BitLockerVolume -ErrorAction SilentlyContinue | Select-Object MountPoint,VolumeStatus,ProtectionStatus,EncryptionPercentage; $updates=Get-CimInstance Win32_Service -Filter \"Name='wuauserv' OR Name='BITS' OR Name='CryptSvc'\" | Select-Object Name,State,StartMode; [pscustomobject]@{Defender=$defender;Firewall=$firewall;Tpm=$tpm;SecureBoot=$secureBoot;BitLocker=$bitlocker;UpdateServices=$updates} | ConvertTo-Json -Compress -Depth 4";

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
            let enabled = value_string(profile, "Enabled");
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
