//! Operating system, boot, CPU, and hardware inventory collection.

use crate::{
    protocol::{CollectionStatus, Confidence, Evidence, ModuleId, ModuleSnapshot},
    util::{powershell_value, value_string},
};

const OS_QUERY: &str = "$os=Get-CimInstance Win32_OperatingSystem; $cs=Get-CimInstance Win32_ComputerSystem; $bios=Get-CimInstance Win32_BIOS; [pscustomobject]@{Caption=$os.Caption;Version=$os.Version;BuildNumber=$os.BuildNumber;LastBootUpTime=$os.LastBootUpTime;TotalVisibleMemorySize=$os.TotalVisibleMemorySize;FreePhysicalMemory=$os.FreePhysicalMemory;Manufacturer=$cs.Manufacturer;Model=$cs.Model;SystemType=$cs.SystemType;BIOSVersion=($bios.SMBIOSBIOSVersion -join ';')} | ConvertTo-Json -Compress";

pub fn collect() -> ModuleSnapshot {
    let mut snapshot = ModuleSnapshot {
        module: ModuleId::System,
        status: CollectionStatus::Complete,
        collected_at: crate::protocol::now_rfc3339(),
        evidence: Vec::new(),
        notes: Vec::new(),
    };

    match powershell_value(OS_QUERY) {
        Ok(value) => {
            let caption = value_string(&value, "Caption");
            let version = value_string(&value, "Version");
            let build = value_string(&value, "BuildNumber");
            let manufacturer = value_string(&value, "Manufacturer");
            let model = value_string(&value, "Model");
            let boot = value_string(&value, "LastBootUpTime");
            if !caption.is_empty() || !build.is_empty() {
                snapshot.evidence.push(
                    Evidence::new(
                        "system-os-build",
                        ModuleId::System,
                        "Windows version and boot state",
                        format!("Detected {caption} version {version}, build {build}; last boot {boot}."),
                        Confidence::High,
                    )
                    .with_fact("caption", caption)
                    .with_fact("version", version)
                    .with_fact("build", build)
                    .with_fact("last_boot", boot),
                );
            }
            if !manufacturer.is_empty() || !model.is_empty() {
                snapshot.evidence.push(
                    Evidence::new(
                        "system-hardware-identity",
                        ModuleId::System,
                        "Computer identity",
                        format!("Detected {manufacturer} {model}."),
                        Confidence::High,
                    )
                    .with_fact("manufacturer", manufacturer)
                    .with_fact("model", model),
                );
            }
        }
        Err(error) => {
            snapshot.status = CollectionStatus::Partial;
            snapshot.notes.push(error.to_string());
        }
    }

    let processors = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(0);
    snapshot.evidence.push(
        Evidence::new(
            "system-cpu-logical-processors",
            ModuleId::System,
            "Logical processor count",
            format!("The process can use {processors} logical processors."),
            Confidence::High,
        )
        .with_fact("logical_processors", processors.to_string())
        .with_fact("os_arch", std::env::consts::ARCH.to_owned()),
    );
    snapshot
}

/// Return the boot timestamp in RFC3339 form when CIM can provide it.
pub fn boot_timestamp() -> Option<String> {
    let value = powershell_value(OS_QUERY).ok()?;
    let boot = value_string(&value, "LastBootUpTime");
    (!boot.is_empty()).then_some(boot)
}
