//! Bounded Windows Event Log collection and kernel/subsystem classification.

use crate::{
    protocol::{CollectionStatus, Confidence, Evidence, ModuleId, ModuleSnapshot},
    util::{json_array, powershell_value, value_string},
};

const EVENT_QUERY: &str = "$start=(Get-Date).AddDays(-7); $sys=Get-WinEvent -FilterHashtable @{LogName='System';StartTime=$start;Level=1,2} -MaxEvents 180 -ErrorAction SilentlyContinue | Select-Object TimeCreated,Id,ProviderName,LevelDisplayName,Message; $bug=Get-WinEvent -FilterHashtable @{LogName='System';StartTime=$start;Id=1001,4101} -MaxEvents 40 -ErrorAction SilentlyContinue | Select-Object TimeCreated,Id,ProviderName,LevelDisplayName,Message; $ci=Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-CodeIntegrity/Operational';StartTime=$start;Id=3004,3033,3077} -MaxEvents 25 -ErrorAction SilentlyContinue | Select-Object TimeCreated,Id,ProviderName,LevelDisplayName,Message; @(@($sys)+@($bug)+@($ci) | Where-Object { $_ -ne $null }) | ConvertTo-Json -Compress";

pub fn collect() -> ModuleSnapshot {
    let mut snapshot = ModuleSnapshot {
        module: ModuleId::Events,
        status: CollectionStatus::Complete,
        collected_at: crate::protocol::now_rfc3339(),
        evidence: Vec::new(),
        notes: Vec::new(),
    };

    let value = match powershell_value(EVENT_QUERY) {
        Ok(value) => value,
        Err(error) => {
            snapshot.status = CollectionStatus::Partial;
            snapshot.notes.push(error.to_string());
            return snapshot;
        }
    };

    for event in json_array(value) {
        let id = value_string(&event, "Id");
        let provider = value_string(&event, "ProviderName");
        let level = value_string(&event, "LevelDisplayName");
        let message = value_string(&event, "Message");
        let family = classify_event(&id, &provider);
        let mut evidence = Evidence::new(
            format!("event-{id}-{}", crate::protocol::new_id("ref")),
            ModuleId::Events,
            format!("Windows event {id} ({provider})"),
            if message.is_empty() {
                format!("{level} event from {provider} (ID {id}).")
            } else {
                message.chars().take(1200).collect::<String>()
            },
            event_confidence(&family),
        )
        .with_fact("event_id", id.clone())
        .with_fact("provider", provider.clone())
        .with_fact("level", level.clone())
        .with_fact("event_family", family.clone());
        if let Some(code) = extract_hex_stop_code(&message) {
            evidence = evidence.with_fact("bugcheck_code", code);
        }
        snapshot.evidence.push(evidence);
    }
    snapshot
}

pub fn classify_event(id: &str, provider: &str) -> String {
    match id {
        "41" => "unexpected_shutdown".to_owned(),
        "1001" if provider.contains("BugCheck") || provider.contains("WER") => {
            "bugcheck".to_owned()
        }
        "4101" => "gpu_tdr".to_owned(),
        "3004" | "3033" | "3077" if provider.contains("CodeIntegrity") => {
            "code_integrity".to_owned()
        }
        "7" | "11" | "15" | "51" | "55" | "57" | "98" | "129" | "137" | "153" | "157" => {
            "storage".to_owned()
        }
        "17" | "18" | "19" | "20" | "46" | "47" => "whea".to_owned(),
        "7000" | "7001" | "7009" | "7011" | "7023" | "7024" | "7031" | "7034" => {
            "service".to_owned()
        }
        "219" | "225" | "10110" | "10111" | "10112" | "20001" | "20003" => "driver".to_owned(),
        _ if provider.contains("WHEA") => "whea".to_owned(),
        _ if provider.contains("BugCheck") => "bugcheck".to_owned(),
        _ if provider.contains("CodeIntegrity") => "code_integrity".to_owned(),
        _ if provider.contains("Display") => "gpu_tdr".to_owned(),
        _ if provider.contains("disk")
            || provider.contains("storahci")
            || provider.contains("stornvme")
            || provider.contains("Ntfs") =>
        {
            "storage".to_owned()
        }
        _ if provider.contains("Service Control Manager") => "service".to_owned(),
        _ => "other".to_owned(),
    }
}

fn extract_hex_stop_code(message: &str) -> Option<String> {
    for token in message.split(|c: char| !c.is_ascii_alphanumeric() && c != 'x' && c != 'X') {
        if let Some(hex) = token.strip_prefix("0x").or_else(|| token.strip_prefix("0X")) {
            if (2..=8).contains(&hex.len()) && hex.chars().all(|c| c.is_ascii_hexdigit()) {
                return Some(format!("0x{}", hex.to_ascii_uppercase()));
            }
        }
    }
    None
}

fn event_confidence(family: &str) -> Confidence {
    match family {
        "whea" | "storage" | "unexpected_shutdown" | "bugcheck" | "code_integrity" | "gpu_tdr" => {
            Confidence::High
        }
        "service" | "driver" => Confidence::Medium,
        _ => Confidence::Low,
    }
}

#[cfg(test)]
mod tests {
    use super::{classify_event, extract_hex_stop_code};

    #[test]
    fn critical_event_families_are_classified() {
        assert_eq!(classify_event("41", "Kernel-Power"), "unexpected_shutdown");
        assert_eq!(classify_event("17", "WHEA-Logger"), "whea");
        assert_eq!(classify_event("51", "disk"), "storage");
        assert_eq!(classify_event("7034", "Service Control Manager"), "service");
        assert_eq!(classify_event("1001", "Microsoft-Windows-WER-SystemErrorReporting"), "bugcheck");
        assert_eq!(classify_event("4101", "Display"), "gpu_tdr");
        assert_eq!(classify_event("3033", "Microsoft-Windows-CodeIntegrity"), "code_integrity");
    }

    #[test]
    fn extracts_bugcheck_hex_codes() {
        assert_eq!(
            extract_hex_stop_code("The computer has rebooted from a bugcheck.  The bugcheck was: 0x00000133 (0x00000001)."),
            Some("0x00000133".to_owned())
        );
    }
}
