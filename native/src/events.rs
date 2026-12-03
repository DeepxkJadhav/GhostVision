//! Bounded Windows Event Log collection and event-family classification.

use crate::{
    protocol::{CollectionStatus, Confidence, Evidence, ModuleId, ModuleSnapshot},
    util::{json_array, powershell_value, value_string},
};

const EVENT_QUERY: &str = "$start=(Get-Date).AddDays(-7); Get-WinEvent -FilterHashtable @{LogName='System';StartTime=$start;Level=1,2} -MaxEvents 200 -ErrorAction SilentlyContinue | Select-Object TimeCreated,Id,ProviderName,LevelDisplayName,Message | ConvertTo-Json -Compress";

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
        let evidence = Evidence::new(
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
        snapshot.evidence.push(evidence);
    }
    snapshot
}

pub fn classify_event(id: &str, provider: &str) -> String {
    match id {
        "41" => "unexpected_shutdown".to_owned(),
        "7" | "11" | "15" | "51" | "55" | "57" | "98" | "129" | "153" | "157" => {
            "storage".to_owned()
        }
        "17" | "18" | "19" | "20" | "46" | "47" => "whea".to_owned(),
        "7000" | "7001" | "7009" | "7011" | "7023" | "7024" | "7031" | "7034" => {
            "service".to_owned()
        }
        "219" | "225" | "10110" | "10111" | "10112" | "20001" | "20003" => "driver".to_owned(),
        _ if provider.contains("WHEA") => "whea".to_owned(),
        _ if provider.contains("disk")
            || provider.contains("storahci")
            || provider.contains("stornvme") =>
        {
            "storage".to_owned()
        }
        _ if provider.contains("Service Control Manager") => "service".to_owned(),
        _ => "other".to_owned(),
    }
}

fn event_confidence(family: &str) -> Confidence {
    match family {
        "whea" | "storage" | "unexpected_shutdown" => Confidence::High,
        "service" | "driver" => Confidence::Medium,
        _ => Confidence::Low,
    }
}

#[cfg(test)]
mod tests {
    use super::classify_event;

    #[test]
    fn critical_event_families_are_classified() {
        assert_eq!(classify_event("41", "Kernel-Power"), "unexpected_shutdown");
        assert_eq!(classify_event("17", "WHEA-Logger"), "whea");
        assert_eq!(classify_event("51", "disk"), "storage");
        assert_eq!(classify_event("7034", "Service Control Manager"), "service");
    }
}
