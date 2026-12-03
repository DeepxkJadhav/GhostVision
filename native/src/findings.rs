//! Correlation of raw evidence into deduplicated, explainable findings.

use crate::protocol::{Confidence, Finding, ModuleSnapshot, Severity};
use std::collections::{BTreeMap, BTreeSet, HashSet};

pub fn correlate(snapshots: &[ModuleSnapshot]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut seen_ids = HashSet::new();

    for snapshot in snapshots {
        for evidence in &snapshot.evidence {
            let family = if snapshot.module == crate::protocol::ModuleId::Services {
                Some("service")
            } else {
                evidence.facts.get("event_family").map(String::as_str)
            };
            match family {
                Some("whea") if evidence.confidence != Confidence::Low => {
                    push_finding(
                        &mut findings,
                        &mut seen_ids,
                        Finding {
                            id: "finding-hardware-whea-error".to_owned(),
                            title: "Windows reported a hardware error".to_owned(),
                            description: "A WHEA error was recorded in the System event log. This can indicate a hardware, firmware, or driver fault and requires cautious, evidence-led remediation.".to_owned(),
                            impact: "The affected component may be unstable and can cause crashes, data loss, or unexpected restarts.".to_owned(),
                            severity: Severity::Critical,
                            confidence: Confidence::High,
                            evidence_ids: vec![evidence.id.clone()],
                            recommended_action_ids: vec!["dism-restore-health".to_owned(), "sfc-repair".to_owned()],
                            requires_restart: true,
                        },
                    );
                }
                Some("storage") if evidence.confidence != Confidence::Low => {
                    push_finding(
                        &mut findings,
                        &mut seen_ids,
                        Finding {
                            id: "finding-storage-hardware-event".to_owned(),
                            title: "Windows reported a storage error".to_owned(),
                            description: "A disk or storage-related error was recorded. The event is correlated with current storage health evidence before any repair is proposed.".to_owned(),
                            impact: "Storage faults can interrupt writes and lead to application failures or data loss.".to_owned(),
                            severity: Severity::High,
                            confidence: Confidence::High,
                            evidence_ids: vec![evidence.id.clone()],
                            recommended_action_ids: vec!["chkdsk-scan".to_owned()],
                            requires_restart: false,
                        },
                    );
                }
                Some("unexpected_shutdown") if evidence.confidence != Confidence::Low => {
                    push_finding(
                        &mut findings,
                        &mut seen_ids,
                        Finding {
                            id: "finding-unexpected-shutdown".to_owned(),
                            title: "Windows recorded an unexpected shutdown".to_owned(),
                            description: "Kernel-Power event 41 indicates that the previous shutdown was unexpected.".to_owned(),
                            impact: "The cause is not established by this event alone; crash and hardware evidence should be reviewed.".to_owned(),
                            severity: Severity::High,
                            confidence: Confidence::Medium,
                            evidence_ids: vec![evidence.id.clone()],
                            recommended_action_ids: Vec::new(),
                            requires_restart: false,
                        },
                    );
                }
                Some("service") if evidence.confidence != Confidence::Low => {
                    let service_name = evidence
                        .facts
                        .get("service_name")
                        .cloned()
                        .unwrap_or_default();
                    if service_name.is_empty() {
                        continue;
                    }
                    let candidate = evidence
                        .facts
                        .get("restart_candidate")
                        .map(|value| value == "true")
                        .unwrap_or(false);
                    push_finding(
                        &mut findings,
                        &mut seen_ids,
                        Finding {
                            id: format!("finding-service-{service_name}"),
                            title: format!("Windows service {service_name} reported a failure"),
                            description: format!("The service controller recorded a failure for {service_name}. A restart is offered only when the service is in the conservative candidate allowlist."),
                            impact: "Dependent applications or Windows features may be unavailable or unreliable.".to_owned(),
                            severity: Severity::Medium,
                            confidence: Confidence::Medium,
                            evidence_ids: vec![evidence.id.clone()],
                            recommended_action_ids: if candidate {
                                vec![format!("service-restart:{service_name}")]
                            } else {
                                Vec::new()
                            },
                            requires_restart: false,
                        },
                    );
                }
                _ => {}
            }

            if evidence.module == crate::protocol::ModuleId::Devices
                && evidence.confidence != Confidence::Low
                && !evidence
                    .facts
                    .get("instance_id")
                    .map(String::is_empty)
                    .unwrap_or(true)
            {
                let instance_id = evidence
                    .facts
                    .get("instance_id")
                    .cloned()
                    .unwrap_or_default();
                push_finding(
                    &mut findings,
                    &mut seen_ids,
                    Finding {
                        id: format!("finding-device-{}", instance_id),
                        title: "A Plug and Play device reported an error".to_owned(),
                        description: format!("Windows Device Manager reports a problem for {instance_id}. Only a device restart is offered; no driver deletion or rollback is performed automatically."),
                        impact: "The device or a feature that depends on it may not work correctly.".to_owned(),
                        severity: Severity::Medium,
                        confidence: evidence.confidence,
                        evidence_ids: vec![evidence.id.clone()],
                        recommended_action_ids: vec![format!("device-restart:{instance_id}")],
                        requires_restart: false,
                    },
                );
            }

            if evidence.module == crate::protocol::ModuleId::Drivers
                && evidence.facts.contains_key("device_name")
                && evidence.title.contains("Unsigned")
            {
                push_finding(
                    &mut findings,
                    &mut seen_ids,
                    Finding {
                        id: format!(
                            "finding-unsigned-driver-{}",
                            evidence.facts.get("device_name").cloned().unwrap_or_default()
                        ),
                        title: "An unsigned driver is installed".to_owned(),
                        description: "Windows inventory reports a driver that is not signed. Driver replacement or rollback requires manual review of a supported signed package.".to_owned(),
                        impact: "An unsigned or mismatched driver may reduce platform integrity and reliability.".to_owned(),
                        severity: Severity::High,
                        confidence: Confidence::High,
                        evidence_ids: vec![evidence.id.clone()],
                        recommended_action_ids: Vec::new(),
                        requires_restart: false,
                    },
                );
            }
            if evidence.module == crate::protocol::ModuleId::Network {
                if evidence
                    .facts
                    .get("catalog_readable")
                    .map(|value| value == "false")
                    .unwrap_or(false)
                {
                    push_finding(
                        &mut findings,
                        &mut seen_ids,
                        Finding {
                            id: "finding-network-winsock-catalog-unreadable".to_owned(),
                            title: "The Winsock catalog could not be read".to_owned(),
                            description: "Local configuration collection confirmed that the Winsock catalog could not be read. The offered reset is advanced, requires separate approval, and requires a restore checkpoint.".to_owned(),
                            impact: "Applications that depend on Winsock catalog entries may have incomplete or inconsistent network behavior.".to_owned(),
                            severity: Severity::High,
                            confidence: Confidence::High,
                            evidence_ids: vec![evidence.id.clone()],
                            recommended_action_ids: vec!["netsh-winsock-reset".to_owned()],
                            requires_restart: true,
                        },
                    );
                }

                if let Some(issue) = evidence.facts.get("network_issue") {
                    let interface_alias = evidence
                        .facts
                        .get("interface_alias")
                        .cloned()
                        .unwrap_or_default();
                    match issue.as_str() {
                        "missing_ip" => push_finding(
                            &mut findings,
                            &mut seen_ids,
                            Finding {
                                id: format!("finding-{}", evidence.id),
                                title: format!(
                                    "Connected interface {interface_alias} has no IP configuration"
                                ),
                                description: "Windows reports that a connected network interface has no IPv4 or IPv6 address configuration. An advanced IP reset is offered only with separate explicit approval and a restore checkpoint.".to_owned(),
                                impact: "Applications that require an IP address may be unable to communicate on this interface.".to_owned(),
                                severity: Severity::High,
                                confidence: Confidence::High,
                                evidence_ids: vec![evidence.id.clone()],
                                recommended_action_ids: vec!["netsh-ip-reset".to_owned()],
                                requires_restart: true,
                            },
                        ),
                        "missing_dns" => push_finding(
                            &mut findings,
                            &mut seen_ids,
                            Finding {
                                id: format!("finding-{}", evidence.id),
                                title: format!(
                                    "Connected interface {interface_alias} has no DNS configuration"
                                ),
                                description: "Windows reports that a connected interface has IP configuration but no DNS servers. A local resolver-cache flush is offered as the conservative first action.".to_owned(),
                                impact: "Name resolution may fail even when basic IP connectivity is available.".to_owned(),
                                severity: Severity::Low,
                                confidence: Confidence::High,
                                evidence_ids: vec![evidence.id.clone()],
                                recommended_action_ids: vec!["flush-dns".to_owned()],
                                requires_restart: false,
                            },
                        ),
                        _ => {}
                    }
                }
            }
        }
    }

    for snapshot in snapshots {
        for evidence in &snapshot.evidence {
            if snapshot.module == crate::protocol::ModuleId::Storage {
                let free = evidence
                    .facts
                    .get("free_percent")
                    .and_then(|value| value.parse::<u64>().ok());
                let dirty = evidence
                    .facts
                    .get("dirty")
                    .map(String::as_str)
                    .unwrap_or("");
                if free.map(|value| value < 10).unwrap_or(false) {
                    push_finding(
                        &mut findings,
                        &mut seen_ids,
                        Finding {
                            id: format!(
                                "finding-low-space-{}",
                                evidence.facts.get("drive").cloned().unwrap_or_default()
                            ),
                            title: "A system volume has little free space".to_owned(),
                            description: "The volume has less than 10 percent free space, which can prevent updates and reduce crash-dump headroom.".to_owned(),
                            impact: "Updates, temporary files, and diagnostic dumps may fail or the system may become unstable.".to_owned(),
                            severity: Severity::Medium,
                            confidence: Confidence::High,
                            evidence_ids: vec![evidence.id.clone()],
                            recommended_action_ids: Vec::new(),
                            requires_restart: false,
                        },
                    );
                }
                if dirty.eq_ignore_ascii_case("true") {
                    push_finding(
                        &mut findings,
                        &mut seen_ids,
                        Finding {
                            id: format!(
                                "finding-dirty-volume-{}",
                                evidence.facts.get("drive").cloned().unwrap_or_default()
                            ),
                            title: "A volume is marked dirty".to_owned(),
                            description: "Windows reports that the volume may contain an incomplete filesystem operation.".to_owned(),
                            impact: "An unclean filesystem state can affect reliability and may require an offline repair after restart.".to_owned(),
                            severity: Severity::High,
                            confidence: Confidence::High,
                            evidence_ids: vec![evidence.id.clone()],
                            recommended_action_ids: vec!["chkdsk-scan".to_owned()],
                            requires_restart: true,
                        },
                    );
                }
            }

            if snapshot.module == crate::protocol::ModuleId::MemoryCrash {
                let load = evidence
                    .facts
                    .get("memory_load_percent")
                    .and_then(|value| value.parse::<u64>().ok());
                if load.map(|value| value >= 90).unwrap_or(false) {
                    push_finding(
                        &mut findings,
                        &mut seen_ids,
                        Finding {
                            id: "finding-memory-pressure".to_owned(),
                            title: "Physical memory pressure is high".to_owned(),
                            description: "Windows reports at least 90 percent physical memory load at collection time.".to_owned(),
                            impact: "Heavy paging and application stalls are possible.".to_owned(),
                            severity: Severity::Medium,
                            confidence: Confidence::High,
                            evidence_ids: vec![evidence.id.clone()],
                            recommended_action_ids: Vec::new(),
                            requires_restart: false,
                        },
                    );
                }
            }

            if snapshot.module == crate::protocol::ModuleId::Security {
                let enabled = evidence
                    .facts
                    .get("antivirus_enabled")
                    .map(|value| value.eq_ignore_ascii_case("true"))
                    .unwrap_or(false);
                if evidence.facts.contains_key("antivirus_enabled") && !enabled {
                    push_finding(
                        &mut findings,
                        &mut seen_ids,
                        Finding {
                            id: "finding-defender-disabled".to_owned(),
                            title: "Microsoft Defender antivirus is disabled".to_owned(),
                            description: "Defender reports that antivirus protection is disabled. The application does not automatically re-enable security controls.".to_owned(),
                            impact: "The system is not receiving the expected antivirus protection.".to_owned(),
                            severity: Severity::High,
                            confidence: Confidence::High,
                            evidence_ids: vec![evidence.id.clone()],
                            recommended_action_ids: vec!["defender-quick-scan".to_owned()],
                            requires_restart: false,
                        },
                    );
                }
                let firewall_enabled = evidence
                    .facts
                    .get("enabled")
                    .map(|value| value.eq_ignore_ascii_case("true"))
                    .unwrap_or(false);
                if evidence.facts.contains_key("profile") && !firewall_enabled {
                    push_finding(
                        &mut findings,
                        &mut seen_ids,
                        Finding {
                            id: format!(
                                "finding-firewall-disabled-{}",
                                evidence.facts.get("profile").cloned().unwrap_or_default()
                            ),
                            title: "A Windows Firewall profile is disabled".to_owned(),
                            description: "The firewall profile reports that it is disabled. The application does not automatically alter firewall policy.".to_owned(),
                            impact: "Network protections are reduced for the affected profile.".to_owned(),
                            severity: Severity::High,
                            confidence: Confidence::High,
                            evidence_ids: vec![evidence.id.clone()],
                            recommended_action_ids: Vec::new(),
                            requires_restart: false,
                        },
                    );
                }
            }
        }
    }

    correlate_performance(snapshots, &mut findings, &mut seen_ids);
    findings
}

fn correlate_performance(
    snapshots: &[ModuleSnapshot],
    findings: &mut Vec<Finding>,
    seen_ids: &mut HashSet<String>,
) {
    let samples: Vec<_> = snapshots
        .iter()
        .filter(|snapshot| snapshot.module == crate::protocol::ModuleId::Performance)
        .flat_map(|snapshot| snapshot.evidence.iter())
        .filter(|evidence| evidence.facts.contains_key("cpu_percent"))
        .collect();
    if samples.len() < 2 {
        return;
    }
    let cpu_values: Vec<u64> = samples
        .iter()
        .filter_map(|evidence| evidence.facts.get("cpu_percent"))
        .filter_map(|value| value.parse::<u64>().ok())
        .collect();
    let queue_values: Vec<u64> = samples
        .iter()
        .filter_map(|evidence| evidence.facts.get("disk_queue_length"))
        .filter_map(|value| value.parse::<u64>().ok())
        .collect();
    let sustained_cpu = cpu_values.len() >= 2 && cpu_values.iter().all(|value| *value >= 90);
    let sustained_queue = queue_values.len() >= 2 && queue_values.iter().all(|value| *value >= 2);
    if sustained_cpu || sustained_queue {
        let evidence_ids = samples.iter().map(|evidence| evidence.id.clone()).collect();
        push_finding(
            findings,
            seen_ids,
            Finding {
                id: "finding-sustained-performance-pressure".to_owned(),
                title: "Sustained performance pressure was sampled".to_owned(),
                description: "Two consecutive local samples show high CPU utilization or a sustained disk queue.".to_owned(),
                impact: "Applications may be slow or unresponsive until the pressure subsides.".to_owned(),
                severity: Severity::Medium,
                confidence: Confidence::Medium,
                evidence_ids,
                recommended_action_ids: Vec::new(),
                requires_restart: false,
            },
        );
    }
}

fn push_finding(findings: &mut Vec<Finding>, seen_ids: &mut HashSet<String>, mut finding: Finding) {
    let unique_evidence = finding
        .evidence_ids
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    finding.evidence_ids = unique_evidence;
    finding.recommended_action_ids.sort();
    finding.recommended_action_ids.dedup();
    if seen_ids.insert(finding.id.clone()) {
        findings.push(finding);
    } else if let Some(existing) = findings
        .iter_mut()
        .find(|candidate| candidate.id == finding.id)
    {
        for evidence_id in finding.evidence_ids {
            if !existing.evidence_ids.contains(&evidence_id) {
                existing.evidence_ids.push(evidence_id);
            }
        }
    }
}

/// Severity counts used by the final scan summary.
pub fn severity_counts(findings: &[Finding]) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for finding in findings {
        let key = match finding.severity {
            Severity::Informational => "informational",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        };
        *counts.entry(key.to_owned()).or_insert(0) += 1;
    }
    counts
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{Evidence, ModuleId};

    #[test]
    fn low_confidence_events_are_not_treated_as_storage_faults() {
        let evidence = Evidence::new(
            "event-1",
            ModuleId::Events,
            "event",
            "message",
            Confidence::Low,
        )
        .with_fact("event_family", "storage");
        let snapshot = ModuleSnapshot {
            module: ModuleId::Events,
            status: crate::protocol::CollectionStatus::Complete,
            collected_at: "now".to_owned(),
            evidence: vec![evidence],
            notes: Vec::new(),
        };
        // Event evidence is classified with a confidence appropriate to its
        // family, so the explicit low-confidence marker is authoritative.
        let findings = correlate(&[snapshot]);
        assert!(
            findings.is_empty(),
            "low-confidence evidence must not create a fault"
        );
    }
}
