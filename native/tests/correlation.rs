use win_doctor_helper::{
    findings::correlate,
    protocol::{CollectionStatus, Confidence, Evidence, ModuleId, ModuleSnapshot},
};

fn snapshot(module: ModuleId, evidence: Vec<Evidence>) -> ModuleSnapshot {
    ModuleSnapshot {
        module,
        status: CollectionStatus::Complete,
        collected_at: "2026-01-01T00:00:00Z".to_owned(),
        evidence,
        notes: Vec::new(),
    }
}

#[test]
fn low_confidence_event_evidence_does_not_create_a_storage_finding() {
    let evidence = Evidence::new(
        "event-low",
        ModuleId::Events,
        "Windows event 51",
        "A low-confidence storage signal.",
        Confidence::Low,
    )
    .with_fact("event_family", "storage");
    let findings = correlate(&[snapshot(ModuleId::Events, vec![evidence])]);
    assert!(findings.is_empty());
}

#[test]
fn correlated_storage_finding_links_its_evidence_and_action() {
    let evidence = Evidence::new(
        "event-high",
        ModuleId::Events,
        "Windows event 51",
        "Windows reported a storage error.",
        Confidence::High,
    )
    .with_fact("event_family", "storage");
    let findings = correlate(&[snapshot(ModuleId::Events, vec![evidence])]);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].id, "finding-storage-hardware-event");
    assert_eq!(findings[0].evidence_ids, vec!["event-high"]);
    assert_eq!(findings[0].recommended_action_ids, vec!["chkdsk-scan"]);
}

#[test]
fn duplicate_correlations_are_deduplicated_and_evidence_is_merged() {
    let first = Evidence::new(
        "event-1",
        ModuleId::Events,
        "Windows event 41",
        "Unexpected shutdown.",
        Confidence::High,
    )
    .with_fact("event_family", "unexpected_shutdown");
    let second = Evidence::new(
        "event-2",
        ModuleId::Events,
        "Windows event 41",
        "Another unexpected shutdown.",
        Confidence::High,
    )
    .with_fact("event_family", "unexpected_shutdown");
    let findings = correlate(&[snapshot(ModuleId::Events, vec![first, second])]);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].evidence_ids.len(), 2);
    assert!(findings[0].evidence_ids.contains(&"event-1".to_owned()));
    assert!(findings[0].evidence_ids.contains(&"event-2".to_owned()));
}

#[test]
fn failed_service_finding_only_recommends_a_known_restart_candidate() {
    let candidate = Evidence::new(
        "service-1",
        ModuleId::Services,
        "Service failure: spooler",
        "The print spooler stopped unexpectedly.",
        Confidence::High,
    )
    .with_fact("service_name", "spooler")
    .with_fact("restart_candidate", "true");
    let findings = correlate(&[snapshot(ModuleId::Services, vec![candidate])]);
    assert_eq!(findings.len(), 1);
    assert_eq!(
        findings[0].recommended_action_ids,
        vec!["service-restart:spooler"]
    );
}

#[test]
fn kernel_bugcheck_and_driver_verifier_correlate_into_findings() {
    let bugcheck_ev = Evidence::new(
        "dump-1",
        ModuleId::MemoryCrash,
        "Crash minidump: 120126-10125-01.dmp (0x00000133 DPC_WATCHDOG_VIOLATION)",
        "Decoded PAGEDU64 header: Stop 0x00000133",
        Confidence::High,
    )
    .with_fact("bugcheck_code", "0x00000133")
    .with_fact("live_kernel_report", "false")
    .with_fact("dump_name", "120126-10125-01.dmp");

    let verifier_ev = Evidence::new(
        "kernel-boot-posture",
        ModuleId::System,
        "Kernel boot, integrity & pending reboot posture",
        "Driver Verifier active",
        Confidence::High,
    )
    .with_fact("driver_verifier_active", "true")
    .with_fact("driver_verifier_targets", "myfault.sys")
    .with_fact("test_signing", "true")
    .with_fact("pending_reboot", "true")
    .with_fact("pending_reboot_reasons", "CBS RebootPending");

    let findings = correlate(&[
        snapshot(ModuleId::MemoryCrash, vec![bugcheck_ev]),
        snapshot(ModuleId::System, vec![verifier_ev]),
    ]);
    let ids: Vec<&str> = findings.iter().map(|f| f.id.as_str()).collect();
    assert!(ids.contains(&"finding-kernel-bugcheck"));
    assert!(ids.contains(&"finding-kernel-driver-verifier"));
    assert!(ids.contains(&"finding-kernel-test-signing"));
    assert!(ids.contains(&"finding-pending-reboot"));
}
