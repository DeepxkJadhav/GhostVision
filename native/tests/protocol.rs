use win_doctor_helper::{
    protocol::{EventKind, EventPayload, RepairRequest, RunEvent, ScanRequest, PROTOCOL_VERSION},
    CliCommand,
};

#[test]
fn scan_request_defaults_and_version_validation_are_strict() {
    let request: ScanRequest = serde_json::from_str(r#"{"scope":"quick"}"#)
        .expect("request should deserialize with defaults");
    assert_eq!(request.protocol_version, PROTOCOL_VERSION);
    assert_eq!(request.scope, "quick");
    // Optional collection switches fail closed when they are omitted.
    assert!(!request.include_performance_sample);
    assert!(!request.include_security_status);
    assert!(!request.include_crash_evidence);
    assert!(request.validate().is_ok());

    let unsupported: ScanRequest = serde_json::from_str(r#"{"protocol_version":99}"#)
        .expect("unsupported version should still deserialize");
    assert!(unsupported.validate().is_err());
}

#[test]
fn request_identifiers_reject_command_metacharacters() {
    let request = ScanRequest {
        protocol_version: PROTOCOL_VERSION,
        correlation_id: "corr-1 & calc.exe".to_owned(),
        request_id: "request-1".to_owned(),
        scope: "full".to_owned(),
        include_performance_sample: true,
        include_security_status: true,
        include_crash_evidence: true,
    };
    assert!(request.validate().is_err());
}

#[test]
fn run_event_uses_the_snake_case_type_discriminator() {
    let event = RunEvent::new(
        EventKind::ScanStarted,
        "corr-1",
        EventPayload::ScanStarted {
            report_id: "scan-1".to_owned(),
            started_at: "2026-01-01T00:00:00Z".to_owned(),
        },
    );
    let value = serde_json::to_value(event).expect("event should serialize");
    assert_eq!(value["type"], "scan_started");
    assert_eq!(value["protocol_version"], PROTOCOL_VERSION);
    assert_eq!(value["correlation_id"], "corr-1");
    assert_eq!(value["report_id"], "scan-1");
}

#[test]
fn cli_accepts_request_and_output_paths_for_all_modes() {
    let scan = CliCommand::parse(["scan", "--request", "scan.json", "--output", "scan.ndjson"])
        .expect("scan should parse");
    assert!(matches!(scan, CliCommand::Scan { .. }));

    let repair = CliCommand::parse([
        "repair",
        "--request",
        "repair.json",
        "--output",
        "repair.ndjson",
        "--action",
        "sfc-repair",
        "--allow-advanced",
    ])
    .expect("repair should parse");
    assert!(matches!(repair, CliCommand::Repair { .. }));

    for mode in ["service-run", "install-service", "uninstall-service"] {
        let parsed = CliCommand::parse([
            mode,
            "--request",
            "request.json",
            "--output",
            "service.ndjson",
        ])
        .expect("service mode should parse");
        assert!(matches!(
            parsed,
            CliCommand::ServiceRun { .. }
                | CliCommand::InstallService { .. }
                | CliCommand::UninstallService { .. }
        ));
    }
}

#[test]
fn repair_request_flags_default_to_false_and_require_actions() {
    let request: RepairRequest = serde_json::from_str(r#"{"approved_action_ids":["sfc-repair"]}"#)
        .expect("repair request should deserialize with defaults");
    assert_eq!(request.protocol_version, PROTOCOL_VERSION);
    assert!(!request.allow_advanced);
    assert!(!request.allow_without_restore_point);
    assert!(request.validate().is_ok());

    let empty: RepairRequest = serde_json::from_str(r#"{"approved_action_ids":[]}"#)
        .expect("repair request should deserialize with defaults");
    assert!(empty.validate().is_err());
}

#[test]
fn repair_request_accepts_the_explicit_approval_flags() {
    let request: RepairRequest = serde_json::from_str(
        r#"{"approved_action_ids":["netsh-winsock-reset"],"allow_advanced":true,"allow_without_restore_point":true}"#,
    )
    .expect("repair request should deserialize");
    assert!(request.allow_advanced);
    assert!(request.allow_without_restore_point);
    assert!(request.validate().is_ok());
}

#[test]
fn checkpoint_events_use_the_checkpoint_discriminator() {
    let event = RunEvent::new(
        EventKind::Checkpoint,
        "corr-1",
        EventPayload::Checkpoint {
            created: true,
            message: "The restore point was created successfully.".to_owned(),
        },
    );
    let value = serde_json::to_value(event).expect("event should serialize");
    assert_eq!(value["type"], "checkpoint");
    assert_eq!(value["created"], true);
    assert!(value["message"]
        .as_str()
        .expect("message should be a string")
        .contains("restore point"));
}
