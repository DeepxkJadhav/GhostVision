use win_doctor_helper::{
    devices::DeviceCandidate,
    protocol::{Confidence, Finding, Severity},
    remediation::{
        action_catalog, validate_repair_actions, ActionContext, FLUSH_DNS, NETSH_WINSOCK_RESET,
        SFC_REPAIR,
    },
    services::ServiceCandidate,
};

fn service_context() -> ActionContext {
    ActionContext {
        service_candidates: vec![ServiceCandidate {
            name: "spooler".to_owned(),
            display_name: "Print Spooler".to_owned(),
            state: "Stopped".to_owned(),
            exit_code: 1,
            start_mode: "Auto".to_owned(),
            dependents: Vec::new(),
            running_dependents: Vec::new(),
        }],
        device_candidates: vec![DeviceCandidate {
            instance_id: r"PCI\VEN_8086&DEV_1234\4&1234&0&0000".to_owned(),
            friendly_name: "Test device".to_owned(),
            class: "System".to_owned(),
            problem_code: "10".to_owned(),
        }],
    }
}

fn finding(id: &str, action_ids: &[&str]) -> Finding {
    Finding {
        id: id.to_owned(),
        title: "Test finding".to_owned(),
        description: "Test finding description".to_owned(),
        impact: "Test finding impact".to_owned(),
        severity: Severity::Medium,
        confidence: Confidence::Medium,
        evidence_ids: vec!["evidence-1".to_owned()],
        recommended_action_ids: action_ids.iter().map(|value| (*value).to_owned()).collect(),
        requires_restart: false,
    }
}

#[test]
fn unknown_or_free_form_actions_are_rejected() {
    let context = ActionContext::default();
    assert!(validate_repair_actions(&["run-anything".to_owned()], &context, false).is_err());
    assert!(
        validate_repair_actions(&["powershell -enc evil".to_owned()], &context, false).is_err()
    );
}

#[test]
fn static_catalog_actions_are_accepted_without_dynamic_candidates() {
    let context = ActionContext::default();
    let actions = validate_repair_actions(&[SFC_REPAIR.to_owned()], &context, false)
        .expect("SFC should be an approved static action");
    assert_eq!(actions.len(), 1);
    assert_eq!(actions[0].as_str(), SFC_REPAIR);
}

#[test]
fn dynamic_actions_require_a_currently_observed_candidate() {
    let empty = ActionContext::default();
    assert!(
        validate_repair_actions(&["service-restart:spooler".to_owned()], &empty, false).is_err()
    );
    assert!(validate_repair_actions(
        &[r"device-restart:PCI\VEN_8086&DEV_1234\4&1234&0&0000".to_owned()],
        &empty,
        false
    )
    .is_err());

    let observed = service_context();
    assert!(
        validate_repair_actions(&["service-restart:spooler".to_owned()], &observed, false).is_ok()
    );
    assert!(validate_repair_actions(
        &[r"device-restart:PCI\VEN_8086&DEV_1234\4&1234&0&0000".to_owned()],
        &observed,
        false
    )
    .is_ok());
}

#[test]
fn advanced_network_resets_require_explicit_opt_in() {
    let context = ActionContext::default();
    assert!(validate_repair_actions(&[NETSH_WINSOCK_RESET.to_owned()], &context, false).is_err());
    assert!(validate_repair_actions(&[NETSH_WINSOCK_RESET.to_owned()], &context, true).is_ok());
}

#[test]
fn advanced_actions_must_be_approved_and_run_separately() {
    let context = ActionContext::default();
    let error = validate_repair_actions(
        &[NETSH_WINSOCK_RESET.to_owned(), FLUSH_DNS.to_owned()],
        &context,
        true,
    )
    .expect_err("an advanced action must not be bundled with other repairs");
    assert_eq!(
        error,
        "Advanced actions must be approved and run separately from other repairs."
    );
}

#[test]
fn service_restart_is_rejected_when_dependents_are_running() {
    let mut context = service_context();
    context.service_candidates[0].dependents = vec!["Print Filter".to_owned()];
    context.service_candidates[0].running_dependents = vec!["Print Filter".to_owned()];

    let error = validate_repair_actions(&["service-restart:spooler".to_owned()], &context, false)
        .expect_err("a service with running dependents must not be restarted");
    assert!(
        error.contains("running dependents"),
        "unexpected error message: {error}"
    );
}

#[test]
fn action_catalog_only_exposes_actions_linked_to_a_finding() {
    let observed = service_context();

    // Without evidence there is nothing to repair, so the catalog stays empty.
    assert!(action_catalog(&observed, &[]).is_empty());

    let catalog = action_catalog(
        &observed,
        &[finding(
            "finding-service",
            &["service-restart:spooler", "sfc-repair"],
        )],
    );
    assert!(catalog
        .iter()
        .any(|action| action.action_id == "service-restart:spooler"));
    assert!(catalog
        .iter()
        .any(|action| action.action_id == "sfc-repair"));
    assert!(catalog
        .iter()
        .all(|action| action.action_id != "device-restart:PCI\\VEN_8086&DEV_1234"));
    assert!(catalog
        .iter()
        .all(|action| !action.action_id.starts_with("device-restart:")));

    // The catalog links each action back to the findings that recommended it.
    let service_action = catalog
        .iter()
        .find(|action| action.action_id == "service-restart:spooler")
        .expect("service action should be catalogued");
    assert_eq!(service_action.linked_finding_ids, vec!["finding-service"]);
}

#[test]
fn state_changing_actions_require_a_checkpoint() {
    let context = ActionContext::default();
    let catalog = action_catalog(
        &context,
        &[finding(
            "finding-network",
            &[NETSH_WINSOCK_RESET, FLUSH_DNS],
        )],
    );

    let winsock = catalog
        .iter()
        .find(|action| action.action_id == NETSH_WINSOCK_RESET)
        .expect("winsock reset should be catalogued");
    assert!(winsock.requires_checkpoint);

    let flush = catalog
        .iter()
        .find(|action| action.action_id == FLUSH_DNS)
        .expect("dns flush should be catalogued");
    assert!(!flush.requires_checkpoint);
}
