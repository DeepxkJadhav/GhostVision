use win_doctor_helper::remediation::checkpoint::{gate, CheckpointOutcome};

fn created() -> CheckpointOutcome {
    CheckpointOutcome {
        created: true,
        message: "The restore point was created successfully before state-changing repairs."
            .to_owned(),
    }
}

fn unavailable() -> CheckpointOutcome {
    CheckpointOutcome {
        created: false,
        message: "A restore point could not be created because System Protection is unavailable or disabled. Rollback is unavailable for this repair.".to_owned(),
    }
}

#[test]
fn a_created_checkpoint_allows_the_repair_to_continue() {
    assert!(gate(&created(), false).is_ok());
}

#[test]
fn a_missing_checkpoint_blocks_the_repair_unless_acknowledged() {
    let error = gate(&unavailable(), false).expect_err("a missing checkpoint must fail closed");
    assert!(error.contains("Rollback is unavailable"));
    assert!(error.contains("restore-point unavailability was not acknowledged"));
}

#[test]
fn an_acknowledged_missing_checkpoint_allows_the_repair_to_continue() {
    assert!(gate(&unavailable(), true).is_ok());
}
