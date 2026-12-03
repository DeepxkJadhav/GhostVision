//! Restore-point checkpoint creation for state-changing remediation.

#[cfg(windows)]
use super::system;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointOutcome {
    pub created: bool,
    pub message: String,
}

/// Attempt one System Restore checkpoint before state-changing repairs.
#[cfg(windows)]
pub fn create_restore_point() -> CheckpointOutcome {
    let spec = system::checkpoint_command();
    match super::run_command(&spec) {
        Ok(outcome) if outcome.succeeded() => CheckpointOutcome {
            created: true,
            message: "The restore point was created successfully before state-changing repairs."
                .to_owned(),
        },
        Ok(outcome) => {
            let detail = if outcome.timed_out {
                "The checkpoint command timed out.".to_owned()
            } else {
                let stderr = outcome.stderr.trim();
                if stderr.is_empty() {
                    format!("The checkpoint command exited with code {:?}.", outcome.exit_code)
                } else {
                    format!("The checkpoint command failed: {stderr}")
                }
            };
            CheckpointOutcome {
                created: false,
                message: format!(
                    "A restore point could not be created because System Protection is unavailable or disabled. Rollback is unavailable for this repair. {detail}"
                ),
            }
        }
        Err(error) => CheckpointOutcome {
            created: false,
            message: format!(
                "A restore point could not be created because System Protection is unavailable or disabled. Rollback is unavailable for this repair. {error}"
            ),
        },
    }
}

/// Linux has no System Restore equivalent in this application. State-changing
/// repairs therefore report rollback as unavailable and only proceed when the
/// request explicitly acknowledged that limitation.
#[cfg(target_os = "linux")]
pub fn create_restore_point() -> CheckpointOutcome {
    CheckpointOutcome {
        created: false,
        message: "System Restore checkpoints are not available on Linux. Rollback is unavailable for this repair; it will start only after rollback unavailability is explicitly acknowledged."
            .to_owned(),
    }
}

/// Fail-closed gate for a checkpoint outcome.
///
/// A failed checkpoint stops the repair unless the request explicitly
/// acknowledged that rollback may be unavailable.
pub fn gate(outcome: &CheckpointOutcome, allow_without_restore_point: bool) -> Result<(), String> {
    if outcome.created || allow_without_restore_point {
        return Ok(());
    }
    Err(format!(
        "{} The repair was not started because restore-point unavailability was not acknowledged.",
        outcome.message
    ))
}
