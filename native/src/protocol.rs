//! Versioned, typed contracts shared by the worker, elevated helper, and service.

use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

pub const PROTOCOL_VERSION: u16 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleId {
    System,
    Events,
    Drivers,
    Devices,
    Storage,
    MemoryCrash,
    Security,
    Network,
    Services,
    Performance,
}

impl ModuleId {
    pub const ALL: [ModuleId; 10] = [
        Self::System,
        Self::Events,
        Self::Drivers,
        Self::Devices,
        Self::Storage,
        Self::MemoryCrash,
        Self::Security,
        Self::Network,
        Self::Services,
        Self::Performance,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectionStatus {
    Complete,
    Partial,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    ScanStarted,
    ModuleStarted,
    ModuleProgress,
    ModuleCompleted,
    #[serde(rename = "finding")]
    FindingDiscovered,
    ScanCompleted,
    RepairStarted,
    #[serde(rename = "repair_progress")]
    ActionStateChanged,
    RepairCompleted,
    RepairFailed,
    Checkpoint,
    ServiceStatus,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Safe,
    Reversible,
    Advanced,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemediationAction {
    pub action_id: String,
    pub title: String,
    pub description: String,
    pub risk: RiskLevel,
    pub severity: Severity,
    pub requires_restart: bool,
    pub requires_elevation: bool,
    pub requires_checkpoint: bool,
    pub estimated_duration_seconds: u64,
    pub rollback_available: bool,
    pub verification_description: String,
    pub linked_finding_ids: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionState {
    Validated,
    Started,
    Succeeded,
    Failed,
    TimedOut,
    VerificationSucceeded,
    VerificationFailed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationResult {
    NotApplicable,
    Passed,
    Improved,
    Unchanged,
    Worsened,
    RequiresRestart,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    pub id: String,
    pub module: ModuleId,
    pub title: String,
    pub observation: String,
    pub observed_at: String,
    pub confidence: Confidence,
    pub facts: BTreeMap<String, String>,
}

impl Evidence {
    pub fn new(
        id: impl Into<String>,
        module: ModuleId,
        title: impl Into<String>,
        observation: impl Into<String>,
        confidence: Confidence,
    ) -> Self {
        Self {
            id: id.into(),
            module,
            title: title.into(),
            observation: observation.into(),
            observed_at: now_rfc3339(),
            confidence,
            facts: BTreeMap::new(),
        }
    }

    pub fn with_fact(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.facts.insert(key.into(), value.into());
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleSnapshot {
    pub module: ModuleId,
    pub status: CollectionStatus,
    pub collected_at: String,
    pub evidence: Vec<Evidence>,
    pub notes: Vec<String>,
}

impl ModuleSnapshot {
    pub fn empty(module: ModuleId, status: CollectionStatus, note: impl Into<String>) -> Self {
        Self {
            module,
            status,
            collected_at: now_rfc3339(),
            evidence: Vec::new(),
            notes: vec![note.into()],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub description: String,
    pub impact: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub evidence_ids: Vec<String>,
    pub recommended_action_ids: Vec<String>,
    pub requires_restart: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanSummary {
    pub evidence_count: usize,
    pub finding_count: usize,
    pub severity_counts: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub protocol_version: u16,
    pub report_id: String,
    pub correlation_id: String,
    pub started_at: String,
    pub completed_at: String,
    pub summary: ScanSummary,
    pub modules: Vec<ModuleSnapshot>,
    pub findings: Vec<Finding>,
    pub actions: Vec<RemediationAction>,
    pub limitations: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionRecord {
    pub action_id: String,
    pub state: ActionState,
    pub exit_code: Option<i32>,
    pub verification: VerificationResult,
    pub message: String,
    pub started_at: String,
    pub completed_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepairResult {
    pub protocol_version: u16,
    pub correlation_id: String,
    pub action_id: String,
    pub elevated: bool,
    pub action: ActionRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanRequest {
    #[serde(default = "default_protocol_version")]
    pub protocol_version: u16,
    #[serde(default)]
    pub correlation_id: String,
    #[serde(default)]
    pub request_id: String,
    #[serde(default = "default_scope")]
    pub scope: String,
    // Optional collection switches fail closed: an omitted switch disables the
    // matching collection instead of enabling it.
    #[serde(default)]
    pub include_performance_sample: bool,
    #[serde(default)]
    pub include_security_status: bool,
    #[serde(default)]
    pub include_crash_evidence: bool,
}

impl ScanRequest {
    pub fn validate(&self) -> Result<(), String> {
        validate_version(self.protocol_version)?;
        if !self.scope.is_empty()
            && !matches!(
                self.scope.to_ascii_lowercase().as_str(),
                "full" | "quick" | "core"
            )
        {
            return Err("scope must be one of full, quick, or core".to_owned());
        }
        if !self.correlation_id.is_empty() {
            validate_identifier("correlation_id", &self.correlation_id)?;
        }
        if !self.request_id.is_empty() {
            validate_identifier("request_id", &self.request_id)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepairRequest {
    #[serde(default = "default_protocol_version")]
    pub protocol_version: u16,
    #[serde(default)]
    pub correlation_id: String,
    #[serde(default)]
    pub action_id: Option<String>,
    #[serde(default)]
    pub approved_action_ids: Vec<String>,
    #[serde(default)]
    pub allow_advanced: bool,
    #[serde(default)]
    pub allow_without_restore_point: bool,
}

impl RepairRequest {
    pub fn validate(&self) -> Result<(), String> {
        validate_version(self.protocol_version)?;
        if !self.correlation_id.is_empty() {
            validate_identifier("correlation_id", &self.correlation_id)?;
        }
        let mut actions = self.approved_action_ids.clone();
        if let Some(action) = &self.action_id {
            actions.push(action.clone());
        }
        if actions.is_empty() {
            return Err("approved_action_ids must contain at least one action".to_owned());
        }
        if actions.len() > 16 {
            return Err("approved_action_ids may contain at most 16 actions".to_owned());
        }
        for action in actions {
            if action.is_empty() || action.len() > 320 {
                return Err("an approved action id is empty or too long".to_owned());
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipeRequest {
    pub protocol_version: u16,
    pub command: PipeCommand,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipeResponse {
    pub protocol_version: u16,
    pub ok: bool,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<ServiceSnapshot>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PipeCommand {
    Ping,
    Snapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceSnapshot {
    pub protocol_version: u16,
    pub captured_at: String,
    pub modules: Vec<ModuleSnapshot>,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum EventPayload {
    ScanStarted {
        report_id: String,
        started_at: String,
    },
    ModuleStarted {
        module: ModuleId,
        index: usize,
        total: usize,
    },
    ModuleProgress {
        module: ModuleId,
        completed: usize,
        total: usize,
        message: String,
    },
    ModuleCompleted {
        snapshot: ModuleSnapshot,
    },
    FindingDiscovered {
        finding: Finding,
    },
    ScanCompleted {
        result: ScanResult,
    },
    RepairStarted {
        action_id: String,
        elevated: bool,
    },
    ActionStateChanged {
        action_id: String,
        state: ActionState,
        message: String,
    },
    RepairCompleted {
        result: RepairResult,
    },
    RepairFailed {
        action_id: String,
        state: ActionState,
        message: String,
    },
    Checkpoint {
        created: bool,
        message: String,
    },
    ServiceStatus {
        state: String,
        message: String,
    },
    Error {
        code: String,
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunEvent {
    pub protocol_version: u16,
    pub event_id: String,
    pub correlation_id: String,
    pub timestamp: String,
    #[serde(rename = "type")]
    pub kind: EventKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub progress: Option<u8>,
    #[serde(flatten)]
    pub payload: EventPayload,
}

impl RunEvent {
    pub fn new(kind: EventKind, correlation_id: impl Into<String>, payload: EventPayload) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            event_id: new_id("evt"),
            correlation_id: correlation_id.into(),
            timestamp: now_rfc3339(),
            kind,
            progress: None,
            payload,
        }
    }

    pub fn with_progress(mut self, progress: u8) -> Self {
        self.progress = Some(progress.min(100));
        self
    }
}

pub fn validate_version(version: u16) -> Result<(), String> {
    if version == PROTOCOL_VERSION {
        Ok(())
    } else {
        Err(format!(
            "unsupported protocol version {version}; expected {PROTOCOL_VERSION}"
        ))
    }
}

fn default_protocol_version() -> u16 {
    PROTOCOL_VERSION
}

fn default_scope() -> String {
    "full".to_owned()
}

fn validate_identifier(name: &str, value: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > 160 {
        return Err(format!("{name} is empty or too long"));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!("{name} contains unsupported characters"));
    }
    Ok(())
}

pub fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

pub fn new_id(prefix: &str) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let count = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{millis}-{}-{count}", std::process::id())
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_validation_is_versioned_and_strict() {
        let request = ScanRequest {
            protocol_version: PROTOCOL_VERSION,
            correlation_id: "corr-1".to_owned(),
            request_id: "req-1".to_owned(),
            scope: "full".to_owned(),
            include_performance_sample: true,
            include_security_status: true,
            include_crash_evidence: true,
        };
        assert!(request.validate().is_ok());
        assert!(ScanRequest {
            protocol_version: PROTOCOL_VERSION + 1,
            ..request
        }
        .validate()
        .is_err());
    }

    #[test]
    fn identifiers_reject_shell_metacharacters() {
        let request = ScanRequest {
            protocol_version: PROTOCOL_VERSION,
            correlation_id: "corr & calc".to_owned(),
            request_id: "req-1".to_owned(),
            scope: "full".to_owned(),
            include_performance_sample: true,
            include_security_status: true,
            include_crash_evidence: true,
        };
        assert!(request.validate().is_err());
    }

    #[test]
    fn integration_request_contract_fails_closed_for_omitted_switches() {
        let request: ScanRequest =
            serde_json::from_str(r#"{"scope":"quick","include_performance_sample":false}"#)
                .expect("request should deserialize");
        assert!(request.validate().is_ok());
        assert!(!request.include_performance_sample);
        assert!(!request.include_security_status);
        assert!(!request.include_crash_evidence);
    }
}
