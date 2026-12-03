//! Typed remediation catalog and the allow-listed execution state machine.
//!
//! There is deliberately no free-form executable or shell-input API. Every
//! action maps to a catalog entry and a fixed command argv. Dynamic service and
//! device identifiers are accepted only when they are observed candidates.

pub mod checkpoint;
pub mod device;
pub mod system;
pub mod system_repair;
#[cfg(target_os = "linux")]
pub mod linux;

pub use crate::protocol::RiskLevel;
use crate::{
    devices::DeviceCandidate,
    protocol::{
        ActionRecord, ActionState, Finding, ModuleSnapshot, RemediationAction, Severity,
        VerificationResult,
    },
    services::ServiceCandidate,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

pub const DISM_RESTORE_HEALTH: &str = "dism-restore-health";
pub const SFC_REPAIR: &str = "sfc-repair";
pub const CHKDSK_SCAN: &str = "chkdsk-scan";
pub const SERVICE_RESTART_PREFIX: &str = "service-restart:";
pub const FLUSH_DNS: &str = "flush-dns";
pub const NETSH_WINSOCK_RESET: &str = "netsh-winsock-reset";
pub const NETSH_IP_RESET: &str = "netsh-ip-reset";
pub const DEFENDER_QUICK_SCAN: &str = "defender-quick-scan";
pub const DEVICE_RESTART_PREFIX: &str = "device-restart:";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ActionId(String);

impl ActionId {
    pub fn parse(value: &str) -> Result<Self, String> {
        let value = value.trim();
        if value.is_empty() || value.len() > 320 {
            return Err("action id is empty or too long".to_owned());
        }
        #[cfg(windows)]
        if matches!(
            value,
            DISM_RESTORE_HEALTH
                | SFC_REPAIR
                | CHKDSK_SCAN
                | FLUSH_DNS
                | NETSH_WINSOCK_RESET
                | NETSH_IP_RESET
                | DEFENDER_QUICK_SCAN
        ) {
            return Ok(Self(value.to_owned()));
        }
        #[cfg(target_os = "linux")]
        if value == FLUSH_DNS {
            return Ok(Self(value.to_owned()));
        }
        #[cfg(target_os = "linux")]
        if matches!(
            value,
            DISM_RESTORE_HEALTH
                | SFC_REPAIR
                | CHKDSK_SCAN
                | NETSH_WINSOCK_RESET
                | NETSH_IP_RESET
                | DEFENDER_QUICK_SCAN
        ) {
            return Err(format!("action '{value}' is not supported on Linux"));
        }
        if let Some(name) = value.strip_prefix(SERVICE_RESTART_PREFIX) {
            if crate::services::valid_service_name(name) {
                return Ok(Self(value.to_owned()));
            }
            return Err("service restart action has an invalid service name".to_owned());
        }
        #[cfg(windows)]
        if let Some(instance_id) = value.strip_prefix(DEVICE_RESTART_PREFIX) {
            if crate::devices::valid_instance_id(instance_id) {
                return Ok(Self(value.to_owned()));
            }
            return Err("device restart action has an invalid PnP instance id".to_owned());
        }
        #[cfg(target_os = "linux")]
        if value.starts_with(DEVICE_RESTART_PREFIX) {
            return Err("device restart actions are not supported on Linux".to_owned());
        }
        Err(format!("unknown action id '{value}'"))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    SystemImage,
    SystemFile,
    DiskScan,
    ServiceRestart,
    Network,
    Defender,
    DeviceRestart,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionMetadata {
    pub action_id: String,
    pub kind: ActionKind,
    pub risk: RiskLevel,
    pub title: String,
    pub description: String,
    pub severity: Severity,
    pub summary: String,
    pub prerequisites: Vec<String>,
    pub expected_effect: String,
    pub timeout_seconds: u64,
    pub estimated_duration_seconds: u64,
    pub verification_probe: String,
    pub verification_description: String,
    pub requires_restart: bool,
    pub requires_elevation: bool,
    pub requires_checkpoint: bool,
    pub rollback_strategy: String,
    pub rollback_available: bool,
    pub advanced: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ActionContext {
    pub service_candidates: Vec<ServiceCandidate>,
    pub device_candidates: Vec<DeviceCandidate>,
}

impl ActionContext {
    pub fn discover() -> Self {
        Self {
            service_candidates: crate::services::restart_candidates(),
            device_candidates: crate::devices::restart_candidates(),
        }
    }

    /// Build a candidate context from evidence already collected in a scan.
    /// This avoids a second privileged inventory query when presenting actions.
    pub fn from_snapshots(snapshots: &[ModuleSnapshot]) -> Self {
        let mut context = Self::default();
        for snapshot in snapshots {
            for evidence in &snapshot.evidence {
                if snapshot.module == crate::protocol::ModuleId::Services {
                    let is_candidate = evidence
                        .facts
                        .get("restart_candidate")
                        .map(|value| value == "true")
                        .unwrap_or(false);
                    let Some(name) = evidence.facts.get("service_name") else {
                        continue;
                    };
                    if !is_candidate || name.is_empty() {
                        continue;
                    }
                    let candidate = ServiceCandidate {
                        name: name.clone(),
                        display_name: evidence
                            .facts
                            .get("display_name")
                            .cloned()
                            .unwrap_or_default(),
                        state: evidence.facts.get("state").cloned().unwrap_or_default(),
                        exit_code: evidence
                            .facts
                            .get("exit_code")
                            .and_then(|value| value.parse().ok())
                            .unwrap_or(0),
                        start_mode: evidence
                            .facts
                            .get("start_mode")
                            .cloned()
                            .unwrap_or_default(),
                        dependents: split_fact_list(evidence.facts.get("dependents")),
                        running_dependents: split_fact_list(
                            evidence.facts.get("running_dependents"),
                        ),
                    };
                    if candidate.is_safe_known_service()
                        && !context
                            .service_candidates
                            .iter()
                            .any(|existing| existing.name.eq_ignore_ascii_case(&candidate.name))
                    {
                        context.service_candidates.push(candidate);
                    }
                }

                if snapshot.module == crate::protocol::ModuleId::Devices {
                    let Some(instance_id) = evidence.facts.get("instance_id") else {
                        continue;
                    };
                    let problem_code = evidence
                        .facts
                        .get("problem_code")
                        .cloned()
                        .unwrap_or_default();
                    let candidate = DeviceCandidate {
                        instance_id: instance_id.clone(),
                        friendly_name: evidence
                            .facts
                            .get("friendly_name")
                            .cloned()
                            .unwrap_or_default(),
                        class: evidence
                            .facts
                            .get("device_class")
                            .cloned()
                            .unwrap_or_default(),
                        problem_code,
                    };
                    if crate::devices::has_real_problem(&candidate.problem_code)
                        && candidate.is_valid_instance_id()
                        && !context.device_candidates.iter().any(|existing| {
                            existing
                                .instance_id
                                .eq_ignore_ascii_case(&candidate.instance_id)
                        })
                    {
                        context.device_candidates.push(candidate);
                    }
                }
            }
        }
        context
    }
}

fn split_fact_list(value: Option<&String>) -> Vec<String> {
    value
        .map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Static catalog entries. Dynamic entries have the same constrained metadata.
pub fn catalog() -> Vec<ActionMetadata> {
    #[cfg(windows)]
    {
        windows_catalog()
    }
    #[cfg(target_os = "linux")]
    {
        linux_catalog()
    }
}

#[cfg(windows)]
fn windows_catalog() -> Vec<ActionMetadata> {
    vec![
        metadata(
            DISM_RESTORE_HEALTH,
            ActionKind::SystemImage,
            RiskLevel::Safe,
            "Repair the Windows component store using DISM.",
            1_800,
            "DISM /Online /Cleanup-Image /CheckHealth",
            true,
            "No simple rollback; use a system restore point created before the action.",
        ),
        metadata(
            SFC_REPAIR,
            ActionKind::SystemFile,
            RiskLevel::Safe,
            "Scan protected system files and repair replaceable files with SFC.",
            1_800,
            "sfc.exe /verifyonly",
            true,
            "No simple rollback; use a system restore point created before the action.",
        ),
        metadata(
            CHKDSK_SCAN,
            ActionKind::DiskScan,
            RiskLevel::Safe,
            "Run an online, read-only scan of the fixed system volume.",
            1_800,
            "chkdsk.exe C: /scan",
            false,
            "Online scan is non-destructive; offline repair is never scheduled automatically.",
        ),
        metadata(
            FLUSH_DNS,
            ActionKind::Network,
            RiskLevel::Safe,
            "Flush the local DNS resolver cache.",
            60,
            "ipconfig.exe /displaydns",
            false,
            "Cache is rebuilt automatically; no persistent configuration changes.",
        ),
        metadata(
            NETSH_WINSOCK_RESET,
            ActionKind::Network,
            RiskLevel::Advanced,
            "Reset the Winsock catalog to its default state (advanced, explicit opt-in).",
            300,
            "netsh.exe winsock show catalog",
            true,
            "Requires a restart and a restore point; restore the prior Winsock catalog if available.",
        ),
        metadata(
            NETSH_IP_RESET,
            ActionKind::Network,
            RiskLevel::Advanced,
            "Reset IPv4 and IPv6 interface settings (advanced, explicit opt-in).",
            300,
            "netsh.exe interface ipv4 show interfaces",
            true,
            "Requires a restart and a restore point; network settings may need reconfiguration.",
        ),
        metadata(
            DEFENDER_QUICK_SCAN,
            ActionKind::Defender,
            RiskLevel::Safe,
            "Run a Microsoft Defender quick scan.",
            3_600,
            "Get-MpComputerStatus",
            false,
            "No configuration rollback required; scan results remain in Defender history.",
        ),
    ]
}

#[cfg(target_os = "linux")]
fn linux_catalog() -> Vec<ActionMetadata> {
    vec![metadata(
        FLUSH_DNS,
        ActionKind::Network,
        RiskLevel::Safe,
        "Flush the systemd-resolved DNS resolver cache.",
        60,
        "resolvectl statistics (resolver availability probe)",
        false,
        "The cache is rebuilt automatically; no persistent configuration changes.",
    )]
}

/// Build one catalog entry with every policy field explicit at the call site.
#[allow(clippy::too_many_arguments)]
fn metadata(
    action_id: &str,
    kind: ActionKind,
    risk: RiskLevel,
    summary: &str,
    timeout_seconds: u64,
    verification_probe: &str,
    requires_restart: bool,
    rollback_strategy: &str,
) -> ActionMetadata {
    let title = title_for(kind, action_id);
    let severity = severity_for(kind);
    let rollback_available = rollback_available_for(kind, risk);
    ActionMetadata {
        action_id: action_id.to_owned(),
        kind,
        risk,
        title,
        description: summary.to_owned(),
        severity,
        summary: summary.to_owned(),
        prerequisites: platform_prerequisites(),
        expected_effect: summary.to_owned(),
        timeout_seconds,
        estimated_duration_seconds: timeout_seconds,
        verification_probe: verification_probe.to_owned(),
        verification_description: format!("Verify the result with {verification_probe}."),
        requires_restart,
        requires_elevation: true,
        requires_checkpoint: requires_checkpoint_for(action_id),
        rollback_strategy: rollback_strategy.to_owned(),
        rollback_available,
        advanced: risk == RiskLevel::Advanced,
    }
}

fn platform_prerequisites() -> Vec<String> {
    #[cfg(windows)]
    {
        vec![
            "Windows 10 or Windows 11".to_owned(),
            "Administrator elevation".to_owned(),
        ]
    }
    #[cfg(target_os = "linux")]
    {
        vec![
            "Linux with systemd".to_owned(),
            "Administrator elevation through PolicyKit".to_owned(),
        ]
    }
}

/// State-changing actions require a restore point before they run. Service
/// and device restarts change system state as well, so they are included even
/// though they are individually reversible.
fn requires_checkpoint_for(action_id: &str) -> bool {
    if action_id.starts_with(SERVICE_RESTART_PREFIX) || action_id.starts_with(DEVICE_RESTART_PREFIX)
    {
        return true;
    }
    matches!(
        action_id,
        DISM_RESTORE_HEALTH | SFC_REPAIR | NETSH_WINSOCK_RESET | NETSH_IP_RESET
    )
}

fn title_for(kind: ActionKind, action_id: &str) -> String {
    match kind {
        ActionKind::SystemImage => "Repair the Windows component store".to_owned(),
        ActionKind::SystemFile => "Repair protected Windows system files".to_owned(),
        ActionKind::DiskScan => "Scan the Windows system volume".to_owned(),
        ActionKind::ServiceRestart => {
            if let Some(name) = action_id.strip_prefix(SERVICE_RESTART_PREFIX) {
                format!("Restart service: {name}")
            } else {
                "Restart a failed Windows service".to_owned()
            }
        }
        ActionKind::Network if action_id == NETSH_WINSOCK_RESET => {
            "Reset the Winsock catalog".to_owned()
        }
        ActionKind::Network if action_id == NETSH_IP_RESET => {
            "Reset IP interface settings".to_owned()
        }
        ActionKind::Network => "Flush the DNS resolver cache".to_owned(),
        ActionKind::Defender => "Run a Microsoft Defender quick scan".to_owned(),
        ActionKind::DeviceRestart => {
            if let Some(id) = action_id.strip_prefix(DEVICE_RESTART_PREFIX) {
                format!("Restart PnP device: {id}")
            } else {
                "Restart a problem device".to_owned()
            }
        }
    }
}

fn severity_for(kind: ActionKind) -> Severity {
    match kind {
        ActionKind::SystemImage | ActionKind::SystemFile | ActionKind::DiskScan => Severity::Medium,
        ActionKind::ServiceRestart | ActionKind::DeviceRestart => Severity::Medium,
        ActionKind::Network => Severity::Low,
        ActionKind::Defender => Severity::Low,
    }
}

fn rollback_available_for(kind: ActionKind, risk: RiskLevel) -> bool {
    match kind {
        ActionKind::SystemImage | ActionKind::SystemFile => false,
        ActionKind::Network if risk == RiskLevel::Advanced => false,
        _ => true,
    }
}

pub fn metadata_for(action: &ActionId) -> Option<ActionMetadata> {
    if let Some(entry) = catalog()
        .into_iter()
        .find(|entry| entry.action_id == action.as_str())
    {
        return Some(entry);
    }
    if action.as_str().starts_with(SERVICE_RESTART_PREFIX) {
        let name = &action.as_str()[SERVICE_RESTART_PREFIX.len()..];
        return Some(service_restart_metadata(name));
    }
    #[cfg(windows)]
    if action.as_str().starts_with(DEVICE_RESTART_PREFIX) {
        let instance_id = &action.as_str()[DEVICE_RESTART_PREFIX.len()..];
        let mut entry = metadata(
            &format!("{DEVICE_RESTART_PREFIX}{instance_id}"),
            ActionKind::DeviceRestart,
            RiskLevel::Reversible,
            "Restart a present PnP device that reported a problem.",
            120,
            "Get-PnpDevice -InstanceId <validated-instance-id>",
            false,
            "Windows may restart the device automatically; no driver is changed or deleted.",
        );
        entry
            .prerequisites
            .push("Device must be an observed problem-device candidate".to_owned());
        return Some(entry);
    }
    None
}

fn service_restart_metadata(name: &str) -> ActionMetadata {
    #[cfg(windows)]
    {
        let mut entry = metadata(
            &format!("{SERVICE_RESTART_PREFIX}{name}"),
            ActionKind::ServiceRestart,
            RiskLevel::Reversible,
            "Restart a conservative Windows service candidate.",
            120,
            "Get-Service -Name <validated-service-name> (running-state probe)",
            false,
            "The service can be stopped again if the restart produces a regression.",
        );
        entry
            .prerequisites
            .push("Service must be an observed failed restart candidate".to_owned());
        entry
    }
    #[cfg(target_os = "linux")]
    {
        let mut entry = metadata(
            &format!("{SERVICE_RESTART_PREFIX}{name}"),
            ActionKind::ServiceRestart,
            RiskLevel::Reversible,
            "Restart a conservative systemd service candidate.",
            120,
            "systemctl is-active --quiet <validated-unit> (active-state probe)",
            false,
            "The service can be stopped again if the restart produces a regression.",
        );
        entry
            .prerequisites
            .push("Unit must be an observed failed restart candidate".to_owned());
        entry
    }
}

/// Return the actions that the desktop application may present. Static entries
/// are always known; dynamic service/device entries are included only when a
/// scan observed the corresponding candidate.
pub fn action_catalog(context: &ActionContext, findings: &[Finding]) -> Vec<RemediationAction> {
    let mut entries = catalog();
    for candidate in &context.service_candidates {
        let action_id = format!("{SERVICE_RESTART_PREFIX}{}", candidate.name);
        if let Ok(action) = ActionId::parse(&action_id) {
            if let Some(metadata) = metadata_for(&action) {
                entries.push(metadata);
            }
        }
    }
    for candidate in &context.device_candidates {
        let action_id = format!("{DEVICE_RESTART_PREFIX}{}", candidate.instance_id);
        if let Ok(action) = ActionId::parse(&action_id) {
            if let Some(metadata) = metadata_for(&action) {
                entries.push(metadata);
            }
        }
    }
    entries.sort_by(|left, right| left.action_id.cmp(&right.action_id));
    entries.dedup_by(|left, right| left.action_id == right.action_id);

    entries
        .into_iter()
        .filter_map(|metadata| {
            let linked_findings: Vec<&Finding> = findings
                .iter()
                .filter(|finding| {
                    finding
                        .recommended_action_ids
                        .iter()
                        .any(|action_id| action_id == &metadata.action_id)
                })
                .collect();
            if linked_findings.is_empty() {
                return None;
            }
            let severity = linked_findings
                .iter()
                .map(|finding| finding.severity)
                .max_by_key(|severity| severity_rank(*severity))
                .unwrap_or(metadata.severity);
            Some(RemediationAction {
                action_id: metadata.action_id,
                title: metadata.title,
                description: metadata.description,
                risk: metadata.risk,
                severity,
                requires_restart: metadata.requires_restart,
                requires_elevation: metadata.requires_elevation,
                requires_checkpoint: metadata.requires_checkpoint,
                estimated_duration_seconds: metadata.estimated_duration_seconds,
                rollback_available: metadata.rollback_available,
                verification_description: metadata.verification_description,
                linked_finding_ids: linked_findings
                    .into_iter()
                    .map(|finding| finding.id.clone())
                    .collect(),
            })
        })
        .collect()
}

fn severity_rank(severity: Severity) -> u8 {
    match severity {
        Severity::Informational => 0,
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
        Severity::Critical => 4,
    }
}

/// Validate the syntax and catalog membership of an action id.
pub fn validate_action_id(action_id: &str) -> Result<ActionId, String> {
    let action = ActionId::parse(action_id)?;
    if metadata_for(&action).is_none() {
        return Err(format!(
            "action '{}' is not in the remediation catalog",
            action.as_str()
        ));
    }
    Ok(action)
}

/// Validate an action against freshly observed candidates. The elevated helper
/// calls this before it constructs any command argv.
pub fn validate_action(action: &ActionId, context: &ActionContext) -> Result<(), String> {
    validate_action_id(action.as_str())?;
    let value = action.as_str();
    if let Some(name) = value.strip_prefix(SERVICE_RESTART_PREFIX) {
        let candidate = context
            .service_candidates
            .iter()
            .find(|candidate| candidate.name.eq_ignore_ascii_case(name));
        let candidate = candidate.ok_or_else(|| {
            format!("service '{name}' is not an observed failed restart candidate")
        })?;
        if !candidate.is_safe_known_service() {
            return Err(format!(
                "service '{name}' is not in the conservative allowlist"
            ));
        }
        if candidate.has_running_dependents() {
            return Err(format!(
                "service '{name}' has running dependents: {}",
                candidate.running_dependents.join(", ")
            ));
        }
    }
    if let Some(instance_id) = value.strip_prefix(DEVICE_RESTART_PREFIX) {
        let candidate = context
            .device_candidates
            .iter()
            .find(|candidate| candidate.instance_id.eq_ignore_ascii_case(instance_id));
        let candidate = candidate.ok_or_else(|| {
            format!("device '{instance_id}' is not an observed problem-device candidate")
        })?;
        if !candidate.is_valid_instance_id() {
            return Err(format!(
                "device '{instance_id}' has an invalid PnP instance id"
            ));
        }
    }
    Ok(())
}

/// Validate a complete approved-action list before any command is run.
///
/// Static actions are always members of the catalog. Dynamic service and
/// device actions additionally require a freshly observed candidate. Advanced
/// network resets require an explicit opt-in.
pub fn validate_repair_actions(
    action_ids: &[String],
    context: &ActionContext,
    allow_advanced: bool,
) -> Result<Vec<ActionId>, String> {
    if action_ids.is_empty() {
        return Err("at least one approved action id is required".to_owned());
    }

    let mut validated = Vec::new();
    for action_id in action_ids {
        let action = validate_action_id(action_id)?;
        let metadata = metadata_for(&action)
            .ok_or_else(|| format!("action '{}' has no remediation metadata", action.as_str()))?;
        if metadata.advanced && !allow_advanced {
            return Err(format!(
                "advanced action '{}' requires the explicit allow-advanced opt-in",
                action.as_str()
            ));
        }
        validate_action(&action, context)?;
        if !validated.iter().any(|existing| existing == &action) {
            validated.push(action);
        }
    }
    if validated.len() > 1
        && validated.iter().any(|action| {
            metadata_for(action)
                .map(|metadata| metadata.advanced)
                .unwrap_or(false)
        })
    {
        return Err(
            "Advanced actions must be approved and run separately from other repairs.".to_owned(),
        );
    }
    Ok(validated)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSpec {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub timeout_seconds: u64,
}

#[derive(Debug, Clone)]
pub struct CommandOutcome {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
}

impl CommandOutcome {
    pub fn succeeded(&self) -> bool {
        !self.timed_out && self.exit_code == Some(0)
    }
}

/// Execute a fixed program/argv without invoking a command shell. The child
/// inherits a sanitized environment so a rewritten `PATH`, `PSModulePath`, or
/// `ProgramFiles` value cannot redirect the elevated helper.
pub fn run_command(spec: &CommandSpec) -> std::io::Result<CommandOutcome> {
    let mut command = Command::new(&spec.program);
    command
        .args(&spec.args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    crate::util::apply_trusted_environment(&mut command);
    for (key, value) in &spec.env {
        command.env(key, value);
    }

    let mut child = command.spawn()?;
    let stdout = child.stdout.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            use std::io::Read;
            let _ = pipe.read_to_end(&mut bytes);
            bytes
        })
    });
    let stderr = child.stderr.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            use std::io::Read;
            let _ = pipe.read_to_end(&mut bytes);
            bytes
        })
    });

    let deadline = Instant::now() + Duration::from_secs(spec.timeout_seconds.max(1));
    let mut timed_out = false;
    let status = loop {
        match child.try_wait()? {
            Some(status) => break status,
            None if Instant::now() >= deadline => {
                timed_out = true;
                terminate_process_tree(child.id());
                let _ = child.kill();
                break child.wait()?;
            }
            None => std::thread::sleep(Duration::from_millis(100)),
        }
    };

    let stdout = stdout
        .and_then(|thread| thread.join().ok())
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default();
    let stderr = stderr
        .and_then(|thread| thread.join().ok())
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default();
    Ok(CommandOutcome {
        exit_code: status.code(),
        stdout,
        stderr,
        timed_out,
    })
}

/// Terminate a timed-out command and every process it started. Killing only
/// the direct child would leave tools such as DISM or SFC running after the
/// deadline, so the whole process tree is stopped with `taskkill /T /F`.
#[cfg(windows)]
fn terminate_process_tree(pid: u32) {
    let pid_text = pid.to_string();
    let mut kill = Command::new(crate::util::system32_dir().join("taskkill.exe"));
    kill.args(["/PID", pid_text.as_str(), "/T", "/F"]);
    kill.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    crate::util::apply_trusted_environment(&mut kill);
    let _ = kill.status();
}

/// Stop the complete process group created for a timed-out Linux command.
/// The group id is the child pid, so negative-pid signalling reaches tools
/// started by the command without relying on a shell or inherited PATH.
#[cfg(target_os = "linux")]
fn terminate_process_tree(pid: u32) {
    let Ok(program) = crate::util::linux_program("kill") else {
        return;
    };
    let process_group = format!("-{pid}");
    let mut kill = Command::new(program);
    kill.args(["-KILL", "--", process_group.as_str()]);
    kill.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    crate::util::apply_trusted_environment(&mut kill);
    let _ = kill.status();
}

#[derive(Debug, Clone)]
pub struct ActionExecutionOutcome {
    pub record: ActionRecord,
    pub stdout: String,
    pub stderr: String,
}

pub fn execute_action(
    action: &ActionId,
    context: &ActionContext,
    mut on_state: impl FnMut(ActionState, &str),
) -> Result<ActionExecutionOutcome, String> {
    validate_action(action, context)?;
    let metadata = metadata_for(action).ok_or_else(|| "action metadata missing".to_owned())?;
    let started_at = crate::protocol::now_rfc3339();
    on_state(
        ActionState::Validated,
        "action id and prerequisites validated",
    );
    on_state(ActionState::Started, metadata.summary.as_str());

    let specs = command_specs(action, context)?;
    let mut combined_stdout = String::new();
    let mut combined_stderr = String::new();
    let mut exit_code = Some(0);
    let mut timed_out = false;
    for spec in specs {
        let outcome = run_command(&spec).map_err(|error| {
            format!(
                "failed to start fixed command '{}': {error}",
                spec.program.display()
            )
        })?;
        combined_stdout.push_str(&outcome.stdout);
        combined_stderr.push_str(&outcome.stderr);
        exit_code = outcome.exit_code;
        timed_out = outcome.timed_out;
        if !outcome.succeeded() {
            break;
        }
    }

    let state = if timed_out {
        ActionState::TimedOut
    } else if exit_code == Some(0) {
        ActionState::Succeeded
    } else {
        ActionState::Failed
    };
    let message = if timed_out {
        format!("{} timed out", metadata.summary)
    } else if exit_code == Some(0) {
        metadata.summary.clone()
    } else {
        format!(
            "{} failed with exit code {:?}: {}",
            metadata.summary,
            exit_code,
            combined_stderr.trim()
        )
    };
    on_state(state, &message);

    let verification = if state == ActionState::Succeeded {
        verify(action, context, &metadata)
    } else {
        VerificationResult::Failed
    };
    let final_state = if state == ActionState::Succeeded
        && matches!(
            verification,
            VerificationResult::NotApplicable
                | VerificationResult::Passed
                | VerificationResult::Improved
                | VerificationResult::Unchanged
                | VerificationResult::RequiresRestart
        ) {
        ActionState::VerificationSucceeded
    } else if state == ActionState::Succeeded {
        ActionState::VerificationFailed
    } else {
        state
    };
    if final_state != state {
        let message = match verification {
            VerificationResult::Failed | VerificationResult::Worsened => {
                "targeted verification failed; the repair could not be confirmed"
            }
            _ => "targeted verification completed",
        };
        on_state(final_state, message);
    }

    Ok(ActionExecutionOutcome {
        record: ActionRecord {
            action_id: action.as_str().to_owned(),
            state: final_state,
            exit_code,
            verification,
            message,
            started_at,
            completed_at: crate::protocol::now_rfc3339(),
        },
        stdout: truncate(&combined_stdout, 16 * 1024),
        stderr: truncate(&combined_stderr, 16 * 1024),
    })
}

fn command_specs(action: &ActionId, context: &ActionContext) -> Result<Vec<CommandSpec>, String> {
    #[cfg(windows)]
    {
        match action.as_str() {
            DISM_RESTORE_HEALTH => Ok(vec![system::dism_command()]),
            SFC_REPAIR => Ok(vec![system::sfc_command()]),
            CHKDSK_SCAN => Ok(vec![system::chkdsk_command()]),
            FLUSH_DNS => Ok(vec![system_repair::flush_dns_command()]),
            NETSH_WINSOCK_RESET => Ok(vec![system_repair::netsh_winsock_command()]),
            NETSH_IP_RESET => Ok(system_repair::netsh_ip_commands()),
            DEFENDER_QUICK_SCAN => Ok(vec![system_repair::defender_command()?]),
            value if value.starts_with(SERVICE_RESTART_PREFIX) => {
                let name = &value[SERVICE_RESTART_PREFIX.len()..];
                let candidate = context
                    .service_candidates
                    .iter()
                    .find(|candidate| candidate.name.eq_ignore_ascii_case(name))
                    .ok_or_else(|| format!("service '{name}' is no longer an observed candidate"))?;
                Ok(system::service_restart_commands(&candidate.name))
            }
            value if value.starts_with(DEVICE_RESTART_PREFIX) => {
                let instance_id = &value[DEVICE_RESTART_PREFIX.len()..];
                let candidate = context
                    .device_candidates
                    .iter()
                    .find(|candidate| candidate.instance_id.eq_ignore_ascii_case(instance_id))
                    .ok_or_else(|| {
                        format!("device '{instance_id}' is no longer an observed candidate")
                    })?;
                Ok(vec![device::restart_command(&candidate.instance_id)?])
            }
            _ => Err("action is not in the remediation catalog".to_owned()),
        }
    }
    #[cfg(target_os = "linux")]
    {
        match action.as_str() {
            FLUSH_DNS => Ok(vec![linux::flush_dns_command()]),
            value if value.starts_with(SERVICE_RESTART_PREFIX) => {
                let name = &value[SERVICE_RESTART_PREFIX.len()..];
                let candidate = context
                    .service_candidates
                    .iter()
                    .find(|candidate| candidate.name.eq_ignore_ascii_case(name))
                    .ok_or_else(|| format!("service '{name}' is no longer an observed candidate"))?;
                Ok(vec![linux::service_restart_command(&candidate.name)?])
            }
            _ => Err("action is not supported on Linux".to_owned()),
        }
    }
}

/// A verification probe pairs a fixed command with the evidence that proves
/// the probed condition is healthy. A zero exit code alone is not proof:
/// DISM, SFC, `sc.exe query`, and `Get-PnpDevice` all exit 0 even when the
/// underlying condition is still unhealthy.
struct VerificationProbe {
    spec: CommandSpec,
    healthy_marker: Option<&'static str>,
    unhealthy_marker: Option<&'static str>,
}

impl VerificationProbe {
    fn exit_code(spec: CommandSpec) -> Self {
        Self {
            spec,
            healthy_marker: None,
            unhealthy_marker: None,
        }
    }

    fn with_evidence(
        spec: CommandSpec,
        healthy_marker: &'static str,
        unhealthy_marker: &'static str,
    ) -> Self {
        Self {
            spec,
            healthy_marker: Some(healthy_marker),
            unhealthy_marker: Some(unhealthy_marker),
        }
    }

    /// The healthy marker is checked first: the unhealthy phrase of one probe
    /// can be a substring of its healthy phrase (for example "corruption
    /// detected" inside "no component store corruption detected").
    fn succeeded(&self, outcome: &CommandOutcome) -> bool {
        if !outcome.succeeded() {
            return false;
        }
        let text = outcome.stdout.to_lowercase();
        if let Some(healthy) = self.healthy_marker {
            if text.contains(&healthy.to_lowercase()) {
                return true;
            }
        }
        if let Some(unhealthy) = self.unhealthy_marker {
            if text.contains(&unhealthy.to_lowercase()) {
                return false;
            }
        }
        // A required health marker was not observed, so the probe did not
        // prove health and the verification fails closed.
        self.healthy_marker.is_none()
    }
}

fn verify(
    action: &ActionId,
    context: &ActionContext,
    metadata: &ActionMetadata,
) -> VerificationResult {
    let probes: Vec<VerificationProbe> = {
        #[cfg(windows)]
        {
            match action.as_str() {
                DISM_RESTORE_HEALTH => vec![VerificationProbe::with_evidence(
                    system::dism_verify_command(),
                    "no component store corruption detected",
                    "component store corruption detected",
                )],
                SFC_REPAIR => vec![VerificationProbe::with_evidence(
                    system::sfc_verify_command(),
                    "did not find any integrity violations",
                    "found integrity violations",
                )],
                CHKDSK_SCAN => vec![VerificationProbe::exit_code(system::chkdsk_command())],
                FLUSH_DNS => vec![VerificationProbe::exit_code(
                    system_repair::dns_verify_command(),
                )],
                NETSH_WINSOCK_RESET => {
                    vec![VerificationProbe::exit_code(
                        system_repair::netsh_winsock_verify_command(),
                    )]
                }
                NETSH_IP_RESET => system_repair::netsh_ip_verify_commands()
                    .into_iter()
                    .map(VerificationProbe::exit_code)
                    .collect(),
                DEFENDER_QUICK_SCAN => system_repair::defender_verify_command()
                    .map(|spec| vec![VerificationProbe::exit_code(spec)])
                    .unwrap_or_default(),
                value if value.starts_with(SERVICE_RESTART_PREFIX) => {
                    let name = &value[SERVICE_RESTART_PREFIX.len()..];
                    context
                        .service_candidates
                        .iter()
                        .find(|candidate| candidate.name.eq_ignore_ascii_case(name))
                        .map(|candidate| {
                            vec![VerificationProbe::exit_code(system::service_probe_command(
                                &candidate.name,
                            ))]
                        })
                        .unwrap_or_default()
                }
                value if value.starts_with(DEVICE_RESTART_PREFIX) => {
                    let instance_id = &value[DEVICE_RESTART_PREFIX.len()..];
                    context
                        .device_candidates
                        .iter()
                        .find(|candidate| candidate.instance_id.eq_ignore_ascii_case(instance_id))
                        .and_then(|candidate| device::verify_command(&candidate.instance_id))
                        .map(|spec| vec![VerificationProbe::exit_code(spec)])
                        .unwrap_or_default()
                }
                _ => Vec::new(),
            }
        }
        #[cfg(target_os = "linux")]
        {
            match action.as_str() {
                FLUSH_DNS => vec![VerificationProbe::exit_code(linux::dns_verify_command())],
                value if value.starts_with(SERVICE_RESTART_PREFIX) => {
                    let name = &value[SERVICE_RESTART_PREFIX.len()..];
                    context
                        .service_candidates
                        .iter()
                        .find(|candidate| candidate.name.eq_ignore_ascii_case(name))
                        .and_then(|candidate| {
                            linux::service_probe_command(&candidate.name)
                                .ok()
                                .map(|spec| vec![VerificationProbe::exit_code(spec)])
                        })
                        .unwrap_or_default()
                }
                _ => Vec::new(),
            }
        }
    };
    if probes.is_empty() {
        return VerificationResult::NotApplicable;
    }
    for probe in &probes {
        match run_command(&probe.spec) {
            Ok(outcome) if probe.succeeded(&outcome) => {}
            _ => return VerificationResult::Failed,
        }
    }
    if metadata.requires_restart {
        VerificationResult::RequiresRestart
    } else {
        VerificationResult::Passed
    }
}

fn truncate(value: &str, maximum: usize) -> String {
    if value.len() <= maximum {
        return value.to_owned();
    }
    let mut end = maximum;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}\n[truncated]", &value[..end])
}

pub fn is_elevated() -> bool {
    crate::platform::is_elevated()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_actions_are_rejected() {
        assert!(validate_action_id("powershell -enc evil").is_err());
        assert!(validate_action_id("run-anything").is_err());
    }

    #[test]
    fn advanced_actions_are_explicitly_marked() {
        let action = validate_action_id(NETSH_WINSOCK_RESET).expect("catalog action");
        let metadata = metadata_for(&action).expect("metadata");
        assert!(metadata.advanced);
        assert_eq!(metadata.risk, RiskLevel::Advanced);
    }

    fn probe_outcome(exit_code: i32, stdout: &str) -> CommandOutcome {
        CommandOutcome {
            exit_code: Some(exit_code),
            stdout: stdout.to_owned(),
            stderr: String::new(),
            timed_out: false,
        }
    }

    #[test]
    fn dism_verification_requires_the_healthy_evidence() {
        let probe = VerificationProbe::with_evidence(
            system::dism_verify_command(),
            "no component store corruption detected",
            "component store corruption detected",
        );
        assert!(probe.succeeded(&probe_outcome(0, "No component store corruption detected.")));
        assert!(!probe.succeeded(&probe_outcome(0, "Component store corruption detected.")));
        // A zero exit code without the expected evidence does not prove health.
        assert!(!probe.succeeded(&probe_outcome(0, "The operation completed.")));
    }

    #[test]
    fn sfc_verification_requires_the_healthy_evidence() {
        let probe = VerificationProbe::with_evidence(
            system::sfc_verify_command(),
            "did not find any integrity violations",
            "found integrity violations",
        );
        assert!(probe.succeeded(&probe_outcome(
            0,
            "Windows Resource Protection did not find any integrity violations."
        )));
        assert!(!probe.succeeded(&probe_outcome(
            0,
            "Windows Resource Protection found integrity violations."
        )));
    }

    #[test]
    fn exit_code_probes_reject_failures_and_timeouts() {
        let probe = VerificationProbe::exit_code(system::chkdsk_command());
        assert!(probe.succeeded(&probe_outcome(0, "")));
        assert!(!probe.succeeded(&probe_outcome(1, "")));
        let mut timed_out = probe_outcome(0, "");
        timed_out.timed_out = true;
        assert!(!probe.succeeded(&timed_out));
    }

    #[test]
    fn the_service_probe_fails_when_the_service_is_not_running() {
        let spec = system::service_probe_command("Spooler");
        let script = spec.args.last().expect("script argument");
        assert!(script.contains("WD_SERVICE_NAME"));
        assert!(script.contains("'Running'"));
        assert!(script.contains("exit 1"));
        assert_eq!(
            spec.env.get("WD_SERVICE_NAME").map(String::as_str),
            Some("Spooler")
        );
    }

    #[test]
    fn the_device_probe_fails_when_the_device_is_not_ok() {
        let spec = device::verify_command("PCI\\VEN_8086&DEV_1234").expect("device probe");
        let script = spec.args.last().expect("script argument");
        assert!(script.contains("WD_DEVICE_INSTANCE_ID"));
        assert!(script.contains("'OK'"));
        assert!(script.contains("exit 1"));
    }

    #[test]
    fn a_timed_out_command_is_stopped_including_its_process_tree() {
        let spec = CommandSpec {
            program: crate::util::system32_dir().join("cmd.exe"),
            args: vec!["/c".to_owned(), "ping -n 30 127.0.0.1 > nul".to_owned()],
            env: BTreeMap::new(),
            timeout_seconds: 1,
        };
        let outcome = run_command(&spec).expect("the command starts");
        assert!(outcome.timed_out);
        assert!(!outcome.succeeded());
    }
}
