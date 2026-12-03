//! Windows System Doctor native worker and read-only service.
//!
//! The binary exposes a small, versioned command-line protocol. Scan and
//! repair runs emit newline-delimited JSON (NDJSON) events to both the
//! requested output file and standard output. Repairs are restricted to the
//! fixed-argv remediation catalog and require both administrator elevation and
//! a currently observed dynamic candidate where applicable.

pub mod audit;
pub mod devices;
pub mod drivers;
pub mod events;
pub mod findings;
pub mod kernel;
pub mod memory;
pub mod network;
pub mod performance;
pub mod platform;
pub mod protocol;
pub mod remediation;
pub mod security;
pub mod service;
pub mod services;
pub mod storage;
pub mod system;
pub mod util;

use crate::audit::AuditLog;
use crate::protocol::{
    new_id, now_rfc3339, ActionState, CollectionStatus, EventKind, EventPayload, ModuleId,
    ModuleSnapshot, RepairRequest, RepairResult, RunEvent, ScanRequest, ScanResult, ScanSummary,
    VerificationResult, PROTOCOL_VERSION,
};
use crate::remediation::{ActionContext, ActionId};
use serde::de::DeserializeOwned;
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::Write,
    panic::{catch_unwind, AssertUnwindSafe},
    path::{Path, PathBuf},
    process::ExitCode,
};

const USAGE: &str = "\
win-doctor-helper - Windows System Doctor native worker

Usage:
  win-doctor-helper scan --output <ndjson> [--request <json>] [--request-inline <base64>]
  win-doctor-helper repair --output <ndjson> [--request <json>] [--request-inline <base64>] [--action <id>] [--allow-advanced]
  win-doctor-helper service-run [--request <json>] [--request-inline <base64>] [--output <ndjson>]
  win-doctor-helper install-service [--request <json>] [--request-inline <base64>] [--output <ndjson>]
  win-doctor-helper uninstall-service [--request <json>] [--request-inline <base64>] [--output <ndjson>]

Scan request JSON:
  {\"scope\":\"full|quick|core\",\"include_performance_sample\":true,
   \"include_security_status\":true,\"include_crash_evidence\":true}

The optional include_* switches fail closed: an omitted switch disables the
matching collection.

Repair request JSON:
  {\"protocol_version\":1,\"correlation_id\":\"...\",\"approved_action_ids\":[\"...\"],
   \"allow_advanced\":false,\"allow_without_restore_point\":false}

The repair request may also contain \"action_id\" for one action. The
\"--allow-advanced\" flag (or \"allow_advanced\":true) is required for advanced
Winsock/IP reset actions, which must also run separately from other repairs.
State-changing repairs create a restore point first; when System Protection
cannot create one the repair is abandoned unless the request explicitly
acknowledges that rollback is unavailable with
\"allow_without_restore_point\":true.
";

/// Where an approved request payload comes from.
///
/// The elevated boundary uses `InlineBase64` so the payload travels on the
/// fixed command line and cannot be swapped in a user-writable file while the
/// UAC prompt is pending. `File` stays available for manual command-line use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestSource {
    File(PathBuf),
    InlineBase64(String),
}

/// Parsed command-line modes for the native worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    Scan {
        request: Option<RequestSource>,
        output: PathBuf,
    },
    Repair {
        request: Option<RequestSource>,
        action: Option<String>,
        output: PathBuf,
        allow_advanced: bool,
    },
    ServiceRun {
        request: Option<RequestSource>,
        output: Option<PathBuf>,
    },
    InstallService {
        request: Option<RequestSource>,
        output: Option<PathBuf>,
    },
    UninstallService {
        request: Option<RequestSource>,
        output: Option<PathBuf>,
    },
    Help,
    Version,
}

impl CliCommand {
    /// Parse arguments excluding the executable name.
    pub fn parse<I, S>(arguments: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let arguments: Vec<String> = arguments.into_iter().map(Into::into).collect();
        let Some(mode) = arguments.first() else {
            return Ok(Self::Help);
        };
        match mode.as_str() {
            "help" | "--help" | "-h" => Ok(Self::Help),
            "--version" => Ok(Self::Version),
            "scan" => parse_scan(&arguments[1..]),
            "repair" => parse_repair(&arguments[1..]),
            "service-run" => parse_service_mode("service-run", &arguments[1..]),
            "install-service" => parse_service_mode("install-service", &arguments[1..]),
            "uninstall-service" => parse_service_mode("uninstall-service", &arguments[1..]),
            _ => Err(format!("unknown command '{mode}'")),
        }
    }
}

fn parse_scan(arguments: &[String]) -> Result<CliCommand, String> {
    let mut request = None;
    let mut output = None;
    let mut index = 0;
    while index < arguments.len() {
        match arguments[index].as_str() {
            "--request" => {
                if request.is_some() {
                    return Err("scan accepts --request only once".to_owned());
                }
                request = Some(RequestSource::File(PathBuf::from(next_value(
                    arguments,
                    &mut index,
                    "--request",
                )?)));
            }
            "--request-inline" => {
                if request.is_some() {
                    return Err("scan accepts --request or --request-inline only once".to_owned());
                }
                request = Some(RequestSource::InlineBase64(next_value(
                    arguments,
                    &mut index,
                    "--request-inline",
                )?));
            }
            "--output" => {
                if output.is_some() {
                    return Err("scan accepts --output only once".to_owned());
                }
                output = Some(PathBuf::from(next_value(
                    arguments, &mut index, "--output",
                )?));
            }
            "--help" | "-h" => return Ok(CliCommand::Help),
            _ => return Err(format!("unknown scan option '{}'", arguments[index])),
        }
        index += 1;
    }
    let output = output.ok_or_else(|| "scan requires --output <ndjson>".to_owned())?;
    Ok(CliCommand::Scan { request, output })
}
fn parse_repair(arguments: &[String]) -> Result<CliCommand, String> {
    let mut request = None;
    let mut action = None;
    let mut output = None;
    let mut allow_advanced = false;
    let mut index = 0;
    while index < arguments.len() {
        match arguments[index].as_str() {
            "--request" => {
                if request.is_some() {
                    return Err("repair accepts --request or --request-inline only once".to_owned());
                }
                request = Some(RequestSource::File(PathBuf::from(next_value(
                    arguments,
                    &mut index,
                    "--request",
                )?)));
            }
            "--request-inline" => {
                if request.is_some() {
                    return Err("repair accepts --request or --request-inline only once".to_owned());
                }
                request = Some(RequestSource::InlineBase64(next_value(
                    arguments,
                    &mut index,
                    "--request-inline",
                )?));
            }
            "--action" => {
                if action.is_some() {
                    return Err("repair accepts --action only once".to_owned());
                }
                action = Some(next_value(arguments, &mut index, "--action")?);
            }
            "--output" => {
                if output.is_some() {
                    return Err("repair accepts --output only once".to_owned());
                }
                output = Some(PathBuf::from(next_value(
                    arguments, &mut index, "--output",
                )?));
            }
            "--allow-advanced" => {
                if allow_advanced {
                    return Err("repair accepts --allow-advanced only once".to_owned());
                }
                allow_advanced = true;
            }
            "--help" | "-h" => return Ok(CliCommand::Help),
            _ => return Err(format!("unknown repair option '{}'", arguments[index])),
        }
        index += 1;
    }
    let output = output.ok_or_else(|| "repair requires --output <ndjson>".to_owned())?;
    Ok(CliCommand::Repair {
        request,
        action,
        output,
        allow_advanced,
    })
}

fn parse_service_mode(mode: &str, arguments: &[String]) -> Result<CliCommand, String> {
    let mut request = None;
    let mut output = None;
    let mut index = 0;
    while index < arguments.len() {
        match arguments[index].as_str() {
            "--request" => {
                if request.is_some() {
                    return Err(
                        "this mode accepts --request or --request-inline only once".to_owned()
                    );
                }
                request = Some(RequestSource::File(PathBuf::from(next_value(
                    arguments,
                    &mut index,
                    "--request",
                )?)));
            }
            "--request-inline" => {
                if request.is_some() {
                    return Err(
                        "this mode accepts --request or --request-inline only once".to_owned()
                    );
                }
                request = Some(RequestSource::InlineBase64(next_value(
                    arguments,
                    &mut index,
                    "--request-inline",
                )?));
            }
            "--output" => {
                if output.is_some() {
                    return Err("this mode accepts --output only once".to_owned());
                }
                output = Some(PathBuf::from(next_value(
                    arguments, &mut index, "--output",
                )?));
            }
            "--help" | "-h" => return Ok(CliCommand::Help),
            _ => return Err(format!("unknown option '{}'", arguments[index])),
        }
        index += 1;
    }
    match mode {
        "service-run" => Ok(CliCommand::ServiceRun { request, output }),
        "install-service" => Ok(CliCommand::InstallService { request, output }),
        "uninstall-service" => Ok(CliCommand::UninstallService { request, output }),
        _ => Err(format!("unknown service command '{mode}'")),
    }
}

fn next_value(arguments: &[String], index: &mut usize, option: &str) -> Result<String, String> {
    *index += 1;
    arguments
        .get(*index)
        .cloned()
        .ok_or_else(|| format!("{option} requires a value"))
}

/// Process entry point shared by the binary and tests.
pub fn entrypoint() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match execute_cli(&arguments) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("win-doctor-helper: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Execute one parsed command line. The executable name must not be included.
pub fn execute_cli(arguments: &[String]) -> Result<(), String> {
    match CliCommand::parse(arguments.iter().cloned())? {
        CliCommand::Scan { request, output } => run_scan(request.as_ref(), &output),
        CliCommand::Repair {
            request,
            action,
            output,
            allow_advanced,
        } => run_repair(request.as_ref(), action.as_deref(), &output, allow_advanced),
        CliCommand::ServiceRun { request, output } => {
            let _ = request;
            run_service_operation(ServiceOperation::Run, output.as_deref())
        }
        CliCommand::InstallService { request, output } => {
            let _ = request;
            run_service_operation(ServiceOperation::Install, output.as_deref())
        }
        CliCommand::UninstallService { request, output } => {
            let _ = request;
            run_service_operation(ServiceOperation::Uninstall, output.as_deref())
        }
        CliCommand::Help => {
            print!("{USAGE}");
            Ok(())
        }
        CliCommand::Version => {
            println!("win-doctor-helper {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
    }
}

struct EventSink {
    file: Option<File>,
}

impl EventSink {
    fn new(output: Option<&Path>) -> Result<Self, String> {
        let file = match output {
            Some(path) => {
                if path.as_os_str().is_empty() {
                    return Err("output path must not be empty".to_owned());
                }
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent).map_err(|error| {
                            format!(
                                "failed to create output directory '{}': {error}",
                                parent.display()
                            )
                        })?;
                    }
                }
                Some(File::create(path).map_err(|error| {
                    format!("failed to create output file '{}': {error}", path.display())
                })?)
            }
            None => None,
        };
        Ok(Self { file })
    }

    fn emit(&mut self, event: &RunEvent) -> Result<(), String> {
        let line = serde_json::to_string(event)
            .map_err(|error| format!("failed to serialize run event: {error}"))?;
        if let Some(file) = &mut self.file {
            writeln!(file, "{line}")
                .map_err(|error| format!("failed to write NDJSON output: {error}"))?;
            file.flush()
                .map_err(|error| format!("failed to flush NDJSON output: {error}"))?;
        }
        let stdout = std::io::stdout();
        let mut handle = stdout.lock();
        writeln!(handle, "{line}")
            .map_err(|error| format!("failed to write NDJSON to stdout: {error}"))?;
        handle
            .flush()
            .map_err(|error| format!("failed to flush NDJSON stdout: {error}"))?;
        Ok(())
    }
}

fn default_scan_request() -> ScanRequest {
    ScanRequest {
        protocol_version: PROTOCOL_VERSION,
        correlation_id: String::new(),
        request_id: String::new(),
        scope: "full".to_owned(),
        // Without an explicit request file every optional collection switch
        // stays disabled, matching the fail-closed request contract.
        include_performance_sample: false,
        include_security_status: false,
        include_crash_evidence: false,
    }
}

fn default_repair_request() -> RepairRequest {
    RepairRequest {
        protocol_version: PROTOCOL_VERSION,
        correlation_id: String::new(),
        action_id: None,
        approved_action_ids: Vec::new(),
        allow_advanced: false,
        allow_without_restore_point: false,
    }
}

fn read_request<T: DeserializeOwned>(source: &RequestSource) -> Result<T, String> {
    let bytes = match source {
        RequestSource::File(path) => fs::read(path).map_err(|error| {
            format!("failed to read request file '{}': {error}", path.display())
        })?,
        RequestSource::InlineBase64(encoded) => crate::util::decode_base64(encoded)
            .map_err(|error| format!("invalid inline request payload: {error}"))?,
    };
    // Tolerate a UTF-8 BOM: Windows PowerShell 5.1 `Set-Content -Encoding utf8`
    // writes one, and a BOM is not valid JSON.
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&bytes);
    serde_json::from_slice(bytes).map_err(|error| format!("invalid request JSON: {error}"))
}

fn run_scan(request_source: Option<&RequestSource>, output_path: &Path) -> Result<(), String> {
    let request = match request_source {
        Some(source) => read_request(source)?,
        None => default_scan_request(),
    };
    request.validate()?;

    let mut sink = EventSink::new(Some(output_path))?;
    let report_id = new_id("scan");
    let correlation_id = if !request.correlation_id.is_empty() {
        request.correlation_id.clone()
    } else if !request.request_id.is_empty() {
        request.request_id.clone()
    } else {
        new_id("correlation")
    };
    let started_at = now_rfc3339();
    sink.emit(&RunEvent::new(
        EventKind::ScanStarted,
        correlation_id.as_str(),
        EventPayload::ScanStarted {
            report_id: report_id.clone(),
            started_at: started_at.clone(),
        },
    ))?;

    let mut limitations = Vec::new();
    let mut errors = Vec::new();
    let audit = match AuditLog::open_default() {
        Ok(audit) => Some(audit),
        Err(error) => {
            let message = format!("audit log is unavailable: {error}");
            limitations.push(message.clone());
            errors.push(message);
            None
        }
    };
    if let Some(audit_log) = &audit {
        let details = scan_audit_details(&request, 0, 0);
        if let Err(error) = audit_log.record(
            correlation_id.as_str(),
            "scan_started",
            None,
            remediation::is_elevated(),
            "started",
            None,
            "not_applicable",
            details,
        ) {
            let message = format!("failed to record scan audit start: {error}");
            limitations.push(message.clone());
            errors.push(message);
        }
    }

    let modules_to_collect = selected_modules(&request);
    let omitted: Vec<&str> = ModuleId::ALL
        .iter()
        .filter(|module| !modules_to_collect.contains(module))
        .map(|module| module_name(*module))
        .collect();
    if !omitted.is_empty() {
        limitations.push(format!(
            "Modules omitted by request scope/options: {}.",
            omitted.join(", ")
        ));
    }
    if !request.include_crash_evidence {
        limitations.push("Crash-dump evidence collection was disabled by the request.".to_owned());
    }

    let mut snapshots_by_index: Vec<Option<ModuleSnapshot>> = vec![None; modules_to_collect.len()];
    let total = modules_to_collect.len();
    let perf_pos = modules_to_collect
        .iter()
        .position(|module| *module == ModuleId::Performance);

    // Emit started events up front for concurrent collectors so the UI shows live parallel activity.
    let concurrent_indices: Vec<usize> = (0..total)
        .filter(|index| Some(*index) != perf_pos)
        .collect();
    for &index in &concurrent_indices {
        let module = modules_to_collect[index];
        sink.emit(&RunEvent::new(
            EventKind::ModuleStarted,
            correlation_id.as_str(),
            EventPayload::ModuleStarted {
                module,
                index: index + 1,
                total,
            },
        ))?;
        sink.emit(&RunEvent::new(
            EventKind::ModuleProgress,
            correlation_id.as_str(),
            EventPayload::ModuleProgress {
                module,
                completed: 1,
                total: 3,
                message: format!("Inspecting {} subsystem…", module_name(module)),
            },
        ))?;
    }

    if !concurrent_indices.is_empty() {
        let request_ref = &request;
        let (tx, rx) = std::sync::mpsc::channel::<(usize, ModuleId, ModuleSnapshot)>();
        std::thread::scope(|scope| {
            for &index in &concurrent_indices {
                let module = modules_to_collect[index];
                let sender = tx.clone();
                scope.spawn(move || {
                    let snapshot = collect_module(module, request_ref);
                    let _ = sender.send((index, module, snapshot));
                });
            }
            drop(tx);
            for (index, module, snapshot) in rx {
                let _ = sink.emit(&RunEvent::new(
                    EventKind::ModuleProgress,
                    correlation_id.as_str(),
                    EventPayload::ModuleProgress {
                        module,
                        completed: 1,
                        total: 1,
                        message: format!("{} collection finished", module_name(module)),
                    },
                ));
                let _ = sink.emit(&RunEvent::new(
                    EventKind::ModuleCompleted,
                    correlation_id.as_str(),
                    EventPayload::ModuleCompleted {
                        snapshot: snapshot.clone(),
                    },
                ));
                snapshots_by_index[index] = Some(snapshot);
            }
        });
    }

    // Performance sampling runs isolated after concurrent probes so parallel collector I/O does not skew counters.
    if let Some(index) = perf_pos {
        let module = ModuleId::Performance;
        sink.emit(&RunEvent::new(
            EventKind::ModuleStarted,
            correlation_id.as_str(),
            EventPayload::ModuleStarted {
                module,
                index: index + 1,
                total,
            },
        ))?;
        let snapshot = collect_module(module, &request);
        sink.emit(&RunEvent::new(
            EventKind::ModuleProgress,
            correlation_id.as_str(),
            EventPayload::ModuleProgress {
                module,
                completed: 1,
                total: 1,
                message: format!("{} collection finished", module_name(module)),
            },
        ))?;
        sink.emit(&RunEvent::new(
            EventKind::ModuleCompleted,
            correlation_id.as_str(),
            EventPayload::ModuleCompleted {
                snapshot: snapshot.clone(),
            },
        ))?;
        snapshots_by_index[index] = Some(snapshot);
    }

    let mut modules = Vec::with_capacity(total);
    for (index, item) in snapshots_by_index.into_iter().enumerate() {
        let module = modules_to_collect[index];
        let snapshot = item.unwrap_or_else(|| {
            ModuleSnapshot::empty(module, CollectionStatus::Failed, "collector did not report")
        });
        match snapshot.status {
            CollectionStatus::Complete => {}
            CollectionStatus::Partial => {
                limitations.push(format!(
                    "{} collection was partial: {}",
                    module_name(module),
                    snapshot.notes.join("; ")
                ));
            }
            CollectionStatus::Failed => {
                errors.push(format!(
                    "{} collection failed: {}",
                    module_name(module),
                    snapshot.notes.join("; ")
                ));
            }
        }
        modules.push(snapshot);
    }

    let findings = findings::correlate(&modules);
    for finding in &findings {
        sink.emit(&RunEvent::new(
            EventKind::FindingDiscovered,
            correlation_id.as_str(),
            EventPayload::FindingDiscovered {
                finding: finding.clone(),
            },
        ))?;
    }
    let action_context = ActionContext::from_snapshots(&modules);
    let actions = remediation::action_catalog(&action_context, &findings);
    let evidence_count = modules
        .iter()
        .map(|module| module.evidence.len())
        .sum::<usize>();
    let summary = ScanSummary {
        evidence_count,
        finding_count: findings.len(),
        severity_counts: findings::severity_counts(&findings),
    };
    let mut result = ScanResult {
        protocol_version: PROTOCOL_VERSION,
        report_id,
        correlation_id: correlation_id.clone(),
        started_at,
        completed_at: now_rfc3339(),
        summary,
        modules,
        findings,
        actions,
        limitations: limitations.clone(),
        errors: errors.clone(),
    };

    if let Some(audit_log) = &audit {
        let details =
            scan_audit_details(&request, result.summary.finding_count, result.modules.len());
        if let Err(error) = audit_log.record(
            correlation_id.as_str(),
            "scan_completed",
            None,
            remediation::is_elevated(),
            "completed",
            None,
            "not_applicable",
            details,
        ) {
            let message = format!("failed to record scan audit completion: {error}");
            result.limitations.push(message.clone());
            result.errors.push(message);
        }
    }

    sink.emit(&RunEvent::new(
        EventKind::ScanCompleted,
        correlation_id.as_str(),
        EventPayload::ScanCompleted { result },
    ))?;
    Ok(())
}

fn scan_audit_details(
    request: &ScanRequest,
    finding_count: usize,
    module_count: usize,
) -> BTreeMap<String, String> {
    let mut details = BTreeMap::new();
    details.insert("scope".to_owned(), request.scope.clone());
    details.insert("finding_count".to_owned(), finding_count.to_string());
    details.insert("module_count".to_owned(), module_count.to_string());
    details
}

fn selected_modules(request: &ScanRequest) -> Vec<ModuleId> {
    let mut modules = match request.scope.to_ascii_lowercase().as_str() {
        "quick" => vec![
            ModuleId::System,
            ModuleId::Events,
            ModuleId::Storage,
            ModuleId::Services,
        ],
        "core" => vec![ModuleId::System, ModuleId::Storage, ModuleId::Services],
        _ => ModuleId::ALL.to_vec(),
    };
    if !request.include_security_status {
        modules.retain(|module| *module != ModuleId::Security);
    }
    if !request.include_performance_sample {
        modules.retain(|module| *module != ModuleId::Performance);
    }
    modules
}

fn collect_module(module: ModuleId, request: &ScanRequest) -> ModuleSnapshot {
    let result = catch_unwind(AssertUnwindSafe(|| match module {
        ModuleId::System => system::collect(),
        ModuleId::Events => events::collect(),
        ModuleId::Drivers => drivers::collect(),
        ModuleId::Devices => devices::collect(),
        ModuleId::Storage => storage::collect(),
        ModuleId::MemoryCrash => memory::collect(request.include_crash_evidence),
        ModuleId::Security => security::collect(request.include_security_status),
        ModuleId::Network => network::collect(),
        ModuleId::Services => services::collect(),
        ModuleId::Performance => performance::collect(request.include_performance_sample),
    }));
    match result {
        Ok(snapshot) => snapshot,
        Err(payload) => {
            let message = panic_message(payload.as_ref());
            ModuleSnapshot::empty(module, CollectionStatus::Failed, message)
        }
    }
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(message) = payload.downcast_ref::<&str>() {
        (*message).to_owned()
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else {
        "collector panicked".to_owned()
    }
}

fn module_name(module: ModuleId) -> &'static str {
    match module {
        ModuleId::System => "system",
        ModuleId::Events => "events",
        ModuleId::Drivers => "drivers",
        ModuleId::Devices => "devices",
        ModuleId::Storage => "storage",
        ModuleId::MemoryCrash => "memory_crash",
        ModuleId::Security => "security",
        ModuleId::Network => "network",
        ModuleId::Services => "services",
        ModuleId::Performance => "performance",
    }
}

fn run_repair(
    request_source: Option<&RequestSource>,
    cli_action: Option<&str>,
    output_path: &Path,
    allow_advanced: bool,
) -> Result<(), String> {
    let mut sink = EventSink::new(Some(output_path))?;
    let mut request = match request_source {
        Some(source) => read_request(source)?,
        None => default_repair_request(),
    };
    if let Some(action) = cli_action {
        request.approved_action_ids.push(action.to_owned());
    }
    if let Err(error) = request.validate() {
        emit_repair_error(&mut sink, "unknown-action", &error)?;
        return Err(error);
    }

    let correlation_id = if request.correlation_id.is_empty() {
        new_id("repair")
    } else {
        request.correlation_id.clone()
    };
    let mut requested_ids = request.approved_action_ids.clone();
    if let Some(action_id) = &request.action_id {
        requested_ids.push(action_id.clone());
    }

    // The CLI opt-in and the request flag are both explicit approvals; either
    // one is enough to unlock advanced actions.
    let effective_allow_advanced = allow_advanced || request.allow_advanced;

    // Reject unknown and advanced actions before doing candidate discovery.
    for action_id in &requested_ids {
        let action = match remediation::validate_action_id(action_id) {
            Ok(action) => action,
            Err(error) => {
                emit_repair_error(&mut sink, action_id, &error)?;
                return Err(error);
            }
        };
        let metadata = remediation::metadata_for(&action)
            .ok_or_else(|| format!("action '{}' has no remediation metadata", action.as_str()))?;
        if metadata.advanced && !effective_allow_advanced {
            let error = format!(
                "advanced action '{}' requires the explicit allow-advanced opt-in",
                action.as_str()
            );
            emit_repair_error(&mut sink, action.as_str(), &error)?;
            return Err(error);
        }
    }

    let context = ActionContext::discover();
    let actions = match remediation::validate_repair_actions(
        &requested_ids,
        &context,
        effective_allow_advanced,
    ) {
        Ok(actions) => actions,
        Err(error) => {
            emit_repair_error(&mut sink, "unknown-action", &error)?;
            return Err(error);
        }
    };

    let audit = match AuditLog::open_default() {
        Ok(audit) => Some(audit),
        Err(error) => {
            let message = format!("audit log is unavailable: {error}");
            sink.emit(&RunEvent::new(
                EventKind::Error,
                correlation_id.as_str(),
                EventPayload::Error {
                    code: "audit_unavailable".to_owned(),
                    message: message.clone(),
                },
            ))?;
            None
        }
    };
    let elevated = remediation::is_elevated();
    if !elevated {
        let error = "administrator elevation is required before any repair can run".to_owned();
        let action_id = actions
            .first()
            .map(|action| action.as_str().to_owned())
            .unwrap_or_else(|| "unknown-action".to_owned());
        emit_repair_failure(&mut sink, &action_id, &error)?;
        if let Some(audit_log) = &audit {
            let mut details = BTreeMap::new();
            details.insert(
                "approved_action_count".to_owned(),
                actions.len().to_string(),
            );
            let _ = audit_log.record(
                correlation_id.as_str(),
                "repair_denied",
                Some(&action_id),
                false,
                "denied",
                None,
                "not_applicable",
                details,
            );
        }
        return Err(error);
    }

    // A restore point is attempted before any state-changing repair. When
    // System Protection is unavailable the request must explicitly acknowledge
    // that rollback may be unavailable before the repair may proceed.
    let requires_checkpoint = actions.iter().any(|action| {
        remediation::metadata_for(action)
            .map(|metadata| metadata.requires_checkpoint)
            .unwrap_or(false)
    });
    if requires_checkpoint {
        let outcome = remediation::checkpoint::create_restore_point();
        sink.emit(&RunEvent::new(
            EventKind::Checkpoint,
            correlation_id.as_str(),
            EventPayload::Checkpoint {
                created: outcome.created,
                message: outcome.message.clone(),
            },
        ))?;
        if let Some(audit_log) = &audit {
            let mut details = BTreeMap::new();
            details.insert("checkpoint_created".to_owned(), outcome.created.to_string());
            details.insert("rollback_available".to_owned(), outcome.created.to_string());
            details.insert("message".to_owned(), outcome.message.clone());
            let _ = audit_log.record(
                correlation_id.as_str(),
                "repair_checkpoint",
                None,
                true,
                if outcome.created {
                    "completed"
                } else {
                    "completed_without_restore_point"
                },
                None,
                "not_applicable",
                details,
            );
        }
        if let Err(error) =
            remediation::checkpoint::gate(&outcome, request.allow_without_restore_point)
        {
            let blocked_action = actions
                .first()
                .map(|action| action.as_str().to_owned())
                .unwrap_or_else(|| "unknown-action".to_owned());
            emit_repair_error(&mut sink, &blocked_action, &error)?;
            return Err(error);
        }
    }

    let mut failed_actions = 0_usize;
    for action in &actions {
        if !execute_repair_action(
            &mut sink,
            audit.as_ref(),
            correlation_id.as_str(),
            action,
            &context,
            elevated,
        )? {
            failed_actions += 1;
        }
    }
    if failed_actions > 0 {
        return Err(format!(
            "{failed_actions} of {} approved repair action(s) failed",
            actions.len()
        ));
    }
    Ok(())
}

fn execute_repair_action(
    sink: &mut EventSink,
    audit: Option<&AuditLog>,
    correlation_id: &str,
    action: &ActionId,
    context: &ActionContext,
    elevated: bool,
) -> Result<bool, String> {
    sink.emit(&RunEvent::new(
        EventKind::RepairStarted,
        correlation_id,
        EventPayload::RepairStarted {
            action_id: action.as_str().to_owned(),
            elevated,
        },
    ))?;

    let mut progress_error = None;
    let execution = remediation::execute_action(action, context, |state, message| {
        if let Err(error) = sink.emit(&RunEvent::new(
            EventKind::ActionStateChanged,
            correlation_id,
            EventPayload::ActionStateChanged {
                action_id: action.as_str().to_owned(),
                state,
                message: message.to_owned(),
            },
        )) {
            progress_error = Some(error);
        }
    });
    if let Some(error) = progress_error {
        return Err(error);
    }

    let execution = match execution {
        Ok(execution) => execution,
        Err(error) => {
            emit_repair_failure(sink, action.as_str(), &error)?;
            if let Some(audit_log) = audit {
                let mut details = BTreeMap::new();
                details.insert("error".to_owned(), error.clone());
                let _ = audit_log.record(
                    correlation_id,
                    "repair_action",
                    Some(action.as_str()),
                    true,
                    "failed",
                    None,
                    "failed",
                    details,
                );
            }
            return Ok(false);
        }
    };

    let succeeded = matches!(
        execution.record.state,
        ActionState::Succeeded | ActionState::VerificationSucceeded
    );
    if succeeded {
        let result = RepairResult {
            protocol_version: PROTOCOL_VERSION,
            correlation_id: correlation_id.to_owned(),
            action_id: action.as_str().to_owned(),
            elevated,
            action: execution.record.clone(),
        };
        sink.emit(&RunEvent::new(
            EventKind::RepairCompleted,
            correlation_id,
            EventPayload::RepairCompleted { result },
        ))?;
    } else {
        emit_repair_failure(sink, action.as_str(), &execution.record.message)?;
    }

    if let Some(audit_log) = audit {
        let mut details = BTreeMap::new();
        details.insert("message".to_owned(), execution.record.message.clone());
        let _ = audit_log.record(
            correlation_id,
            "repair_action",
            Some(action.as_str()),
            elevated,
            if succeeded { "completed" } else { "failed" },
            execution.record.exit_code,
            verification_name(execution.record.verification),
            details,
        );
    }
    Ok(succeeded)
}

fn emit_repair_error(sink: &mut EventSink, action_id: &str, message: &str) -> Result<(), String> {
    sink.emit(&RunEvent::new(
        EventKind::Error,
        action_id,
        EventPayload::Error {
            code: "repair_rejected".to_owned(),
            message: message.to_owned(),
        },
    ))?;
    emit_repair_failure(sink, action_id, message)
}

fn emit_repair_failure(sink: &mut EventSink, action_id: &str, message: &str) -> Result<(), String> {
    sink.emit(&RunEvent::new(
        EventKind::RepairFailed,
        action_id,
        EventPayload::RepairFailed {
            action_id: action_id.to_owned(),
            state: ActionState::Failed,
            message: message.to_owned(),
        },
    ))
}

fn verification_name(verification: VerificationResult) -> &'static str {
    match verification {
        VerificationResult::NotApplicable => "not_applicable",
        VerificationResult::Passed => "passed",
        VerificationResult::Improved => "improved",
        VerificationResult::Unchanged => "unchanged",
        VerificationResult::Worsened => "worsened",
        VerificationResult::RequiresRestart => "requires_restart",
        VerificationResult::Failed => "failed",
    }
}

#[derive(Debug, Clone, Copy)]
enum ServiceOperation {
    Run,
    Install,
    Uninstall,
}

fn run_service_operation(operation: ServiceOperation, output: Option<&Path>) -> Result<(), String> {
    let mut sink = EventSink::new(output)?;
    let (starting_state, starting_message) = match operation {
        ServiceOperation::Run => ("starting", "Starting the read-only monitoring service."),
        ServiceOperation::Install => ("installing", "Installing the read-only monitoring service."),
        ServiceOperation::Uninstall => {
            ("uninstalling", "Removing the read-only monitoring service.")
        }
    };
    sink.emit(&RunEvent::new(
        EventKind::ServiceStatus,
        new_id("service"),
        EventPayload::ServiceStatus {
            state: starting_state.to_owned(),
            message: starting_message.to_owned(),
        },
    ))?;

    let result = match operation {
        ServiceOperation::Run => service::run_service(),
        ServiceOperation::Install => service::install_service(),
        ServiceOperation::Uninstall => service::uninstall_service(),
    };
    match result {
        Ok(()) => {
            let (state, message) = match operation {
                ServiceOperation::Run => ("stopped", "The read-only monitoring service stopped."),
                ServiceOperation::Install => (
                    "installed",
                    "The read-only monitoring service was installed and started.",
                ),
                ServiceOperation::Uninstall => (
                    "uninstalled",
                    "The read-only monitoring service was removed.",
                ),
            };
            sink.emit(&RunEvent::new(
                EventKind::ServiceStatus,
                new_id("service"),
                EventPayload::ServiceStatus {
                    state: state.to_owned(),
                    message: message.to_owned(),
                },
            ))?;
            Ok(())
        }
        Err(error) => {
            sink.emit(&RunEvent::new(
                EventKind::Error,
                new_id("service"),
                EventPayload::Error {
                    code: "service_operation_failed".to_owned(),
                    message: error.to_string(),
                },
            ))?;
            Err(error.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_files_with_a_utf8_bom_are_accepted() {
        let directory = std::env::temp_dir().join(format!("win-doctor-bom-{}", new_id("test")));
        std::fs::create_dir_all(&directory).expect("create temporary directory");
        let path = directory.join("request.json");
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend_from_slice(br#"{"protocol_version":1,"scope":"quick"}"#);
        std::fs::write(&path, &bytes).expect("write request file");

        let request: ScanRequest =
            read_request(&RequestSource::File(path.clone())).expect("parse request file");
        assert_eq!(request.protocol_version, PROTOCOL_VERSION);
        assert_eq!(request.scope, "quick");
        let inline: ScanRequest = read_request(&RequestSource::InlineBase64(
            "eyJzY29wZSI6InF1aWNrIn0=".to_owned(),
        ))
        .expect("parse inline request");
        assert_eq!(inline.scope, "quick");

        let _ = std::fs::remove_dir_all(&directory);
    }
}
