//! Read-only Windows monitoring service and restricted local named-pipe API.
//!
//! The service never exposes a repair operation. Its pipe accepts only `ping`
//! and `snapshot` requests and always returns read-only data.

use crate::{
    audit::AuditLog,
    protocol::{
        now_rfc3339, EventKind, EventPayload, PipeCommand, PipeRequest, PipeResponse, RunEvent,
        ServiceSnapshot, PROTOCOL_VERSION,
    },
    util::{app_error, program_data_dir, system32_dir, AppResult},
};
#[cfg(windows)]
use std::{collections::BTreeMap, process::Command, sync::mpsc, time::Duration};
use std::{
    fs,
    path::PathBuf,
    sync::{Arc, RwLock},
};

pub const SERVICE_NAME: &str = "WinDoctorHelper";
pub const SERVICE_DISPLAY_NAME: &str = "Windows System Doctor Read-only Monitor";
pub const PIPE_NAME: &str = r"\\.\pipe\WinDoctorHelper-v1";

#[cfg(not(windows))]
pub fn install_service() -> AppResult<()> {
    Err(app_error(
        "service installation is only supported on Windows",
    ))
}

#[cfg(not(windows))]
pub fn uninstall_service() -> AppResult<()> {
    Err(app_error("service removal is only supported on Windows"))
}

#[cfg(not(windows))]
pub fn run_service() -> AppResult<()> {
    Err(app_error("service mode is only supported on Windows"))
}

#[cfg(windows)]
pub fn install_service() -> AppResult<()> {
    if !crate::remediation::is_elevated() {
        return Err(app_error(
            "administrator elevation is required to install the service",
        ));
    }
    persist_client_sid()?;
    let executable = std::env::current_exe()
        .map_err(|error| app_error(format!("failed to locate helper executable: {error}")))?;
    // The service runs as LocalSystem, so its binary must not live in a
    // user-writable directory (a per-user install). The helper is copied into
    // Program Files, where only administrators can replace it.
    let service_binary = install_service_binary(&executable)?;
    let binary_path = format!("\"{}\" service-run", service_binary.display());
    let output = Command::new(system32_dir().join("sc.exe"))
        .arg("create")
        .arg(SERVICE_NAME)
        .arg("type=")
        .arg("own")
        .arg("start=")
        .arg("auto")
        .arg("binPath=")
        .arg(&binary_path)
        .arg("DisplayName=")
        .arg(SERVICE_DISPLAY_NAME)
        .arg("obj=")
        .arg("LocalSystem")
        .output()
        .map_err(|error| app_error(format!("failed to invoke sc.exe: {error}")))?;
    if !output.status.success() {
        // sc.exe writes failure details (including error 1073 when the service already exists) to stdout.
        let create_err = combined_sc_output(&output);
        if output.status.code() == Some(1073) || create_err.contains("already exists") {
            let reconfig = Command::new(system32_dir().join("sc.exe"))
                .arg("config")
                .arg(SERVICE_NAME)
                .arg("type=")
                .arg("own")
                .arg("start=")
                .arg("auto")
                .arg("binPath=")
                .arg(&binary_path)
                .arg("DisplayName=")
                .arg(SERVICE_DISPLAY_NAME)
                .arg("obj=")
                .arg("LocalSystem")
                .output()
                .map_err(|error| app_error(format!("failed to invoke sc.exe config: {error}")))?;
            if !reconfig.status.success() {
                return Err(app_error(format!(
                    "sc.exe config failed: {}",
                    combined_sc_output(&reconfig)
                )));
            }
        } else {
            return Err(app_error(format!("sc.exe create failed: {create_err}")));
        }
    }
    let start = Command::new(system32_dir().join("sc.exe"))
        .arg("start")
        .arg(SERVICE_NAME)
        .output()
        .map_err(|error| app_error(format!("failed to invoke sc.exe: {error}")))?;
    if !start.status.success() {
        let start_err = combined_sc_output(&start);
        if start.status.code() != Some(1056) && !start_err.contains("already running") {
            return Err(app_error(format!(
                "service was created but could not be started: {start_err}"
            )));
        }
    }
    Ok(())
}

#[cfg(windows)]
fn combined_sc_output(output: &std::process::Output) -> String {
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    match (stdout.is_empty(), stderr.is_empty()) {
        (false, false) => format!("{stdout}; {stderr}"),
        (false, true) => stdout,
        (true, false) => stderr,
        (true, true) => format!("exit code {:?}", output.status.code()),
    }
}

#[cfg(windows)]
pub fn uninstall_service() -> AppResult<()> {
    if !crate::remediation::is_elevated() {
        return Err(app_error(
            "administrator elevation is required to remove the service",
        ));
    }
    // Stopping can legitimately report that the service was not running; the
    // delete operation remains authoritative.
    let _ = Command::new(system32_dir().join("sc.exe"))
        .arg("stop")
        .arg(SERVICE_NAME)
        .output()
        .map_err(|error| app_error(format!("failed to invoke sc.exe: {error}")))?;
    let output = Command::new(system32_dir().join("sc.exe"))
        .arg("delete")
        .arg(SERVICE_NAME)
        .output()
        .map_err(|error| app_error(format!("failed to invoke sc.exe: {error}")))?;
    if !output.status.success() {
        let delete_err = combined_sc_output(&output);
        if output.status.code() != Some(1060) && !delete_err.contains("does not exist") {
            return Err(app_error(format!("sc.exe delete failed: {delete_err}")));
        }
    }
    let _ = fs::remove_file(client_sid_path());
    remove_service_binary();
    Ok(())
}

#[cfg(windows)]
fn service_binary_directory() -> PathBuf {
    crate::util::program_files_dir().join("Windows System Doctor")
}

/// Copy the helper into Program Files so the LocalSystem service never runs
/// an executable from a user-writable directory. The copy is verified before
/// the service is pointed at it.
#[cfg(windows)]
fn install_service_binary(source: &std::path::Path) -> AppResult<PathBuf> {
    let directory = service_binary_directory();
    fs::create_dir_all(&directory).map_err(|error| {
        app_error(format!(
            "failed to create the service program directory '{}': {error}",
            directory.display()
        ))
    })?;
    let target = directory.join("win-doctor-helper.exe");
    let source_bytes = fs::read(source)
        .map_err(|error| app_error(format!("failed to read the helper executable: {error}")))?;
    fs::write(&target, &source_bytes).map_err(|error| {
        app_error(format!(
            "failed to install the service program '{}': {error}",
            target.display()
        ))
    })?;
    let installed_bytes = fs::read(&target).map_err(|error| {
        app_error(format!(
            "failed to verify the service program '{}': {error}",
            target.display()
        ))
    })?;
    if installed_bytes != source_bytes {
        let _ = fs::remove_file(&target);
        return Err(app_error(
            "the installed service program did not match the helper executable",
        ));
    }
    Ok(target)
}

/// Remove the protected service program once the service is gone.
#[cfg(windows)]
fn remove_service_binary() {
    let directory = service_binary_directory();
    let _ = fs::remove_file(directory.join("win-doctor-helper.exe"));
    let _ = fs::remove_dir(directory);
}

#[cfg(windows)]
fn client_sid_path() -> PathBuf {
    program_data_dir()
        .join("WinDoctor")
        .join("service")
        .join("client-sid.txt")
}

#[cfg(windows)]
fn valid_sid(value: &str) -> bool {
    value.starts_with("S-1-")
        && value.len() <= 186
        && value
            .chars()
            .all(|character| character.is_ascii_digit() || character == '-')
}

#[cfg(windows)]
fn persist_client_sid() -> AppResult<()> {
    let sid = crate::util::powershell_text(
        "[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value",
    )
    .map_err(|error| {
        app_error(format!(
            "failed to capture the installing user SID: {error}"
        ))
    })?;
    if !valid_sid(&sid) {
        return Err(app_error("the installing user SID was invalid"));
    }
    let path = client_sid_path();
    let parent = path
        .parent()
        .ok_or_else(|| app_error("failed to resolve the service client SID directory"))?;
    fs::create_dir_all(parent).map_err(|error| {
        app_error(format!(
            "failed to create the service client SID directory: {error}"
        ))
    })?;
    fs::write(&path, sid)
        .map_err(|error| app_error(format!("failed to write the service client SID: {error}")))
}

#[cfg(windows)]
fn read_client_sid() -> Option<String> {
    let sid = fs::read_to_string(client_sid_path())
        .ok()?
        .trim()
        .to_owned();
    valid_sid(&sid).then_some(sid)
}

#[cfg(windows)]
pub fn run_service() -> AppResult<()> {
    use windows_service::service_dispatcher;
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        .map_err(|error| app_error(format!("failed to start service dispatcher: {error}")))
}

#[cfg(windows)]
windows_service::define_windows_service!(ffi_service_main, service_main);

#[cfg(windows)]
fn service_main(_arguments: Vec<std::ffi::OsString>) {
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};

    let (stop_handle, stop_event) = mpsc::channel::<ServiceControl>();
    let status_handle =
        match service_control_handler::register(SERVICE_NAME, move |control| match control {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = stop_handle.send(control);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }) {
            Ok(handle) => handle,
            Err(error) => {
                eprintln!("failed to register service control handler: {error}");
                return;
            }
        };

    if let Err(error) = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP,
        exit_code: ServiceExitCode::NO_ERROR,
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    }) {
        eprintln!("failed to set running service status: {error}");
        return;
    }

    let snapshot = Arc::new(RwLock::new(None::<ServiceSnapshot>));
    let pipe_snapshot = Arc::clone(&snapshot);
    std::thread::spawn(move || pipe_server(pipe_snapshot));

    let audit = AuditLog::open_default().ok();
    let mut first = true;
    loop {
        if !first {
            match stop_event.recv_timeout(Duration::from_secs(60)) {
                Ok(_) => {
                    let _ = status_handle.set_service_status(ServiceStatus {
                        service_type: ServiceType::OWN_PROCESS,
                        current_state: ServiceState::StopPending,
                        controls_accepted: ServiceControlAccept::empty(),
                        exit_code: ServiceExitCode::NO_ERROR,
                        checkpoint: 0,
                        wait_hint: Duration::default(),
                        process_id: None,
                    });
                    break;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        first = false;

        let captured = collect_snapshot();
        if let Ok(mut current) = snapshot.write() {
            *current = Some(captured.clone());
        }
        if let Err(error) = write_latest_snapshot(&captured) {
            eprintln!("failed to write service snapshot: {error}");
        }
        if let Some(audit) = &audit {
            let mut details = BTreeMap::new();
            details.insert(
                "finding_count".to_owned(),
                captured.findings.len().to_string(),
            );
            details.insert(
                "module_count".to_owned(),
                captured.modules.len().to_string(),
            );
            let _ = audit.record(
                &crate::protocol::new_id("service"),
                "service_snapshot",
                None,
                true,
                "completed",
                None,
                "not_applicable",
                details,
            );
        }
    }

    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::NO_ERROR,
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });
}

fn collect_snapshot() -> ServiceSnapshot {
    let modules = vec![
        crate::system::collect(),
        crate::events::collect(),
        crate::storage::collect(),
        crate::services::collect(),
    ];
    let findings = crate::findings::correlate(&modules);
    ServiceSnapshot {
        protocol_version: PROTOCOL_VERSION,
        captured_at: now_rfc3339(),
        modules,
        findings,
    }
}

fn snapshot_directory() -> PathBuf {
    program_data_dir().join("WinDoctor").join("snapshots")
}

fn write_latest_snapshot(snapshot: &ServiceSnapshot) -> AppResult<()> {
    let directory = snapshot_directory();
    fs::create_dir_all(&directory)
        .map_err(|error| app_error(format!("failed to create snapshot directory: {error}")))?;
    let target = directory.join("latest.json");
    let temporary = directory.join("latest.json.tmp");
    let bytes = serde_json::to_vec_pretty(snapshot)
        .map_err(|error| app_error(format!("failed to serialize service snapshot: {error}")))?;
    fs::write(&temporary, bytes)
        .map_err(|error| app_error(format!("failed to write service snapshot: {error}")))?;
    fs::rename(&temporary, &target)
        .map_err(|error| app_error(format!("failed to publish service snapshot: {error}")))?;
    Ok(())
}
#[cfg(windows)]
fn pipe_server(snapshot: Arc<RwLock<Option<ServiceSnapshot>>>) {
    use std::{mem::size_of, ptr::null_mut};
    use windows_sys::Win32::{
        Foundation::{CloseHandle, GetLastError, LocalFree, INVALID_HANDLE_VALUE},
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            },
            PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::{
            ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
        },
        System::Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
            PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
        },
    };

    // SYSTEM and Administrators have full control. The installing user can
    // issue only read-only protocol commands; no repair command exists.
    let sddl_text = match read_client_sid() {
        Some(sid) => format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{sid})"),
        None => "D:P(A;;GA;;;SY)(A;;GA;;;BA)".to_owned(),
    };
    let sddl: Vec<u16> = format!("{sddl_text}\0").encode_utf16().collect();
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    let descriptor_ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    } != 0;
    if !descriptor_ok {
        // The intended current-user and Administrators ACL is mandatory. If it
        // cannot be applied the pipe server must not start with default
        // permissions that would expose snapshots to other local users.
        eprintln!("failed to apply the named-pipe security descriptor");
        return;
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let pipe_name: Vec<u16> = PIPE_NAME.encode_utf16().chain(std::iter::once(0)).collect();

    loop {
        let handle = unsafe {
            CreateNamedPipeW(
                pipe_name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                PIPE_UNLIMITED_INSTANCES,
                64 * 1024,
                64 * 1024,
                0,
                &attributes as *const SECURITY_ATTRIBUTES,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            break;
        }

        let connected = unsafe { ConnectNamedPipe(handle, null_mut()) };
        if connected == 0 {
            let error = unsafe { GetLastError() };
            if error != 535 {
                unsafe {
                    CloseHandle(handle);
                }
                break;
            }
        }

        let mut buffer = [0_u8; 4096];
        let mut read = 0_u32;
        let read_ok = unsafe {
            ReadFile(
                handle,
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                &mut read,
                null_mut(),
            )
        } != 0;
        let response = if read_ok {
            handle_pipe_request(&buffer[..read as usize], &snapshot)
        } else {
            PipeResponse {
                protocol_version: PROTOCOL_VERSION,
                ok: false,
                message: "failed to read pipe request".to_owned(),
                snapshot: None,
            }
        };
        let bytes = serde_json::to_vec(&response).unwrap_or_else(|_| {
            br#"{"protocol_version":1,"ok":false,"message":"failed to encode response"}"#.to_vec()
        });
        let mut written = 0_u32;
        unsafe {
            WriteFile(
                handle,
                bytes.as_ptr(),
                bytes.len() as u32,
                &mut written,
                null_mut(),
            );
            DisconnectNamedPipe(handle);
            CloseHandle(handle);
        }
    }
    unsafe {
        LocalFree(descriptor.cast());
    }
}

#[cfg(windows)]
fn handle_pipe_request(
    bytes: &[u8],
    snapshot: &Arc<RwLock<Option<ServiceSnapshot>>>,
) -> PipeResponse {
    let request: PipeRequest = match serde_json::from_slice(bytes) {
        Ok(request) => request,
        Err(error) => {
            return PipeResponse {
                protocol_version: PROTOCOL_VERSION,
                ok: false,
                message: format!("invalid pipe request: {error}"),
                snapshot: None,
            }
        }
    };
    if request.protocol_version != PROTOCOL_VERSION {
        return PipeResponse {
            protocol_version: PROTOCOL_VERSION,
            ok: false,
            message: format!(
                "unsupported pipe protocol version {}",
                request.protocol_version
            ),
            snapshot: None,
        };
    }
    match request.command {
        PipeCommand::Ping => PipeResponse {
            protocol_version: PROTOCOL_VERSION,
            ok: true,
            message: "pong".to_owned(),
            snapshot: None,
        },
        PipeCommand::Snapshot => {
            let current = snapshot.read().ok().and_then(|value| value.clone());
            match current {
                Some(value) => PipeResponse {
                    protocol_version: PROTOCOL_VERSION,
                    ok: true,
                    message: "read-only service snapshot".to_owned(),
                    snapshot: Some(value),
                },
                None => PipeResponse {
                    protocol_version: PROTOCOL_VERSION,
                    ok: false,
                    message: "service snapshot is not ready".to_owned(),
                    snapshot: None,
                },
            }
        }
    }
}

#[cfg(not(windows))]
fn pipe_server(_snapshot: Arc<RwLock<Option<ServiceSnapshot>>>) {
    // Unsupported platform stub.
}

#[allow(dead_code)]
fn service_event(state: &str, message: &str) -> RunEvent {
    RunEvent::new(
        EventKind::ServiceStatus,
        crate::protocol::new_id("service"),
        EventPayload::ServiceStatus {
            state: state.to_owned(),
            message: message.to_owned(),
        },
    )
}
