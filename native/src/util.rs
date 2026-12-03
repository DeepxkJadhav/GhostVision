//! Small shared helpers. All PowerShell scripts in this crate are compile-time
//! constants and are passed as one argument to a direct process invocation.

use serde::de::DeserializeOwned;
use serde_json::Value;
use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
    process::Command,
};

pub type AppResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub fn app_error(message: impl Into<String>) -> Box<dyn std::error::Error + Send + Sync> {
    message.into().into()
}

/// Resolve the Windows directory from the operating system rather than from
/// the inherited `SystemRoot` environment variable. The elevated helper must
/// never trust a value that a user-controlled parent process can rewrite.
pub fn windows_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(directory) = windows_api_directory(WindowsDirectoryKind::Windows) {
            return directory;
        }
    }
    PathBuf::from(r"C:\Windows")
}

/// Resolve the 64-bit system directory from the operating system.
pub fn system32_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(directory) = windows_api_directory(WindowsDirectoryKind::System) {
            return directory;
        }
    }
    windows_dir().join("System32")
}

pub fn powershell_home() -> PathBuf {
    system32_dir().join("WindowsPowerShell").join("v1.0")
}

pub fn powershell_path() -> PathBuf {
    powershell_home().join("powershell.exe")
}

/// Resolve the Program Files folder through the shell known-folder API so a
/// rewritten `ProgramFiles` environment variable cannot redirect the
/// elevated helper to a user-controlled executable.
pub fn program_files_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(directory) = known_folder_path(KnownFolder::ProgramFiles) {
            return directory;
        }
    }
    PathBuf::from(r"C:\Program Files")
}

/// Resolve the ProgramData folder through the shell known-folder API.
pub fn program_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(directory) = known_folder_path(KnownFolder::ProgramData) {
            return directory;
        }
    }
    PathBuf::from(r"C:\ProgramData")
}

/// Build a PowerShell command that cannot be redirected by the inherited
/// environment. The script text is a compile-time constant and the module
/// search path is pinned to the trusted system module directories.
pub fn fixed_powershell_command(script: &str) -> Command {
    let mut command = Command::new(powershell_path());
    command
        .arg("-NoLogo")
        .arg("-NoProfile")
        .arg("-NonInteractive")
        .arg("-ExecutionPolicy")
        .arg("Bypass")
        .arg("-Command")
        .arg(script);
    apply_trusted_environment(&mut command);
    command
}

/// Result of a direct process invocation. Commands never pass through a
/// shell, and the exit code is retained for evidence-based classification.
#[derive(Debug, Clone)]
pub struct CommandOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CommandOutput {
    pub fn succeeded(&self) -> bool {
        self.exit_code == 0
    }
}

/// Run a fixed executable with fixed arguments. This helper never consults
/// the inherited `PATH` and never invokes a command shell. A non-zero exit
/// status is returned as an error.
pub fn command_output(program: &Path, args: &[&str]) -> AppResult<CommandOutput> {
    let output = command_output_allow_failure(program, args)?;
    if !output.succeeded() {
        return Err(app_error(format!(
            "command {} exited with {}: {}",
            program.display(),
            output.exit_code,
            output.stderr.trim()
        )));
    }
    Ok(output)
}

/// Run a fixed executable and retain a non-zero exit code as evidence rather
/// than treating it as a collection error.
pub fn command_output_allow_failure(program: &Path, args: &[&str]) -> AppResult<CommandOutput> {
    let mut command = Command::new(program);
    command.args(args);
    apply_trusted_environment(&mut command);
    let output = command
        .output()
        .map_err(|error| app_error(format!("failed to run {}: {error}", program.display())))?;
    Ok(CommandOutput {
        exit_code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
}

/// Resolve a Linux executable from fixed, administrator-owned system roots.
/// The inherited `PATH` is never consulted and the result is canonicalized
/// before it can be executed.
#[cfg(target_os = "linux")]
pub fn linux_program(name: &str) -> AppResult<PathBuf> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(app_error("Linux executable name is invalid"));
    }
    for root in ["/usr/bin", "/usr/sbin", "/bin", "/sbin"] {
        let candidate = Path::new(root).join(name);
        if !candidate.is_file() {
            continue;
        }
        let canonical = candidate.canonicalize().map_err(|error| {
            app_error(format!(
                "failed to resolve {}: {error}",
                candidate.display()
            ))
        })?;
        let canonical_text = canonical.to_string_lossy();
        if canonical_text.starts_with("/usr/bin/")
            || canonical_text.starts_with("/usr/sbin/")
            || canonical_text == "/usr/bin"
            || canonical_text == "/usr/sbin"
        {
            return Ok(canonical);
        }
    }
    Err(app_error(format!(
        "required Linux executable '{name}' is not available in the fixed system paths"
    )))
}

/// Read a Linux diagnostic file without invoking a helper process.
#[cfg(target_os = "linux")]
pub fn linux_read_file(path: &Path) -> AppResult<String> {
    std::fs::read_to_string(path)
        .map_err(|error| app_error(format!("failed to read {}: {error}", path.display())))
}

/// Remove inherited environment state that could redirect a "fixed" system
/// executable or shadow a built-in PowerShell cmdlet, then pin the trusted
/// search paths. Every spawned remediation command goes through this helper.
pub fn apply_trusted_environment(command: &mut Command) {
    #[cfg(windows)]
    {
        let windows = windows_dir();
        let system32 = system32_dir();
        let program_files = program_files_dir();
        let program_data = program_data_dir();
        let module_path = [
            powershell_home().join("Modules"),
            program_files.join("WindowsPowerShell").join("Modules"),
            program_files.join("PowerShell").join("Modules"),
        ]
        .iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<String>>()
        .join(";");

        command.env_remove("PSModulePath");
        command.env("PSModulePath", module_path);
        command.env_remove("PSExecutionPolicyPreference");
        command.env_remove("PATH");
        command.env(
            "PATH",
            format!("{};{}", system32.display(), windows.display()),
        );
        command.env("SystemRoot", windows.as_os_str());
        command.env("windir", windows.as_os_str());
        command.env("ProgramFiles", program_files.as_os_str());
        command.env("ProgramData", program_data.as_os_str());
    }
    #[cfg(target_os = "linux")]
    {
        // Loader, shell-startup, and interpreter injection variables are not
        // inherited by elevated or diagnostic child processes.
        for variable in [
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "BASH_ENV",
            "ENV",
            "IFS",
            "PATH",
            "PYTHONPATH",
            "PERL5LIB",
            "RUBYLIB",
            "GCONV_PATH",
            "HOSTALIASES",
            "LOCALDOMAIN",
            "RES_OPTIONS",
            "RESOLV_HOST_CONF",
        ] {
            command.env_remove(variable);
        }
        command.env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = command;
    }
}

#[cfg(windows)]
enum WindowsDirectoryKind {
    Windows,
    System,
}

#[cfg(windows)]
fn windows_api_directory(kind: WindowsDirectoryKind) -> Option<PathBuf> {
    use windows_sys::Win32::System::SystemInformation::{
        GetSystemDirectoryW, GetWindowsDirectoryW,
    };
    let mut buffer = [0_u16; 260];
    let length = unsafe {
        match kind {
            WindowsDirectoryKind::Windows => {
                GetWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32)
            }
            WindowsDirectoryKind::System => {
                GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32)
            }
        }
    };
    if length == 0 || length as usize >= buffer.len() {
        return None;
    }
    let text = String::from_utf16_lossy(&buffer[..length as usize]);
    let text = text.trim_end_matches('\0').trim();
    if text.is_empty() {
        return None;
    }
    Some(PathBuf::from(text))
}

#[cfg(windows)]
enum KnownFolder {
    ProgramFiles,
    ProgramData,
}

#[cfg(windows)]
fn known_folder_path(folder: KnownFolder) -> Option<PathBuf> {
    use windows_sys::Win32::{
        System::Com::CoTaskMemFree,
        UI::Shell::{FOLDERID_ProgramData, FOLDERID_ProgramFiles, SHGetKnownFolderPath},
    };
    let folder_id = match folder {
        KnownFolder::ProgramFiles => &FOLDERID_ProgramFiles,
        KnownFolder::ProgramData => &FOLDERID_ProgramData,
    };
    let mut pointer: *mut u16 = std::ptr::null_mut();
    let result = unsafe {
        SHGetKnownFolderPath(
            folder_id,
            0,
            std::ptr::null_mut(),
            &mut pointer as *mut *mut u16,
        )
    };
    if result != 0 || pointer.is_null() {
        return None;
    }
    let mut length = 0_usize;
    while unsafe { *pointer.add(length) } != 0 {
        length += 1;
    }
    let text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(pointer, length) });
    unsafe {
        CoTaskMemFree(pointer.cast());
    }
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    Some(PathBuf::from(text))
}

pub fn powershell_json<T: DeserializeOwned>(script: &str) -> AppResult<T> {
    let output = fixed_powershell_command(script)
        .output()
        .map_err(|e| app_error(format!("failed to run fixed PowerShell collector: {e}")))?;
    if !output.status.success() {
        return Err(app_error(format!(
            "PowerShell collector failed with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let trimmed = String::from_utf8_lossy(&output.stdout);
    let payload = if trimmed.trim().is_empty() {
        b"null"
    } else {
        output.stdout.as_slice()
    };
    serde_json::from_slice(payload)
        .map_err(|e| app_error(format!("invalid JSON from PowerShell collector: {e}")))
}

pub fn powershell_value(script: &str) -> AppResult<Value> {
    powershell_json(script)
}

pub fn powershell_text(script: &str) -> AppResult<String> {
    let output = fixed_powershell_command(script)
        .output()
        .map_err(|e| app_error(format!("failed to run fixed PowerShell collector: {e}")))?;
    if !output.status.success() {
        return Err(app_error(format!(
            "PowerShell collector failed with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

pub fn value_string(value: &Value, key: &str) -> String {
    value
        .get(key)
        .map(|v| match v {
            Value::String(s) => s.clone(),
            Value::Null => String::new(),
            other => other.to_string(),
        })
        .unwrap_or_default()
}

pub fn value_u64(value: &Value, key: &str) -> Option<u64> {
    value.get(key).and_then(|v| match v {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.parse().ok(),
        _ => None,
    })
}

pub fn json_array(value: Value) -> Vec<Value> {
    match value {
        Value::Array(items) => items,
        Value::Null => Vec::new(),
        other => vec![other],
    }
}

pub fn os_string(value: &OsStr) -> String {
    value.to_string_lossy().into_owned()
}

pub fn executable_name(path: &Path) -> String {
    path.file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}

/// Decode strict standard base64 (with padding) into bytes.
///
/// The elevated helper receives an approved request payload inline on its
/// fixed command line instead of reading it from a user-writable file, so a
/// same-user process cannot swap the request while the UAC prompt is open.
pub fn decode_base64(value: &str) -> Result<Vec<u8>, String> {
    const INVALID: &str = "request payload is not valid base64";
    if value.is_empty() || !value.len().is_multiple_of(4) {
        return Err(INVALID.to_owned());
    }
    let bytes = value.as_bytes();
    let mut padding = 0_usize;
    while padding < 2 && bytes[bytes.len() - 1 - padding] == b'=' {
        padding += 1;
    }
    let data = &bytes[..bytes.len() - padding];
    if data.contains(&b'=') {
        return Err(INVALID.to_owned());
    }
    let mut output = Vec::with_capacity(data.len() / 4 * 3 + 3);
    let mut buffer = 0_u32;
    let mut bits = 0_u32;
    for byte in data {
        let digit = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(INVALID.to_owned()),
        };
        buffer = (buffer << 6) | u32::from(digit);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push(((buffer >> bits) & 0xFF) as u8);
        }
    }
    if bits > 0 && buffer & ((1 << bits) - 1) != 0 {
        return Err(INVALID.to_owned());
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trips_known_payloads() {
        assert_eq!(
            decode_base64("eyJmb28iOiJiYXIifQ==").expect("decode"),
            br#"{"foo":"bar"}"#.to_vec()
        );
        assert_eq!(
            decode_base64("eyJhIjoxfQ==").expect("decode"),
            br#"{"a":1}"#.to_vec()
        );
    }

    #[test]
    fn base64_rejects_invalid_payloads() {
        assert!(decode_base64("").is_err());
        assert!(decode_base64("abc").is_err());
        assert!(decode_base64("****").is_err());
        assert!(decode_base64("eyJmb28iOiJiYXIifQ=").is_err());
    }
}
