//! Platform facts shared by the collectors, the remediation catalog, and the UI.
//!
//! The native worker runs on Windows and on Linux from one source tree. Every
//! platform difference is selected at compile time so that a build can never
//! mix Windows and Linux behaviour.

use std::path::PathBuf;

/// Human-readable operating-system label used in findings and reports.
pub fn os_label() -> &'static str {
    #[cfg(windows)]
    {
        "Windows"
    }
    #[cfg(target_os = "linux")]
    {
        "Linux"
    }
}

/// True when the process already runs with administrative (Windows) or root
/// (Linux) privileges. An elevated repair must never be attempted otherwise.
pub fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        elevated_windows()
    }
    #[cfg(target_os = "linux")]
    {
        elevated_linux()
    }
}

#[cfg(windows)]
fn elevated_windows() -> bool {
    use std::{ffi::c_void, ptr::null_mut};
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE},
        Security::{GetTokenInformation, TokenElevation, TOKEN_QUERY},
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = [0_u8; 4];
        let mut returned = 0_u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            elevation.as_mut_ptr().cast::<c_void>(),
            elevation.len() as u32,
            &mut returned,
        );
        CloseHandle(token);
        ok != 0 && u32::from_le_bytes(elevation) != 0
    }
}

/// Read the effective user id from `/proc/self/status`. No libc dependency and
/// no reliance on an inherited environment variable.
#[cfg(target_os = "linux")]
fn elevated_linux() -> bool {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return false;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let fields: Vec<&str> = rest.split_whitespace().collect();
            if let Some(effective) = fields.get(1) {
                return *effective == "0";
            }
            return false;
        }
    }
    false
}

/// System-wide data directory for the read-only audit trail and service state.
pub fn system_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        crate::util::program_data_dir().join("WinDoctor")
    }
    #[cfg(target_os = "linux")]
    {
        PathBuf::from("/var/lib/win-doctor")
    }
}

/// Per-user data directory used for settings and report exports when the
/// platform provides no environment-provided location.
pub fn user_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        crate::util::program_data_dir().join("WinDoctor")
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(state) = std::env::var("XDG_DATA_HOME") {
            if !state.is_empty() {
                return PathBuf::from(state).join("win-doctor");
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            if !home.is_empty() {
                return PathBuf::from(home)
                    .join(".local")
                    .join("share")
                    .join("win-doctor");
            }
        }
        PathBuf::from("/var/lib/win-doctor")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_platform_label_matches_the_build_target() {
        #[cfg(windows)]
        assert_eq!(os_label(), "Windows");
        #[cfg(target_os = "linux")]
        assert_eq!(os_label(), "Linux");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn elevation_is_derived_from_the_effective_user_id() {
        let status = std::fs::read_to_string("/proc/self/status").expect("proc status");
        let expected = status
            .lines()
            .find_map(|line| line.strip_prefix("Uid:"))
            .and_then(|rest| rest.split_whitespace().nth(1).map(str::to_owned))
            .map(|uid| uid == "0")
            .unwrap_or(false);
        assert_eq!(is_elevated(), expected);
    }
}
