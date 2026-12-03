//! Tamper-evident local audit log for scans and user-approved actions.
//!
//! Each JSONL record contains the SHA-256 hash of the previous record and of
//! its own canonical content. This detects accidental or casual modification;
//! it is not a substitute for an OS-protected or externally anchored log.

use crate::protocol::{now_rfc3339, PROTOCOL_VERSION};
use crate::util::{app_error, program_data_dir, AppResult};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRecord {
    pub protocol_version: u16,
    pub sequence: u64,
    pub timestamp: String,
    pub actor: String,
    pub correlation_id: String,
    pub operation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_id: Option<String>,
    pub elevated: bool,
    pub outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub verification: String,
    pub details: BTreeMap<String, String>,
    pub previous_hash: String,
    pub record_hash: String,
}

#[derive(Debug, Clone)]
pub struct AuditLog {
    path: PathBuf,
    lock: Arc<Mutex<()>>,
}
impl AuditLog {
    pub fn open_default() -> AppResult<Self> {
        let path = default_audit_path()?;
        Self::open(path)
    }

    pub fn open(path: PathBuf) -> AppResult<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|error| app_error(format!("failed to create audit directory: {error}")))?;
        }
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|error| app_error(format!("failed to open audit log: {error}")))?;
        Ok(Self {
            path,
            lock: Arc::new(Mutex::new(())),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Record a fixed audit-schema event. Keeping every schema field explicit
    /// makes omissions visible at each call site.
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        correlation_id: &str,
        operation: &str,
        action_id: Option<&str>,
        elevated: bool,
        outcome: &str,
        exit_code: Option<i32>,
        verification: &str,
        details: BTreeMap<String, String>,
    ) -> AppResult<AuditRecord> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| app_error("audit log lock was poisoned"))?;
        let (sequence, previous_hash) = self.tail_state()?;
        let mut record = AuditRecord {
            protocol_version: PROTOCOL_VERSION,
            sequence,
            timestamp: now_rfc3339(),
            actor: current_actor(),
            correlation_id: correlation_id.to_owned(),
            operation: operation.to_owned(),
            action_id: action_id.map(str::to_owned),
            elevated,
            outcome: outcome.to_owned(),
            exit_code,
            verification: verification.to_owned(),
            details,
            previous_hash,
            record_hash: String::new(),
        };
        record.record_hash = hash_record(&record)?;
        let serialized = serde_json::to_string(&record)
            .map_err(|error| app_error(format!("failed to serialize audit record: {error}")))?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|error| app_error(format!("failed to open audit log: {error}")))?;
        writeln!(file, "{serialized}")
            .map_err(|error| app_error(format!("failed to append audit record: {error}")))?;
        file.sync_data()
            .map_err(|error| app_error(format!("failed to flush audit record: {error}")))?;
        Ok(record)
    }

    fn tail_state(&self) -> AppResult<(u64, String)> {
        let file = File::open(&self.path)
            .map_err(|error| app_error(format!("failed to read audit log: {error}")))?;
        let reader = BufReader::new(file);
        let mut sequence = 0_u64;
        let mut previous_hash = String::new();
        for line in reader.lines() {
            let line =
                line.map_err(|error| app_error(format!("failed to read audit log: {error}")))?;
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(record) = serde_json::from_str::<AuditRecord>(&line) {
                sequence = sequence.max(record.sequence.saturating_add(1));
                previous_hash = record.record_hash;
            }
        }
        Ok((sequence, previous_hash))
    }
}

pub fn default_audit_path() -> AppResult<PathBuf> {
    let preferred = program_data_dir().join("WinDoctor").join("audit.ndjson");
    // `C:\ProgramData` is not an absolute path when this crate is built on a
    // non-Windows host. Do not create such a directory in the current folder.
    if preferred.is_absolute() {
        if let Some(parent) = preferred.parent() {
            if fs::create_dir_all(parent).is_ok() {
                let probe = parent.join(".audit-write-test");
                if File::create(&probe).is_ok() {
                    let _ = fs::remove_file(&probe);
                    return Ok(preferred);
                }
            }
        }
    }
    let local = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .unwrap_or_else(std::env::temp_dir);
    Ok(local.join("WinDoctor").join("audit.ndjson"))
}

pub fn current_actor() -> String {
    std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "unknown".to_owned())
}

fn hash_record(record: &AuditRecord) -> AppResult<String> {
    let mut content = record.clone();
    content.record_hash.clear();
    let bytes = serde_json::to_vec(&content)
        .map_err(|error| app_error(format!("failed to hash audit record: {error}")))?;
    let digest = Sha256::digest(bytes);
    Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Verify the sequence and hash chain of an audit log.
pub fn verify_chain(path: &Path) -> AppResult<bool> {
    let file = File::open(path)
        .map_err(|error| app_error(format!("failed to open audit log: {error}")))?;
    let reader = BufReader::new(file);
    let mut expected_previous = String::new();
    let mut expected_sequence = 0_u64;
    for line in reader.lines() {
        let line = line.map_err(|error| app_error(format!("failed to read audit log: {error}")))?;
        if line.trim().is_empty() {
            continue;
        }
        let record: AuditRecord = serde_json::from_str(&line)
            .map_err(|error| app_error(format!("invalid audit record: {error}")))?;
        if record.sequence != expected_sequence || record.previous_hash != expected_previous {
            return Ok(false);
        }
        let actual = hash_record(&record)?;
        if actual != record.record_hash {
            return Ok(false);
        }
        expected_previous = record.record_hash;
        expected_sequence = expected_sequence.saturating_add(1);
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn audit_chain_detects_tampering() {
        let directory = std::env::temp_dir().join(format!(
            "win-doctor-audit-test-{}",
            crate::protocol::new_id("case")
        ));
        std::fs::create_dir_all(&directory).expect("test directory");
        let path = directory.join("audit.ndjson");
        let log = AuditLog::open(path.clone()).expect("audit log");
        log.record(
            "corr-1",
            "scan_started",
            None,
            false,
            "started",
            None,
            "not_applicable",
            BTreeMap::new(),
        )
        .expect("record");
        assert!(verify_chain(&path).expect("verify"));
        let mut content = std::fs::read_to_string(&path).expect("read");
        content = content.replace("scan_started", "scan_finished");
        std::fs::write(&path, content).expect("write");
        assert!(!verify_chain(&path).expect("verify"));
        let _ = std::fs::remove_dir_all(directory);
    }
}
