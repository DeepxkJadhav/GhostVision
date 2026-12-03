//! Logical volume, free-space, and disk-controller evidence.

use crate::{
    protocol::{CollectionStatus, Confidence, Evidence, ModuleId, ModuleSnapshot},
    util::{powershell_value, value_string},
};
use serde_json::Value;

const VOLUME_QUERY: &str = "Get-CimInstance Win32_LogicalDisk -Filter \"DriveType=3\" | Select-Object DeviceID,VolumeName,FileSystem,Size,FreeSpace,VolumeDirty | ConvertTo-Json -Compress";
const PHYSICAL_DISK_QUERY: &str = "Get-PhysicalDisk -ErrorAction SilentlyContinue | Select-Object FriendlyName,MediaType,HealthStatus,OperationalStatus,Size | ConvertTo-Json -Compress";

pub fn collect() -> ModuleSnapshot {
    let mut snapshot = ModuleSnapshot {
        module: ModuleId::Storage,
        status: CollectionStatus::Complete,
        collected_at: crate::protocol::now_rfc3339(),
        evidence: Vec::new(),
        notes: Vec::new(),
    };

    match powershell_value(VOLUME_QUERY) {
        Ok(Value::Array(volumes)) => {
            for volume in volumes {
                add_volume(&mut snapshot, &volume);
            }
        }
        Ok(Value::Null) => snapshot
            .notes
            .push("No fixed logical volumes were returned.".to_owned()),
        Ok(value) => add_volume(&mut snapshot, &value),
        Err(error) => {
            snapshot.status = CollectionStatus::Partial;
            snapshot.notes.push(error.to_string());
        }
    }

    match powershell_value(PHYSICAL_DISK_QUERY) {
        Ok(Value::Array(disks)) => {
            for disk in disks {
                add_disk(&mut snapshot, &disk);
            }
        }
        Ok(Value::Null) => snapshot
            .notes
            .push("Physical-disk health is unavailable.".to_owned()),
        Ok(value) => add_disk(&mut snapshot, &value),
        Err(error) => {
            snapshot.status = CollectionStatus::Partial;
            snapshot.notes.push(error.to_string());
        }
    }
    snapshot
}

fn add_volume(snapshot: &mut ModuleSnapshot, volume: &Value) {
    let drive = value_string(volume, "DeviceID");
    let size = value_string(volume, "Size");
    let free = value_string(volume, "FreeSpace");
    let dirty = value_string(volume, "VolumeDirty");
    if drive.is_empty() {
        return;
    }
    let free_percent = match (size.parse::<u64>(), free.parse::<u64>()) {
        (Ok(size), Ok(free)) if size > 0 => (free as f64 * 100.0 / size as f64) as u64,
        _ => 0,
    };
    snapshot.evidence.push(
        Evidence::new(
            format!("storage-volume-{drive}"),
            ModuleId::Storage,
            format!("Volume {drive} space and state"),
            format!("Volume {drive} has {free} bytes free of {size} bytes ({free_percent}%). Dirty state: {dirty}."),
            Confidence::High,
        )
        .with_fact("drive", drive)
        .with_fact("size_bytes", size)
        .with_fact("free_bytes", free)
        .with_fact("free_percent", free_percent.to_string())
        .with_fact("dirty", dirty)
        .with_fact("file_system", value_string(volume, "FileSystem")),
    );
}

fn add_disk(snapshot: &mut ModuleSnapshot, disk: &Value) {
    let name = value_string(disk, "FriendlyName");
    if name.is_empty() {
        return;
    }
    let health = value_string(disk, "HealthStatus");
    let operational = value_string(disk, "OperationalStatus");
    snapshot.evidence.push(
        Evidence::new(
            format!("storage-physical-{}", crate::protocol::new_id("ref")),
            ModuleId::Storage,
            format!("Physical disk health: {name}"),
            format!("Storage reports health {health} and operational status {operational}."),
            Confidence::High,
        )
        .with_fact("disk_name", name)
        .with_fact("health_status", health)
        .with_fact("operational_status", operational)
        .with_fact("media_type", value_string(disk, "MediaType"))
        .with_fact("size_bytes", value_string(disk, "Size")),
    );
}
