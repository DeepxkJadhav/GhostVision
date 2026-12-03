//! Adapter, IP, DNS, proxy, and Winsock evidence.

use crate::{
    protocol::{CollectionStatus, Confidence, Evidence, ModuleId, ModuleSnapshot},
    util::{json_array, powershell_value, value_string},
};
use serde_json::Value;
use std::collections::HashSet;

const NETWORK_QUERY: &str = "$adapters=Get-NetAdapter -ErrorAction SilentlyContinue | Select-Object Name,InterfaceDescription,Status,LinkSpeed,MediaType,DriverDescription; $ip=Get-NetIPConfiguration -ErrorAction SilentlyContinue | Select-Object InterfaceAlias,IPv4Address,IPv6Address,DNSServer; $winsockOutput=(& netsh.exe winsock show catalog 2>&1 | Out-String).Trim(); $winsockExit=$LASTEXITCODE; [pscustomobject]@{Adapters=$adapters;IPConfiguration=$ip;WinHttpProxy=(netsh winhttp show proxy | Out-String).Trim();Winsock=$winsockOutput;WinsockReadable=($winsockExit -eq 0 -and $winsockOutput.Length -gt 0)} | ConvertTo-Json -Compress -Depth 5";

pub fn collect() -> ModuleSnapshot {
    let mut snapshot = ModuleSnapshot {
        module: ModuleId::Network,
        status: CollectionStatus::Complete,
        collected_at: crate::protocol::now_rfc3339(),
        evidence: Vec::new(),
        notes: Vec::new(),
    };
    let value = match powershell_value(NETWORK_QUERY) {
        Ok(value) => value,
        Err(error) => {
            snapshot.status = CollectionStatus::Partial;
            snapshot.notes.push(error.to_string());
            return snapshot;
        }
    };

    let mut connected_aliases = HashSet::new();
    if let Some(adapters) = value.get("Adapters") {
        for adapter in json_array(adapters.clone()) {
            let name = value_string(&adapter, "Name");
            let status = value_string(&adapter, "Status");
            let link_speed = value_string(&adapter, "LinkSpeed");
            if status.eq_ignore_ascii_case("up") && !name.is_empty() {
                connected_aliases.insert(name.to_ascii_lowercase());
            }
            snapshot.evidence.push(
                Evidence::new(
                    format!("network-adapter-{}", crate::protocol::new_id("ref")),
                    ModuleId::Network,
                    format!("Network adapter {name}"),
                    format!("Adapter {name} reports status {status} ({link_speed})."),
                    Confidence::High,
                )
                .with_fact("adapter_name", name)
                .with_fact("status", status)
                .with_fact("link_speed", value_string(&adapter, "LinkSpeed"))
                .with_fact("media_type", value_string(&adapter, "MediaType"))
                .with_fact(
                    "driver_description",
                    value_string(&adapter, "DriverDescription"),
                ),
            );
        }
    }

    let mut configured_aliases = HashSet::new();
    if let Some(configs) = value.get("IPConfiguration") {
        for config in json_array(configs.clone()) {
            let alias = value_string(&config, "InterfaceAlias");
            if alias.is_empty() {
                continue;
            }
            configured_aliases.insert(alias.to_ascii_lowercase());
            snapshot.evidence.push(
                Evidence::new(
                    format!("network-ip-{}", crate::protocol::new_id("ref")),
                    ModuleId::Network,
                    format!("IP configuration for {alias}"),
                    format!(
                        "Interface {alias} has IPv4={}, IPv6={}, DNS={}.",
                        value_string(&config, "IPv4Address"),
                        value_string(&config, "IPv6Address"),
                        value_string(&config, "DNSServer")
                    ),
                    Confidence::High,
                )
                .with_fact("interface_alias", alias.clone())
                .with_fact("ipv4", value_string(&config, "IPv4Address"))
                .with_fact("ipv6", value_string(&config, "IPv6Address"))
                .with_fact("dns_servers", value_string(&config, "DNSServer")),
            );

            if connected_aliases.contains(&alias.to_ascii_lowercase()) {
                let has_ip = has_configured_value(&config, "IPv4Address")
                    || has_configured_value(&config, "IPv6Address");
                let has_dns = has_configured_value(&config, "DNSServer");
                if !has_ip {
                    snapshot.evidence.push(network_issue_evidence(
                        &alias,
                        "missing_ip",
                        format!(
                            "Connected interface {alias} has no IPv4 or IPv6 address configuration."
                        ),
                    ));
                } else if !has_dns {
                    snapshot.evidence.push(network_issue_evidence(
                        &alias,
                        "missing_dns",
                        format!(
                            "Connected interface {alias} has IP configuration but no DNS servers."
                        ),
                    ));
                }
            }
        }
    }

    for alias in &connected_aliases {
        if configured_aliases.contains(alias) {
            continue;
        }
        snapshot.evidence.push(network_issue_evidence(
            alias,
            "missing_ip",
            format!("Connected interface {alias} has no IP configuration entry."),
        ));
    }

    let proxy = value_string(&value, "WinHttpProxy");
    if !proxy.is_empty() {
        snapshot.evidence.push(Evidence::new(
            "network-winhttp-proxy",
            ModuleId::Network,
            "WinHTTP proxy configuration",
            proxy,
            Confidence::High,
        ));
    }

    let winsock = value_string(&value, "Winsock");
    let winsock_readable = value
        .get("WinsockReadable")
        .and_then(Value::as_bool)
        .unwrap_or(!winsock.is_empty());
    if winsock_readable {
        snapshot.evidence.push(
            Evidence::new(
                "network-winsock-catalog",
                ModuleId::Network,
                "Winsock catalog available",
                "The Winsock catalog could be read and is available for targeted verification.",
                Confidence::Medium,
            )
            .with_fact("catalog_readable", "true")
            .with_fact("catalog_bytes", winsock.len().to_string()),
        );
    } else {
        snapshot.evidence.push(
            Evidence::new(
                "network-winsock-catalog-unreadable",
                ModuleId::Network,
                "Winsock catalog could not be read",
                "Windows could not read the Winsock catalog during local configuration collection. An advanced catalog reset is offered only with separate explicit approval and a restore checkpoint.",
                Confidence::High,
            )
            .with_fact("catalog_readable", "false"),
        );
    }
    snapshot
}

fn network_issue_evidence(alias: &str, issue: &str, observation: String) -> Evidence {
    Evidence::new(
        format!("network-{issue}-{}", evidence_suffix(alias)),
        ModuleId::Network,
        format!("Network configuration issue on {alias}"),
        observation,
        Confidence::High,
    )
    .with_fact("interface_alias", alias)
    .with_fact("network_issue", issue)
}

fn evidence_suffix(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.') {
                character
            } else {
                '_'
            }
        })
        .collect()
}

fn has_configured_value(value: &Value, key: &str) -> bool {
    match value.get(key) {
        None | Some(Value::Null) => false,
        Some(Value::String(value)) => !value.trim().is_empty(),
        Some(Value::Array(values)) => values.iter().any(|value| match value {
            Value::Null => false,
            Value::String(value) => !value.trim().is_empty(),
            _ => true,
        }),
        Some(Value::Object(values)) => !values.is_empty(),
        Some(_) => true,
    }
}
