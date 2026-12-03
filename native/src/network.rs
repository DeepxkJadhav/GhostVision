//! Adapter, IP, DNS, proxy, and Winsock evidence.

use crate::protocol::{CollectionStatus, Confidence, Evidence, ModuleId, ModuleSnapshot};
#[cfg(windows)]
use crate::util::{json_array, powershell_value, value_string};
#[cfg(target_os = "linux")]
use crate::util::{command_output_allow_failure, linux_program, linux_read_file, AppResult};
use serde_json::Value;
use std::collections::HashSet;
#[cfg(target_os = "linux")]
use std::{
    collections::BTreeMap,
    fs,
    path::Path,
};

#[cfg(windows)]
const NETWORK_QUERY: &str = "$adapters=Get-NetAdapter -ErrorAction SilentlyContinue | Select-Object Name,InterfaceDescription,Status,LinkSpeed,MediaType,DriverDescription; $ip=Get-NetIPConfiguration -ErrorAction SilentlyContinue | Select-Object InterfaceAlias,IPv4Address,IPv6Address,DNSServer; $winsockOutput=(& netsh.exe winsock show catalog 2>&1 | Out-String).Trim(); $winsockExit=$LASTEXITCODE; [pscustomobject]@{Adapters=$adapters;IPConfiguration=$ip;WinHttpProxy=(netsh winhttp show proxy | Out-String).Trim();Winsock=$winsockOutput;WinsockReadable=($winsockExit -eq 0 -and $winsockOutput.Length -gt 0)} | ConvertTo-Json -Compress -Depth 5";

#[cfg(windows)]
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

#[cfg(windows)]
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

#[cfg(target_os = "linux")]
mod linux_impl {
    use super::*;

    #[derive(Debug, Clone, Default)]
    struct LinuxInterface {
        name: String,
        interface_index: String,
        state: String,
        mac: String,
        speed: String,
        media_type: String,
        driver_description: String,
        ipv4: Vec<String>,
        ipv6: Vec<String>,
    }

    pub fn collect() -> ModuleSnapshot {
        let mut snapshot = ModuleSnapshot {
            module: ModuleId::Network,
            status: CollectionStatus::Complete,
            collected_at: crate::protocol::now_rfc3339(),
            evidence: Vec::new(),
            notes: Vec::new(),
        };

        let (mut interfaces, ip_config_available) = collect_interfaces(&mut snapshot);
        if interfaces.is_empty() {
            snapshot.status = CollectionStatus::Partial;
            snapshot
                .notes
                .push("No Linux network interfaces were discovered.".to_owned());
            return snapshot;
        }

        let (dns_by_interface, dns_available) = collect_dns(&mut snapshot);
        let mut connected_aliases = HashSet::new();
        let mut configured_aliases = HashSet::new();

        for interface in &interfaces {
            let alias_key = interface.name.to_ascii_lowercase();
            let connected = is_connected(&interface.state);
            if connected {
                connected_aliases.insert(alias_key.clone());
            }

            snapshot.evidence.push(
                Evidence::new(
                    format!("network-adapter-{}", crate::protocol::new_id("ref")),
                    ModuleId::Network,
                    format!("Network adapter {}", interface.name),
                    format!(
                        "Adapter {} reports status {} ({}).",
                        interface.name, interface.state, interface.speed
                    ),
                    Confidence::High,
                )
                .with_fact("adapter_name", interface.name.clone())
                .with_fact("status", interface.state.clone())
                .with_fact("link_speed", interface.speed.clone())
                .with_fact("media_type", interface.media_type.clone())
                .with_fact(
                    "driver_description",
                    interface.driver_description.clone(),
                )
                .with_fact("state", interface.state.clone())
                .with_fact("speed", interface.speed.clone())
                .with_fact("mac", interface.mac.clone())
                .with_fact("link", if connected { "up" } else { "down" })
                .with_fact("interface_index", interface.interface_index.clone()),
            );

            if !ip_config_available {
                continue;
            }

            configured_aliases.insert(alias_key.clone());
            let dns_servers = dns_by_interface
                .get(&alias_key)
                .cloned()
                .unwrap_or_default();
            snapshot.evidence.push(
                Evidence::new(
                    format!("network-ip-{}", crate::protocol::new_id("ref")),
                    ModuleId::Network,
                    format!("IP configuration for {}", interface.name),
                    format!(
                        "Interface {} has IPv4={}, IPv6={}, DNS={}.",
                        interface.name,
                        interface.ipv4.join(","),
                        interface.ipv6.join(","),
                        dns_servers
                    ),
                    Confidence::High,
                )
                .with_fact("interface_alias", interface.name.clone())
                .with_fact("ipv4", interface.ipv4.join(","))
                .with_fact("ipv6", interface.ipv6.join(","))
                .with_fact("dns_servers", dns_servers.clone()),
            );

            if connected && interface.ipv4.is_empty() && interface.ipv6.is_empty() {
                snapshot.evidence.push(network_issue_evidence(
                    &interface.name,
                    "missing_ip",
                    format!(
                        "Connected interface {} has no IPv4 or IPv6 address configuration.",
                        interface.name
                    ),
                ));
            } else if connected && dns_available && dns_servers.is_empty() {
                snapshot.evidence.push(network_issue_evidence(
                    &interface.name,
                    "missing_dns",
                    format!(
                        "Connected interface {} has IP configuration but no DNS servers.",
                        interface.name
                    ),
                ));
            }
        }

        if ip_config_available {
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
        }

        snapshot
    }

    fn collect_interfaces(
        snapshot: &mut ModuleSnapshot,
    ) -> (Vec<LinuxInterface>, bool) {
        match linux_program("ip") {
            Ok(program) => {
                match command_output_allow_failure(&program, &["-j", "address", "show"]) {
                    Ok(output) if output.succeeded() => match parse_ip_json(&output.stdout) {
                        Ok(mut interfaces) => {
                            enrich_interfaces(&mut interfaces);
                            (interfaces, true)
                        }
                        Err(error) => {
                            snapshot.status = CollectionStatus::Partial;
                            snapshot
                                .notes
                                .push(format!("unable to parse ip address output: {error}"));
                            let interfaces = sysfs_interfaces();
                            (interfaces, false)
                        }
                    },
                    Ok(output) => {
                        snapshot.status = CollectionStatus::Partial;
                        snapshot.notes.push(format!(
                            "ip exited with {}: {}",
                            output.exit_code,
                            output.stderr.trim()
                        ));
                        let interfaces = sysfs_interfaces();
                        (interfaces, false)
                    }
                    Err(error) => {
                        snapshot.status = CollectionStatus::Partial;
                        snapshot.notes.push(format!("ip query failed: {error}"));
                        let interfaces = sysfs_interfaces();
                        (interfaces, false)
                    }
                }
            }
            Err(error) => {
                snapshot.status = CollectionStatus::Partial;
                snapshot.notes.push(error.to_string());
                let interfaces = sysfs_interfaces();
                (interfaces, false)
            }
        }
    }

    fn collect_dns(snapshot: &mut ModuleSnapshot) -> (BTreeMap<String, String>, bool) {
        match linux_program("resolvectl") {
            Ok(program) => match command_output_allow_failure(&program, &["dns"]) {
                Ok(output) if output.succeeded() => (parse_resolver_dns(&output.stdout), true),
                Ok(output) => {
                    snapshot.status = CollectionStatus::Partial;
                    snapshot.notes.push(format!(
                        "resolvectl exited with {}: {}",
                        output.exit_code,
                        output.stderr.trim()
                    ));
                    (BTreeMap::new(), false)
                }
                Err(error) => {
                    snapshot.status = CollectionStatus::Partial;
                    snapshot
                        .notes
                        .push(format!("resolvectl query failed: {error}"));
                    (BTreeMap::new(), false)
                }
            },
            Err(error) => {
                snapshot.status = CollectionStatus::Partial;
                snapshot.notes.push(error.to_string());
                (BTreeMap::new(), false)
            }
        }
    }

    fn parse_ip_json(output: &str) -> AppResult<Vec<LinuxInterface>> {
        let value: Value = serde_json::from_str(output)
            .map_err(|error| crate::util::app_error(format!("invalid ip JSON: {error}")))?;
        let entries = match value {
            Value::Array(entries) => entries,
            Value::Object(_) => vec![value],
            _ => Vec::new(),
        };
        Ok(entries
            .into_iter()
            .filter_map(|entry| {
                let name = entry
                    .get("ifname")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                if !valid_interface_name(&name) {
                    return None;
                }
                let flags = entry
                    .get("flags")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>();
                let mut state = entry
                    .get("operstate")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_ascii_uppercase();
                if flags.iter().any(|flag| flag.eq_ignore_ascii_case("lower_up")) {
                    state = "UP".to_owned();
                } else if state.is_empty() && flags.iter().any(|flag| flag.eq_ignore_ascii_case("up")) {
                    state = "UP".to_owned();
                }
                let interface_index = entry
                    .get("ifindex")
                    .and_then(Value::as_u64)
                    .map(|index| index.to_string())
                    .or_else(|| {
                        entry
                            .get("ifindex")
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                    })
                    .unwrap_or_default();
                let mac = entry
                    .get("address")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let media_type = entry
                    .get("link_type")
                    .and_then(Value::as_str)
                    .or_else(|| {
                        entry
                            .get("linkinfo")
                            .and_then(|link| link.get("info_kind"))
                            .and_then(Value::as_str)
                    })
                    .unwrap_or_default()
                    .to_owned();
                let mut ipv4 = Vec::new();
                let mut ipv6 = Vec::new();
                if let Some(addresses) = entry.get("address_info").and_then(Value::as_array) {
                    for address in addresses {
                        let local = address
                            .get("local")
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        if local.is_empty() {
                            continue;
                        }
                        match address.get("family").and_then(Value::as_str) {
                            Some("inet") => ipv4.push(local.to_owned()),
                            Some("inet6") => ipv6.push(local.to_owned()),
                            _ => {}
                        }
                    }
                }
                Some(LinuxInterface {
                    name,
                    interface_index,
                    state,
                    mac,
                    media_type,
                    ipv4,
                    ipv6,
                    ..LinuxInterface::default()
                })
            })
            .collect())
    }

    fn enrich_interfaces(interfaces: &mut [LinuxInterface]) {
        for interface in interfaces {
            let base = Path::new("/sys/class/net").join(&interface.name);
            interface.speed = read_trimmed(&base.join("speed"))
                .filter(|speed| speed != "-1")
                .map(|speed| format!("{speed} Mbps"))
                .unwrap_or_default();
            interface.interface_index = read_trimmed(&base.join("ifindex"))
                .unwrap_or_else(|| interface.interface_index.clone());
            if interface.mac.is_empty() {
                interface.mac = read_trimmed(&base.join("address")).unwrap_or_default();
            }
            interface.driver_description = fs::read_link(base.join("device/driver"))
                .ok()
                .and_then(|target| {
                    target
                        .file_name()
                        .map(|driver| driver.to_string_lossy().into_owned())
                })
                .unwrap_or_default();
            if interface.media_type.is_empty() {
                interface.media_type = read_trimmed(&base.join("type")).unwrap_or_default();
            }
        }
    }

    fn sysfs_interfaces() -> Vec<LinuxInterface> {
        let mut interfaces = Vec::new();
        let Ok(entries) = fs::read_dir("/sys/class/net") else {
            return interfaces;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !valid_interface_name(&name) {
                continue;
            }
            let base = entry.path();
            interfaces.push(LinuxInterface {
                name,
                interface_index: read_trimmed(&base.join("ifindex")).unwrap_or_default(),
                state: read_trimmed(&base.join("operstate"))
                    .unwrap_or_default()
                    .to_ascii_uppercase(),
                mac: read_trimmed(&base.join("address")).unwrap_or_default(),
                speed: read_trimmed(&base.join("speed"))
                    .filter(|speed| speed != "-1")
                    .map(|speed| format!("{speed} Mbps"))
                    .unwrap_or_default(),
                media_type: read_trimmed(&base.join("type")).unwrap_or_default(),
                driver_description: fs::read_link(base.join("device/driver"))
                    .ok()
                    .and_then(|target| {
                        target
                            .file_name()
                            .map(|driver| driver.to_string_lossy().into_owned())
                    })
                    .unwrap_or_default(),
                ipv4: Vec::new(),
                ipv6: Vec::new(),
            });
        }
        interfaces
    }

    fn parse_resolver_dns(output: &str) -> BTreeMap<String, String> {
        let mut dns = BTreeMap::new();
        for line in output.lines() {
            let line = line.trim();
            if !line.starts_with("Link ") {
                continue;
            }
            let Some((header, servers)) = line.split_once(':') else {
                continue;
            };
            let Some(open) = header.find('(') else {
                continue;
            };
            let Some(close) = header[open + 1..].find(')') else {
                continue;
            };
            let alias = header[open + 1..open + 1 + close].trim();
            if alias.is_empty() {
                continue;
            }
            let servers = servers
                .split_whitespace()
                .filter(|server| !server.is_empty())
                .collect::<Vec<_>>()
                .join(", ");
            dns.insert(alias.to_ascii_lowercase(), servers);
        }
        dns
    }

    fn is_connected(state: &str) -> bool {
        state.eq_ignore_ascii_case("up")
    }

    fn valid_interface_name(value: &str) -> bool {
        !value.is_empty()
            && value.len() <= 64
            && value != "."
            && value != ".."
            && !value.contains('/')
    }

    fn read_trimmed(path: &Path) -> Option<String> {
        linux_read_file(path)
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
    }
}

#[cfg(target_os = "linux")]
pub use linux_impl::collect;

#[cfg(all(test, target_os = "linux"))]
mod linux_tests {
    use super::linux_impl::{parse_ip_json, parse_resolver_dns};

    #[test]
    fn linux_ip_json_is_parsed() {
        let interfaces = parse_ip_json(
            r#"[{"ifname":"eth0","ifindex":2,"operstate":"UP","address":"00:11:22:33:44:55","link_type":"ether","address_info":[{"family":"inet","local":"192.0.2.10"}]}]"#,
        )
        .expect("valid ip JSON");
        assert_eq!(interfaces.len(), 1);
        assert_eq!(interfaces[0].name, "eth0");
        assert_eq!(interfaces[0].ipv4, vec!["192.0.2.10"]);
        assert_eq!(interfaces[0].interface_index, "2");
    }

    #[test]
    fn resolver_dns_is_parsed_per_interface() {
        let dns = parse_resolver_dns("Link 2 (eth0): 192.0.2.53\nLink 3 (wlan0): 1.1.1.1 8.8.8.8\n");
        assert_eq!(dns.get("eth0").map(String::as_str), Some("192.0.2.53"));
        assert_eq!(
            dns.get("wlan0").map(String::as_str),
            Some("1.1.1.1, 8.8.8.8")
        );
    }
}
