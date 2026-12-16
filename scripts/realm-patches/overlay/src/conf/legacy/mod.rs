use serde::{Serialize, Deserialize};

use super::{FullConf, EndpointConf};

#[derive(Serialize, Deserialize)]
pub struct LegacyConf {
    #[serde(rename = "listening_addresses")]
    pub listen_addrs: Vec<String>,
    #[serde(rename = "listening_ports")]
    pub listen_ports: Vec<String>,
    #[serde(rename = "remote_addresses")]
    pub remote_addrs: Vec<String>,
    #[serde(rename = "remote_ports")]
    pub remote_ports: Vec<String>,
}

const MAX_LEGACY_PORTS: usize = 65_536;

fn flatten_ports(ports: Vec<String>) -> Result<Vec<u16>, String> {
    if ports.is_empty() {
        return Err("legacy config ports list cannot be empty".to_string());
    }
    let mut out = Vec::new();
    for range in ports {
        let trimmed = range.trim();
        let mut parts = trimmed.split('-');
        match (parts.next(), parts.next(), parts.next()) {
            (Some(start_s), Some(end_s), None) => {
                let start = start_s
                    .trim()
                    .parse::<u16>()
                    .map_err(|_| format!("invalid legacy port range start: {}", range))?;
                let end = end_s
                    .trim()
                    .parse::<u16>()
                    .map_err(|_| format!("invalid legacy port range end: {}", range))?;
                if start > end {
                    return Err(format!("invalid legacy port range (start > end): {}", range));
                }
                let range_len = usize::from(end - start) + 1;
                if out.len().saturating_add(range_len) > MAX_LEGACY_PORTS {
                    return Err(format!(
                        "legacy config port expansion exceeds maximum ({})",
                        MAX_LEGACY_PORTS
                    ));
                }
                out.extend(start..=end);
            }
            (Some(single_s), None, None) => {
                let port = single_s
                    .trim()
                    .parse::<u16>()
                    .map_err(|_| format!("invalid legacy port: {}", range))?;
                if out.len() >= MAX_LEGACY_PORTS {
                    return Err(format!(
                        "legacy config port expansion exceeds maximum ({})",
                        MAX_LEGACY_PORTS
                    ));
                }
                out.push(port);
            }
            _ => return Err(format!("invalid legacy port range syntax: {}", range)),
        }
    }
    if out.is_empty() {
        return Err("legacy config expanded to zero ports".to_string());
    }
    Ok(out)
}

fn join_addr_port(addrs: Vec<String>, ports: Vec<u16>, len: usize) -> Result<Vec<String>, String> {
    use std::iter::repeat;

    let port0 = *ports
        .first()
        .ok_or_else(|| "legacy config ports list cannot be empty".to_string())?;
    let addr0 = addrs
        .first()
        .ok_or_else(|| "legacy config addresses list cannot be empty".to_string())?
        .clone();

    let port_iter = ports.into_iter().take(len).chain(repeat(port0)).take(len);
    let addr_iter = addrs.into_iter().take(len).chain(repeat(addr0)).take(len);

    Ok(addr_iter
        .zip(port_iter)
        .map(|(addr, port)| {
            let trimmed = addr.trim();
            if trimmed.parse::<std::net::Ipv6Addr>().is_ok() {
                format!("[{}]:{}", trimmed, port)
            } else {
                format!("{}:{}", trimmed, port)
            }
        })
        .collect())
}

impl TryFrom<LegacyConf> for FullConf {
    type Error = String;

    fn try_from(x: LegacyConf) -> Result<Self, Self::Error> {
        let LegacyConf {
            listen_addrs,
            listen_ports,
            remote_addrs,
            remote_ports,
        } = x;

        let listen_ports = flatten_ports(listen_ports)?;
        let remote_ports = flatten_ports(remote_ports)?;

        let len = listen_ports.len();

        let listen = join_addr_port(listen_addrs, listen_ports, len)?;
        let remote = join_addr_port(remote_addrs, remote_ports, len)?;

        let endpoints = listen
            .into_iter()
            .zip(remote)
            .map(|(listen, remote)| EndpointConf {
                id: None,
                listen,
                remote,
                through: None,
                interface: None,
                listen_interface: None,
                listen_transport: None,
                remote_transport: None,
                network: Default::default(),
                extra_remotes: Vec::new(),
                route: Vec::new(),
                balance: None,
                failover: None,
            })
            .collect();

        Ok(FullConf {
            endpoints,
            ..Default::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_conf_handles_max_port_and_rejects_malformed_without_panicking() {
        let ok_json = r#"{
            "listening_addresses": ["127.0.0.1"],
            "listening_ports": ["65534-65535"],
            "remote_addresses": ["127.0.0.1"],
            "remote_ports": ["65535"]
        }"#;
        let full = FullConf::from_conf_str(ok_json).unwrap();
        assert_eq!(full.endpoints.len(), 2);
        assert_eq!(full.endpoints[0].listen, "127.0.0.1:65534");
        assert_eq!(full.endpoints[1].listen, "127.0.0.1:65535");
        assert_eq!(full.endpoints[1].remote, "127.0.0.1:65535");

        for bad in [
            r#"{"listening_addresses":[],"listening_ports":["80"],"remote_addresses":["127.0.0.1"],"remote_ports":["80"]}"#,
            r#"{"listening_addresses":["127.0.0.1"],"listening_ports":[],"remote_addresses":["127.0.0.1"],"remote_ports":["80"]}"#,
            r#"{"listening_addresses":["127.0.0.1"],"listening_ports":["9000-8000"],"remote_addresses":["127.0.0.1"],"remote_ports":["80"]}"#,
            r#"{"listening_addresses":["127.0.0.1"],"listening_ports":["notaport"],"remote_addresses":["127.0.0.1"],"remote_ports":["80"]}"#,
            r#"{"listening_addresses":["127.0.0.1"],"listening_ports":["1-2-3"],"remote_addresses":["127.0.0.1"],"remote_ports":["80"]}"#,
            r#"{"listening_addresses":["127.0.0.1"],"listening_ports":["0-65535","0"],"remote_addresses":["127.0.0.1"],"remote_ports":["80"]}"#,
        ] {
            let legacy: LegacyConf = serde_json::from_str(bad).unwrap();
            assert!(FullConf::try_from(legacy).is_err(), "must reject bad legacy config: {}", bad);
        }
    }
}
