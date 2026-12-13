use serde::{Serialize, Deserialize};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};

use realm_core::endpoint::{Endpoint, RemoteAddr, RouteRule};

#[cfg(feature = "balance")]
use realm_core::balance::{Balancer, HealthCheckConfig, Strategy};

#[cfg(feature = "transport")]
use realm_core::kaminari::mix::{MixAccept, MixConnect};

use super::{Config, NetConf, NetInfo};

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct RouteConf {
    #[serde(deserialize_with = "deserialize_sni")]
    pub sni: Vec<String>,
    pub remote: String,
}

fn deserialize_sni<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StringOrVec {
        String(String),
        Vec(Vec<String>),
    }

    match StringOrVec::deserialize(deserializer)? {
        StringOrVec::String(s) => Ok(vec![s]),
        StringOrVec::Vec(v) => Ok(v),
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct EndpointConf {
    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,

    pub listen: String,

    pub remote: String,

    #[serde(default)]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extra_remotes: Vec<String>,

    #[serde(default)]
    #[serde(alias = "routes")]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub route: Vec<RouteConf>,

    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub balance: Option<String>,

    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failover: Option<bool>,

    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub through: Option<String>,

    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,

    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen_interface: Option<String>,

    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen_transport: Option<String>,

    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_transport: Option<String>,

    #[serde(default)]
    #[serde(skip_serializing_if = "Config::is_empty")]
    pub network: NetConf,
}

impl EndpointConf {
    pub(crate) fn try_build_local(&self) -> Result<SocketAddr, String> {
        if let Ok(sockaddr) = self.listen.trim().parse::<SocketAddr>() {
            return Ok(sockaddr);
        }
        self.listen
            .to_socket_addrs()
            .map_err(|e| format!("invalid local address {}: {}", self.listen, e))?
            .next()
            .ok_or_else(|| format!("local address resolved to no sockets: {}", self.listen))
    }

    fn try_build_remote_x(remote: &str) -> Result<RemoteAddr, String> {
        if let Ok(sockaddr) = remote.parse::<SocketAddr>() {
            return Ok(RemoteAddr::SocketAddr(sockaddr));
        }
        let Some((addr, port_str)) = remote.rsplit_once(':') else {
            return Err(format!("invalid remote address (missing port): {}", remote));
        };
        let port = port_str
            .parse::<u16>()
            .map_err(|e| format!("invalid remote port in {}: {}", remote, e))?;
        let clean_host = addr.trim_matches(|c| c == '[' || c == ']');
        if clean_host.is_empty() {
            return Err(format!("empty remote host in {}", remote));
        }
        Ok(RemoteAddr::DomainName(clean_host.to_string(), port))
    }

    fn try_build_send_through(&self) -> Result<Option<SocketAddr>, String> {
        let Some(through) = &self.through else {
            return Ok(None);
        };
        if let Ok(mut iter) = through.to_socket_addrs() {
            if let Some(addr) = iter.next() {
                return Ok(Some(addr));
            }
        }
        let mut ipstr = String::from(through);
        ipstr.retain(|c| c != '[' && c != ']');
        ipstr
            .parse::<IpAddr>()
            .map(|ip| Some(SocketAddr::new(ip, 0)))
            .map_err(|e| format!("invalid through address {}: {}", through, e))
    }

    #[cfg(feature = "balance")]
    fn try_build_balancer(&self, health: Option<HealthCheckConfig>) -> Result<Balancer, String> {
        let total_peers = 1 + self.extra_remotes.len();
        if total_peers > u8::MAX as usize {
            return Err(format!(
                "too many remote peers ({}, max {})",
                total_peers,
                u8::MAX
            ));
        }
        if let Some(s) = &self.balance {
            Balancer::try_parse_from_str(s, total_peers, health)
        } else if health.is_some() && total_peers > 1 {
            let weights = vec![1u8; total_peers];
            Ok(Balancer::new(Strategy::Ha, &weights, health))
        } else {
            Ok(Balancer::default())
        }
    }

    #[cfg(feature = "transport")]
    fn try_build_transport(&self) -> Result<Option<(MixAccept, MixConnect)>, String> {
        use realm_core::kaminari::mix::{MixClientConf, MixServerConf};
        use realm_core::kaminari::opt::{try_get_tls_client_conf, try_get_tls_server_conf, try_get_ws_conf};

        let listen_ws = match &self.listen_transport {
            Some(s) => try_get_ws_conf(s)?,
            None => None,
        };
        let listen_tls = match &self.listen_transport {
            Some(s) => try_get_tls_server_conf(s)?,
            None => None,
        };
        let remote_ws = match &self.remote_transport {
            Some(s) => try_get_ws_conf(s)?,
            None => None,
        };
        let remote_tls = match &self.remote_transport {
            Some(s) => try_get_tls_client_conf(s)?,
            None => None,
        };

        if matches!(
            (&listen_ws, &listen_tls, &remote_ws, &remote_tls),
            (None, None, None, None)
        ) {
            Ok(None)
        } else {
            let ac = MixAccept::try_new_shared(MixServerConf {
                ws: listen_ws,
                tls: listen_tls,
            })?;
            let cc = MixConnect::try_new_shared(MixClientConf {
                ws: remote_ws,
                tls: remote_tls,
            })?;
            Ok(Some((ac, cc)))
        }
    }

    /// Non-panicking builder used by the dynamic manager and HTTP/Unix Control API.
    pub fn try_build(&self) -> Result<EndpointInfo, String> {
        if self.extra_remotes.len() >= u8::MAX as usize {
            return Err(format!(
                "too many extra_remotes ({}, max {})",
                self.extra_remotes.len(),
                u8::MAX as usize - 1
            ));
        }
        let laddr = self.try_build_local()?;
        let raddr = Self::try_build_remote_x(&self.remote)?;

        let mut extra_raddrs = Vec::with_capacity(self.extra_remotes.len());
        for r in &self.extra_remotes {
            extra_raddrs.push(Self::try_build_remote_x(r)?);
        }

        let mut routes = Vec::with_capacity(self.route.len());
        for rule in &self.route {
            routes.push(RouteRule {
                sni: rule.sni.clone(),
                remote: Self::try_build_remote_x(&rule.remote)?,
            });
        }

        let NetInfo {
            mut bind_opts,
            mut conn_opts,
            no_tcp,
            use_udp,
            failover: net_failover,
            max_fails,
            fail_timeout_ms,
        } = self.network.build();

        conn_opts.routes = routes;

        #[cfg(feature = "balance")]
        {
            let failover_enabled = self.failover.unwrap_or(net_failover) && !self.extra_remotes.is_empty();
            let health_cfg = if failover_enabled {
                Some(HealthCheckConfig {
                    max_fails,
                    fail_timeout_ms,
                })
            } else {
                None
            };
            conn_opts.balancer = self.try_build_balancer(health_cfg)?;
        }

        #[cfg(feature = "transport")]
        {
            conn_opts.transport = self.try_build_transport()?;
        }

        conn_opts.bind_address = self.try_build_send_through()?;
        conn_opts.bind_interface = self.interface.clone();
        bind_opts.bind_interface = self.listen_interface.clone();

        Ok(EndpointInfo {
            no_tcp,
            use_udp,
            endpoint: Endpoint {
                laddr,
                raddr,
                bind_opts,
                conn_opts,
                extra_raddrs,
            },
        })
    }
}

#[derive(Debug)]
pub struct EndpointInfo {
    pub no_tcp: bool,
    pub use_udp: bool,
    pub endpoint: Endpoint,
}

impl Config for EndpointConf {
    type Output = EndpointInfo;

    fn is_empty(&self) -> bool {
        false
    }

    fn build(self) -> Self::Output {
        self.try_build().unwrap_or_else(|e| panic!("{e}"))
    }

    fn rst_field(&mut self, _: &Self) -> &mut Self {
        unreachable!()
    }

    fn take_field(&mut self, _: &Self) -> &mut Self {
        unreachable!()
    }

    fn from_cmd_args(matches: &clap::ArgMatches) -> Self {
        let listen = matches.get_one("local").cloned().unwrap();
        let remote = matches.get_one("remote").cloned().unwrap();
        let through = matches.get_one("through").cloned();
        let interface = matches.get_one("interface").cloned();
        let listen_interface = matches.get_one("listen_interface").cloned();
        let listen_transport = matches.get_one("listen_transport").cloned();
        let remote_transport = matches.get_one("remote_transport").cloned();

        EndpointConf {
            id: None,
            listen,
            remote,
            through,
            interface,
            listen_interface,
            listen_transport,
            remote_transport,
            network: Default::default(),
            extra_remotes: Vec::new(),
            route: Vec::new(),
            balance: None,
            failover: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conf::FullConf;

    #[test]
    fn parses_sni_route_and_failover_config() {
        let conf_str = r#"
[network]
max_fails = 3
fail_timeout = 30000

[[endpoints]]
id = "edge-443"
listen = "127.0.0.1:4443"
remote = "127.0.0.1:8443"
extra_remotes = ["127.0.0.1:8444"]
failover = true

[[endpoints.route]]
sni = "app.example.com"
remote = "127.0.0.1:9443"

[[endpoints.route]]
sni = ["*.api.example.com", "api.example.com"]
remote = "127.0.0.1:9444"
"#;
        let mut full = FullConf::from_conf_str(conf_str).unwrap();
        full.apply_global_opts();
        assert_eq!(full.endpoints.len(), 1);
        let ep = &full.endpoints[0];
        assert_eq!(ep.id.as_deref(), Some("edge-443"));
        assert_eq!(ep.route.len(), 2);
        let built = ep.try_build().unwrap();
        assert_eq!(built.endpoint.conn_opts.routes.len(), 2);
        #[cfg(feature = "balance")]
        assert!(built.endpoint.conn_opts.balancer.has_failover());
    }

    #[test]
    fn rejects_invalid_tls_and_excessive_extra_remotes_without_panicking() {
        let mut ep = EndpointConf {
            id: None,
            listen: "127.0.0.1:4443".to_string(),
            remote: "127.0.0.1:8443".to_string(),
            extra_remotes: vec!["127.0.0.1:8444".to_string(); 255],
            route: Vec::new(),
            balance: None,
            failover: None,
            through: None,
            interface: None,
            listen_interface: None,
            listen_transport: None,
            remote_transport: None,
            network: NetConf::default(),
        };
        assert!(ep.try_build().is_err(), "255 extra_remotes (256 total) must return Err");

        #[cfg(feature = "transport")]
        {
            ep.extra_remotes.clear();
            ep.listen_transport = Some("tls;cert=/nonexistent/cert.pem;key=/nonexistent/key.pem".to_string());
            assert!(ep.try_build().is_err(), "missing TLS cert/key must return Err without panicking");

            ep.listen_transport = None;
            ep.remote_transport = Some("tls;sni=bad host name with spaces".to_string());
            assert!(ep.try_build().is_err(), "invalid TLS SNI must return Err without panicking");
        }
    }
}
