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
        let remote = remote.trim();
        if let Ok(sockaddr) = remote.parse::<SocketAddr>() {
            if sockaddr.port() == 0 {
                return Err(format!("invalid remote port 0 in {}", remote));
            }
            return Ok(RemoteAddr::SocketAddr(sockaddr));
        }
        let Some((addr, port_str)) = remote.rsplit_once(':') else {
            return Err(format!("invalid remote address (missing port): {}", remote));
        };
        let port = port_str
            .parse::<u16>()
            .map_err(|e| format!("invalid remote port in {}: {}", remote, e))?;
        if port == 0 {
            return Err(format!("invalid remote port 0 in {}", remote));
        }
        let clean_host = addr.trim_matches(|c| c == '[' || c == ']');
        if clean_host.is_empty()
            || clean_host
                .bytes()
                .any(|b| b <= 0x20 || b == 0x7f)
        {
            return Err(format!("invalid remote host in {}", remote));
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
    fn try_build_balancer(
        &self,
        health: Option<HealthCheckConfig>,
        ha_health: HealthCheckConfig,
    ) -> Result<Balancer, String> {
        let total_peers = 1 + self.extra_remotes.len();
        if total_peers > u8::MAX as usize {
            return Err(format!(
                "too many remote peers ({}, max {})",
                total_peers,
                u8::MAX
            ));
        }
        if let Some(s) = &self.balance {
            let strategy_name = s.split_once(':').map(|(st, _)| st).unwrap_or(s);
            let effective_health = match health {
                Some(cfg) => Some(cfg),
                None if matches!(Strategy::try_parse(strategy_name), Ok(Strategy::Ha)) => Some(ha_health),
                None => None,
            };
            Balancer::try_parse_from_str(s, total_peers, effective_health)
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
            if rule.sni.is_empty()
                || rule
                    .sni
                    .iter()
                    .any(|s| s.is_empty() || s.bytes().any(|b| b <= 0x20 || b == 0x7f))
            {
                return Err("route rule contains empty or invalid SNI pattern".to_string());
            }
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

        if no_tcp && !use_udp {
            return Err("endpoint must enable at least one of TCP or UDP (no_tcp=true with use_udp=false)".to_string());
        }

        #[cfg(feature = "proxy")]
        if conn_opts.proxy_opts.send_proxy && !matches!(conn_opts.proxy_opts.send_proxy_version, 1 | 2) {
            return Err(format!(
                "invalid send_proxy_version {}: expected 1 or 2",
                conn_opts.proxy_opts.send_proxy_version
            ));
        }

        conn_opts.routes = routes;

        #[cfg(feature = "balance")]
        {
            let net_health = HealthCheckConfig {
                max_fails,
                fail_timeout_ms,
            };
            let failover_enabled = self.failover.unwrap_or(net_failover) && !self.extra_remotes.is_empty();
            let health_cfg = if failover_enabled { Some(net_health) } else { None };
            conn_opts.balancer = self.try_build_balancer(health_cfg, net_health)?;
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
    type Output = Result<EndpointInfo, String>;

    fn is_empty(&self) -> bool {
        false
    }

    fn build(self) -> Self::Output {
        self.try_build()
    }

    fn rst_field(&mut self, _: &Self) -> &mut Self {
        self
    }

    fn take_field(&mut self, _: &Self) -> &mut Self {
        self
    }

    fn from_cmd_args(matches: &clap::ArgMatches) -> Self {
        let listen = matches.get_one("local").cloned().unwrap_or_default();
        let remote = matches.get_one("remote").cloned().unwrap_or_default();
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

    #[cfg(feature = "balance")]
    #[test]
    fn explicit_ha_balance_honors_network_max_fails_without_redundant_failover_flag() {
        let conf_str = r#"
[network]
max_fails = 1
fail_timeout = 5000

[[endpoints]]
listen = "127.0.0.1:4444"
remote = "127.0.0.1:8443"
extra_remotes = ["127.0.0.1:8444"]
balance = "ha"
"#;
        let mut full = FullConf::from_conf_str(conf_str).unwrap();
        full.apply_global_opts();
        let built = full.endpoints[0].try_build().unwrap();
        let balancer = &built.endpoint.conn_opts.balancer;
        let ip = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        assert!(balancer.has_failover());
        assert_eq!(
            balancer.next(realm_core::balance::BalanceCtx { src_ip: &ip }),
            Some(realm_core::balance::Token(0))
        );
        // With max_fails = 1 (from [network]), a single failure MUST fail over to backend 1
        // instead of falling back to hardcoded default max_fails = 2.
        balancer.on_failure(realm_core::balance::Token(0));
        assert_eq!(
            balancer.next(realm_core::balance::BalanceCtx { src_ip: &ip }),
            Some(realm_core::balance::Token(1))
        );
    }

    #[test]
    fn rejects_invalid_remote_port_zero_disabled_protocols_bad_proxy_version_and_bad_sni_route() {
        let base = EndpointConf {
            id: None,
            listen: "127.0.0.1:4445".to_string(),
            remote: "127.0.0.1:8443".to_string(),
            extra_remotes: Vec::new(),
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

        // 1. Port 0 remote (IP and domain) rejected.
        let mut ep = base.clone();
        ep.remote = "127.0.0.1:0".to_string();
        assert!(ep.try_build().is_err());

        let mut ep = base.clone();
        ep.remote = "example.com:0".to_string();
        assert!(ep.try_build().is_err());

        // 2. Whitespace/control-char remote host rejected.
        let mut ep = base.clone();
        ep.remote = "bad host:443".to_string();
        assert!(ep.try_build().is_err());

        // 3. Both TCP and UDP disabled rejected.
        let mut ep = base.clone();
        ep.network.no_tcp = Some(true);
        ep.network.use_udp = Some(false);
        assert!(ep.try_build().is_err());

        // 4. Invalid send_proxy_version when send_proxy=true rejected.
        #[cfg(feature = "proxy")]
        {
            let mut ep = base.clone();
            ep.network.send_proxy = Some(true);
            ep.network.send_proxy_version = Some(3);
            assert!(ep.try_build().is_err());

            ep.network.send_proxy_version = Some(1);
            assert!(ep.try_build().is_ok());
        }

        // 5. Empty or control-char SNI route pattern rejected.
        let mut ep = base;
        ep.route = vec![RouteConf {
            sni: vec!["bad\rsni.example.com".to_string()],
            remote: "127.0.0.1:9443".to_string(),
        }];
        assert!(ep.try_build().is_err());

        // 6. Config::build() is fallible (returns Err instead of panicking), and
        // from_cmd_args() tolerates missing args without panicking.
        assert!(ep.build().is_err());
        let empty_matches = clap::Command::new("test")
            .arg(clap::Arg::new("local"))
            .arg(clap::Arg::new("remote"))
            .arg(clap::Arg::new("through"))
            .arg(clap::Arg::new("interface"))
            .arg(clap::Arg::new("listen_interface"))
            .arg(clap::Arg::new("listen_transport"))
            .arg(clap::Arg::new("remote_transport"))
            .try_get_matches_from(["test"])
            .unwrap();
        let cli_ep = EndpointConf::from_cmd_args(&empty_matches);
        assert!(cli_ep.try_build().is_err());
    }
}
