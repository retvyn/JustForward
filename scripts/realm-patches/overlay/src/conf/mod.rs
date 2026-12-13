use std::fs;
use std::io::{Result, Error};

use walkdir::WalkDir;
use clap::ArgMatches;
use serde::{Serialize, Deserialize};

mod log;
pub use self::log::{LogLevel, LogConf};

mod dns;
pub use dns::{DnsMode, DnsProtocol, DnsConf};

mod net;
pub use net::{NetConf, NetInfo};

mod endpoint;
pub use endpoint::{EndpointConf, EndpointInfo, RouteConf};

mod legacy;
pub use legacy::LegacyConf;

pub trait Config {
    type Output;

    fn is_empty(&self) -> bool;

    fn build(self) -> Self::Output;

    fn rst_field(&mut self, other: &Self) -> &mut Self;

    fn take_field(&mut self, other: &Self) -> &mut Self;

    fn from_cmd_args(matches: &ArgMatches) -> Self;
}

#[derive(Debug, Default, Clone)]
pub struct CmdOverride {
    pub log: LogConf,
    pub dns: DnsConf,
    pub network: NetConf,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct FullConf {
    #[serde(default)]
    #[serde(skip_serializing_if = "Config::is_empty")]
    pub log: LogConf,

    #[serde(default)]
    #[serde(skip_serializing_if = "Config::is_empty")]
    pub dns: DnsConf,

    #[serde(default)]
    #[serde(skip_serializing_if = "Config::is_empty")]
    pub network: NetConf,

    #[serde(default)]
    pub endpoints: Vec<EndpointConf>,
}

impl FullConf {
    #[allow(unused)]
    pub fn new(log: LogConf, dns: DnsConf, network: NetConf, endpoints: Vec<EndpointConf>) -> Self {
        FullConf {
            log,
            dns,
            network,
            endpoints,
        }
    }

    pub fn try_from_conf_file(file: &str) -> std::result::Result<Self, String> {
        let mtd = fs::metadata(file).map_err(|e| format!("failed to open {}: {}", file, e))?;

        if mtd.is_file() {
            let conf = fs::read_to_string(file).map_err(|e| format!("failed to open {}: {}", file, e))?;
            return Self::from_conf_str(&conf).map_err(|e| format!("failed to parse {}: {}", file, e));
        }

        let mut full_conf = FullConf::default();
        for entry in WalkDir::new(file)
            .follow_links(true)
            .into_iter()
            .filter_entry(|e| e.file_name().to_str().is_some_and(|x| !x.starts_with('.')))
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_file())
            .filter(|e| e.path().extension().is_some_and(|s| s == "toml" || s == "json"))
        {
            let conf_part = fs::read_to_string(entry.path())
                .map_err(|e| format!("failed to open {}: {}", entry.path().to_string_lossy(), e))?;
            let conf_part = Self::from_conf_str(&conf_part)
                .map_err(|e| format!("failed to parse {}: {}", entry.path().to_string_lossy(), e))?;
            full_conf.take_fields(conf_part);
        }
        Ok(full_conf)
    }

    pub fn from_conf_file(file: &str) -> Self {
        Self::try_from_conf_file(file).unwrap_or_else(|e| panic!("{e}"))
    }

    pub fn from_conf_str(s: &str) -> Result<Self> {
        let toml_err = match toml::from_str(s) {
            Ok(x) => return Ok(x),
            Err(e) => e,
        };

        if let Ok(legacy) = serde_json::from_str::<LegacyConf>(s) {
            eprintln!("attention: you are using a legacy config file!");
            return Self::try_from(legacy)
                .map_err(|e| Error::other(format!("invalid legacy config: {}", e)));
        }

        let json_err = match serde_json::from_str(s) {
            Ok(x) => return Ok(x),
            Err(e) => e,
        };

        Err(Error::other(format!(
            "parse as toml: {0}; parse as json: {1}",
            toml_err, json_err
        )))
    }

    fn take_fields(&mut self, other: Self) {
        self.log.take_field(&other.log);
        self.dns.take_field(&other.dns);
        self.network.take_field(&other.network);
        self.endpoints.extend(other.endpoints);
    }

    pub fn add_endpoint(&mut self, endpoint: EndpointConf) -> &mut Self {
        self.endpoints.push(endpoint);
        self
    }

    pub fn apply_cmd_opts(&mut self, opts: CmdOverride) -> &mut Self {
        let CmdOverride {
            ref log,
            ref dns,
            ref network,
        } = opts;

        self.log.rst_field(log);
        self.dns.rst_field(dns);
        self.endpoints.iter_mut().for_each(|x| {
            x.network.rst_field(network);
        });

        self
    }

    pub fn apply_global_opts(&mut self) -> &mut Self {
        self.endpoints.iter_mut().for_each(|x| {
            x.network.take_field(&self.network);
        });

        self
    }
}

#[macro_export]
macro_rules! rst {
    ($this: ident, $field: ident, $other: ident) => {
        let Self { $field, .. } = $other;
        if $field.is_some() {
            $this.$field = $field;
        }
    };
}

#[macro_export]
macro_rules! take {
    ($this: ident, $field: ident, $other: ident) => {
        let Self { $field, .. } = $other;
        if $this.$field.is_none() && $field.is_some() {
            $this.$field = $field;
        }
    };
}

#[macro_export]
macro_rules! empty {
    ( $this: expr => $( $field: ident ),* ) => {{
        let mut res = true;
        $(
            res = res && $this.$field.is_none();
        )*
        res
    }};
    ( $( $value: expr ),* ) => {{
        let mut res = true;
        $(
            res = res && $value.is_none();
        )*
        res
    }}
}
