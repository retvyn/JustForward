use std::fs::{self, File};
use std::io::{Error, Read, Result};
use std::path::{Path, PathBuf};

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

const MAX_CONF_FILE_BYTES: u64 = 16 * 1024 * 1024;

fn read_conf_file_bounded(path: &Path) -> std::result::Result<String, String> {
    let file = File::open(path).map_err(|e| format!("failed to open {}: {}", path.display(), e))?;
    let mut bytes = Vec::new();
    file.take(MAX_CONF_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("failed to read {}: {}", path.display(), e))?;
    if bytes.len() as u64 > MAX_CONF_FILE_BYTES {
        return Err(format!(
            "config file {} exceeds {} byte limit",
            path.display(),
            MAX_CONF_FILE_BYTES
        ));
    }
    String::from_utf8(bytes).map_err(|e| format!("invalid utf-8 in {}: {}", path.display(), e))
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
            let conf = read_conf_file_bounded(Path::new(file))?;
            return Self::from_conf_str(&conf).map_err(|e| format!("failed to parse {}: {}", file, e));
        }

        if !mtd.is_dir() {
            return Err(format!("config path {} is neither a regular file nor a directory", file));
        }

        let mut paths: Vec<PathBuf> = WalkDir::new(file)
            .follow_links(true)
            .into_iter()
            .filter_entry(|e| e.depth() == 0 || e.file_name().to_str().is_some_and(|x| !x.starts_with('.')))
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_file())
            .filter(|e| e.path().extension().is_some_and(|s| s == "toml" || s == "json"))
            .map(|e| e.into_path())
            .collect();
        paths.sort();

        let mut full_conf = FullConf::default();
        for path in paths {
            let conf_part = read_conf_file_bounded(&path)?;
            let conf_part = Self::from_conf_str(&conf_part)
                .map_err(|e| format!("failed to parse {}: {}", path.display(), e))?;
            full_conf.take_fields(conf_part);
        }
        Ok(full_conf)
    }

    pub fn from_conf_file(file: &str) -> std::result::Result<Self, String> {
        Self::try_from_conf_file(file)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_conf_file_is_fallible_and_reads_dot_prefixed_root_dir() {
        let missing = "/nonexistent/justforward-realm-w14-missing.toml";
        assert!(FullConf::from_conf_file(missing).is_err());

        let base = std::env::temp_dir().join(format!(
            ".realm-w14-conf-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&base).unwrap();
        fs::write(
            base.join("01.toml"),
            "[[endpoints]]\nlisten = \"127.0.0.1:10000\"\nremote = \"127.0.0.1:20000\"\n",
        )
        .unwrap();
        fs::write(
            base.join(".ignored.toml"),
            "[[endpoints]]\nlisten = \"127.0.0.1:10001\"\nremote = \"127.0.0.1:20001\"\n",
        )
        .unwrap();

        let loaded = FullConf::from_conf_file(&base.to_string_lossy()).unwrap();
        let _ = fs::remove_dir_all(&base);
        assert_eq!(loaded.endpoints.len(), 1);
        assert_eq!(loaded.endpoints[0].listen, "127.0.0.1:10000");
    }
}
