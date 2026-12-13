#![allow(clippy::nonminimal_bool)]
#![macro_use]

#[cfg(feature = "ws")]
use super::ws::WsConf;

#[cfg(feature = "tls")]
use super::tls::{TlsClientConf, TlsServerConf};

#[macro_export]
macro_rules! has_opt {
    ($it: expr, $name: expr) => {
        $it.find(|&kv| kv == $name).is_some()
    };
    ($s: expr => $name: expr) => {
        $crate::has_opt!($s.split(';').map(|x| x.trim()), $name)
    };
}

#[macro_export]
macro_rules! get_opt {
    ($it: expr, $name: expr) => {
        $it.find(|kv| kv.starts_with($name))
            .and_then(|kv| kv.split_once("="))
            .map(|(_, v)| v.trim())
            .and_then(|v| if v.is_empty() { None } else { Some(v) })
    };
    ($s: expr => $name: expr) => {
        $crate::get_opt!($s.split(';').map(|x| x.trim()), $name)
    };
}

pub use has_opt;
pub use get_opt;

#[cfg(feature = "tls")]
fn parse_ktls_flag(s: &str) -> bool {
    let mut it = s.split(';').map(|x| x.trim());
    if it.clone().any(|kv| kv.eq_ignore_ascii_case("no-ktls") || kv.eq_ignore_ascii_case("noktls")) {
        return false;
    }
    if let Some(val) = it.clone().find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        if k.trim().eq_ignore_ascii_case("ktls") {
            Some(v.trim())
        } else {
            None
        }
    }) {
        return matches!(val.to_ascii_lowercase().as_str(), "true" | "1" | "on" | "yes");
    }
    // Opt-in only: default to proven userspace tokio-rustls so Linux kTLS
    // kernel splice quirks and TLS 1.3 KeyUpdate never drop live tunnels.
    it.any(|kv| kv.eq_ignore_ascii_case("ktls"))
}

#[cfg(feature = "ws")]
pub fn try_get_ws_conf(s: &str) -> Result<Option<WsConf>, String> {
    let it = s.split(';').map(|x| x.trim());

    if !has_opt!(it.clone(), "ws") {
        return Ok(None);
    }

    let host = get_opt!(it.clone(), "host");
    let path = get_opt!(it.clone(), "path");

    if let (Some(host), Some(path)) = (host, path) {
        Ok(Some(WsConf {
            host: String::from(host),
            path: String::from(path),
        }))
    } else {
        Err("ws: require host and path".to_string())
    }
}

#[cfg(feature = "ws")]
pub fn get_ws_conf(s: &str) -> Option<WsConf> {
    try_get_ws_conf(s).unwrap_or_else(|e| panic!("{e}"))
}

#[cfg(feature = "tls")]
pub fn try_get_tls_client_conf(s: &str) -> Result<Option<TlsClientConf>, String> {
    let it = s.split(';').map(|x| x.trim());

    if !has_opt!(it.clone(), "tls") {
        return Ok(None);
    }

    let sni = get_opt!(it.clone(), "sni");
    let alpn = get_opt!(it.clone(), "alpn");
    let insecure = has_opt!(it.clone(), "insecure");
    let early_data = has_opt!(it.clone(), "0rtt");
    let ktls = parse_ktls_flag(s);

    if let Some(sni) = sni {
        let alpn = alpn.map_or(Vec::new(), |s| {
            s.split(',')
                .map(str::trim)
                .map(Vec::from)
                .filter(|v| !v.is_empty())
                .collect()
        });
        Ok(Some(TlsClientConf {
            sni: String::from(sni),
            alpn,
            insecure,
            early_data,
            ktls,
        }))
    } else {
        Err("tls: require sni".to_string())
    }
}

#[cfg(feature = "tls")]
pub fn get_tls_client_conf(s: &str) -> Option<TlsClientConf> {
    try_get_tls_client_conf(s).unwrap_or_else(|e| panic!("{e}"))
}

#[cfg(feature = "tls")]
pub fn try_get_tls_server_conf(s: &str) -> Result<Option<TlsServerConf>, String> {
    let it = s.split(';').map(|x| x.trim());

    if !has_opt!(it.clone(), "tls") {
        return Ok(None);
    }

    let crt = get_opt!(it.clone(), "cert");
    let key = get_opt!(it.clone(), "key");
    let ocsp = get_opt!(it.clone(), "ocsp");
    let server_name = get_opt!(it.clone(), "servername");
    let ktls = parse_ktls_flag(s);

    if crt.is_some() && key.is_some() || server_name.is_some() {
        Ok(Some(TlsServerConf {
            crt: crt.map_or(String::new(), String::from),
            key: key.map_or(String::new(), String::from),
            ocsp: ocsp.map_or(String::new(), String::from),
            server_name: server_name.map_or(String::new(), String::from),
            ktls,
        }))
    } else {
        Err("tls: require cert and key or servername".to_string())
    }
}

#[cfg(feature = "tls")]
pub fn get_tls_server_conf(s: &str) -> Option<TlsServerConf> {
    try_get_tls_server_conf(s).unwrap_or_else(|e| panic!("{e}"))
}

#[cfg(test)]
#[cfg(any(feature = "ws", feature = "tls"))]
mod test {
    use super::*;

    #[test]
    #[cfg(feature = "ws")]
    fn ws_conf() {
        macro_rules! y {
            ( $( ($s:expr, $host: expr, $path: expr); )+ )=> {
                $(
                    assert_eq!(get_ws_conf($s), Some(WsConf{
                        host: String::from($host),
                        path: String::from($path),
                    }));
                )+
            }
        }

        y![
            ("ws;host=a.b.c;path=/", "a.b.c", "/");
            ("ws;host=a.b.c;path=/abc", "a.b.c", "/abc");
            ("ws;path=/abc;host=a.b.c", "a.b.c", "/abc");
            ("ws;path=/abc;host=a.b.c;", "a.b.c", "/abc");
        ];
    }

    #[test]
    #[cfg(feature = "tls")]
    fn tls_ktls_flags() {
        let c1 = get_tls_client_conf("tls;sni=a.b.c;insecure").unwrap();
        assert!(!c1.ktls);
        let c2 = get_tls_client_conf("tls;sni=a.b.c;insecure;no-ktls").unwrap();
        assert!(!c2.ktls);
        let c3 = get_tls_client_conf("tls;sni=a.b.c;ktls=false").unwrap();
        assert!(!c3.ktls);
        let c4 = get_tls_client_conf("tls;sni=a.b.c;ktls=true").unwrap();
        assert!(c4.ktls);
        let c5 = get_tls_client_conf("tls;sni=a.b.c;ktls").unwrap();
        assert!(c5.ktls);
        let s1 = get_tls_server_conf("tls;servername=a.b.c").unwrap();
        assert!(!s1.ktls);
        let s2 = get_tls_server_conf("tls;servername=a.b.c;ktls=0").unwrap();
        assert!(!s2.ktls);
        let s3 = get_tls_server_conf("tls;servername=a.b.c;ktls=1").unwrap();
        assert!(s3.ktls);
    }
}
