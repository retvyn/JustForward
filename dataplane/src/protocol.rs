use std::collections::BTreeMap;
use std::fmt::Write as _;

#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    UInt(u64),
    Float(f64),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn as_array(&self) -> Option<&[JsonValue]> {
        let Self::Array(v) = self else { return None };
        Some(v)
    }
    pub fn as_str(&self) -> Option<&str> {
        let Self::Str(s) = self else { return None };
        Some(s)
    }
    pub fn as_bool(&self) -> Option<bool> {
        let Self::Bool(b) = self else { return None };
        Some(*b)
    }
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(i) => Some(*i),
            Self::UInt(u) => i64::try_from(*u).ok(),
            Self::Float(f)
                if f.is_finite() && f.fract() == 0.0 && *f >= i64::MIN as f64 && *f < 9_223_372_036_854_775_808.0 =>
            {
                Some(*f as i64)
            }
            _ => None,
        }
    }
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Int(i) => u64::try_from(*i).ok(),
            Self::UInt(u) => Some(*u),
            Self::Float(f) if f.is_finite() && f.fract() == 0.0 && *f >= 0.0 && *f < 18_446_744_073_709_551_616.0 => {
                Some(*f as u64)
            }
            _ => None,
        }
    }
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        let Self::Object(m) = self else { return None };
        m.get(key)
    }
    pub fn str_or(&self, key: &str, default: &str) -> String {
        self.get(key).and_then(Self::as_str).unwrap_or(default).to_string()
    }
    pub fn i64_or(&self, key: &str, default: i64) -> i64 {
        self.get(key).and_then(Self::as_i64).unwrap_or(default)
    }
    pub fn u16_or(&self, key: &str) -> u16 {
        u16::try_from(self.i64_or(key, 0)).unwrap_or(0)
    }
    pub fn bool_or(&self, key: &str) -> bool {
        self.get(key).and_then(Self::as_bool).unwrap_or(false)
    }
}

const MAX_JSON_DEPTH: usize = 64;

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

#[inline]
fn is_json_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

impl<'a> JsonParser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }
    fn skip_ws(&mut self) {
        while self.peek().is_some_and(is_json_ws) {
            self.pos += 1;
        }
    }
    fn next_byte(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }
    fn skip_digits(&mut self) -> usize {
        let s = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        self.pos - s
    }

    fn parse_value(&mut self) -> Result<JsonValue, String> {
        self.skip_ws();
        match self.peek().ok_or_else(|| "unexpected end of json".to_string())? {
            b'{' => self
                .parse_delimited(b'}', BTreeMap::new(), |p, map| {
                    p.skip_ws();
                    if p.peek() != Some(b'"') {
                        return Err(format!("expected key at {}", p.pos));
                    }
                    let key = p.parse_string()?;
                    p.skip_ws();
                    if p.next_byte() != Some(b':') {
                        return Err(format!("expected ':' at {}", p.pos));
                    }
                    map.insert(key, p.parse_value()?);
                    Ok(())
                })
                .map(JsonValue::Object),
            b'[' => self
                .parse_delimited(b']', Vec::new(), |p, a| {
                    a.push(p.parse_value()?);
                    Ok(())
                })
                .map(JsonValue::Array),
            b'"' => self.parse_string().map(JsonValue::Str),
            b't' => self.parse_lit(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_lit(b"false", JsonValue::Bool(false)),
            b'n' => self.parse_lit(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            b => Err(format!("unexpected json byte 0x{:02x} at {}", b, self.pos)),
        }
    }

    fn parse_lit(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("invalid json literal at {}", self.pos))
        }
    }

    fn parse_delimited<T>(
        &mut self,
        close: u8,
        mut acc: T,
        mut item: impl FnMut(&mut Self, &mut T) -> Result<(), String>,
    ) -> Result<T, String> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err("json nesting too deep".to_string());
        }
        self.depth += 1;
        self.pos += 1;
        self.skip_ws();
        if self.peek() == Some(close) {
            self.pos += 1;
            self.depth -= 1;
            return Ok(acc);
        }
        loop {
            item(self, &mut acc)?;
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => {}
                Some(b) if b == close => break,
                _ => return Err(format!("expected ',' or '{}' at {}", close as char, self.pos)),
            }
        }
        self.depth -= 1;
        Ok(acc)
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let s = self
            .bytes
            .get(self.pos..self.pos.saturating_add(4))
            .filter(|b| b.len() == 4 && b.iter().all(u8::is_ascii_hexdigit))
            .and_then(|b| std::str::from_utf8(b).ok())
            .ok_or("invalid unicode escape")?;
        self.pos += 4;
        u16::from_str_radix(s, 16).map_err(|_| "invalid unicode escape".to_string())
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1;
        let (mut out, mut start) = (String::new(), self.pos);
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b'"' => {
                    out.push_str(std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| "invalid utf8")?);
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    out.push_str(std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| "invalid utf8")?);
                    self.pos += 1;
                    let ch = match self.next_byte().ok_or("truncated escape")? {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{0008}',
                        b'f' => '\u{000c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let code = self.parse_hex4()?;
                            let cp = if (0xD800..=0xDBFF).contains(&code) {
                                if !self.bytes[self.pos..].starts_with(b"\\u") {
                                    return Err("lone leading surrogate".into());
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err("invalid trailing surrogate".into());
                                }
                                0x10000 + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00))
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err("unexpected trailing surrogate".into());
                            } else {
                                code as u32
                            };
                            char::from_u32(cp).ok_or("invalid unicode codepoint")?
                        }
                        esc => return Err(format!("invalid escape \\{}", esc as char)),
                    };
                    out.push(ch);
                    start = self.pos;
                }
                b if b < 0x20 => return Err("unescaped control char in json string".into()),
                _ => self.pos += 1,
            }
        }
        Err("unterminated json string".into())
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(format!("invalid leading zero at {}", start));
                }
            }
            Some(b'1'..=b'9') => {
                self.skip_digits();
            }
            _ => return Err(format!("invalid json number at {}", start)),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if self.skip_digits() == 0 {
                return Err(format!("missing fractional digits at {}", start));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if self.skip_digits() == 0 {
                return Err(format!("missing exponent digits at {}", start));
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| "invalid number")?;
        if !is_float {
            if let Ok(i) = s.parse::<i64>() {
                return Ok(JsonValue::Int(i));
            }
            if let Ok(u) = s.parse::<u64>() {
                return Ok(JsonValue::UInt(u));
            }
        }
        s.parse::<f64>()
            .ok()
            .filter(|f| f.is_finite())
            .map(JsonValue::Float)
            .ok_or_else(|| format!("invalid number {}", s))
    }
}

pub fn parse_json(input: &str) -> Result<JsonValue, String> {
    let mut p = JsonParser { bytes: input.as_bytes(), pos: 0, depth: 0 };
    let val = p.parse_value()?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        Err(format!("trailing characters at {}", p.pos))
    } else {
        Ok(val)
    }
}

pub fn push_json_escaped(out: &mut String, s: &str) {
    out.push('"');
    let mut start = 0usize;
    for (i, &b) in s.as_bytes().iter().enumerate() {
        let esc = match b {
            b'"' => Some("\\\""),
            b'\\' => Some("\\\\"),
            b'\n' => Some("\\n"),
            b'\r' => Some("\\r"),
            b'\t' => Some("\\t"),
            c if c < 0x20 => {
                out.push_str(&s[start..i]);
                let _ = write!(out, "\\u{:04x}", c);
                start = i + 1;
                None
            }
            _ => None,
        };
        if let Some(seq) = esc {
            out.push_str(&s[start..i]);
            out.push_str(seq);
            start = i + 1;
        }
    }
    out.push_str(&s[start..]);
    out.push('"');
}

#[cfg(test)]
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    push_json_escaped(&mut out, s);
    out
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProtocolPolicy {
    pub block_http: bool,
    pub block_socks: bool,
    pub block_tls: bool,
}
impl ProtocolPolicy {
    #[inline]
    pub fn enabled(self) -> bool {
        self.block_http || self.block_socks || self.block_tls
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BalanceStrategy {
    Fallback,
    RoundRobin,
    Random,
    IpHash,
    Latency,
    LeastConn,
}

pub const MAX_BACKEND_WEIGHT: u32 = 1000;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GuardRuleSpec {
    pub rule_id: i64,
    pub tunnel_id: i64,
    pub listen_port: u16,
    pub bind_address: String,
    pub target_ip: String,
    pub target_port: u16,
    pub backup_targets: Vec<(String, u16)>,
    pub backend_port: u16,
    pub backend_forward_type: String,
    pub protocol: String,
    pub policy: ProtocolPolicy,
    pub proxy_protocol_receive: bool,
    pub proxy_protocol_send: bool,
    pub proxy_protocol_version: u8,
    pub limit_in: i64,
    pub limit_out: i64,
    pub rate_limit_scope: String,
    pub engine_mode: String,
    pub sockhash_map_path: String,
    pub sock_meta_map_path: String,
    pub mark_value: u32,
    pub interface_name: String,
    pub balance: String,
    pub udp_expect_reply: bool,
}

pub(crate) fn clean_host(host: &str) -> &str {
    host.trim().trim_start_matches('[').trim_end_matches(']')
}

impl GuardRuleSpec {
    pub fn guard_id(&self) -> String {
        format!("{}:{}", self.rule_id, self.listen_port)
    }
    pub fn is_justforward_sockmap(&self) -> bool {
        self.engine_mode.trim().eq_ignore_ascii_case("justforward_sockmap")
    }
    pub fn validate_balance_strategy(&self) -> Result<(), String> {
        if self.backup_targets.is_empty() {
            return Ok(());
        }
        let raw = self.balance.trim();
        if raw.is_empty() {
            return Ok(());
        }
        match raw.split(':').next().unwrap_or("").trim().to_ascii_lowercase().as_str() {
            "fallback" | "fifo" | "ha" | "failover" | "round_robin" | "roundrobin" | "round" | "rr" | "random"
            | "rand" | "ip_hash" | "iphash" | "hash" | "latency" | "least_latency" | "rtt" | "ewma" | "least_conn"
            | "leastconn" | "lc" | "p2c" => Ok(()),
            _ => Err(format!(
                "protocol guard does not support load-balance strategy {:?} for rule {}",
                self.balance, self.rule_id
            )),
        }
    }
    pub fn normalized_balance_strategy(&self) -> BalanceStrategy {
        match self.balance.trim().split(':').next().unwrap_or("").trim().to_ascii_lowercase().as_str() {
            "round_robin" | "roundrobin" | "round" | "rr" => BalanceStrategy::RoundRobin,
            "random" | "rand" => BalanceStrategy::Random,
            "ip_hash" | "iphash" | "hash" => BalanceStrategy::IpHash,
            "latency" | "least_latency" | "rtt" | "ewma" => BalanceStrategy::Latency,
            "least_conn" | "leastconn" | "lc" | "p2c" => BalanceStrategy::LeastConn,
            _ => BalanceStrategy::Fallback,
        }
    }
    pub fn parsed_balance_weights(&self, count: usize) -> Vec<u32> {
        let mut weights = vec![1u32; count];
        if let Some((_, rhs)) = self.balance.split_once(':') {
            for (slot, part) in weights.iter_mut().zip(rhs.split(',')) {
                if let Ok(v) = part.trim().parse::<u32>() {
                    if v > 0 {
                        *slot = v.min(MAX_BACKEND_WEIGHT);
                    }
                }
            }
        }
        weights
    }
    pub fn normalized_protocol(&self) -> &'static str {
        match self.protocol.trim().to_ascii_lowercase().as_str() {
            "udp" => "udp",
            "both" | "tcp+udp" | "tcp/udp" | "tcp_udp" | "tcpudp" => "both",
            _ => "tcp",
        }
    }
    pub fn tcp_enabled(&self) -> bool {
        self.normalized_protocol() != "udp"
    }
    pub fn udp_enabled(&self) -> bool {
        self.normalized_protocol() != "tcp"
    }
    pub fn normalized_proxy_version(&self) -> u8 {
        if self.proxy_protocol_version == 2 {
            2
        } else {
            1
        }
    }
    pub fn normalized_rate_scope(&self) -> String {
        let s = self.rate_limit_scope.trim().to_ascii_lowercase();
        if s.is_empty() {
            format!("guard:{}:{}", self.rule_id, self.listen_port)
        } else {
            s
        }
    }
    /// Signature of immutable listener/security/mode fields that require recreating the listener.
    /// Target addresses, backup targets, and load-balance strategy hot-swap in-place with zero drops.
    pub fn listener_signature(&self) -> String {
        let a = (self.rule_id, self.tunnel_id, self.listen_port, clean_host(&self.bind_address));
        let b = (self.backend_port, self.backend_forward_type.trim(), self.normalized_protocol(), self.policy);
        let c =
            (self.proxy_protocol_receive, self.proxy_protocol_send, self.normalized_proxy_version(), self.mark_value);
        let d = (
            self.engine_mode.trim(),
            self.sockhash_map_path.trim(),
            self.sock_meta_map_path.trim(),
            self.interface_name.trim(),
        );
        format!("{:?}", (a, b, c, d))
    }
    pub fn target_routing_signature(&self) -> String {
        format!(
            "{:?}",
            (
                clean_host(&self.target_ip),
                self.target_port,
                self.balance.trim(),
                &self.backup_targets,
                self.udp_expect_reply
            )
        )
    }
    #[cfg(test)]
    pub fn routing_signature(&self) -> String {
        format!("{}|{}", self.listener_signature(), self.target_routing_signature())
    }

    pub fn from_json(val: &JsonValue) -> Result<Self, String> {
        if !matches!(val, JsonValue::Object(_)) {
            return Err("guard spec must be a json object".to_string());
        }
        let raw_listen = val
            .get("listenPort")
            .and_then(JsonValue::as_i64)
            .filter(|&v| v > 0)
            .unwrap_or_else(|| val.i64_or("sourcePort", 0));
        let policy_obj = val.get("policy");
        let pf = |k: &str| policy_obj.is_some_and(|p| p.bool_or(k)) || val.bool_or(k);
        let backup_targets = val
            .get("backupTargets")
            .and_then(JsonValue::as_array)
            .into_iter()
            .flatten()
            .filter_map(|item| {
                let raw = item.str_or("targetIp", "");
                let ip = clean_host(&raw);
                let port = item.u16_or("targetPort");
                (!ip.is_empty() && port > 0).then(|| (ip.to_string(), port))
            })
            .collect();
        Ok(Self {
            rule_id: val.i64_or("ruleId", 0),
            tunnel_id: val.i64_or("tunnelId", 0),
            listen_port: u16::try_from(raw_listen).unwrap_or(0),
            bind_address: val.str_or("bindAddress", ""),
            target_ip: val.str_or("targetIp", "").trim().to_string(),
            target_port: val.u16_or("targetPort"),
            backup_targets,
            backend_port: val.u16_or("backendPort"),
            backend_forward_type: val.str_or("backendForwardType", ""),
            protocol: val.str_or("protocol", ""),
            policy: ProtocolPolicy {
                block_http: pf("blockHttp"),
                block_socks: pf("blockSocks"),
                block_tls: pf("blockTls"),
            },
            proxy_protocol_receive: val.bool_or("proxyProtocolReceive"),
            proxy_protocol_send: val.bool_or("proxyProtocolSend"),
            proxy_protocol_version: if val.i64_or("proxyProtocolVersion", 1) == 2 { 2 } else { 1 },
            limit_in: val.i64_or("limitIn", 0).max(0),
            limit_out: val.i64_or("limitOut", 0).max(0),
            rate_limit_scope: val.str_or("rateLimitScope", ""),
            engine_mode: val.str_or("engineMode", ""),
            sockhash_map_path: val.str_or("sockhashMapPath", ""),
            sock_meta_map_path: val.str_or("sockMetaMapPath", ""),
            mark_value: u32::try_from(val.i64_or("markValue", 0).max(0)).unwrap_or(0),
            interface_name: val.str_or("interfaceName", ""),
            balance: val.str_or("balance", ""),
            udp_expect_reply: val.bool_or("udpExpectReply"),
        })
    }
}

#[derive(Debug)]
pub enum Command {
    Apply { id: u64, guards: Vec<GuardRuleSpec> },
    Ping { id: u64 },
    Snapshot { id: u64 },
    Shutdown { id: u64 },
}

pub fn parse_command(line: &str) -> Result<Command, String> {
    let val = parse_json(line)?;
    if !matches!(val, JsonValue::Object(_)) {
        return Err("command must be a json object".to_string());
    }
    let op = val.get("op").and_then(JsonValue::as_str).ok_or("missing op")?;
    let id = match val.get("id") {
        None | Some(JsonValue::Null) => 0,
        Some(v) => v.as_u64().ok_or("invalid command id")?,
    };
    match op {
        "apply" => match val.get("guards") {
            None | Some(JsonValue::Null) => Ok(Command::Apply { id, guards: Vec::new() }),
            Some(JsonValue::Array(arr)) => {
                Ok(Command::Apply { id, guards: arr.iter().map(GuardRuleSpec::from_json).collect::<Result<_, _>>()? })
            }
            Some(_) => Err("guards must be an array".to_string()),
        },
        "ping" => Ok(Command::Ping { id }),
        "snapshot" => Ok(Command::Snapshot { id }),
        "shutdown" => Ok(Command::Shutdown { id }),
        other => Err(format!("unknown op {}", other)),
    }
}

#[derive(Debug, Clone)]
pub struct GuardTrafficStat {
    pub rule_id: i64,
    pub listen_port: u16,
    pub protocol: String,
    pub tcp_ready: bool,
    pub udp_ready: bool,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub connections: u64,
    pub epoch: String,
}

/// Best-effort extraction of top-level unsigned integer `"id"` from a possibly malformed JSON command line (Track C C-07).
pub fn extract_request_id(line: &str) -> u64 {
    let b = line.as_bytes();
    let ws = |mut i: usize| {
        while b.get(i).copied().is_some_and(is_json_ws) {
            i += 1;
        }
        i
    };
    let (mut i, mut depth, mut expect_key) = (ws(0), 0usize, false);
    if b.get(i) != Some(&b'{') {
        return 0;
    }
    while i < b.len() {
        match b[i] {
            b'{' => {
                depth += 1;
                expect_key = depth == 1;
            }
            b'[' => depth += 1,
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    break;
                }
            }
            b',' if depth == 1 => expect_key = true,
            b'"' => {
                let (start, mut esc) = (i + 1, false);
                i += 1;
                while i < b.len() && (esc || b[i] != b'"') {
                    esc = !esc && b[i] == b'\\';
                    i += 1;
                }
                if i >= b.len() {
                    break;
                }
                let is_id = depth == 1 && expect_key && &b[start..i] == b"id";
                if depth == 1 {
                    expect_key = false;
                }
                let j = ws(i + 1);
                if is_id && b.get(j) == Some(&b':') {
                    let ns = ws(j + 1);
                    let mut ne = ns;
                    while b.get(ne).is_some_and(u8::is_ascii_digit) {
                        ne += 1;
                    }
                    let valid = ne > ns
                        && !(ne - ns > 1 && b[ns] == b'0')
                        && b.get(ne).copied().is_none_or(|c| is_json_ws(c) || matches!(c, b',' | b'}'));
                    return if valid {
                        std::str::from_utf8(&b[ns..ne]).ok().and_then(|s| s.parse().ok()).unwrap_or(0)
                    } else {
                        0
                    };
                }
            }
            c if is_json_ws(c) => {}
            _ if depth == 1 => expect_key = false,
            _ => {}
        }
        i += 1;
    }
    0
}

pub fn format_ack(id: u64, ok: bool, active_guards: &[String], error: Option<&str>) -> String {
    let mut out = String::with_capacity(64 + active_guards.len() * 16 + error.map_or(0, |e| e.len() + 16));
    let _ = write!(out, "{{\"type\":\"ack\",\"id\":{},\"ok\":{},\"activeGuards\":[", id, ok);
    for (i, g) in active_guards.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_escaped(&mut out, g);
    }
    out.push(']');
    if let Some(e) = error {
        out.push_str(",\"error\":");
        push_json_escaped(&mut out, e);
    }
    out.push('}');
    out
}

pub fn format_stats(id: u64, guards: &[GuardTrafficStat]) -> String {
    let mut out = String::with_capacity(48 + guards.len().saturating_mul(160));
    let _ = write!(out, "{{\"type\":\"stats\",\"id\":{},\"guards\":[", id);
    for (i, g) in guards.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(out, "{{\"ruleId\":{},\"port\":{},\"protocol\":", g.rule_id, g.listen_port);
        push_json_escaped(&mut out, &g.protocol);
        let _ = write!(
            out,
            ",\"tcpReady\":{},\"udpReady\":{},\"in\":{},\"out\":{},\"conns\":{},\"epoch\":",
            g.tcp_ready, g.udp_ready, g.bytes_in, g.bytes_out, g.connections
        );
        push_json_escaped(&mut out, &g.epoch);
        out.push('}');
    }
    out.push_str("]}");
    out
}

pub fn format_blocked(rule_id: i64, tunnel_id: i64, listen_port: u16, proto: &str) -> String {
    let mut out = String::with_capacity(96 + proto.len());
    let _ = write!(
        out,
        "{{\"type\":\"blocked\",\"ruleId\":{},\"tunnelId\":{},\"listenPort\":{},\"protocol\":",
        rule_id, tunnel_id, listen_port
    );
    push_json_escaped(&mut out, proto);
    out.push('}');
    out
}
