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
    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> { if let JsonValue::Object(m) = self { Some(m) } else { None } }
    pub fn as_array(&self) -> Option<&[JsonValue]> { if let JsonValue::Array(v) = self { Some(v) } else { None } }
    pub fn as_str(&self) -> Option<&str> { if let JsonValue::Str(s) = self { Some(s.as_str()) } else { None } }
    pub fn as_bool(&self) -> Option<bool> { if let JsonValue::Bool(b) = self { Some(*b) } else { None } }
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            JsonValue::Int(i) => Some(*i),
            JsonValue::UInt(u) => i64::try_from(*u).ok(),
            JsonValue::Float(f)
                if f.is_finite()
                    && f.fract() == 0.0
                    && *f >= (i64::MIN as f64)
                    && *f < 9_223_372_036_854_775_808.0 =>
            {
                Some(*f as i64)
            }
            _ => None,
        }
    }
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            JsonValue::Int(i) => u64::try_from(*i).ok(),
            JsonValue::UInt(u) => Some(*u),
            JsonValue::Float(f)
                if f.is_finite()
                    && f.fract() == 0.0
                    && *f >= 0.0
                    && *f < 18_446_744_073_709_551_616.0 =>
            {
                Some(*f as u64)
            }
            _ => None,
        }
    }
    pub fn get(&self, key: &str) -> Option<&JsonValue> { self.as_object()?.get(key) }
    pub fn str_or(&self, key: &str, default: &str) -> String { self.get(key).and_then(JsonValue::as_str).unwrap_or(default).to_string() }
    pub fn i64_or(&self, key: &str, default: i64) -> i64 { self.get(key).and_then(JsonValue::as_i64).unwrap_or(default) }
    pub fn u16_or(&self, key: &str) -> u16 { u16::try_from(self.i64_or(key, 0)).unwrap_or(0) }
    pub fn bool_or(&self, key: &str) -> bool { self.get(key).and_then(JsonValue::as_bool).unwrap_or(false) }
}

const MAX_JSON_DEPTH: usize = 64;

struct JsonParser<'a> { bytes: &'a [u8], pos: usize, depth: usize }

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self { Self { bytes: input.as_bytes(), pos: 0, depth: 0 } }
    fn peek(&self) -> Option<u8> { self.bytes.get(self.pos).copied() }
    fn skip_ws(&mut self) { while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) { self.pos += 1; } }
    fn next_byte(&mut self) -> Option<u8> { let b = self.peek()?; self.pos += 1; Some(b) }

    fn parse_value(&mut self) -> Result<JsonValue, String> {
        self.skip_ws();
        let b = self.peek().ok_or_else(|| "unexpected end of json".to_string())?;
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(JsonValue::Str),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(format!("unexpected json byte 0x{:02x} at {}", b, self.pos)),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, String> {
        if self.bytes[self.pos..].starts_with(lit) { self.pos += lit.len(); Ok(val) }
        else { Err(format!("invalid json literal at {}", self.pos)) }
    }

    fn parse_delimited<T>(&mut self, close: u8, mut acc: T, mut item: impl FnMut(&mut Self, &mut T) -> Result<(), String>) -> Result<T, String> {
        if self.depth >= MAX_JSON_DEPTH { return Err("json nesting too deep".to_string()); }
        self.depth += 1; self.pos += 1; self.skip_ws();
        if self.peek() == Some(close) { self.pos += 1; self.depth -= 1; return Ok(acc); }
        loop {
            item(self, &mut acc)?;
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b) if b == close => break,
                _ => return Err(format!("expected ',' or '{}' at {}", close as char, self.pos)),
            }
        }
        self.depth -= 1;
        Ok(acc)
    }

    fn parse_object(&mut self) -> Result<JsonValue, String> {
        self.parse_delimited(b'}', BTreeMap::new(), |p, map| {
            p.skip_ws();
            if p.peek() != Some(b'"') { return Err(format!("expected key at {}", p.pos)); }
            let key = p.parse_string()?;
            p.skip_ws();
            if p.next_byte() != Some(b':') { return Err(format!("expected ':' at {}", p.pos)); }
            let val = p.parse_value()?;
            map.insert(key, val);
            Ok(())
        }).map(JsonValue::Object)
    }

    fn parse_array(&mut self) -> Result<JsonValue, String> {
        self.parse_delimited(b']', Vec::new(), |p, arr| { arr.push(p.parse_value()?); Ok(()) }).map(JsonValue::Array)
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let slice = self.pos.checked_add(4).and_then(|end| self.bytes.get(self.pos..end))
            .ok_or_else(|| "truncated unicode escape".to_string())?;
        if !slice.iter().all(u8::is_ascii_hexdigit) {
            return Err("invalid hex in unicode escape".to_string());
        }
        let s = std::str::from_utf8(slice).map_err(|_| "invalid utf8 in unicode escape".to_string())?;
        self.pos += 4;
        u16::from_str_radix(s, 16).map_err(|_| "invalid hex in unicode escape".to_string())
    }

    fn flush_utf8(&self, out: &mut String, start: usize) -> Result<(), String> {
        if self.pos > start {
            out.push_str(std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| "invalid utf8".to_string())?);
        }
        Ok(())
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1;
        let (mut out, mut start) = (String::new(), self.pos);
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b'"' => { self.flush_utf8(&mut out, start)?; self.pos += 1; return Ok(out); }
                b'\\' => {
                    self.flush_utf8(&mut out, start)?;
                    self.pos += 1;
                    match self.next_byte().ok_or_else(|| "truncated escape".to_string())? {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if !self.bytes[self.pos..].starts_with(b"\\u") {
                                    return Err("lone leading unicode surrogate escape".to_string());
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err("invalid trailing unicode surrogate escape".to_string());
                                }
                                let cp = 0x10000 + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                let ch = char::from_u32(cp)
                                    .ok_or_else(|| "invalid unicode surrogate codepoint".to_string())?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err("unexpected trailing unicode surrogate escape".to_string());
                            } else if let Some(ch) = char::from_u32(code as u32) {
                                out.push(ch);
                            } else {
                                return Err("invalid unicode codepoint".to_string());
                            }
                        }
                        esc => return Err(format!("invalid escape \\{}", esc as char)),
                    }
                    start = self.pos;
                }
                b if b < 0x20 => return Err("unescaped control char in json string".to_string()),
                _ => self.pos += 1,
            }
        }
        Err("unterminated json string".to_string())
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') { self.pos += 1; }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(format!("invalid leading zero in json number at {}", start));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) { self.pos += 1; }
            }
            _ => return Err(format!("invalid json number at {}", start)),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            let frac_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) { self.pos += 1; }
            if self.pos == frac_start {
                return Err(format!("missing fractional digits in json number at {}", start));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) { self.pos += 1; }
            let exp_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) { self.pos += 1; }
            if self.pos == exp_start {
                return Err(format!("missing exponent digits in json number at {}", start));
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| "invalid number".to_string())?;
        if !is_float {
            if let Ok(i) = s.parse::<i64>() { return Ok(JsonValue::Int(i)); }
            if let Ok(u) = s.parse::<u64>() { return Ok(JsonValue::UInt(u)); }
        }
        let f = s.parse::<f64>().map_err(|_| format!("invalid json number {}", s))?;
        if !f.is_finite() {
            return Err(format!("json number out of range {}", s));
        }
        Ok(JsonValue::Float(f))
    }
}

pub fn parse_json(input: &str) -> Result<JsonValue, String> {
    let mut p = JsonParser::new(input);
    let val = p.parse_value()?;
    p.skip_ws();
    if p.pos != p.bytes.len() { return Err(format!("trailing characters at {}", p.pos)); }
    Ok(val)
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => { let _ = write!(out, "\\u{:04x}", c as u32); }
            c => out.push(c),
        }
    }
    out.push('"');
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
    pub fn enabled(self) -> bool { self.block_http || self.block_socks || self.block_tls }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BalanceStrategy {
    Fallback,
    RoundRobin,
    Random,
    IpHash,
}

#[derive(Debug, Clone, PartialEq, Eq)]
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
}

impl GuardRuleSpec {
    pub fn guard_id(&self) -> String { format!("{}:{}", self.rule_id, self.listen_port) }
    pub fn is_justforward_sockmap(&self) -> bool {
        self.engine_mode.trim().eq_ignore_ascii_case("justforward_sockmap")
    }
    pub fn normalized_balance_strategy(&self) -> BalanceStrategy {
        let raw = self.balance.trim();
        let head = raw.split(':').next().unwrap_or("").trim().to_ascii_lowercase();
        match head.as_str() {
            "round_robin" | "roundrobin" | "round" | "rr" => BalanceStrategy::RoundRobin,
            "random" | "rand" => BalanceStrategy::Random,
            "ip_hash" | "iphash" | "hash" => BalanceStrategy::IpHash,
            _ => BalanceStrategy::Fallback,
        }
    }
    pub fn normalized_protocol(&self) -> &'static str {
        match self.protocol.trim().to_ascii_lowercase().as_str() {
            "udp" => "udp",
            "both" | "tcp+udp" | "tcp/udp" | "tcp_udp" | "tcpudp" => "both",
            _ => "tcp",
        }
    }
    pub fn tcp_enabled(&self) -> bool { self.normalized_protocol() != "udp" }
    pub fn udp_enabled(&self) -> bool { self.normalized_protocol() != "tcp" }
    pub fn clean_bind_address(&self) -> String {
        self.bind_address.trim().trim_start_matches('[').trim_end_matches(']').to_string()
    }
    pub fn normalized_proxy_version(&self) -> u8 { if self.proxy_protocol_version == 2 { 2 } else { 1 } }
    pub fn normalized_rate_scope(&self) -> String {
        let s = self.rate_limit_scope.trim().to_ascii_lowercase();
        if !s.is_empty() { s } else { format!("guard:{}:{}", self.rule_id, self.listen_port) }
    }
    pub fn routing_signature(&self) -> String {
        let mut s = format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            self.rule_id, self.tunnel_id, self.listen_port, self.clean_bind_address(),
            self.target_ip, self.target_port, self.backend_port, self.backend_forward_type.trim(),
            self.normalized_protocol(), self.policy.block_http, self.policy.block_socks,
            self.policy.block_tls, self.proxy_protocol_receive, self.proxy_protocol_send,
            self.normalized_proxy_version(), self.engine_mode.trim(), self.sockhash_map_path.trim(),
            self.sock_meta_map_path.trim(), self.mark_value, self.interface_name.trim(), self.balance.trim()
        );
        for (h, p) in &self.backup_targets { let _ = write!(s, ",{}:{}", h, p); }
        s
    }

    pub fn from_json(val: &JsonValue) -> Result<Self, String> {
        if val.as_object().is_none() {
            return Err("guard spec must be a json object".to_string());
        }
        let raw_listen = val.get("listenPort").and_then(JsonValue::as_i64).filter(|&v| v > 0)
            .unwrap_or_else(|| val.i64_or("sourcePort", 0));
        let policy_obj = val.get("policy");
        let pf = |k: &str| policy_obj.is_some_and(|p| p.bool_or(k)) || val.bool_or(k);
        let mut backup_targets = Vec::new();
        if let Some(arr) = val.get("backupTargets").and_then(JsonValue::as_array) {
            for item in arr {
                let raw_ip = item.str_or("targetIp", "");
                let ip = raw_ip.trim().trim_start_matches('[').trim_end_matches(']').to_string();
                let port = item.u16_or("targetPort");
                if !ip.is_empty() && port > 0 { backup_targets.push((ip, port)); }
            }
        }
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
            policy: ProtocolPolicy { block_http: pf("blockHttp"), block_socks: pf("blockSocks"), block_tls: pf("blockTls") },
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
    if val.as_object().is_none() {
        return Err("command must be a json object".to_string());
    }
    let op = val.get("op").and_then(JsonValue::as_str).ok_or_else(|| "missing op".to_string())?;
    let id = match val.get("id") {
        None | Some(JsonValue::Null) => 0,
        Some(v) => v.as_u64().ok_or_else(|| "invalid command id".to_string())?,
    };
    match op {
        "apply" => {
            let mut guards = Vec::new();
            match val.get("guards") {
                None | Some(JsonValue::Null) => {}
                Some(JsonValue::Array(arr)) => {
                    for item in arr { guards.push(GuardRuleSpec::from_json(item)?); }
                }
                Some(_) => return Err("guards must be an array".to_string()),
            }
            Ok(Command::Apply { id, guards })
        }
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

pub fn format_ack(id: u64, ok: bool, active_guards: &[String], error: Option<&str>) -> String {
    let mut out = format!("{{\"type\":\"ack\",\"id\":{},\"ok\":{},\"activeGuards\":[", id, ok);
    for (i, g) in active_guards.iter().enumerate() {
        if i > 0 { out.push(','); }
        out.push_str(&json_escape(g));
    }
    out.push(']');
    if let Some(e) = error { let _ = write!(out, ",\"error\":{}", json_escape(e)); }
    out.push('}');
    out
}

pub fn format_stats(id: u64, guards: &[GuardTrafficStat]) -> String {
    let mut out = format!("{{\"type\":\"stats\",\"id\":{},\"guards\":[", id);
    for (i, g) in guards.iter().enumerate() {
        if i > 0 { out.push(','); }
        let _ = write!(
            out,
            "{{\"ruleId\":{},\"port\":{},\"protocol\":{},\"tcpReady\":{},\"udpReady\":{},\"in\":{},\"out\":{},\"conns\":{},\"epoch\":{}}}",
            g.rule_id, g.listen_port, json_escape(&g.protocol), g.tcp_ready, g.udp_ready,
            g.bytes_in, g.bytes_out, g.connections, json_escape(&g.epoch)
        );
    }
    out.push_str("]}");
    out
}

pub fn format_blocked(rule_id: i64, tunnel_id: i64, listen_port: u16, proto: &str) -> String {
    format!("{{\"type\":\"blocked\",\"ruleId\":{},\"tunnelId\":{},\"listenPort\":{},\"protocol\":{}}}", rule_id, tunnel_id, listen_port, json_escape(proto))
}
