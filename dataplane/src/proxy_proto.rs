use std::fmt::Write as _;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const PROXY_STOP_POLL_SLICE: Duration = Duration::from_millis(50);

pub const V2_SIGNATURE: [u8; 12] = [0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a];
const V2_SIG_HI: u64 = u64::from_be_bytes([0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51]);
const V2_SIG_LO: u32 = u32::from_be_bytes([0x55, 0x49, 0x54, 0x0a]);
pub const PROXY_V1_MAX_LEN: usize = 107;
pub const PROXY_V2_MAX_PAYLOAD: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyHeaderBuf { pub buf: [u8; 108], pub len: usize }

impl ProxyHeaderBuf {
    #[inline(always)] pub fn as_slice(&self) -> &[u8] { &self.buf[..self.len] }
    #[inline(always)] pub fn is_empty(&self) -> bool { self.len == 0 }
}

struct StackBufWriter<'a> { buf: &'a mut [u8; 108], pos: usize }

impl<'a> StackBufWriter<'a> {
    #[inline(always)]
    fn push_bytes(&mut self, s: &[u8]) {
        let take = s.len().min(self.buf.len() - self.pos);
        self.buf[self.pos..self.pos + take].copy_from_slice(&s[..take]);
        self.pos += take;
    }
    #[inline(always)]
    fn push_u8_dec(&mut self, v: u8) {
        if v >= 100 { self.push_bytes(&[b'0' + (v / 100), b'0' + ((v / 10) % 10), b'0' + (v % 10)]); }
        else if v >= 10 { self.push_bytes(&[b'0' + (v / 10), b'0' + (v % 10)]); }
        else { self.push_bytes(&[b'0' + v]); }
    }
    #[inline(always)]
    fn push_u16_dec(&mut self, mut v: u16) {
        let (mut tmp, mut i) = ([0u8; 5], 5usize);
        loop { i -= 1; tmp[i] = b'0' + (v % 10) as u8; v /= 10; if v == 0 { break; } }
        self.push_bytes(&tmp[i..]);
    }
    #[inline(always)]
    fn push_ipv4(&mut self, ip: Ipv4Addr) {
        let o = ip.octets();
        self.push_u8_dec(o[0]); self.push_bytes(b"."); self.push_u8_dec(o[1]); self.push_bytes(b".");
        self.push_u8_dec(o[2]); self.push_bytes(b"."); self.push_u8_dec(o[3]);
    }
}

impl std::fmt::Write for StackBufWriter<'_> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result { self.push_bytes(s.as_bytes()); Ok(()) }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProxyProtocolInfo { pub source_ip: Option<IpAddr>, pub dest_ip: Option<IpAddr>, pub source_port: u16, pub dest_port: u16 }

impl ProxyProtocolInfo {
    pub fn from_stream(stream: &TcpStream) -> Self {
        let mut info = Self::default();
        if let Ok(p) = stream.peer_addr() { info.source_ip = Some(p.ip()); info.source_port = p.port(); }
        if let Ok(l) = stream.local_addr() { info.dest_ip = Some(l.ip()); info.dest_port = l.port(); }
        info
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedProxy<'a> { pub info: ProxyProtocolInfo, pub remainder: &'a [u8], pub consumed: bool }

#[inline(always)] fn matches_prefix(buf: &[u8], sig: &[u8]) -> bool { buf.starts_with(sig) || sig.starts_with(buf) }

#[inline(always)]
fn is_v2_sig(data: &[u8]) -> bool {
    data.len() >= 12
        && u64::from_be_bytes([data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7]]) == V2_SIG_HI
        && u32::from_be_bytes([data[8], data[9], data[10], data[11]]) == V2_SIG_LO
}

#[inline(always)]
fn parse_u16_strict(b: &[u8]) -> Option<u16> {
    if b.is_empty() || b.len() > 5 || (b.len() > 1 && b[0] == b'0') { return None; }
    let mut acc = 0u32;
    for &c in b { if !c.is_ascii_digit() { return None; } acc = acc * 10 + (c - b'0') as u32; }
    u16::try_from(acc).ok()
}

/// Zero-allocation slice parser for PROXY v1 & v2 with strict bounds/truncation/spoofing safety checks.
#[inline(always)]
pub fn parse_proxy_protocol_slice(data: &[u8]) -> Result<ParsedProxy<'_>, &'static str> {
    if is_v2_sig(data) { return parse_v2_slice(data); }
    if data.len() >= 6 && &data[..6] == b"PROXY " { return parse_v1_slice(data); }
    if !data.is_empty() && data.len() < 6 && b"PROXY ".starts_with(data) {
        return Err("incomplete proxy protocol v1 header");
    }
    if !data.is_empty() && data.len() < V2_SIGNATURE.len() && V2_SIGNATURE.starts_with(data) {
        return Err("incomplete proxy protocol v2 header");
    }
    Ok(ParsedProxy { info: ProxyProtocolInfo::default(), remainder: data, consumed: false })
}

fn parse_v1_slice(data: &[u8]) -> Result<ParsedProxy<'_>, &'static str> {
    let scan_end = data.len().min(PROXY_V1_MAX_LEN);
    let body_slice = &data[6..scan_end];
    let crlf = match crate::simd::find_byte(body_slice, b'\r') {
        Some(rel) => {
            if !crate::simd::all_in_ascii_range(&body_slice[..rel], 0x20, 0x7e) {
                return Err("invalid control byte in proxy protocol v1 header");
            }
            let pos = 6 + rel;
            if pos + 1 < scan_end {
                if data[pos + 1] == b'\n' {
                    Some(pos)
                } else {
                    return Err("invalid bare CR in proxy protocol v1 header");
                }
            } else {
                None
            }
        }
        None => {
            if !crate::simd::all_in_ascii_range(body_slice, 0x20, 0x7e) {
                return Err("invalid control byte in proxy protocol v1 header");
            }
            None
        }
    };
    let end = match crlf {
        Some(pos) => pos,
        None if data.len() >= PROXY_V1_MAX_LEN => return Err("oversized proxy protocol v1 header"),
        None => return Err("incomplete proxy protocol header"),
    };
    let rem = &data[end + 2..];
    let body = &data[6..end];
    if body == b"UNKNOWN" || body.starts_with(b"UNKNOWN ") {
        return Ok(ParsedProxy { info: ProxyProtocolInfo::default(), remainder: rem, consumed: true });
    }
    let (mut parts, mut count) = ([&b""[..]; 6], 0usize);
    for tok in data[..end].split(|&b| b == b' ') {
        if tok.is_empty() { return Err("invalid proxy protocol v1 spacing"); }
        if count < 6 { parts[count] = tok; }
        count += 1;
    }
    if count != 6 || parts[0] != b"PROXY" { return Err("unsupported proxy protocol header"); }
    let sport = parse_u16_strict(parts[4]).ok_or("invalid proxy protocol source port")?;
    let dport = parse_u16_strict(parts[5]).ok_or("invalid proxy protocol destination port")?;
    let src_s = std::str::from_utf8(parts[2]).map_err(|_| "invalid proxy protocol source ip")?;
    let dst_s = std::str::from_utf8(parts[3]).map_err(|_| "invalid proxy protocol dest ip")?;
    let (src_ip, dst_ip) = match parts[1] {
        b"TCP4" => (IpAddr::V4(src_s.parse::<Ipv4Addr>().map_err(|_| "invalid v1 tcp4 src")?), IpAddr::V4(dst_s.parse::<Ipv4Addr>().map_err(|_| "invalid v1 tcp4 dst")?)),
        b"TCP6" => (IpAddr::V6(src_s.parse::<Ipv6Addr>().map_err(|_| "invalid v1 tcp6 src")?), IpAddr::V6(dst_s.parse::<Ipv6Addr>().map_err(|_| "invalid v1 tcp6 dst")?)),
        _ => return Err("unsupported proxy protocol header"),
    };
    Ok(ParsedProxy { info: ProxyProtocolInfo { source_ip: Some(src_ip), dest_ip: Some(dst_ip), source_port: sport, dest_port: dport }, remainder: rem, consumed: true })
}

#[inline(always)]
fn parse_v2_slice(data: &[u8]) -> Result<ParsedProxy<'_>, &'static str> {
    if data.len() >= 13 {
        let vc = data[12];
        if vc >> 4 != 0x2 { return Err("invalid proxy protocol v2 version"); }
        let cmd = vc & 0x0f;
        if cmd > 0x1 { return Err("unsupported proxy protocol v2 command"); }
        if data.len() >= 14 && cmd == 0x1 && !matches!(data[13], 0x00 | 0x11 | 0x21) {
            return Err("unsupported proxy protocol v2 address family");
        }
    }
    if data.len() < 16 { return Err("incomplete proxy protocol v2 header"); }
    let vc = data[12];
    let (cmd, fam, length) = (vc & 0x0f, data[13], u16::from_be_bytes([data[14], data[15]]) as usize);
    if length > PROXY_V2_MAX_PAYLOAD { return Err("oversized proxy protocol v2 payload"); }
    if cmd == 0x1 {
        if fam == 0x11 && length < 12 { return Err("invalid proxy protocol v2 tcp4 payload"); }
        if fam == 0x21 && length < 36 { return Err("invalid proxy protocol v2 tcp6 payload"); }
    }
    if data.len() < 16 + length { return Err("incomplete proxy protocol v2 payload"); }
    let (p, rem) = (&data[16..16 + length], &data[16 + length..]);
    if cmd == 0x0 { return Ok(ParsedProxy { info: ProxyProtocolInfo::default(), remainder: rem, consumed: true }); }
    match fam {
        0x11 => {
            if p.len() < 12 { return Err("invalid proxy protocol v2 tcp4 payload"); }
            Ok(ParsedProxy {
                info: ProxyProtocolInfo {
                    source_ip: Some(IpAddr::V4(Ipv4Addr::new(p[0], p[1], p[2], p[3]))),
                    dest_ip: Some(IpAddr::V4(Ipv4Addr::new(p[4], p[5], p[6], p[7]))),
                    source_port: u16::from_be_bytes([p[8], p[9]]),
                    dest_port: u16::from_be_bytes([p[10], p[11]]),
                },
                remainder: rem, consumed: true,
            })
        }
        0x21 => {
            if p.len() < 36 { return Err("invalid proxy protocol v2 tcp6 payload"); }
            let (mut s16, mut d16) = ([0u8; 16], [0u8; 16]);
            s16.copy_from_slice(&p[0..16]); d16.copy_from_slice(&p[16..32]);
            Ok(ParsedProxy {
                info: ProxyProtocolInfo {
                    source_ip: Some(IpAddr::V6(Ipv6Addr::from(s16))),
                    dest_ip: Some(IpAddr::V6(Ipv6Addr::from(d16))),
                    source_port: u16::from_be_bytes([p[32], p[33]]),
                    dest_port: u16::from_be_bytes([p[34], p[35]]),
                },
                remainder: rem, consumed: true,
            })
        }
        0x00 => Ok(ParsedProxy { info: ProxyProtocolInfo::default(), remainder: rem, consumed: true }),
        _ => Err("unsupported proxy protocol v2 address family"),
    }
}

#[inline(always)] fn to_v4(ip: IpAddr) -> Option<Ipv4Addr> { match ip { IpAddr::V4(v4) => Some(v4), IpAddr::V6(v6) => v6.to_ipv4_mapped() } }
#[inline(always)] fn to_v6(ip: IpAddr) -> Ipv6Addr { match ip { IpAddr::V4(v4) => v4.to_ipv6_mapped(), IpAddr::V6(v6) => v6 } }

#[inline]
fn resolve_endpoints(info: &ProxyProtocolInfo, fb_src: Option<SocketAddr>, tgt_loc: Option<SocketAddr>, tgt_rem: Option<SocketAddr>) -> Option<(IpAddr, Option<IpAddr>, u16, u16)> {
    let (mut src, mut dst, mut sp, mut dp) = (info.source_ip, info.dest_ip, info.source_port, info.dest_port);
    if src.is_none() { if let Some(a) = fb_src { src = Some(a.ip()); sp = a.port(); } }
    if dst.is_none() { if let Some(a) = tgt_rem { dst = Some(a.ip()); dp = a.port(); } }
    if dp == 0 { dp = tgt_rem.map_or(0, |a| a.port()); }
    if sp == 0 { sp = fb_src.map_or(0, |a| a.port()); }
    if dst.is_none() { dst = tgt_loc.map(|a| a.ip()); }
    if sp == 0 || dp == 0 { return None; }
    Some((src?, dst, sp, dp))
}

#[inline]
pub fn encode_proxy_protocol_stack(version: u8, info: &ProxyProtocolInfo, fb_src: Option<SocketAddr>, tgt_loc: Option<SocketAddr>, tgt_rem: Option<SocketAddr>) -> ProxyHeaderBuf {
    let resolved = resolve_endpoints(info, fb_src, tgt_loc, tgt_rem);
    if version == 2 { encode_v2_stack(resolved) } else { encode_v1_stack(resolved) }
}

#[inline(always)]
pub fn encode_v2_stack(resolved: Option<(IpAddr, Option<IpAddr>, u16, u16)>) -> ProxyHeaderBuf {
    let mut buf = [0u8; 108];
    buf[..12].copy_from_slice(&V2_SIGNATURE);
    let Some((src, dst, sp, dp)) = resolved else { buf[12] = 0x20; return ProxyHeaderBuf { buf, len: 16 }; };
    if let (Some(s4), Some(d4)) = (to_v4(src), dst.map_or(Some(Ipv4Addr::LOCALHOST), to_v4)) {
        buf[12] = 0x21; buf[13] = 0x11; buf[15] = 12;
        buf[16..20].copy_from_slice(&s4.octets()); buf[20..24].copy_from_slice(&d4.octets());
        buf[24..26].copy_from_slice(&sp.to_be_bytes()); buf[26..28].copy_from_slice(&dp.to_be_bytes());
        return ProxyHeaderBuf { buf, len: 28 };
    }
    let (s6, d6) = (to_v6(src), dst.map_or(Ipv6Addr::LOCALHOST, to_v6));
    buf[12] = 0x21; buf[13] = 0x21; buf[15] = 36;
    buf[16..32].copy_from_slice(&s6.octets()); buf[32..48].copy_from_slice(&d6.octets());
    buf[48..50].copy_from_slice(&sp.to_be_bytes()); buf[50..52].copy_from_slice(&dp.to_be_bytes());
    ProxyHeaderBuf { buf, len: 52 }
}

#[inline]
pub fn encode_v1_stack(resolved: Option<(IpAddr, Option<IpAddr>, u16, u16)>) -> ProxyHeaderBuf {
    let mut buf = [0u8; 108];
    let mut w = StackBufWriter { buf: &mut buf, pos: 0 };
    let Some((src, dst, sp, dp)) = resolved else {
        w.push_bytes(b"PROXY UNKNOWN\r\n");
        let len = w.pos;
        return ProxyHeaderBuf { buf, len };
    };
    if let (Some(s4), Some(d4)) = (to_v4(src), dst.map_or(Some(Ipv4Addr::LOCALHOST), to_v4)) {
        w.push_bytes(b"PROXY TCP4 "); w.push_ipv4(s4); w.push_bytes(b" "); w.push_ipv4(d4);
        w.push_bytes(b" "); w.push_u16_dec(sp); w.push_bytes(b" "); w.push_u16_dec(dp); w.push_bytes(b"\r\n");
        let len = w.pos;
        return ProxyHeaderBuf { buf, len };
    }
    w.push_bytes(b"PROXY TCP6 ");
    let _ = write!(w, "{} ", to_v6(src));
    match dst {
        Some(ip) => match to_v4(ip) { Some(v4) => { w.push_bytes(b"::ffff:"); w.push_ipv4(v4); } None => { let _ = write!(w, "{}", to_v6(ip)); } },
        None => w.push_bytes(b"::1"),
    }
    w.push_bytes(b" "); w.push_u16_dec(sp); w.push_bytes(b" "); w.push_u16_dec(dp); w.push_bytes(b"\r\n");
    let len = w.pos;
    ProxyHeaderBuf { buf, len }
}

fn remaining_timeout(deadline: Instant) -> Result<Duration, String> {
    deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()).ok_or_else(|| "proxy protocol header read timed out".to_string())
}

fn read_more(mut stream: &TcpStream, deadline: Instant, limit: usize, buf: &mut Vec<u8>, stop: &AtomicBool) -> Result<(), String> {
    let mut tmp = [0u8; 256];
    loop {
        if stop.load(Ordering::Acquire) {
            return Err("proxy protocol read aborted".to_string());
        }
        let rem = remaining_timeout(deadline)?;
        let _ = stream.set_read_timeout(Some(rem.min(PROXY_STOP_POLL_SLICE)));
        let want = limit.min(256);
        let res = stream.read(&mut tmp[..want]);
        let _ = stream.set_read_timeout(None);
        match res {
            Ok(0) => return Err("incomplete proxy protocol v2 header".to_string()),
            Ok(n) => { buf.extend_from_slice(&tmp[..n]); return Ok(()); }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                if stop.load(Ordering::Acquire) {
                    return Err("proxy protocol read aborted".to_string());
                }
                let _ = remaining_timeout(deadline)?;
            }
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Err("incomplete proxy protocol v2 header".to_string()),
            Err(e) => return Err(e.to_string()),
        }
    }
}

fn has_invalid_v1_prefix_byte(buf: &[u8]) -> bool {
    if buf.len() <= 6 || !buf.starts_with(b"PROXY ") {
        return false;
    }
    let body = &buf[6..];
    if body[0] == b' ' {
        return true;
    }
    let mut first_space: Option<usize> = None;
    let mut space_count = 0usize;
    let mut trailing_cr_pos: Option<usize> = None;
    for (i, &b) in body.iter().enumerate() {
        match b {
            b' ' => {
                if first_space.is_none() {
                    first_space = Some(i);
                }
                space_count += 1;
            }
            b'\r' => {
                if let Some(&next) = body.get(i + 1) {
                    if next != b'\n' {
                        return true;
                    }
                    return false;
                }
                trailing_cr_pos = Some(i);
            }
            c if !(0x20..0x7f).contains(&c) => return true,
            _ => {}
        }
    }
    if let Some(sp) = first_space {
        let proto = &body[..sp];
        if !matches!(proto, b"TCP4" | b"TCP6" | b"UNKNOWN") {
            return true;
        }
        if proto != b"UNKNOWN" && (space_count > 4 || body.windows(2).any(|w| w == b"  ")) {
            return true;
        }
    } else if let Some(cr_pos) = trailing_cr_pos {
        if &body[..cr_pos] != b"UNKNOWN" {
            return true;
        }
    } else if ![b"TCP4".as_slice(), b"TCP6".as_slice(), b"UNKNOWN".as_slice()]
        .iter()
        .any(|p| p.starts_with(body))
    {
        return true;
    }
    false
}

fn is_v2_ready_without_read(buf: &[u8]) -> bool {
    if !is_v2_sig(buf) {
        return false;
    }
    if buf.len() >= 13 {
        let vc = buf[12];
        let cmd = vc & 0x0f;
        if (vc >> 4) != 0x2 || cmd > 0x1 {
            return true;
        }
        if buf.len() >= 14 && cmd == 0x1 && !matches!(buf[13], 0x00 | 0x11 | 0x21) {
            return true;
        }
    }
    if buf.len() < 16 {
        return false;
    }
    let vc = buf[12];
    let (cmd, fam, plen) = (vc & 0x0f, buf[13], u16::from_be_bytes([buf[14], buf[15]]) as usize);
    if plen > PROXY_V2_MAX_PAYLOAD {
        return true;
    }
    let valid_len = cmd == 0x0
        || match fam {
            0x11 => plen >= 12,
            0x21 => plen >= 36,
            0x00 => true,
            _ => false,
        };
    !valid_len || buf.len() >= 16 + plen
}

#[cfg(test)]
pub fn consume_proxy_protocol_from_stream(stream: &TcpStream, initial: &[u8], timeout: Duration) -> Result<(ProxyProtocolInfo, Vec<u8>, bool), String> {
    let no_stop = AtomicBool::new(false);
    consume_proxy_protocol_from_stream_with_stop(stream, initial, timeout, &no_stop)
}

#[cfg(test)]
pub fn consume_proxy_protocol_from_stream_with_stop(
    stream: &TcpStream,
    initial: &[u8],
    timeout: Duration,
    stop: &AtomicBool,
) -> Result<(ProxyProtocolInfo, Vec<u8>, bool), String> {
    consume_proxy_protocol_from_stream_deadline(stream, initial, Instant::now() + timeout, stop)
}

pub fn consume_proxy_protocol_from_stream_deadline(
    mut stream: &TcpStream,
    initial: &[u8],
    deadline: Instant,
    stop: &AtomicBool,
) -> Result<(ProxyProtocolInfo, Vec<u8>, bool), String> {
    if initial.is_empty() {
        return Ok((ProxyProtocolInfo::default(), Vec::new(), false));
    }
    let maybe_v1 = matches_prefix(initial, b"PROXY ");
    let maybe_v2 = !maybe_v1 && matches_prefix(initial, &V2_SIGNATURE);
    // Zero-alloc fast path when initial stack buffer already holds a complete or definitively invalid header
    // (or non-PROXY payload), avoiding an intermediate initial.to_vec() heap copy on 99%+ of connections.
    if !maybe_v1 && !maybe_v2 {
        return Ok((ProxyProtocolInfo::default(), initial.to_vec(), false));
    }
    let v1_ready = maybe_v1
        && initial.starts_with(b"PROXY ")
        && (initial.windows(2).any(|w| w == b"\r\n")
            || initial.len() >= PROXY_V1_MAX_LEN
            || has_invalid_v1_prefix_byte(initial));
    if v1_ready || (maybe_v2 && is_v2_ready_without_read(initial)) {
        let parsed = parse_proxy_protocol_slice(initial).map_err(str::to_string)?;
        let rem = if parsed.remainder.is_empty() { Vec::new() } else { parsed.remainder.to_vec() };
        return Ok((parsed.info, rem, parsed.consumed));
    }
    let mut buf = initial.to_vec();
    if maybe_v1 {
        let mut tmp = [0u8; PROXY_V1_MAX_LEN];
        while !buf.is_empty()
            && buf.len() < PROXY_V1_MAX_LEN
            && matches_prefix(&buf, b"PROXY ")
            && !buf.windows(2).any(|w| w == b"\r\n")
            && !has_invalid_v1_prefix_byte(&buf)
        {
            if stop.load(Ordering::Acquire) {
                return Err("proxy protocol read aborted".to_string());
            }
            let rem = remaining_timeout(deadline)?;
            let _ = stream.set_read_timeout(Some(rem.min(PROXY_STOP_POLL_SLICE)));
            let res = stream.read(&mut tmp[..PROXY_V1_MAX_LEN - buf.len()]);
            let _ = stream.set_read_timeout(None);
            match res {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                    if stop.load(Ordering::Acquire) {
                        return Err("proxy protocol read aborted".to_string());
                    }
                    if deadline.checked_duration_since(Instant::now()).is_none_or(|d| d.is_zero()) {
                        if buf.starts_with(b"PROXY ") && buf.windows(2).any(|w| w == b"\r\n") { break; }
                        if matches_prefix(&buf, b"PROXY ") { return Err("proxy protocol header read timed out".to_string()); }
                        break;
                    }
                }
                Err(e) => {
                    if buf.starts_with(b"PROXY ") && buf.windows(2).any(|w| w == b"\r\n") { break; }
                    if matches_prefix(&buf, b"PROXY ") { return Err(e.to_string()); }
                    break;
                }
            }
        }
    } else if maybe_v2 {
        while buf.len() < 16 && matches_prefix(&buf, &V2_SIGNATURE) {
            if buf.len() >= 13 && is_v2_sig(&buf) {
                let vc = buf[12];
                let cmd = vc & 0x0f;
                if (vc >> 4) != 0x2 || cmd > 0x1 {
                    break;
                }
                if buf.len() >= 14 && cmd == 0x1 && !matches!(buf[13], 0x00 | 0x11 | 0x21) {
                    break;
                }
            }
            read_more(stream, deadline, 16 - buf.len(), &mut buf, stop)?;
        }
        if buf.len() >= 16 && is_v2_sig(&buf) {
            let vc = buf[12];
            let (cmd, fam, plen) = (vc & 0x0f, buf[13], u16::from_be_bytes([buf[14], buf[15]]) as usize);
            if (vc >> 4) == 0x2 && cmd <= 0x1 {
                if plen > PROXY_V2_MAX_PAYLOAD { return Err("oversized proxy protocol v2 payload".to_string()); }
                let valid_len = cmd == 0x0
                    || match fam {
                        0x11 => plen >= 12,
                        0x21 => plen >= 36,
                        0x00 => true,
                        _ => false,
                    };
                if valid_len {
                    while buf.len() < 16 + plen { read_more(stream, deadline, 16 + plen - buf.len(), &mut buf, stop)?; }
                }
            }
        }
    }
    let parsed = parse_proxy_protocol_slice(&buf).map_err(str::to_string)?;
    let rem = if parsed.remainder.is_empty() { Vec::new() } else { parsed.remainder.to_vec() };
    Ok((parsed.info, rem, parsed.consumed))
}
