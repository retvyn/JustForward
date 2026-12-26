use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const V2_SIGNATURE: [u8; 12] = [0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a];
const V2_SIG_HI: u64 = u64::from_be_bytes([0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51]);
const V2_SIG_LO: u32 = u32::from_be_bytes([0x55, 0x49, 0x54, 0x0a]);
pub const PROXY_V1_MAX_LEN: usize = 107;
pub const PROXY_V2_MAX_PAYLOAD: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyHeaderBuf {
    pub buf: [u8; 108],
    pub len: usize,
}

impl ProxyHeaderBuf {
    #[inline(always)]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProxyProtocolInfo {
    pub source_ip: Option<IpAddr>,
    pub dest_ip: Option<IpAddr>,
    pub source_port: u16,
    pub dest_port: u16,
}

impl ProxyProtocolInfo {
    #[inline]
    pub fn from_peer(peer: SocketAddr, local: Option<SocketAddr>) -> Self {
        Self {
            source_ip: Some(peer.ip()),
            source_port: peer.port(),
            dest_ip: local.map(|l| l.ip()),
            dest_port: local.map_or(0, |l| l.port()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedProxy<'a> {
    pub info: ProxyProtocolInfo,
    pub remainder: &'a [u8],
    pub consumed: bool,
}

#[inline(always)]
fn is_v2_sig(data: &[u8]) -> bool {
    data.len() >= 12
        && u64::from_be_bytes([data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7]]) == V2_SIG_HI
        && u32::from_be_bytes([data[8], data[9], data[10], data[11]]) == V2_SIG_LO
}

#[inline(always)]
fn parse_u16_strict(b: &[u8]) -> Option<u16> {
    if b.is_empty() || b.len() > 5 || (b.len() > 1 && b[0] == b'0') {
        return None;
    }
    let mut acc = 0u32;
    for &c in b {
        if !c.is_ascii_digit() {
            return None;
        }
        acc = acc * 10 + (c - b'0') as u32;
    }
    u16::try_from(acc).ok()
}

/// Validates an incomplete v1 body whose bytes before any trailing `\r` are already verified printable ASCII.
fn has_invalid_v1_prefix(body: &[u8]) -> bool {
    if body.is_empty() {
        return false;
    }
    if body[0] == b' ' {
        return true;
    }
    let trimmed = body.strip_suffix(b"\r").unwrap_or(body);
    let has_trailing_cr = trimmed.len() != body.len();
    match crate::simd::find_byte(trimmed, b' ') {
        Some(sp) => {
            let proto = &trimmed[..sp];
            if !matches!(proto, b"TCP4" | b"TCP6" | b"UNKNOWN") {
                return true;
            }
            proto != b"UNKNOWN"
                && (trimmed.iter().filter(|&&b| b == b' ').count() > 4 || trimmed.windows(2).any(|w| w == b"  "))
        }
        None if has_trailing_cr => trimmed != b"UNKNOWN",
        None => ![b"TCP4".as_slice(), b"TCP6".as_slice(), b"UNKNOWN".as_slice()].iter().any(|p| p.starts_with(trimmed)),
    }
}

/// Zero-allocation slice parser for PROXY v1 & v2 with strict bounds/truncation/spoofing safety checks.
#[inline(always)]
pub fn parse_proxy_protocol_slice(data: &[u8]) -> Result<ParsedProxy<'_>, &'static str> {
    if is_v2_sig(data) {
        return parse_v2_slice(data);
    }
    if data.len() >= 6 && &data[..6] == b"PROXY " {
        return parse_v1_slice(data);
    }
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
            if pos + 1 >= scan_end {
                None
            } else if data[pos + 1] == b'\n' {
                Some(pos)
            } else {
                return Err("invalid bare CR in proxy protocol v1 header");
            }
        }
        None if crate::simd::all_in_ascii_range(body_slice, 0x20, 0x7e) => None,
        None => return Err("invalid control byte in proxy protocol v1 header"),
    };
    let end = match crlf {
        Some(pos) => pos,
        None if data.len() >= PROXY_V1_MAX_LEN => return Err("oversized proxy protocol v1 header"),
        None if has_invalid_v1_prefix(body_slice) => return Err("invalid proxy protocol v1 header"),
        None => return Err("incomplete proxy protocol header"),
    };
    let (body, rem) = (&data[6..end], &data[end + 2..]);
    if body == b"UNKNOWN" || body.starts_with(b"UNKNOWN ") {
        return Ok(ParsedProxy { info: ProxyProtocolInfo::default(), remainder: rem, consumed: true });
    }
    let (mut parts, mut count) = ([&b""[..]; 6], 0usize);
    for tok in data[..end].split(|&b| b == b' ') {
        if tok.is_empty() {
            return Err("invalid proxy protocol v1 spacing");
        }
        if count < 6 {
            parts[count] = tok;
        }
        count += 1;
    }
    if count != 6 || parts[0] != b"PROXY" {
        return Err("unsupported proxy protocol header");
    }
    let sport = parse_u16_strict(parts[4]).ok_or("invalid proxy protocol source port")?;
    let dport = parse_u16_strict(parts[5]).ok_or("invalid proxy protocol destination port")?;
    let src_s = std::str::from_utf8(parts[2]).map_err(|_| "invalid proxy protocol source ip")?;
    let dst_s = std::str::from_utf8(parts[3]).map_err(|_| "invalid proxy protocol dest ip")?;
    let (src_ip, dst_ip) = match parts[1] {
        b"TCP4" => (
            IpAddr::V4(src_s.parse::<Ipv4Addr>().map_err(|_| "invalid v1 tcp4 src")?),
            IpAddr::V4(dst_s.parse::<Ipv4Addr>().map_err(|_| "invalid v1 tcp4 dst")?),
        ),
        b"TCP6" => (
            IpAddr::V6(src_s.parse::<Ipv6Addr>().map_err(|_| "invalid v1 tcp6 src")?),
            IpAddr::V6(dst_s.parse::<Ipv6Addr>().map_err(|_| "invalid v1 tcp6 dst")?),
        ),
        _ => return Err("unsupported proxy protocol header"),
    };
    Ok(ParsedProxy {
        info: ProxyProtocolInfo {
            source_ip: Some(src_ip),
            dest_ip: Some(dst_ip),
            source_port: sport,
            dest_port: dport,
        },
        remainder: rem,
        consumed: true,
    })
}

#[inline(always)]
fn parse_v2_slice(data: &[u8]) -> Result<ParsedProxy<'_>, &'static str> {
    if data.len() >= 13 {
        let vc = data[12];
        if vc >> 4 != 0x2 {
            return Err("invalid proxy protocol v2 version");
        }
        let cmd = vc & 0x0f;
        if cmd > 0x1 {
            return Err("unsupported proxy protocol v2 command");
        }
        if data.len() >= 14 && cmd == 0x1 && !matches!(data[13], 0x00 | 0x11 | 0x21) {
            return Err("unsupported proxy protocol v2 address family");
        }
    }
    if data.len() < 16 {
        return Err("incomplete proxy protocol v2 header");
    }
    let (cmd, fam, length) = (data[12] & 0x0f, data[13], u16::from_be_bytes([data[14], data[15]]) as usize);
    if length > PROXY_V2_MAX_PAYLOAD {
        return Err("oversized proxy protocol v2 payload");
    }
    if cmd == 0x1 && ((fam == 0x11 && length < 12) || (fam == 0x21 && length < 36)) {
        return Err(if fam == 0x11 {
            "invalid proxy protocol v2 tcp4 payload"
        } else {
            "invalid proxy protocol v2 tcp6 payload"
        });
    }
    if data.len() < 16 + length {
        return Err("incomplete proxy protocol v2 payload");
    }
    let (p, rem) = (&data[16..16 + length], &data[16 + length..]);
    if cmd == 0x0 {
        return Ok(ParsedProxy { info: ProxyProtocolInfo::default(), remainder: rem, consumed: true });
    }
    match fam {
        0x11 => {
            if p.len() < 12 {
                return Err("invalid proxy protocol v2 tcp4 payload");
            }
            Ok(ParsedProxy {
                info: ProxyProtocolInfo {
                    source_ip: Some(IpAddr::V4(Ipv4Addr::new(p[0], p[1], p[2], p[3]))),
                    dest_ip: Some(IpAddr::V4(Ipv4Addr::new(p[4], p[5], p[6], p[7]))),
                    source_port: u16::from_be_bytes([p[8], p[9]]),
                    dest_port: u16::from_be_bytes([p[10], p[11]]),
                },
                remainder: rem,
                consumed: true,
            })
        }
        0x21 => {
            if p.len() < 36 {
                return Err("invalid proxy protocol v2 tcp6 payload");
            }
            let (mut s16, mut d16) = ([0u8; 16], [0u8; 16]);
            s16.copy_from_slice(&p[0..16]);
            d16.copy_from_slice(&p[16..32]);
            Ok(ParsedProxy {
                info: ProxyProtocolInfo {
                    source_ip: Some(IpAddr::V6(Ipv6Addr::from(s16))),
                    dest_ip: Some(IpAddr::V6(Ipv6Addr::from(d16))),
                    source_port: u16::from_be_bytes([p[32], p[33]]),
                    dest_port: u16::from_be_bytes([p[34], p[35]]),
                },
                remainder: rem,
                consumed: true,
            })
        }
        0x00 => Ok(ParsedProxy { info: ProxyProtocolInfo::default(), remainder: rem, consumed: true }),
        _ => Err("unsupported proxy protocol v2 address family"),
    }
}

#[inline(always)]
fn to_v4(ip: IpAddr) -> Option<Ipv4Addr> {
    match ip {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    }
}

#[inline(always)]
fn to_v6(ip: IpAddr) -> Ipv6Addr {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    }
}

#[inline]
fn resolve_endpoints(
    info: &ProxyProtocolInfo,
    fb_src: Option<SocketAddr>,
    tgt_loc: Option<SocketAddr>,
    tgt_rem: Option<SocketAddr>,
) -> Option<(IpAddr, Option<IpAddr>, u16, u16)> {
    let (src, sp) = match info.source_ip {
        Some(ip) => (Some(ip), if info.source_port != 0 { info.source_port } else { fb_src.map_or(0, |a| a.port()) }),
        None => (fb_src.map(|a| a.ip()), fb_src.map_or(info.source_port, |a| a.port())),
    };
    let (dst, dp) = match info.dest_ip {
        Some(ip) => (Some(ip), if info.dest_port != 0 { info.dest_port } else { tgt_rem.map_or(0, |a| a.port()) }),
        None => (tgt_rem.or(tgt_loc).map(|a| a.ip()), tgt_rem.map_or(info.dest_port, |a| a.port())),
    };
    (sp != 0 && dp != 0).then_some((src?, dst, sp, dp))
}

#[inline]
pub fn encode_proxy_protocol_stack(
    version: u8,
    info: &ProxyProtocolInfo,
    fb_src: Option<SocketAddr>,
    tgt_loc: Option<SocketAddr>,
    tgt_rem: Option<SocketAddr>,
) -> ProxyHeaderBuf {
    let resolved = resolve_endpoints(info, fb_src, tgt_loc, tgt_rem);
    if version == 2 {
        encode_v2_stack(resolved)
    } else {
        encode_v1_stack(resolved)
    }
}

#[inline(always)]
pub fn encode_v2_stack(resolved: Option<(IpAddr, Option<IpAddr>, u16, u16)>) -> ProxyHeaderBuf {
    let mut buf = [0u8; 108];
    buf[..12].copy_from_slice(&V2_SIGNATURE);
    let Some((src, dst, sp, dp)) = resolved else {
        buf[12] = 0x20;
        return ProxyHeaderBuf { buf, len: 16 };
    };
    if let (Some(s4), Some(d4)) = (to_v4(src), dst.map_or(Some(Ipv4Addr::LOCALHOST), to_v4)) {
        buf[12] = 0x21;
        buf[13] = 0x11;
        buf[15] = 12;
        buf[16..20].copy_from_slice(&s4.octets());
        buf[20..24].copy_from_slice(&d4.octets());
        buf[24..26].copy_from_slice(&sp.to_be_bytes());
        buf[26..28].copy_from_slice(&dp.to_be_bytes());
        return ProxyHeaderBuf { buf, len: 28 };
    }
    buf[12] = 0x21;
    buf[13] = 0x21;
    buf[15] = 36;
    buf[16..32].copy_from_slice(&to_v6(src).octets());
    buf[32..48].copy_from_slice(&dst.map_or(Ipv6Addr::LOCALHOST, to_v6).octets());
    buf[48..50].copy_from_slice(&sp.to_be_bytes());
    buf[50..52].copy_from_slice(&dp.to_be_bytes());
    ProxyHeaderBuf { buf, len: 52 }
}

#[inline]
pub fn encode_v1_stack(resolved: Option<(IpAddr, Option<IpAddr>, u16, u16)>) -> ProxyHeaderBuf {
    let mut buf = [0u8; 108];
    let total = buf.len();
    let mut cur: &mut [u8] = &mut buf;
    match resolved {
        None => {
            let _ = cur.write_all(b"PROXY UNKNOWN\r\n");
        }
        Some((src, dst, sp, dp)) => {
            if let (Some(s4), Some(d4)) = (to_v4(src), dst.map_or(Some(Ipv4Addr::LOCALHOST), to_v4)) {
                let _ = write!(cur, "PROXY TCP4 {} {} {} {}\r\n", s4, d4, sp, dp);
            } else {
                let _ = write!(
                    cur,
                    "PROXY TCP6 {} {} {} {}\r\n",
                    to_v6(src),
                    dst.map_or(Ipv6Addr::LOCALHOST, to_v6),
                    sp,
                    dp
                );
            }
        }
    }
    let len = total - cur.len();
    ProxyHeaderBuf { buf, len }
}
