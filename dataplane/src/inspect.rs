use crate::protocol::ProtocolPolicy;

pub const SAMPLE_MAX_BYTES: usize = 512;
pub const TLS_MIN_RECORD_SIZE: usize = 64;
pub const SOCKS5_MAX_METHODS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetectedProtocol {
    Unknown,
    Http,
    Tls,
    Socks4,
    Socks5,
    Ssh,
    BitTorrent,
}

impl DetectedProtocol {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Http => "http",
            Self::Tls => "tls",
            Self::Socks4 | Self::Socks5 => "socks",
            Self::Ssh => "ssh",
            Self::BitTorrent => "bittorrent",
        }
    }
}

const W_GET: u32 = u32::from_be_bytes(*b"GET ");
const W_POST: u32 = u32::from_be_bytes(*b"POST");
const W_PUT: u32 = u32::from_be_bytes(*b"PUT ");
const W_HEAD: u32 = u32::from_be_bytes(*b"HEAD");
const W_DELE: u32 = u32::from_be_bytes(*b"DELE");
const W_OPTI: u32 = u32::from_be_bytes(*b"OPTI");
const W_PATC: u32 = u32::from_be_bytes(*b"PATC");
const W_CONN: u32 = u32::from_be_bytes(*b"CONN");
const W_TRAC: u32 = u32::from_be_bytes(*b"TRAC");
const W_PRI: u32 = u32::from_be_bytes(*b"PRI ");
const W_SSH_PFX: u32 = u32::from_be_bytes(*b"SSH-");
const W_BT0: u64 = u64::from_be_bytes(*b"\x13BitTorr");
const W_BT1: u64 = u64::from_be_bytes(*b"ent prot");
const W_BT2: u32 = u32::from_be_bytes(*b"ocol");

// 256-byte O(1) first-byte dispatch table: 0=none, 1=TLS, 2=SOCKS5, 3=SOCKS4, 4=BT, 5=SSH, 6=HTTP candidate.
const FIRST_BYTE_CLASS: [u8; 256] = {
    let mut t = [0u8; 256];
    t[0x16] = 1;
    t[0x05] = 2;
    t[0x04] = 3;
    t[0x13] = 4;
    t[b'S' as usize] = 5;
    t[b'G' as usize] = 6;
    t[b'P' as usize] = 6;
    t[b'H' as usize] = 6;
    t[b'D' as usize] = 6;
    t[b'O' as usize] = 6;
    t[b'C' as usize] = 6;
    t[b'T' as usize] = 6;
    t
};

#[inline(always)]
fn is_http_word(w: u32) -> bool {
    (w == W_GET)
        | (w == W_POST)
        | (w == W_PUT)
        | (w == W_HEAD)
        | (w == W_DELE)
        | (w == W_OPTI)
        | (w == W_PATC)
        | (w == W_CONN)
        | (w == W_TRAC)
        | (w == W_PRI)
}

/// Branchless single-pass first-bytes protocol classifier (O(1) table + u32/u64 word match, zero heap allocs).
#[inline(always)]
pub fn classify_first_bytes(data: &[u8]) -> DetectedProtocol {
    let len = data.len();
    if len < 2 {
        return DetectedProtocol::Unknown;
    }
    match FIRST_BYTE_CLASS[data[0] as usize] {
        0 => DetectedProtocol::Unknown,
        1 if detect_tls_protocol(data) => DetectedProtocol::Tls,
        2 if detect_socks5_methods_bits(data).is_some() => DetectedProtocol::Socks5,
        3 if check_socks4(data, false) => DetectedProtocol::Socks4,
        4 if len >= 20 => {
            let q0 = u64::from_be_bytes([data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7]]);
            let q1 = u64::from_be_bytes([data[8], data[9], data[10], data[11], data[12], data[13], data[14], data[15]]);
            let tail = u32::from_be_bytes([data[16], data[17], data[18], data[19]]);
            if (q0 == W_BT0) & (q1 == W_BT1) & (tail == W_BT2) {
                DetectedProtocol::BitTorrent
            } else {
                DetectedProtocol::Unknown
            }
        }
        5 if len >= 8
            && u32::from_be_bytes([data[0], data[1], data[2], data[3]]) == W_SSH_PFX
            && matches!(data[4], b'1' | b'2')
            && data[5] == b'.' =>
        {
            DetectedProtocol::Ssh
        }
        6 if len >= 4
            && is_http_word(u32::from_be_bytes([data[0], data[1], data[2], data[3]]))
            && detect_http_protocol(data) =>
        {
            DetectedProtocol::Http
        }
        _ => DetectedProtocol::Unknown,
    }
}

const FLAG_CLIENT_DONE: u8 = 1 << 0;
const FLAG_SOCKS_RULED_OUT: u8 = 1 << 1;
const FLAG_SOCKS_CANDIDATE: u8 = 1 << 2;

struct InspectionInner {
    client_buf: [u8; SAMPLE_MAX_BYTES],
    client_len: u16,
    server_buf: [u8; 16],
    server_len: u8,
    socks_version: u8,
    socks5_bits: [u64; 4],
    socks_rejected: bool,
    client_overflow: bool,
}

impl InspectionInner {
    #[inline]
    fn append(dst: &mut [u8], len: &mut usize, src: &[u8]) {
        let take = dst.len().saturating_sub(*len).min(src.len());
        dst[*len..*len + take].copy_from_slice(&src[..take]);
        *len += take;
    }
    fn new_from(sample: &[u8], socks: Option<(u8, [u64; 4])>, overflow: bool) -> Box<Self> {
        let mut s = Box::new(Self {
            client_buf: [0; SAMPLE_MAX_BYTES],
            client_len: 0,
            server_buf: [0; 16],
            server_len: 0,
            socks_version: socks.map_or(0, |v| v.0),
            socks5_bits: socks.map_or([0; 4], |v| v.1),
            socks_rejected: false,
            client_overflow: overflow,
        });
        let mut l = 0;
        Self::append(&mut s.client_buf, &mut l, sample);
        s.client_len = l as u16;
        s
    }
}

fn eval_sample_done(
    policy: ProtocolPolicy,
    flags: &mut u8,
    sample: &[u8],
    overflow: bool,
    socks_rejected: bool,
) -> bool {
    let socks_imp = !policy.block_socks || !socks_prefix_possible(sample, socks_rejected) || overflow;
    if socks_imp {
        *flags |= FLAG_SOCKS_RULED_OUT;
    }
    let http_imp = !policy.block_http || !http_prefix_possible(sample);
    let tls_imp = !policy.block_tls || !tls_prefix_possible(sample);
    (http_imp && tls_imp && socks_imp) || sample.len() >= SAMPLE_MAX_BYTES
}

/// Per-connection DPI state owned exclusively by a single reactor worker (zero locks/atomics, lazy heap alloc).
pub struct ProtocolInspection {
    policy: ProtocolPolicy,
    flags: u8,
    inner: Option<Box<InspectionInner>>,
}

impl ProtocolInspection {
    #[inline]
    pub fn new(policy: ProtocolPolicy) -> Self {
        let done = !policy.enabled();
        let flags = (if done { FLAG_CLIENT_DONE } else { 0 })
            | (if done || !policy.block_socks { FLAG_SOCKS_RULED_OUT } else { 0 });
        Self { policy, flags, inner: None }
    }
    fn finish_all(&mut self) {
        self.inner = None;
        self.flags = FLAG_CLIENT_DONE | FLAG_SOCKS_RULED_OUT;
    }
    #[inline]
    pub fn can_promote_client_fastpath(&self) -> bool {
        (self.flags & FLAG_CLIENT_DONE) != 0
    }
    #[inline]
    pub fn can_promote_server_fastpath(&self) -> bool {
        (self.flags & FLAG_SOCKS_RULED_OUT) != 0
    }

    pub fn inspect_client(&mut self, chunk: &[u8]) -> Option<&'static str> {
        if chunk.is_empty() || (self.flags & FLAG_CLIENT_DONE) != 0 {
            return None;
        }
        let first_chunk = self.inner.is_none();
        let (overflow, socks_rejected) = if let Some(inner) = self.inner.as_deref_mut() {
            if (inner.client_len as usize).saturating_add(chunk.len()) > SAMPLE_MAX_BYTES {
                inner.client_overflow = true;
            }
            let mut l = inner.client_len as usize;
            InspectionInner::append(&mut inner.client_buf, &mut l, chunk);
            inner.client_len = l as u16;
            (inner.client_overflow, inner.socks_rejected)
        } else {
            (chunk.len() > SAMPLE_MAX_BYTES, false)
        };
        let (kind, socks_match, sample_len) = {
            let sample = match self.inner.as_deref() {
                Some(i) => &i.client_buf[..i.client_len as usize],
                None => &chunk[..chunk.len().min(SAMPLE_MAX_BYTES)],
            };
            let kind = classify_first_bytes(sample);
            let sm = (self.policy.block_socks && !socks_rejected && !overflow)
                .then(|| detect_socks_client_handshake(sample))
                .flatten();
            (kind, sm, sample.len())
        };
        if (self.policy.block_http && kind == DetectedProtocol::Http)
            || (self.policy.block_tls && kind == DetectedProtocol::Tls)
        {
            self.finish_all();
            return Some(kind.as_str());
        }
        if let Some((ver, bits)) = socks_match {
            if let Some(i) = self.inner.as_deref_mut() {
                (i.socks_version, i.socks5_bits, i.server_len) = (ver, bits, 0);
            } else {
                self.inner = Some(InspectionInner::new_from(&chunk[..sample_len], Some((ver, bits)), false));
            }
            self.flags |= FLAG_SOCKS_CANDIDATE;
            return None;
        }
        if !first_chunk {
            if let Some(i) = self.inner.as_deref_mut() {
                if i.socks_version != 0 {
                    (i.socks_version, i.socks5_bits, i.server_len) = (0, [0; 4], 0);
                    self.flags &= !FLAG_SOCKS_CANDIDATE;
                }
                if eval_sample_done(self.policy, &mut self.flags, &i.client_buf[..sample_len], overflow, socks_rejected)
                {
                    self.finish_all();
                }
            }
        } else if eval_sample_done(self.policy, &mut self.flags, &chunk[..sample_len], overflow, false) {
            self.finish_all();
        } else {
            self.inner = Some(InspectionInner::new_from(&chunk[..sample_len], None, overflow));
        }
        None
    }

    pub fn inspect_server(&mut self, chunk: &[u8]) -> Option<&'static str> {
        if chunk.is_empty() || (self.flags & FLAG_SOCKS_CANDIDATE) == 0 {
            return None;
        }
        let inner = self.inner.as_deref_mut()?;
        if inner.socks_version == 0 {
            return None;
        }
        let mut l = inner.server_len as usize;
        InspectionInner::append(&mut inner.server_buf, &mut l, chunk);
        inner.server_len = l as u8;
        let s = &inner.server_buf[..l];
        let matched = match inner.socks_version {
            0x05 => {
                if s.len() < 2 {
                    return None;
                }
                s[0] == 0x05 && (s[1] == 0xff || ((inner.socks5_bits[(s[1] >> 6) as usize] >> (s[1] & 63)) & 1) != 0)
            }
            0x04 => {
                if s.len() < 8 {
                    return None;
                }
                matches!(s[0], 0x00 | 0x04) && (0x5a..=0x5d).contains(&s[1])
            }
            _ => false,
        };
        if matched {
            self.finish_all();
            return Some("socks");
        }
        (inner.socks_rejected, inner.socks_version, inner.socks5_bits, inner.server_len) = (true, 0, [0; 4], 0);
        self.flags = (self.flags & !FLAG_SOCKS_CANDIDATE) | FLAG_SOCKS_RULED_OUT;
        if eval_sample_done(
            self.policy,
            &mut self.flags,
            &inner.client_buf[..inner.client_len as usize],
            inner.client_overflow,
            true,
        ) {
            self.finish_all();
        }
        None
    }

    pub fn on_client_eof(&mut self) {
        if (self.flags & FLAG_CLIENT_DONE) != 0 {
            return;
        }
        if self.inner.as_deref().is_none_or(|i| i.socks_version == 0) {
            self.finish_all();
        } else {
            self.flags |= FLAG_CLIENT_DONE;
        }
    }
}

#[inline]
pub fn tls_prefix_possible(s: &[u8]) -> bool {
    let n = s.len();
    if n == 0 {
        return true;
    }
    if s[0] != 0x16 || (n >= 2 && s[1] != 0x03) || (n >= 3 && !(0x01..=0x04).contains(&s[2])) {
        return false;
    }
    if n < 5 {
        return true;
    }
    let rlen = u16::from_be_bytes([s[3], s[4]]) as usize;
    if !(TLS_MIN_RECORD_SIZE..=18432).contains(&rlen) || (n >= 6 && s[5] != 0x01) {
        return false;
    }
    if n < 9 {
        return true;
    }
    let hlen = ((s[6] as usize) << 16) | ((s[7] as usize) << 8) | (s[8] as usize);
    if hlen == 0 || hlen > 65_536 {
        return false;
    }
    if hlen + 4 <= rlen {
        return true;
    }
    if (n >= 10 && s[9] != 0x03) || (n >= 11 && !(0x01..=0x04).contains(&s[10])) || (n >= 44 && s[43] > 32) {
        return false;
    }
    let r2 = 5 + rlen;
    r2 + 3 > SAMPLE_MAX_BYTES
        || ((n <= r2 || s[r2] == 0x16)
            && (n <= r2 + 1 || s[r2 + 1] == 0x03)
            && (n <= r2 + 2 || (0x01..=0x04).contains(&s[r2 + 2])))
}

#[inline]
pub fn http_prefix_possible(sample: &[u8]) -> bool {
    let len = sample.len();
    if len == 0 {
        return true;
    }
    if FIRST_BYTE_CLASS[sample[0] as usize] != 6 {
        return false;
    }
    if len < 4 {
        return [b"GET ", b"POST", b"PUT ", b"HEAD", b"DELE", b"OPTI", b"PATC", b"CONN", b"TRAC", b"PRI "]
            .iter()
            .any(|p| p.starts_with(sample));
    }
    let w0 = u32::from_be_bytes([sample[0], sample[1], sample[2], sample[3]]);
    if !is_http_word(w0) {
        return false;
    }
    if w0 == W_PRI {
        len < 24 && b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".starts_with(sample)
    } else {
        len < 256 && crate::simd::find_crlf(sample).is_none()
    }
}

#[inline(always)]
fn parse_socks5_methods_bits(methods: &[u8]) -> Option<[u64; 4]> {
    let mut bits = [0u64; 4];
    for &m in methods {
        let (word, mask) = (&mut bits[(m >> 6) as usize], 1u64 << (m & 63));
        if m == 0xff || (*word & mask) != 0 {
            return None;
        }
        *word |= mask;
    }
    Some(bits)
}

fn check_socks4(s: &[u8], allow_prefix: bool) -> bool {
    let n = s.len();
    if n < 2 || s[0] != 0x04 {
        return allow_prefix && (n == 0 || s[0] == 0x04);
    }
    if !matches!(s[1], 0x01 | 0x02) {
        return false;
    }
    if n < 9 {
        return allow_prefix;
    }
    let Some(ue) = s[8..].iter().position(|&b| b == 0) else {
        return allow_prefix && n < SAMPLE_MAX_BYTES;
    };
    let end = 8 + ue + 1;
    if s[4..7] == [0, 0, 0] && s[7] != 0 {
        s[end..]
            .iter()
            .position(|&b| b == 0)
            .map_or(allow_prefix && n < SAMPLE_MAX_BYTES, |de| de > 0 && n == end + de + 1)
    } else {
        n == end
    }
}

#[inline]
pub fn socks_prefix_possible(s: &[u8], socks_rejected: bool) -> bool {
    if socks_rejected {
        return false;
    }
    let n = s.len();
    match s.first().copied() {
        None => true,
        Some(0x05) => {
            n < 2
                || ((1..=SOCKS5_MAX_METHODS).contains(&(s[1] as usize))
                    && n <= 2 + s[1] as usize
                    && parse_socks5_methods_bits(&s[2..]).is_some())
        }
        Some(0x04) => check_socks4(s, true),
        _ => false,
    }
}

#[inline]
pub fn detect_http_protocol(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    let w0 = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    if !is_http_word(w0) {
        return false;
    }
    if w0 == W_PRI {
        return data.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    }
    let limit = data.len().min(256);
    if limit < 16 {
        return false;
    }
    let Some(end) = crate::simd::find_crlf(&data[4..limit]).map(|rel| rel + 4) else {
        return false;
    };
    if end < 14 || data[end - 9] != b' ' || (&data[end - 8..end] != b"HTTP/1.1" && &data[end - 8..end] != b"HTTP/1.0") {
        return false;
    }
    let prefix = &data[..end - 9];
    let Some(sp) = crate::simd::find_byte(prefix, b' ') else {
        return false;
    };
    let (method, target) = (&prefix[..sp], &prefix[sp + 1..]);
    matches!(method, b"GET" | b"POST" | b"PUT" | b"DELETE" | b"HEAD" | b"OPTIONS" | b"PATCH" | b"CONNECT" | b"TRACE")
        && !target.is_empty()
        && crate::simd::all_in_ascii_range(target, 0x21, 0x7e)
        && if method == b"CONNECT" {
            crate::simd::find_byte(target, b':').is_some()
        } else if target == b"*" {
            method == b"OPTIONS"
        } else {
            target[0] == b'/'
                || target.get(..7).is_some_and(|p| p.eq_ignore_ascii_case(b"http://"))
                || target.get(..8).is_some_and(|p| p.eq_ignore_ascii_case(b"https://"))
        }
}

#[cold]
#[inline(never)]
fn detect_tls_multirecord(data: &[u8], rlen: usize, hlen: usize) -> bool {
    if hlen > 65_536 || data.len() < 44 || data[9] != 0x03 || !(0x01..=0x04).contains(&data[10]) || data[43] > 32 {
        return false;
    }
    let r2 = 5 + rlen;
    r2 + 3 > SAMPLE_MAX_BYTES
        || (data.len() >= r2 + 3 && data[r2] == 0x16 && data[r2 + 1] == 0x03 && (0x01..=0x04).contains(&data[r2 + 2]))
}

#[inline(always)]
pub fn detect_tls_protocol(data: &[u8]) -> bool {
    if data.len() < 9 || data[0] != 0x16 || data[1] != 0x03 || !(0x01..=0x04).contains(&data[2]) || data[5] != 0x01 {
        return false;
    }
    let rlen = u16::from_be_bytes([data[3], data[4]]) as usize;
    let hlen = ((data[6] as usize) << 16) | ((data[7] as usize) << 8) | (data[8] as usize);
    (TLS_MIN_RECORD_SIZE..=18432).contains(&rlen)
        && hlen > 0
        && (hlen + 4 <= rlen || detect_tls_multirecord(data, rlen, hlen))
}

#[inline(always)]
fn detect_socks5_methods_bits(data: &[u8]) -> Option<[u64; 4]> {
    if data.len() < 2 || data[0] != 0x05 {
        return None;
    }
    let n = data[1] as usize;
    ((1..=SOCKS5_MAX_METHODS).contains(&n) && data.len() == 2 + n)
        .then(|| parse_socks5_methods_bits(&data[2..]))
        .flatten()
}

pub fn detect_socks_client_handshake(data: &[u8]) -> Option<(u8, [u64; 4])> {
    if data.first() == Some(&0x04) {
        check_socks4(data, false).then_some((0x04, [0; 4]))
    } else {
        detect_socks5_methods_bits(data).map(|b| (0x05, b))
    }
}
