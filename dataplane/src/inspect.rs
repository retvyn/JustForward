use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Mutex;

use crate::protocol::ProtocolPolicy;

pub const SAMPLE_MAX_BYTES: usize = 512;
pub const TLS_MIN_RECORD_SIZE: usize = 64;
pub const SOCKS5_MAX_METHODS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetectedProtocol { Unknown, Http, Tls, Socks4, Socks5, Ssh, BitTorrent }

impl DetectedProtocol {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown", Self::Http => "http", Self::Tls => "tls",
            Self::Socks4 | Self::Socks5 => "socks", Self::Ssh => "ssh", Self::BitTorrent => "bittorrent",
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
    t[0x16] = 1; t[0x05] = 2; t[0x04] = 3; t[0x13] = 4; t[b'S' as usize] = 5;
    t[b'G' as usize] = 6; t[b'P' as usize] = 6; t[b'H' as usize] = 6;
    t[b'D' as usize] = 6; t[b'O' as usize] = 6; t[b'C' as usize] = 6; t[b'T' as usize] = 6;
    t
};

#[inline(always)]
fn is_http_word(w: u32) -> bool {
    (w == W_GET) | (w == W_POST) | (w == W_PUT) | (w == W_HEAD) | (w == W_DELE)
        | (w == W_OPTI) | (w == W_PATC) | (w == W_CONN) | (w == W_TRAC) | (w == W_PRI)
}

/// Branchless single-pass first-bytes protocol classifier (O(1) table + u32/u64 word match, zero heap allocs).
#[inline(always)]
pub fn classify_first_bytes(data: &[u8]) -> DetectedProtocol {
    let len = data.len();
    if len < 2 { return DetectedProtocol::Unknown; }
    match FIRST_BYTE_CLASS[data[0] as usize] {
        0 => DetectedProtocol::Unknown,
        1 => if detect_tls_protocol(data) { DetectedProtocol::Tls } else { DetectedProtocol::Unknown },
        2 => if detect_socks5_methods_bits(data).is_some() { DetectedProtocol::Socks5 } else { DetectedProtocol::Unknown },
        3 => if detect_socks4_request(data) { DetectedProtocol::Socks4 } else { DetectedProtocol::Unknown },
        4 if len >= 20 => {
            let q0 = u64::from_be_bytes([data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7]]);
            let q1 = u64::from_be_bytes([data[8], data[9], data[10], data[11], data[12], data[13], data[14], data[15]]);
            let tail = u32::from_be_bytes([data[16], data[17], data[18], data[19]]);
            if (q0 == W_BT0) & (q1 == W_BT1) & (tail == W_BT2) { DetectedProtocol::BitTorrent } else { DetectedProtocol::Unknown }
        }
        5 if len >= 8 => {
            let w0 = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
            if w0 == W_SSH_PFX && matches!(data[4], b'1' | b'2') && data[5] == b'.' {
                DetectedProtocol::Ssh
            } else {
                DetectedProtocol::Unknown
            }
        }
        6 if len >= 4 => {
            let w0 = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
            if is_http_word(w0) && detect_http_protocol(data) { DetectedProtocol::Http } else { DetectedProtocol::Unknown }
        }
        _ => DetectedProtocol::Unknown,
    }
}

const FLAG_CLIENT_DONE: u8 = 1 << 0;
const FLAG_SOCKS_RULED_OUT: u8 = 1 << 1;
const FLAG_SOCKS_CANDIDATE: u8 = 1 << 2;
const FLAG_BUFFERED: u8 = 1 << 3;
const FLAG_INITING: u8 = 1 << 4;

struct InspectionInner {
    client_buf: [u8; SAMPLE_MAX_BYTES],
    client_len: u16,
    server_buf: [u8; 16],
    server_len: u8,
    socks_version: u8,
    socks5_bits: [u64; 4],
    socks_rejected: bool,
    client_overflow: bool,
    client_done: bool,
    blocked: bool,
}

impl InspectionInner {
    fn from_first(sample: &[u8], socks_match: Option<(u8, [u64; 4])>, client_overflow: bool) -> Box<Self> {
        let mut inner = Box::new(Self {
            client_buf: [0u8; SAMPLE_MAX_BYTES],
            client_len: 0,
            server_buf: [0u8; 16],
            server_len: 0,
            socks_version: 0,
            socks5_bits: [0u64; 4],
            socks_rejected: false,
            client_overflow,
            client_done: false,
            blocked: false,
        });
        inner.append_client(sample);
        if let Some((ver, bits)) = socks_match {
            inner.socks_version = ver;
            inner.socks5_bits = bits;
        }
        inner
    }
    #[inline]
    fn client_sample(&self) -> &[u8] {
        &self.client_buf[..self.client_len as usize]
    }
    #[inline]
    fn append_client(&mut self, src: &[u8]) {
        let cur = self.client_len as usize;
        if cur < SAMPLE_MAX_BYTES {
            let take = (SAMPLE_MAX_BYTES - cur).min(src.len());
            self.client_buf[cur..cur + take].copy_from_slice(&src[..take]);
            self.client_len = (cur + take) as u16;
        }
    }
    #[inline]
    fn append_server(&mut self, src: &[u8]) {
        let cur = self.server_len as usize;
        if cur < 16 {
            let take = (16 - cur).min(src.len());
            self.server_buf[cur..cur + take].copy_from_slice(&src[..take]);
            self.server_len = (cur + take) as u8;
        }
    }
}

pub struct ProtocolInspection {
    policy: ProtocolPolicy,
    flags: AtomicU8,
    inner: Mutex<Option<Box<InspectionInner>>>,
}

impl ProtocolInspection {
    #[inline]
    pub fn new(policy: ProtocolPolicy) -> Self {
        let done = !policy.enabled();
        let init_flags = (if done { FLAG_CLIENT_DONE } else { 0 })
            | (if done || !policy.block_socks { FLAG_SOCKS_RULED_OUT } else { 0 });
        Self {
            policy,
            flags: AtomicU8::new(init_flags),
            inner: Mutex::new(None),
        }
    }

    fn mark_blocked(&self, slot: &mut Option<Box<InspectionInner>>, proto: &'static str) -> Option<&'static str> {
        *slot = None;
        self.flags.store(FLAG_CLIENT_DONE | FLAG_SOCKS_RULED_OUT, Ordering::Release);
        Some(proto)
    }

    fn clear_socks(&self, inner: &mut InspectionInner) {
        if inner.socks_version != 0 {
            inner.socks_version = 0;
            inner.socks5_bits = [0u64; 4];
            inner.server_len = 0;
            self.flags.fetch_and(!FLAG_SOCKS_CANDIDATE, Ordering::Release);
        }
    }

    fn finalize_client_if_possible(&self, slot: &mut Option<Box<InspectionInner>>) {
        let Some(inner) = slot.as_deref_mut() else {
            return;
        };
        let sample = inner.client_sample();
        let socks_cand = inner.socks_version != 0;
        let socks_impossible = !self.policy.block_socks
            || ((!socks_prefix_possible(sample, inner.socks_rejected) || inner.client_overflow) && !socks_cand);
        if socks_impossible {
            self.flags.fetch_or(FLAG_SOCKS_RULED_OUT, Ordering::Release);
        }
        let http_impossible = !self.policy.block_http || !http_prefix_possible(sample);
        let tls_impossible = !self.policy.block_tls || !tls_prefix_possible(sample);
        let reached_cap = inner.client_len as usize >= SAMPLE_MAX_BYTES && !socks_cand;
        if (http_impossible && tls_impossible && socks_impossible) || reached_cap {
            *slot = None;
            self.flags.store(FLAG_CLIENT_DONE | FLAG_SOCKS_RULED_OUT, Ordering::Release);
        }
    }

    #[inline]
    pub fn can_promote_client_fastpath(&self) -> bool {
        !self.policy.enabled() || (self.flags.load(Ordering::Acquire) & FLAG_CLIENT_DONE) != 0
    }

    #[inline]
    pub fn can_promote_server_fastpath(&self) -> bool {
        !self.policy.block_socks || (self.flags.load(Ordering::Acquire) & FLAG_SOCKS_RULED_OUT) != 0
    }

    pub fn inspect_client(&self, chunk: &[u8]) -> Option<&'static str> {
        if chunk.is_empty() || !self.policy.enabled() {
            return None;
        }
        // Lock-free one-shot fast path for the first chunk: avoids Mutex lock and 512B buffer alloc/copy
        // whenever the connection either blocks immediately or rules out all blocked protocols on chunk 0.
        loop {
            let f = self.flags.load(Ordering::Acquire);
            if (f & FLAG_CLIENT_DONE) != 0 {
                return None;
            }
            if (f & (FLAG_BUFFERED | FLAG_INITING)) == 0 {
                if self
                    .flags
                    .compare_exchange_weak(f, f | FLAG_INITING, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
                {
                    continue;
                }
                let overflow = chunk.len() > SAMPLE_MAX_BYTES;
                let sample = &chunk[..chunk.len().min(SAMPLE_MAX_BYTES)];
                let kind = classify_first_bytes(sample);
                if (self.policy.block_http && kind == DetectedProtocol::Http)
                    || (self.policy.block_tls && kind == DetectedProtocol::Tls)
                {
                    self.flags.store(FLAG_CLIENT_DONE | FLAG_SOCKS_RULED_OUT, Ordering::Release);
                    return Some(kind.as_str());
                }
                let socks_match = if self.policy.block_socks && !overflow {
                    detect_socks_client_handshake(sample)
                } else {
                    None
                };
                if socks_match.is_none() {
                    let socks_impossible =
                        !self.policy.block_socks || overflow || !socks_prefix_possible(sample, false);
                    let http_impossible = !self.policy.block_http || !http_prefix_possible(sample);
                    let tls_impossible = !self.policy.block_tls || !tls_prefix_possible(sample);
                    if (http_impossible && tls_impossible && socks_impossible)
                        || sample.len() >= SAMPLE_MAX_BYTES
                    {
                        self.flags.store(FLAG_CLIENT_DONE | FLAG_SOCKS_RULED_OUT, Ordering::Release);
                        return None;
                    }
                    let mut slot = crate::ratelimit::lock_unpoison(&self.inner);
                    *slot = Some(InspectionInner::from_first(sample, None, overflow));
                    let next_flags = FLAG_BUFFERED
                        | if socks_impossible { FLAG_SOCKS_RULED_OUT } else { 0 };
                    self.flags.store(next_flags, Ordering::Release);
                    return None;
                }
                let mut slot = crate::ratelimit::lock_unpoison(&self.inner);
                *slot = Some(InspectionInner::from_first(sample, socks_match, false));
                self.flags.store(FLAG_BUFFERED | FLAG_SOCKS_CANDIDATE, Ordering::Release);
                return None;
            }
            if (f & FLAG_INITING) != 0 {
                std::hint::spin_loop();
                continue;
            }
            break;
        }
        let mut slot = crate::ratelimit::lock_unpoison(&self.inner);
        let inner = slot.as_deref_mut()?;
        if inner.blocked || inner.client_done {
            return None;
        }
        if (inner.client_len as usize).saturating_add(chunk.len()) > SAMPLE_MAX_BYTES {
            inner.client_overflow = true;
        }
        inner.append_client(chunk);
        let sample = inner.client_sample();
        let kind = classify_first_bytes(sample);
        if (self.policy.block_http && kind == DetectedProtocol::Http)
            || (self.policy.block_tls && kind == DetectedProtocol::Tls)
        {
            return self.mark_blocked(&mut slot, kind.as_str());
        }
        if self.policy.block_socks {
            if !inner.socks_rejected && !inner.client_overflow {
                if let Some((ver, bits)) = detect_socks_client_handshake(sample) {
                    inner.socks_version = ver;
                    inner.socks5_bits = bits;
                    inner.server_len = 0;
                    self.flags.fetch_or(FLAG_SOCKS_CANDIDATE, Ordering::Release);
                    return None;
                }
            }
            self.clear_socks(inner);
        }
        self.finalize_client_if_possible(&mut slot);
        None
    }

    pub fn inspect_server(&self, chunk: &[u8]) -> Option<&'static str> {
        if chunk.is_empty() || (self.flags.load(Ordering::Acquire) & FLAG_SOCKS_CANDIDATE) == 0 {
            return None;
        }
        let mut slot = crate::ratelimit::lock_unpoison(&self.inner);
        let inner = slot.as_deref_mut()?;
        if inner.blocked || inner.socks_version == 0 {
            return None;
        }
        inner.append_server(chunk);
        let s = &inner.server_buf[..inner.server_len as usize];
        let matched = match inner.socks_version {
            0x05 => {
                if s.len() < 2 {
                    return None;
                }
                let m = s[1];
                s[0] == 0x05 && (m == 0xff || ((inner.socks5_bits[(m >> 6) as usize] >> (m & 63)) & 1) != 0)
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
            return self.mark_blocked(&mut slot, "socks");
        }
        inner.socks_rejected = true;
        self.clear_socks(inner);
        self.flags.fetch_or(FLAG_SOCKS_RULED_OUT, Ordering::Release);
        self.finalize_client_if_possible(&mut slot);
        None
    }

    /// Finalizes pending client-side inspection once the client sends FIN (no more client bytes can arrive).
    /// Preserves an active SOCKS candidate so `inspect_server` can still block a SOCKS server reply.
    pub fn on_client_eof(&self) {
        if !self.policy.enabled() {
            return;
        }
        loop {
            let f = self.flags.load(Ordering::Acquire);
            if (f & FLAG_CLIENT_DONE) != 0 {
                return;
            }
            if (f & (FLAG_BUFFERED | FLAG_INITING)) == 0 {
                if self
                    .flags
                    .compare_exchange_weak(
                        f,
                        FLAG_CLIENT_DONE | FLAG_SOCKS_RULED_OUT,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    return;
                }
                continue;
            }
            if (f & FLAG_INITING) != 0 {
                std::hint::spin_loop();
                continue;
            }
            break;
        }
        let mut slot = crate::ratelimit::lock_unpoison(&self.inner);
        let Some(inner) = slot.as_deref_mut() else {
            self.flags.store(FLAG_CLIENT_DONE | FLAG_SOCKS_RULED_OUT, Ordering::Release);
            return;
        };
        if inner.socks_version == 0 {
            *slot = None;
            self.flags.store(FLAG_CLIENT_DONE | FLAG_SOCKS_RULED_OUT, Ordering::Release);
        } else {
            inner.client_done = true;
            self.flags.fetch_or(FLAG_CLIENT_DONE, Ordering::Release);
        }
    }
}

#[inline]
pub fn tls_prefix_possible(sample: &[u8]) -> bool {
    let len = sample.len();
    if len == 0 {
        return true;
    }
    if sample[0] != 0x16
        || (len >= 2 && sample[1] != 0x03)
        || (len >= 3 && !(0x01..=0x04).contains(&sample[2]))
    {
        return false;
    }
    if len < 5 {
        return true;
    }
    let rlen = u16::from_be_bytes([sample[3], sample[4]]) as usize;
    if !(TLS_MIN_RECORD_SIZE..=18432).contains(&rlen) {
        return false;
    }
    if len < 6 {
        return true;
    }
    if sample[5] != 0x01 {
        return false;
    }
    if len < 9 {
        return true;
    }
    let hlen = ((sample[6] as usize) << 16) | ((sample[7] as usize) << 8) | (sample[8] as usize);
    if hlen == 0 || hlen > 65_536 {
        return false;
    }
    if hlen + 4 <= rlen {
        return true;
    }
    // Multi-record TLS ClientHello prefix (RFC 5246/8446 fragmented across handshake records).
    if (len >= 10 && sample[9] != 0x03)
        || (len >= 11 && !(0x01..=0x04).contains(&sample[10]))
        || (len >= 44 && sample[43] > 32)
    {
        return false;
    }
    let rec2 = 5 + rlen;
    if rec2 + 3 <= SAMPLE_MAX_BYTES {
        if len > rec2 && sample[rec2] != 0x16 {
            return false;
        }
        if len > rec2 + 1 && sample[rec2 + 1] != 0x03 {
            return false;
        }
        if len > rec2 + 2 && !(0x01..=0x04).contains(&sample[rec2 + 2]) {
            return false;
        }
        true
    } else {
        true
    }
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
        return [
            b"GET ", b"POST", b"PUT ", b"HEAD", b"DELE", b"OPTI", b"PATC", b"CONN", b"TRAC", b"PRI ",
        ]
        .iter()
        .any(|p| p.starts_with(sample));
    }
    let w0 = u32::from_be_bytes([sample[0], sample[1], sample[2], sample[3]]);
    if !is_http_word(w0) {
        return false;
    }
    if w0 == W_PRI {
        return len < 24 && b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".starts_with(sample);
    }
    let lim = len.min(256);
    len < 256 && !sample[..lim].windows(2).any(|w| w == b"\r\n")
}

#[inline]
fn socks4_prefix_possible(sample: &[u8]) -> bool {
    let len = sample.len();
    if len == 0 {
        return true;
    }
    if sample[0] != 0x04 {
        return false;
    }
    if len < 2 {
        return true;
    }
    if !matches!(sample[1], 0x01 | 0x02) {
        return false;
    }
    if len < 9 {
        return true;
    }
    let Some(ue) = sample[8..].iter().position(|&b| b == 0) else {
        return len < SAMPLE_MAX_BYTES;
    };
    let end = 8 + ue + 1;
    if sample[4..7] == [0, 0, 0] && sample[7] != 0 {
        if let Some(de) = sample[end..].iter().position(|&b| b == 0) {
            de > 0 && len == end + de + 1
        } else {
            len < SAMPLE_MAX_BYTES
        }
    } else {
        len == end
    }
}

#[inline]
pub fn socks_prefix_possible(sample: &[u8], socks_rejected: bool) -> bool {
    if socks_rejected {
        return false;
    }
    let len = sample.len();
    if len == 0 {
        return true;
    }
    match sample[0] {
        0x05 => {
            if len < 2 {
                return true;
            }
            let n = sample[1] as usize;
            if !(1..=SOCKS5_MAX_METHODS).contains(&n) || len > 2 + n {
                return false;
            }
            let mut bits = [0u64; 4];
            for &m in &sample[2..] {
                let word = &mut bits[(m >> 6) as usize];
                let mask = 1u64 << (m & 63);
                if m == 0xff || (*word & mask) != 0 {
                    return false;
                }
                *word |= mask;
            }
            true
        }
        0x04 => socks4_prefix_possible(sample),
        _ => false,
    }
}

#[inline]
pub fn detect_http_protocol(data: &[u8]) -> bool {
    if data.len() < 4 { return false; }
    let w0 = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    if !is_http_word(w0) { return false; }
    if w0 == W_PRI { return data.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"); }
    let limit = data.len().min(256);
    if limit < 16 { return false; }
    let mut line_end = None;
    let mut i = 4usize;
    while i + 1 < limit {
        if data[i] == b'\r' && data[i + 1] == b'\n' { line_end = Some(i); break; }
        i += 1;
    }
    let Some(end) = line_end else { return false; };
    if end < 14 { return false; }
    let ver = &data[end - 8..end];
    if (ver != b"HTTP/1.1") & (ver != b"HTTP/1.0") { return false; }
    if data[end - 9] != b' ' { return false; }
    let prefix = &data[..end - 9];
    let Some(sp) = prefix.iter().position(|&b| b == b' ') else { return false; };
    let (method, target) = (&prefix[..sp], &prefix[sp + 1..]);
    matches!(method, b"GET" | b"POST" | b"PUT" | b"DELETE" | b"HEAD" | b"OPTIONS" | b"PATCH" | b"CONNECT" | b"TRACE")
        && valid_http_target(method, target)
}

#[inline]
fn valid_http_target(method: &[u8], target: &[u8]) -> bool {
    if target.is_empty() || !target.iter().all(|&b| (0x21..=0x7e).contains(&b)) { return false; }
    if method == b"CONNECT" { return target.contains(&b':'); }
    if target == b"*" { return method == b"OPTIONS"; }
    target[0] == b'/'
        || target.get(..7).is_some_and(|p| p.eq_ignore_ascii_case(b"http://"))
        || target.get(..8).is_some_and(|p| p.eq_ignore_ascii_case(b"https://"))
}

#[cold]
#[inline(never)]
fn detect_tls_multirecord(data: &[u8], rlen: usize, hlen: usize) -> bool {
    // Multi-record TLS ClientHello (handshake spans >1 TLS record): prefix-stable detection.
    if hlen > 65_536
        || data.len() < 44
        || data[9] != 0x03
        || !(0x01..=0x04).contains(&data[10])
        || data[43] > 32
    {
        return false;
    }
    let rec2 = 5 + rlen;
    if rec2 + 3 <= SAMPLE_MAX_BYTES {
        data.len() >= rec2 + 3
            && data[rec2] == 0x16
            && data[rec2 + 1] == 0x03
            && (0x01..=0x04).contains(&data[rec2 + 2])
    } else {
        true
    }
}

#[inline(always)]
pub fn detect_tls_protocol(data: &[u8]) -> bool {
    if data.len() < 9 || data[0] != 0x16 || data[1] != 0x03 || !(0x01..=0x04).contains(&data[2]) || data[5] != 0x01 { return false; }
    let rlen = u16::from_be_bytes([data[3], data[4]]) as usize;
    let hlen = ((data[6] as usize) << 16) | ((data[7] as usize) << 8) | (data[8] as usize);
    if !(TLS_MIN_RECORD_SIZE..=18432).contains(&rlen) || hlen == 0 {
        return false;
    }
    if hlen + 4 <= rlen {
        return true;
    }
    detect_tls_multirecord(data, rlen, hlen)
}

#[inline(always)]
fn detect_socks5_methods_bits(data: &[u8]) -> Option<[u64; 4]> {
    if data.len() < 2 || data[0] != 0x05 { return None; }
    let n = data[1] as usize;
    if n == 0 || n > SOCKS5_MAX_METHODS || data.len() != 2 + n { return None; }
    let mut bits = [0u64; 4];
    for &m in &data[2..] {
        let word = &mut bits[(m >> 6) as usize];
        let mask = 1u64 << (m & 63);
        if m == 0xff || (*word & mask) != 0 { return None; }
        *word |= mask;
    }
    Some(bits)
}

pub fn detect_socks_client_handshake(data: &[u8]) -> Option<(u8, [u64; 4])> {
    if data.len() < 2 { return None; }
    if data[0] == 0x04 { return detect_socks4_request(data).then_some((0x04, [0u64; 4])); }
    detect_socks5_methods_bits(data).map(|b| (0x05, b))
}

fn detect_socks4_request(data: &[u8]) -> bool {
    if data.len() < 9 || data[0] != 0x04 || !matches!(data[1], 0x01 | 0x02) { return false; }
    let Some(ue) = data[8..].iter().position(|&b| b == 0) else { return false; };
    let mut end = 8 + ue + 1;
    if data[4..7] == [0, 0, 0] && data[7] != 0 {
        let Some(de) = data[end..].iter().position(|&b| b == 0).filter(|&p| p > 0) else { return false; };
        end += de + 1;
    }
    end == data.len()
}
