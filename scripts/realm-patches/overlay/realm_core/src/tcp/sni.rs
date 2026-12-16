//! Non-destructive TLS SNI peek & wildcard domain matching.

use std::io::Result;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::{Instant, sleep, timeout_at};

const MAX_TLS_RECORD_LEN: usize = 18_432;
const MAX_CLIENT_HELLO_LEN: usize = 32_768;
const SNI_PEEK_TIMEOUT: Duration = Duration::from_millis(1500);

#[derive(Debug, PartialEq, Eq)]
pub enum SniStatus {
    Found(String),
    NeedMore,
    NotTlsOrNoSni,
}

/// Parse SNI status from a TLS buffer, reassembling ClientHello across multiple TLS records.
pub fn parse_sni_status(buf: &[u8]) -> SniStatus {
    if buf.is_empty() {
        return SniStatus::NeedMore;
    }
    if buf[0] != 0x16 {
        return SniStatus::NotTlsOrNoSni;
    }
    if buf.len() < 2 {
        return SniStatus::NeedMore;
    }
    if buf[1] != 0x03 {
        return SniStatus::NotTlsOrNoSni;
    }
    if buf.len() < 5 {
        return SniStatus::NeedMore;
    }
    if buf[2] > 0x04 {
        return SniStatus::NotTlsOrNoSni;
    }

    // Fast path: single TLS record containing the entire ClientHello (zero heap allocation).
    let first_rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if first_rec_len == 0 || first_rec_len > MAX_TLS_RECORD_LEN {
        return SniStatus::NotTlsOrNoSni;
    }
    let first_rec_end = 5 + first_rec_len;
    if first_rec_len >= 4 && buf.len() >= 9 {
        let first_payload = &buf[5..std::cmp::min(first_rec_end, buf.len())];
        if first_payload[0] != 0x01 {
            return SniStatus::NotTlsOrNoSni;
        }
        let hs_len = ((first_payload[1] as usize) << 16)
            | ((first_payload[2] as usize) << 8)
            | (first_payload[3] as usize);
        if hs_len == 0 || hs_len > MAX_CLIENT_HELLO_LEN {
            return SniStatus::NotTlsOrNoSni;
        }
        if 4 + hs_len <= first_rec_len {
            let available = first_payload.len().min(4 + hs_len);
            let is_partial = available < 4 + hs_len;
            return parse_client_hello_sni(&first_payload[4..available], hs_len, is_partial);
        }
    }

    let mut offset = 0usize;
    let mut handshake_payload = Vec::new();
    let mut expected_handshake_len: Option<usize> = None;
    let mut non_handshake_seen = false;

    while offset < buf.len() {
        if offset + 5 > buf.len() {
            break;
        }
        if buf[offset] != 0x16 || buf[offset + 1] != 0x03 || buf[offset + 2] > 0x04 {
            non_handshake_seen = true;
            break;
        }

        let rec_len = u16::from_be_bytes([buf[offset + 3], buf[offset + 4]]) as usize;
        if rec_len == 0 || rec_len > MAX_TLS_RECORD_LEN {
            return SniStatus::NotTlsOrNoSni;
        }
        let rec_payload_start = offset + 5;
        let rec_payload_end = rec_payload_start + rec_len;

        let available_end = std::cmp::min(rec_payload_end, buf.len());
        if available_end > rec_payload_start {
            let max_total = expected_handshake_len.unwrap_or(4 + MAX_CLIENT_HELLO_LEN);
            let room = max_total.saturating_sub(handshake_payload.len());
            let copy_len = (available_end - rec_payload_start).min(room);
            handshake_payload.extend_from_slice(&buf[rec_payload_start..rec_payload_start + copy_len]);
        }

        if expected_handshake_len.is_none() && handshake_payload.len() >= 4 {
            if handshake_payload[0] != 0x01 {
                return SniStatus::NotTlsOrNoSni;
            }
            let h_len = ((handshake_payload[1] as usize) << 16)
                | ((handshake_payload[2] as usize) << 8)
                | (handshake_payload[3] as usize);
            if h_len == 0 || h_len > MAX_CLIENT_HELLO_LEN {
                return SniStatus::NotTlsOrNoSni;
            }
            expected_handshake_len = Some(4 + h_len);
        }

        if let Some(target_len) = expected_handshake_len {
            if handshake_payload.len() >= target_len {
                break;
            }
        }

        if buf.len() < rec_payload_end {
            break;
        }

        offset = rec_payload_end;
    }

    if handshake_payload.len() < 4 {
        return if non_handshake_seen {
            SniStatus::NotTlsOrNoSni
        } else {
            SniStatus::NeedMore
        };
    }
    if handshake_payload[0] != 0x01 {
        return SniStatus::NotTlsOrNoSni;
    }

    let handshake_len = ((handshake_payload[1] as usize) << 16)
        | ((handshake_payload[2] as usize) << 8)
        | (handshake_payload[3] as usize);
    if handshake_len == 0 || handshake_len > MAX_CLIENT_HELLO_LEN {
        return SniStatus::NotTlsOrNoSni;
    }

    let body_end = handshake_payload.len().min(4 + handshake_len);
    let is_partial = !non_handshake_seen && body_end < 4 + handshake_len;
    parse_client_hello_sni(&handshake_payload[4..body_end], handshake_len, is_partial)
}

fn parse_client_hello_sni(handshake: &[u8], handshake_len: usize, is_partial: bool) -> SniStatus {
    // Minimum valid TLS ClientHello body: legacy_version(2) + random(32) + session_id_len(1)
    // + cipher_suites_len(2) + >=1 cipher suite(2) + comp_methods_len(1) + >=1 comp method(1) = 41.
    if handshake_len < 41 {
        return SniStatus::NotTlsOrNoSni;
    }
    if handshake.len() >= 2 && (handshake[0] != 0x03 || handshake[1] > 0x04) {
        return SniStatus::NotTlsOrNoSni;
    }
    if handshake.len() < 34 {
        return if is_partial { SniStatus::NeedMore } else { SniStatus::NotTlsOrNoSni };
    }
    let mut pos = 34usize;

    if pos >= handshake.len() {
        return if is_partial { SniStatus::NeedMore } else { SniStatus::NotTlsOrNoSni };
    }
    let session_id_len = handshake[pos] as usize;
    if session_id_len > 32 {
        return SniStatus::NotTlsOrNoSni;
    }
    pos += 1 + session_id_len;
    if pos + 2 > handshake_len {
        return SniStatus::NotTlsOrNoSni;
    }

    if pos + 2 > handshake.len() {
        return if is_partial { SniStatus::NeedMore } else { SniStatus::NotTlsOrNoSni };
    }
    let cipher_suites_len = u16::from_be_bytes([handshake[pos], handshake[pos + 1]]) as usize;
    if cipher_suites_len == 0 || (cipher_suites_len & 1) != 0 {
        return SniStatus::NotTlsOrNoSni;
    }
    pos += 2 + cipher_suites_len;
    if pos + 1 > handshake_len {
        return SniStatus::NotTlsOrNoSni;
    }

    if pos + 1 > handshake.len() {
        return if is_partial { SniStatus::NeedMore } else { SniStatus::NotTlsOrNoSni };
    }
    let comp_methods_len = handshake[pos] as usize;
    if comp_methods_len == 0 {
        return SniStatus::NotTlsOrNoSni;
    }
    pos += 1 + comp_methods_len;
    if pos + 2 > handshake_len {
        return SniStatus::NotTlsOrNoSni;
    }

    if pos + 2 > handshake.len() {
        return if is_partial { SniStatus::NeedMore } else { SniStatus::NotTlsOrNoSni };
    }
    let ext_total_len = u16::from_be_bytes([handshake[pos], handshake[pos + 1]]) as usize;
    pos += 2;

    let ext_end = pos + ext_total_len;
    if ext_end > handshake_len {
        return SniStatus::NotTlsOrNoSni;
    }

    while pos + 4 <= ext_end && pos + 4 <= handshake.len() {
        let ext_type = u16::from_be_bytes([handshake[pos], handshake[pos + 1]]);
        let ext_len = u16::from_be_bytes([handshake[pos + 2], handshake[pos + 3]]) as usize;
        pos += 4;

        if pos + ext_len > ext_end {
            return SniStatus::NotTlsOrNoSni;
        }
        if pos + ext_len > handshake.len() {
            return if is_partial { SniStatus::NeedMore } else { SniStatus::NotTlsOrNoSni };
        }

        if ext_type == 0x0000 {
            let mut sn_pos = pos;
            let sn_end = pos + ext_len;
            if sn_pos + 2 > sn_end {
                return SniStatus::NotTlsOrNoSni;
            }
            let sn_list_len = u16::from_be_bytes([handshake[sn_pos], handshake[sn_pos + 1]]) as usize;
            sn_pos += 2;
            if sn_pos + sn_list_len > sn_end {
                return SniStatus::NotTlsOrNoSni;
            }

            let list_end = sn_pos + sn_list_len;
            while sn_pos + 3 <= list_end {
                let name_type = handshake[sn_pos];
                let name_len = u16::from_be_bytes([handshake[sn_pos + 1], handshake[sn_pos + 2]]) as usize;
                sn_pos += 3;
                if sn_pos + name_len > list_end {
                    break;
                }
                if name_type == 0 && name_len > 0 {
                    if let Ok(host) = std::str::from_utf8(&handshake[sn_pos..sn_pos + name_len]) {
                        if !host.bytes().any(|b| b <= 0x20 || b == 0x7f) {
                            return SniStatus::Found(host.to_string());
                        }
                    }
                }
                sn_pos += name_len;
            }
            return SniStatus::NotTlsOrNoSni;
        }

        pos += ext_len;
    }

    if pos < ext_end && ext_end - pos >= 4 && is_partial {
        SniStatus::NeedMore
    } else {
        SniStatus::NotTlsOrNoSni
    }
}

pub fn parse_sni(buf: &[u8]) -> Option<String> {
    match parse_sni_status(buf) {
        SniStatus::Found(s) => Some(s),
        _ => None,
    }
}

/// Peek SNI from a stream without consuming bytes.
///
/// Uses a small stack buffer first (covering >99% of ClientHellos with zero heap allocation),
/// immediately exits on non-TLS traffic, and bounds server-speaks-first protocols by `SNI_PEEK_TIMEOUT`.
pub async fn peek_sni(stream: &mut TcpStream) -> Result<Option<String>> {
    peek_sni_with_timeout(stream, SNI_PEEK_TIMEOUT).await
}

pub(crate) async fn peek_sni_with_timeout(stream: &mut TcpStream, timeout: Duration) -> Result<Option<String>> {
    let mut stack_buf = [0u8; 2048];
    let mut heap_buf: Option<Vec<u8>> = None;
    let deadline = Instant::now() + timeout;
    let mut last_n = 0usize;

    while Instant::now() < deadline {
        let peek_slice: &mut [u8] = match heap_buf.as_mut() {
            Some(v) => v.as_mut_slice(),
            None => &mut stack_buf[..],
        };
        let peek_res = timeout_at(deadline, stream.peek(peek_slice)).await;
        let n = match peek_res {
            Ok(Ok(bytes)) if bytes > 0 => bytes,
            _ => {
                let slice = match heap_buf.as_deref() {
                    Some(v) => &v[..last_n.min(v.len())],
                    None => &stack_buf[..last_n.min(stack_buf.len())],
                };
                return Ok(parse_sni(slice));
            }
        };
        last_n = n;

        let cur = match heap_buf.as_deref() {
            Some(v) => &v[..n],
            None => &stack_buf[..n],
        };

        match parse_sni_status(cur) {
            SniStatus::Found(s) => return Ok(Some(s)),
            SniStatus::NotTlsOrNoSni => return Ok(None),
            SniStatus::NeedMore => {
                let cap = heap_buf.as_ref().map_or(stack_buf.len(), |v| v.len());
                if n >= cap {
                    if cap >= 32_768 {
                        return Ok(None);
                    }
                    let next_cap = if cap < 16_384 { 16_384 } else { 32_768 };
                    let mut next = vec![0u8; next_cap];
                    let prev = match heap_buf.as_deref() {
                        Some(v) => &v[..n.min(v.len())],
                        None => &stack_buf[..n.min(stack_buf.len())],
                    };
                    next[..prev.len()].copy_from_slice(prev);
                    heap_buf = Some(next);
                    continue;
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                sleep(Duration::from_millis(15).min(remaining)).await;
            }
        }
    }

    let slice = match heap_buf.as_deref() {
        Some(v) => &v[..last_n.min(v.len())],
        None => &stack_buf[..last_n.min(stack_buf.len())],
    };
    Ok(parse_sni(slice))
}

/// Case-insensitive SNI pattern matching (exact, `*`, or `*.example.com`).
pub fn match_sni(pattern: &str, sni: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        if !suffix.is_empty()
            && sni.len() > suffix.len() + 1
            && sni.as_bytes()[sni.len() - suffix.len() - 1] == b'.'
            && sni.as_bytes()[sni.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
        {
            return true;
        }
    }
    pattern.eq_ignore_ascii_case(sni)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    #[test]
    fn test_match_sni() {
        assert!(match_sni("app.example.com", "APP.EXAMPLE.COM"));
        assert!(match_sni("*.example.com", "sub.example.com"));
        assert!(match_sni("*", "anything.local"));
        assert!(!match_sni("*.example.com", "example.com"));
        assert!(!match_sni("*.example.com", "badexample.com"));
        assert!(!match_sni("*.", "foo."));
    }

    #[test]
    fn test_parse_sni_single_and_multi_record() {
        let host = b"app.example.com";
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&0x0000u16.to_be_bytes());
        let sn_list_len = (host.len() + 3) as u16;
        sni_ext.extend_from_slice(&(sn_list_len + 2).to_be_bytes());
        sni_ext.extend_from_slice(&sn_list_len.to_be_bytes());
        sni_ext.push(0x00);
        sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host);

        let mut extensions = Vec::new();
        extensions.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni_ext);

        let mut handshake = vec![0x01, 0, 0, 0, 0x03, 0x03];
        handshake.extend_from_slice(&[0u8; 32]);
        handshake.push(0);
        handshake.extend_from_slice(&2u16.to_be_bytes());
        handshake.extend_from_slice(&[0x13, 0x01]);
        handshake.push(1);
        handshake.push(0);
        handshake.extend_from_slice(&extensions);

        let hs_len = (handshake.len() - 4) as u32;
        handshake[1] = ((hs_len >> 16) & 0xff) as u8;
        handshake[2] = ((hs_len >> 8) & 0xff) as u8;
        handshake[3] = (hs_len & 0xff) as u8;

        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);

        assert_eq!(parse_sni_status(&record), SniStatus::Found("app.example.com".into()));
        assert_eq!(parse_sni_status(&record[..4]), SniStatus::NeedMore);

        // Multi-record split
        let split = 20;
        let mut multi = vec![0x16, 0x03, 0x01];
        multi.extend_from_slice(&(split as u16).to_be_bytes());
        multi.extend_from_slice(&handshake[..split]);
        multi.extend_from_slice(&[0x16, 0x03, 0x01]);
        multi.extend_from_slice(&((handshake.len() - split) as u16).to_be_bytes());
        multi.extend_from_slice(&handshake[split..]);
        assert_eq!(parse_sni_status(&multi), SniStatus::Found("app.example.com".into()));
        assert_eq!(parse_sni_status(b"GET / HTTP/1.1\r\n"), SniStatus::NotTlsOrNoSni);

        // Partial handshake record followed by non-handshake record must not spin as NeedMore.
        let mut bad_follow = vec![0x16, 0x03, 0x01, 0x00, 0x06, 0x01, 0x00, 0x00, 0x40, 0x03, 0x03];
        bad_follow.extend_from_slice(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
        assert_eq!(parse_sni_status(&bad_follow), SniStatus::NotTlsOrNoSni);
    }

    #[test]
    fn test_parse_sni_malformed_edge_cases() {
        // 1. Zero-length TLS Handshake record is illegal per RFC 8446 §5.1.
        assert_eq!(
            parse_sni_status(&[0x16, 0x03, 0x01, 0x00, 0x00]),
            SniStatus::NotTlsOrNoSni
        );
        // 2. Invalid TLS minor version (> 0x04).
        assert_eq!(
            parse_sni_status(&[0x16, 0x03, 0x09, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00]),
            SniStatus::NotTlsOrNoSni
        );
        // 3. Odd cipher_suites_len (3 bytes) must be rejected immediately.
        let mut odd_cs = vec![0x01, 0, 0, 0, 0x03, 0x03];
        odd_cs.extend_from_slice(&[0u8; 32]);
        odd_cs.push(0); // session_id_len
        odd_cs.extend_from_slice(&3u16.to_be_bytes()); // odd cipher suites length
        odd_cs.extend_from_slice(&[0x13, 0x01, 0x00]);
        odd_cs.push(1);
        odd_cs.push(0);
        let l = (odd_cs.len() - 4) as u32;
        odd_cs[1..4].copy_from_slice(&l.to_be_bytes()[1..4]);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(odd_cs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&odd_cs);
        assert_eq!(parse_sni_status(&rec), SniStatus::NotTlsOrNoSni);

        // 4. Empty SNI hostname (name_len = 0), non-UTF8, and control-char hostnames return NotTlsOrNoSni.
        for bad_host in [&b""[..], &[0xFF, 0xFE, 0xFD], b"bad\r\nhost", b"bad\x00host"] {
            let mut sni_ext = Vec::new();
            sni_ext.extend_from_slice(&0x0000u16.to_be_bytes());
            let sn_list_len = (bad_host.len() + 3) as u16;
            sni_ext.extend_from_slice(&(sn_list_len + 2).to_be_bytes());
            sni_ext.extend_from_slice(&sn_list_len.to_be_bytes());
            sni_ext.push(0x00);
            sni_ext.extend_from_slice(&(bad_host.len() as u16).to_be_bytes());
            sni_ext.extend_from_slice(bad_host);

            let mut hs = vec![0x01, 0, 0, 0, 0x03, 0x03];
            hs.extend_from_slice(&[0u8; 32]);
            hs.push(0);
            hs.extend_from_slice(&2u16.to_be_bytes());
            hs.extend_from_slice(&[0x13, 0x01]);
            hs.push(1);
            hs.push(0);
            hs.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
            hs.extend_from_slice(&sni_ext);
            let hl = (hs.len() - 4) as u32;
            hs[1..4].copy_from_slice(&hl.to_be_bytes()[1..4]);
            let mut r = vec![0x16, 0x03, 0x01];
            r.extend_from_slice(&(hs.len() as u16).to_be_bytes());
            r.extend_from_slice(&hs);
            assert_eq!(parse_sni_status(&r), SniStatus::NotTlsOrNoSni);
        }
    }

    #[tokio::test]
    async fn peek_sni_fast_exits_non_tls_and_bounds_silent_server_speaks_first() {
        // 1. Non-TLS (HTTP / SSH client) returns None immediately without waiting for timeout.
        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lis.local_addr().unwrap();
        let c = tokio::spawn(async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(b"SSH-2.0-OpenSSH_9.0\r\n").await.unwrap();
            sleep(Duration::from_millis(200)).await;
        });
        let (mut srv, _) = lis.accept().await.unwrap();
        let started = Instant::now();
        let res = peek_sni_with_timeout(&mut srv, Duration::from_secs(2)).await.unwrap();
        assert_eq!(res, None);
        assert!(started.elapsed() < Duration::from_millis(250));
        c.await.unwrap();

        // 2. Silent client (server-speaks-first like MySQL/SMTP) exits cleanly at bounded timeout.
        let lis2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = lis2.local_addr().unwrap();
        let c2 = tokio::spawn(async move {
            let _s = TcpStream::connect(addr2).await.unwrap();
            sleep(Duration::from_millis(250)).await;
        });
        let (mut srv2, _) = lis2.accept().await.unwrap();
        let started2 = Instant::now();
        let res2 = peek_sni_with_timeout(&mut srv2, Duration::from_millis(80)).await.unwrap();
        assert_eq!(res2, None);
        assert!(started2.elapsed() < Duration::from_millis(250));
        c2.await.unwrap();

        // 5. Absurd ClientHello handshake length (> 32 KiB) & invalid session_id_len (> 32) fail fast.
        assert_eq!(
            parse_sni_status(&[0x16, 0x03, 0x01, 0x00, 0x10, 0x01, 0xFF, 0xFF, 0xFF, 0x03, 0x03]),
            SniStatus::NotTlsOrNoSni
        );
        let mut bad_sid = vec![0x01, 0, 0, 0, 0x03, 0x03];
        bad_sid.extend_from_slice(&[0u8; 32]);
        bad_sid.push(33); // RFC 8446 max session_id_len is 32
        bad_sid.extend_from_slice(&[0u8; 33]);
        let hl = (bad_sid.len() - 4) as u32;
        bad_sid[1..4].copy_from_slice(&hl.to_be_bytes()[1..4]);
        let mut sid_rec = vec![0x16, 0x03, 0x01];
        sid_rec.extend_from_slice(&(bad_sid.len() as u16).to_be_bytes());
        sid_rec.extend_from_slice(&bad_sid);
        assert_eq!(parse_sni_status(&sid_rec), SniStatus::NotTlsOrNoSni);

        // 6. Partial ClientHello whose cipher_suites_len overflows handshake_len fails fast
        //    instead of spinning as NeedMore; minimum handshake_len (< 41) also fails fast.
        let mut overflow_cs = vec![0x01, 0x00, 0x00, 0x30, 0x03, 0x03]; // handshake_len = 48
        overflow_cs.extend_from_slice(&[0u8; 32]);
        overflow_cs.push(0); // session_id_len = 0
        overflow_cs.extend_from_slice(&200u16.to_be_bytes()); // 200 > 48 remaining!
        let mut overflow_rec = vec![0x16, 0x03, 0x01, 0x00, 0x34]; // rec_len = 52 (partial: only 41 bytes sent)
        overflow_rec.extend_from_slice(&overflow_cs);
        assert_eq!(parse_sni_status(&overflow_rec), SniStatus::NotTlsOrNoSni);

        // 7. Handshake length below minimum valid ClientHello (< 41) rejects immediately.
        assert_eq!(
            parse_sni_status(&[0x16, 0x03, 0x01, 0x00, 0x10, 0x01, 0x00, 0x00, 0x0c, 0x03, 0x03]),
            SniStatus::NotTlsOrNoSni
        );

        // 8. Multi-record ClientHello where SNI is already in record 1 while record 2 is partial
        //    returns Found immediately without waiting for record 2 to finish.
        let host = b"fast.example.com";
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&0x0000u16.to_be_bytes());
        let sn_list_len = (host.len() + 3) as u16;
        sni_ext.extend_from_slice(&(sn_list_len + 2).to_be_bytes());
        sni_ext.extend_from_slice(&sn_list_len.to_be_bytes());
        sni_ext.push(0x00);
        sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host);
        // Add a second padding extension (200 bytes) that spills into record 2.
        let mut exts = sni_ext;
        exts.extend_from_slice(&0x0015u16.to_be_bytes());
        exts.extend_from_slice(&200u16.to_be_bytes());
        exts.extend_from_slice(&[0u8; 200]);

        let mut hs = vec![0x01, 0, 0, 0, 0x03, 0x03];
        hs.extend_from_slice(&[0u8; 32]);
        hs.push(0);
        hs.extend_from_slice(&2u16.to_be_bytes());
        hs.extend_from_slice(&[0x13, 0x01]);
        hs.push(1);
        hs.push(0);
        hs.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        hs.extend_from_slice(&exts);
        let hl = (hs.len() - 4) as u32;
        hs[1..4].copy_from_slice(&hl.to_be_bytes()[1..4]);

        let rec1_len = hs.len() - 180; // includes complete SNI ext, spills padding into rec 2
        let mut partial_multi = vec![0x16, 0x03, 0x01];
        partial_multi.extend_from_slice(&(rec1_len as u16).to_be_bytes());
        partial_multi.extend_from_slice(&hs[..rec1_len]);
        // Record 2 header + only 4 of 180 bytes received so far
        partial_multi.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 180, 0, 0, 0, 0]);
        assert_eq!(parse_sni_status(&partial_multi), SniStatus::Found("fast.example.com".into()));
    }
}
