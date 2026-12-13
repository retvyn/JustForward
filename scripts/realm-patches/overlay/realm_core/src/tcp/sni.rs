//! Non-destructive TLS SNI peek & wildcard domain matching.

use std::io::Result;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::{Instant, sleep, timeout_at};

const MAX_TLS_RECORD_LEN: usize = 18_432;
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

    // Fast path: single TLS record containing the entire ClientHello (zero heap allocation).
    let first_rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if first_rec_len > MAX_TLS_RECORD_LEN {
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
            return SniStatus::NeedMore;
        }
        if buf[offset] != 0x16 || buf[offset + 1] != 0x03 {
            non_handshake_seen = true;
            break;
        }

        let rec_len = u16::from_be_bytes([buf[offset + 3], buf[offset + 4]]) as usize;
        if rec_len > MAX_TLS_RECORD_LEN {
            return SniStatus::NotTlsOrNoSni;
        }
        let rec_payload_start = offset + 5;
        let rec_payload_end = rec_payload_start + rec_len;

        let available_end = std::cmp::min(rec_payload_end, buf.len());
        if available_end > rec_payload_start {
            handshake_payload.extend_from_slice(&buf[rec_payload_start..available_end]);
        }

        if expected_handshake_len.is_none() && handshake_payload.len() >= 4 {
            if handshake_payload[0] != 0x01 {
                return SniStatus::NotTlsOrNoSni;
            }
            let h_len = ((handshake_payload[1] as usize) << 16)
                | ((handshake_payload[2] as usize) << 8)
                | (handshake_payload[3] as usize);
            expected_handshake_len = Some(4 + h_len);
        }

        if let Some(target_len) = expected_handshake_len {
            if handshake_payload.len() >= target_len {
                break;
            }
        }

        if buf.len() < rec_payload_end {
            return SniStatus::NeedMore;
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

    let body_end = handshake_payload.len().min(4 + handshake_len);
    let is_partial = !non_handshake_seen && body_end < 4 + handshake_len;
    parse_client_hello_sni(&handshake_payload[4..body_end], handshake_len, is_partial)
}

fn parse_client_hello_sni(handshake: &[u8], handshake_len: usize, is_partial: bool) -> SniStatus {
    if handshake.len() < 34 {
        return if is_partial { SniStatus::NeedMore } else { SniStatus::NotTlsOrNoSni };
    }
    let mut pos = 34usize;

    if pos >= handshake.len() {
        return if is_partial { SniStatus::NeedMore } else { SniStatus::NotTlsOrNoSni };
    }
    let session_id_len = handshake[pos] as usize;
    pos += 1 + session_id_len;

    if pos + 2 > handshake.len() {
        return if is_partial { SniStatus::NeedMore } else { SniStatus::NotTlsOrNoSni };
    }
    let cipher_suites_len = u16::from_be_bytes([handshake[pos], handshake[pos + 1]]) as usize;
    pos += 2 + cipher_suites_len;

    if pos + 1 > handshake.len() {
        return if is_partial { SniStatus::NeedMore } else { SniStatus::NotTlsOrNoSni };
    }
    let comp_methods_len = handshake[pos] as usize;
    pos += 1 + comp_methods_len;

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

            let list_end = std::cmp::min(sn_end, sn_pos + sn_list_len);
            while sn_pos + 3 <= list_end {
                let name_type = handshake[sn_pos];
                let name_len = u16::from_be_bytes([handshake[sn_pos + 1], handshake[sn_pos + 2]]) as usize;
                sn_pos += 3;
                if sn_pos + name_len > list_end {
                    break;
                }
                if name_type == 0 {
                    if let Ok(host) = std::str::from_utf8(&handshake[sn_pos..sn_pos + name_len]) {
                        return SniStatus::Found(host.to_string());
                    }
                }
                sn_pos += name_len;
            }
            return SniStatus::NotTlsOrNoSni;
        }

        pos += ext_len;
    }

    if pos < ext_end && is_partial {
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
        if sni.len() > suffix.len() + 1
            && sni.as_bytes()[sni.len() - suffix.len() - 1] == b'.'
            && sni[sni.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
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
    }
}
