use std::io::{Error, ErrorKind, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use bytes::Buf;
use log::{debug, info};

use proxy_protocol::ProxyHeader;
use proxy_protocol::{encode, parse};
use proxy_protocol::{version1 as v1, version2 as v2};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout};

use crate::endpoint::ProxyOpts;

const V1_MAGIC: &[u8; 6] = b"PROXY ";
const V1_MAX_LEN: usize = 107;
const V2_MAGIC: &[u8; 12] = b"\x0D\x0A\x0D\x0A\x00\x0D\x0A\x51\x55\x49\x54\x0A";
const V2_MAX_PAYLOAD_LEN: usize = 4096;

/// Fail-fast validation of the 16-byte PROXY protocol v2 header BEFORE allocating
/// payload memory or waiting for slow-loris payload bytes.
/// Returns `Ok(addr_len)` when the fixed header is structurally valid.
fn validate_v2_header(hdr: &[u8; 16]) -> Result<usize> {
    if &hdr[..12] != V2_MAGIC {
        return Err(Error::new(ErrorKind::InvalidData, "invalid proxy-protocol-v2 signature"));
    }
    if (hdr[12] & 0xF0) != 0x20 {
        return Err(Error::new(ErrorKind::InvalidData, "invalid proxy-protocol-v2 version"));
    }
    let cmd = hdr[12] & 0x0F;
    if cmd > 0x01 {
        return Err(Error::new(ErrorKind::InvalidData, "invalid proxy-protocol-v2 command"));
    }
    let addr_len = u16::from_be_bytes([hdr[14], hdr[15]]) as usize;
    if addr_len > V2_MAX_PAYLOAD_LEN {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "proxy-protocol-v2 header exceeds maximum length",
        ));
    }
    if cmd == 0x01 {
        let fam = hdr[13];
        let min_len = match fam {
            0x00 => 0,
            0x11 | 0x12 => 12,
            0x21 | 0x22 => 36,
            0x31 | 0x32 => 216,
            _ => {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "invalid proxy-protocol-v2 address family/protocol",
                ));
            }
        };
        if addr_len < min_len {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "proxy-protocol-v2 payload shorter than address family minimum",
            ));
        }
    }
    Ok(addr_len)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyInfo {
    pub client_addr: SocketAddr,
    pub server_addr: SocketAddr,
}

#[inline]
fn canonical_sockaddr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

async fn read_with_deadline<F, T>(deadline: Option<Instant>, fut: F) -> Result<T>
where
    F: std::future::Future<Output = Result<T>>,
{
    match deadline {
        Some(d) => {
            let remaining = d.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::new(ErrorKind::TimedOut, "accept proxy timeout"));
            }
            match timeout(remaining, fut).await {
                Ok(res) => res,
                Err(_) => Err(Error::new(ErrorKind::TimedOut, "accept proxy timeout")),
            }
        }
        None => fut.await,
    }
}

async fn read_exact_bounded(src: &mut TcpStream, buf: &mut [u8], deadline: Option<Instant>) -> Result<()> {
    read_with_deadline(deadline, async {
        src.read_exact(buf).await.map(|_| ())
    })
    .await
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

/// Fail-fast validation for PROXY protocol v1 header bytes (before CRLF).
/// Rejects NUL bytes, bare LF, CR not followed by LF, and non-printable ASCII
/// control bytes immediately instead of stalling until accept_proxy_timeout.
fn validate_v1_prefix(buf: &[u8]) -> Result<()> {
    for (i, &b) in buf.iter().enumerate() {
        if b == b'\r' {
            if let Some(&next) = buf.get(i + 1) {
                if next != b'\n' {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        "proxy-protocol-v1 bare cr without lf",
                    ));
                }
            }
            continue;
        }
        if b == b'\n' {
            if i == 0 || buf[i - 1] != b'\r' {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "proxy-protocol-v1 bare lf without cr",
                ));
            }
            continue;
        }
        if b < 0x20 || b > 0x7E {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "proxy-protocol-v1 invalid control byte",
            ));
        }
    }
    Ok(())
}

/// Read and consume a fragmented PROXY v1 or v2 header directly from `src` without
/// `MSG_PEEK` polling, guaranteeing immediate EOF detection even when `deadline` is `None`.
async fn read_fragmented_proxy_header(src: &mut TcpStream, deadline: Option<Instant>) -> Result<Vec<u8>> {
    let mut prefix = [0u8; 6];
    read_exact_bounded(src, &mut prefix, deadline).await?;

    if &prefix == V1_MAGIC {
        let mut buf = Vec::with_capacity(V1_MAX_LEN);
        buf.extend_from_slice(&prefix);
        let mut byte = [0u8; 1];
        let mut saw_cr = false;
        while buf.len() < V1_MAX_LEN {
            read_exact_bounded(src, &mut byte, deadline).await?;
            let b = byte[0];
            if saw_cr {
                if b == b'\n' {
                    buf.push(b);
                    return Ok(buf);
                }
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "proxy-protocol-v1 bare cr without lf",
                ));
            }
            if b == b'\r' {
                saw_cr = true;
                buf.push(b);
                continue;
            }
            if b == b'\n' {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "proxy-protocol-v1 bare lf without cr",
                ));
            }
            if b < 0x20 || b > 0x7E {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "proxy-protocol-v1 invalid control byte",
                ));
            }
            buf.push(b);
        }
        return Err(Error::new(
            ErrorKind::InvalidData,
            "proxy-protocol-v1 header too long without crlf",
        ));
    }

    if prefix == V2_MAGIC[..6] {
        let mut hdr = [0u8; 16];
        hdr[..6].copy_from_slice(&prefix);
        read_exact_bounded(src, &mut hdr[6..16], deadline).await?;
        let addr_len = validate_v2_header(&hdr)?;
        let total_len = 16 + addr_len;
        let mut buf = vec![0u8; total_len];
        buf[..16].copy_from_slice(&hdr);
        if addr_len > 0 {
            read_exact_bounded(src, &mut buf[16..], deadline).await?;
        }
        return Ok(buf);
    }

    Err(Error::new(ErrorKind::InvalidData, "invalid proxy protocol header"))
}

pub async fn handle_accept_proxy(src: &mut TcpStream, accept_proxy_timeout: usize) -> Result<Option<ProxyInfo>> {
    let deadline = if accept_proxy_timeout == 0 {
        None
    } else {
        Some(Instant::now() + Duration::from_secs(accept_proxy_timeout as u64))
    };

    // Fast path: single non-destructive peek covers >99% of complete v1/v2 headers in 2 syscalls.
    let mut stack_buf = [0u8; 536];
    let n = read_with_deadline(deadline, src.peek(&mut stack_buf)).await?;
    if n == 0 {
        return Err(Error::new(
            ErrorKind::UnexpectedEof,
            "unexpected eof while accepting proxy header",
        ));
    }
    let cur = &stack_buf[..n];

    let complete_in_peek = if n >= V1_MAGIC.len() && cur.starts_with(V1_MAGIC) {
        let v1_window = &cur[..n.min(V1_MAX_LEN)];
        if let Some(crlf_pos) = find_crlf(v1_window) {
            validate_v1_prefix(&v1_window[..crlf_pos + 2])?;
            true
        } else {
            validate_v1_prefix(v1_window)?;
            if n >= V1_MAX_LEN {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "proxy-protocol-v1 header too long without crlf",
                ));
            }
            false
        }
    } else if n < V1_MAGIC.len() && V1_MAGIC.starts_with(cur) {
        false
    } else if n >= V2_MAGIC.len() && cur.starts_with(V2_MAGIC) {
        if n < 16 {
            false
        } else {
            let mut hdr = [0u8; 16];
            hdr.copy_from_slice(&cur[..16]);
            let addr_len = validate_v2_header(&hdr)?;
            let total_len = 16 + addr_len;
            n >= total_len
        }
    } else if n < V2_MAGIC.len() && V2_MAGIC.starts_with(cur) {
        false
    } else {
        return Err(Error::new(ErrorKind::InvalidData, "invalid proxy protocol header"));
    };

    let (header, parsed_n) = if complete_in_peek {
        debug!("[tcp]peek initial {} bytes: {:x?}", n, cur);
        let mut slice = cur;
        let header = parse(&mut slice).map_err(Error::other)?;
        let parsed_n = n - slice.remaining();
        // Consume exact parsed header bytes from kernel recv queue, leaving payload intact.
        src.read_exact(&mut stack_buf[..parsed_n]).await?;
        (header, parsed_n)
    } else {
        let fragmented = read_fragmented_proxy_header(src, deadline).await?;
        debug!("[tcp]read fragmented proxy header {} bytes", fragmented.len());
        let mut slice = fragmented.as_slice();
        let header = parse(&mut slice).map_err(Error::other)?;
        let parsed_n = fragmented.len() - slice.remaining();
        if parsed_n != fragmented.len() {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "proxy protocol header length mismatch",
            ));
        }
        (header, parsed_n)
    };

    debug!("[tcp]proxy-protocol parsed, {} bytes", parsed_n);

    let proxy_info = handle_header(header).map(|(client_addr, server_addr)| ProxyInfo {
        client_addr: canonical_sockaddr(client_addr),
        server_addr: canonical_sockaddr(server_addr),
    });

    Ok(proxy_info)
}

pub async fn handle_send_proxy(
    src: &TcpStream,
    peer_addr_fallback: Option<SocketAddr>,
    dst: &mut TcpStream,
    proxy_info: Option<ProxyInfo>,
    send_proxy_version: usize,
) -> Result<()> {
    let (client_addr, server_addr) = match proxy_info {
        Some(info) => normalize_pair(info.client_addr, info.server_addr),
        None => {
            let raw_client = match src.peer_addr() {
                Ok(addr) => addr,
                Err(e) => match peer_addr_fallback {
                    Some(addr) => addr,
                    None => return Err(e),
                },
            };
            let client = canonical_sockaddr(raw_client);
            let local = src.local_addr().ok().map(canonical_sockaddr);
            let server = match (client, local) {
                (SocketAddr::V4(_), Some(SocketAddr::V4(s))) => SocketAddr::V4(s),
                (SocketAddr::V6(_), Some(SocketAddr::V6(s))) => SocketAddr::V6(s),
                (SocketAddr::V4(_), _) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                (SocketAddr::V6(_), _) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            };
            (client, server)
        }
    };

    let header = encode(make_header(client_addr, server_addr, send_proxy_version)?).map_err(Error::other)?;
    debug!("[tcp]send initial {} bytes: {:x?}", header.len(), header);
    dst.write_all(&header).await?;

    Ok(())
}

fn normalize_pair(client: SocketAddr, server: SocketAddr) -> (SocketAddr, SocketAddr) {
    let c = canonical_sockaddr(client);
    let s = canonical_sockaddr(server);
    match (c, s) {
        (SocketAddr::V4(_), SocketAddr::V4(_)) | (SocketAddr::V6(_), SocketAddr::V6(_)) => (c, s),
        (SocketAddr::V4(_), SocketAddr::V6(_)) => (c, SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), s.port())),
        (SocketAddr::V6(_), SocketAddr::V4(_)) => (c, SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), s.port())),
    }
}

#[allow(dead_code)]
pub async fn handle_proxy(src: &mut TcpStream, dst: &mut TcpStream, opts: ProxyOpts) -> Result<()> {
    let ProxyOpts {
        send_proxy,
        accept_proxy,
        send_proxy_version,
        accept_proxy_timeout,
    } = opts;

    let proxy_info = if accept_proxy {
        handle_accept_proxy(src, accept_proxy_timeout).await?
    } else {
        None
    };

    if send_proxy {
        handle_send_proxy(src, None, dst, proxy_info, send_proxy_version).await?;
    }

    Ok(())
}

fn make_header(client_addr: SocketAddr, server_addr: SocketAddr, send_proxy_version: usize) -> Result<ProxyHeader> {
    match send_proxy_version {
        1 => make_header_v1(client_addr, server_addr),
        _ => make_header_v2(client_addr, server_addr),
    }
}

fn make_header_v1(client_addr: SocketAddr, server_addr: SocketAddr) -> Result<ProxyHeader> {
    debug!("[tcp]send proxy-protocol-v1: {} => {}", client_addr, server_addr);

    let addresses = match (client_addr, server_addr) {
        (SocketAddr::V4(source), SocketAddr::V4(destination)) => v1::ProxyAddresses::Ipv4 { source, destination },
        (SocketAddr::V6(source), SocketAddr::V6(destination)) => v1::ProxyAddresses::Ipv6 { source, destination },
        _ => {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "proxy-protocol-v1 address family mismatch",
            ));
        }
    };

    Ok(ProxyHeader::Version1 { addresses })
}

fn make_header_v2(client_addr: SocketAddr, server_addr: SocketAddr) -> Result<ProxyHeader> {
    debug!("[tcp]send proxy-protocol-v2: {} => {}", client_addr, server_addr);

    let addresses = match (client_addr, server_addr) {
        (SocketAddr::V4(source), SocketAddr::V4(destination)) => v2::ProxyAddresses::Ipv4 { source, destination },
        (SocketAddr::V6(source), SocketAddr::V6(destination)) => v2::ProxyAddresses::Ipv6 { source, destination },
        _ => {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "proxy-protocol-v2 address family mismatch",
            ));
        }
    };

    Ok(ProxyHeader::Version2 {
        command: v2::ProxyCommand::Proxy,
        transport_protocol: v2::ProxyTransportProtocol::Stream,
        addresses,
    })
}

fn handle_header(header: ProxyHeader) -> Option<(SocketAddr, SocketAddr)> {
    use ProxyHeader::{Version1, Version2};
    match header {
        Version1 { addresses } => handle_header_v1(addresses),
        Version2 {
            command,
            transport_protocol,
            addresses,
        } => handle_header_v2(command, transport_protocol, addresses),
        _ => {
            info!("[tcp]accept proxy-protocol-v?");
            None
        }
    }
}

fn handle_header_v1(addr: v1::ProxyAddresses) -> Option<(SocketAddr, SocketAddr)> {
    use v1::ProxyAddresses::*;
    match addr {
        Unknown => {
            info!("[tcp]accept proxy-protocol-v1: unknown");
            None
        }
        Ipv4 { source, destination } => {
            info!("[tcp]accept proxy-protocol-v1: {} => {}", source, destination);
            Some((SocketAddr::V4(source), SocketAddr::V4(destination)))
        }
        Ipv6 { source, destination } => {
            info!("[tcp]accept proxy-protocol-v1: {} => {}", source, destination);
            Some((SocketAddr::V6(source), SocketAddr::V6(destination)))
        }
    }
}

fn handle_header_v2(
    cmd: v2::ProxyCommand,
    proto: v2::ProxyTransportProtocol,
    addr: v2::ProxyAddresses,
) -> Option<(SocketAddr, SocketAddr)> {
    use v2::ProxyAddresses as Address;
    use v2::ProxyCommand as Command;
    use v2::ProxyTransportProtocol as Protocol;

    if let Command::Local = cmd {
        info!("[tcp]accept proxy-protocol-v2: command = LOCAL, ignore");
        return None;
    }

    match proto {
        Protocol::Stream => {}
        Protocol::Unspec => {
            info!("[tcp]accept proxy-protocol-v2: protocol = UNSPEC, ignore");
            return None;
        }
        Protocol::Datagram => {
            info!("[tcp]accept proxy-protocol-v2: protocol = DGRAM, ignore");
            return None;
        }
    }

    match addr {
        Address::Ipv4 { source, destination } => {
            info!("[tcp]accept proxy-protocol-v2: {} => {}", source, destination);
            Some((SocketAddr::V4(source), SocketAddr::V4(destination)))
        }
        Address::Ipv6 { source, destination } => {
            info!("[tcp]accept proxy-protocol-v2: {} => {}", source, destination);
            Some((SocketAddr::V6(source), SocketAddr::V6(destination)))
        }
        Address::Unspec => {
            info!("[tcp]accept proxy-protocol-v2: af_family = AF_UNSPEC, ignore");
            None
        }
        Address::Unix { .. } => {
            info!("[tcp]accept proxy-protocol-v2: af_family = AF_UNIX, ignore");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn canonicalizes_ipv4_mapped_ipv6_pair_for_dual_stack_proxy() {
        let mapped_client: SocketAddr = "[::ffff:203.0.113.10]:54321".parse().unwrap();
        let mapped_server: SocketAddr = "[::ffff:10.0.0.1]:443".parse().unwrap();
        let (c, s) = normalize_pair(mapped_client, mapped_server);
        assert_eq!(c, "203.0.113.10:54321".parse().unwrap());
        assert_eq!(s, "10.0.0.1:443".parse().unwrap());
        let encoded = encode(make_header(c, s, 1).unwrap()).unwrap();
        assert_eq!(
            std::str::from_utf8(&encoded).unwrap(),
            "PROXY TCP4 203.0.113.10 10.0.0.1 54321 443\r\n"
        );

        // Mismatched address families return InvalidInput instead of panicking.
        let v4: SocketAddr = "192.0.2.1:1234".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        assert_eq!(make_header(v4, v6, 1).unwrap_err().kind(), ErrorKind::InvalidInput);
        assert_eq!(make_header(v6, v4, 2).unwrap_err().kind(), ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn handles_fragmented_v1_v2_local_oversize_and_eof_with_zero_timeout() {
        // 1. Fragmented PROXY v1 preserves trailing application bytes cleanly.
        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lis.local_addr().unwrap();
        let c = tokio::spawn(async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(b"PRO").await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            s.write_all(b"XY TCP4 198.51.100.1 10.0.0.2 1234 443\r\nHELLO").await.unwrap();
        });
        let (mut srv, _) = lis.accept().await.unwrap();
        let info = handle_accept_proxy(&mut srv, 5).await.unwrap().unwrap();
        assert_eq!(info.client_addr, "198.51.100.1:1234".parse().unwrap());
        assert_eq!(info.server_addr, "10.0.0.2:443".parse().unwrap());
        let mut tail = [0u8; 5];
        srv.read_exact(&mut tail).await.unwrap();
        assert_eq!(&tail, b"HELLO");
        c.await.unwrap();

        // 2. Fragmented PROXY v2 LOCAL health-check returns Ok(None) and preserves payload.
        let local_v2 = encode(ProxyHeader::Version2 {
            command: v2::ProxyCommand::Local,
            transport_protocol: v2::ProxyTransportProtocol::Unspec,
            addresses: v2::ProxyAddresses::Unspec,
        })
        .unwrap();
        let lis2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = lis2.local_addr().unwrap();
        let c2 = tokio::spawn(async move {
            let mut s = TcpStream::connect(addr2).await.unwrap();
            s.write_all(&local_v2[..8]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            s.write_all(&local_v2[8..]).await.unwrap();
            s.write_all(b"PING").await.unwrap();
        });
        let (mut srv2, _) = lis2.accept().await.unwrap();
        let info2 = handle_accept_proxy(&mut srv2, 5).await.unwrap();
        assert_eq!(info2, None);
        let mut ping = [0u8; 4];
        srv2.read_exact(&mut ping).await.unwrap();
        assert_eq!(&ping, b"PING");
        c2.await.unwrap();

        // 3. Truncated prefix + peer EOF with accept_proxy_timeout=0 returns UnexpectedEof immediately (no infinite loop!).
        let lis3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr3 = lis3.local_addr().unwrap();
        let c3 = tokio::spawn(async move {
            let mut s = TcpStream::connect(addr3).await.unwrap();
            s.write_all(b"PR").await.unwrap();
            drop(s);
        });
        let (mut srv3, _) = lis3.accept().await.unwrap();
        let err = tokio::time::timeout(Duration::from_secs(2), handle_accept_proxy(&mut srv3, 0))
            .await
            .expect("must not hang on EOF with timeout=0")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
        c3.await.unwrap();

        // 4. Oversize PROXY v1 (>107 bytes without CRLF) is rejected immediately.
        let lis4 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr4 = lis4.local_addr().unwrap();
        let c4 = tokio::spawn(async move {
            let mut s = TcpStream::connect(addr4).await.unwrap();
            let mut bad = b"PROXY ".to_vec();
            bad.extend_from_slice(&[b'A'; 120]);
            bad.extend_from_slice(b"\r\n");
            s.write_all(&bad).await.unwrap();
        });
        let (mut srv4, _) = lis4.accept().await.unwrap();
        assert!(handle_accept_proxy(&mut srv4, 5).await.is_err());
        c4.await.unwrap();
    }

    #[tokio::test]
    async fn rejects_malformed_v1_control_bytes_and_bad_v2_version_fast() {
        // Each malformed partial frame stays open (silent peer) so a non-fail-fast
        // parser would hang for the 5-second timeout instead of returning InvalidData immediately.
        let cases: &[&[u8]] = &[
            b"PROXY TCP4 \x00",       // NUL byte
            b"PROXY TCP4 1.2.3.4\n",  // bare LF without CR
            b"PROXY TCP4 1.2.3.4\rX", // CR followed by non-LF
            b"\x0D\x0A\x0D\x0A\x00\x0D\x0A\x51\x55\x49\x54\x0A\x31\x11\x00\x0C", // v2 bad version nibble (3)
            b"\x0D\x0A\x0D\x0A\x00\x0D\x0A\x51\x55\x49\x54\x0A\x22\x11\x00\x0C", // v2 invalid command (2)
            b"\x0D\x0A\x0D\x0A\x00\x0D\x0A\x51\x55\x49\x54\x0A\x21\x99\x00\x0C", // v2 invalid family (0x99)
            b"\x0D\x0A\x0D\x0A\x00\x0D\x0A\x51\x55\x49\x54\x0A\x21\x11\x00\x04", // v2 TCP4 addr_len < 12
            b"\x0D\x0A\x0D\x0A\x00\x0D\x0A\x51\x55\x49\x54\x0A\x21\x21\x00\x10", // v2 TCP6 addr_len < 36
            b"\x0D\x0A\x0D\x0A\x00\x0D\x0A\x51\x55\x49\x54\x0A\x21\x11\x10\x01", // v2 addr_len = 4097 (> 4096 cap)
        ];

        for &payload in cases {
            let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = lis.local_addr().unwrap();
            let hold = tokio::spawn(async move {
                let mut s = TcpStream::connect(addr).await.unwrap();
                // Trickle first 4 bytes then rest to exercise fragmented path too.
                let split = 4.min(payload.len());
                s.write_all(&payload[..split]).await.unwrap();
                tokio::time::sleep(Duration::from_millis(10)).await;
                let _ = s.write_all(&payload[split..]).await;
                tokio::time::sleep(Duration::from_secs(2)).await;
            });
            let (mut srv, _) = lis.accept().await.unwrap();
            let started = Instant::now();
            let err = tokio::time::timeout(Duration::from_millis(500), handle_accept_proxy(&mut srv, 5))
                .await
                .expect("malformed proxy header stalled instead of failing fast")
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidData);
            assert!(started.elapsed() < Duration::from_millis(400));
            hold.abort();
        }
    }
}
