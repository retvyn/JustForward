//! Zero-dependency HTTP/1.1 JSON Control API over Unix domain socket (`0600`).

use std::io::{Error, ErrorKind, Result};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Semaphore, watch};
use tokio::time::{Instant, timeout, timeout_at};

use crate::VERSION;
use crate::conf::{EndpointConf, FullConf};
use crate::manager::EndpointManager;

const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_HTTP_HEADERS: usize = 128;
const MAX_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_CONCURRENT_API_CONNS: usize = 64;
const CONNECTION_IO_TIMEOUT: Duration = Duration::from_secs(15);
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

fn is_immediate_retry_accept_error(e: &Error) -> bool {
    if matches!(e.kind(), ErrorKind::ConnectionAborted | ErrorKind::ConnectionReset | ErrorKind::Interrupted | ErrorKind::TimedOut | ErrorKind::NetworkDown | ErrorKind::NetworkUnreachable | ErrorKind::HostUnreachable) {
        return true;
    }
    #[cfg(target_os = "linux")]
    if matches!(e.raw_os_error(), Some(1 | 64 | 71 | 92 | 95 | 100 | 101 | 110 | 112 | 113)) { return true; }
    false
}

fn is_transient_resource_accept_error(e: &Error) -> bool {
    #[cfg(target_os = "linux")]
    if matches!(e.raw_os_error(), Some(12 | 23 | 24 | 105)) { return true; }
    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
    if matches!(e.raw_os_error(), Some(12 | 23 | 24 | 55)) { return true; }
    matches!(e.kind(), ErrorKind::OutOfMemory | ErrorKind::WouldBlock)
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketIdentity { pub dev: u64, pub ino: u64 }

#[cfg(unix)]
fn ensure_parent_dir_private(parent: &std::path::Path) -> Result<()> {
    use std::{fs, os::unix::fs::PermissionsExt};
    let (mut missing, mut cur) = (Vec::new(), Some(parent));
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() || fs::symlink_metadata(dir).is_ok() { break; }
        missing.push(dir.to_path_buf());
        cur = dir.parent();
    }
    for dir in missing.into_iter().rev() {
        match fs::create_dir(&dir) {
            Ok(()) => { let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)); }
            Err(e) if e.kind() == ErrorKind::AlreadyExists && dir.is_dir() => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(unix)]
pub fn bind_unix(socket_path: &str) -> Result<(tokio::net::UnixListener, SocketIdentity)> {
    use std::{fs, os::unix::fs::{MetadataExt, PermissionsExt}, path::Path};
    let path = Path::new(socket_path);
    if let Some(parent) = path.parent() { ensure_parent_dir_private(parent)?; }
    let displaced = format!("{socket_path}.displaced.{}", std::process::id());
    let mut had_displaced = false;
    if fs::symlink_metadata(path).is_ok() {
        let _ = fs::remove_file(&displaced);
        if fs::rename(path, &displaced).is_ok() { had_displaced = true; } else { let _ = fs::remove_file(path); }
    }
    let bind_res = tokio::net::UnixListener::bind(path);
    if had_displaced { let _ = fs::remove_file(&displaced); }
    let listener = bind_res?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    let meta = fs::symlink_metadata(path)?;
    Ok((listener, SocketIdentity { dev: meta.dev(), ino: meta.ino() }))
}

#[cfg(unix)]
pub fn remove_unix_socket_if_same(socket_path: &str, expected: SocketIdentity) {
    use std::os::unix::fs::MetadataExt;
    if let Ok(m) = std::fs::symlink_metadata(socket_path) {
        if m.dev() == expected.dev && m.ino() == expected.ino { let _ = std::fs::remove_file(socket_path); }
    }
}

#[cfg(unix)]
pub async fn serve_unix_listener_with_shutdown(
    listener: tokio::net::UnixListener,
    socket_path: &str,
    manager: Arc<EndpointManager>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    log::info!("[api] control API listening on unix://{socket_path}");
    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_API_CONNS));
    loop {
        if *shutdown_rx.borrow() { return Ok(()); }
        let accept_res = tokio::select! {
            biased;
            res = shutdown_rx.changed() => if res.is_err() || *shutdown_rx.borrow() { return Ok(()); } else { continue },
            res = listener.accept() => res.map(|(s, _)| s),
        };
        let stream = match accept_res {
            Ok(s) => s,
            Err(e) if is_immediate_retry_accept_error(&e) => continue,
            Err(e) if is_transient_resource_accept_error(&e) => {
                tokio::select! {
                    _ = tokio::time::sleep(ACCEPT_ERROR_BACKOFF) => {}
                    res = shutdown_rx.changed() => if res.is_err() || *shutdown_rx.borrow() { return Ok(()); },
                }
                continue;
            }
            Err(e) => return Err(e),
        };
        let Ok(permit) = conn_sem.clone().try_acquire_owned() else { drop(stream); continue; };
        let mgr = manager.clone();
        tokio::spawn(async move { let _p = permit; let _ = handle_http_connection_with_timeout(stream, mgr, CONNECTION_IO_TIMEOUT).await; });
    }
}

fn decode_percent(input: &str) -> String {
    let (bytes, mut out, mut i) = (input.as_bytes(), Vec::with_capacity(input.len()), 0);
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Some(v) = std::str::from_utf8(&bytes[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(v); i += 3; continue;
            }
        }
        out.push(bytes[i]); i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_single_endpoint(body: &[u8]) -> std::result::Result<EndpointConf, String> {
    let text = std::str::from_utf8(body).map_err(|e| format!("invalid utf-8 body: {e}"))?;
    if let Ok(ep) = serde_json::from_str::<EndpointConf>(text) { return Ok(ep); }
    let toml_err = match toml::from_str::<EndpointConf>(text) { Ok(ep) => return Ok(ep), Err(e) => e };
    if let Ok(mut full) = FullConf::from_conf_str(text) {
        full.apply_global_opts();
        if full.endpoints.len() == 1 { return Ok(full.endpoints.remove(0)); }
        return Err(format!("expected 1 endpoint, found {}", full.endpoints.len()));
    }
    Err(format!("invalid endpoint payload: {toml_err}"))
}

async fn write_json_response<S: AsyncWrite + Unpin>(stream: &mut S, status: u16, reason: &str, payload: &Value, io_timeout: Duration) -> Result<()> {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{\"code\":1}".to_vec());
    let mut frame = format!("HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
    frame.extend_from_slice(&body);
    timeout(io_timeout, async { stream.write_all(&frame).await?; stream.flush().await }).await.map_err(|_| Error::new(ErrorKind::TimedOut, "response write timeout"))?
}

async fn write_err<S: AsyncWrite + Unpin>(stream: &mut S, status: u16, reason: &str, msg: &str, io_timeout: Duration) -> Result<()> {
    write_json_response(stream, status, reason, &json!({"code": 1, "error": msg}), io_timeout).await
}

async fn handle_http_connection_with_timeout<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, manager: Arc<EndpointManager>, io_timeout: Duration) -> Result<()> {
    let (deadline, mut buf, mut chunk) = (Instant::now() + io_timeout, Vec::with_capacity(4096), [0u8; 4096]);
    let header_end = loop {
        let n = timeout_at(deadline, stream.read(&mut chunk)).await.map_err(|_| Error::new(ErrorKind::TimedOut, "header timeout"))??;
        if n == 0 { return Ok(()); }
        let from = buf.len().saturating_sub(3);
        buf.extend_from_slice(&chunk[..n]);
        if let Some(rel) = buf[from..].windows(4).position(|w| w == b"\r\n\r\n") {
            let end = from + rel + 4;
            if end > MAX_HTTP_HEADER_BYTES { return write_err(&mut stream, 431, "Request Header Fields Too Large", "headers too large", io_timeout).await; }
            break end;
        }
        if buf.len() > MAX_HTTP_HEADER_BYTES { return write_err(&mut stream, 431, "Request Header Fields Too Large", "headers too large", io_timeout).await; }
    };
    let head = String::from_utf8_lossy(&buf[..header_end - 4]).into_owned();
    let mut lines = head.split("\r\n");
    let Some(req_line) = lines.next() else { return write_err(&mut stream, 400, "Bad Request", "empty request", io_timeout).await; };
    let mut parts = req_line.split_whitespace();
    let (method, raw_target, version) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    if method.is_empty() || raw_target.is_empty() || !matches!(version, "HTTP/1.1" | "HTTP/1.0") || parts.next().is_some() {
        return write_err(&mut stream, 400, "Bad Request", "malformed HTTP request line", io_timeout).await;
    }
    let path = raw_target.split('?').next().unwrap_or(raw_target);
    let (mut content_length, mut has_te, mut header_count) = (None, false, 0usize);
    for line in lines {
        header_count += 1;
        if header_count > MAX_HTTP_HEADERS { return write_err(&mut stream, 431, "Request Header Fields Too Large", "too many headers", io_timeout).await; }
        let Some((k, v)) = line.split_once(':') else { continue };
        let v = v.trim();
        if k.trim().eq_ignore_ascii_case("transfer-encoding") { has_te = true; }
        else if k.trim().eq_ignore_ascii_case("content-length") {
            let Some(parsed) = (!v.is_empty() && v.bytes().all(|b| b.is_ascii_digit())).then(|| v.parse::<usize>().ok()).flatten() else {
                return write_err(&mut stream, 400, "Bad Request", "invalid Content-Length", io_timeout).await;
            };
            if content_length.is_some_and(|prev| prev != parsed) { return write_err(&mut stream, 400, "Bad Request", "conflicting Content-Length", io_timeout).await; }
            content_length = Some(parsed);
        }
    }
    if has_te { return write_err(&mut stream, 501, "Not Implemented", "Transfer-Encoding unsupported", io_timeout).await; }
    let content_length = content_length.unwrap_or(0);
    if content_length > MAX_HTTP_BODY_BYTES { return write_err(&mut stream, 413, "Payload Too Large", "body exceeds 16 MiB limit", io_timeout).await; }
    let mut body = buf.split_off(header_end);
    while body.len() < content_length {
        let to_read = (content_length - body.len()).min(chunk.len());
        let n = timeout_at(deadline, stream.read(&mut chunk[..to_read])).await.map_err(|_| Error::new(ErrorKind::TimedOut, "body timeout"))??;
        if n == 0 {
            let _ = write_err(&mut stream, 400, "Bad Request", "incomplete body", io_timeout).await;
            return Err(Error::new(ErrorKind::UnexpectedEof, "premature EOF"));
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);
    let (status, reason, payload) = dispatch_request(method, path, &body, &manager).await;
    write_json_response(&mut stream, status, reason, &payload, io_timeout).await
}

fn decode_endpoint_id(path: &str) -> std::result::Result<String, (u16, &'static str, Value)> {
    let id = decode_percent(path.strip_prefix("/endpoints/").unwrap_or(""));
    if id.trim().is_empty() || id.contains('/') || id.bytes().any(|b| b.is_ascii_control()) {
        return Err((400, "Bad Request", json!({"code": 1, "error": "invalid endpoint id"})));
    }
    Ok(id)
}

async fn dispatch_request(method: &str, path: &str, body: &[u8], manager: &EndpointManager) -> (u16, &'static str, Value) {
    match (method, path) {
        ("GET", "/health") => {
            let errors = manager.last_reconcile_errors().await;
            if errors.is_empty() {
                (200, "OK", json!({"code": 0, "status": "ok", "version": VERSION, "endpoints": manager.len().await}))
            } else {
                (503, "Service Unavailable", json!({"code": 1, "status": "degraded", "version": VERSION, "endpoints": manager.len().await, "errors": errors}))
            }
        }
        ("GET", "/endpoints") | ("GET", "/config") => (200, "OK", json!({"code": 0, "endpoints": manager.list_endpoints().await})),
        ("POST", "/endpoints") => match parse_single_endpoint(body) {
            Ok(ep) => match manager.upsert_endpoint(None, ep).await {
                Ok(r) => (200, "OK", json!({"code": 0, "action": r.action, "endpoint": r.endpoint})),
                Err(e) => (409, "Conflict", json!({"code": 1, "error": e})),
            },
            Err(e) => (400, "Bad Request", json!({"code": 1, "error": e})),
        },
        ("PUT", "/endpoints") => match std::str::from_utf8(body).map_err(|e| e.to_string()).and_then(|t| FullConf::from_conf_str(t).map_err(|e| e.to_string())) {
            Ok(full) => {
                let s = manager.reconcile_full_conf(full).await;
                if s.errors.is_empty() { (200, "OK", json!({"code": 0, "summary": s})) } else { (409, "Conflict", json!({"code": 1, "summary": s})) }
            }
            Err(e) => (400, "Bad Request", json!({"code": 1, "error": e})),
        },
        ("POST", "/reload") => match manager.reload_from_disk().await {
            Ok(s) if s.errors.is_empty() => (200, "OK", json!({"code": 0, "summary": s})),
            Ok(s) => (409, "Conflict", json!({"code": 1, "summary": s})),
            Err(e) => (400, "Bad Request", json!({"code": 1, "error": e})),
        },
        ("PUT", p) if p.starts_with("/endpoints/") => match decode_endpoint_id(p) {
            Err(resp) => resp,
            Ok(id) => match parse_single_endpoint(body) {
                Ok(ep) => match manager.upsert_endpoint(Some(id), ep).await {
                    Ok(r) => (200, "OK", json!({"code": 0, "action": r.action, "endpoint": r.endpoint})),
                    Err(e) => (409, "Conflict", json!({"code": 1, "error": e})),
                },
                Err(e) => (400, "Bad Request", json!({"code": 1, "error": e})),
            },
        },
        ("DELETE", p) if p.starts_with("/endpoints/") => match decode_endpoint_id(p) {
            Err(resp) => resp,
            Ok(id) if manager.remove_endpoint(&id).await => (200, "OK", json!({"code": 0, "removed": true, "id": id})),
            Ok(_) => (404, "Not Found", json!({"code": 1, "removed": false, "error": "endpoint not found"})),
        },
        _ => (404, "Not Found", json!({"code": 1, "error": "route not found"})),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::conf::{CmdOverride, NetConf};
    use tokio::net::UnixStream;

    async fn unix_req(sock: &str, m: &str, p: &str, b: &str) -> (u16, Value) {
        let mut s = UnixStream::connect(sock).await.unwrap();
        s.write_all(format!("{m} {p} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len()).as_bytes()).await.unwrap();
        let mut r = String::new(); s.read_to_string(&mut r).await.unwrap();
        let (hd, bd) = r.split_once("\r\n\r\n").unwrap();
        (hd.lines().next().unwrap().split_whitespace().nth(1).unwrap().parse().unwrap(), serde_json::from_str(bd).unwrap())
    }

    #[tokio::test]
    async fn unix_control_api_crud_limits_and_shutdown() {
        let dir = std::env::temp_dir().join(format!("jf-api-t-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir); std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("sub").join("r.sock").to_string_lossy().into_owned();
        let (l1, id1) = bind_unix(&sock).unwrap(); drop(l1);
        let (l2, id2) = bind_unix(&sock).unwrap();
        assert_ne!(id1, id2); remove_unix_socket_if_same(&sock, id1); assert!(std::path::Path::new(&sock).exists());
        let p = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let mgr = Arc::new(EndpointManager::new(NetConf::default(), CmdOverride::default(), None));
        let (sd_tx, sd_rx) = watch::channel(false);
        let (sb, m) = (sock.clone(), mgr.clone());
        let task = tokio::spawn(async move { serve_unix_listener_with_shutdown(l2, &sb, m, sd_rx).await });
        assert_eq!(unix_req(&sock, "GET", "/health", "").await.0, 200);
        assert_eq!(unix_req(&sock, "PUT", "/endpoints/e1", &format!("{{\"listen\":\"127.0.0.1:{p}\",\"remote\":\"127.0.0.1:9\"}}")).await.0, 200);
        assert_eq!(unix_req(&sock, "GET", "/endpoints", "").await.1["endpoints"].as_array().unwrap().len(), 1);
        assert_eq!(unix_req(&sock, "DELETE", "/endpoints/e1", "").await.0, 200);
        let blocker = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let blocked_port = blocker.local_addr().unwrap().port();
        let full_toml = format!("[[endpoints]]\nid = \"blocked\"\nlisten = \"127.0.0.1:{blocked_port}\"\nremote = \"127.0.0.1:9\"\n");
        let (st_conflict, _) = unix_req(&sock, "PUT", "/endpoints", &full_toml).await;
        assert_eq!(st_conflict, 409);
        let (st_health_bad, body_bad) = unix_req(&sock, "GET", "/health", "").await;
        assert_eq!(st_health_bad, 503);
        assert_eq!(body_bad["code"], 1);
        assert!(!body_bad["errors"].as_array().unwrap().is_empty());
        drop(blocker);
        assert_eq!(unix_req(&sock, "PUT", "/endpoints", &full_toml).await.0, 200);
        assert_eq!(unix_req(&sock, "GET", "/health", "").await.0, 200);
        assert_eq!(unix_req(&sock, "DELETE", "/endpoints/blocked", "").await.0, 200);
        let (srv, mut cli) = tokio::io::duplex(256); cli.write_all(b"PUT /endpoints HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n").await.unwrap();
        let _ = handle_http_connection_with_timeout(srv, mgr.clone(), Duration::from_secs(1)).await;
        let mut resp = String::new(); cli.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 501 "));
        let _ = sd_tx.send(true); assert!(timeout(Duration::from_secs(1), task).await.unwrap().unwrap().is_ok());
        remove_unix_socket_if_same(&sock, id2); assert!(!std::path::Path::new(&sock).exists());
        mgr.shutdown_all().await; let _ = std::fs::remove_dir_all(&dir);
    }
}
