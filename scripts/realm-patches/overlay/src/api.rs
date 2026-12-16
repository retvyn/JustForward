//! Zero-dependency HTTP/1.1 JSON Control API over Unix domain socket (`0600`) and optional TCP.

use std::io::{Error, ErrorKind, Result};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::time::{Instant, timeout, timeout_at};

use crate::VERSION;
use crate::conf::{EndpointConf, FullConf};
use crate::manager::EndpointManager;

pub const ENV_API_KEY: &str = "REALM_API_KEY";
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_HTTP_HEADERS: usize = 128;
const MAX_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_CONCURRENT_API_CONNS: usize = 64;
const CONNECTION_IO_TIMEOUT: Duration = Duration::from_secs(15);
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

fn is_immediate_retry_accept_error(e: &Error) -> bool {
    if matches!(
        e.kind(),
        ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionReset
            | ErrorKind::Interrupted
            | ErrorKind::TimedOut
            | ErrorKind::NetworkDown
            | ErrorKind::NetworkUnreachable
            | ErrorKind::HostUnreachable
    ) {
        return true;
    }
    #[cfg(target_os = "linux")]
    if let Some(code) = e.raw_os_error() {
        // Linux accept(2) queued-socket network/firewall errors:
        // EPERM(1), ENONET(64), EPROTO(71), ENOPROTOOPT(92), EOPNOTSUPP(95),
        // ENETDOWN(100), ENETUNREACH(101), ETIMEDOUT(110), EHOSTDOWN(112), EHOSTUNREACH(113)
        if matches!(code, 1 | 64 | 71 | 92 | 95 | 100 | 101 | 110 | 112 | 113) {
            return true;
        }
    }
    false
}

fn is_transient_resource_accept_error(e: &Error) -> bool {
    #[cfg(target_os = "linux")]
    if let Some(code) = e.raw_os_error() {
        // ENOMEM (12), ENFILE (23), EMFILE (24), ENOBUFS (105)
        if matches!(code, 12 | 23 | 24 | 105) {
            return true;
        }
    }
    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
    if let Some(code) = e.raw_os_error() {
        // ENOMEM (12), ENFILE (23), EMFILE (24), ENOBUFS (55)
        if matches!(code, 12 | 23 | 24 | 55) {
            return true;
        }
    }
    matches!(e.kind(), ErrorKind::OutOfMemory | ErrorKind::WouldBlock)
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketIdentity {
    pub dev: u64,
    pub ino: u64,
}

#[cfg(unix)]
fn ensure_parent_dir_private(parent: &std::path::Path) -> Result<()> {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    if parent.as_os_str().is_empty() {
        return Ok(());
    }

    // Collect only ancestor directories that do not yet exist so we never chmod
    // pre-existing shared directories like /tmp or /run.
    let mut missing = Vec::new();
    let mut cursor = Some(parent);
    while let Some(dir) = cursor {
        if dir.as_os_str().is_empty() || fs::symlink_metadata(dir).is_ok() {
            break;
        }
        missing.push(dir.to_path_buf());
        cursor = dir.parent();
    }

    for dir in missing.into_iter().rev() {
        match fs::create_dir(&dir) {
            Ok(()) => {
                let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists && dir.is_dir() => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(unix)]
pub fn bind_unix(socket_path: &str) -> Result<(tokio::net::UnixListener, SocketIdentity)> {
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::Path;
    use tokio::net::UnixListener;

    let path = Path::new(socket_path);
    if let Some(parent) = path.parent() {
        ensure_parent_dir_private(parent)?;
    }
    // Displace any stale socket file via rename before binding so Linux ext4/tmpfs
    // cannot immediately recycle the unlinked inode for the newly bound socket.
    let displaced = format!("{}.displaced.{}", socket_path, std::process::id());
    let mut had_displaced = false;
    if fs::symlink_metadata(path).is_ok() {
        let _ = fs::remove_file(&displaced);
        if fs::rename(path, &displaced).is_ok() {
            had_displaced = true;
        } else {
            let _ = fs::remove_file(path);
        }
    }

    let bind_res = UnixListener::bind(path);
    if had_displaced {
        let _ = fs::remove_file(&displaced);
    }
    let listener = bind_res?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    let meta = fs::symlink_metadata(path)?;
    Ok((
        listener,
        SocketIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
        },
    ))
}

#[cfg(unix)]
pub fn remove_unix_socket_if_same(socket_path: &str, expected: SocketIdentity) {
    use std::os::unix::fs::MetadataExt;
    if let Ok(meta) = std::fs::symlink_metadata(socket_path) {
        if meta.dev() == expected.dev && meta.ino() == expected.ino {
            let _ = std::fs::remove_file(socket_path);
        }
    }
}

#[cfg(unix)]
pub async fn serve_unix_listener(
    listener: tokio::net::UnixListener,
    socket_path: &str,
    manager: Arc<EndpointManager>,
) -> Result<()> {
    let (_tx, rx) = watch::channel(false);
    serve_unix_listener_with_shutdown(listener, socket_path, manager, rx).await
}

#[cfg(unix)]
pub async fn serve_unix_listener_with_shutdown(
    listener: tokio::net::UnixListener,
    socket_path: &str,
    manager: Arc<EndpointManager>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    log::info!("[api] control API listening on unix://{}", socket_path);
    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_API_CONNS));

    loop {
        if *shutdown_rx.borrow() {
            return Ok(());
        }
        let accept_res = tokio::select! {
            biased;
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    return Ok(());
                }
                continue;
            }
            res = listener.accept() => res,
        };
        let (stream, _) = match accept_res {
            Ok(v) => v,
            Err(e) if is_immediate_retry_accept_error(&e) => {
                log::warn!("[api] unix accept transient error: {}", e);
                continue;
            }
            Err(e) if is_transient_resource_accept_error(&e) => {
                log::warn!("[api] unix accept resource pressure: {}; backing off", e);
                tokio::select! {
                    _ = tokio::time::sleep(ACCEPT_ERROR_BACKOFF) => {}
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            return Ok(());
                        }
                    }
                }
                continue;
            }
            Err(e) => return Err(e),
        };
        let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
            log::warn!(
                "[api] unix concurrent connection limit ({}) reached; dropping connection",
                MAX_CONCURRENT_API_CONNS
            );
            drop(stream);
            continue;
        };
        let mgr = manager.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle_http_connection(stream, mgr, None).await;
        });
    }
}

#[cfg(unix)]
pub async fn serve_unix(socket_path: &str, manager: Arc<EndpointManager>) -> Result<()> {
    let (listener, _) = bind_unix(socket_path)?;
    serve_unix_listener(listener, socket_path, manager).await
}

pub async fn bind_tcp(addr: &str) -> Result<TcpListener> {
    TcpListener::bind(addr).await
}

pub async fn serve_tcp_listener(
    listener: TcpListener,
    addr: &str,
    manager: Arc<EndpointManager>,
    api_key: Option<String>,
) -> Result<()> {
    let (_tx, rx) = watch::channel(false);
    serve_tcp_listener_with_shutdown(listener, addr, manager, api_key, rx).await
}

pub async fn serve_tcp_listener_with_shutdown(
    listener: TcpListener,
    addr: &str,
    manager: Arc<EndpointManager>,
    api_key: Option<String>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    log::info!(
        "[api] control API listening on http://{} (auth={})",
        addr,
        api_key.is_some()
    );
    let key_arc = api_key.map(Arc::new);
    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_API_CONNS));

    loop {
        if *shutdown_rx.borrow() {
            return Ok(());
        }
        let accept_res = tokio::select! {
            biased;
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    return Ok(());
                }
                continue;
            }
            res = listener.accept() => res,
        };
        let (stream, _) = match accept_res {
            Ok(v) => v,
            Err(e) if is_immediate_retry_accept_error(&e) => {
                log::warn!("[api] tcp accept transient error: {}", e);
                continue;
            }
            Err(e) if is_transient_resource_accept_error(&e) => {
                log::warn!("[api] tcp accept resource pressure: {}; backing off", e);
                tokio::select! {
                    _ = tokio::time::sleep(ACCEPT_ERROR_BACKOFF) => {}
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            return Ok(());
                        }
                    }
                }
                continue;
            }
            Err(e) => return Err(e),
        };
        let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
            log::warn!(
                "[api] tcp concurrent connection limit ({}) reached; dropping connection",
                MAX_CONCURRENT_API_CONNS
            );
            drop(stream);
            continue;
        };
        let _ = stream.set_nodelay(true);
        let mgr = manager.clone();
        let key = key_arc.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle_http_connection(stream, mgr, key.as_deref().map(String::as_str)).await;
        });
    }
}

pub async fn serve_tcp(addr: &str, manager: Arc<EndpointManager>, api_key: Option<String>) -> Result<()> {
    let listener = bind_tcp(addr).await?;
    serve_tcp_listener(listener, addr, manager, api_key).await
}

/// Constant-time comparison against `expected` without returning early on
/// mismatched lengths (avoids leaking `REALM_API_KEY` length via timing) and
/// using `std::hint::black_box` to prevent compiler short-circuiting.
fn constant_time_eq(got: &[u8], expected: &[u8]) -> bool {
    let mut diff: usize = got.len() ^ expected.len();
    if expected.is_empty() {
        return std::hint::black_box(diff) == 0;
    }
    for (i, &eb) in expected.iter().enumerate() {
        let gb = got.get(i).copied().unwrap_or(0);
        diff |= (gb ^ eb) as usize;
    }
    std::hint::black_box(diff) == 0
}

fn decode_percent(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_single_endpoint(body: &[u8]) -> std::result::Result<EndpointConf, String> {
    let text = std::str::from_utf8(body).map_err(|e| format!("invalid utf-8 body: {}", e))?;
    if let Ok(ep) = serde_json::from_str::<EndpointConf>(text) {
        return Ok(ep);
    }
    let toml_err = match toml::from_str::<EndpointConf>(text) {
        Ok(ep) => return Ok(ep),
        Err(e) => e,
    };
    if let Ok(mut full) = FullConf::from_conf_str(text) {
        full.apply_global_opts();
        if full.endpoints.len() == 1 {
            return Ok(full.endpoints.remove(0));
        }
        return Err(format!(
            "expected exactly 1 endpoint in config body, found {}",
            full.endpoints.len()
        ));
    }
    Err(format!("invalid endpoint payload: {}", toml_err))
}

async fn write_json_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: u16,
    reason: &str,
    payload: &Value,
    io_timeout: Duration,
) -> Result<()> {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{\"code\":1}".to_vec());
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status,
        reason,
        body.len()
    );
    let mut frame = Vec::with_capacity(header.len() + body.len());
    frame.extend_from_slice(header.as_bytes());
    frame.extend_from_slice(&body);
    timeout(io_timeout, async {
        stream.write_all(&frame).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| Error::new(ErrorKind::TimedOut, "control API response write timed out"))?
}

async fn handle_http_connection<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    manager: Arc<EndpointManager>,
    expected_api_key: Option<&str>,
) -> Result<()> {
    handle_http_connection_with_timeout(stream, manager, expected_api_key, CONNECTION_IO_TIMEOUT).await
}

async fn handle_http_connection_with_timeout<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    manager: Arc<EndpointManager>,
    expected_api_key: Option<&str>,
    io_timeout: Duration,
) -> Result<()> {
    let read_deadline = Instant::now() + io_timeout;
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = timeout_at(read_deadline, stream.read(&mut chunk))
            .await
            .map_err(|_| Error::new(ErrorKind::TimedOut, "control API request header timed out"))??;
        if n == 0 {
            return Ok(());
        }
        let prev_len = buf.len();
        buf.extend_from_slice(&chunk[..n]);
        let search_from = prev_len.saturating_sub(3);
        if let Some(rel) = buf[search_from..].windows(4).position(|w| w == b"\r\n\r\n") {
            let pos = search_from + rel;
            if pos + 4 > MAX_HTTP_HEADER_BYTES {
                return write_json_response(
                    &mut stream,
                    431,
                    "Request Header Fields Too Large",
                    &json!({"code": 1, "error": "headers too large"}),
                    io_timeout,
                )
                .await;
            }
            break pos + 4;
        }
        if buf.len() > MAX_HTTP_HEADER_BYTES {
            return write_json_response(
                &mut stream,
                431,
                "Request Header Fields Too Large",
                &json!({"code": 1, "error": "headers too large"}),
                io_timeout,
            )
            .await;
        }
    };

    let head = String::from_utf8_lossy(&buf[..header_end - 4]).into_owned();
    let mut lines = head.split("\r\n");
    let Some(req_line) = lines.next() else {
        return write_json_response(
            &mut stream,
            400,
            "Bad Request",
            &json!({"code": 1, "error": "empty request"}),
            io_timeout,
        )
        .await;
    };
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if method.is_empty()
        || raw_target.is_empty()
        || !matches!(version, "HTTP/1.1" | "HTTP/1.0")
        || parts.next().is_some()
    {
        return write_json_response(
            &mut stream,
            400,
            "Bad Request",
            &json!({"code": 1, "error": "malformed HTTP request line"}),
            io_timeout,
        )
        .await;
    }
    let path = raw_target.split('?').next().unwrap_or(raw_target);

    let mut content_length: Option<usize> = None;
    let mut has_transfer_encoding = false;
    let mut provided_key: Option<String> = None;
    let mut duplicate_api_key = false;
    let mut header_count = 0usize;
    for line in lines {
        header_count += 1;
        if header_count > MAX_HTTP_HEADERS {
            return write_json_response(
                &mut stream,
                431,
                "Request Header Fields Too Large",
                &json!({"code": 1, "error": "too many headers"}),
                io_timeout,
            )
            .await;
        }
        if let Some((k, v)) = line.split_once(':') {
            let k_lower = k.trim().to_ascii_lowercase();
            let v_trim = v.trim();
            if k_lower == "transfer-encoding" {
                has_transfer_encoding = true;
            } else if k_lower == "content-length" {
                if v_trim.is_empty() || !v_trim.bytes().all(|b| b.is_ascii_digit()) {
                    return write_json_response(
                        &mut stream,
                        400,
                        "Bad Request",
                        &json!({"code": 1, "error": "invalid Content-Length"}),
                        io_timeout,
                    )
                    .await;
                }
                let parsed = match v_trim.parse::<usize>() {
                    Ok(n) => n,
                    Err(_) => {
                        return write_json_response(
                            &mut stream,
                            400,
                            "Bad Request",
                            &json!({"code": 1, "error": "invalid Content-Length"}),
                            io_timeout,
                        )
                        .await;
                    }
                };
                if let Some(prev) = content_length {
                    if prev != parsed {
                        return write_json_response(
                            &mut stream,
                            400,
                            "Bad Request",
                            &json!({"code": 1, "error": "conflicting Content-Length headers"}),
                            io_timeout,
                        )
                        .await;
                    }
                } else {
                    content_length = Some(parsed);
                }
            } else if k_lower == "x-api-key" {
                if provided_key.is_some() {
                    duplicate_api_key = true;
                } else {
                    provided_key = Some(v_trim.to_string());
                }
            }
        }
    }

    if has_transfer_encoding {
        return write_json_response(
            &mut stream,
            501,
            "Not Implemented",
            &json!({"code": 1, "error": "Transfer-Encoding is not supported; send Content-Length"}),
            io_timeout,
        )
        .await;
    }

    let content_length = content_length.unwrap_or(0);

    if content_length > MAX_HTTP_BODY_BYTES {
        return write_json_response(
            &mut stream,
            413,
            "Payload Too Large",
            &json!({"code": 1, "error": "body exceeds 16 MiB limit"}),
            io_timeout,
        )
        .await;
    }

    if let Some(expected) = expected_api_key {
        let ok = !duplicate_api_key
            && provided_key
                .as_deref()
                .is_some_and(|got| constant_time_eq(got.as_bytes(), expected.as_bytes()));
        if !ok {
            return write_json_response(
                &mut stream,
                401,
                "Unauthorized",
                &json!({"code": 1, "error": "unauthorized"}),
                io_timeout,
            )
            .await;
        }
    }

    let mut body = buf.split_off(header_end);
    while body.len() < content_length {
        let remaining = content_length - body.len();
        let to_read = remaining.min(chunk.len());
        let n = timeout_at(read_deadline, stream.read(&mut chunk[..to_read]))
            .await
            .map_err(|_| Error::new(ErrorKind::TimedOut, "control API request body timed out"))??;
        if n == 0 {
            let _ = write_json_response(
                &mut stream,
                400,
                "Bad Request",
                &json!({"code": 1, "error": "incomplete request body"}),
                io_timeout,
            )
            .await;
            return Err(Error::new(
                ErrorKind::UnexpectedEof,
                "premature EOF while reading request body",
            ));
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);

    let (status, reason, payload) = dispatch_request(method, path, &body, &manager).await;
    write_json_response(&mut stream, status, reason, &payload, io_timeout).await
}

async fn dispatch_request(
    method: &str,
    path: &str,
    body: &[u8],
    manager: &EndpointManager,
) -> (u16, &'static str, Value) {
    match (method, path) {
        ("GET", "/health") => {
            let count = manager.len().await;
            (
                200,
                "OK",
                json!({
                    "code": 0,
                    "status": "ok",
                    "version": VERSION,
                    "endpoints": count,
                }),
            )
        }
        ("GET", "/endpoints") | ("GET", "/config") => {
            let endpoints = manager.list_endpoints().await;
            (200, "OK", json!({"code": 0, "endpoints": endpoints}))
        }
        ("POST", "/endpoints") => match parse_single_endpoint(body) {
            Ok(ep) => match manager.upsert_endpoint(None, ep).await {
                Ok(res) => (200, "OK", json!({"code": 0, "action": res.action, "endpoint": res.endpoint})),
                Err(e) => (409, "Conflict", json!({"code": 1, "error": e})),
            },
            Err(e) => (400, "Bad Request", json!({"code": 1, "error": e})),
        },
        ("PUT", "/endpoints") => {
            let text = match std::str::from_utf8(body) {
                Ok(t) => t,
                Err(e) => return (400, "Bad Request", json!({"code": 1, "error": format!("invalid utf-8: {}", e)})),
            };
            match FullConf::from_conf_str(text) {
                Ok(full) => {
                    let summary = manager.reconcile_full_conf(full).await;
                    if summary.errors.is_empty() {
                        (200, "OK", json!({"code": 0, "summary": summary}))
                    } else {
                        (409, "Conflict", json!({"code": 1, "summary": summary}))
                    }
                }
                Err(e) => (400, "Bad Request", json!({"code": 1, "error": e.to_string()})),
            }
        }
        ("POST", "/reload") => match manager.reload_from_disk().await {
            Ok(summary) if summary.errors.is_empty() => (200, "OK", json!({"code": 0, "summary": summary})),
            Ok(summary) => (409, "Conflict", json!({"code": 1, "summary": summary})),
            Err(e) => (400, "Bad Request", json!({"code": 1, "error": e})),
        },
        ("PUT", p) if p.starts_with("/endpoints/") => {
            let raw_id = p.strip_prefix("/endpoints/").unwrap_or("");
            let id = decode_percent(raw_id);
            if id.trim().is_empty() || id.contains('/') || id.bytes().any(|b| b.is_ascii_control()) {
                return (400, "Bad Request", json!({"code": 1, "error": "invalid endpoint id"}));
            }
            match parse_single_endpoint(body) {
                Ok(ep) => match manager.upsert_endpoint(Some(id), ep).await {
                    Ok(res) => (200, "OK", json!({"code": 0, "action": res.action, "endpoint": res.endpoint})),
                    Err(e) => (409, "Conflict", json!({"code": 1, "error": e})),
                },
                Err(e) => (400, "Bad Request", json!({"code": 1, "error": e})),
            }
        }
        ("DELETE", p) if p.starts_with("/endpoints/") => {
            let raw_id = p.strip_prefix("/endpoints/").unwrap_or("");
            let id = decode_percent(raw_id);
            if id.trim().is_empty() || id.contains('/') || id.bytes().any(|b| b.is_ascii_control()) {
                return (400, "Bad Request", json!({"code": 1, "error": "invalid endpoint id"}));
            }
            if manager.remove_endpoint(&id).await {
                (200, "OK", json!({"code": 0, "removed": true, "id": id}))
            } else {
                (404, "Not Found", json!({"code": 1, "removed": false, "error": "endpoint not found"}))
            }
        }
        _ => (404, "Not Found", json!({"code": 1, "error": "route not found"})),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::conf::{CmdOverride, NetConf};
    use tokio::net::UnixStream;

    async fn unix_request(sock: &str, method: &str, path: &str, body: &str) -> (u16, Value) {
        let mut s = UnixStream::connect(sock).await.unwrap();
        let req = format!(
            "{} {} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            method,
            path,
            body.len(),
            body
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8(resp).unwrap();
        let (head, body_part) = resp_str.split_once("\r\n\r\n").unwrap();
        let status: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        (status, serde_json::from_str(body_part).unwrap())
    }

    #[tokio::test]
    async fn unix_control_api_crud_and_reload() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "justforward-realm-api-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();

        let cfg_path = tmp_dir.join("tunnel-exit.toml");
        let p1 = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let p2 = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let initial_toml = format!(
            "[network]\nno_tcp = false\nuse_udp = false\n\n[[endpoints]]\nlisten = \"127.0.0.1:{}\"\nremote = \"127.0.0.1:9\"\n",
            p1
        );
        std::fs::write(&cfg_path, &initial_toml).unwrap();

        let mgr = Arc::new(EndpointManager::new(
            NetConf::default(),
            CmdOverride::default(),
            Some(cfg_path.to_string_lossy().into_owned()),
        ));
        let initial = FullConf::try_from_conf_file(&cfg_path.to_string_lossy()).unwrap();
        let summary = mgr.reconcile_full_conf(initial).await;
        assert_eq!(summary.added, 1);

        let sock = tmp_dir.join("realm.sock").to_string_lossy().into_owned();
        let mgr_srv = mgr.clone();
        let sock_srv = sock.clone();
        let srv = tokio::spawn(async move {
            let _ = serve_unix(&sock_srv, mgr_srv).await;
        });
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;

        let (st, body) = unix_request(&sock, "GET", "/health", "").await;
        assert_eq!(st, 200);
        assert_eq!(body["endpoints"], 1);

        // PUT single endpoint using FullConf TOML format (matching JustForward Agent)
        let ep2_toml = format!(
            "[network]\nno_tcp = false\nuse_udp = false\n\n[[endpoints]]\nlisten = \"127.0.0.1:{}\"\nremote = \"127.0.0.1:9\"\n",
            p2
        );
        let (st, body) = unix_request(&sock, "PUT", "/endpoints/realm-ep2-tcp", &ep2_toml).await;
        assert_eq!(st, 200, "body={}", body);
        assert_eq!(body["action"], "added");

        let (st, body) = unix_request(&sock, "GET", "/endpoints", "").await;
        assert_eq!(st, 200);
        assert_eq!(body["endpoints"].as_array().unwrap().len(), 2);

        // DELETE endpoint
        let (st, _) = unix_request(&sock, "DELETE", "/endpoints/realm-ep2-tcp", "").await;
        assert_eq!(st, 200);

        // Update config file on disk and trigger POST /reload
        let updated_toml = format!(
            "[network]\nno_tcp = false\nuse_udp = false\n\n[[endpoints]]\nlisten = \"127.0.0.1:{}\"\nremote = \"127.0.0.1:9\"\n\n[[endpoints]]\nlisten = \"127.0.0.1:{}\"\nremote = \"127.0.0.1:9\"\n",
            p1, p2
        );
        std::fs::write(&cfg_path, &updated_toml).unwrap();
        let (st, body) = unix_request(&sock, "POST", "/reload", "").await;
        assert_eq!(st, 200, "body={}", body);
        assert_eq!(body["summary"]["unchanged"], 1);
        assert_eq!(body["summary"]["added"], 1);

        srv.abort();
        mgr.shutdown_all().await;
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn unix_bind_preserves_existing_parent_mode_verifies_inode_and_times_out_slow_clients() {
        use std::os::unix::fs::PermissionsExt;

        let base_dir = std::path::PathBuf::from(format!("/tmp/jf-ap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base_dir);
        std::fs::create_dir_all(&base_dir).unwrap();
        std::fs::set_permissions(&base_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        // 1. Existing parent directory keeps its mode; newly created subdir gets 0700.
        let nested_sock = base_dir.join("sub").join("r.sock");
        let nested_str = nested_sock.to_string_lossy().into_owned();
        let (lis1, id1) = bind_unix(&nested_str).unwrap();
        let base_mode = std::fs::metadata(&base_dir).unwrap().permissions().mode() & 0o777;
        let sub_mode = std::fs::metadata(base_dir.join("sub"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(base_mode, 0o755, "existing parent directory permissions must not be modified");
        assert_eq!(sub_mode, 0o700, "newly created private directory must be 0700");

        // 2. Replacing socket changes inode so old instance cleanup does not unlink new socket.
        drop(lis1);
        let (lis2, id2) = bind_unix(&nested_str).unwrap();
        assert_ne!(id1, id2);
        remove_unix_socket_if_same(&nested_str, id1);
        assert!(nested_sock.exists(), "stale socket identity must not delete newer socket");
        drop(lis2);
        remove_unix_socket_if_same(&nested_str, id2);
        assert!(!nested_sock.exists(), "matching socket identity must delete own socket");

        // 3. Slow client stalls header read -> handler times out cleanly.
        let mgr = Arc::new(EndpointManager::new(
            NetConf::default(),
            CmdOverride::default(),
            None,
        ));
        let (server_end, mut client_end) = tokio::io::duplex(64);
        client_end.write_all(b"GET /health HTTP/1.1\r\n").await.unwrap();
        let res = handle_http_connection_with_timeout(
            server_end,
            mgr,
            None,
            Duration::from_millis(50),
        )
        .await;
        assert_eq!(res.unwrap_err().kind(), ErrorKind::TimedOut);

        let _ = std::fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn rejects_malformed_framing_and_premature_eof_without_wiping_endpoints() {
        let mgr = Arc::new(EndpointManager::new(
            NetConf::default(),
            CmdOverride::default(),
            None,
        ));
        let p = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let initial = FullConf::from_conf_str(&format!(
            "[network]\nno_tcp = false\nuse_udp = false\n\n[[endpoints]]\nlisten = \"127.0.0.1:{}\"\nremote = \"127.0.0.1:9\"\n",
            p
        ))
        .unwrap();
        mgr.reconcile_full_conf(initial).await;
        assert_eq!(mgr.len().await, 1);

        // 1. Invalid Content-Length returns 400 and preserves endpoints.
        let (server, mut client) = tokio::io::duplex(4096);
        let h = tokio::spawn(handle_http_connection_with_timeout(
            server,
            mgr.clone(),
            None,
            Duration::from_secs(2),
        ));
        client
            .write_all(b"PUT /endpoints HTTP/1.1\r\nContent-Length: nope\r\n\r\n")
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();
        h.await.unwrap().unwrap();
        assert!(resp.starts_with("HTTP/1.1 400 "), "got: {}", resp);
        assert_eq!(mgr.len().await, 1);

        // 2. Conflicting Content-Length returns 400 and preserves endpoints.
        let (server, mut client) = tokio::io::duplex(4096);
        let h = tokio::spawn(handle_http_connection_with_timeout(
            server,
            mgr.clone(),
            None,
            Duration::from_secs(2),
        ));
        client
            .write_all(b"PUT /endpoints HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\n")
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();
        h.await.unwrap().unwrap();
        assert!(resp.starts_with("HTTP/1.1 400 "), "got: {}", resp);
        assert_eq!(mgr.len().await, 1);

        // 3. Transfer-Encoding: chunked returns 501 and preserves endpoints.
        let (server, mut client) = tokio::io::duplex(4096);
        let h = tokio::spawn(handle_http_connection_with_timeout(
            server,
            mgr.clone(),
            None,
            Duration::from_secs(2),
        ));
        client
            .write_all(b"PUT /endpoints HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();
        h.await.unwrap().unwrap();
        assert!(resp.starts_with("HTTP/1.1 501 "), "got: {}", resp);
        assert_eq!(mgr.len().await, 1);

        // 4. Premature EOF (body shorter than Content-Length) returns UnexpectedEof and does NOT wipe endpoints!
        let (server, mut client) = tokio::io::duplex(4096);
        let h = tokio::spawn(handle_http_connection_with_timeout(
            server,
            mgr.clone(),
            None,
            Duration::from_secs(2),
        ));
        client
            .write_all(b"PUT /endpoints HTTP/1.1\r\nContent-Length: 500\r\n\r\n[network]\n")
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        let err = h.await.unwrap().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
        assert_eq!(mgr.len().await, 1, "truncated PUT /endpoints must NOT wipe live endpoints");

        mgr.shutdown_all().await;
    }

    #[test]
    fn parse_single_endpoint_accepts_bare_toml_and_full_conf() {
        let bare = b"listen = \"127.0.0.1:12345\"\nremote = \"127.0.0.1:54321\"\n";
        let ep = parse_single_endpoint(bare).unwrap();
        assert_eq!(ep.listen, "127.0.0.1:12345");
        assert_eq!(ep.remote, "127.0.0.1:54321");

        let full = b"[network]\nuse_udp = true\n\n[[endpoints]]\nlisten = \"127.0.0.1:12345\"\nremote = \"127.0.0.1:54321\"\n";
        let ep2 = parse_single_endpoint(full).unwrap();
        assert_eq!(ep2.listen, "127.0.0.1:12345");
        assert_eq!(ep2.network.use_udp, Some(true));
    }

    #[tokio::test]
    async fn enforces_strict_header_limit_and_concurrent_connection_cap() {
        let mgr = Arc::new(EndpointManager::new(
            NetConf::default(),
            CmdOverride::default(),
            None,
        ));

        // 1. Header ending slightly past MAX_HTTP_HEADER_BYTES returns 431 even if \r\n\r\n lands in the same chunk.
        let (server, mut client) = tokio::io::duplex(MAX_HTTP_HEADER_BYTES + 8192);
        let h = tokio::spawn(handle_http_connection_with_timeout(
            server,
            mgr.clone(),
            None,
            Duration::from_secs(2),
        ));
        let mut req = b"GET /health HTTP/1.1\r\nX-Pad: ".to_vec();
        req.resize(MAX_HTTP_HEADER_BYTES + 16, b'A');
        req.extend_from_slice(b"\r\n\r\n");
        let w = tokio::spawn(async move {
            let _ = client.write_all(&req).await;
            let _ = client.shutdown().await;
            let mut resp = String::new();
            let _ = client.read_to_string(&mut resp).await;
            resp
        });
        h.await.unwrap().unwrap();
        let resp = w.await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 431 "), "expected 431, got: {}", resp);

        // 2. TCP Control API bounds concurrent connections to MAX_CONCURRENT_API_CONNS and recovers once freed.
        let lis = bind_tcp("127.0.0.1:0").await.unwrap();
        let addr = lis.local_addr().unwrap();
        let mgr_srv = mgr.clone();
        let srv = tokio::spawn(async move {
            let _ = serve_tcp_listener(lis, &addr.to_string(), mgr_srv, None).await;
        });

        let mut held = Vec::with_capacity(MAX_CONCURRENT_API_CONNS);
        for _ in 0..MAX_CONCURRENT_API_CONNS {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(b"GET /health").await.unwrap();
            held.push(s);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;

        // 65th connection must be rejected immediately (EOF/reset) without hanging.
        let mut overflow = tokio::net::TcpStream::connect(addr).await.unwrap();
        let _ = overflow.write_all(b"GET /health HTTP/1.1\r\n\r\n").await;
        let mut buf = [0u8; 64];
        let overflow_res = tokio::time::timeout(Duration::from_secs(1), overflow.read(&mut buf))
            .await
            .expect("overflow API connection stalled instead of being rejected");
        assert!(
            matches!(overflow_res, Ok(0) | Err(_)),
            "expected immediate close/reset on saturated API, got {:?}",
            overflow_res
        );

        // Drop all held connections and verify the API serves /health cleanly again.
        drop(held);
        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut ok_cli = tokio::net::TcpStream::connect(addr).await.unwrap();
        ok_cli
            .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut ok_resp = String::new();
        tokio::time::timeout(Duration::from_secs(2), ok_cli.read_to_string(&mut ok_resp))
            .await
            .unwrap()
            .unwrap();
        assert!(ok_resp.starts_with("HTTP/1.1 200 "), "got: {}", ok_resp);

        srv.abort();
        mgr.shutdown_all().await;
    }

    #[tokio::test]
    async fn api_key_constant_time_auth_rejects_mismatch_and_duplicates() {
        assert!(constant_time_eq(b"secret-token", b"secret-token"));
        assert!(constant_time_eq(b"", b""));
        assert!(!constant_time_eq(b"secret-tokeN", b"secret-token"));
        assert!(!constant_time_eq(b"secret", b"secret-token"));
        assert!(!constant_time_eq(b"secret-token-extra", b"secret-token"));
        assert!(!constant_time_eq(b"", b"secret-token"));
        assert!(!constant_time_eq(b"a", b""));

        let mgr = Arc::new(EndpointManager::new(
            NetConf::default(),
            CmdOverride::default(),
            None,
        ));
        let expected = Some("jf-secret-key-2026");

        let cases: &[(&str, &str)] = &[
            ("GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n", "HTTP/1.1 401 "),
            (
                "GET /health HTTP/1.1\r\nX-Api-Key: jf-secret-key\r\n\r\n",
                "HTTP/1.1 401 ",
            ),
            (
                "GET /health HTTP/1.1\r\nX-Api-Key: jf-secret-key-2026-extra\r\n\r\n",
                "HTTP/1.1 401 ",
            ),
            (
                "GET /health HTTP/1.1\r\nX-Api-Key: jf-secret-key-2026\r\nX-Api-Key: bogus\r\n\r\n",
                "HTTP/1.1 401 ",
            ),
            (
                "GET /health HTTP/1.1\r\nX-Api-Key: bogus\r\nX-Api-Key: jf-secret-key-2026\r\n\r\n",
                "HTTP/1.1 401 ",
            ),
            (
                "GET /health HTTP/1.1\r\nX-Api-Key: jf-secret-key-2026\r\nX-Api-Key: jf-secret-key-2026\r\n\r\n",
                "HTTP/1.1 401 ",
            ),
            (
                "GET /health HTTP/1.1\r\nX-Api-Key: jf-secret-key-2026\r\n\r\n",
                "HTTP/1.1 200 ",
            ),
        ];

        for &(req, want_prefix) in cases {
            let (server, mut client) = tokio::io::duplex(4096);
            let h = tokio::spawn(handle_http_connection_with_timeout(
                server,
                mgr.clone(),
                expected,
                Duration::from_secs(2),
            ));
            client.write_all(req.as_bytes()).await.unwrap();
            client.shutdown().await.unwrap();
            let mut resp = String::new();
            client.read_to_string(&mut resp).await.unwrap();
            h.await.unwrap().unwrap();
            assert!(
                resp.starts_with(want_prefix),
                "req={:?} want prefix {:?} got {:?}",
                req,
                want_prefix,
                resp
            );
        }

        mgr.shutdown_all().await;
    }

    #[tokio::test]
    async fn rejects_content_length_overflow_oversized_body_and_slow_loris_body_trickle() {
        let mgr = Arc::new(EndpointManager::new(
            NetConf::default(),
            CmdOverride::default(),
            None,
        ));

        // 1. Content-Length overflowing usize returns 400.
        let (server, mut client) = tokio::io::duplex(4096);
        let h = tokio::spawn(handle_http_connection_with_timeout(
            server,
            mgr.clone(),
            None,
            Duration::from_secs(2),
        ));
        client
            .write_all(b"PUT /endpoints HTTP/1.1\r\nContent-Length: 99999999999999999999999999999999\r\n\r\n")
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();
        h.await.unwrap().unwrap();
        assert!(resp.starts_with("HTTP/1.1 400 "), "got: {}", resp);

        // 2. Content-Length exceeding MAX_HTTP_BODY_BYTES returns 413.
        let (server, mut client) = tokio::io::duplex(4096);
        let h = tokio::spawn(handle_http_connection_with_timeout(
            server,
            mgr.clone(),
            None,
            Duration::from_secs(2),
        ));
        let over_req = format!(
            "PUT /endpoints HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
            MAX_HTTP_BODY_BYTES + 1
        );
        client.write_all(over_req.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();
        h.await.unwrap().unwrap();
        assert!(resp.starts_with("HTTP/1.1 413 "), "got: {}", resp);

        // 3. Slow-loris client sends complete headers then stalls mid-body -> TimedOut promptly.
        let (server, mut client) = tokio::io::duplex(4096);
        client
            .write_all(b"PUT /endpoints HTTP/1.1\r\nContent-Length: 100\r\n\r\n[netw")
            .await
            .unwrap();
        let start = Instant::now();
        let res = handle_http_connection_with_timeout(
            server,
            mgr.clone(),
            None,
            Duration::from_millis(60),
        )
        .await;
        assert_eq!(res.unwrap_err().kind(), ErrorKind::TimedOut);
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "slow-loris body read took {:?}",
            start.elapsed()
        );
        drop(client);

        mgr.shutdown_all().await;
    }

    #[tokio::test]
    async fn tcp_and_unix_api_listeners_exit_promptly_on_shutdown_signal() {
        let mgr = Arc::new(EndpointManager::new(NetConf::default(), CmdOverride::default(), None));
        let (sd_tx, sd_rx) = watch::channel(false);

        let tcp_lis = bind_tcp("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp_lis.local_addr().unwrap().to_string();
        let mgr_tcp = mgr.clone();
        let sd_tcp = sd_rx.clone();
        let tcp_task = tokio::spawn(async move {
            serve_tcp_listener_with_shutdown(tcp_lis, &tcp_addr, mgr_tcp, None, sd_tcp).await
        });

        let tmp_dir = std::env::temp_dir().join(format!(
            "justforward-realm-api-sd-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let sock_path = tmp_dir.join("ctrl.sock");
        let sock_str = sock_path.to_string_lossy().into_owned();
        let (unix_lis, sock_id) = bind_unix(&sock_str).unwrap();
        let sock_str_bg = sock_str.clone();
        let mgr_unix = mgr.clone();
        let unix_task = tokio::spawn(async move {
            serve_unix_listener_with_shutdown(unix_lis, &sock_str_bg, mgr_unix, sd_rx).await
        });

        // Signal graceful shutdown -> both API listener tasks must exit promptly.
        let _ = sd_tx.send(true);
        let tcp_res = timeout(Duration::from_secs(1), tcp_task)
            .await
            .expect("tcp api listener did not exit on shutdown")
            .unwrap();
        assert!(tcp_res.is_ok());

        let unix_res = timeout(Duration::from_secs(1), unix_task)
            .await
            .expect("unix api listener did not exit on shutdown")
            .unwrap();
        assert!(unix_res.is_ok());

        remove_unix_socket_if_same(&sock_str, sock_id);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn api_rejects_excessive_header_count_and_malformed_request_line() {
        let mgr = Arc::new(EndpointManager::new(NetConf::default(), CmdOverride::default(), None));

        // 1. >128 headers within 64 KiB must return 431.
        let (mut cli, srv) = tokio::io::duplex(16 * 1024);
        let srv_mgr = mgr.clone();
        let h = tokio::spawn(async move {
            handle_http_connection_with_timeout(srv, srv_mgr, None, Duration::from_secs(2)).await
        });
        let mut req = String::from("GET /health HTTP/1.1\r\n");
        for i in 0..=MAX_HTTP_HEADERS {
            req.push_str(&format!("X-H-{}: 1\r\n", i));
        }
        req.push_str("\r\n");
        cli.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        cli.read_to_end(&mut resp).await.unwrap();
        h.await.unwrap().unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.starts_with("HTTP/1.1 431 "), "got: {}", resp_str);

        // 2. Malformed HTTP request line (missing HTTP/1.x version) must return 400.
        let (mut cli2, srv2) = tokio::io::duplex(4096);
        let srv_mgr2 = mgr.clone();
        let h2 = tokio::spawn(async move {
            handle_http_connection_with_timeout(srv2, srv_mgr2, None, Duration::from_secs(2)).await
        });
        cli2.write_all(b"GET /health HTTP/9.9\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut resp2 = Vec::new();
        cli2.read_to_end(&mut resp2).await.unwrap();
        h2.await.unwrap().unwrap();
        let resp2_str = String::from_utf8_lossy(&resp2);
        assert!(resp2_str.starts_with("HTTP/1.1 400 "), "got: {}", resp2_str);
    }
}
