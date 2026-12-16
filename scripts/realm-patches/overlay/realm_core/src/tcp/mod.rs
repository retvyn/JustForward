//! TCP relay entrance with Arc-safe hot-swappable targets and clean shutdown.

mod socket;
pub(crate) use socket::dual_stack_wildcard_fallback;
mod middle;
mod plain;
pub(crate) mod sni;

#[cfg(feature = "hook")]
mod hook;

#[cfg(feature = "proxy")]
mod proxy;

#[cfg(feature = "transport")]
pub mod ktls;

#[cfg(feature = "transport")]
mod transport;

use std::io::{Error, ErrorKind, Result};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::endpoint::{BindOpts, ConnectOpts, Endpoint, RemoteAddr};

use middle::connect_and_relay;

/// Immutable snapshot of TCP relay target & options, hot-swappable per accepted connection.
#[derive(Debug, Clone)]
pub struct TcpEndpointTarget {
    pub raddr: RemoteAddr,
    pub conn_opts: ConnectOpts,
    pub extra_raddrs: Vec<RemoteAddr>,
}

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
        // Linux accept(2) passes queued-socket network errors as EAGAIN-like retries:
        // EPROTO, ENETDOWN, ENOPROTOOPT, EHOSTDOWN, ENONET, EHOSTUNREACH, EOPNOTSUPP, ENETUNREACH, ETIMEDOUT
        if matches!(
            code,
            libc::EPROTO
                | libc::ENETDOWN
                | libc::ENOPROTOOPT
                | libc::EHOSTDOWN
                | libc::ENONET
                | libc::EHOSTUNREACH
                | libc::EOPNOTSUPP
                | libc::ENETUNREACH
                | libc::ETIMEDOUT
        ) {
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

/// Bind a TCP listener without panicking so dynamic callers receive exact OS bind errors.
pub fn bind_tcp(laddr: &SocketAddr, bind_opts: BindOpts) -> Result<TcpListener> {
    socket::bind(laddr, bind_opts)
}

/// Run a TCP relay on a pre-bound `TcpListener` with hot-swappable targets and deterministic shutdown.
pub async fn run_tcp_managed(
    lis: TcpListener,
    target_rx: watch::Receiver<Arc<TcpEndpointTarget>>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    loop {
        if *shutdown_rx.borrow() {
            drop(lis);
            return Ok(());
        }

        let accept_res = tokio::select! {
            biased;
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    drop(lis);
                    return Ok(());
                }
                continue;
            }
            res = lis.accept() => res,
        };

        let (local, addr) = match accept_res {
            Ok(x) => x,
            Err(e) if is_immediate_retry_accept_error(&e) => {
                log::warn!("[tcp]failed to accept: {}", e);
                continue;
            }
            Err(e) if is_transient_resource_accept_error(&e) => {
                log::warn!("[tcp]accept resource pressure: {}; backing off", e);
                tokio::select! {
                    biased;
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            drop(lis);
                            return Ok(());
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                }
                continue;
            }
            Err(e) => {
                log::error!("[tcp]failed to accept: {}", e);
                break;
            }
        };

        let target = target_rx.borrow().clone();

        let _ = local.set_nodelay(true);
        if let Some(kpa) = socket::keepalive::build(&target.conn_opts) {
            use socket::keepalive::SockRef;
            if let Err(e) = SockRef::from(&local).set_tcp_keepalive(&kpa) {
                log::debug!("[tcp]set_tcp_keepalive ignored: {}", e);
            }
        }

        tokio::spawn(async move {
            let raddr_label = target.raddr.clone();
            match connect_and_relay(local, addr, target).await {
                Ok(..) => log::debug!("[tcp]{} => {}, finish", addr, raddr_label),
                Err(e) => log::error!("[tcp]{} => {}, error: {}", addr, raddr_label, e),
            }
        });
    }

    Ok(())
}

/// Launch a tcp relay (backward-compatible entrypoint).
pub async fn run_tcp(endpoint: Endpoint) -> Result<()> {
    let Endpoint {
        laddr,
        raddr,
        bind_opts,
        conn_opts,
        extra_raddrs,
    } = endpoint;

    let lis = bind_tcp(&laddr, bind_opts)?;
    let target = Arc::new(TcpEndpointTarget {
        raddr,
        conn_opts,
        extra_raddrs,
    });
    let (_target_tx, target_rx) = watch::channel(target);
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    run_tcp_managed(lis, target_rx, shutdown_rx).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_accept_retry_and_resource_pressure_errors() {
        // EMFILE (24), ENFILE (23), ENOMEM (12) MUST trigger backoff instead of fatal exit or tight spin.
        assert!(is_transient_resource_accept_error(&Error::from_raw_os_error(24)));
        assert!(is_transient_resource_accept_error(&Error::from_raw_os_error(23)));
        assert!(is_transient_resource_accept_error(&Error::from_raw_os_error(12)));
        assert!(!is_immediate_retry_accept_error(&Error::from_raw_os_error(24)));

        assert!(is_immediate_retry_accept_error(&Error::new(
            ErrorKind::ConnectionAborted,
            "aborted"
        )));
        assert!(is_immediate_retry_accept_error(&Error::new(
            ErrorKind::ConnectionReset,
            "reset"
        )));
        // EBADF / PermissionDenied are fatal, neither immediate retry nor backoff.
        assert!(!is_immediate_retry_accept_error(&Error::new(
            ErrorKind::PermissionDenied,
            "denied"
        )));
        assert!(!is_transient_resource_accept_error(&Error::new(
            ErrorKind::PermissionDenied,
            "denied"
        )));
    }

    #[tokio::test]
    async fn run_tcp_managed_exits_cleanly_when_shutdown_sender_drops() {
        let lis = bind_tcp(&"127.0.0.1:0".parse().unwrap(), BindOpts::default()).unwrap();
        let target = Arc::new(TcpEndpointTarget {
            raddr: RemoteAddr::SocketAddr("127.0.0.1:9".parse().unwrap()),
            conn_opts: ConnectOpts::default(),
            extra_raddrs: Vec::new(),
        });
        let (_target_tx, target_rx) = watch::channel(target);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let handle = tokio::spawn(run_tcp_managed(lis, target_rx, shutdown_rx));
        drop(shutdown_tx);
        let res = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("run_tcp_managed must exit instead of busy-spinning when shutdown_tx drops")
            .unwrap();
        assert!(res.is_ok());
    }
}
