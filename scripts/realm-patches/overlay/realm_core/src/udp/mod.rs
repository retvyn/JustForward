//! UDP relay entrance with Arc-safe hot-swappable targets and deterministic shutdown.

mod socket;
mod sockmap;
mod middle;
mod batched;

use std::io::Result;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::endpoint::{BindOpts, ConnectOpts, Endpoint, RemoteAddr};

use middle::{Registry, associate_and_relay_managed};
use sockmap::{SockMap, UdpAssoc};

const RECOVERABLE_ERROR_BACKOFF: Duration = Duration::from_millis(25);

/// Immutable snapshot of UDP relay target & options, hot-swappable without re-binding.
#[derive(Debug, Clone)]
pub struct UdpEndpointTarget {
    pub raddr: RemoteAddr,
    pub conn_opts: ConnectOpts,
    pub extra_raddrs: Vec<RemoteAddr>,
}

/// Bind a UDP socket without panicking so dynamic callers receive exact OS bind errors.
pub fn bind_udp(laddr: &SocketAddr, bind_opts: BindOpts) -> Result<UdpSocket> {
    socket::bind(laddr, bind_opts)
}

async fn drain_send_back_tasks(sockmap: &SockMap, tasks: &mut JoinSet<()>) {
    sockmap.clear();
    let drain = async {
        while tasks.join_next().await.is_some() {}
    };
    if tokio::time::timeout(Duration::from_millis(500), drain).await.is_err() {
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
}

/// Run a UDP relay on a pre-bound `UdpSocket` with hot-swappable targets and deterministic shutdown.
pub async fn run_udp_managed(
    lis: UdpSocket,
    target_rx: watch::Receiver<Arc<UdpEndpointTarget>>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let lis = Arc::new(lis);
    let sockmap = Arc::new(SockMap::new());
    let mut send_back_tasks: JoinSet<()> = JoinSet::new();
    let mut registry = Registry::new(batched::MAX_PACKETS);

    loop {
        if *shutdown_rx.borrow() {
            drain_send_back_tasks(&sockmap, &mut send_back_tasks).await;
            return Ok(());
        }
        match associate_and_relay_managed(
            lis.clone(),
            target_rx.clone(),
            shutdown_rx.clone(),
            sockmap.clone(),
            &mut send_back_tasks,
            &mut registry,
        )
        .await
        {
            Ok(()) => {
                drain_send_back_tasks(&sockmap, &mut send_back_tasks).await;
                return Ok(());
            }
            Err(e) => {
                if *shutdown_rx.borrow() {
                    drain_send_back_tasks(&sockmap, &mut send_back_tasks).await;
                    return Ok(());
                }
                log::error!("[udp]error: {}; backing off", e);
                tokio::select! {
                    biased;
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            drain_send_back_tasks(&sockmap, &mut send_back_tasks).await;
                            return Ok(());
                        }
                    }
                    _ = tokio::time::sleep(RECOVERABLE_ERROR_BACKOFF) => {}
                }
            }
        }
    }
}

/// Launch a udp relay (backward-compatible entrypoint).
pub async fn run_udp(endpoint: Endpoint) -> Result<()> {
    let Endpoint {
        laddr,
        raddr,
        bind_opts,
        conn_opts,
        extra_raddrs,
    } = endpoint;

    let lis = bind_udp(&laddr, bind_opts)?;
    let target = Arc::new(UdpEndpointTarget {
        raddr,
        conn_opts,
        extra_raddrs,
    });
    let (_target_tx, target_rx) = watch::channel(target);
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    run_udp_managed(lis, target_rx, shutdown_rx).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn run_udp_managed_exits_cleanly_when_watch_senders_drop() {
        let sock = bind_udp(&"127.0.0.1:0".parse().unwrap(), BindOpts::default()).unwrap();
        let target = Arc::new(UdpEndpointTarget {
            raddr: RemoteAddr::SocketAddr("127.0.0.1:9".parse().unwrap()),
            conn_opts: ConnectOpts::default(),
            extra_raddrs: Vec::new(),
        });
        let (target_tx, target_rx) = watch::channel(target.clone());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let handle = tokio::spawn(run_udp_managed(sock, target_rx, shutdown_rx));
        drop(shutdown_tx);
        let res = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("run_udp_managed must not busy-spin when shutdown_tx drops")
            .unwrap();
        assert!(res.is_ok());
        drop(target_tx);

        // Dropping target_tx alone must also exit cleanly instead of busy-spinning.
        let sock2 = bind_udp(&"127.0.0.1:0".parse().unwrap(), BindOpts::default()).unwrap();
        let (target_tx2, target_rx2) = watch::channel(target);
        let (_shutdown_tx2, shutdown_rx2) = watch::channel(false);
        let handle2 = tokio::spawn(run_udp_managed(sock2, target_rx2, shutdown_rx2));
        drop(target_tx2);
        let res2 = tokio::time::timeout(Duration::from_secs(2), handle2)
            .await
            .expect("run_udp_managed must not busy-spin when target_tx drops")
            .unwrap();
        assert!(res2.is_ok());
    }
}
