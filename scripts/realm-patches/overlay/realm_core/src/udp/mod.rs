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
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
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
