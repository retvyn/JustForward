use std::io::Result;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpStream;

use super::plain;
use super::sni;
use super::socket;
use super::TcpEndpointTarget;

#[cfg(feature = "hook")]
use super::hook;

#[cfg(feature = "proxy")]
use super::proxy;

#[cfg(feature = "transport")]
use super::transport;

use crate::endpoint::{ConnectOpts, RemoteAddr};

#[inline]
fn remote_by_index<'a>(raddr: &'a RemoteAddr, extra_raddrs: &'a [RemoteAddr], idx: usize) -> &'a RemoteAddr {
    if idx == 0 {
        raddr
    } else {
        extra_raddrs.get(idx - 1).unwrap_or(raddr)
    }
}

#[inline]
fn log_tcp_connected(peer_addr: SocketAddr, candidate: &RemoteAddr, stream: &TcpStream) {
    match stream.peer_addr().ok() {
        Some(remote_peer) => log::info!("[tcp]{} => {} as {}", peer_addr, candidate, remote_peer),
        None => log::info!("[tcp]{} => {}", peer_addr, candidate),
    }
}

#[allow(unused)]
pub(super) async fn connect_and_relay(
    mut local: TcpStream,
    peer_addr: SocketAddr,
    target: Arc<TcpEndpointTarget>,
) -> Result<()> {
    let TcpEndpointTarget {
        raddr,
        conn_opts,
        extra_raddrs,
    } = target.as_ref();

    let ConnectOpts {
        routes,
        #[cfg(feature = "proxy")]
        proxy_opts,
        #[cfg(feature = "transport")]
        transport,
        #[cfg(feature = "balance")]
        balancer,
        ..
    } = conn_opts;

    // 1. Pre-connect PROXY protocol accept so SNI, hook, and iphash see the real client IP.
    #[cfg(feature = "proxy")]
    let proxy_info = if proxy_opts.accept_proxy {
        proxy::handle_accept_proxy(&mut local, proxy_opts.accept_proxy_timeout).await?
    } else {
        None
    };

    // 2. Optional TLS SNI routing (zero allocation when `routes` is empty).
    let mut sni_matched: Option<&RemoteAddr> = None;
    if !routes.is_empty() {
        if let Ok(Some(detected_sni)) = sni::peek_sni(&mut local).await {
            log::debug!("[tcp]detected sni: {}", detected_sni);
            for rule in routes.iter() {
                if rule.sni.iter().any(|pat| sni::match_sni(pat, &detected_sni)) {
                    log::debug!("[tcp]sni {} matched route to {}", detected_sni, rule.remote);
                    sni_matched = Some(&rule.remote);
                    break;
                }
            }
        }
    }

    // 3. Connect (with pre-connect hook, balancer, passive health checks, and instant failover retry).
    let mut remote = if let Some(sni_target) = sni_matched {
        #[cfg(feature = "hook")]
        let chosen = hook::pre_connect_hook(&mut local, sni_target, extra_raddrs)
            .await?
            .unwrap_or(sni_target);
        #[cfg(not(feature = "hook"))]
        let chosen = sni_target;
        let stream = socket::connect(chosen, conn_opts).await?;
        log_tcp_connected(peer_addr, chosen, &stream);
        stream
    } else {
        #[cfg(feature = "hook")]
        let hook_selected = hook::pre_connect_hook(&mut local, raddr, extra_raddrs).await?;
        #[cfg(not(feature = "hook"))]
        let hook_selected: Option<&RemoteAddr> = None;

        if let Some(selected) = hook_selected {
            let stream = socket::connect(selected, conn_opts).await?;
            log_tcp_connected(peer_addr, selected, &stream);
            stream
        } else {
            #[cfg(feature = "balance")]
            {
                if extra_raddrs.len() >= u8::MAX as usize {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "too many extra remotes ({}, max {})",
                            extra_raddrs.len(),
                            u8::MAX as usize - 1
                        ),
                    ));
                }

                use realm_lb::{BalanceCtx, Token};
                let effective_peer = local.peer_addr().ok().unwrap_or(peer_addr);
                #[cfg(feature = "proxy")]
                let client_ip = proxy_info
                    .map(|p| p.client_addr.ip().to_canonical())
                    .unwrap_or_else(|| effective_peer.ip().to_canonical());
                #[cfg(not(feature = "proxy"))]
                let client_ip = effective_peer.ip().to_canonical();

                let total_candidates = 1 + extra_raddrs.len();
                let max_attempts = if balancer.has_failover() && total_candidates > 1 {
                    total_candidates
                } else {
                    1
                };

                let mut tried = [0u64; 4];
                let mut connected = None;
                let mut last_err = None;

                for attempt in 0..max_attempts {
                    let mut token = balancer
                        .next(BalanceCtx { src_ip: &client_ip })
                        .unwrap_or(Token(0));
                    if (token.0 as usize) >= total_candidates {
                        token = Token(0);
                    }

                    // On retry, avoid re-trying an already failed candidate on this same connection.
                    if attempt > 0 && (tried[(token.0 as usize) >> 6] & (1u64 << ((token.0 as usize) & 63))) != 0 {
                        let mut alt = None;
                        for idx in 0..total_candidates {
                            if (tried[idx >> 6] & (1u64 << (idx & 63))) == 0 {
                                alt = Some(Token(idx as u8));
                                break;
                            }
                        }
                        match alt {
                            Some(next_tok) => token = next_tok,
                            None => break,
                        }
                    }

                    tried[(token.0 as usize) >> 6] |= 1u64 << ((token.0 as usize) & 63);
                    let candidate = remote_by_index(raddr, extra_raddrs, token.0 as usize);
                    log::debug!(
                        "[tcp]select remote peer attempt={} token={:?} addr={}",
                        attempt,
                        token,
                        candidate
                    );

                    match socket::connect(candidate, conn_opts).await {
                        Ok(stream) => {
                            balancer.on_success(token);
                            log_tcp_connected(effective_peer, candidate, &stream);
                            connected = Some(stream);
                            break;
                        }
                        Err(e) => {
                            balancer.on_failure(token);
                            log::warn!("[tcp]connect attempt {} to {} failed: {}", attempt + 1, candidate, e);
                            last_err = Some(e);
                        }
                    }
                }

                match connected {
                    Some(stream) => stream,
                    None => return Err(last_err.unwrap_or_else(|| std::io::Error::other("all backends failed"))),
                }
            }

            #[cfg(not(feature = "balance"))]
            {
                let stream = socket::connect(raddr, conn_opts).await?;
                log_tcp_connected(peer_addr, raddr, &stream);
                stream
            }
        }
    };

    // 4. Post-connect PROXY protocol send (bounded against slow-loris / 0-window backends).
    #[cfg(feature = "proxy")]
    if proxy_opts.send_proxy {
        let send_timeout = if conn_opts.connect_timeout > 0 {
            conn_opts.connect_timeout
        } else {
            10
        };
        crate::time::timeoutfut(
            proxy::handle_send_proxy(
                &local,
                Some(peer_addr),
                &mut remote,
                proxy_info,
                proxy_opts.send_proxy_version,
            ),
            send_timeout,
        )
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "proxy header write timed out"))??;
    }

    // 5. Bidirectional relay (kTLS + splice zero-copy on Linux, or plain splice / userspace copy).
    let res = {
        #[cfg(feature = "transport")]
        {
            if let Some((ac, cc)) = transport {
                transport::run_relay(local, remote, ac, cc).await
            } else {
                plain::run_relay(local, remote).await
            }
        }
        #[cfg(not(feature = "transport"))]
        {
            plain::run_relay(local, remote).await
        }
    };

    if let Err(e) = res {
        log::debug!("[tcp]forward error: {}, ignored", e);
    }

    Ok(())
}

#[cfg(all(test, feature = "balance"))]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn failover_retries_healthy_backup_when_primary_refuses_connection() {
        // Reserve a closed port for primary (refuses connections immediately).
        let dead_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_lis.local_addr().unwrap();
        drop(dead_lis);

        // Live backup echoes 4 bytes.
        let backup_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backup_addr = backup_lis.local_addr().unwrap();
        let backup_task = tokio::spawn(async move {
            let (mut s, _) = backup_lis.accept().await.unwrap();
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
            let _ = s.shutdown().await;
        });

        let front_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = front_lis.local_addr().unwrap();

        let mut conn_opts = ConnectOpts::default();
        conn_opts.connect_timeout = 2;
        conn_opts.balancer = realm_lb::Balancer::parse_from_str("failover: 1, 1");

        let target = Arc::new(TcpEndpointTarget {
            raddr: RemoteAddr::SocketAddr(dead_addr),
            conn_opts,
            extra_raddrs: vec![RemoteAddr::SocketAddr(backup_addr)],
        });

        let relay_task = tokio::spawn(async move {
            let (local, peer) = front_lis.accept().await.unwrap();
            connect_and_relay(local, peer, target).await
        });

        let mut cli = TcpStream::connect(front_addr).await.unwrap();
        cli.write_all(b"ping").await.unwrap();
        let mut echoed = [0u8; 4];
        cli.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"ping");
        let _ = cli.shutdown().await;

        relay_task.await.unwrap().unwrap();
        backup_task.await.unwrap();
    }
}
