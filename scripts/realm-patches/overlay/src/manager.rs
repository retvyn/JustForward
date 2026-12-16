//! Dynamic zero-downtime endpoint lifecycle manager (hot-reload & Control API).

use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde::Serialize;
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;

use realm_core::endpoint::BindOpts;
use realm_core::tcp::{TcpEndpointTarget, bind_tcp, run_tcp_managed};
use realm_core::udp::{UdpEndpointTarget, bind_udp, run_udp_managed};

use crate::conf::{CmdOverride, Config, EndpointConf, EndpointInfo, FullConf, NetConf};

#[derive(Debug, Clone, PartialEq, Eq)]
struct BindKey {
    laddr: SocketAddr,
    bind_opts: BindOpts,
    no_tcp: bool,
    use_udp: bool,
}

struct ManagedEndpoint {
    id: String,
    effective_conf: EndpointConf,
    bind_key: BindKey,
    transport_cert_gen: Option<u64>,
    tcp_target_tx: Option<watch::Sender<Arc<TcpEndpointTarget>>>,
    udp_target_tx: Option<watch::Sender<Arc<UdpEndpointTarget>>>,
    shutdown_tx: watch::Sender<bool>,
    handles: Vec<JoinHandle<()>>,
}

impl ManagedEndpoint {
    async fn stop(mut self) {
        let _ = self.shutdown_tx.send(true);
        let handles = std::mem::take(&mut self.handles);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        futures::future::join_all(handles.into_iter().map(|mut handle| async move {
            if tokio::time::timeout_at(deadline, &mut handle).await.is_err() {
                handle.abort();
                let _ = handle.await;
            }
        }))
        .await;
    }
}

impl Drop for ManagedEndpoint {
    fn drop(&mut self) {
        if !self.handles.is_empty() {
            let _ = self.shutdown_tx.send(true);
            for handle in self.handles.drain(..) {
                handle.abort();
            }
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct EndpointSnapshot {
    pub id: String,
    pub listen: String,
    pub remote: String,
    pub tcp_listening: bool,
    pub udp_listening: bool,
    pub config: EndpointConf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UpsertAction {
    Added,
    Updated,
    Rebound,
    Unchanged,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpsertResult {
    pub action: UpsertAction,
    pub endpoint: EndpointSnapshot,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct ReconcileSummary {
    pub added: usize,
    pub updated: usize,
    pub rebound: usize,
    pub removed: usize,
    pub unchanged: usize,
    pub errors: Vec<String>,
}

struct ManagerState {
    global_net: NetConf,
    cmd_override: CmdOverride,
    config_path: Option<String>,
    entries: BTreeMap<String, ManagedEndpoint>,
}

pub struct EndpointManager {
    state: Mutex<ManagerState>,
    reload_lock: Mutex<()>,
    active_count: AtomicUsize,
}

impl EndpointManager {
    pub fn new(global_net: NetConf, cmd_override: CmdOverride, config_path: Option<String>) -> Self {
        Self {
            state: Mutex::new(ManagerState {
                global_net,
                cmd_override,
                config_path,
                entries: BTreeMap::new(),
            }),
            reload_lock: Mutex::new(()),
            active_count: AtomicUsize::new(0),
        }
    }

    pub async fn len(&self) -> usize {
        self.active_count.load(Ordering::Acquire)
    }

    pub async fn is_empty(&self) -> bool {
        self.active_count.load(Ordering::Acquire) == 0
    }

    pub async fn list_endpoints(&self) -> Vec<EndpointSnapshot> {
        let state = self.state.lock().await;
        state
            .entries
            .values()
            .map(|entry| EndpointSnapshot {
                id: entry.id.clone(),
                listen: entry.bind_key.laddr.to_string(),
                remote: entry.effective_conf.remote.clone(),
                tcp_listening: !entry.bind_key.no_tcp,
                udp_listening: entry.bind_key.use_udp,
                config: entry.effective_conf.clone(),
            })
            .collect()
    }

    fn derive_candidate_id(explicit_id: Option<&str>, conf: &EndpointConf) -> Result<String, String> {
        if let Some(id) = explicit_id
            .or(conf.id.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Ok(id.to_string());
        }
        let laddr = conf.try_build_local()?;
        let no_tcp = conf.network.no_tcp.unwrap_or(false);
        let use_udp = conf.network.use_udp.unwrap_or(false);
        Ok(format!("{}|tcp={}|udp={}", laddr, !no_tcp, use_udp))
    }

    fn normalize_endpoint(
        explicit_id: Option<String>,
        mut conf: EndpointConf,
        global_net: &NetConf,
        cmd_override: &CmdOverride,
    ) -> Result<(String, EndpointConf, EndpointInfo), String> {
        conf.network.take_field(global_net);
        conf.network.rst_field(&cmd_override.network);
        let id = Self::derive_candidate_id(explicit_id.as_deref(), &conf)?;
        let info = conf.try_build()?;
        conf.id = Some(id.clone());
        Ok((id, conf, info))
    }

    fn transport_cert_gen(info: &EndpointInfo) -> Option<u64> {
        #[cfg(feature = "transport")]
        {
            info.endpoint
                .conn_opts
                .transport
                .as_ref()
                .and_then(|(ac, _)| ac.cert_generation())
        }
        #[cfg(not(feature = "transport"))]
        {
            let _ = info;
            None
        }
    }

    fn spawn_endpoint(id: String, effective_conf: EndpointConf, info: EndpointInfo) -> Result<ManagedEndpoint, String> {
        let transport_cert_gen = Self::transport_cert_gen(&info);
        let EndpointInfo {
            no_tcp,
            use_udp,
            endpoint,
        } = info;

        let bind_key = BindKey {
            laddr: endpoint.laddr,
            bind_opts: endpoint.bind_opts.clone(),
            no_tcp,
            use_udp,
        };

        // Bind synchronously before spawning tasks so errors are reported cleanly.
        let tcp_lis = if !no_tcp {
            Some(
                bind_tcp(&endpoint.laddr, endpoint.bind_opts.clone())
                    .map_err(|e| format!("[tcp] failed to bind {}: {}", endpoint.laddr, e))?,
            )
        } else {
            None
        };

        let udp_sock = if use_udp {
            match bind_udp(&endpoint.laddr, endpoint.bind_opts.clone()) {
                Ok(sock) => Some(sock),
                Err(e) => {
                    drop(tcp_lis);
                    return Err(format!("[udp] failed to bind {}: {}", endpoint.laddr, e));
                }
            }
        } else {
            None
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut handles = Vec::with_capacity(2);
        let mut tcp_target_tx = None;
        let mut udp_target_tx = None;

        if let Some(lis) = tcp_lis {
            let target = Arc::new(TcpEndpointTarget {
                raddr: endpoint.raddr.clone(),
                conn_opts: endpoint.conn_opts.clone(),
                extra_raddrs: endpoint.extra_raddrs.clone(),
            });
            let (tx, rx) = watch::channel(target);
            let sd = shutdown_rx.clone();
            handles.push(tokio::spawn(async move {
                if let Err(e) = run_tcp_managed(lis, rx, sd).await {
                    log::error!("[tcp] managed endpoint exited with error: {}", e);
                }
            }));
            tcp_target_tx = Some(tx);
        }

        if let Some(sock) = udp_sock {
            let target = Arc::new(UdpEndpointTarget {
                raddr: endpoint.raddr,
                conn_opts: endpoint.conn_opts,
                extra_raddrs: endpoint.extra_raddrs,
            });
            let (tx, rx) = watch::channel(target);
            let sd = shutdown_rx.clone();
            handles.push(tokio::spawn(async move {
                if let Err(e) = run_udp_managed(sock, rx, sd).await {
                    log::error!("[udp] managed endpoint exited with error: {}", e);
                }
            }));
            udp_target_tx = Some(tx);
        }

        Ok(ManagedEndpoint {
            id,
            effective_conf,
            bind_key,
            transport_cert_gen,
            tcp_target_tx,
            udp_target_tx,
            shutdown_tx,
            handles,
        })
    }

    pub async fn upsert_endpoint(
        &self,
        explicit_id: Option<String>,
        conf: EndpointConf,
    ) -> Result<UpsertResult, String> {
        let mut state = self.state.lock().await;
        let res = Self::upsert_locked(&mut state, explicit_id, conf).await;
        self.active_count.store(state.entries.len(), Ordering::Release);
        res
    }

    async fn upsert_locked(
        state: &mut ManagerState,
        explicit_id: Option<String>,
        conf: EndpointConf,
    ) -> Result<UpsertResult, String> {
        let (id, effective_conf, info) =
            Self::normalize_endpoint(explicit_id, conf, &state.global_net, &state.cmd_override)?;
        Self::upsert_normalized_locked(state, id, effective_conf, info).await
    }

    async fn upsert_normalized_locked(
        state: &mut ManagerState,
        id: String,
        effective_conf: EndpointConf,
        info: EndpointInfo,
    ) -> Result<UpsertResult, String> {

        let new_bind_key = BindKey {
            laddr: info.endpoint.laddr,
            bind_opts: info.endpoint.bind_opts.clone(),
            no_tcp: info.no_tcp,
            use_udp: info.use_udp,
        };

        let new_cert_gen = Self::transport_cert_gen(&info);

        if let Some(existing) = state.entries.get_mut(&id) {
            let any_handle_dead = existing.handles.iter().any(JoinHandle::is_finished);
            if !any_handle_dead
                && existing.effective_conf == effective_conf
                && existing.transport_cert_gen == new_cert_gen
            {
                return Ok(UpsertResult {
                    action: UpsertAction::Unchanged,
                    endpoint: EndpointSnapshot {
                        id: existing.id.clone(),
                        listen: existing.bind_key.laddr.to_string(),
                        remote: existing.effective_conf.remote.clone(),
                        tcp_listening: !existing.bind_key.no_tcp,
                        udp_listening: existing.bind_key.use_udp,
                        config: existing.effective_conf.clone(),
                    },
                });
            }

            if !any_handle_dead && existing.bind_key == new_bind_key {
                // Zero-downtime bind-preserving hot update (including TLS cert/OCSP renewals):
                // keep listening sockets open and push fresh targets/acceptors via watch channels.
                if let Some(tx) = &existing.tcp_target_tx {
                    let target = Arc::new(TcpEndpointTarget {
                        raddr: info.endpoint.raddr.clone(),
                        conn_opts: info.endpoint.conn_opts.clone(),
                        extra_raddrs: info.endpoint.extra_raddrs.clone(),
                    });
                    let _ = tx.send(target);
                }
                if let Some(tx) = &existing.udp_target_tx {
                    let target = Arc::new(UdpEndpointTarget {
                        raddr: info.endpoint.raddr,
                        conn_opts: info.endpoint.conn_opts,
                        extra_raddrs: info.endpoint.extra_raddrs,
                    });
                    let _ = tx.send(target);
                }
                existing.effective_conf = effective_conf;
                existing.transport_cert_gen = new_cert_gen;
                log::info!("[manager] hot-updated endpoint {} in-place (bind preserved)", id);
                return Ok(UpsertResult {
                    action: UpsertAction::Updated,
                    endpoint: EndpointSnapshot {
                        id: existing.id.clone(),
                        listen: existing.bind_key.laddr.to_string(),
                        remote: existing.effective_conf.remote.clone(),
                        tcp_listening: !existing.bind_key.no_tcp,
                        udp_listening: existing.bind_key.use_udp,
                        config: existing.effective_conf.clone(),
                    },
                });
            }

            // Bind parameters changed. When migrating to a different port, bind the new listener
            // BEFORE stopping the live old listener so a bind failure (e.g. EADDRINUSE) leaves
            // live traffic completely uninterrupted with zero rollback window.
            let old_port = existing.bind_key.laddr.port();
            let new_port = new_bind_key.laddr.port();
            if old_port != new_port {
                let managed = Self::spawn_endpoint(id.clone(), effective_conf, info)?;
                let snapshot = EndpointSnapshot {
                    id: managed.id.clone(),
                    listen: managed.bind_key.laddr.to_string(),
                    remote: managed.effective_conf.remote.clone(),
                    tcp_listening: !managed.bind_key.no_tcp,
                    udp_listening: managed.bind_key.use_udp,
                    config: managed.effective_conf.clone(),
                };
                if let Some(old) = state.entries.insert(id, managed) {
                    old.stop().await;
                }
                return Ok(UpsertResult {
                    action: UpsertAction::Rebound,
                    endpoint: snapshot,
                });
            }

            // Same port with changed bind flags/protocols: cleanly stop old listener, then bind new one.
            // If rebind fails, restore the previous endpoint so live traffic is not lost.
            let old_conf = if let Some(old) = state.entries.remove(&id) {
                let conf = old.effective_conf.clone();
                old.stop().await;
                Some(conf)
            } else {
                None
            };
            let managed = match Self::spawn_endpoint(id.clone(), effective_conf, info) {
                Ok(m) => m,
                Err(err) => {
                    if let Some(prev_conf) = old_conf {
                        match Self::normalize_endpoint(
                            Some(id.clone()),
                            prev_conf,
                            &state.global_net,
                            &state.cmd_override,
                        )
                        .and_then(|(prev_id, prev_eff, prev_info)| {
                            Self::spawn_endpoint(prev_id.clone(), prev_eff, prev_info)
                                .map(|restored| (prev_id, restored))
                        }) {
                            Ok((prev_id, restored)) => {
                                state.entries.insert(prev_id, restored);
                            }
                            Err(restore_err) => {
                                log::error!(
                                    "[manager] failed to restore previous endpoint {} after rebind failure: {}",
                                    id,
                                    restore_err
                                );
                            }
                        }
                    }
                    return Err(err);
                }
            };
            let snapshot = EndpointSnapshot {
                id: managed.id.clone(),
                listen: managed.bind_key.laddr.to_string(),
                remote: managed.effective_conf.remote.clone(),
                tcp_listening: !managed.bind_key.no_tcp,
                udp_listening: managed.bind_key.use_udp,
                config: managed.effective_conf.clone(),
            };
            state.entries.insert(id, managed);
            return Ok(UpsertResult {
                action: UpsertAction::Rebound,
                endpoint: snapshot,
            });
        }

        let managed = Self::spawn_endpoint(id.clone(), effective_conf, info)?;
        let snapshot = EndpointSnapshot {
            id: managed.id.clone(),
            listen: managed.bind_key.laddr.to_string(),
            remote: managed.effective_conf.remote.clone(),
            tcp_listening: !managed.bind_key.no_tcp,
            udp_listening: managed.bind_key.use_udp,
            config: managed.effective_conf.clone(),
        };
        state.entries.insert(id, managed);
        Ok(UpsertResult {
            action: UpsertAction::Added,
            endpoint: snapshot,
        })
    }

    pub async fn remove_endpoint(&self, id: &str) -> bool {
        let removed = {
            let mut state = self.state.lock().await;
            let removed = state.entries.remove(id);
            self.active_count.store(state.entries.len(), Ordering::Release);
            removed
        };
        if let Some(entry) = removed {
            entry.stop().await;
            log::info!("[manager] removed endpoint {}", id);
            true
        } else {
            false
        }
    }

    pub async fn reconcile_full_conf(&self, mut full: FullConf) -> ReconcileSummary {
        let mut state = self.state.lock().await;
        full.apply_global_opts();
        let next_global_net = full.network;

        let total_requested = full.endpoints.len();
        let mut summary = ReconcileSummary::default();
        let mut desired: Vec<(String, EndpointConf, EndpointInfo)> = Vec::with_capacity(total_requested);
        let mut desired_ids = HashSet::with_capacity(total_requested);
        let mut duplicate_ids = HashSet::new();
        let mut failed_listen_addrs = HashSet::new();
        let mut unresolvable_id_present = false;

        for mut ep in full.endpoints {
            ep.network.take_field(&next_global_net);
            ep.network.rst_field(&state.cmd_override.network);

            // Derive candidate ID before try_build() so a live endpoint whose new config
            // fails TLS cert/key validation (e.g. mid-renewal mismatch or TOCTOU) remains
            // in `desired_ids` and is NOT torn down as stale.
            let id = match Self::derive_candidate_id(None, &ep) {
                Ok(id) => {
                    if !desired_ids.insert(id.clone()) {
                        duplicate_ids.insert(id.clone());
                        summary.errors.push(format!("duplicate endpoint id: {}", id));
                        continue;
                    }
                    id
                }
                Err(e) => {
                    unresolvable_id_present = true;
                    summary.errors.push(e);
                    continue;
                }
            };

            ep.id = Some(id.clone());
            match ep.try_build() {
                Ok(info) => {
                    desired.push((id, ep, info));
                }
                Err(e) => {
                    if let Ok(laddr) = ep.try_build_local() {
                        failed_listen_addrs.insert(laddr);
                    }
                    summary.errors.push(format!("{}: {}", id, e));
                }
            }
        }

        if !duplicate_ids.is_empty() {
            desired.retain(|(id, _, _)| !duplicate_ids.contains(id));
        }

        // Remove stale endpoints first so ports handed over are released before binding,
        // unless:
        //  - an entry failed listen-address resolution during reload, OR
        //  - every requested endpoint failed validation (fail-safe reload), OR
        //  - an existing live endpoint shares a listen address with a failed entry
        //    (e.g. a broken reload that flipped tcp/udp flags and changed the auto-ID).
        // Stop all stale endpoints concurrently so total stop latency is bounded by
        // one 2s timeout, not 2s * N.
        let all_requested_failed = total_requested > 0 && desired.is_empty() && !summary.errors.is_empty();
        if !unresolvable_id_present && !all_requested_failed {
            state.global_net = next_global_net;
            let stale_ids: Vec<String> = state
                .entries
                .iter()
                .filter(|(k, entry)| {
                    !desired_ids.contains(*k) && !failed_listen_addrs.contains(&entry.bind_key.laddr)
                })
                .map(|(k, _)| k.clone())
                .collect();
            let mut to_stop = Vec::with_capacity(stale_ids.len());
            for id in stale_ids {
                if let Some(old) = state.entries.remove(&id) {
                    to_stop.push(old);
                    summary.removed += 1;
                }
            }
            self.active_count.store(state.entries.len(), Ordering::Release);
            if !to_stop.is_empty() {
                futures::future::join_all(to_stop.into_iter().map(ManagedEndpoint::stop)).await;
            }
        }

        for (id, conf, info) in desired {
            match Self::upsert_normalized_locked(&mut state, id.clone(), conf, info).await {
                Ok(res) => match res.action {
                    UpsertAction::Added => summary.added += 1,
                    UpsertAction::Updated => summary.updated += 1,
                    UpsertAction::Rebound => summary.rebound += 1,
                    UpsertAction::Unchanged => summary.unchanged += 1,
                },
                Err(e) => summary.errors.push(format!("{}: {}", id, e)),
            }
        }
        self.active_count.store(state.entries.len(), Ordering::Release);

        summary
    }

    pub async fn reload_from_disk(&self) -> Result<ReconcileSummary, String> {
        // Serialize disk reloads end-to-end so concurrent SIGHUP + POST /reload
        // calls cannot read stale config out-of-order and overwrite newer state.
        let _reload_guard = self.reload_lock.lock().await;
        let path = {
            let state = self.state.lock().await;
            state.config_path.clone()
        };
        let Some(path) = path else {
            return Err("no config file configured for reload".to_string());
        };
        let full = tokio::task::spawn_blocking(move || FullConf::try_from_conf_file(&path))
            .await
            .map_err(|e| format!("config reload task failed: {}", e))??;
        Ok(self.reconcile_full_conf(full).await)
    }

    pub async fn shutdown_all(&self) {
        let entries: Vec<ManagedEndpoint> = {
            let mut state = self.state.lock().await;
            let entries = std::mem::take(&mut state.entries).into_values().collect();
            self.active_count.store(0, Ordering::Release);
            entries
        };
        if !entries.is_empty() {
            futures::future::join_all(entries.into_iter().map(ManagedEndpoint::stop)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};

    async fn spawn_tcp_tag_server(tag: &'static [u8]) -> SocketAddr {
        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lis.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = lis.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = s.read(&mut buf).await {
                        if n > 0 {
                            let _ = s.write_all(tag).await;
                        }
                    }
                });
            }
        });
        addr
    }

    fn free_tcp_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    fn make_ep(listen: String, remote: String, use_udp: bool, no_tcp: bool) -> EndpointConf {
        EndpointConf {
            id: None,
            listen,
            remote,
            extra_remotes: Vec::new(),
            route: Vec::new(),
            balance: None,
            failover: None,
            through: None,
            interface: None,
            listen_interface: None,
            listen_transport: None,
            remote_transport: None,
            network: NetConf {
                no_tcp: Some(no_tcp),
                use_udp: Some(use_udp),
                ..Default::default()
            },
        }
    }

    #[tokio::test]
    async fn tcp_dynamic_add_hot_update_and_remove_releases_port() {
        let backend_a = spawn_tcp_tag_server(b"BACKEND_A").await;
        let backend_b = spawn_tcp_tag_server(b"BACKEND_B").await;
        let listen_port = free_tcp_port();
        let listen_addr = format!("127.0.0.1:{}", listen_port);

        let mgr = EndpointManager::new(NetConf::default(), CmdOverride::default(), None);

        // 1. Add endpoint dynamically
        let res = mgr
            .upsert_endpoint(
                Some("ep1".to_string()),
                make_ep(listen_addr.clone(), backend_a.to_string(), false, false),
            )
            .await
            .unwrap();
        assert_eq!(res.action, UpsertAction::Added);

        let mut c1 = TcpStream::connect(&listen_addr).await.unwrap();
        c1.write_all(b"hi").await.unwrap();
        let mut buf = [0u8; 16];
        let n = c1.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"BACKEND_A");

        // 2. Hot-update target in-place without closing listener
        let res2 = mgr
            .upsert_endpoint(
                Some("ep1".to_string()),
                make_ep(listen_addr.clone(), backend_b.to_string(), false, false),
            )
            .await
            .unwrap();
        assert_eq!(res2.action, UpsertAction::Updated);

        let mut c2 = TcpStream::connect(&listen_addr).await.unwrap();
        c2.write_all(b"hi").await.unwrap();
        let n2 = c2.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n2], b"BACKEND_B");

        // 3. Idempotent upsert returns Unchanged
        let res3 = mgr
            .upsert_endpoint(
                Some("ep1".to_string()),
                make_ep(listen_addr.clone(), backend_b.to_string(), false, false),
            )
            .await
            .unwrap();
        assert_eq!(res3.action, UpsertAction::Unchanged);

        // 4. Delete releases TCP listen port immediately
        assert!(mgr.remove_endpoint("ep1").await);
        assert_eq!(mgr.len().await, 0);
        let rebound = TcpListener::bind(&listen_addr).await;
        assert!(rebound.is_ok(), "listen port must be immediately free after remove");
    }

    #[tokio::test]
    async fn udp_dynamic_add_and_remove_releases_port() {
        let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 64];
            if let Ok((n, peer)) = backend.recv_from(&mut buf).await {
                let _ = backend.send_to(&buf[..n], peer).await;
            }
        });

        let udp_port = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let listen_addr = format!("127.0.0.1:{}", udp_port);
        let mgr = EndpointManager::new(NetConf::default(), CmdOverride::default(), None);

        mgr.upsert_endpoint(
            Some("udp1".to_string()),
            make_ep(listen_addr.clone(), backend_addr.to_string(), true, true),
        )
        .await
        .unwrap();

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"PING_UDP", &listen_addr).await.unwrap();
        let mut buf = [0u8; 32];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"PING_UDP");

        assert!(mgr.remove_endpoint("udp1").await);
        // Port must be immediately free once remove_endpoint awaits send_back shutdown (no sleep!).
        let rebound = UdpSocket::bind(&listen_addr).await;
        assert!(rebound.is_ok(), "udp listen port must be immediately freed after remove");
    }

    #[tokio::test]
    async fn dead_handle_triggers_rebind_on_identical_upsert() {
        let backend = spawn_tcp_tag_server(b"ALIVE").await;
        let listen_port = free_tcp_port();
        let listen_addr = format!("127.0.0.1:{}", listen_port);
        let mgr = EndpointManager::new(NetConf::default(), CmdOverride::default(), None);

        let ep = make_ep(listen_addr.clone(), backend.to_string(), false, false);
        let res = mgr.upsert_endpoint(Some("dead-check".to_string()), ep.clone()).await.unwrap();
        assert_eq!(res.action, UpsertAction::Added);

        // Simulate listener task exit while entry remains in manager.
        {
            let state = mgr.state.lock().await;
            let entry = state.entries.get("dead-check").unwrap();
            let _ = entry.shutdown_tx.send(true);
        }
        // Wait briefly for the spawned task handle to finish.
        for _ in 0..50 {
            let dead = {
                let state = mgr.state.lock().await;
                state.entries.get("dead-check").unwrap().handles.iter().any(JoinHandle::is_finished)
            };
            if dead {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let res2 = mgr.upsert_endpoint(Some("dead-check".to_string()), ep).await.unwrap();
        assert_eq!(res2.action, UpsertAction::Rebound, "dead handle must rebind instead of returning Unchanged");

        let mut c = TcpStream::connect(&listen_addr).await.unwrap();
        c.write_all(b"hi").await.unwrap();
        let mut buf = [0u8; 16];
        let n = c.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ALIVE");
        mgr.shutdown_all().await;
    }

    #[cfg(feature = "transport")]
    #[tokio::test]
    async fn live_tls_endpoint_survives_reload_with_mismatched_cert_and_hot_reloads_valid_renewal() {
        realm_core::kaminari::install_tls_provider();
        const CERT_1: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBYjCCAQigAwIBAgIUPvKznbps5N3cfoxmAdm7z5MLy5MwCgYIKoZIzj0EAwIw\n\
FjEUMBIGA1UEAwwLdGVzdDEubG9jYWwwIBcNMjYxMjA5MTIxODI4WhgPMjEyNjEx\n\
MTUxMjE4MjhaMBYxFDASBgNVBAMMC3Rlc3QxLmxvY2FsMFkwEwYHKoZIzj0CAQYI\n\
KoZIzj0DAQcDQgAEUPJJt0PTY5NJ+PXxFY9bpjXTB67fwWfeTs/SgPgIRpJYxAi+\n\
PnrtBLNntfnPRyDO790car56vE03oxmx1x1n/qMyMDAwHQYDVR0OBBYEFM5hfUfB\n\
q1nvuGG4es/ALsa+AuWWMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAw\n\
RQIhAI+E3Xkd3KNkQAYVex+nGvgQgnFhT2jvb9f38n376ksZAiAGiX184pwGZrnM\n\
dSrDlCHhwSWo7kBrb7PTsLBKzWajHA==\n\
-----END CERTIFICATE-----\n";
        const KEY_1: &str = "-----BEGIN EC PRIVATE KEY-----\n\
MHcCAQEEIJ4dFuIfWu+oONBm8B9IcQqtnPn6SPWxkiUm57lh03aooAoGCCqGSM49\n\
AwEHoUQDQgAEUPJJt0PTY5NJ+PXxFY9bpjXTB67fwWfeTs/SgPgIRpJYxAi+Pnrt\n\
BLNntfnPRyDO790car56vE03oxmx1x1n/g==\n\
-----END EC PRIVATE KEY-----\n";
        const CERT_2: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBYTCCAQigAwIBAgIUDrKPImV6R+66aeOSe/fpCjX+xHkwCgYIKoZIzj0EAwIw\n\
FjEUMBIGA1UEAwwLdGVzdDIubG9jYWwwIBcNMjYxMjA5MTIxODI4WhgPMjEyNjEx\n\
MTUxMjE4MjhaMBYxFDASBgNVBAMMC3Rlc3QyLmxvY2FsMFkwEwYHKoZIzj0CAQYI\n\
KoZIzj0DAQcDQgAEQS/s/8x8Nl0fujf9R/RrzoWA/ULvK2m7JUkKckfAbnxTee9a\n\
tvzQrdNKRDThcWISv8YhFn3wUt2I2vn0KNGswqMyMDAwHQYDVR0OBBYEFB7ZYwlU\n\
axXWCpavY7m+P4/r5V+DMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDRwAw\n\
RAIgUI61UGjbkSwgZZXQJTBi+v0+9MNxvauBgVR5YKzrkHsCIC426LcLDKV2llT/\n\
zzDyiFPxYmkCVpzhqw8tKaMCIy5W\n\
-----END CERTIFICATE-----\n";
        const KEY_2: &str = "-----BEGIN EC PRIVATE KEY-----\n\
MHcCAQEEIEF77L+YvlAlfBSvYywCKw2Nk2WOAFhMMEFbDmH3/5iIoAoGCCqGSM49\n\
AwEHoUQDQgAEQS/s/8x8Nl0fujf9R/RrzoWA/ULvK2m7JUkKckfAbnxTee9atvzQ\n\
rdNKRDThcWISv8YhFn3wUt2I2vn0KNGswg==\n\
-----END EC PRIVATE KEY-----\n";

        let dir = std::env::temp_dir().join(format!("jf-realm-tls-reload-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let crt_path = dir.join("srv.crt");
        let key_path = dir.join("srv.key");
        let cfg_path = dir.join("realm.toml");

        std::fs::write(&crt_path, CERT_1).unwrap();
        std::fs::write(&key_path, KEY_1).unwrap();

        let backend = spawn_tcp_tag_server(b"TLS_OK").await;
        let listen_port = free_tcp_port();
        let listen_addr = format!("127.0.0.1:{}", listen_port);
        let toml_cfg = format!(
            "[network]\nno_tcp = false\nuse_udp = false\n\n[[endpoints]]\nlisten = \"{}\"\nremote = \"{}\"\nlisten_transport = \"tls;cert={};key={}\"\n",
            listen_addr,
            backend,
            crt_path.to_string_lossy(),
            key_path.to_string_lossy()
        );
        std::fs::write(&cfg_path, &toml_cfg).unwrap();

        let mgr = EndpointManager::new(
            NetConf::default(),
            CmdOverride::default(),
            Some(cfg_path.to_string_lossy().into_owned()),
        );
        let s1 = mgr.reload_from_disk().await.unwrap();
        assert_eq!(s1.added, 1);
        assert!(s1.errors.is_empty());
        assert_eq!(mgr.len().await, 1);

        // Mid-renewal mismatch: overwrite cert with CERT_2 while key is still KEY_1.
        let crt_tmp = dir.join("srv.crt.tmp");
        std::fs::write(&crt_tmp, CERT_2).unwrap();
        std::fs::rename(&crt_tmp, &crt_path).unwrap();

        let s2 = mgr.reload_from_disk().await.unwrap();
        assert_eq!(s2.errors.len(), 1, "mismatched cert+key must report build error");
        assert_eq!(s2.removed, 0, "live TLS endpoint must NOT be removed as stale on failed reload");
        assert_eq!(mgr.len().await, 1, "live TLS endpoint must survive failed cert reload");

        // Complete renewal by writing matching KEY_2 -> hot-updates in place!
        let key_tmp = dir.join("srv.key.tmp");
        std::fs::write(&key_tmp, KEY_2).unwrap();
        std::fs::rename(&key_tmp, &key_path).unwrap();

        let s3 = mgr.reload_from_disk().await.unwrap();
        assert!(s3.errors.is_empty(), "valid renewed cert+key must reload cleanly: {:?}", s3.errors);
        assert_eq!(s3.updated, 1, "renewed cert+key must hot-update in-place");
        assert_eq!(s3.removed, 0);

        mgr.shutdown_all().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn derive_candidate_id_ipv4_and_ipv6_canonical_parity() {
        let ep_v4 = make_ep("0.0.0.0:443".to_string(), "127.0.0.1:8443".to_string(), false, false);
        assert_eq!(
            EndpointManager::derive_candidate_id(None, &ep_v4).unwrap(),
            "0.0.0.0:443|tcp=true|udp=false"
        );

        let ep_v6_a = make_ep("[::0]:443".to_string(), "127.0.0.1:8443".to_string(), true, false);
        let ep_v6_b = make_ep("[::]:443".to_string(), "127.0.0.1:8443".to_string(), true, false);
        let ep_v6_c = make_ep(
            "[0:0:0:0:0:0:0:0]:443".to_string(),
            "127.0.0.1:8443".to_string(),
            true,
            false,
        );
        let id_a = EndpointManager::derive_candidate_id(None, &ep_v6_a).unwrap();
        assert_eq!(id_a, "[::]:443|tcp=true|udp=true");
        assert_eq!(id_a, EndpointManager::derive_candidate_id(None, &ep_v6_b).unwrap());
        assert_eq!(id_a, EndpointManager::derive_candidate_id(None, &ep_v6_c).unwrap());

        // Explicit ID takes precedence over derived listen address.
        assert_eq!(
            EndpointManager::derive_candidate_id(Some("jf-port-443-tcp"), &ep_v6_a).unwrap(),
            "jf-port-443-tcp"
        );
    }

    #[tokio::test]
    async fn rebind_to_busy_port_preserves_running_listener_without_interruption() {
        let backend = spawn_tcp_tag_server(b"STILL_UP").await;
        let port1 = free_tcp_port();
        let addr1 = format!("127.0.0.1:{}", port1);

        // Hold port2 occupied with an external listener to force EADDRINUSE on rebind.
        let blocker = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let busy_addr = blocker.local_addr().unwrap().to_string();

        let mgr = EndpointManager::new(NetConf::default(), CmdOverride::default(), None);
        let added = mgr
            .upsert_endpoint(
                Some("ep-rebind".to_string()),
                make_ep(addr1.clone(), backend.to_string(), false, false),
            )
            .await
            .unwrap();
        assert_eq!(added.action, UpsertAction::Added);

        // Attempt to rebind ep-rebind to the occupied port: must fail without dropping addr1!
        let err = mgr
            .upsert_endpoint(
                Some("ep-rebind".to_string()),
                make_ep(busy_addr, backend.to_string(), false, false),
            )
            .await
            .unwrap_err();
        assert!(err.contains("failed to bind"), "unexpected error: {}", err);
        assert_eq!(mgr.len().await, 1);

        // Original endpoint on addr1 must continue serving cleanly with zero downtime.
        let mut c = TcpStream::connect(&addr1).await.unwrap();
        c.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 16];
        let n = c.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"STILL_UP");

        drop(blocker);
        mgr.shutdown_all().await;
    }

    #[tokio::test]
    async fn failed_reload_with_protocol_flag_change_and_duplicates_preserves_live_listeners() {
        let backend = spawn_tcp_tag_server(b"WAVE9_OK").await;
        let port = free_tcp_port();
        let listen_addr = format!("127.0.0.1:{}", port);

        let mgr = EndpointManager::new(NetConf::default(), CmdOverride::default(), None);
        let initial = FullConf {
            endpoints: vec![make_ep(listen_addr.clone(), backend.to_string(), false, false)],
            ..Default::default()
        };
        let s1 = mgr.reconcile_full_conf(initial).await;
        assert_eq!(s1.added, 1);
        assert!(s1.errors.is_empty());

        // 1. Broken reload flips use_udp=true (changing auto-derived ID) AND sets an invalid remote.
        // Live TCP listener on the same listen_addr must NOT be torn down as stale.
        let broken_flip = FullConf {
            endpoints: vec![make_ep(
                listen_addr.clone(),
                "not-a-valid-remote-without-port".to_string(),
                true,
                false,
            )],
            ..Default::default()
        };
        let s2 = mgr.reconcile_full_conf(broken_flip).await;
        assert!(!s2.errors.is_empty(), "broken reload must report errors");
        assert_eq!(s2.removed, 0, "live listener must not be removed when reload fails");
        assert_eq!(mgr.len().await, 1);

        // 2. Duplicate endpoint IDs in a reload config must report an error without dropping live listener.
        let dup_conf = FullConf {
            endpoints: vec![
                make_ep(listen_addr.clone(), backend.to_string(), false, false),
                make_ep(listen_addr.clone(), backend.to_string(), false, false),
            ],
            ..Default::default()
        };
        let s3 = mgr.reconcile_full_conf(dup_conf).await;
        assert!(
            s3.errors.iter().any(|e| e.contains("duplicate endpoint id")),
            "expected duplicate endpoint id error, got {:?}",
            s3.errors
        );
        assert_eq!(s3.removed, 0);
        assert_eq!(mgr.len().await, 1);

        // Listener must remain healthy throughout both rejected reloads.
        let mut c = TcpStream::connect(&listen_addr).await.unwrap();
        c.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 16];
        let n = c.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"WAVE9_OK");

        mgr.shutdown_all().await;
    }

    #[tokio::test]
    async fn concurrent_reload_from_disk_is_serialized_cleanly() {
        let dir = std::env::temp_dir().join(format!("jf-realm-w9-reload-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("realm.toml");

        let backend = spawn_tcp_tag_server(b"CONC_OK").await;
        let port = free_tcp_port();
        let listen_addr = format!("127.0.0.1:{}", port);
        let toml_cfg = format!(
            "[network]\nno_tcp = false\nuse_udp = false\n\n[[endpoints]]\nlisten = \"{}\"\nremote = \"{}\"\n",
            listen_addr, backend
        );
        std::fs::write(&cfg_path, &toml_cfg).unwrap();

        let mgr = Arc::new(EndpointManager::new(
            NetConf::default(),
            CmdOverride::default(),
            Some(cfg_path.to_string_lossy().into_owned()),
        ));

        let mut tasks = Vec::new();
        for _ in 0..6 {
            let m = Arc::clone(&mgr);
            tasks.push(tokio::spawn(async move { m.reload_from_disk().await }));
        }
        let mut total_added = 0usize;
        for t in tasks {
            let summary = t.await.unwrap().unwrap();
            assert!(summary.errors.is_empty(), "unexpected reload errors: {:?}", summary.errors);
            total_added += summary.added;
        }
        assert_eq!(total_added, 1, "exactly one serialized reload should add the endpoint");
        assert_eq!(mgr.len().await, 1);

        mgr.shutdown_all().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn failed_reconcile_preserves_global_net_and_drop_aborts_tasks() {
        let initial_net = NetConf {
            tcp_timeout: Some(11),
            ..Default::default()
        };
        let mgr = EndpointManager::new(initial_net, CmdOverride::default(), None);

        let backend = spawn_tcp_tag_server(b"DROP_OK").await;
        let port = free_tcp_port();
        let listen_addr = format!("127.0.0.1:{}", port);
        mgr.upsert_endpoint(
            Some("ep-drop".to_string()),
            make_ep(listen_addr.clone(), backend.to_string(), false, false),
        )
        .await
        .unwrap();

        // A fully failing reconcile must NOT overwrite state.global_net.
        let mut bad_ep = make_ep("not-a-valid-listen".to_string(), backend.to_string(), false, false);
        bad_ep.id = Some("bad".to_string());
        let bad_full = FullConf {
            log: Default::default(),
            dns: Default::default(),
            network: NetConf {
                tcp_timeout: Some(999),
                ..Default::default()
            },
            endpoints: vec![bad_ep],
        };
        let summary = mgr.reconcile_full_conf(bad_full).await;
        assert!(!summary.errors.is_empty());
        {
            let state = mgr.state.lock().await;
            assert_eq!(state.global_net.tcp_timeout, Some(11));
        }

        // Dropping EndpointManager without shutdown_all() must abort background handles
        // cleanly so the listen port is released promptly.
        drop(mgr);
        let mut rebound = false;
        for _ in 0..50 {
            if TcpListener::bind(&listen_addr).await.is_ok() {
                rebound = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(rebound, "dropping EndpointManager must abort listener tasks and free port");
    }
}
