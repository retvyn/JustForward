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
struct BindKey { laddr: SocketAddr, bind_opts: BindOpts, no_tcp: bool, use_udp: bool }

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
    fn snapshot(&self) -> EndpointSnapshot {
        EndpointSnapshot {
            id: self.id.clone(), listen: self.bind_key.laddr.to_string(), remote: self.effective_conf.remote.clone(),
            tcp_listening: !self.bind_key.no_tcp, udp_listening: self.bind_key.use_udp, config: self.effective_conf.clone(),
        }
    }
    async fn stop(mut self) {
        let _ = self.shutdown_tx.send(true);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        futures::future::join_all(std::mem::take(&mut self.handles).into_iter().map(|mut h| async move {
            if tokio::time::timeout_at(deadline, &mut h).await.is_err() { h.abort(); let _ = h.await; }
        })).await;
    }
}

impl Drop for ManagedEndpoint {
    fn drop(&mut self) {
        if !self.handles.is_empty() {
            let _ = self.shutdown_tx.send(true);
            for h in self.handles.drain(..) { h.abort(); }
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct EndpointSnapshot {
    pub id: String, pub listen: String, pub remote: String, pub tcp_listening: bool, pub udp_listening: bool, pub config: EndpointConf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UpsertAction { Added, Updated, Rebound, Unchanged }

#[derive(Debug, Clone, Serialize)]
pub struct UpsertResult { pub action: UpsertAction, pub endpoint: EndpointSnapshot }

#[derive(Debug, Default, Clone, Serialize)]
pub struct ReconcileSummary {
    pub added: usize, pub updated: usize, pub rebound: usize, pub removed: usize, pub unchanged: usize, pub errors: Vec<String>,
}

struct ManagerState { global_net: NetConf, cmd_override: CmdOverride, config_path: Option<String>, entries: BTreeMap<String, ManagedEndpoint>, last_reconcile_errors: Vec<String> }

pub struct EndpointManager { state: Mutex<ManagerState>, reload_lock: Mutex<()>, active_count: AtomicUsize }

impl EndpointManager {
    pub fn new(global_net: NetConf, cmd_override: CmdOverride, config_path: Option<String>) -> Self {
        Self { state: Mutex::new(ManagerState { global_net, cmd_override, config_path, entries: BTreeMap::new(), last_reconcile_errors: Vec::new() }), reload_lock: Mutex::new(()), active_count: AtomicUsize::new(0) }
    }
    pub async fn len(&self) -> usize { self.active_count.load(Ordering::Acquire) }
    pub async fn is_empty(&self) -> bool { self.active_count.load(Ordering::Acquire) == 0 }
    pub async fn last_reconcile_errors(&self) -> Vec<String> { self.state.lock().await.last_reconcile_errors.clone() }
    pub async fn list_endpoints(&self) -> Vec<EndpointSnapshot> {
        self.state.lock().await.entries.values().map(ManagedEndpoint::snapshot).collect()
    }

    fn derive_candidate_id(explicit_id: Option<&str>, conf: &EndpointConf) -> Result<String, String> {
        if let Some(id) = explicit_id.or(conf.id.as_deref()).map(str::trim).filter(|s| !s.is_empty()) { return Ok(id.to_string()); }
        let laddr = conf.try_build_local()?;
        let (no_tcp, use_udp) = (conf.network.no_tcp.unwrap_or(false), conf.network.use_udp.unwrap_or(false));
        Ok(format!("{laddr}|tcp={}|udp={use_udp}", !no_tcp))
    }

    fn normalize_endpoint(explicit_id: Option<String>, mut conf: EndpointConf, global_net: &NetConf, cmd_override: &CmdOverride) -> Result<(String, EndpointConf, EndpointInfo), String> {
        conf.network.take_field(global_net);
        conf.network.rst_field(&cmd_override.network);
        let id = Self::derive_candidate_id(explicit_id.as_deref(), &conf)?;
        let info = conf.try_build()?;
        conf.id = Some(id.clone());
        Ok((id, conf, info))
    }

    fn transport_cert_gen(info: &EndpointInfo) -> Option<u64> {
        #[cfg(feature = "transport")]
        { info.endpoint.conn_opts.transport.as_ref().and_then(|(ac, _)| ac.cert_generation()) }
        #[cfg(not(feature = "transport"))]
        { let _ = info; None }
    }

    fn spawn_endpoint(id: String, effective_conf: EndpointConf, info: EndpointInfo) -> Result<ManagedEndpoint, String> {
        let transport_cert_gen = Self::transport_cert_gen(&info);
        let EndpointInfo { no_tcp, use_udp, endpoint } = info;
        let bind_key = BindKey { laddr: endpoint.laddr, bind_opts: endpoint.bind_opts.clone(), no_tcp, use_udp };
        let tcp_lis = (!no_tcp).then(|| bind_tcp(&endpoint.laddr, endpoint.bind_opts.clone()).map_err(|e| format!("[tcp] failed to bind {}: {e}", endpoint.laddr))).transpose()?;
        let udp_sock = use_udp.then(|| bind_udp(&endpoint.laddr, endpoint.bind_opts.clone()).map_err(|e| format!("[udp] failed to bind {}: {e}", endpoint.laddr))).transpose()?;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (mut handles, mut tcp_target_tx, mut udp_target_tx) = (Vec::with_capacity(2), None, None);

        if let Some(lis) = tcp_lis {
            let (tx, rx) = watch::channel(Arc::new(TcpEndpointTarget { raddr: endpoint.raddr.clone(), conn_opts: endpoint.conn_opts.clone(), extra_raddrs: endpoint.extra_raddrs.clone() }));
            let sd = shutdown_rx.clone();
            handles.push(tokio::spawn(async move { if let Err(e) = run_tcp_managed(lis, rx, sd).await { log::error!("[tcp] managed endpoint exited: {e}"); } }));
            tcp_target_tx = Some(tx);
        }
        if let Some(sock) = udp_sock {
            let (tx, rx) = watch::channel(Arc::new(UdpEndpointTarget { raddr: endpoint.raddr, conn_opts: endpoint.conn_opts, extra_raddrs: endpoint.extra_raddrs }));
            let sd = shutdown_rx.clone();
            handles.push(tokio::spawn(async move { if let Err(e) = run_udp_managed(sock, rx, sd).await { log::error!("[udp] managed endpoint exited: {e}"); } }));
            udp_target_tx = Some(tx);
        }
        Ok(ManagedEndpoint { id, effective_conf, bind_key, transport_cert_gen, tcp_target_tx, udp_target_tx, shutdown_tx, handles })
    }

    pub async fn upsert_endpoint(&self, explicit_id: Option<String>, conf: EndpointConf) -> Result<UpsertResult, String> {
        let mut state = self.state.lock().await;
        let (id, effective_conf, info) = Self::normalize_endpoint(explicit_id, conf, &state.global_net, &state.cmd_override)?;
        let res = Self::upsert_normalized_locked(&mut state, id, effective_conf, info).await;
        self.active_count.store(state.entries.len(), Ordering::Release);
        res
    }

    async fn upsert_normalized_locked(state: &mut ManagerState, id: String, effective_conf: EndpointConf, info: EndpointInfo) -> Result<UpsertResult, String> {
        let new_bind_key = BindKey { laddr: info.endpoint.laddr, bind_opts: info.endpoint.bind_opts.clone(), no_tcp: info.no_tcp, use_udp: info.use_udp };
        let new_cert_gen = Self::transport_cert_gen(&info);
        if let Some(existing) = state.entries.get_mut(&id) {
            let dead = existing.handles.iter().any(JoinHandle::is_finished);
            if !dead && existing.effective_conf == effective_conf && existing.transport_cert_gen == new_cert_gen {
                return Ok(UpsertResult { action: UpsertAction::Unchanged, endpoint: existing.snapshot() });
            }
            if !dead && existing.bind_key == new_bind_key {
                if let Some(tx) = &existing.tcp_target_tx {
                    let _ = tx.send(Arc::new(TcpEndpointTarget { raddr: info.endpoint.raddr.clone(), conn_opts: info.endpoint.conn_opts.clone(), extra_raddrs: info.endpoint.extra_raddrs.clone() }));
                }
                if let Some(tx) = &existing.udp_target_tx {
                    let _ = tx.send(Arc::new(UdpEndpointTarget { raddr: info.endpoint.raddr, conn_opts: info.endpoint.conn_opts, extra_raddrs: info.endpoint.extra_raddrs }));
                }
                existing.effective_conf = effective_conf;
                existing.transport_cert_gen = new_cert_gen;
                return Ok(UpsertResult { action: UpsertAction::Updated, endpoint: existing.snapshot() });
            }
            if existing.bind_key.laddr.port() != new_bind_key.laddr.port() {
                let managed = Self::spawn_endpoint(id.clone(), effective_conf, info)?;
                let snapshot = managed.snapshot();
                if let Some(old) = state.entries.insert(id, managed) { old.stop().await; }
                return Ok(UpsertResult { action: UpsertAction::Rebound, endpoint: snapshot });
            }
            let old_conf = if let Some(old) = state.entries.remove(&id) { let c = old.effective_conf.clone(); old.stop().await; Some(c) } else { None };
            let managed = match Self::spawn_endpoint(id.clone(), effective_conf, info) {
                Ok(m) => m,
                Err(err) => {
                    if let Some(prev) = old_conf {
                        if let Ok((pid, restored)) = Self::normalize_endpoint(Some(id.clone()), prev, &state.global_net, &state.cmd_override)
                            .and_then(|(pid, peff, pinfo)| Self::spawn_endpoint(pid.clone(), peff, pinfo).map(|m| (pid, m))) {
                            state.entries.insert(pid, restored);
                        }
                    }
                    return Err(err);
                }
            };
            let snapshot = managed.snapshot();
            state.entries.insert(id, managed);
            return Ok(UpsertResult { action: UpsertAction::Rebound, endpoint: snapshot });
        }
        let managed = Self::spawn_endpoint(id.clone(), effective_conf, info)?;
        let snapshot = managed.snapshot();
        state.entries.insert(id, managed);
        Ok(UpsertResult { action: UpsertAction::Added, endpoint: snapshot })
    }

    pub async fn remove_endpoint(&self, id: &str) -> bool {
        let removed = {
            let mut state = self.state.lock().await;
            let removed = state.entries.remove(id);
            self.active_count.store(state.entries.len(), Ordering::Release);
            removed
        };
        if let Some(entry) = removed { entry.stop().await; true } else { false }
    }

    pub async fn reconcile_full_conf(&self, mut full: FullConf) -> ReconcileSummary {
        let mut state = self.state.lock().await;
        full.apply_global_opts();
        let (next_global_net, total, mut summary) = (full.network, full.endpoints.len(), ReconcileSummary::default());
        let (mut desired, mut desired_ids, mut dup_ids, mut failed_addrs, mut unresolvable) = (Vec::with_capacity(total), HashSet::with_capacity(total), HashSet::new(), HashSet::new(), false);
        for mut ep in full.endpoints {
            ep.network.take_field(&next_global_net);
            ep.network.rst_field(&state.cmd_override.network);
            let id = match Self::derive_candidate_id(None, &ep) {
                Ok(id) if desired_ids.insert(id.clone()) => id,
                Ok(id) => { dup_ids.insert(id.clone()); summary.errors.push(format!("duplicate endpoint id: {id}")); continue; }
                Err(e) => { unresolvable = true; summary.errors.push(e); continue; }
            };
            ep.id = Some(id.clone());
            match ep.try_build() {
                Ok(info) => desired.push((id, ep, info)),
                Err(e) => { if let Ok(laddr) = ep.try_build_local() { failed_addrs.insert(laddr); } summary.errors.push(format!("{id}: {e}")); }
            }
        }
        if !dup_ids.is_empty() { desired.retain(|(id, _, _)| !dup_ids.contains(id)); }
        let all_failed = total > 0 && desired.is_empty() && !summary.errors.is_empty();
        if !unresolvable && !all_failed {
            state.global_net = next_global_net;
            let stale: Vec<String> = state.entries.iter().filter(|(k, e)| !desired_ids.contains(*k) && !failed_addrs.contains(&e.bind_key.laddr)).map(|(k, _)| k.clone()).collect();
            let to_stop: Vec<_> = stale.into_iter().filter_map(|id| state.entries.remove(&id)).collect();
            summary.removed += to_stop.len();
            self.active_count.store(state.entries.len(), Ordering::Release);
            if !to_stop.is_empty() { futures::future::join_all(to_stop.into_iter().map(ManagedEndpoint::stop)).await; }
        }
        for (id, conf, info) in desired {
            match Self::upsert_normalized_locked(&mut state, id.clone(), conf, info).await {
                Ok(r) => match r.action {
                    UpsertAction::Added => summary.added += 1,
                    UpsertAction::Updated => summary.updated += 1,
                    UpsertAction::Rebound => summary.rebound += 1,
                    UpsertAction::Unchanged => summary.unchanged += 1,
                },
                Err(e) => summary.errors.push(format!("{id}: {e}")),
            }
        }
        state.last_reconcile_errors = summary.errors.clone();
        self.active_count.store(state.entries.len(), Ordering::Release);
        summary
    }

    pub async fn reload_from_disk(&self) -> Result<ReconcileSummary, String> {
        let _guard = self.reload_lock.lock().await;
        let path = self.state.lock().await.config_path.clone().ok_or_else(|| "no config file configured for reload".to_string())?;
        let full = tokio::task::spawn_blocking(move || FullConf::try_from_conf_file(&path)).await.map_err(|e| format!("reload task failed: {e}"))??;
        Ok(self.reconcile_full_conf(full).await)
    }

    pub async fn shutdown_all(&self) {
        let entries: Vec<_> = {
            let mut state = self.state.lock().await;
            self.active_count.store(0, Ordering::Release);
            std::mem::take(&mut state.entries).into_values().collect()
        };
        if !entries.is_empty() { futures::future::join_all(entries.into_iter().map(ManagedEndpoint::stop)).await; }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    async fn tag_server(tag: &'static [u8]) -> SocketAddr {
        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap(); let addr = lis.local_addr().unwrap();
        tokio::spawn(async move { while let Ok((mut s, _)) = lis.accept().await { tokio::spawn(async move { if s.read(&mut [0u8; 32]).await.unwrap_or(0) > 0 { let _ = s.write_all(tag).await; } }); } });
        addr
    }
    async fn probe(addr: &str) -> Vec<u8> {
        let mut c = TcpStream::connect(addr).await.unwrap(); c.write_all(b"hi").await.unwrap();
        let mut b = [0u8; 32]; let n = c.read(&mut b).await.unwrap(); b[..n].to_vec()
    }
    fn ep(listen: &str, remote: &str) -> EndpointConf {
        EndpointConf { id: None, listen: listen.into(), remote: remote.into(), extra_remotes: vec![], balance: None, failover: None, through: None, interface: None, listen_interface: None, listen_transport: None, remote_transport: None, network: NetConf::default() }
    }

    #[tokio::test]
    async fn dynamic_lifecycle_hot_update_rebind_and_fail_safe_reconcile() {
        let ((ba, bb), p) = ((tag_server(b"A").await, tag_server(b"B").await), std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port());
        let addr = format!("127.0.0.1:{p}");
        let mgr = EndpointManager::new(NetConf::default(), CmdOverride::default(), None);
        assert_eq!(mgr.upsert_endpoint(Some("e1".into()), ep(&addr, &ba.to_string())).await.unwrap().action, UpsertAction::Added);
        assert_eq!(probe(&addr).await, b"A");
        assert_eq!(mgr.upsert_endpoint(Some("e1".into()), ep(&addr, &bb.to_string())).await.unwrap().action, UpsertAction::Updated);
        assert_eq!(probe(&addr).await, b"B");
        assert_eq!(mgr.upsert_endpoint(Some("e1".into()), ep(&addr, &bb.to_string())).await.unwrap().action, UpsertAction::Unchanged);
        let blocker = TcpListener::bind("127.0.0.1:0").await.unwrap();
        assert!(mgr.upsert_endpoint(Some("e1".into()), ep(&blocker.local_addr().unwrap().to_string(), &bb.to_string())).await.is_err());
        assert_eq!(probe(&addr).await, b"B"); drop(blocker);
        assert!(!mgr.reconcile_full_conf(FullConf { endpoints: vec![ep("bad-listen", &ba.to_string())], ..Default::default() }).await.errors.is_empty());
        assert_eq!(mgr.len().await, 1);
        assert!(mgr.remove_endpoint("e1").await && TcpListener::bind(&addr).await.is_ok());
    }
}
