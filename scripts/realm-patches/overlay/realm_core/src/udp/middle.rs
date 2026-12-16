use std::collections::HashMap;
use std::io::{Error, ErrorKind, Result};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

use super::sockmap::monotonic_now_ns;
use super::{SockMap, UdpAssoc, UdpEndpointTarget};
use super::{batched, socket};

use crate::dns::resolve_addr;
use crate::endpoint::RemoteAddr;

use batched::{Packet, SockAddrStore};
pub(super) use registry::Registry;

/// Per-association `send_back` batch size (16 packets on Linux `batched-udp`).
/// Buffers are borrowed lazily from [`SEND_BACK_BUF_POOL`] only while draining ready packets,
/// so idle UDP associations hold 0 bytes of packet buffers instead of ~150 KiB each.
#[cfg_attr(not(all(target_os = "linux", feature = "batched-udp")), allow(dead_code))]
pub(crate) const SEND_BACK_BATCH_PACKETS: usize = 16;

#[cfg(all(target_os = "linux", feature = "batched-udp"))]
const SEND_BACK_POOL_PKTS: usize = SEND_BACK_BATCH_PACKETS;
#[cfg(not(all(target_os = "linux", feature = "batched-udp")))]
const SEND_BACK_POOL_PKTS: usize = 1;

const MAX_POOLED_SEND_BACK_BUFS: usize = 64;
const SEND_BACK_POOL_SHARDS: usize = 16;

#[repr(align(64))]
struct SendBackShard {
    bufs: Mutex<Vec<Box<[Packet]>>>,
}

impl SendBackShard {
    const fn new() -> Self {
        Self {
            bufs: Mutex::new(Vec::new()),
        }
    }
}

struct SendBackBufPool {
    shards: [SendBackShard; SEND_BACK_POOL_SHARDS],
    shard_mask: usize,
    per_shard_cap: usize,
    pkts_per_buf: usize,
    cursor: AtomicUsize,
}

impl SendBackBufPool {
    const fn new(max_cached: usize, pkts_per_buf: usize) -> Self {
        let (shard_mask, per_shard_cap) = if max_cached >= SEND_BACK_POOL_SHARDS {
            (SEND_BACK_POOL_SHARDS - 1, max_cached / SEND_BACK_POOL_SHARDS)
        } else {
            (0, max_cached)
        };
        Self {
            shards: [
                SendBackShard::new(),
                SendBackShard::new(),
                SendBackShard::new(),
                SendBackShard::new(),
                SendBackShard::new(),
                SendBackShard::new(),
                SendBackShard::new(),
                SendBackShard::new(),
                SendBackShard::new(),
                SendBackShard::new(),
                SendBackShard::new(),
                SendBackShard::new(),
                SendBackShard::new(),
                SendBackShard::new(),
                SendBackShard::new(),
                SendBackShard::new(),
            ],
            shard_mask,
            per_shard_cap,
            pkts_per_buf,
            cursor: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn next_shard(&self) -> usize {
        self.cursor.fetch_add(1, Ordering::Relaxed) & self.shard_mask
    }

    #[inline]
    fn acquire_shard(&self, shard: usize) -> SendBackBufGuard<'_> {
        let idx = shard & self.shard_mask;
        let buf = {
            let mut guard = self.shards[idx].bufs.lock().unwrap_or_else(|e| e.into_inner());
            guard.pop()
        }
        .unwrap_or_else(|| vec![Packet::new(); self.pkts_per_buf].into_boxed_slice());
        SendBackBufGuard {
            pool: self,
            shard: idx,
            buf: Some(buf),
        }
    }

    #[cfg(test)]
    fn acquire(&self) -> SendBackBufGuard<'_> {
        self.acquire_shard(self.next_shard())
    }

    #[inline]
    fn release(&self, shard: usize, buf: Box<[Packet]>) {
        let idx = shard & self.shard_mask;
        let mut guard = self.shards[idx].bufs.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() < self.per_shard_cap {
            guard.push(buf);
            return;
        }
        drop(guard);
        drop(buf);
    }

    #[cfg(test)]
    fn cached_len(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.bufs.lock().unwrap_or_else(|e| e.into_inner()).len())
            .sum()
    }
}

struct SendBackBufGuard<'a> {
    pool: &'a SendBackBufPool,
    shard: usize,
    buf: Option<Box<[Packet]>>,
}

impl SendBackBufGuard<'_> {
    #[inline]
    fn as_slice(&self) -> &[Packet] {
        self.buf.as_deref().unwrap_or(&[])
    }

    #[inline]
    fn as_mut(&mut self) -> &mut [Packet] {
        self.buf.as_deref_mut().unwrap_or(&mut [])
    }
}

impl Drop for SendBackBufGuard<'_> {
    fn drop(&mut self) {
        if let Some(buf) = self.buf.take() {
            self.pool.release(self.shard, buf);
        }
    }
}

static SEND_BACK_BUF_POOL: SendBackBufPool =
    SendBackBufPool::new(MAX_POOLED_SEND_BACK_BUFS, SEND_BACK_POOL_PKTS);

/// Bounded concurrency for background cold DNS setups so a domain flood cannot spawn unbounded tasks.
const MAX_INFLIGHT_UDP_RESOLVES: usize = 64;

/// Default bound (seconds) on cold UDP DNS lookups when `connect_timeout == 0` so stalled
/// upstream resolvers cannot permanently exhaust `MAX_INFLIGHT_UDP_RESOLVES` permits.
const DEFAULT_UDP_DNS_TIMEOUT_SECS: usize = 10;

#[inline]
fn udp_dns_timeout_secs(target: &UdpEndpointTarget) -> usize {
    if target.conn_opts.connect_timeout > 0 {
        target.conn_opts.connect_timeout
    } else {
        DEFAULT_UDP_DNS_TIMEOUT_SECS
    }
}

/// Maximum buffered packets per client while its initial cold DNS lookup is in flight.
const MAX_PENDING_PACKETS_PER_CLIENT: usize = 16;

/// Tracks in-flight cold DNS resolutions with an atomic count so the direct-IP fast path
/// skips mutex acquisition completely when no domain lookups are in flight.
struct PendingResolves {
    inflight: AtomicUsize,
    map: Mutex<HashMap<SocketAddr, Vec<Box<[u8]>>>>,
}

impl PendingResolves {
    fn new() -> Self {
        Self {
            inflight: AtomicUsize::new(0),
            map: Mutex::new(HashMap::new()),
        }
    }

    #[inline]
    fn has_inflight(&self) -> bool {
        self.inflight.load(Ordering::Acquire) > 0
    }

    fn remove(&self, laddr: &SocketAddr) -> Option<Vec<Box<[u8]>>> {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        let removed = map.remove(laddr);
        if removed.is_some() {
            self.inflight.store(map.len(), Ordering::Release);
        }
        removed
    }

    fn clear(&self) {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        map.clear();
        self.inflight.store(0, Ordering::Release);
    }
}

type PendingResolveMap = Arc<PendingResolves>;

mod registry {
    use super::*;
    type Range = std::ops::Range<u16>;

    pub struct Registry {
        pkts: Box<[Packet]>,
        groups: Vec<Range>,
        cursor: u16,
    }

    impl Registry {
        pub fn new(npkts: usize) -> Self {
            debug_assert!(npkts <= batched::MAX_PACKETS);
            Self {
                pkts: vec![Packet::new(); npkts].into_boxed_slice(),
                groups: Vec::with_capacity(npkts),
                cursor: 0u16,
            }
        }

        pub async fn batched_recv_on(&mut self, sock: &UdpSocket) -> Result<()> {
            let n = batched::recv_some(sock, &mut self.pkts).await?;
            self.cursor = n as u16;
            Ok(())
        }

        pub fn group_by_addr(&mut self) {
            let n = self.cursor as usize;
            self.groups.clear();
            if n > 0 {
                group_by_inner(&mut self.pkts[..n], &mut self.groups, |a, b| a.addr == b.addr);
            }
        }

        pub fn group_iter(&self) -> GroupIter<'_> {
            GroupIter {
                pkts: &self.pkts,
                ranges: self.groups.iter(),
            }
        }

        #[allow(dead_code)]
        pub fn iter(&self) -> std::slice::Iter<'_, Packet> {
            self.pkts[..self.cursor as usize].iter()
        }

        pub const fn count(&self) -> usize {
            self.cursor as usize
        }
    }

    use std::iter::Iterator;
    use std::slice::Iter;
    pub struct GroupIter<'a> {
        pkts: &'a [Packet],
        ranges: Iter<'a, Range>,
    }

    impl<'a> Iterator for GroupIter<'a> {
        type Item = &'a [Packet];

        fn next(&mut self) -> Option<Self::Item> {
            self.ranges
                .next()
                .map(|Range { start, end }| &self.pkts[*start as usize..*end as usize])
        }
    }

    fn group_by_inner<T, F>(data: &mut [T], groups: &mut Vec<Range>, eq: F)
    where
        F: Fn(&T, &T) -> bool,
    {
        let maxn = data.len();
        let (mut beg, mut end) = (0, 1);
        while end < maxn {
            if eq(&data[end], &data[beg]) {
                end += 1;
                continue;
            }
            let mut probe = end + 1;
            while probe < maxn {
                if eq(&data[probe], &data[beg]) {
                    data.swap(probe, end);
                    end += 1;
                }
                probe += 1;
            }
            groups.push(beg as _..end as _);
            (beg, end) = (end, end + 1);
        }
        groups.push(beg as _..end as _);
    }
}

#[inline]
fn remote_by_index<'a>(raddr: &'a RemoteAddr, extra_raddrs: &'a [RemoteAddr], idx: usize) -> &'a RemoteAddr {
    if idx == 0 {
        raddr
    } else {
        extra_raddrs.get(idx - 1).unwrap_or(raddr)
    }
}

#[inline]
fn target_contains_remote(target: &UdpEndpointTarget, key: &RemoteAddr) -> bool {
    &target.raddr == key || target.extra_raddrs.iter().any(|r| r == key)
}

pub(crate) fn is_failover_udp_error(e: &Error) -> bool {
    if matches!(
        e.kind(),
        ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset | ErrorKind::AddrNotAvailable
    ) {
        return true;
    }
    #[cfg(target_os = "linux")]
    if let Some(code) = e.raw_os_error() {
        return matches!(
            code,
            libc::ECONNREFUSED
                | libc::EHOSTUNREACH
                | libc::ENETUNREACH
                | libc::ECONNRESET
                | libc::ENETDOWN
                | libc::EHOSTDOWN
        );
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    if let Some(code) = e.raw_os_error() {
        // ENETDOWN(50), ENETUNREACH(51), ECONNRESET(54), ECONNREFUSED(61), EHOSTDOWN(64), EHOSTUNREACH(65)
        return matches!(code, 50 | 51 | 54 | 61 | 64 | 65);
    }
    false
}

/// Lazy per-attempt candidate selector shared by direct-IP fast-path and async DNS path.
///
/// Mirrors `tcp/middle.rs`: invokes `balancer.next()` lazily ONCE per attempt, only calling
/// `balancer.next()` again AFTER the previous candidate fails and `balancer.on_failure(token)`
/// has been recorded. This preserves `RoundRobin` weight rotation, `Ha` priority failover, and
/// `IpHash` consistent-ring fallback order.
#[derive(Clone, Copy)]
struct CandidateCursor {
    #[cfg(feature = "balance")]
    tried: [u64; 4],
    attempt: usize,
}

impl CandidateCursor {
    #[inline]
    const fn new() -> Self {
        Self {
            #[cfg(feature = "balance")]
            tried: [0u64; 4],
            attempt: 0,
        }
    }

    #[cfg(feature = "balance")]
    fn next_candidate<'a>(
        &mut self,
        laddr: SocketAddr,
        target: &'a UdpEndpointTarget,
    ) -> Option<(realm_lb::Token, &'a RemoteAddr)> {
        use realm_lb::{BalanceCtx, Token};

        let balancer = &target.conn_opts.balancer;
        let total_candidates = (1 + target.extra_raddrs.len()).min(u8::MAX as usize);
        let max_attempts = if balancer.has_failover() && total_candidates > 1 {
            total_candidates
        } else {
            1
        };
        if self.attempt >= max_attempts {
            return None;
        }

        let client_ip = laddr.ip().to_canonical();
        let mut token = if total_candidates > 1 {
            balancer.next(BalanceCtx { src_ip: &client_ip }).unwrap_or(Token(0))
        } else {
            Token(0)
        };
        if (token.0 as usize) >= total_candidates {
            token = Token(0);
        }

        if self.attempt > 0
            && (self.tried[(token.0 as usize) >> 6] & (1u64 << ((token.0 as usize) & 63))) != 0
        {
            let mut alt = None;
            for idx in 0..total_candidates {
                if (self.tried[idx >> 6] & (1u64 << (idx & 63))) == 0 {
                    alt = Some(Token(idx as u8));
                    break;
                }
            }
            token = alt?;
        }

        self.tried[(token.0 as usize) >> 6] |= 1u64 << ((token.0 as usize) & 63);
        self.attempt += 1;
        let candidate = remote_by_index(&target.raddr, &target.extra_raddrs, token.0 as usize);
        Some((token, candidate))
    }

    #[cfg(not(feature = "balance"))]
    fn next_candidate<'a>(
        &mut self,
        _laddr: SocketAddr,
        target: &'a UdpEndpointTarget,
    ) -> Option<&'a RemoteAddr> {
        if self.attempt > 0 {
            return None;
        }
        self.attempt = 1;
        Some(&target.raddr)
    }
}

fn build_assoc(
    rsock: UdpSocket,
    resolved: SocketAddr,
    remote_key: RemoteAddr,
    target: &UdpEndpointTarget,
    #[cfg(feature = "balance")] token: realm_lb::Token,
) -> (Arc<UdpAssoc>, watch::Receiver<bool>, SocketAddr) {
    let rsock = Arc::new(rsock);
    let (cancel_tx, cancel_rx) = watch::channel(false);
    #[cfg(feature = "balance")]
    let assoc = Arc::new(UdpAssoc::new(
        rsock,
        resolved.into(),
        remote_key,
        cancel_tx,
        token,
        target.conn_opts.balancer.clone(),
    ));
    #[cfg(not(feature = "balance"))]
    let assoc = {
        let _ = target;
        Arc::new(UdpAssoc::new(rsock, resolved.into(), remote_key, cancel_tx))
    };
    (assoc, cancel_rx, resolved)
}

#[cfg(feature = "balance")]
type PendingCandidate = (realm_lb::Token, RemoteAddr);
#[cfg(not(feature = "balance"))]
type PendingCandidate = RemoteAddr;

enum DirectTryOutcome {
    Ready(Arc<UdpAssoc>, watch::Receiver<bool>, SocketAddr),
    NeedsAsyncDns {
        first: PendingCandidate,
        cursor: CandidateCursor,
    },
    Failed(Error),
}

/// Synchronously associate direct-IP (`RemoteAddr::SocketAddr`) candidates lazily with zero async DNS
/// overhead. Calls `balancer.next()` once per attempt; if the picked candidate requires DNS resolution,
/// hands off that exact candidate plus the remaining cursor state to the async path.
fn try_create_direct_ip_association(
    laddr: SocketAddr,
    target: &UdpEndpointTarget,
) -> DirectTryOutcome {
    let mut cursor = CandidateCursor::new();
    let mut last_err = None;

    #[cfg(feature = "balance")]
    {
        while let Some((token, candidate)) = cursor.next_candidate(laddr, target) {
            let RemoteAddr::SocketAddr(resolved) = candidate else {
                return DirectTryOutcome::NeedsAsyncDns {
                    first: (token, candidate.clone()),
                    cursor,
                };
            };
            match socket::associate(resolved, &target.conn_opts) {
                Ok(rsock) => {
                    target.conn_opts.balancer.on_success(token);
                    let (assoc, cancel_rx, addr) =
                        build_assoc(rsock, *resolved, candidate.clone(), target, token);
                    return DirectTryOutcome::Ready(assoc, cancel_rx, addr);
                }
                Err(e) => {
                    target.conn_opts.balancer.on_failure(token);
                    log::warn!(
                        "[udp]direct-ip association attempt {} for {} => {} failed: {}",
                        cursor.attempt,
                        laddr,
                        candidate,
                        e
                    );
                    last_err = Some(e);
                }
            }
        }
    }

    #[cfg(not(feature = "balance"))]
    {
        while let Some(candidate) = cursor.next_candidate(laddr, target) {
            let RemoteAddr::SocketAddr(resolved) = candidate else {
                return DirectTryOutcome::NeedsAsyncDns {
                    first: candidate.clone(),
                    cursor,
                };
            };
            match socket::associate(resolved, &target.conn_opts) {
                Ok(rsock) => {
                    let (assoc, cancel_rx, addr) =
                        build_assoc(rsock, *resolved, candidate.clone(), target);
                    return DirectTryOutcome::Ready(assoc, cancel_rx, addr);
                }
                Err(e) => {
                    log::warn!(
                        "[udp]direct-ip association attempt {} for {} => {} failed: {}",
                        cursor.attempt,
                        laddr,
                        candidate,
                        e
                    );
                    last_err = Some(e);
                }
            }
        }
    }

    DirectTryOutcome::Failed(last_err.unwrap_or_else(|| Error::other("all udp backends failed")))
}

async fn resolve_and_associate_single(
    candidate: &RemoteAddr,
    target: &UdpEndpointTarget,
) -> Result<(SocketAddr, UdpSocket)> {
    if let RemoteAddr::SocketAddr(resolved) = candidate {
        let sock = socket::associate(resolved, &target.conn_opts)?;
        return Ok((*resolved, sock));
    }

    let mut last_err = None;
    let dns_timeout = udp_dns_timeout_secs(target);
    let addrs = crate::time::timeoutfut(resolve_addr(candidate), dns_timeout)
        .await
        .map_err(|_| Error::new(ErrorKind::TimedOut, "udp dns resolve timeout"))??;
    for resolved in addrs.iter() {
        log::debug!("[udp]{} resolved as {}", candidate, resolved);
        match socket::associate(&resolved, &target.conn_opts) {
            Ok(sock) => return Ok((resolved, sock)),
            Err(e) => {
                log::warn!("[udp]associate {} ({}) failed: {}, try next ip", candidate, resolved, e);
                last_err = Some(e);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| Error::new(ErrorKind::NotFound, "could not resolve or associate udp remote")))
}

async fn create_udp_association_async(
    laddr: SocketAddr,
    target: &UdpEndpointTarget,
    first: PendingCandidate,
    mut cursor: CandidateCursor,
) -> Result<(Arc<UdpAssoc>, watch::Receiver<bool>, SocketAddr)> {
    let mut last_err = None;

    #[cfg(feature = "balance")]
    {
        let mut current = Some(first);
        while let Some((token, candidate)) = current.take() {
            match resolve_and_associate_single(&candidate, target).await {
                Ok((resolved, rsock)) => {
                    target.conn_opts.balancer.on_success(token);
                    return Ok(build_assoc(rsock, resolved, candidate, target, token));
                }
                Err(e) => {
                    target.conn_opts.balancer.on_failure(token);
                    log::warn!(
                        "[udp]async association attempt {} for {} => {} failed: {}",
                        cursor.attempt,
                        laddr,
                        candidate,
                        e
                    );
                    last_err = Some(e);
                    current = cursor
                        .next_candidate(laddr, target)
                        .map(|(next_tok, next_cand)| (next_tok, next_cand.clone()));
                }
            }
        }
    }

    #[cfg(not(feature = "balance"))]
    {
        let mut current = Some(first);
        while let Some(candidate) = current.take() {
            match resolve_and_associate_single(&candidate, target).await {
                Ok((resolved, rsock)) => {
                    return Ok(build_assoc(rsock, resolved, candidate, target));
                }
                Err(e) => {
                    log::warn!(
                        "[udp]async association attempt {} for {} => {} failed: {}",
                        cursor.attempt,
                        laddr,
                        candidate,
                        e
                    );
                    last_err = Some(e);
                    current = cursor.next_candidate(laddr, target).cloned();
                }
            }
        }
    }

    Err(last_err.unwrap_or_else(|| Error::other("all udp backends failed")))
}

#[allow(clippy::too_many_arguments)]
async fn resolve_and_run_send_back(
    permit: tokio::sync::OwnedSemaphorePermit,
    lis: Arc<UdpSocket>,
    laddr: SocketAddr,
    target: Arc<UdpEndpointTarget>,
    target_rx: watch::Receiver<Arc<UdpEndpointTarget>>,
    first: PendingCandidate,
    cursor: CandidateCursor,
    sockmap: Arc<SockMap>,
    pending_resolves: PendingResolveMap,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    if *shutdown_rx.borrow() {
        pending_resolves.remove(&laddr);
        drop(permit);
        return;
    }

    let created = tokio::select! {
        biased;
        res = shutdown_rx.changed() => {
            if res.is_err() || *shutdown_rx.borrow() {
                pending_resolves.remove(&laddr);
                return;
            }
            None
        }
        res = create_udp_association_async(laddr, &target, first, cursor) => Some(res),
    };

    // Release DNS concurrency permit before entering long-lived `send_back`.
    drop(permit);

    let (assoc, cancel_rx, resolved) = match created {
        Some(Ok(v)) => v,
        Some(Err(e)) => {
            pending_resolves.remove(&laddr);
            log::warn!("[udp]background association failed for {}: {}", laddr, e);
            return;
        }
        None => {
            pending_resolves.remove(&laddr);
            return;
        }
    };

    let (queued, timeout_secs) = {
        let mut pending = pending_resolves.map.lock().unwrap_or_else(|e| e.into_inner());
        let queued = pending.remove(&laddr).unwrap_or_default();
        pending_resolves.inflight.store(pending.len(), Ordering::Release);
        if *shutdown_rx.borrow() {
            return;
        }
        let latest = target_rx.borrow();
        if !target_contains_remote(&latest, &assoc.remote_key) {
            log::debug!("[udp]discarding stale async association for {} => {}", laddr, assoc.remote_key);
            return;
        }
        let timeout_secs = latest.conn_opts.associate_timeout;
        if !sockmap.insert(laddr, assoc.clone()) {
            return;
        }
        (queued, timeout_secs)
    };

    log::info!(
        "[udp]new association {} => {} as {} (async dns, queued={})",
        laddr,
        assoc.remote_key,
        resolved,
        queued.len()
    );

    for dgram in queued {
        if let Err(e) = assoc.sock.send_to(&dgram, resolved).await {
            #[cfg(feature = "balance")]
            if assoc.balancer.has_failover() && is_failover_udp_error(&e) {
                assoc.balancer.on_failure(assoc.token);
                sockmap.remove_if_same(&laddr, &assoc.sock);
                log::warn!(
                    "[udp]evicted failed association {} => {} on queued send error: {}",
                    laddr,
                    assoc.remote_key,
                    e
                );
                return;
            }
            log::debug!(
                "[udp]failed to send queued datagram for {} => {}: {}",
                laddr,
                assoc.remote_key,
                e
            );
            break;
        }
        assoc.touch();
    }

    send_back(lis, laddr, assoc, resolved, timeout_secs, sockmap, shutdown_rx, cancel_rx).await;
}

pub async fn associate_and_relay_managed(
    lis: Arc<UdpSocket>,
    mut target_rx: watch::Receiver<Arc<UdpEndpointTarget>>,
    mut shutdown_rx: watch::Receiver<bool>,
    sockmap: Arc<SockMap>,
    send_back_tasks: &mut JoinSet<()>,
    registry: &mut Registry,
) -> Result<()> {
    let mut target = target_rx.borrow_and_update().clone();
    let resolve_sem = Arc::new(Semaphore::new(MAX_INFLIGHT_UDP_RESOLVES));
    let pending_resolves: PendingResolveMap = Arc::new(PendingResolves::new());

    loop {
        while send_back_tasks.try_join_next().is_some() {}

        if *shutdown_rx.borrow() {
            pending_resolves.clear();
            sockmap.clear();
            return Ok(());
        }

        let recv_res = tokio::select! {
            biased;
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    pending_resolves.clear();
                    sockmap.clear();
                    return Ok(());
                }
                continue;
            }
            res = target_rx.changed() => {
                if res.is_err() {
                    pending_resolves.clear();
                    sockmap.clear();
                    return Ok(());
                }
                target = target_rx.borrow_and_update().clone();
                let mut valid = Vec::with_capacity(1 + target.extra_raddrs.len());
                valid.push(target.raddr.clone());
                valid.extend(target.extra_raddrs.iter().cloned());
                sockmap.retain_remotes(&valid);
                while send_back_tasks.try_join_next().is_some() {}
                continue;
            }
            res = registry.batched_recv_on(&lis) => res,
        };
        recv_res?;
        log::debug!("[udp]entry batched recvfrom[{}]", registry.count());

        registry.group_by_addr();

        for pkts in registry.group_iter() {
            let laddr: SocketAddr = pkts[0].addr.clone().into();
            let assoc = match sockmap.find(&laddr) {
                Some(existing) => existing,
                None => {
                    // If this client already has a cold DNS resolve in flight, enqueue without
                    // calling `balancer.next()` again (zero mutex overhead on direct-IP fast path).
                    let raced_before_select = if pending_resolves.has_inflight() {
                        let mut found = None;
                        let mut already_pending = false;
                        {
                            let mut pending = pending_resolves.map.lock().unwrap_or_else(|e| e.into_inner());
                            if let Some(queue) = pending.get_mut(&laddr) {
                                for pkt in pkts {
                                    if queue.len() >= MAX_PENDING_PACKETS_PER_CLIENT {
                                        break;
                                    }
                                    queue.push(pkt.buf[..pkt.cursor as usize].to_vec().into_boxed_slice());
                                }
                                already_pending = true;
                            } else if let Some(existing) = sockmap.find(&laddr) {
                                found = Some(existing);
                            }
                        }
                        if already_pending {
                            continue;
                        }
                        found
                    } else {
                        None
                    };

                    if let Some(existing) = raced_before_select {
                        existing
                    } else {
                        match try_create_direct_ip_association(laddr, &target) {
                            DirectTryOutcome::Ready(assoc, cancel_rx, resolved) => {
                                if !sockmap.insert(laddr, assoc.clone()) {
                                    continue;
                                }

                                let lis_clone = lis.clone();
                                let sockmap_clone = sockmap.clone();
                                let timeout_secs = target.conn_opts.associate_timeout;
                                let sb_shutdown = shutdown_rx.clone();
                                let sb_assoc = assoc.clone();
                                while send_back_tasks.try_join_next().is_some() {}
                                send_back_tasks.spawn(send_back(
                                    lis_clone,
                                    laddr,
                                    sb_assoc,
                                    resolved,
                                    timeout_secs,
                                    sockmap_clone,
                                    sb_shutdown,
                                    cancel_rx,
                                ));
                                log::info!(
                                    "[udp]new association {} => {} as {}",
                                    laddr,
                                    assoc.remote_key,
                                    resolved
                                );
                                assoc
                            }
                            DirectTryOutcome::NeedsAsyncDns { first, cursor } => {
                                // Offload domain DNS lookup to background task so active UDP flows never stall.
                                let mut raced_assoc = None;
                                let mut spawn_permit = None;
                                {
                                    let mut pending = pending_resolves.map.lock().unwrap_or_else(|e| e.into_inner());
                                    if let Some(queue) = pending.get_mut(&laddr) {
                                        for pkt in pkts {
                                            if queue.len() >= MAX_PENDING_PACKETS_PER_CLIENT {
                                                break;
                                            }
                                            queue.push(pkt.buf[..pkt.cursor as usize].to_vec().into_boxed_slice());
                                        }
                                    } else if let Some(existing) = sockmap.find(&laddr) {
                                        raced_assoc = Some(existing);
                                    } else if let Ok(permit) = resolve_sem.clone().try_acquire_owned() {
                                        let mut queue =
                                            Vec::with_capacity(pkts.len().min(MAX_PENDING_PACKETS_PER_CLIENT));
                                        for pkt in pkts.iter().take(MAX_PENDING_PACKETS_PER_CLIENT) {
                                            queue.push(pkt.buf[..pkt.cursor as usize].to_vec().into_boxed_slice());
                                        }
                                        pending.insert(laddr, queue);
                                        pending_resolves.inflight.store(pending.len(), Ordering::Release);
                                        spawn_permit = Some(permit);
                                    } else {
                                        log::warn!(
                                            "[udp]dropping packet for {}: concurrent DNS resolve limit reached",
                                            laddr
                                        );
                                    }
                                }
                                if let Some(permit) = spawn_permit {
                                    while send_back_tasks.try_join_next().is_some() {}
                                    send_back_tasks.spawn(resolve_and_run_send_back(
                                        permit,
                                        lis.clone(),
                                        laddr,
                                        target.clone(),
                                        target_rx.clone(),
                                        first,
                                        cursor,
                                        sockmap.clone(),
                                        pending_resolves.clone(),
                                        shutdown_rx.clone(),
                                    ));
                                }
                                match raced_assoc {
                                    Some(existing) => existing,
                                    None => continue,
                                }
                            }
                            DirectTryOutcome::Failed(e) => {
                                log::warn!("[udp]failed to establish association for {}: {}", laddr, e);
                                continue;
                            }
                        }
                    }
                }
            };

            if let Err(e) = batched::send_all(&assoc.sock, pkts.iter().map(|x| x.ref_with_addr(&assoc.raddr))).await {
                #[cfg(feature = "balance")]
                if assoc.balancer.has_failover() && is_failover_udp_error(&e) {
                    assoc.balancer.on_failure(assoc.token);
                    sockmap.remove_if_same(&laddr, &assoc.sock);
                    log::warn!(
                        "[udp]evicted failed association {} => {} on send error: {}",
                        laddr,
                        assoc.remote_key,
                        e
                    );
                    continue;
                }
                log::debug!("[udp]failed to sendto remote for {} => {}: {}", laddr, assoc.remote_key, e);
                continue;
            }
            assoc.touch();
        }
    }
}

async fn send_back(
    lsock: Arc<UdpSocket>,
    laddr: SocketAddr,
    assoc: Arc<UdpAssoc>,
    resolved_addr: SocketAddr,
    timeout_secs: usize,
    sockmap: Arc<SockMap>,
    mut shutdown_rx: watch::Receiver<bool>,
    mut cancel_rx: watch::Receiver<bool>,
) {
    enum WaitOutcome {
        Shutdown,
        TimedOut,
        Readable(Result<()>),
    }

    let laddr_s: SockAddrStore = laddr.into();
    let pool_shard = SEND_BACK_BUF_POOL.next_shard();
    let timeout_ns = (timeout_secs as u64).saturating_mul(1_000_000_000);
    let timeout_dur = Duration::from_secs(timeout_secs as u64);
    let mut last_reply_ns = monotonic_now_ns();
    // Single pinned timer reused across the entire lifetime of this UDP association
    // (0 timer-wheel mutations per packet batch vs 2/batch with per-iteration tokio::time::timeout).
    let idle_sleep = tokio::time::sleep(if timeout_secs > 0 {
        timeout_dur
    } else {
        Duration::from_secs(86_400)
    });
    tokio::pin!(idle_sleep);

    'outer: loop {
        if *shutdown_rx.borrow() || *cancel_rx.borrow() {
            break;
        }

        // Wait for socket readability BEFORE acquiring a pooled packet batch so idle
        // associations hold 0 bytes of packet buffers.
        let outcome = if timeout_secs == 0 {
            tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        WaitOutcome::Shutdown
                    } else {
                        continue;
                    }
                }
                res = cancel_rx.changed() => {
                    if res.is_err() || *cancel_rx.borrow() {
                        WaitOutcome::Shutdown
                    } else {
                        continue;
                    }
                }
                r = assoc.sock.readable() => WaitOutcome::Readable(r),
            }
        } else {
            tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        WaitOutcome::Shutdown
                    } else {
                        continue;
                    }
                }
                res = cancel_rx.changed() => {
                    if res.is_err() || *cancel_rx.borrow() {
                        WaitOutcome::Shutdown
                    } else {
                        continue;
                    }
                }
                r = assoc.sock.readable() => WaitOutcome::Readable(r),
                _ = &mut idle_sleep => WaitOutcome::TimedOut,
            }
        };

        match outcome {
            WaitOutcome::Shutdown => break,
            WaitOutcome::TimedOut => {
                // Re-check bidirectional activity before expiring so active unidirectional
                // client->remote streams (syslog, RTP, telemetry, heartbeats) stay alive.
                let now = monotonic_now_ns();
                let elapsed_ns = now.saturating_sub(assoc.last_active_ns());
                if elapsed_ns >= timeout_ns {
                    log::debug!("[udp]rear recvfrom idle timeout for {}", laddr);
                    break;
                }
                let silence_ns = now.saturating_sub(last_reply_ns);
                if matches!(assoc.remote_key, RemoteAddr::DomainName(..)) && silence_ns >= timeout_ns {
                    if let Ok(Ok(fresh)) =
                        tokio::time::timeout(Duration::from_secs(2), resolve_addr(&assoc.remote_key)).await
                    {
                        if let Some(first_ip) = fresh.iter().next() {
                            if !fresh.iter().any(|ip| ip == resolved_addr) {
                                log::info!(
                                    "[udp]evicting stale domain association {} => {} ({} -> {})",
                                    laddr,
                                    assoc.remote_key,
                                    resolved_addr,
                                    first_ip
                                );
                                break;
                            }
                        }
                    }
                }
                #[cfg(feature = "balance")]
                if assoc.balancer.has_failover() && silence_ns >= timeout_ns.saturating_mul(2) {
                    assoc.balancer.on_failure(assoc.token);
                    log::warn!(
                        "[udp]evicting unresponsive failover association {} => {} after {}s reply silence",
                        laddr,
                        assoc.remote_key,
                        timeout_secs.saturating_mul(2)
                    );
                    break;
                }
                let remaining_ns = timeout_ns.saturating_sub(elapsed_ns).max(1_000_000);
                idle_sleep
                    .as_mut()
                    .reset(tokio::time::Instant::now() + Duration::from_nanos(remaining_ns));
                continue;
            }
            WaitOutcome::Readable(Err(e)) => {
                if is_transient_udp_error(&e) {
                    log::debug!("[udp]transient rear readable error for {}: {}", laddr, e);
                    if is_resource_pressure_udp_error(&e) {
                        tokio::select! {
                            biased;
                            res = shutdown_rx.changed() => {
                                if res.is_err() || *shutdown_rx.borrow() {
                                    break 'outer;
                                }
                            }
                            res = cancel_rx.changed() => {
                                if res.is_err() || *cancel_rx.borrow() {
                                    break 'outer;
                                }
                            }
                            _ = tokio::time::sleep(Duration::from_millis(10)) => {}
                        }
                    }
                    continue;
                }
                log::error!("[udp]rear readable failed for {}: {}", laddr, e);
                break;
            }
            WaitOutcome::Readable(Ok(())) => {
                // Borrow a pooled packet batch only while actively draining ready datagrams.
                let mut buf = SEND_BACK_BUF_POOL.acquire_shard(pool_shard);
                const MAX_BURST_BATCHES: usize = 4;
                for _ in 0..MAX_BURST_BATCHES {
                    match batched::try_recv_some(&assoc.sock, buf.as_mut()) {
                        Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                            // Tokio readiness cleared; drop `buf` back to pool and return to select!.
                            break;
                        }
                        Err(e) => {
                            if is_transient_udp_error(&e) {
                                log::debug!("[udp]transient rear recvfrom error for {}: {}", laddr, e);
                                if timeout_secs > 0
                                    && monotonic_now_ns().saturating_sub(assoc.last_active_ns()) >= timeout_ns
                                {
                                    break 'outer;
                                }
                                if is_resource_pressure_udp_error(&e) {
                                    // Release pooled packet batch before backing off under memory pressure.
                                    drop(buf);
                                    tokio::select! {
                                        biased;
                                        _ = shutdown_rx.changed() => {
                                            if *shutdown_rx.borrow() {
                                                break 'outer;
                                            }
                                        }
                                        _ = cancel_rx.changed() => {
                                            if *cancel_rx.borrow() {
                                                break 'outer;
                                            }
                                        }
                                        _ = tokio::time::sleep(Duration::from_millis(10)) => {}
                                    }
                                    continue 'outer;
                                }
                                break;
                            }
                            #[cfg(feature = "balance")]
                            if assoc.balancer.has_failover() && is_failover_udp_error(&e) {
                                assoc.balancer.on_failure(assoc.token);
                            }
                            log::error!("[udp]rear recvfrom failed for {}: {}", laddr, e);
                            break 'outer;
                        }
                        Ok(0) => break,
                        Ok(n) => {
                            let now = monotonic_now_ns();
                            last_reply_ns = now;
                            assoc.touch_at(now);
                            log::debug!("[udp]rear batched recvfrom[{}]", n);

                            let pkts = buf.as_slice()[..n].iter().map(|pkt| pkt.ref_with_addr(&laddr_s));
                            if let Err(e) = batched::send_all(&lsock, pkts).await {
                                if is_transient_udp_error(&e) {
                                    log::debug!("[udp]transient sendto client error for {}: {}", laddr, e);
                                    break;
                                }
                                log::error!("[udp]failed to sendto client {}: {}", laddr, e);
                                break 'outer;
                            }
                        }
                    }
                }
            }
        }
    }

    if sockmap.remove_if_same(&laddr, &assoc.sock) {
        log::debug!("[udp]remove association for {}", laddr);
    }
}

fn is_resource_pressure_udp_error(e: &Error) -> bool {
    if e.kind() == ErrorKind::OutOfMemory {
        return true;
    }
    #[cfg(target_os = "linux")]
    if let Some(code) = e.raw_os_error() {
        // ENOMEM (12), ENOBUFS (105)
        if matches!(code, 12 | 105) {
            return true;
        }
    }
    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
    if let Some(code) = e.raw_os_error() {
        // ENOMEM (12), ENOBUFS (55)
        if matches!(code, 12 | 55) {
            return true;
        }
    }
    false
}

fn is_transient_udp_error(e: &Error) -> bool {
    if matches!(e.kind(), ErrorKind::Interrupted | ErrorKind::WouldBlock) {
        return true;
    }
    #[cfg(target_os = "linux")]
    if let Some(code) = e.raw_os_error() {
        // ENOMEM (12), EMSGSIZE (90), ENOBUFS (105)
        if matches!(code, 12 | 90 | 105) {
            return true;
        }
    }
    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
    if let Some(code) = e.raw_os_error() {
        // ENOMEM (12), EMSGSIZE (40), ENOBUFS (55)
        if matches!(code, 12 | 40 | 55) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::endpoint::{BindOpts, ConnectOpts};
    use crate::udp::run_udp_managed;

    #[test]
    fn send_back_batch_is_right_sized_and_failover_errors_classified() {
        assert_eq!(SEND_BACK_BATCH_PACKETS, 16);
        const _: () = assert!(SEND_BACK_BATCH_PACKETS < batched::MAX_PACKETS);
        assert!(is_failover_udp_error(&Error::new(
            ErrorKind::ConnectionRefused,
            "refused"
        )));
        assert!(is_failover_udp_error(&Error::new(
            ErrorKind::AddrNotAvailable,
            "unavail"
        )));
        #[cfg(target_os = "linux")]
        {
            assert!(is_failover_udp_error(&Error::from_raw_os_error(libc::EHOSTUNREACH)));
            assert!(is_failover_udp_error(&Error::from_raw_os_error(libc::ENETUNREACH)));
        }
        #[cfg(target_os = "macos")]
        {
            assert!(is_failover_udp_error(&Error::from_raw_os_error(65))); // EHOSTUNREACH
            assert!(is_failover_udp_error(&Error::from_raw_os_error(51))); // ENETUNREACH
        }
        assert!(!is_failover_udp_error(&Error::new(ErrorKind::WouldBlock, "eagain")));
    }

    #[test]
    fn send_back_buf_pool_reuses_and_enforces_cap() {
        let pool = SendBackBufPool::new(2, 1);
        let b1 = pool.acquire();
        let b2 = pool.acquire();
        let b3 = pool.acquire();
        assert_eq!(b1.as_slice().len(), 1);
        assert_eq!(pool.cached_len(), 0);
        drop(b1);
        drop(b2);
        drop(b3);
        // Pool cap is 2; 3rd buffer is dropped cleanly instead of growing unboundedly.
        assert_eq!(pool.cached_len(), 2);
        let reused = pool.acquire();
        assert_eq!(pool.cached_len(), 1);
        drop(reused);
        assert_eq!(pool.cached_len(), 2);
    }

    #[test]
    fn bench_send_back_buf_pool_multithreaded_contention() {
        let pool = Arc::new(SendBackBufPool::new(MAX_POOLED_SEND_BACK_BUFS, 1));
        let threads = 8usize;
        let iters = if cfg!(debug_assertions) { 2_000 } else { 50_000 };
        let t0 = std::time::Instant::now();
        let mut handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            let pool = Arc::clone(&pool);
            handles.push(std::thread::spawn(move || {
                let shard = pool.next_shard();
                for _ in 0..iters {
                    let mut g = pool.acquire_shard(shard);
                    g.as_mut()[0].cursor = 1;
                    drop(g);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let elapsed = t0.elapsed();
        let total = (threads * iters) as f64;
        eprintln!(
            "[bench] realm_core::SendBackBufPool ({}x{}): {:.1} ns/op ({:.0} ops/s), cached={}",
            threads,
            iters,
            elapsed.as_nanos() as f64 / total,
            total / elapsed.as_secs_f64().max(1e-9),
            pool.cached_len()
        );
        assert!(pool.cached_len() <= MAX_POOLED_SEND_BACK_BUFS);
    }

    #[tokio::test]
    async fn unidirectional_udp_stream_stays_alive_across_idle_timeout_then_expires() {
        let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();

        let lis = socket::bind(&"127.0.0.1:0".parse().unwrap(), BindOpts::default()).unwrap();
        let lis_addr = lis.local_addr().unwrap();

        let conn_opts = ConnectOpts {
            associate_timeout: 1, // 1 second idle timeout
            ..ConnectOpts::default()
        };
        let target = Arc::new(UdpEndpointTarget {
            raddr: RemoteAddr::SocketAddr(backend_addr),
            conn_opts,
            extra_raddrs: Vec::new(),
        });
        let (_target_tx, target_rx) = watch::channel(target);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let relay = tokio::spawn(run_udp_managed(lis, target_rx, shutdown_rx));

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut seen_ports = Vec::new();
        let mut buf = [0u8; 64];

        // Send one-way packets every 400ms for 1.6s (exceeding the 1s timeout).
        // Backend NEVER replies; association must stay alive on the SAME upstream ephemeral port!
        for i in 0..5u8 {
            client.send_to(&[b'U', i], lis_addr).await.unwrap();
            let (n, src) = tokio::time::timeout(Duration::from_secs(2), backend.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], &[b'U', i]);
            seen_ports.push(src.port());
            if i < 4 {
                tokio::time::sleep(Duration::from_millis(400)).await;
            }
        }
        assert!(
            seen_ports.iter().all(|&p| p == seen_ports[0]),
            "one-way active UDP flow must NOT reset association every udp_timeout: {:?}",
            seen_ports
        );

        // Now go completely silent for >1.3s so the idle timeout genuinely expires.
        tokio::time::sleep(Duration::from_millis(1350)).await;

        // Next packet should create a fresh association (and still be delivered).
        client.send_to(b"AFTER", lis_addr).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), backend.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"AFTER");

        let _ = shutdown_tx.send(true);
        relay.await.unwrap().unwrap();
    }

    #[cfg(feature = "balance")]
    #[tokio::test]
    async fn udp_passive_failover_retries_and_isolates_errors() {
        use realm_lb::{Balancer, HealthCheckConfig, Strategy};

        // Healthy backup UDP echo server.
        let backup = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let backup_addr = backup.local_addr().unwrap();
        let backup_task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            while let Ok((n, peer)) = backup.recv_from(&mut buf).await {
                let _ = backup.send_to(&buf[..n], peer).await;
            }
        });

        let lis = socket::bind(&"127.0.0.1:0".parse().unwrap(), BindOpts::default()).unwrap();
        let lis_addr = lis.local_addr().unwrap();

        // Bind-address is IPv4 loopback, while primary remote is IPv6 [::1]:9 so
        // `socket::associate` fails synchronously on primary and MUST failover to IPv4 backup!
        let conn_opts = ConnectOpts {
            associate_timeout: 5,
            bind_address: Some("127.0.0.1:0".parse().unwrap()),
            balancer: Balancer::new(
                Strategy::Ha,
                &[1, 1],
                Some(HealthCheckConfig {
                    max_fails: 1,
                    fail_timeout_ms: 60_000,
                }),
            ),
            ..ConnectOpts::default()
        };

        let target = Arc::new(UdpEndpointTarget {
            raddr: RemoteAddr::SocketAddr("[::1]:9".parse().unwrap()),
            conn_opts,
            extra_raddrs: vec![RemoteAddr::SocketAddr(backup_addr)],
        });
        let (_target_tx, target_rx) = watch::channel(target);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let relay = tokio::spawn(run_udp_managed(lis, target_rx, shutdown_rx));

        let client1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client1.send_to(b"FAILOVER_1", lis_addr).await.unwrap();
        client2.send_to(b"FAILOVER_2", lis_addr).await.unwrap();

        let mut buf = [0u8; 64];
        let (n1, _) = tokio::time::timeout(Duration::from_secs(2), client1.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n1], b"FAILOVER_1");
        let (n2, _) = tokio::time::timeout(Duration::from_secs(2), client2.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n2], b"FAILOVER_2");

        let _ = shutdown_tx.send(true);
        relay.await.unwrap().unwrap();
        backup_task.abort();
    }

    #[tokio::test]
    async fn udp_batch_error_does_not_abort_relay_and_recovers_after_hot_update() {
        let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let backend_task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            while let Ok((n, peer)) = backend.recv_from(&mut buf).await {
                let _ = backend.send_to(&buf[..n], peer).await;
            }
        });

        let lis = socket::bind(&"127.0.0.1:0".parse().unwrap(), BindOpts::default()).unwrap();
        let lis_addr = lis.local_addr().unwrap();

        // Start with mismatched family (IPv4 bind_address + IPv6 remote) so association fails
        // per-client without aborting `associate_and_relay_managed`.
        let bad_opts = ConnectOpts {
            associate_timeout: 5,
            bind_address: Some("127.0.0.1:0".parse().unwrap()),
            ..ConnectOpts::default()
        };
        let bad_target = Arc::new(UdpEndpointTarget {
            raddr: RemoteAddr::SocketAddr("[::1]:9".parse().unwrap()),
            conn_opts: bad_opts,
            extra_raddrs: Vec::new(),
        });

        let (target_tx, target_rx) = watch::channel(bad_target);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let relay = tokio::spawn(run_udp_managed(lis, target_rx, shutdown_rx));

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"DROP_ME", lis_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!relay.is_finished(), "per-client associate error must not kill UDP relay");

        // Hot-swap target to healthy IPv4 backend and verify relay immediately forwards!
        let good_opts = ConnectOpts {
            associate_timeout: 5,
            ..ConnectOpts::default()
        };
        let _ = target_tx.send(Arc::new(UdpEndpointTarget {
            raddr: RemoteAddr::SocketAddr(backend_addr),
            conn_opts: good_opts,
            extra_raddrs: Vec::new(),
        }));
        tokio::time::sleep(Duration::from_millis(20)).await;

        client.send_to(b"STILL_ALIVE", lis_addr).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"STILL_ALIVE");

        let _ = shutdown_tx.send(true);
        relay.await.unwrap().unwrap();
        backend_task.abort();
    }

    #[cfg(feature = "balance")]
    #[tokio::test]
    async fn udp_roundrobin_with_failover_distributes_evenly_across_2_and_3_backends() {
        use realm_lb::{Balancer, HealthCheckConfig, Strategy};
        use std::sync::atomic::{AtomicUsize, Ordering};

        async fn run_distribution_case(num_backends: usize, num_clients: usize) {
            let mut addrs = Vec::with_capacity(num_backends);
            let mut hits = Vec::with_capacity(num_backends);
            let mut tasks = Vec::with_capacity(num_backends);

            for idx in 0..num_backends {
                let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                addrs.push(sock.local_addr().unwrap());
                let counter = Arc::new(AtomicUsize::new(0));
                hits.push(counter.clone());
                let tag = format!("B{idx}").into_bytes();
                tasks.push(tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    while let Ok((_n, peer)) = sock.recv_from(&mut buf).await {
                        counter.fetch_add(1, Ordering::Relaxed);
                        let _ = sock.send_to(&tag, peer).await;
                    }
                }));
            }

            let lis = socket::bind(&"127.0.0.1:0".parse().unwrap(), BindOpts::default()).unwrap();
            let lis_addr = lis.local_addr().unwrap();

            let weights = vec![1u8; num_backends];
            let conn_opts = ConnectOpts {
                associate_timeout: 5,
                balancer: Balancer::new(
                    Strategy::RoundRobin,
                    &weights,
                    Some(HealthCheckConfig {
                        max_fails: 2,
                        fail_timeout_ms: 60_000,
                    }),
                ),
                ..ConnectOpts::default()
            };

            let target = Arc::new(UdpEndpointTarget {
                raddr: RemoteAddr::SocketAddr(addrs[0]),
                conn_opts,
                extra_raddrs: addrs[1..].iter().copied().map(RemoteAddr::SocketAddr).collect(),
            });
            let (_target_tx, target_rx) = watch::channel(target);
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let relay = tokio::spawn(run_udp_managed(lis, target_rx, shutdown_rx));

            // Keep all simulated client sockets bound until after the loop so the OS kernel
            // cannot reassign an ephemeral port while `SockMap` still holds its association.
            let mut clients = Vec::with_capacity(num_clients);
            for i in 0..num_clients {
                let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                client.send_to(format!("C{i}").as_bytes(), lis_addr).await.unwrap();
                let mut buf = [0u8; 32];
                let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                assert!(n >= 2 && buf[0] == b'B');
                clients.push(client);
            }
            drop(clients);

            let expected_per_backend = num_clients / num_backends;
            let counts: Vec<usize> = hits.iter().map(|c| c.load(Ordering::Relaxed)).collect();
            for (idx, &count) in counts.iter().enumerate() {
                assert_eq!(
                    count, expected_per_backend,
                    "UDP roundrobin + failover ({num_backends} backends) must distribute evenly; got {:?}",
                    counts
                );
                let _ = idx;
            }

            let _ = shutdown_tx.send(true);
            relay.await.unwrap().unwrap();
            for task in tasks {
                task.abort();
            }
        }

        run_distribution_case(2, 10).await;
        run_distribution_case(3, 9).await;
    }

    #[cfg(feature = "balance")]
    #[tokio::test]
    async fn udp_roundrobin_failover_skips_failed_primary_and_routes_to_healthy_backups() {
        use realm_lb::{Balancer, HealthCheckConfig, Strategy};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let mut addrs = Vec::new();
        let mut hits = Vec::new();
        let mut tasks = Vec::new();
        for idx in 0..2usize {
            let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            addrs.push(sock.local_addr().unwrap());
            let counter = Arc::new(AtomicUsize::new(0));
            hits.push(counter.clone());
            let tag = format!("OK{idx}").into_bytes();
            tasks.push(tokio::spawn(async move {
                let mut buf = [0u8; 64];
                while let Ok((_n, peer)) = sock.recv_from(&mut buf).await {
                    counter.fetch_add(1, Ordering::Relaxed);
                    let _ = sock.send_to(&tag, peer).await;
                }
            }));
        }

        let lis = socket::bind(&"127.0.0.1:0".parse().unwrap(), BindOpts::default()).unwrap();
        let lis_addr = lis.local_addr().unwrap();

        // Backend 0 is IPv6 [::1]:9 while bind_address is IPv4 127.0.0.1:0 -> fails synchronously.
        // Backends 1 and 2 are healthy IPv4 echo servers -> must share all traffic evenly!
        let conn_opts = ConnectOpts {
            associate_timeout: 5,
            bind_address: Some("127.0.0.1:0".parse().unwrap()),
            balancer: Balancer::new(
                Strategy::RoundRobin,
                &[1, 1, 1],
                Some(HealthCheckConfig {
                    max_fails: 1,
                    fail_timeout_ms: 60_000,
                }),
            ),
            ..ConnectOpts::default()
        };

        let target = Arc::new(UdpEndpointTarget {
            raddr: RemoteAddr::SocketAddr("[::1]:9".parse().unwrap()),
            conn_opts,
            extra_raddrs: vec![
                RemoteAddr::SocketAddr(addrs[0]),
                RemoteAddr::SocketAddr(addrs[1]),
            ],
        });
        let (_target_tx, target_rx) = watch::channel(target);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let relay = tokio::spawn(run_udp_managed(lis, target_rx, shutdown_rx));

        // Keep all simulated client sockets bound until after the loop so the OS kernel
        // cannot reassign an ephemeral port while `SockMap` still holds its association.
        let mut clients = Vec::with_capacity(6);
        for i in 0..6usize {
            let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            client.send_to(format!("F{i}").as_bytes(), lis_addr).await.unwrap();
            let mut buf = [0u8; 32];
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert!(buf[..n].starts_with(b"OK"));
            clients.push(client);
        }
        drop(clients);

        let c0 = hits[0].load(Ordering::Relaxed);
        let c1 = hits[1].load(Ordering::Relaxed);
        assert_eq!(c0 + c1, 6);
        assert_eq!(c0, 3, "healthy backup 1 should receive half of failed-over traffic: ({c0}, {c1})");
        assert_eq!(c1, 3, "healthy backup 2 should receive half of failed-over traffic: ({c0}, {c1})");

        let _ = shutdown_tx.send(true);
        relay.await.unwrap().unwrap();
        for task in tasks {
            task.abort();
        }
    }

    #[tokio::test]
    async fn udp_dns_timeout_policy_and_precancelled_shutdown_release_permit() {
        let mut target = UdpEndpointTarget {
            raddr: RemoteAddr::DomainName("example.invalid".to_string(), 53),
            conn_opts: ConnectOpts::default(),
            extra_raddrs: Vec::new(),
        };
        assert_eq!(udp_dns_timeout_secs(&target), DEFAULT_UDP_DNS_TIMEOUT_SECS);
        target.conn_opts.connect_timeout = 3;
        assert_eq!(udp_dns_timeout_secs(&target), 3);

        // Pre-cancelled shutdown_rx must release the resolve semaphore permit and
        // clear pending_resolves immediately without starting a DNS lookup.
        let lis = Arc::new(socket::bind(&"127.0.0.1:0".parse().unwrap(), BindOpts::default()).unwrap());
        let laddr: SocketAddr = "127.0.0.1:45678".parse().unwrap();
        let target = Arc::new(target);
        let (_target_tx, target_rx) = watch::channel(target.clone());
        let (_shutdown_tx, shutdown_rx) = watch::channel(true);
        let sockmap = Arc::new(SockMap::new());
        let pending = Arc::new(PendingResolves::new());
        {
            let mut map = pending.map.lock().unwrap();
            map.insert(laddr, vec![b"pkt".to_vec().into_boxed_slice()]);
            pending.inflight.store(map.len(), Ordering::Release);
        }
        let sem = Arc::new(Semaphore::new(1));
        let permit = sem.clone().try_acquire_owned().unwrap();
        #[cfg(feature = "balance")]
        let first = (realm_lb::Token(0), target.raddr.clone());
        #[cfg(not(feature = "balance"))]
        let first = target.raddr.clone();

        tokio::time::timeout(
            Duration::from_secs(1),
            resolve_and_run_send_back(
                permit,
                lis,
                laddr,
                target,
                target_rx,
                first,
                CandidateCursor::new(),
                sockmap,
                pending.clone(),
                shutdown_rx,
            ),
        )
        .await
        .expect("pre-cancelled async UDP DNS setup hung");

        assert!(!pending.has_inflight(), "pending_resolves should be cleared on shutdown");
        assert_eq!(sem.available_permits(), 1, "resolve semaphore permit must be released");
    }
}
