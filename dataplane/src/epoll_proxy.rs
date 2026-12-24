use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::ebpf_sockmap::{configure_justforward_socket, SockmapHandle};
use crate::guard::{next_accept_backoff_ms, GuardRuntime};
use crate::inspect::ProtocolInspection;
use crate::proxy_proto::{
    encode_proxy_protocol_stack, parse_proxy_protocol_slice, ProxyProtocolInfo, PROXY_V2_MAX_PAYLOAD,
};
use crate::sys::{
    set_tcp_keepalive, socket_bytes_readable, start_nonblocking_tcp_connect_with, take_socket_error,
    WakePipe,
};

const MAX_CONN_BUF: usize = 256 * 1024;
const MIN_CONN_BUF: usize = 16 * 1024;
const BUF_SHRINK_THRESHOLD: usize = 16 * 1024;
const MAX_PROXY_RX_BUF: usize = PROXY_V2_MAX_PAYLOAD + 16;
const CONNECT_TIMEOUT_SINGLE: Duration = Duration::from_secs(8);
const CONNECT_TIMEOUT_MULTI: Duration = Duration::from_secs(3);
const PROXY_RX_TIMEOUT: Duration = Duration::from_secs(5);
const SWEEP_INTERVAL: Duration = Duration::from_millis(500);
const MAX_EPOLL_CONNS_CAP: usize = 32_768;
const EPOLL_DNS_COLD_WAIT: Duration = Duration::from_millis(150);

#[inline]
pub(crate) fn epoll_max_conns_for_tcp_limit(max_tcp_conns: usize) -> usize {
    max_tcp_conns.saturating_mul(4).clamp(1, MAX_EPOLL_CONNS_CAP)
}

#[inline]
pub(crate) fn per_conn_buf_limit(active_conns: usize, max_epoll_conns: usize) -> usize {
    let budget = max_epoll_conns
        .saturating_mul(32 * 1024)
        .clamp(4 * 1024 * 1024, 128 * 1024 * 1024);
    let conns = active_conns.max(1);
    (budget / conns.saturating_mul(2)).clamp(MIN_CONN_BUF, MAX_CONN_BUF)
}

#[inline]
pub(crate) fn fds_drained_for_sockmap(client_fd: RawFd, upstream_fd: RawFd) -> bool {
    client_fd >= 0
        && upstream_fd >= 0
        && socket_bytes_readable(client_fd).ok() == Some(0)
        && socket_bytes_readable(upstream_fd).ok() == Some(0)
}

#[cfg(any(target_os = "linux", test))]
#[inline]
pub(crate) fn epoll_mask_for(readable: bool, writable: bool, sockmap_promoted: bool) -> u32 {
    #[cfg(target_os = "linux")]
    use crate::sys::platform::{EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLOUT, EPOLLRDHUP};
    #[cfg(not(target_os = "linux"))]
    const EPOLLIN: u32 = 0x001;
    #[cfg(not(target_os = "linux"))]
    const EPOLLOUT: u32 = 0x004;
    #[cfg(not(target_os = "linux"))]
    const EPOLLERR: u32 = 0x008;
    #[cfg(not(target_os = "linux"))]
    const EPOLLHUP: u32 = 0x010;
    #[cfg(not(target_os = "linux"))]
    const EPOLLRDHUP: u32 = 0x2000;

    if sockmap_promoted {
        // Steady-state kernel sockmap: zero EPOLLIN/EPOLLOUT wakeups in userspace; only wake on peer FIN/RST/ERR.
        return EPOLLERR | EPOLLHUP | EPOLLRDHUP;
    }
    if !readable && !writable {
        // Neither reading nor writing (e.g. read-EOF half-close or backpressure): disarm from epoll
        // so level-triggered EPOLLRDHUP / EPOLLHUP cannot busy-spin CPU.
        return 0;
    }
    let mut m = EPOLLERR | EPOLLHUP;
    if readable {
        m |= EPOLLIN | EPOLLRDHUP;
    }
    if writable {
        m |= EPOLLOUT;
    }
    m
}

#[inline]
pub(crate) fn consume_vec_buf(buf: &mut Vec<u8>, off: &mut usize, n: usize) {
    *off = (*off + n).min(buf.len());
    if *off == buf.len() {
        if buf.capacity() > BUF_SHRINK_THRESHOLD {
            *buf = Vec::new();
        } else {
            buf.clear();
        }
        *off = 0;
    } else if *off >= BUF_SHRINK_THRESHOLD {
        buf.drain(..*off);
        *off = 0;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ConnKey {
    pub(crate) idx: usize,
    pub(crate) gen: u32,
}

#[cfg(any(target_os = "linux", test))]
#[inline]
pub(crate) fn pack_conn_token(key: ConnKey, is_upstream: bool) -> u64 {
    ((key.gen as u64) << 32) | (((key.idx as u64) & 0x7fff_ffff) << 1) | u64::from(is_upstream)
}

#[cfg(any(target_os = "linux", test))]
#[inline]
pub(crate) fn unpack_conn_token(tok: u64) -> (ConnKey, bool) {
    let is_upstream = (tok & 1) != 0;
    let idx = ((tok >> 1) & 0x7fff_ffff) as usize;
    let gen = (tok >> 32) as u32;
    (ConnKey { idx, gen }, is_upstream)
}

struct SlabSlot<T> {
    generation: u32,
    value: T,
}

pub(crate) struct ConnSlab<T = EpollConn> {
    slots: Vec<Option<SlabSlot<T>>>,
    free: Vec<usize>,
    active: usize,
    next_gen: u32,
}

impl<T> ConnSlab<T> {
    pub(crate) fn new(initial_cap: usize) -> Self {
        Self {
            slots: Vec::with_capacity(initial_cap),
            free: Vec::with_capacity(initial_cap),
            active: 0,
            next_gen: 1,
        }
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.active
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.active == 0
    }

    #[cfg(test)]
    pub(crate) fn slots_capacity(&self) -> usize {
        self.slots.capacity()
    }

    #[cfg(test)]
    pub(crate) fn slots_len(&self) -> usize {
        self.slots.len()
    }

    fn alloc_gen(&mut self) -> u32 {
        let g = self.next_gen;
        // Keep generation strictly in 1..=(u32::MAX - 2) so packed tokens never collide with
        // TOKEN_WAKE (u64::MAX) or TOKEN_LISTENER (u64::MAX - 1).
        self.next_gen = if g >= u32::MAX - 2 { 1 } else { g + 1 };
        g
    }

    pub(crate) fn insert(&mut self, value: T) -> ConnKey {
        let gen = self.alloc_gen();
        let entry = SlabSlot { generation: gen, value };
        let idx = if let Some(free_idx) = self.free.pop() {
            self.slots[free_idx] = Some(entry);
            free_idx
        } else {
            let new_idx = self.slots.len();
            self.slots.push(Some(entry));
            new_idx
        };
        self.active += 1;
        ConnKey { idx, gen }
    }

    #[inline]
    pub(crate) fn get_mut(&mut self, key: ConnKey) -> Option<&mut T> {
        let slot = self.slots.get_mut(key.idx)?.as_mut()?;
        (slot.generation == key.gen).then_some(&mut slot.value)
    }

    pub(crate) fn remove(&mut self, key: ConnKey) -> Option<T> {
        let matches = self
            .slots
            .get(key.idx)
            .and_then(Option::as_ref)
            .is_some_and(|s| s.generation == key.gen);
        if !matches {
            return None;
        }
        let slot = self.slots[key.idx].take()?;
        self.free.push(key.idx);
        self.active = self.active.saturating_sub(1);
        self.compact_if_needed();
        Some(slot.value)
    }

    fn compact_if_needed(&mut self) {
        if self.active == 0 {
            self.slots.clear();
            self.free.clear();
            if self.slots.capacity() > 256 {
                self.slots = Vec::with_capacity(64);
            }
            if self.free.capacity() > 256 {
                self.free = Vec::with_capacity(64);
            }
            return;
        }
        if self.slots.len() > 256
            && matches!(self.slots.last(), Some(None))
            && self.active.saturating_mul(4) < self.slots.len()
        {
            while matches!(self.slots.last(), Some(None)) {
                self.slots.pop();
            }
            let new_len = self.slots.len();
            self.free.retain(|&idx| idx < new_len);
            if self.slots.capacity() > 512 && self.slots.len().saturating_mul(4) < self.slots.capacity() {
                self.slots.shrink_to_fit();
            }
            if self.free.capacity() > 512 && self.free.len().saturating_mul(4) < self.free.capacity() {
                self.free.shrink_to_fit();
            }
        }
    }
}

pub(crate) struct EpollConn {
    client: TcpStream,
    client_fd: RawFd,
    upstream: Option<TcpStream>,
    upstream_fd: RawFd,
    #[cfg(target_os = "linux")]
    client_epoll_mask: u32,
    #[cfg(target_os = "linux")]
    upstream_epoll_mask: u32,
    target_idx: usize,
    attempted_mask: u64,
    upstream_connected: bool,
    connect_deadline: Option<Instant>,
    proxy_rx_pending: bool,
    proxy_rx_deadline: Option<Instant>,
    proxy_rx_buf: Vec<u8>,
    proxy_info: ProxyProtocolInfo,
    proxy_tx_queued: bool,
    inspection: ProtocolInspection,
    c2u_buf: Vec<u8>,
    c2u_off: usize,
    u2c_buf: Vec<u8>,
    u2c_off: usize,
    client_eof: bool,
    upstream_eof: bool,
    client_shut_wr: bool,
    upstream_shut_wr: bool,
    half_close_deadline: Option<Instant>,
    sockmap_promoted: bool,
    sockmap_cookies: Option<(u64, u64)>,
}

impl EpollConn {
    fn c2u_pending(&self) -> usize {
        self.c2u_buf.len().saturating_sub(self.c2u_off)
    }
    fn u2c_pending(&self) -> usize {
        self.u2c_buf.len().saturating_sub(self.u2c_off)
    }
    fn push_c2u(&mut self, data: &[u8]) {
        if self.c2u_off > 0 && self.c2u_off == self.c2u_buf.len() {
            self.c2u_buf.clear();
            self.c2u_off = 0;
        }
        self.c2u_buf.extend_from_slice(data);
    }
    fn push_u2c(&mut self, data: &[u8]) {
        if self.u2c_off > 0 && self.u2c_off == self.u2c_buf.len() {
            self.u2c_buf.clear();
            self.u2c_off = 0;
        }
        self.u2c_buf.extend_from_slice(data);
    }
    fn consume_c2u(&mut self, n: usize) {
        consume_vec_buf(&mut self.c2u_buf, &mut self.c2u_off, n);
    }
    fn consume_u2c(&mut self, n: usize) {
        consume_vec_buf(&mut self.u2c_buf, &mut self.u2c_off, n);
    }
    fn release_idle_buffers(&mut self) {
        if self.c2u_pending() == 0 && self.c2u_buf.capacity() > 0 {
            self.c2u_buf = Vec::new();
            self.c2u_off = 0;
        }
        if self.u2c_pending() == 0 && self.u2c_buf.capacity() > 0 {
            self.u2c_buf = Vec::new();
            self.u2c_off = 0;
        }
        if !self.proxy_rx_pending && self.proxy_rx_buf.capacity() > 0 {
            self.proxy_rx_buf = Vec::new();
        }
    }
    fn can_promote_sockmap(&self) -> bool {
        !self.sockmap_promoted
            && self.upstream_connected
            && !self.proxy_rx_pending
            && self.c2u_pending() == 0
            && self.u2c_pending() == 0
            && !self.client_eof
            && !self.upstream_eof
            && self.inspection.can_promote_client_fastpath()
            && self.inspection.can_promote_server_fastpath()
    }
    fn is_done(&self) -> bool {
        (self.client_eof && self.upstream_eof && self.c2u_pending() == 0 && self.u2c_pending() == 0)
            || (self.client_shut_wr && self.upstream_shut_wr)
    }
}

struct EpollProxyState {
    rt: GuardRuntime,
    sockmap: Option<SockmapHandle>,
    max_conns: usize,
    conns: ConnSlab<EpollConn>,
    scratch: [u8; 64 * 1024],
}

struct CounterFlush<'a> {
    in_ctr: &'a AtomicU64,
    out_ctr: &'a AtomicU64,
    in_bytes: u64,
    out_bytes: u64,
}

impl Drop for CounterFlush<'_> {
    fn drop(&mut self) {
        if self.in_bytes > 0 {
            self.in_ctr.fetch_add(self.in_bytes, Ordering::Relaxed);
        }
        if self.out_bytes > 0 {
            self.out_ctr.fetch_add(self.out_bytes, Ordering::Relaxed);
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Interest {
    client_in: bool,
    client_out: bool,
    upstream_in: bool,
    upstream_out: bool,
}

#[derive(Clone, Copy, Default)]
struct AcceptOutcome {
    accepted_any: bool,
    fd_exhausted: bool,
}

impl EpollProxyState {
    fn new(rt: GuardRuntime, max_conns: usize) -> Self {
        let sockmap = SockmapHandle::open(&rt.rule.sockhash_map_path, &rt.rule.sock_meta_map_path).ok();
        let cap = max_conns.max(1);
        Self {
            rt,
            sockmap,
            max_conns: cap,
            conns: ConnSlab::new(cap.min(64)),
            scratch: [0u8; 64 * 1024],
        }
    }

    #[inline]
    fn cur_buf_limit(&self) -> usize {
        per_conn_buf_limit(self.conns.len().max(1), self.max_conns)
    }

    fn interest_for(c: &EpollConn, buf_limit: usize) -> Interest {
        if c.sockmap_promoted {
            return Interest::default();
        }
        let client_in = !c.client_eof
            && (c.proxy_rx_pending || (c.upstream_connected && c.c2u_pending() < buf_limit));
        let client_out = !c.client_shut_wr && c.u2c_pending() > 0;
        let upstream_in = c.upstream_connected && !c.upstream_eof && c.u2c_pending() < buf_limit;
        let upstream_out =
            c.upstream.is_some() && (!c.upstream_connected || (!c.upstream_shut_wr && c.c2u_pending() > 0));
        Interest { client_in, client_out, upstream_in, upstream_out }
    }

    fn teardown_conn(sockmap: Option<&SockmapHandle>, mut c: EpollConn, on_del: &mut impl FnMut(RawFd)) {
        if let (Some(sm), Some((cc, uc))) = (sockmap, c.sockmap_cookies.take()) {
            sm.unregister_pair(cc, uc);
        }
        #[cfg(target_os = "linux")]
        {
            if c.client_epoll_mask != 0 {
                on_del(c.client_fd);
                c.client_epoll_mask = 0;
            }
            if c.upstream_fd >= 0 && c.upstream_epoll_mask != 0 {
                on_del(c.upstream_fd);
                c.upstream_epoll_mask = 0;
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            on_del(c.client_fd);
            if c.upstream_fd >= 0 {
                on_del(c.upstream_fd);
            }
        }
        let _ = c.client.shutdown(Shutdown::Both);
        if let Some(ref u) = c.upstream {
            let _ = u.shutdown(Shutdown::Both);
        }
    }

    fn close_conn(&mut self, key: ConnKey, mut on_del: impl FnMut(RawFd)) {
        if let Some(c) = self.conns.remove(key) {
            Self::teardown_conn(self.sockmap.as_ref(), c, &mut on_del);
        }
    }

    fn demote_sockmap(sockmap: Option<&SockmapHandle>, c: &mut EpollConn) {
        if c.sockmap_promoted {
            c.sockmap_promoted = false;
            if let (Some(sm), Some((cc, uc))) = (sockmap, c.sockmap_cookies.take()) {
                sm.unregister_pair(cc, uc);
            }
        }
    }

    fn try_promote_sockmap(rt: &GuardRuntime, sockmap: Option<&SockmapHandle>, c: &mut EpollConn) {
        let Some(sm) = sockmap else { return; };
        if !c.can_promote_sockmap() || !fds_drained_for_sockmap(c.client_fd, c.upstream_fd) {
            return;
        }
        let rule_id = u32::try_from(rt.rule.rule_id.max(0)).unwrap_or(0);
        if let Ok(cookies) = sm.register_pair(c.client_fd, c.upstream_fd, rule_id) {
            c.sockmap_promoted = true;
            c.sockmap_cookies = Some(cookies);
            c.release_idle_buffers();
        }
    }

    fn accept_new(
        &mut self,
        ln: &TcpListener,
        mut on_sync: impl FnMut(ConnKey, &mut EpollConn, usize) -> bool,
        mut on_del: impl FnMut(RawFd),
    ) -> AcceptOutcome {
        let mut outcome = AcceptOutcome::default();
        for _ in 0..64 {
            if self.rt.stop.load(Ordering::Acquire) {
                break;
            }
            let (client, peer) = match ln.accept() {
                Ok(v) => v,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::Interrupted
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::ConnectionReset
                    ) =>
                {
                    continue;
                }
                Err(_) => {
                    outcome.fd_exhausted = true;
                    break;
                }
            };
            outcome.accepted_any = true;
            if self.conns.len() >= self.max_conns || !self.rt.allow_ip(peer.ip(), 1) {
                let _ = client.shutdown(Shutdown::Both);
                continue;
            }
            if client.set_nonblocking(true).is_err() {
                continue;
            }
            set_tcp_keepalive(&client);
            let client_fd = client.as_raw_fd();
            configure_justforward_socket(client_fd, self.rt.rule.mark_value, "", false);

            let proxy_info = ProxyProtocolInfo::from_stream(&client);
            let proxy_rx_pending = self.rt.rule.proxy_protocol_receive;
            let now = Instant::now();
            self.rt.traffic_conns.0.fetch_add(1, Ordering::Relaxed);

            let mut conn = EpollConn {
                client,
                client_fd,
                upstream: None,
                upstream_fd: -1,
                #[cfg(target_os = "linux")]
                client_epoll_mask: 0,
                #[cfg(target_os = "linux")]
                upstream_epoll_mask: 0,
                target_idx: 0,
                attempted_mask: 0,
                upstream_connected: false,
                connect_deadline: None,
                proxy_rx_pending,
                proxy_rx_deadline: proxy_rx_pending.then_some(now + PROXY_RX_TIMEOUT),
                proxy_rx_buf: Vec::new(),
                proxy_info,
                proxy_tx_queued: false,
                inspection: ProtocolInspection::new(self.rt.rule.policy),
                c2u_buf: Vec::new(),
                c2u_off: 0,
                u2c_buf: Vec::new(),
                u2c_off: 0,
                client_eof: false,
                upstream_eof: false,
                client_shut_wr: false,
                upstream_shut_wr: false,
                half_close_deadline: None,
                sockmap_promoted: false,
                sockmap_cookies: None,
            };

            let has_other_conns = !self.conns.is_empty();
            if !proxy_rx_pending && !Self::begin_upstream_connect(&self.rt, &mut conn, has_other_conns) {
                let _ = conn.client.shutdown(Shutdown::Both);
                continue;
            }

            let key = self.conns.insert(conn);
            let buf_limit = self.cur_buf_limit();
            let sync_ok = self
                .conns
                .get_mut(key)
                .is_some_and(|c| on_sync(key, c, buf_limit));
            if !sync_ok {
                self.close_conn(key, &mut on_del);
            }
        }
        outcome
    }

    fn begin_upstream_connect(rt: &GuardRuntime, conn: &mut EpollConn, has_other_conns: bool) -> bool {
        let client_ip = conn
            .proxy_info
            .source_ip
            .or_else(|| conn.client.peer_addr().ok().map(|a| a.ip()));
        let max_attempts = rt.targets.len().max(1);
        let connect_timeout = if max_attempts > 1 {
            CONNECT_TIMEOUT_MULTI
        } else {
            CONNECT_TIMEOUT_SINGLE
        };
        let cold_wait = if has_other_conns {
            Duration::ZERO
        } else {
            EPOLL_DNS_COLD_WAIT
        };
        for _ in 0..max_attempts {
            let Some((addr, target_idx)) = rt.targets.resolve_next_addr(
                client_ip,
                conn.attempted_mask,
                &rt.workers,
                &rt.stop,
                cold_wait,
            ) else {
                return false;
            };
            if target_idx < 64 {
                conn.attempted_mask |= 1u64 << target_idx;
            }
            let iface = rt.rule.interface_name.trim();
            let connect_res = start_nonblocking_tcp_connect_with(addr, |fd| {
                configure_justforward_socket(fd, rt.rule.mark_value, iface, true);
            })
            .or_else(|e| {
                if !iface.is_empty() {
                    start_nonblocking_tcp_connect_with(addr, |fd| {
                        configure_justforward_socket(fd, rt.rule.mark_value, "", true);
                    })
                } else {
                    Err(e)
                }
            });
            let Ok((stream, connected)) = connect_res else {
                rt.targets.mark_failed(target_idx);
                continue;
            };
            set_tcp_keepalive(&stream);
            let ufd = stream.as_raw_fd();
            conn.upstream_fd = ufd;
            conn.upstream = Some(stream);
            #[cfg(target_os = "linux")]
            {
                conn.upstream_epoll_mask = 0;
            }
            conn.target_idx = target_idx;
            conn.upstream_connected = connected;
            conn.connect_deadline = (!connected).then_some(Instant::now() + connect_timeout);
            if connected {
                rt.targets.mark_healthy(target_idx);
                Self::queue_outbound_proxy_header(rt, conn);
            }
            return true;
        }
        false
    }

    fn retry_next_upstream(
        rt: &GuardRuntime,
        conn: &mut EpollConn,
        has_other_conns: bool,
        on_del_fd: &mut impl FnMut(RawFd),
    ) -> bool {
        rt.targets.mark_failed(conn.target_idx);
        if conn.upstream_fd >= 0 {
            #[cfg(target_os = "linux")]
            {
                if conn.upstream_epoll_mask != 0 {
                    on_del_fd(conn.upstream_fd);
                    conn.upstream_epoll_mask = 0;
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                on_del_fd(conn.upstream_fd);
            }
        }
        conn.upstream = None;
        conn.upstream_fd = -1;
        conn.upstream_connected = false;
        conn.connect_deadline = None;
        Self::begin_upstream_connect(rt, conn, has_other_conns)
    }

    fn queue_outbound_proxy_header(rt: &GuardRuntime, conn: &mut EpollConn) {
        if conn.proxy_tx_queued || !rt.rule.proxy_protocol_send {
            conn.proxy_tx_queued = true;
            return;
        }
        conn.proxy_tx_queued = true;
        let hdr = encode_proxy_protocol_stack(
            rt.rule.normalized_proxy_version(),
            &conn.proxy_info,
            conn.client.peer_addr().ok(),
            conn.client.local_addr().ok(),
            conn.upstream.as_ref().and_then(|u| u.peer_addr().ok()),
        );
        if !hdr.is_empty() {
            if conn.c2u_pending() == 0 {
                conn.push_c2u(hdr.as_slice());
            } else {
                let mut combined = Vec::with_capacity(hdr.len + conn.c2u_pending());
                combined.extend_from_slice(hdr.as_slice());
                combined.extend_from_slice(&conn.c2u_buf[conn.c2u_off..]);
                conn.c2u_buf = combined;
                conn.c2u_off = 0;
            }
        }
    }

    /// Drive a single connection after an I/O readiness event. Returns `false` if connection must be closed.
    #[allow(clippy::too_many_arguments)]
    fn drive_conn(
        &mut self,
        key: ConnKey,
        is_upstream: bool,
        readable: bool,
        writable: bool,
        rdhup: bool,
        err_or_hup: bool,
        mut on_del_fd: impl FnMut(RawFd),
    ) -> bool {
        let buf_limit = self.cur_buf_limit();
        let has_other_conns = self.conns.len() > 1;
        let Some(conn) = self.conns.get_mut(key) else {
            return false;
        };
        let mut counters = CounterFlush {
            in_ctr: &self.rt.traffic_in.0,
            out_ctr: &self.rt.traffic_out.0,
            in_bytes: 0,
            out_bytes: 0,
        };
        let hangup = rdhup || err_or_hup;
        let mut just_connected = false;
        let mut c2u_blocked = false;
        let mut u2c_blocked = false;

        if conn.sockmap_promoted && hangup {
            Self::demote_sockmap(self.sockmap.as_ref(), conn);
        }

        // 1. Finish pending non-blocking connect (transparently retry next healthy backend on failure).
        if is_upstream && !conn.upstream_connected {
            if let Some(ref u) = conn.upstream {
                match take_socket_error(u.as_raw_fd()) {
                    Ok(0) => {
                        conn.upstream_connected = true;
                        conn.connect_deadline = None;
                        just_connected = true;
                        self.rt.targets.mark_healthy(conn.target_idx);
                        Self::queue_outbound_proxy_header(&self.rt, conn);
                    }
                    _ => {
                        return Self::retry_next_upstream(&self.rt, conn, has_other_conns, &mut on_del_fd);
                    }
                }
            }
        }

        // 2. Read from client (also drain queued bytes immediately when upstream transitions false -> true).
        if ((!is_upstream && (readable || hangup)) || just_connected)
            && !conn.client_eof
            && !conn.sockmap_promoted
        {
            let mut read_budget = buf_limit.max(64 * 1024);
            loop {
                if !conn.proxy_rx_pending && (conn.c2u_pending() >= buf_limit || read_budget == 0) {
                    break;
                }
                match conn.client.read(&mut self.scratch) {
                    Ok(0) => {
                        if conn.proxy_rx_pending {
                            return false;
                        }
                        conn.client_eof = true;
                        conn.inspection.on_client_eof();
                        if conn.half_close_deadline.is_none() {
                            conn.half_close_deadline = Some(Instant::now() + self.rt.half_close_timeout);
                        }
                        break;
                    }
                    Ok(n) => {
                        read_budget = read_budget.saturating_sub(n);
                        let chunk = &self.scratch[..n];
                        if conn.proxy_rx_pending {
                            if conn.proxy_rx_buf.len().saturating_add(n) > MAX_PROXY_RX_BUF {
                                return false;
                            }
                            conn.proxy_rx_buf.extend_from_slice(chunk);
                            match parse_proxy_protocol_slice(&conn.proxy_rx_buf) {
                                Ok(parsed) => {
                                    if parsed.consumed && parsed.info.source_ip.is_some() {
                                        conn.proxy_info = parsed.info;
                                    }
                                    let rem = if parsed.remainder.is_empty() {
                                        Vec::new()
                                    } else {
                                        parsed.remainder.to_vec()
                                    };
                                    conn.proxy_rx_buf = Vec::new();
                                    conn.proxy_rx_pending = false;
                                    conn.proxy_rx_deadline = None;
                                    if !Self::begin_upstream_connect(&self.rt, conn, has_other_conns) {
                                        return false;
                                    }
                                    if !rem.is_empty() {
                                        if let Some(proto) = conn.inspection.inspect_client(&rem) {
                                            self.rt.emit_blocked(proto);
                                            return false;
                                        }
                                        if conn.upstream_connected
                                            && !conn.upstream_shut_wr
                                            && conn.c2u_pending() == 0
                                        {
                                            let mut off = 0usize;
                                            if let Some(ref mut u) = conn.upstream {
                                                while off < rem.len() {
                                                    match u.write(&rem[off..]) {
                                                        Ok(0) => return false,
                                                        Ok(w) => {
                                                            counters.in_bytes += w as u64;
                                                            off += w;
                                                        }
                                                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                                                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                                            c2u_blocked = true;
                                                            break;
                                                        }
                                                        Err(_) => return false,
                                                    }
                                                }
                                            }
                                            if off < rem.len() {
                                                conn.push_c2u(&rem[off..]);
                                                break;
                                            }
                                        } else {
                                            conn.push_c2u(&rem);
                                        }
                                    }
                                    if !conn.upstream_connected {
                                        break;
                                    }
                                }
                                Err(msg) if msg.starts_with("incomplete") => continue,
                                Err(_) => return false,
                            }
                        } else {
                            if let Some(proto) = conn.inspection.inspect_client(chunk) {
                                self.rt.emit_blocked(proto);
                                return false;
                            }
                            if conn.upstream_connected && !conn.upstream_shut_wr && conn.c2u_pending() == 0 {
                                let mut off = 0usize;
                                if let Some(ref mut u) = conn.upstream {
                                    while off < chunk.len() {
                                        match u.write(&chunk[off..]) {
                                            Ok(0) => return false,
                                            Ok(w) => {
                                                counters.in_bytes += w as u64;
                                                off += w;
                                            }
                                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                                c2u_blocked = true;
                                                break;
                                            }
                                            Err(_) => return false,
                                        }
                                    }
                                }
                                if off < chunk.len() {
                                    conn.push_c2u(&chunk[off..]);
                                    break;
                                }
                            } else {
                                conn.push_c2u(chunk);
                            }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => return false,
                }
            }
        }

        // 3. Read from upstream (also check on just_connected when backend speaks first).
        if is_upstream
            && (readable || hangup || just_connected)
            && conn.upstream_connected
            && !conn.upstream_eof
            && !conn.sockmap_promoted
        {
            let mut read_budget = buf_limit.max(64 * 1024);
            loop {
                if conn.u2c_pending() >= buf_limit || read_budget == 0 {
                    break;
                }
                let Some(ref mut u) = conn.upstream else { break; };
                match u.read(&mut self.scratch) {
                    Ok(0) => {
                        conn.upstream_eof = true;
                        if conn.half_close_deadline.is_none() {
                            conn.half_close_deadline = Some(Instant::now() + self.rt.half_close_timeout);
                        }
                        break;
                    }
                    Ok(n) => {
                        read_budget = read_budget.saturating_sub(n);
                        let chunk = &self.scratch[..n];
                        if let Some(proto) = conn.inspection.inspect_server(chunk) {
                            self.rt.emit_blocked(proto);
                            return false;
                        }
                        if !conn.client_shut_wr && conn.u2c_pending() == 0 {
                            let mut off = 0usize;
                            while off < chunk.len() {
                                match conn.client.write(&chunk[off..]) {
                                    Ok(0) => return false,
                                    Ok(w) => {
                                        counters.out_bytes += w as u64;
                                        off += w;
                                    }
                                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                        u2c_blocked = true;
                                        break;
                                    }
                                    Err(_) => return false,
                                }
                            }
                            if off < chunk.len() {
                                conn.push_u2c(&chunk[off..]);
                                break;
                            }
                        } else {
                            conn.push_u2c(chunk);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => return false,
                }
            }
        }

        // 4. Flush client -> upstream buffer.
        if !c2u_blocked
            && conn.upstream_connected
            && !conn.upstream_shut_wr
            && conn.c2u_pending() > 0
            && (writable || err_or_hup || !is_upstream || just_connected)
        {
            while conn.c2u_pending() > 0 {
                let Some(ref mut u) = conn.upstream else { break; };
                let slice = &conn.c2u_buf[conn.c2u_off..];
                match u.write(slice) {
                    Ok(0) => return false,
                    Ok(w) => {
                        counters.in_bytes += w as u64;
                        conn.consume_c2u(w);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => return false,
                }
            }
        }

        // 5. Flush upstream -> client buffer.
        if !u2c_blocked
            && !conn.client_shut_wr
            && conn.u2c_pending() > 0
            && (writable || err_or_hup || is_upstream)
        {
            while conn.u2c_pending() > 0 {
                let slice = &conn.u2c_buf[conn.u2c_off..];
                match conn.client.write(slice) {
                    Ok(0) => return false,
                    Ok(w) => {
                        counters.out_bytes += w as u64;
                        conn.consume_u2c(w);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => return false,
                }
            }
        }

        // 6. Close immediately on hard socket errors that were not already cleared by read/write above.
        if err_or_hup {
            let fd = if is_upstream { conn.upstream_fd } else { conn.client_fd };
            if fd >= 0 && take_socket_error(fd).unwrap_or(1) != 0 {
                return false;
            }
        }

        // 7. Propagate TCP half-close cleanly once pending buffers are drained.
        if conn.client_eof && conn.c2u_pending() == 0 && conn.upstream_connected && !conn.upstream_shut_wr {
            if let Some(ref u) = conn.upstream {
                let _ = u.shutdown(Shutdown::Write);
            }
            conn.upstream_shut_wr = true;
        }
        if conn.upstream_eof && conn.u2c_pending() == 0 && !conn.client_shut_wr {
            let _ = conn.client.shutdown(Shutdown::Write);
            conn.client_shut_wr = true;
        }

        if conn.is_done() {
            return false;
        }

        // 8. Promote steady-state approved TCP connection pair into kernel BPF SOCKHASH
        //    only when both kernel receive queues are completely drained (FIONREAD == 0).
        Self::try_promote_sockmap(&self.rt, self.sockmap.as_ref(), conn);

        true
    }

    fn sweep_expired(
        &mut self,
        now: Instant,
        mut on_del: impl FnMut(RawFd),
        mut on_sync: impl FnMut(ConnKey, &mut EpollConn, usize) -> bool,
    ) {
        let mut dead = Vec::new();
        let mut connect_timed_out = Vec::new();
        for (idx, slot) in self.conns.slots.iter().enumerate() {
            let Some(ref s) = slot else { continue; };
            let key = ConnKey { idx, gen: s.generation };
            let c = &s.value;
            if c.proxy_rx_deadline.is_some_and(|d| now >= d)
                || c.half_close_deadline.is_some_and(|d| now >= d)
            {
                dead.push(key);
            } else if !c.upstream_connected && c.connect_deadline.is_some_and(|d| now >= d) {
                connect_timed_out.push(key);
            }
        }
        let buf_limit = self.cur_buf_limit();
        let has_other_conns = self.conns.len() > 1;
        for key in connect_timed_out {
            let retry_ok = self.conns.get_mut(key).is_some_and(|c| {
                Self::retry_next_upstream(&self.rt, c, has_other_conns, &mut on_del)
                    && on_sync(key, c, buf_limit)
            });
            if !retry_ok {
                dead.push(key);
            }
        }
        for key in dead {
            self.close_conn(key, &mut on_del);
        }
    }

    fn close_all(&mut self, mut on_del: impl FnMut(RawFd)) {
        for slot in &mut self.conns.slots {
            if let Some(s) = slot.take() {
                Self::teardown_conn(self.sockmap.as_ref(), s.value, &mut on_del);
            }
        }
        self.conns.active = 0;
        self.conns.compact_if_needed();
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn serve_tcp_epoll_sockmap(
    ln: TcpListener,
    wake: Arc<WakePipe>,
    rt: GuardRuntime,
    max_conns: usize,
) {
    use crate::sys::platform::{Epoll, EpollEvent, EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLOUT, EPOLLRDHUP};
    const TOKEN_WAKE: u64 = u64::MAX;
    const TOKEN_LISTENER: u64 = u64::MAX - 1;

    let sync_fd = |epoll: &Epoll, fd: RawFd, cur_mask: &mut u32, desired: u32, tok: u64| -> bool {
        if *cur_mask == desired {
            return true;
        }
        let ok = if desired == 0 {
            epoll.del(fd);
            true
        } else if *cur_mask == 0 {
            epoll.add(fd, desired, tok).is_ok()
        } else {
            epoll.modify(fd, desired, tok).is_ok()
        };
        if ok {
            *cur_mask = desired;
        }
        ok
    };
    let sync_conn = |epoll: &Epoll, key: ConnKey, c: &mut EpollConn, buf_limit: usize| -> bool {
        let interest = EpollProxyState::interest_for(c, buf_limit);
        let c_mask = epoll_mask_for(interest.client_in, interest.client_out, c.sockmap_promoted);
        if !sync_fd(epoll, c.client_fd, &mut c.client_epoll_mask, c_mask, pack_conn_token(key, false)) {
            return false;
        }
        if c.upstream_fd >= 0 {
            let u_mask = epoll_mask_for(interest.upstream_in, interest.upstream_out, c.sockmap_promoted);
            if !sync_fd(epoll, c.upstream_fd, &mut c.upstream_epoll_mask, u_mask, pack_conn_token(key, true)) {
                return false;
            }
        }
        true
    };

    let Ok(epoll) = Epoll::new() else { return; };
    if epoll.add(wake.read_fd(), EPOLLIN | EPOLLERR | EPOLLHUP, TOKEN_WAKE).is_err() { return; }
    if epoll.add(ln.as_raw_fd(), EPOLLIN | EPOLLERR | EPOLLHUP, TOKEN_LISTENER).is_err() { return; }

    let mut state = EpollProxyState::new(rt, max_conns);
    let mut events = [EpollEvent { events: 0, data: 0 }; 256];
    let mut last_sweep = Instant::now();
    let mut accept_backoff_ms: i32 = 0;

    while !state.rt.stop.load(Ordering::Acquire) && !wake.is_woken() {
        let timeout_ms = if state.conns.is_empty() { -1 } else { 250 };
        let count = match epoll.wait(&mut events, timeout_ms) {
            Ok(n) => n,
            Err(_) => break,
        };
        for ev in &events[..count] {
            if state.rt.stop.load(Ordering::Acquire) || wake.is_woken() {
                state.close_all(|fd| epoll.del(fd));
                return;
            }
            let tok = ev.data;
            if tok == TOKEN_WAKE {
                state.close_all(|fd| epoll.del(fd));
                return;
            }
            if tok == TOKEN_LISTENER {
                let outcome = state.accept_new(
                    &ln,
                    |key, conn, buf_limit| sync_conn(&epoll, key, conn, buf_limit),
                    |fd| epoll.del(fd),
                );
                if outcome.fd_exhausted {
                    accept_backoff_ms = next_accept_backoff_ms(accept_backoff_ms);
                    if state.rt.stop.load(Ordering::Acquire) || wake.wait_timeout(accept_backoff_ms) {
                        state.close_all(|fd| epoll.del(fd));
                        return;
                    }
                } else {
                    accept_backoff_ms = 0;
                    if !outcome.accepted_any
                        && (ev.events & (EPOLLERR | EPOLLHUP)) != 0
                        && wake.wait_timeout(25)
                    {
                        state.close_all(|fd| epoll.del(fd));
                        return;
                    }
                }
                continue;
            }
            let (key, is_up) = unpack_conn_token(tok);
            let readable = (ev.events & EPOLLIN) != 0;
            let writable = (ev.events & EPOLLOUT) != 0;
            let rdhup = (ev.events & EPOLLRDHUP) != 0;
            let err_or_hup = (ev.events & (EPOLLHUP | EPOLLERR)) != 0;

            let keep = state.drive_conn(
                key,
                is_up,
                readable,
                writable,
                rdhup,
                err_or_hup,
                |fd| epoll.del(fd),
            );
            if !keep {
                state.close_conn(key, |fd| epoll.del(fd));
            } else {
                let buf_limit = state.cur_buf_limit();
                let sync_ok = state
                    .conns
                    .get_mut(key)
                    .is_some_and(|c| sync_conn(&epoll, key, c, buf_limit));
                if !sync_ok {
                    state.close_conn(key, |fd| epoll.del(fd));
                }
            }
        }
        if !state.conns.is_empty() && last_sweep.elapsed() >= SWEEP_INTERVAL {
            state.sweep_expired(
                Instant::now(),
                |fd| epoll.del(fd),
                |key, conn, buf_limit| sync_conn(&epoll, key, conn, buf_limit),
            );
            last_sweep = Instant::now();
        }
    }
    state.close_all(|fd| epoll.del(fd));
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn serve_tcp_epoll_sockmap(
    ln: TcpListener,
    wake: Arc<WakePipe>,
    rt: GuardRuntime,
    max_conns: usize,
) {
    use crate::sys::{poll_retry, PollFd, POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT};

    let mut state = EpollProxyState::new(rt, max_conns);
    let mut poll_fds: Vec<PollFd> = Vec::with_capacity(64);
    let mut poll_meta: Vec<(ConnKey, bool)> = Vec::with_capacity(64);
    let mut last_sweep = Instant::now();
    let mut accept_backoff_ms: i32 = 0;

    while !state.rt.stop.load(Ordering::Acquire) && !wake.is_woken() {
        poll_fds.clear();
        poll_meta.clear();
        poll_fds.push(PollFd { fd: wake.read_fd(), events: POLLIN, revents: 0 });
        poll_fds.push(PollFd { fd: ln.as_raw_fd(), events: POLLIN, revents: 0 });

        let buf_limit = state.cur_buf_limit();
        for (idx, slot) in state.conns.slots.iter().enumerate() {
            let Some(ref s) = slot else { continue; };
            let key = ConnKey { idx, gen: s.generation };
            let c = &s.value;
            let interest = EpollProxyState::interest_for(c, buf_limit);
            let mut cm = 0i16;
            if interest.client_in { cm |= POLLIN; }
            if interest.client_out { cm |= POLLOUT; }
            if cm != 0 || c.sockmap_promoted {
                poll_fds.push(PollFd { fd: c.client_fd, events: cm, revents: 0 });
                poll_meta.push((key, false));
            }
            if c.upstream_fd >= 0 {
                let mut um = 0i16;
                if interest.upstream_in { um |= POLLIN; }
                if interest.upstream_out { um |= POLLOUT; }
                if um != 0 || c.sockmap_promoted {
                    poll_fds.push(PollFd { fd: c.upstream_fd, events: um, revents: 0 });
                    poll_meta.push((key, true));
                }
            }
        }

        let timeout_ms = if state.conns.is_empty() { -1 } else { 100 };
        let rc = match poll_retry(&mut poll_fds, timeout_ms) {
            Ok(n) => n,
            Err(_) => break,
        };
        if rc > 0 {
            if (poll_fds[0].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) != 0 {
                break;
            }
            let lrev = poll_fds[1].revents;
            if (lrev & POLLNVAL) != 0 {
                break;
            }
            if (lrev & (POLLIN | POLLERR | POLLHUP)) != 0 {
                let outcome = state.accept_new(&ln, |_, _, _| true, |_| {});
                if outcome.fd_exhausted {
                    accept_backoff_ms = next_accept_backoff_ms(accept_backoff_ms);
                    if state.rt.stop.load(Ordering::Acquire) || wake.wait_timeout(accept_backoff_ms) {
                        state.close_all(|_| {});
                        return;
                    }
                } else {
                    accept_backoff_ms = 0;
                    if !outcome.accepted_any
                        && (lrev & (POLLERR | POLLHUP)) != 0
                        && wake.wait_timeout(25)
                    {
                        state.close_all(|_| {});
                        return;
                    }
                }
            }
            for (pos, &(key, is_up)) in poll_meta.iter().enumerate() {
                if state.rt.stop.load(Ordering::Acquire) || wake.is_woken() {
                    state.close_all(|_| {});
                    return;
                }
                let rev = poll_fds[pos + 2].revents;
                if rev == 0 {
                    continue;
                }
                if (rev & POLLNVAL) != 0 {
                    state.close_conn(key, |_| {});
                    continue;
                }
                let readable = (rev & POLLIN) != 0;
                let writable = (rev & POLLOUT) != 0;
                let err_or_hup = (rev & (POLLHUP | POLLERR)) != 0;
                if !state.drive_conn(key, is_up, readable, writable, false, err_or_hup, |_| {}) {
                    state.close_conn(key, |_| {});
                }
            }
        }
        if !state.conns.is_empty() && last_sweep.elapsed() >= SWEEP_INTERVAL {
            state.sweep_expired(Instant::now(), |_| {}, |_, _, _| true);
            last_sweep = Instant::now();
        }
        if state.conns.is_empty() && poll_fds.capacity() > 256 {
            poll_fds = Vec::with_capacity(64);
            poll_meta = Vec::with_capacity(64);
        }
    }
    state.close_all(|_| {});
}

#[cfg(test)]
pub(crate) fn test_drive_connect_transition_and_direct_write(
    rt: GuardRuntime,
    client: TcpStream,
    upstream: TcpStream,
) -> (bool, usize, usize) {
    let _ = client.set_nonblocking(true);
    let _ = upstream.set_nonblocking(true);
    let client_fd = client.as_raw_fd();
    let upstream_fd = upstream.as_raw_fd();
    let proxy_info = ProxyProtocolInfo::from_stream(&client);
    let mut state = EpollProxyState::new(rt, 16);
    let conn = EpollConn {
        client,
        client_fd,
        upstream: Some(upstream),
        upstream_fd,
        #[cfg(target_os = "linux")]
        client_epoll_mask: 0,
        #[cfg(target_os = "linux")]
        upstream_epoll_mask: 0,
        target_idx: 0,
        attempted_mask: 1,
        upstream_connected: false,
        connect_deadline: Some(Instant::now() + CONNECT_TIMEOUT_SINGLE),
        proxy_rx_pending: false,
        proxy_rx_deadline: None,
        proxy_rx_buf: Vec::new(),
        proxy_info,
        proxy_tx_queued: false,
        inspection: ProtocolInspection::new(state.rt.rule.policy),
        c2u_buf: Vec::new(),
        c2u_off: 0,
        u2c_buf: Vec::new(),
        u2c_off: 0,
        client_eof: false,
        upstream_eof: false,
        client_shut_wr: false,
        upstream_shut_wr: false,
        half_close_deadline: None,
        sockmap_promoted: false,
        sockmap_cookies: None,
    };
    let key = state.conns.insert(conn);
    // Simulate upstream connect completion event (is_upstream=true, writable=true) while bytes
    // are already queued in client_fd's kernel sk_receive_queue (and/or upstream_fd).
    let keep = state.drive_conn(key, true, false, true, false, false, |_| {});
    let (c2u_cap, u2c_cap) = state
        .conns
        .get_mut(key)
        .map_or((0, 0), |c| (c.c2u_buf.capacity(), c.u2c_buf.capacity()));
    state.close_all(|_| {});
    (keep, c2u_cap, u2c_cap)
}
