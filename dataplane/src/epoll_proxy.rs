use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::ebpf_sockmap::{configure_justforward_socket, SockmapHandle};
use crate::guard::{
    effective_egress_iface, next_accept_backoff_ms, normalize_target_ip, AttemptedTargets, BackendLoadGuard,
    ConnPermit, FailoverTargets, GuardRuntime, HalfOpenProbeGuard,
};
use crate::inspect::ProtocolInspection;
use crate::proxy_proto::{
    encode_proxy_protocol_stack, parse_proxy_protocol_slice, ProxyProtocolInfo, PROXY_V2_MAX_PAYLOAD,
};
use crate::ratelimit::{RateConsume, RateDirection};
use crate::sys::platform::EventPoller;
use crate::sys::{
    init_poller, set_tcp_keepalive, socket_bytes_readable, start_nonblocking_tcp_connect_with, take_socket_error,
    WakePipe, EV_ERR, EV_HUP, EV_IN, EV_OUT, EV_RDHUP, TOKEN_LISTENER, TOKEN_WAKE,
};

const MAX_CONN_BUF: usize = 256 * 1024;
const MIN_CONN_BUF: usize = 16 * 1024;
const BUF_SHRINK_THRESHOLD: usize = 16 * 1024;
const MAX_PROXY_RX_BUF: usize = PROXY_V2_MAX_PAYLOAD + 16;
const CONNECT_TIMEOUT_SINGLE: Duration = Duration::from_secs(8);
const CONNECT_TIMEOUT_MULTI: Duration = Duration::from_secs(3);
const PROXY_RX_TIMEOUT: Duration = Duration::from_secs(5);
const EPOLL_DNS_COLD_WAIT: Duration = Duration::from_millis(150);
const MAX_SPURIOUS_EPOLLIN_EAGAIN: u8 = 16;

pub(crate) const LINK_NONE: u32 = u32::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct SlabKey {
    pub(crate) idx: usize,
    pub(crate) gen: u32,
}
pub(crate) type ConnKey = SlabKey;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ListLink {
    pub(crate) prev: u32,
    pub(crate) next: u32,
}
impl ListLink {
    pub(crate) const UNLINKED: Self = Self { prev: LINK_NONE, next: LINK_NONE };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ListHead {
    pub(crate) head: u32,
    pub(crate) tail: u32,
}
impl ListHead {
    pub(crate) const EMPTY: Self = Self { head: LINK_NONE, tail: LINK_NONE };
    #[inline]
    pub(crate) fn head_idx(self) -> Option<usize> {
        (self.head != LINK_NONE).then_some(self.head as usize)
    }
}

struct SlabSlot<T> {
    generation: u32,
    value: T,
}

/// Shared generational slab with hysteresis compaction and O(1) intrusive DLL operations.
pub(crate) struct GenSlab<T> {
    slots: Vec<Option<SlabSlot<T>>>,
    free: Vec<usize>,
    active: usize,
    next_gen: u32,
}
pub(crate) type ConnSlab<T = EpollConn> = GenSlab<T>;

impl<T> GenSlab<T> {
    pub(crate) fn new(cap: usize) -> Self {
        Self { slots: Vec::with_capacity(cap), free: Vec::with_capacity(cap), active: 0, next_gen: 1 }
    }
    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.active
    }
    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.active == 0
    }
    pub(crate) fn insert(&mut self, value: T) -> SlabKey {
        // Keep generation in 1..=(u32::MAX - 2) so packed tokens never collide with TOKEN_WAKE/TOKEN_LISTENER.
        let gen = self.next_gen;
        self.next_gen = if gen >= u32::MAX - 2 { 1 } else { gen + 1 };
        let entry = SlabSlot { generation: gen, value };
        let idx = if let Some(i) = self.free.pop() {
            self.slots[i] = Some(entry);
            i
        } else {
            self.slots.push(Some(entry));
            self.slots.len() - 1
        };
        self.active += 1;
        SlabKey { idx, gen }
    }
    #[inline]
    pub(crate) fn get(&self, key: SlabKey) -> Option<&T> {
        self.slots.get(key.idx)?.as_ref().filter(|s| s.generation == key.gen).map(|s| &s.value)
    }
    #[inline]
    pub(crate) fn get_mut(&mut self, key: SlabKey) -> Option<&mut T> {
        self.slots.get_mut(key.idx)?.as_mut().filter(|s| s.generation == key.gen).map(|s| &mut s.value)
    }
    #[inline]
    pub(crate) fn get_by_idx(&self, idx: usize) -> Option<(SlabKey, &T)> {
        let s = self.slots.get(idx)?.as_ref()?;
        Some((SlabKey { idx, gen: s.generation }, &s.value))
    }
    #[inline]
    pub(crate) fn get_by_idx_mut(&mut self, idx: usize) -> Option<(SlabKey, &mut T)> {
        let s = self.slots.get_mut(idx)?.as_mut()?;
        Some((SlabKey { idx, gen: s.generation }, &mut s.value))
    }
    pub(crate) fn remove(&mut self, key: SlabKey) -> Option<T> {
        self.slots.get(key.idx)?.as_ref().filter(|s| s.generation == key.gen)?;
        let slot = self.slots.get_mut(key.idx)?.take()?;
        self.free.push(key.idx);
        self.active = self.active.saturating_sub(1);
        self.compact_if_needed();
        Some(slot.value)
    }
    pub(crate) fn drain_all(&mut self, mut f: impl FnMut(T)) {
        for slot in &mut self.slots {
            if let Some(s) = slot.take() {
                f(s.value);
            }
        }
        self.active = 0;
        self.compact_if_needed();
    }
    pub(crate) fn compact_if_needed(&mut self) {
        if self.active == 0 {
            self.slots.clear();
            self.free.clear();
            if self.slots.capacity() > 256 {
                (self.slots, self.free) = (Vec::with_capacity(64), Vec::with_capacity(64));
            }
            return;
        }
        if self.slots.len() <= 256 || !matches!(self.slots.last(), Some(None)) || self.active * 4 >= self.slots.len() {
            return;
        }
        while matches!(self.slots.last(), Some(None)) {
            self.slots.pop();
        }
        let n = self.slots.len();
        self.free.retain(|&i| i < n);
        if self.slots.capacity() > 512 && n * 4 < self.slots.capacity() {
            self.slots.shrink_to_fit();
        }
        if self.free.capacity() > 512 && self.free.len() * 4 < self.free.capacity() {
            self.free.shrink_to_fit();
        }
    }
    #[inline]
    fn is_linked(list: ListHead, idx: usize, l: ListLink) -> bool {
        l.prev != LINK_NONE || l.next != LINK_NONE || list.head == idx as u32
    }
    #[inline]
    fn slot_link(&mut self, idx: u32, link: fn(&mut T) -> &mut ListLink) -> Option<&mut ListLink> {
        self.slots.get_mut(idx as usize).and_then(Option::as_mut).map(|s| link(&mut s.value))
    }
    pub(crate) fn list_push_tail(&mut self, list: &mut ListHead, idx: usize, link: fn(&mut T) -> &mut ListLink) {
        let (idx_u32, old_tail) = (idx as u32, list.tail);
        let Some(l) = self.slot_link(idx_u32, link) else {
            return;
        };
        if Self::is_linked(*list, idx, *l) {
            return;
        }
        *l = ListLink { prev: old_tail, next: LINK_NONE };
        if old_tail != LINK_NONE {
            if let Some(tl) = self.slot_link(old_tail, link) {
                tl.next = idx_u32;
            }
        } else {
            list.head = idx_u32;
        }
        list.tail = idx_u32;
    }
    pub(crate) fn list_unlink(&mut self, list: &mut ListHead, idx: usize, link: fn(&mut T) -> &mut ListLink) {
        let Some(l) = self.slot_link(idx as u32, link) else {
            return;
        };
        if !Self::is_linked(*list, idx, *l) {
            return;
        }
        let ListLink { prev, next } = std::mem::replace(l, ListLink::UNLINKED);
        if prev != LINK_NONE {
            if let Some(p) = self.slot_link(prev, link) {
                p.next = next;
            }
        } else {
            list.head = next;
        }
        if next != LINK_NONE {
            if let Some(n) = self.slot_link(next, link) {
                n.prev = prev;
            }
        } else {
            list.tail = prev;
        }
    }
    pub(crate) fn list_move_to_tail(&mut self, list: &mut ListHead, idx: usize, link: fn(&mut T) -> &mut ListLink) {
        if list.tail != idx as u32 {
            self.list_unlink(list, idx, link);
            self.list_push_tail(list, idx, link);
        }
    }
    /// Pops expired entries from the head of a monotonic intrusive deadline queue in O(1 + k_expired).
    pub(crate) fn pop_expired_from_list(
        &mut self,
        list: &mut ListHead,
        now: Instant,
        link: fn(&mut T) -> &mut ListLink,
        deadline_of: impl Fn(&T) -> Option<Instant>,
        out: &mut Vec<SlabKey>,
    ) -> usize {
        let mut count = 0usize;
        while let Some(idx) = list.head_idx() {
            let Some((key, val)) = self.get_by_idx(idx) else {
                break;
            };
            if !deadline_of(val).is_some_and(|d| now >= d) {
                break;
            }
            self.list_unlink(list, idx, link);
            out.push(key);
            count += 1;
        }
        count
    }
}

#[inline]
pub(crate) fn per_conn_buf_limit(active_conns: usize, max_conns: usize) -> usize {
    let budget = max_conns.saturating_mul(32 * 1024).clamp(4 * 1024 * 1024, 128 * 1024 * 1024);
    (budget / active_conns.max(1).saturating_mul(2)).clamp(MIN_CONN_BUF, MAX_CONN_BUF)
}

#[inline]
pub(crate) fn fds_drained_for_sockmap(client_fd: RawFd, upstream_fd: RawFd) -> bool {
    client_fd >= 0
        && upstream_fd >= 0
        && socket_bytes_readable(client_fd).ok() == Some(0)
        && socket_bytes_readable(upstream_fd).ok() == Some(0)
}

#[inline]
pub(crate) fn epoll_mask_for(readable: bool, writable: bool, sockmap_promoted: bool) -> u32 {
    if sockmap_promoted {
        // Keep EV_IN armed alongside EV_ERR|EV_HUP|EV_RDHUP: successful BPF kernel redirects never
        // wake EPOLLIN (0 userspace wakeups), while any pre-register TOCTOU or SK_PASS fallback
        // packet in psock->ingress_msg immediately wakes userspace for clean FIFO drain.
        EV_IN | EV_ERR | EV_HUP | EV_RDHUP
    } else if !readable && !writable {
        0
    } else {
        EV_ERR | EV_HUP | if readable { EV_IN | EV_RDHUP } else { 0 } | if writable { EV_OUT } else { 0 }
    }
}

pub(crate) fn connect_tcp_upstream(addr: SocketAddr, mark: u32, iface: &str) -> io::Result<(TcpStream, bool)> {
    let norm = SocketAddr::new(normalize_target_ip(addr.ip()), addr.port());
    let eff_iface = effective_egress_iface(norm.ip(), iface);
    connect_tcp_with_fallback(norm, mark, eff_iface)
}

pub(crate) fn connect_tcp_with_fallback(norm: SocketAddr, mark: u32, eff_iface: &str) -> io::Result<(TcpStream, bool)> {
    let dial =
        |ifn: &str| start_nonblocking_tcp_connect_with(norm, |fd| configure_justforward_socket(fd, mark, ifn, true));
    dial(eff_iface).or_else(|e| if !eff_iface.is_empty() { dial("") } else { Err(e) })
}

#[inline]
pub(crate) fn pack_conn_token(key: ConnKey, is_upstream: bool) -> u64 {
    ((key.gen as u64) << 32) | (((key.idx as u64) & 0x7fff_ffff) << 1) | u64::from(is_upstream)
}

#[inline]
pub(crate) fn unpack_conn_token(tok: u64) -> (ConnKey, bool) {
    (ConnKey { idx: ((tok >> 1) & 0x7fff_ffff) as usize, gen: (tok >> 32) as u32 }, (tok & 1) != 0)
}

/// Non-blocking single read retrying EINTR: `Ok(Some(n))` (`0`=EOF), `Ok(None)` (`WouldBlock`), `Err(())` (close).
fn read_stream_nb(mut stream: &TcpStream, scratch: &mut [u8], dir: &mut PipeDir) -> Result<Option<usize>, ()> {
    loop {
        match stream.read(scratch) {
            Ok(n) => return Ok(Some(n)),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                dir.eagain_drained = true;
                return Ok(None);
            }
            Err(_) => return Err(()),
        }
    }
}

/// Non-blocking write loop: `Ok(written)` on completion, `Err((written, blocked))` on WouldBlock/error.
fn write_slice_nb(mut stream: &TcpStream, data: &[u8]) -> Result<usize, (usize, bool)> {
    let mut off = 0usize;
    while off < data.len() {
        match stream.write(&data[off..]) {
            Ok(0) => return Err((off, false)),
            Ok(w) => off += w,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Err((off, true)),
            Err(_) => return Err((off, false)),
        }
    }
    Ok(off)
}

struct IoCtx<'a>(RateDirection, &'a GuardRuntime, &'a mut u64, &'a mut Option<Instant>, Instant);

/// Unifies per-direction buffering, pacing, PROXY header accounting, EOF & half-close state.
#[derive(Default)]
struct PipeDir {
    buf: Vec<u8>,
    off: usize,
    pace_until: Option<Instant>,
    hdr_rem: u8,
    eof: bool,
    shut_wr: bool,
    eagain_drained: bool,
    spurious_eagain: u8,
}

impl PipeDir {
    #[inline]
    fn len(&self) -> usize {
        self.buf.len().saturating_sub(self.off)
    }
    #[inline]
    fn is_empty(&self) -> bool {
        self.off >= self.buf.len()
    }
    #[inline]
    fn clear_buf(&mut self) {
        (self.buf, self.off) = (Vec::new(), 0);
    }
    #[inline]
    fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }
    fn prepend(&mut self, prefix: &[u8]) {
        if self.is_empty() {
            return self.push(prefix);
        }
        let mut combined = Vec::with_capacity(prefix.len() + self.len());
        combined.extend_from_slice(prefix);
        combined.extend_from_slice(&self.buf[self.off..]);
        (self.buf, self.off) = (combined, 0);
    }
    /// Writes `data` with rate-limiting & uncounted PROXY header prefix.
    /// Returns `None` on close, `Some((written, blocked, paced))` otherwise.
    fn write_paced(&mut self, stream: &TcpStream, data: &[u8], ctx: &mut IoCtx<'_>) -> Option<(usize, bool, bool)> {
        let mut off = 0usize;
        while off < data.len() {
            let rem = &data[off..];
            let (slice, is_hdr, refund_cap) = if self.hdr_rem > 0 {
                (&rem[..usize::from(self.hdr_rem).min(rem.len())], true, None)
            } else {
                match ctx.1.rates.try_consume(ctx.0, rem.len()) {
                    RateConsume::Closed => return None,
                    RateConsume::Wait(wait) => {
                        let until = ctx.4 + wait;
                        self.pace_until = Some(until);
                        *ctx.3 = Some(ctx.3.map_or(until, |p| p.min(until)));
                        return Some((off, false, true));
                    }
                    RateConsume::Unlimited => (rem, false, None),
                    RateConsume::Allowed(b) => (&rem[..b], false, Some(b)),
                }
            };
            let (w, blocked) = match write_slice_nb(stream, slice) {
                Ok(w) => (w, false),
                Err((w, blk)) => {
                    if let Some(cap) = refund_cap {
                        ctx.1.rates.refund(ctx.0, cap - w);
                    }
                    if !blk {
                        return None;
                    }
                    (w, true)
                }
            };
            if is_hdr {
                self.hdr_rem = self.hdr_rem.saturating_sub(w as u8);
            } else {
                *ctx.2 += w as u64;
            }
            off += w;
            if blocked {
                return Some((off, true, false));
            }
        }
        Some((off, false, false))
    }
    fn relay(
        &mut self,
        dst: Option<&TcpStream>,
        chunk: &[u8],
        blocked: &mut bool,
        ctx: &mut IoCtx<'_>,
    ) -> Option<bool> {
        let Some(s) = dst.filter(|_| !self.shut_wr && self.is_empty()) else {
            self.push(chunk);
            return Some(false);
        };
        let (written, blk, paced) = self.write_paced(s, chunk, ctx)?;
        *blocked |= blk;
        if written < chunk.len() {
            self.push(&chunk[written..]);
            return Some(true);
        }
        Some(paced)
    }
    fn flush_if(&mut self, trigger: bool, blocked: bool, dst: Option<&TcpStream>, ctx: &mut IoCtx<'_>) -> bool {
        if !trigger || blocked || self.shut_wr || self.pace_until.is_some() || self.is_empty() {
            return true;
        }
        let Some(dst) = dst else {
            return true;
        };
        let mut tmp = std::mem::take(&mut self.buf);
        let Some((written, _, _)) = self.write_paced(dst, &tmp[self.off..], ctx) else {
            return false;
        };
        self.off = (self.off + written).min(tmp.len());
        if self.off == tmp.len() {
            self.off = 0;
        } else {
            if self.off >= BUF_SHRINK_THRESHOLD {
                tmp.drain(..self.off);
                self.off = 0;
            }
            self.buf = tmp;
        }
        true
    }
    #[inline]
    fn try_half_close(&mut self, dst: Option<&TcpStream>) {
        if self.eof && self.is_empty() && !self.shut_wr {
            if let Some(s) = dst {
                let _ = s.shutdown(Shutdown::Write);
                self.shut_wr = true;
            }
        }
    }
}

struct UpstreamConn {
    stream: TcpStream,
    target_addr: SocketAddr,
    target_idx: usize,
    targets: Arc<FailoverTargets>,
    _load_guard: BackendLoadGuard,
    probe_guard: Option<HalfOpenProbeGuard>,
    connect_started: Instant,
    connecting: Option<(usize, Instant)>, // Some((addr_sub_idx, deadline)) while non-blocking connect is in flight
}

impl UpstreamConn {
    #[inline]
    fn connected_stream(&self) -> Option<&TcpStream> {
        self.connecting.is_none().then_some(&self.stream)
    }
}

const Q_NONE: u8 = 0;
const Q_PROXY: u8 = 1;
const Q_CONNECT: u8 = 2;

pub(crate) struct EpollConn {
    client: TcpStream,
    peer_addr: SocketAddr,
    _permit: ConnPermit,
    targets: Arc<FailoverTargets>,
    upstream: Option<UpstreamConn>,
    client_mask: u32,
    upstream_mask: u32,
    attempted: AttemptedTargets,
    proxy_rx: Option<(Instant, Vec<u8>)>,
    proxy_info: ProxyProtocolInfo,
    inspection: ProtocolInspection,
    c2u: PipeDir,
    u2c: PipeDir,
    half_close_deadline: Option<Instant>,
    sockmap_cookies: Option<(u64, u64)>,
    sockmap_active: bool,
    sockmap_failed: bool,
    phase_queue: u8,
    phase_link: ListLink,
    half_close_link: ListLink,
}

impl EpollConn {
    #[inline]
    fn phase_link_mut(&mut self) -> &mut ListLink {
        &mut self.phase_link
    }
    #[inline]
    fn half_close_link_mut(&mut self) -> &mut ListLink {
        &mut self.half_close_link
    }
    #[inline]
    fn connected_upstream(&self) -> Option<&TcpStream> {
        self.upstream.as_ref().and_then(UpstreamConn::connected_stream)
    }
    #[inline]
    fn arm_half_close(&mut self, now: Instant, timeout: Duration) -> bool {
        if self.half_close_deadline.is_none() {
            self.half_close_deadline = Some(now + timeout);
            true
        } else {
            false
        }
    }
    fn can_promote_sockmap(&self, rt: &GuardRuntime) -> bool {
        !self.sockmap_failed
            && !self.sockmap_active
            && self.sockmap_cookies.is_none()
            && self.connected_upstream().is_some()
            && self.proxy_rx.is_none()
            && self.c2u.is_empty()
            && !self.c2u.eof
            && self.c2u.eagain_drained
            && self.u2c.is_empty()
            && !self.u2c.eof
            && self.u2c.eagain_drained
            && !rt.rates.has_limit(RateDirection::In)
            && !rt.rates.has_limit(RateDirection::Out)
            && self.inspection.can_promote_client_fastpath()
            && self.inspection.can_promote_server_fastpath()
    }
}

struct CounterFlush<'a>(&'a AtomicU64, &'a AtomicU64, u64, u64);
impl Drop for CounterFlush<'_> {
    fn drop(&mut self) {
        if self.2 > 0 {
            self.0.fetch_add(self.2, Ordering::Relaxed);
        }
        if self.3 > 0 {
            self.1.fetch_add(self.3, Ordering::Relaxed);
        }
    }
}

struct EpollProxyState {
    poller: EventPoller,
    rt: GuardRuntime,
    sockmap: Option<SockmapHandle>,
    listener_local: Option<SocketAddr>,
    max_conns: usize,
    conns: ConnSlab<EpollConn>,
    phase_queues: [ListHead; 2], // [0]=proxy_rx, [1]=connect
    half_close_queue: ListHead,
    pace_heap: BinaryHeap<Reverse<(Instant, ConnKey)>>,
    scratch: Vec<u8>,
}

const SCRATCH_BUF_LEN: usize = 64 * 1024;

impl Drop for EpollProxyState {
    fn drop(&mut self) {
        let (sockmap, poller) = (self.sockmap.as_ref(), &mut self.poller);
        self.conns.drain_all(|c| Self::teardown_conn(sockmap, c, poller));
    }
}

impl EpollProxyState {
    fn new(poller: EventPoller, rt: GuardRuntime, listener_local: Option<SocketAddr>, max_conns: usize) -> Self {
        let sockmap = rt
            .rule
            .is_justforward_sockmap()
            .then(|| SockmapHandle::open(&rt.rule.sockhash_map_path, &rt.rule.sock_meta_map_path).ok())
            .flatten();
        let cap = max_conns.max(1);
        Self {
            poller,
            rt,
            sockmap,
            listener_local,
            max_conns: cap,
            conns: ConnSlab::new(cap.min(64)),
            phase_queues: [ListHead::EMPTY; 2],
            half_close_queue: ListHead::EMPTY,
            pace_heap: BinaryHeap::new(),
            scratch: Vec::new(),
        }
    }
    #[inline]
    fn cur_buf_limit(&self) -> usize {
        per_conn_buf_limit(self.conns.len().max(1), self.max_conns)
    }

    fn sync_conn(poller: &mut EventPoller, key: ConnKey, c: &mut EpollConn, bl: usize) -> bool {
        let (sm, conn) = (c.sockmap_active, c.connected_upstream().is_some());
        let (ci, co, ui, uo) = if sm {
            (false, false, false, false)
        } else {
            (
                !c.c2u.eof && c.c2u.pace_until.is_none() && (c.proxy_rx.is_some() || (conn && c.c2u.len() < bl)),
                !c.u2c.shut_wr && !c.u2c.is_empty() && c.u2c.pace_until.is_none(),
                conn && !c.u2c.eof && c.u2c.pace_until.is_none() && c.u2c.len() < bl,
                c.upstream.is_some() && (!conn || (!c.c2u.shut_wr && !c.c2u.is_empty() && c.c2u.pace_until.is_none())),
            )
        };
        poller.sync(c.client.as_raw_fd(), &mut c.client_mask, epoll_mask_for(ci, co, sm), pack_conn_token(key, false))
            && c.upstream.as_ref().is_none_or(|u| {
                poller.sync(
                    u.stream.as_raw_fd(),
                    &mut c.upstream_mask,
                    epoll_mask_for(ui, uo, sm),
                    pack_conn_token(key, true),
                )
            })
    }

    fn teardown_conn(sockmap: Option<&SockmapHandle>, mut c: EpollConn, poller: &mut EventPoller) {
        if c.client_mask != 0 {
            poller.del(c.client.as_raw_fd());
        }
        if let Some(ref u) = c.upstream {
            if c.upstream_mask != 0 {
                poller.del(u.stream.as_raw_fd());
            }
        }
        if let (Some(sm), Some((cc, uc))) = (sockmap, c.sockmap_cookies.take()) {
            sm.unregister_pair(cc, uc);
        }
        if let Some(ref u) = c.upstream {
            let _ = u.stream.shutdown(Shutdown::Both);
        }
        let _ = c.client.shutdown(Shutdown::Both);
    }

    fn set_phase_queue(&mut self, idx: usize, target: u8) {
        let Some(cur) = self.conns.get_by_idx(idx).map(|(_, c)| c.phase_queue) else {
            return;
        };
        if cur == target {
            return;
        }
        if cur != Q_NONE {
            self.conns.list_unlink(&mut self.phase_queues[(cur - 1) as usize], idx, EpollConn::phase_link_mut);
        }
        if target != Q_NONE {
            self.conns.list_push_tail(&mut self.phase_queues[(target - 1) as usize], idx, EpollConn::phase_link_mut);
        }
        if let Some((_, c)) = self.conns.get_by_idx_mut(idx) {
            c.phase_queue = target;
        }
    }

    fn sync_or_close(&mut self, key: ConnKey) {
        let bl = self.cur_buf_limit();
        if !self.conns.get_mut(key).is_some_and(|c| Self::sync_conn(&mut self.poller, key, c, bl)) {
            self.close_conn(key);
        }
    }

    fn close_conn(&mut self, key: ConnKey) {
        if self.conns.get(key).is_some() {
            self.set_phase_queue(key.idx, Q_NONE);
            self.conns.list_unlink(&mut self.half_close_queue, key.idx, EpollConn::half_close_link_mut);
        }
        if let Some(c) = self.conns.remove(key) {
            Self::teardown_conn(self.sockmap.as_ref(), c, &mut self.poller);
        }
        if self.conns.is_empty() {
            self.pace_heap.clear();
            if self.pace_heap.capacity() > 64 {
                self.pace_heap.shrink_to_fit();
            }
            if !self.scratch.is_empty() {
                self.scratch = Vec::new();
            }
        }
    }

    fn accept_batch(&mut self, ln: &TcpListener, wake: &WakePipe, backoff: &mut i32, err_hup: bool) -> bool {
        let (mut accepted_any, mut fd_exhausted) = (false, false);
        let concrete_local = self.listener_local.filter(|a| !a.ip().is_unspecified());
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
                        io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset
                    ) =>
                {
                    continue
                }
                Err(_) => {
                    fd_exhausted = true;
                    break;
                }
            };
            accepted_any = true;
            let permit = if self.rt.allow_ip(peer.ip(), 1) { self.rt.conn_limiter.try_acquire() } else { None };
            let Some(permit) = permit else {
                let _ = client.shutdown(Shutdown::Both);
                continue;
            };
            if client.set_nonblocking(true).is_err() {
                continue;
            }
            set_tcp_keepalive(&client);
            configure_justforward_socket(client.as_raw_fd(), self.rt.rule.mark_value, "", false);
            self.rt.traffic_conns.0.fetch_add(1, Ordering::Relaxed);
            let mut conn = EpollConn {
                client,
                peer_addr: peer,
                _permit: permit,
                targets: self.rt.targets_snapshot(),
                upstream: None,
                client_mask: 0,
                upstream_mask: 0,
                attempted: AttemptedTargets::default(),
                proxy_rx: self.rt.rule.proxy_protocol_receive.then(|| (Instant::now() + PROXY_RX_TIMEOUT, Vec::new())),
                proxy_info: ProxyProtocolInfo::from_peer(
                    peer,
                    self.rt.rule.proxy_protocol_send.then_some(concrete_local).flatten(),
                ),
                inspection: ProtocolInspection::new(self.rt.rule.policy),
                c2u: PipeDir::default(),
                u2c: PipeDir::default(),
                half_close_deadline: None,
                sockmap_cookies: None,
                sockmap_active: false,
                sockmap_failed: false,
                phase_queue: Q_NONE,
                phase_link: ListLink::UNLINKED,
                half_close_link: ListLink::UNLINKED,
            };
            if conn.proxy_rx.is_none()
                && !Self::begin_upstream_connect(&self.rt, self.listener_local, &mut conn, !self.conns.is_empty(), None)
            {
                let _ = conn.client.shutdown(Shutdown::Both);
                continue;
            }
            let q = if conn.proxy_rx.is_some() {
                Q_PROXY
            } else if conn.upstream.as_ref().is_some_and(|u| u.connecting.is_some()) {
                Q_CONNECT
            } else {
                Q_NONE
            };
            let key = self.conns.insert(conn);
            self.set_phase_queue(key.idx, q);
            self.sync_or_close(key);
        }
        if fd_exhausted {
            *backoff = next_accept_backoff_ms(*backoff);
            return !(self.rt.stop.load(Ordering::Acquire) || wake.wait_timeout(*backoff));
        }
        *backoff = 0;
        !(!accepted_any && err_hup && wake.wait_timeout(25))
    }

    fn begin_upstream_connect(
        rt: &GuardRuntime,
        listener_local: Option<SocketAddr>,
        conn: &mut EpollConn,
        has_other: bool,
        retry_same: Option<(usize, usize, Option<HalfOpenProbeGuard>)>,
    ) -> bool {
        let client_ip = conn.proxy_info.source_ip.or(Some(conn.peer_addr.ip()));
        let targets = Arc::clone(&conn.targets);
        let max_attempts = targets.len().max(1);
        let timeout = if max_attempts > 1 { CONNECT_TIMEOUT_MULTI } else { CONNECT_TIMEOUT_SINGLE };
        let cold_wait = if has_other { Duration::ZERO } else { EPOLL_DNS_COLD_WAIT };
        let mut next_cand = retry_same.and_then(|(t, s, pg)| match targets.hostname_addr_at(t, s) {
            Some(a) => Some((a, t, s, pg)),
            None => {
                conn.attempted.insert(t);
                targets.mark_failed(t);
                drop(pg);
                None
            }
        });

        for _ in 0..max_attempts.saturating_add(4) {
            let (addr, target_idx, sub_idx, mut probe_guard) = match next_cand.take() {
                Some(v) => v,
                None => match targets.resolve_next_addr_for_connect(client_ip, &conn.attempted, &rt.stop, cold_wait) {
                    Some((a, t, pg)) => (a, t, 0, pg),
                    None => return false,
                },
            };
            let connect_started = Instant::now();
            let Ok((stream, connected)) = connect_tcp_upstream(addr, rt.rule.mark_value, &rt.rule.interface_name)
            else {
                if let Some(alt) = targets.hostname_addr_at(target_idx, sub_idx + 1) {
                    next_cand = Some((alt, target_idx, sub_idx + 1, probe_guard));
                } else {
                    conn.attempted.insert(target_idx);
                    targets.mark_failed(target_idx);
                    drop(probe_guard);
                }
                continue;
            };
            set_tcp_keepalive(&stream);
            let load_guard = targets.acquire_load_guard(target_idx);
            if connected {
                let rtt_us = connect_started.elapsed().as_micros().clamp(1, u64::MAX as u128) as u64;
                targets.record_connect_success(target_idx, rtt_us);
                probe_guard = None;
            }
            conn.upstream_mask = 0;
            conn.upstream = Some(UpstreamConn {
                stream,
                target_addr: addr,
                target_idx,
                targets: Arc::clone(&targets),
                _load_guard: load_guard,
                probe_guard,
                connect_started,
                connecting: (!connected).then(|| (sub_idx, Instant::now() + timeout)),
            });
            if connected {
                Self::queue_outbound_proxy_header(rt, listener_local, conn);
            }
            return true;
        }
        false
    }

    fn retry_next_upstream(&mut self, key: ConnKey) -> bool {
        let has_other = self.conns.len() > 1;
        self.set_phase_queue(key.idx, Q_NONE);
        let Some(conn) = self.conns.get_mut(key) else {
            return false;
        };
        let retry_same = conn.upstream.take().and_then(|u| {
            if conn.upstream_mask != 0 {
                self.poller.del(u.stream.as_raw_fd());
                conn.upstream_mask = 0;
            }
            if let Some((sub, _)) =
                u.connecting.filter(|&(s, _)| u.targets.hostname_addr_at(u.target_idx, s + 1).is_some())
            {
                return Some((u.target_idx, sub + 1, u.probe_guard));
            }
            conn.attempted.insert(u.target_idx);
            u.targets.mark_failed(u.target_idx);
            drop(u.probe_guard);
            None
        });
        let ok = Self::begin_upstream_connect(&self.rt, self.listener_local, conn, has_other, retry_same);
        if ok && conn.upstream.as_ref().is_some_and(|u| u.connecting.is_some()) {
            self.set_phase_queue(key.idx, Q_CONNECT);
        }
        ok
    }

    fn queue_outbound_proxy_header(rt: &GuardRuntime, listener_local: Option<SocketAddr>, conn: &mut EpollConn) {
        if !rt.rule.proxy_protocol_send {
            return;
        }
        let local_addr = conn
            .proxy_info
            .dest_ip
            .is_none()
            .then(|| {
                let l = listener_local.filter(|a| !a.ip().is_unspecified()).or_else(|| conn.client.local_addr().ok());
                if let Some(a) = l {
                    (conn.proxy_info.dest_ip, conn.proxy_info.dest_port) = (Some(a.ip()), a.port());
                }
                l
            })
            .flatten();
        let hdr = encode_proxy_protocol_stack(
            rt.rule.normalized_proxy_version(),
            &conn.proxy_info,
            Some(conn.peer_addr),
            local_addr,
            conn.upstream.as_ref().filter(|u| u.connecting.is_none()).map(|u| u.target_addr),
        );
        if !hdr.is_empty() {
            conn.c2u.hdr_rem = hdr.len as u8;
            conn.c2u.prepend(hdr.as_slice());
        }
    }

    fn drive_conn(&mut self, key: ConnKey, is_up: bool, ev: u32, pace_tick: bool) -> bool {
        let (readable, writable) = ((ev & EV_IN) != 0, (ev & EV_OUT) != 0);
        let (err_or_hup, hangup) = ((ev & (EV_HUP | EV_ERR)) != 0, (ev & (EV_RDHUP | EV_HUP | EV_ERR)) != 0);
        let (bl, has_other, now) = (self.cur_buf_limit(), self.conns.len() > 1, Instant::now());
        let (mut just_conn, mut c2u_blk, mut u2c_blk, mut arm_hc) = (false, false, false, false);
        let (mut enq_conn, mut unlink_phase, mut new_pace) = (false, false, [None, None]);

        // 1. Finish pending non-blocking connect (fail fast into retry_next_upstream before main relay).
        if is_up {
            if let Some(conn) = self.conns.get_mut(key) {
                if let Some(u) = conn.upstream.as_mut().filter(|u| u.connecting.is_some()) {
                    if take_socket_error(u.stream.as_raw_fd()).ok() == Some(0) {
                        let rtt_us = u.connect_started.elapsed().as_micros().clamp(1, u64::MAX as u128) as u64;
                        u.connecting = None;
                        // Mark target healthy BEFORE releasing HalfOpenProbeGuard so concurrent
                        // connections see recovered state instead of launching a duplicate probe.
                        u.targets.record_connect_success(u.target_idx, rtt_us);
                        u.probe_guard = None;
                        (unlink_phase, just_conn) = (true, true);
                        Self::queue_outbound_proxy_header(&self.rt, self.listener_local, conn);
                    } else {
                        return self.retry_next_upstream(key);
                    }
                }
            }
        }

        if self.scratch.len() < SCRATCH_BUF_LEN {
            self.scratch.resize(SCRATCH_BUF_LEN, 0);
        }

        let mut ctrs = CounterFlush(&self.rt.traffic_in.0, &self.rt.traffic_out.0, 0, 0);
        {
            let Some(conn) = self.conns.get_mut(key) else {
                return false;
            };
            if conn.sockmap_active && (readable || hangup) {
                // Demote to userspace relay by disabling metadata redirect ONLY; keep sockets in
                // SOCKHASH until teardown_conn so Linux does not invoke sk_psock_drop() on live fds
                // (which would drop psock->ingress_msg bytes and desync copied_seq -> EPOLLIN spin).
                conn.sockmap_active = false;
                conn.sockmap_failed = true;
                if let (Some(sm), Some((cc, uc))) = (self.sockmap.as_ref(), conn.sockmap_cookies) {
                    sm.disable_redirect(cc, uc);
                }
            }
            if pace_tick {
                for p in [&mut conn.c2u.pace_until, &mut conn.u2c.pace_until] {
                    if p.is_some_and(|t| now >= t) {
                        *p = None;
                    }
                }
            }

            // 2. Read from client.
            if ((!is_up && (readable || hangup)) || just_conn)
                && !conn.c2u.eof
                && !conn.sockmap_active
                && conn.c2u.pace_until.is_none()
            {
                if !is_up && readable {
                    conn.c2u.eagain_drained = false;
                }
                let mut budget = bl.max(64 * 1024);
                let mut read_any = false;
                while conn.proxy_rx.is_some() || (conn.c2u.len() < bl && budget > 0 && conn.c2u.pace_until.is_none()) {
                    let n = match read_stream_nb(&conn.client, &mut self.scratch, &mut conn.c2u) {
                        Ok(Some(0)) => {
                            if conn.proxy_rx.is_some() {
                                return false;
                            }
                            conn.c2u.eof = true;
                            conn.c2u.spurious_eagain = 0;
                            conn.inspection.on_client_eof();
                            arm_hc |= conn.arm_half_close(now, self.rt.half_close_timeout);
                            break;
                        }
                        Ok(Some(n)) => {
                            read_any = true;
                            conn.c2u.spurious_eagain = 0;
                            n
                        }
                        Ok(None) => {
                            if !read_any && !is_up && (readable || hangup) {
                                conn.c2u.spurious_eagain = conn.c2u.spurious_eagain.saturating_add(1);
                                if conn.c2u.spurious_eagain >= MAX_SPURIOUS_EPOLLIN_EAGAIN {
                                    return false;
                                }
                            }
                            break;
                        }
                        Err(()) => return false,
                    };
                    budget = budget.saturating_sub(n);
                    let mut parsed_buf: Option<(Vec<u8>, usize)> = None;
                    if let Some((_, ref mut buf)) = conn.proxy_rx {
                        if buf.len().saturating_add(n) > MAX_PROXY_RX_BUF {
                            return false;
                        }
                        buf.extend_from_slice(&self.scratch[..n]);
                        match parse_proxy_protocol_slice(buf) {
                            Ok(p) => {
                                if p.consumed && p.info.source_ip.is_some() {
                                    conn.proxy_info = p.info;
                                }
                                let rem_off = buf.len().saturating_sub(p.remainder.len());
                                let old = conn.proxy_rx.take().map_or_else(Vec::new, |(_, b)| b);
                                unlink_phase = true;
                                if !Self::begin_upstream_connect(&self.rt, self.listener_local, conn, has_other, None) {
                                    return false;
                                }
                                enq_conn = conn.upstream.as_ref().is_some_and(|u| u.connecting.is_some());
                                parsed_buf = Some((old, rem_off));
                            }
                            Err(m) if m.starts_with("incomplete") => continue,
                            Err(_) => return false,
                        }
                    }
                    let payload = parsed_buf.as_ref().map_or(&self.scratch[..n], |(b, o)| &b[*o..]);
                    if !payload.is_empty() {
                        if let Some(proto) = conn.inspection.inspect_client(payload) {
                            self.rt.emit_blocked(proto);
                            return false;
                        }
                        let up = conn.upstream.as_ref().and_then(UpstreamConn::connected_stream);
                        let mut ctx = IoCtx(RateDirection::In, &self.rt, &mut ctrs.2, &mut new_pace[0], now);
                        match conn.c2u.relay(up, payload, &mut c2u_blk, &mut ctx) {
                            Some(true) => break,
                            Some(false) => {}
                            None => return false,
                        }
                    }
                    if parsed_buf.is_some()
                        && (conn.connected_upstream().is_none() || c2u_blk || conn.c2u.pace_until.is_some())
                    {
                        break;
                    }
                }
            }

            // 3. Read from upstream.
            if is_up
                && (readable || hangup || just_conn)
                && conn.connected_upstream().is_some()
                && !conn.u2c.eof
                && !conn.sockmap_active
                && conn.u2c.pace_until.is_none()
            {
                if readable {
                    conn.u2c.eagain_drained = false;
                }
                let mut budget = bl.max(64 * 1024);
                let mut read_any = false;
                while conn.u2c.len() < bl && budget > 0 && conn.u2c.pace_until.is_none() {
                    let Some(u) = conn.upstream.as_ref().and_then(UpstreamConn::connected_stream) else {
                        break;
                    };
                    let n = match read_stream_nb(u, &mut self.scratch, &mut conn.u2c) {
                        Ok(Some(0)) => {
                            conn.u2c.eof = true;
                            conn.u2c.spurious_eagain = 0;
                            arm_hc |= conn.arm_half_close(now, self.rt.half_close_timeout);
                            break;
                        }
                        Ok(Some(n)) => {
                            read_any = true;
                            conn.u2c.spurious_eagain = 0;
                            n
                        }
                        Ok(None) => {
                            if !read_any && !just_conn && (readable || hangup) {
                                conn.u2c.spurious_eagain = conn.u2c.spurious_eagain.saturating_add(1);
                                if conn.u2c.spurious_eagain >= MAX_SPURIOUS_EPOLLIN_EAGAIN {
                                    return false;
                                }
                            }
                            break;
                        }
                        Err(()) => return false,
                    };
                    budget = budget.saturating_sub(n);
                    let chunk = &self.scratch[..n];
                    if let Some(proto) = conn.inspection.inspect_server(chunk) {
                        self.rt.emit_blocked(proto);
                        return false;
                    }
                    let mut ctx = IoCtx(RateDirection::Out, &self.rt, &mut ctrs.3, &mut new_pace[1], now);
                    match conn.u2c.relay(Some(&conn.client), chunk, &mut u2c_blk, &mut ctx) {
                        Some(true) => break,
                        Some(false) => {}
                        None => return false,
                    }
                }
            }

            // 4 & 5. Flush client->upstream and upstream->client buffers.
            let up = conn.upstream.as_ref().and_then(UpstreamConn::connected_stream);
            if !conn.c2u.flush_if(
                writable || err_or_hup || !is_up || just_conn || pace_tick,
                c2u_blk,
                up,
                &mut IoCtx(RateDirection::In, &self.rt, &mut ctrs.2, &mut new_pace[0], now),
            ) || !conn.u2c.flush_if(
                writable || err_or_hup || is_up || pace_tick,
                u2c_blk,
                Some(&conn.client),
                &mut IoCtx(RateDirection::Out, &self.rt, &mut ctrs.3, &mut new_pace[1], now),
            ) {
                return false;
            }

            // 6. Close immediately on EV_ERR (prevents level-triggered EPOLLERR spin even if SO_ERROR==0)
            //    or EV_HUP with a non-zero pending socket error.
            if (ev & EV_ERR) != 0
                || ((ev & EV_HUP) != 0
                    && (if is_up {
                        conn.upstream.as_ref().map(|u| u.stream.as_raw_fd())
                    } else {
                        Some(conn.client.as_raw_fd())
                    })
                    .is_some_and(|f| take_socket_error(f).unwrap_or(1) != 0))
            {
                return false;
            }

            // 7. Propagate TCP half-close & close when finished.
            conn.c2u.try_half_close(conn.upstream.as_ref().and_then(UpstreamConn::connected_stream));
            conn.u2c.try_half_close(Some(&conn.client));
            if (conn.c2u.eof && conn.u2c.eof && conn.c2u.is_empty() && conn.u2c.is_empty())
                || (conn.c2u.shut_wr && conn.u2c.shut_wr)
            {
                return false;
            }

            // 8. Promote steady-state approved TCP pair into kernel BPF SOCKHASH.
            // Never call unregister_pair() on a live socket after register_pair(): doing so invokes
            // sk_psock_drop() on Linux 6.x+, discarding any pending psock->ingress_msg bytes without
            // advancing tp->copied_seq and causing an infinite 100% CPU EPOLLIN->EAGAIN spin.
            // Keeping EV_IN armed ensures any pre-register TOCTOU or SK_PASS packet immediately
            // wakes userspace, disables metadata redirect cleanly, and drains via tcp_bpf_recvmsg.
            if let Some(sm) = self.sockmap.as_ref().filter(|_| conn.can_promote_sockmap(&self.rt)) {
                let cfd = conn.client.as_raw_fd();
                if let Some(ufd) =
                    conn.upstream.as_ref().map(|u| u.stream.as_raw_fd()).filter(|&u| fds_drained_for_sockmap(cfd, u))
                {
                    match sm.register_pair(cfd, ufd, u32::try_from(self.rt.rule.rule_id.max(0)).unwrap_or(0)) {
                        Ok(cookies) => {
                            conn.sockmap_cookies = Some(cookies);
                            conn.sockmap_active = true;
                            conn.c2u.clear_buf();
                            conn.u2c.clear_buf();
                        }
                        Err(_) => conn.sockmap_failed = true,
                    }
                }
            }
        }

        drop(ctrs);
        if unlink_phase || enq_conn {
            self.set_phase_queue(key.idx, if enq_conn { Q_CONNECT } else { Q_NONE });
        }
        if arm_hc {
            self.conns.list_push_tail(&mut self.half_close_queue, key.idx, EpollConn::half_close_link_mut);
        }
        for until in new_pace.into_iter().flatten() {
            self.pace_heap.push(Reverse((until, key)));
        }
        true
    }

    fn step_conn(&mut self, key: ConnKey, is_up: bool, ev: u32, pace_tick: bool) {
        if self.drive_conn(key, is_up, ev, pace_tick) {
            self.sync_or_close(key);
        } else {
            self.close_conn(key);
        }
    }

    /// O(1 + k_expired) maintenance for monotonic deadline queues + due rate-pacing timers.
    fn drive_timers(&mut self, now: Instant) {
        let mut dead = Vec::new();
        self.conns.pop_expired_from_list(
            &mut self.phase_queues[0],
            now,
            EpollConn::phase_link_mut,
            |c| c.proxy_rx.as_ref().map(|p| p.0),
            &mut dead,
        );
        self.conns.pop_expired_from_list(
            &mut self.half_close_queue,
            now,
            EpollConn::half_close_link_mut,
            |c| c.half_close_deadline,
            &mut dead,
        );
        for key in dead.drain(..) {
            self.close_conn(key);
        }
        self.conns.pop_expired_from_list(
            &mut self.phase_queues[1],
            now,
            EpollConn::phase_link_mut,
            |c| c.upstream.as_ref()?.connecting.map(|x| x.1),
            &mut dead,
        );
        for key in dead {
            if self.retry_next_upstream(key) {
                self.sync_or_close(key);
            } else {
                self.close_conn(key);
            }
        }
        while let Some(&Reverse((when, key))) = self.pace_heap.peek() {
            if when > now {
                break;
            }
            self.pace_heap.pop();
            if self.conns.get(key).is_some_and(|c| {
                c.c2u.pace_until.is_some_and(|t| now >= t) || c.u2c.pace_until.is_some_and(|t| now >= t)
            }) {
                self.step_conn(key, false, 0, true);
            }
        }
    }

    fn next_wait_timeout_ms(&mut self) -> i32 {
        let head_dl = |h: ListHead, f: fn(&EpollConn) -> Option<Instant>| {
            h.head_idx().and_then(|i| self.conns.get_by_idx(i)).and_then(|(_, c)| f(c))
        };
        let mut earliest = [
            head_dl(self.phase_queues[0], |c| c.proxy_rx.as_ref().map(|p| p.0)),
            head_dl(self.phase_queues[1], |c| c.upstream.as_ref()?.connecting.map(|x| x.1)),
            head_dl(self.half_close_queue, |c| c.half_close_deadline),
        ]
        .into_iter()
        .flatten()
        .min();
        while let Some(&Reverse((when, key))) = self.pace_heap.peek() {
            if self.conns.get(key).is_some_and(|c| c.c2u.pace_until == Some(when) || c.u2c.pace_until == Some(when)) {
                earliest = Some(earliest.map_or(when, |cur| cur.min(when)));
                break;
            }
            self.pace_heap.pop();
        }
        earliest.map_or(-1, |dl| {
            let now = Instant::now();
            if dl <= now {
                0
            } else {
                dl.saturating_duration_since(now).as_millis().clamp(1, 60_000) as i32
            }
        })
    }
}

pub(crate) fn serve_tcp_epoll(ln: TcpListener, wake: Arc<WakePipe>, rt: GuardRuntime, max_conns: usize) {
    let Ok(poller) = init_poller(wake.read_fd(), ln.as_raw_fd()) else {
        return;
    };
    let mut state = EpollProxyState::new(poller, rt, ln.local_addr().ok(), max_conns);
    let (mut events, mut backoff) = ([(0u64, 0u32); 256], 0i32);

    while !state.rt.stop.load(Ordering::Acquire) && !wake.is_woken() {
        let timeout = state.next_wait_timeout_ms();
        let Ok(count) = state.poller.wait(&mut events, timeout) else {
            break;
        };
        for &(tok, ev) in &events[..count] {
            if state.rt.stop.load(Ordering::Acquire) || wake.is_woken() || tok == TOKEN_WAKE {
                return;
            }
            if tok == TOKEN_LISTENER {
                if !state.accept_batch(&ln, &wake, &mut backoff, (ev & (EV_ERR | EV_HUP)) != 0) {
                    return;
                }
                continue;
            }
            let (key, is_up) = unpack_conn_token(tok);
            state.step_conn(key, is_up, ev, false);
        }
        if !state.conns.is_empty() {
            state.drive_timers(Instant::now());
        }
    }
}

#[cfg(test)]
pub(crate) fn verify_spurious_epollin_and_sockmap_demotion_for_test() -> Result<(), String> {
    use crate::guard::GuardRuntimeInner;
    use crate::protocol::GuardRuleSpec;

    let ln = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let addr = ln.local_addr().map_err(|e| e.to_string())?;
    let mut peer_c = TcpStream::connect(addr).map_err(|e| e.to_string())?;
    let (client, client_peer) = ln.accept().map_err(|e| e.to_string())?;
    let up_ln = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let up_addr = up_ln.local_addr().map_err(|e| e.to_string())?;
    let upstream = TcpStream::connect(up_addr).map_err(|e| e.to_string())?;
    let (mut peer_u, _) = up_ln.accept().map_err(|e| e.to_string())?;
    client.set_nonblocking(true).map_err(|e| e.to_string())?;
    upstream.set_nonblocking(true).map_err(|e| e.to_string())?;

    let rule = GuardRuleSpec {
        rule_id: 9991,
        listen_port: addr.port(),
        target_ip: "127.0.0.1".into(),
        target_port: up_addr.port(),
        protocol: "tcp".into(),
        ..Default::default()
    };
    let rt = GuardRuntimeInner::new_for_test(rule);
    let targets = rt.targets_snapshot();
    let load_guard = targets.acquire_load_guard(0);
    let permit = rt.conn_limiter.try_acquire().ok_or_else(|| "permit".to_string())?;
    let poller = EventPoller::new().map_err(|e| e.to_string())?;
    let mut state = EpollProxyState::new(poller, rt, Some(addr), 16);
    let key = state.conns.insert(EpollConn {
        client,
        peer_addr: client_peer,
        _permit: permit,
        targets: Arc::clone(&targets),
        upstream: Some(UpstreamConn {
            stream: upstream,
            target_addr: up_addr,
            target_idx: 0,
            targets,
            _load_guard: load_guard,
            probe_guard: None,
            connect_started: Instant::now(),
            connecting: None,
        }),
        client_mask: 0,
        upstream_mask: 0,
        attempted: AttemptedTargets::default(),
        proxy_rx: None,
        proxy_info: ProxyProtocolInfo::default(),
        inspection: ProtocolInspection::new(crate::protocol::ProtocolPolicy::default()),
        c2u: PipeDir::default(),
        u2c: PipeDir::default(),
        half_close_deadline: None,
        sockmap_cookies: Some((111, 222)),
        sockmap_active: true,
        sockmap_failed: false,
        phase_queue: Q_NONE,
        phase_link: ListLink::UNLINKED,
        half_close_link: ListLink::UNLINKED,
    });

    // 1. EV_IN on a promoted sockmap conn must permanently demote redirect (sockmap_active=false,
    //    sockmap_failed=true) while preserving sockmap_cookies for teardown_conn (no live sk_psock_drop).
    if !state.drive_conn(key, false, EV_IN, false) {
        return Err("first EV_IN unexpectedly closed conn".into());
    }
    {
        let c = state.conns.get(key).ok_or_else(|| "conn missing after demote".to_string())?;
        if c.sockmap_active || !c.sockmap_failed || c.sockmap_cookies != Some((111, 222)) || c.c2u.spurious_eagain != 1
        {
            return Err("unexpected sockmap demotion state".into());
        }
    }

    // 2. Spurious EV_IN -> EAGAIN up to MAX-1 tolerates transient races, and a real byte read resets it.
    for expected in 2..MAX_SPURIOUS_EPOLLIN_EAGAIN {
        if !state.drive_conn(key, false, EV_IN, false) {
            return Err(format!("closed early at spurious count {expected}"));
        }
        let got = state.conns.get(key).map(|c| c.c2u.spurious_eagain);
        if got != Some(expected) {
            return Err(format!("spurious count mismatch: got={got:?} expected={expected}"));
        }
    }
    peer_c.write_all(b"ok").map_err(|e| e.to_string())?;
    let cfd = state.conns.get(key).map(|c| c.client.as_raw_fd()).ok_or_else(|| "conn missing".to_string())?;
    for _ in 0..50 {
        if socket_bytes_readable(cfd).unwrap_or(0) >= 2 {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    if !state.drive_conn(key, false, EV_IN, false) {
        return Err("closed during real payload read".into());
    }
    if state.conns.get(key).map(|c| c.c2u.spurious_eagain) != Some(0) {
        return Err("real readable payload did not reset spurious_eagain".into());
    }
    let mut got = [0u8; 2];
    peer_u.read_exact(&mut got).map_err(|e| e.to_string())?;
    if &got != b"ok" {
        return Err("upstream payload mismatch".into());
    }

    // 3. MAX consecutive spurious EV_IN -> EAGAIN wakeups must close the desynced connection to prevent 100% CPU spin.
    for _ in 0..(MAX_SPURIOUS_EPOLLIN_EAGAIN - 1) {
        if !state.drive_conn(key, false, EV_IN, false) {
            return Err("closed before MAX_SPURIOUS_EPOLLIN_EAGAIN".into());
        }
    }
    if state.drive_conn(key, false, EV_IN, false) {
        return Err("16th consecutive spurious EV_IN->EAGAIN did not close conn".into());
    }
    Ok(())
}
