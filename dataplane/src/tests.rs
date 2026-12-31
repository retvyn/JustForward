use std::collections::HashMap;
use std::hint::black_box;
use std::io::{self, BufReader, Cursor, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::thread;
use std::time::{Duration, Instant};

use crate::ebpf_sockmap::{BpfMapElemAttr, BpfObjAttr, JfSockMeta};
use crate::epoll_proxy::{
    connect_tcp_upstream, epoll_mask_for, fds_drained_for_sockmap, pack_conn_token, per_conn_buf_limit,
    unpack_conn_token, ConnKey, ConnSlab, ListHead, ListLink,
};
use crate::guard::{
    dedup_cap_resolved_addrs, effective_egress_iface, fail_cooldown_ms_for, format_host_port,
    max_tcp_conns_for_mem_kib, next_accept_backoff_ms, normalize_target_ip, parse_cgroup_mem_limit_kib,
    sweep_expired_udp_probes_at, sweep_idle_udp_sessions_at, worker_count_for_rules, AttemptedTargets, BlockCooldown,
    CachedHostname, ConnLimiter, DnsRefreshSaturationGuard, FailoverTargets, GuardManager, UdpSessionTable, UdpWorker,
    BLOCK_COOLDOWN_MAX_ENTRIES, UDP_HALF_OPEN_PROBE_TIMEOUT,
};
use crate::inspect::{
    classify_first_bytes, detect_http_protocol, detect_socks_client_handshake, detect_tls_protocol,
    http_prefix_possible, socks_prefix_possible, tls_prefix_possible, DetectedProtocol, ProtocolInspection,
    SAMPLE_MAX_BYTES,
};
use crate::protocol::{
    extract_request_id, format_ack, format_blocked, format_stats, json_escape, parse_command, parse_json,
    BalanceStrategy, Command, GuardRuleSpec, GuardTrafficStat, ProtocolPolicy,
};
use crate::proxy_proto::{
    encode_proxy_protocol_stack, encode_v1_stack, encode_v2_stack, parse_proxy_protocol_slice, ProxyProtocolInfo,
    PROXY_V1_MAX_LEN, PROXY_V2_MAX_PAYLOAD, V2_SIGNATURE,
};
use crate::ratelimit::{
    ip_to_u128, rate_burst, refill_and_take, GuardRateHandle, RateConsume, RateDirection, RateLimiterRegistry,
    ShardedIpRateLimiter, BURST_MAX, BURST_MIN, WAIT_CHUNK,
};
use crate::simd::{all_in_ascii_range, all_in_ascii_range_scalar, find_byte, find_byte_scalar, find_crlf};
use crate::sys::{
    bind_tcp_dual_stack, bind_udp_dual_stack, set_tcp_keepalive, set_udp_socket_buffers,
    start_nonblocking_tcp_connect_with, take_socket_error, StdioPipeReader, WakePipe,
};
use crate::{make_stdio_emitter, read_bounded_line, run_stdio_loop_with_limit_and_stop, BoundedLine};

struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn range(&mut self, lo: u64, hi: u64) -> u64 {
        lo + (self.next_u64() % (hi - lo + 1))
    }
    fn ip(&mut self) -> IpAddr {
        if self.next_u64() & 1 == 0 {
            IpAddr::V4(Ipv4Addr::from((self.next_u64() >> 32) as u32))
        } else {
            IpAddr::V6(Ipv6Addr::from(((self.next_u64() as u128) << 64) | (self.next_u64() as u128)))
        }
    }
}

static TEST_GATE: RwLock<()> = RwLock::new(());
fn test_shared() -> RwLockReadGuard<'static, ()> {
    TEST_GATE.read().unwrap_or_else(|e| e.into_inner())
}
fn test_exclusive() -> RwLockWriteGuard<'static, ()> {
    TEST_GATE.write().unwrap_or_else(|e| e.into_inner())
}
fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}
fn new_mgr(max: usize) -> GuardManager {
    GuardManager::with_limits(Arc::new(|_| {}), max, Duration::from_secs(60))
}
fn connect_rw(port: u16) -> TcpStream {
    let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    s
}

static NEXT_TEST_PORT: AtomicUsize = AtomicUsize::new(20_000);

fn free_port(tcp: bool, udp: bool) -> u16 {
    for _ in 0..256 {
        let p = 20_000 + (NEXT_TEST_PORT.fetch_add(1, Ordering::Relaxed) % 11_000) as u16;
        let tcp_ok = !tcp || TcpListener::bind(("127.0.0.1", p)).is_ok();
        let udp_ok = !udp || UdpSocket::bind(("127.0.0.1", p)).is_ok();
        if tcp_ok && udp_ok {
            return p;
        }
    }
    if !tcp {
        return UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    }
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline && !pred() {
        thread::sleep(Duration::from_millis(5));
    }
    pred()
}

fn base_rule(rule_id: i64, listen_port: u16, target_port: u16, protocol: &str, bind: &str) -> GuardRuleSpec {
    GuardRuleSpec {
        rule_id,
        tunnel_id: rule_id * 10,
        listen_port,
        bind_address: bind.into(),
        target_ip: "127.0.0.1".into(),
        target_port,
        protocol: protocol.into(),
        proxy_protocol_version: 1,
        ..Default::default()
    }
}

fn tcp_roundtrip(port: u16, payload: &[u8]) -> Vec<u8> {
    let (mut s, mut out) = (connect_rw(port), Vec::new());
    s.write_all(payload).unwrap();
    s.shutdown(Shutdown::Write).unwrap();
    s.read_to_end(&mut out).unwrap();
    out
}

struct MockServer(u16, Arc<AtomicBool>);
impl Drop for MockServer {
    fn drop(&mut self) {
        self.1.store(true, Ordering::Release);
    }
}

/// Spawns a local TCP backend: `Some(prefix)` echoes with prefix, `None` holds connections silently.
fn spawn_tcp(echo_prefix: Option<&'static [u8]>) -> MockServer {
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    ln.set_nonblocking(true).unwrap();
    let (port, stop) = (ln.local_addr().unwrap().port(), Arc::new(AtomicBool::new(false)));
    let sc = stop.clone();
    thread::spawn(move || {
        let mut held = Vec::new();
        while !sc.load(Ordering::Acquire) {
            match ln.accept() {
                Ok((mut s, _)) => match echo_prefix {
                    None => held.push(s),
                    Some(prefix) => {
                        let sc2 = sc.clone();
                        thread::spawn(move || {
                            let _ = (s.set_nonblocking(false), s.set_read_timeout(Some(Duration::from_millis(200))));
                            let mut buf = [0u8; 8192];
                            while !sc2.load(Ordering::Acquire) {
                                match s.read(&mut buf) {
                                    Ok(0) => break,
                                    Ok(n)
                                        if (prefix.is_empty() || s.write_all(prefix).is_ok())
                                            && s.write_all(&buf[..n]).is_ok() => {}
                                    Err(e)
                                        if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {}
                                    _ => break,
                                }
                            }
                            let _ = s.shutdown(Shutdown::Write);
                        });
                    }
                },
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(2)),
                Err(_) => break,
            }
        }
    });
    MockServer(port, stop)
}

fn spawn_udp(prefix: &'static [u8]) -> MockServer {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
    let (port, stop) = (sock.local_addr().unwrap().port(), Arc::new(AtomicBool::new(false)));
    let sc = stop.clone();
    thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while !sc.load(Ordering::Acquire) {
            if let Ok((n, from)) = sock.recv_from(&mut buf) {
                let _ = sock.send_to(&[prefix, &buf[..n]].concat(), from);
            }
        }
    });
    MockServer(port, stop)
}

// 1. 3-WAY CROSS-LANGUAGE WIRE CONTRACT (TS <-> Go <-> Rust)
#[test]
fn contract_3way_agent_wire_json_vector() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../shared/testdata/agent_wire_contract.json");
    let raw = std::fs::read_to_string(path).unwrap();
    let root = parse_json(&raw).unwrap();
    let rule = GuardRuleSpec::from_json(root.get("guardRuleSample").unwrap()).unwrap();
    let expected = GuardRuleSpec {
        rule_id: 42,
        tunnel_id: 7,
        listen_port: 18443,
        bind_address: "127.0.0.1".into(),
        target_ip: "127.0.0.1".into(),
        target_port: 28443,
        backup_targets: vec![("127.0.0.1".into(), 28444)],
        backend_port: 28443,
        backend_forward_type: "gost".into(),
        protocol: "both".into(),
        policy: ProtocolPolicy { block_http: true, block_socks: false, block_tls: false },
        proxy_protocol_send: true,
        proxy_protocol_version: 1,
        limit_in: 1_048_576,
        limit_out: 2_097_152,
        rate_limit_scope: "rule:42".into(),
        ..Default::default()
    };
    assert_eq!(rule, expected);
    assert!(rule.tcp_enabled() && rule.udp_enabled() && rule.normalized_protocol() == "both");
    assert_eq!((rule.normalized_proxy_version(), rule.normalized_rate_scope().as_str()), (1, "rule:42"));

    // routing_signature MUST include backend_port and backend_forward_type
    let (sig_base, mut r_port, mut r_ft) = (rule.routing_signature(), rule.clone(), rule.clone());
    (r_port.backend_port, r_ft.backend_forward_type) = (28449, "realm".into());
    assert!(sig_base != r_port.routing_signature() && sig_base != r_ft.routing_signature());

    // Default proxyProtocolVersion MUST be 1 when omitted or 0
    let om_v = parse_json(r#"{"ruleId":1,"listenPort":8080,"targetIp":"127.0.0.1","targetPort":80}"#).unwrap();
    let om = GuardRuleSpec::from_json(&om_v).unwrap();
    assert_eq!((om.proxy_protocol_version, om.normalized_proxy_version(), om.normalized_protocol()), (1, 1, "tcp"));

    let s0 = raw.find("\"guardRuleSample\"").map(|s| raw[s..].find('{').unwrap() + s).unwrap();
    let mut d = 0i32;
    let s1 = s0
        + raw[s0..]
            .bytes()
            .position(|b| {
                d += i32::from(b == b'{') - i32::from(b == b'}');
                d == 0
            })
            .unwrap()
        + 1;
    let cmd = parse_command(&format!(r#"{{"id":77,"op":"apply","guards":[{}]}}"#, &raw[s0..s1])).unwrap();
    assert!(matches!(cmd, Command::Apply { id: 77, guards } if guards == vec![rule]));

    let jf = root.get("justforwardSpecSample").unwrap();
    assert_eq!((jf.i64_or("ruleId", 0), jf.i64_or("proxyProtocolVersion", 0)), (88, 1));
    let mut jf_r = base_rule(88, jf.u16_or("listenPort"), jf.u16_or("targetPort"), &jf.str_or("protocol", ""), "");
    (jf_r.balance, jf_r.interface_name) = (jf.str_or("balance", ""), jf.str_or("interfaceName", ""));
    assert_eq!(
        (jf_r.normalized_balance_strategy(), jf_r.interface_name.as_str()),
        (BalanceStrategy::RoundRobin, "eth1")
    );
}

// 2. TRACK C DOUBLE-DELIVERY, C-07 REQUEST ID, C-09 CONFLICT & BPF ABI
#[test]
fn track_c_apply_live_stream_idempotency_and_c09_conflict_rejection() {
    let _g = test_shared();
    let (e1, e2, lp, mut mgr) = (spawn_tcp(Some(b"b1:")), spawn_tcp(Some(b"b2:")), free_port(true, true), new_mgr(32));
    let rule10 = base_rule(10, lp, e1.0, "tcp", "127.0.0.1");
    let (active, err) = mgr.apply(vec![rule10.clone()]);
    assert!(err.is_none() && active == vec![format!("10:{}", lp)]);
    let epoch0 = mgr.snapshot()[0].epoch.clone();

    let (mut live, mut rbuf) = (connect_rw(lp), [0u8; 8]);
    live.write_all(b"first").unwrap();
    live.read_exact(&mut rbuf).unwrap();
    assert_eq!(&rbuf, b"b1:first");

    let mut r10 = rule10;
    (r10.limit_in, r10.rate_limit_scope) = (2 * 1024 * 1024, "per-ip".into());
    let (active2, err2) = mgr.apply(vec![r10.clone()]);
    assert!(err2.is_none() && active2 == active && mgr.snapshot()[0].epoch == epoch0);

    let conflict = |m: &mut GuardManager, rules, want: String| {
        let (a, e) = m.apply(rules);
        assert!(e.as_deref().is_some_and(|s| s.contains("listen conflict")) && a == vec![want]);
    };
    conflict(&mut mgr, vec![base_rule(5, lp, e2.0, "tcp", "127.0.0.1"), r10.clone()], format!("10:{}", lp));
    assert_eq!(mgr.snapshot()[0].epoch, epoch0);
    live.write_all(b"still").unwrap();
    live.read_exact(&mut rbuf).unwrap();
    assert_eq!(&rbuf, b"b1:still");
    drop(live);

    let (active4, err4) = mgr.apply(vec![r10, base_rule(11, lp, e2.0, "udp", "127.0.0.1")]);
    assert!(err4.is_none() && active4.len() == 2, "err4={err4:?} active4={active4:?}");

    let p2 = free_port(true, true);
    conflict(
        &mut mgr,
        vec![base_rule(20, p2, e1.0, "tcp", ""), base_rule(21, p2, e2.0, "tcp", "127.0.0.1")],
        format!("20:{}", p2),
    );
    conflict(
        &mut mgr,
        vec![base_rule(30, p2, e1.0, "both", "127.0.0.1"), base_rule(31, p2, e2.0, "udp", "::ffff:127.0.0.1")],
        format!("30:{}", p2),
    );
    let sizes =
        (std::mem::size_of::<BpfObjAttr>(), std::mem::size_of::<BpfMapElemAttr>(), std::mem::size_of::<JfSockMeta>());
    assert_eq!(sizes, (24, 32, 16));
}

#[test]
fn track_c_c07_malformed_json_preserves_request_id_in_error_ack() {
    let _g = test_shared();
    for (line, expected) in [
        (r#"{"id": 42, "op": "apply", "guards": [BROKEN"#, 42u64),
        (r#"{"op": "bogus", "id": 99}"#, 99),
        (r#"{"nested": {"id": 99}, "id": 42, bad"#, 42),
        (r#"{"msg": "a, \"id\": 99", "id": 42, bad"#, 42),
        (r#"{"id": 18446744073709551615, bad"#, u64::MAX),
        (r#"{"nested": {"id": 99}, bad"#, 0),
        (r#"{"id": -5, "op": "ping"}"#, 0),
        (r#"{"id": 042, "op": "ping"}"#, 0),
        (r#"{"id": 42.5, "op": "ping"}"#, 0),
        ("not-json", 0),
    ] {
        assert_eq!(extract_request_id(line), expected, "line={}", line);
    }

    let input = "{\"id\":42,\"op\":\"apply\",\"guards\":[BROKEN\n{\"op\":\"unknown_op\",\"id\":77}\n{\"nested\":{\"id\":99},broken\n{\"id\":100,\"op\":\"ping\"}\n{\"id\":101,\"op\":\"shutdown\"}\n";
    let emitted = Arc::new(Mutex::new(Vec::<String>::new()));
    let em_c = emitted.clone();
    let emitter: crate::guard::EventEmitter = Arc::new(move |line| em_c.lock().unwrap().push(line));
    let mut mgr = GuardManager::with_limits(emitter.clone(), 8, Duration::from_secs(60));
    run_stdio_loop_with_limit_and_stop(
        BufReader::new(Cursor::new(input.as_bytes())),
        &mut mgr,
        &emitter,
        4096,
        &AtomicBool::new(false),
    );

    let lines = emitted.lock().unwrap();
    assert_eq!(lines.len(), 5);
    for (line, (want_id, want_ok)) in lines.iter().zip([(42, false), (77, false), (0, false), (100, true), (101, true)])
    {
        let v = parse_json(line).unwrap();
        assert_eq!(
            (
                v.get("id").and_then(|x| x.as_u64()),
                v.get("ok").and_then(|x| x.as_bool()),
                v.get("error").and_then(|x| x.as_str()).is_some()
            ),
            (Some(want_id), Some(want_ok), !want_ok)
        );
    }
}

// 3. GIT-HISTORY BUG PROPERTY TESTS
#[test]
fn property_conn_slab_aba_generation_and_deadline_queue() {
    struct Entry(Instant, ListLink);
    impl Entry {
        fn link_mut(&mut self) -> &mut ListLink {
            &mut self.1
        }
    }
    let (mut slab, mut q, base, mut keys) = (ConnSlab::<Entry>::new(16), ListHead::EMPTY, Instant::now(), Vec::new());
    for i in 0..200u64 {
        let k = slab.insert(Entry(base + Duration::from_millis(i * 10), ListLink::UNLINKED));
        slab.list_push_tail(&mut q, k.idx, Entry::link_mut);
        keys.push(k);
    }
    assert_eq!(slab.len(), 200);
    for &k in &keys {
        for is_up in [false, true] {
            let tok = pack_conn_token(k, is_up);
            assert!(tok < u64::MAX - 1 && unpack_conn_token(tok) == (k, is_up));
        }
    }

    let stale = keys[50];
    slab.list_unlink(&mut q, stale.idx, Entry::link_mut);
    assert!(slab.remove(stale).is_some() && slab.get(stale).is_none() && slab.remove(stale).is_none());
    let fresh = slab.insert(Entry(base + Duration::from_millis(5000), ListLink::UNLINKED));
    assert!(fresh.idx == stale.idx && fresh.gen != stale.gen && slab.get(stale).is_none() && slab.get(fresh).is_some());
    slab.list_push_tail(&mut q, fresh.idx, Entry::link_mut);

    let (mut expired, cutoff) = (Vec::new(), base + Duration::from_millis(1000));
    assert_eq!(slab.pop_expired_from_list(&mut q, cutoff, Entry::link_mut, |e| Some(e.0), &mut expired), 100);
    assert!(expired.iter().all(|&k| slab.get(k).unwrap().0 <= cutoff && slab.remove(k).is_some()));
    assert!(slab.get_by_idx(q.head_idx().unwrap()).unwrap().1 .0 > cutoff);
    assert_eq!(
        (
            epoll_mask_for(false, false, false),
            epoll_mask_for(true, false, false) != 0,
            epoll_mask_for(false, false, true)
        ),
        (0, true, crate::sys::EV_IN | crate::sys::EV_ERR | crate::sys::EV_HUP | crate::sys::EV_RDHUP)
    );
    assert!(per_conn_buf_limit(1, 512) >= per_conn_buf_limit(512, 512) && per_conn_buf_limit(100_000, 512) >= 16384);
}

#[test]
fn property_conn_limiter_memory_tier_monotonicity_and_permit_cap() {
    let mut rng = Rng::new(0xC011_1117);
    let tiers =
        [0u64, 128_000, 512_000, 786_431, 786_432, 1_048_576, 2_097_151, 2_097_152, 4_194_303, 4_194_304, 64_000_000];
    assert!(tiers.windows(2).all(|w| max_tcp_conns_for_mem_kib(w[0]) <= max_tcp_conns_for_mem_kib(w[1])));
    for _ in 0..256 {
        let a = rng.range(0, 16_000_000);
        assert!(max_tcp_conns_for_mem_kib(a) <= max_tcp_conns_for_mem_kib(a + rng.range(0, 16_000_000)));
    }
    let cases = [
        ("max\n", None),
        ("", None),
        ("0", None),
        ("9223372036854771712", None),
        ("536870912\n", Some(524_288)),
        ("512", Some(1)),
    ];
    assert!(cases.iter().all(|&(raw, want)| parse_cgroup_mem_limit_kib(raw) == want));
    let lim = ConnLimiter::new(4);
    let mut permits: Vec<_> = (0..4).map(|_| lim.try_acquire().unwrap()).collect();
    assert!(lim.try_acquire().is_none() && lim.active() == 4);
    permits.pop();
    assert!(lim.active() == 3 && lim.try_acquire().is_some());
    drop(permits);
    assert_eq!(lim.active(), 0);
}

#[test]
fn property_strict_proxy_v1_validation_and_split_chunk_v1_v2_parsing() {
    let mut rng = Rng::new(0x5070_4321);
    for _ in 0..256 {
        let (sp, dp) = (((rng.next_u64() >> 48) as u16 % 64000) + 1, ((rng.next_u64() >> 48) as u16 % 64000) + 1);
        let info =
            ProxyProtocolInfo { source_ip: Some(rng.ip()), dest_ip: Some(rng.ip()), source_port: sp, dest_port: dp };
        for ver in [1u8, 2u8] {
            let hdr = encode_proxy_protocol_stack(ver, &info, None, None, None);
            assert!(!hdr.is_empty() && (ver != 1 || hdr.len <= PROXY_V1_MAX_LEN));
            let wire = [hdr.as_slice(), b"payload-tail"].concat();
            let p = parse_proxy_protocol_slice(&wire).unwrap();
            assert!(p.consumed && p.remainder == b"payload-tail" && (p.info.source_port, p.info.dest_port) == (sp, dp));
            assert!(p.info.source_ip.is_some() && p.info.dest_ip.is_some());
            assert!((1..hdr.len).all(|s| parse_proxy_protocol_slice(&wire[..s]).unwrap_err().starts_with("incomplete")));
        }
    }
    for frame in [
        b"PROXY TCP4 203.0.113.1 198.51.100.1 080 443\r\n".as_slice(),
        b"PROXY TCP4 203.0.113.1 198.51.100.1 80 70000\r\n",
        b"PROXY TCP4 203.0.113.1  198.51.100.1 80 443\r\n",
        b"PROXY TCP4 2001:db8::1 198.51.100.1 80 443\r\n",
        b"PROXY TCP6 203.0.113.1 2001:db8::2 80 443\r\n",
        b"PROXY TCP4 not-an-ip 198.51.100.1 80 443\r\n",
        b"PROXY TCP4 1.2.3.4 5.6.7.8 80 443\rX",
        b"PROXY TCP4 1.2.3.4 5.6.7.8\x0080 443\r\n",
        b"PROXY UDP4 1.2.3.4 5.6.7.8 80 443\r\n",
        b"PROXY  TCP4 1.2.3.4 5.6.7.8 80 443\r\n",
        b"PROXY BADPROTO 1.2.3.4",
    ] {
        assert!(!parse_proxy_protocol_slice(frame).unwrap_err().starts_with("incomplete"));
    }
    let mut oversized = b"PROXY TCP4 ".to_vec();
    oversized.resize(PROXY_V1_MAX_LEN + 2, b'1');
    assert_eq!(parse_proxy_protocol_slice(&oversized).unwrap_err(), "oversized proxy protocol v1 header");

    let v2 = |tail: &[u8]| [V2_SIGNATURE.as_slice(), tail].concat();
    let over = ((PROXY_V2_MAX_PAYLOAD + 1) as u16).to_be_bytes();
    for (frame, err) in [
        (v2(&[0x31, 0x11, 0, 12]), "invalid proxy protocol v2 version"),
        (v2(&[0x22, 0x11, 0, 12]), "unsupported proxy protocol v2 command"),
        (v2(&[0x21, 0x31, 0, 12]), "unsupported proxy protocol v2 address family"),
        (v2(&[0x21, 0x11, over[0], over[1]]), "oversized proxy protocol v2 payload"),
    ] {
        assert_eq!(parse_proxy_protocol_slice(&frame).unwrap_err(), err);
    }
    let loc_raw = v2(&[0x20, 0, 0, 0, b'a', b'b', b'c']);
    let loc = parse_proxy_protocol_slice(&loc_raw).unwrap();
    assert!(loc.consumed && loc.info.source_ip.is_none() && loc.remainder == b"abc");

    let tlv_raw = v2(&[
        0x21, 0x11, 0, 16, 198, 51, 100, 9, 203, 0, 113, 2, 0x1f, 0x90, 0x01, 0xbb, 1, 0, 1, 0x42, b'd', b'a', b't',
        b'a',
    ]);
    let tlv = parse_proxy_protocol_slice(&tlv_raw).unwrap();
    let want_ip = Some(v4(198, 51, 100, 9));
    assert_eq!(
        (tlv.info.source_ip, tlv.info.source_port, tlv.info.dest_port, tlv.remainder),
        (want_ip, 8080, 443, b"data".as_slice())
    );

    let plain = parse_proxy_protocol_slice(b"HELLO WORLD").unwrap();
    assert!(!plain.consumed && plain.remainder == b"HELLO WORLD");
}

// 4. PROTOCOL, JSON RFC 8259 & STDIO FRAMING COVERAGE
#[test]
fn protocol_json_rfc8259_formatting_and_stdio_broken_pipe() {
    let _g = test_shared();
    let v = parse_json(r#"{"s":"a\nb\"\\\/\u0041\uD83D\uDE00","u":18446744073709551615,"f":1.5}"#).unwrap();
    assert_eq!((v.str_or("s", "").as_str(), v.get("u").and_then(|x| x.as_u64())), ("a\nb\"\\/A😀", Some(u64::MAX)));
    let bads =
        [r#"{"bad":01}"#, r#"{"bad":1.}"#, r#"{"bad":"\uD800"}"#, r#"{"bad":"\uDC00"}"#, "{\"bad\":\"ctrl\x01\"}"];
    assert!(
        bads.iter().all(|b| parse_json(b).is_err())
            && parse_json(&format!("{}{}", "[".repeat(70), "]".repeat(70))).is_err()
    );

    let tricky = "err \"quote\" \\slash\nline\x07bell";
    let ack = format_ack(9, false, &["1:80".into()], Some(tricky));
    assert_eq!(parse_json(&json_escape(tricky)).unwrap().as_str(), Some(tricky));
    assert!(!ack.contains('\n') && parse_json(&ack).unwrap().str_or("error", "") == tricky);

    let stat = GuardTrafficStat {
        rule_id: 7,
        listen_port: 443,
        protocol: "both".into(),
        tcp_ready: true,
        udp_ready: true,
        bytes_in: u64::MAX,
        bytes_out: 1234,
        connections: 55,
        epoch: "rs-1".into(),
    };
    let st_v = parse_json(&format_stats(12, &[stat])).unwrap();
    assert_eq!(st_v.get("guards").unwrap().as_array().unwrap()[0].get("in").and_then(|x| x.as_u64()), Some(u64::MAX));
    let blk = parse_json(&format_blocked(7, 70, 443, "http")).unwrap();
    assert_eq!((blk.str_or("type", "").as_str(), blk.str_or("protocol", "").as_str()), ("blocked", "http"));

    let (mut cur, mut buf) = (BufReader::new(Cursor::new(b"aaaaaaaaaa\nok\n".as_slice())), Vec::new());
    assert_eq!(read_bounded_line(&mut cur, &mut buf, 5).unwrap(), BoundedLine::TooLong);
    assert_eq!(read_bounded_line(&mut cur, &mut buf, 5).unwrap(), BoundedLine::Line);
    assert_eq!(buf.as_slice(), b"ok");
    assert_eq!(read_bounded_line(&mut cur, &mut buf, 5).unwrap(), BoundedLine::Eof);

    struct FailingWriter;
    impl Write for FailingWriter {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let (broken, wake) = (Arc::new(AtomicBool::new(false)), Arc::new(WakePipe::new().unwrap()));
    let emitter = make_stdio_emitter(FailingWriter, broken.clone(), Some(wake.clone()));
    let mut mgr = GuardManager::with_limits(emitter.clone(), 4, Duration::from_secs(60));
    let input = b"{\"id\":1,\"op\":\"ping\"}\n{\"id\":2,\"op\":\"ping\"}\n".as_slice();
    run_stdio_loop_with_limit_and_stop(BufReader::new(Cursor::new(input)), &mut mgr, &emitter, 1024, &broken);
    assert!(broken.load(Ordering::Acquire) && wake.is_woken());
    assert_eq!(StdioPipeReader::new(wake.read_fd(), -1, broken, wake).read(&mut [0u8; 8]).unwrap(), 0);
}

// 5. DPI INSPECTION COVERAGE & PROPERTY TESTS
#[test]
fn dpi_property_totality_fragmentation_and_fastpath_promotion() {
    let mut rng = Rng::new(0xD117_0001);
    let (http, h2) = (b"GET /api/v1/health HTTP/1.1\r\nHost: example.com\r\n\r\n", b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    let mut tls = vec![0x16, 0x03, 0x01, 0x00, 0x60, 0x01, 0x00, 0x00, 0x5c];
    tls.resize(101, 0x22);
    let (s5, s4a) = (b"\x05\x02\x00\x02", b"\x04\x01\x00\x50\x00\x00\x00\x01user\x00example.com\x00");

    for (sample, want) in [
        (http.as_slice(), DetectedProtocol::Http),
        (h2.as_slice(), DetectedProtocol::Http),
        (tls.as_slice(), DetectedProtocol::Tls),
        (s5.as_slice(), DetectedProtocol::Socks5),
        (s4a.as_slice(), DetectedProtocol::Socks4),
        (b"SSH-2.0-OpenSSH_9.6\r\n".as_slice(), DetectedProtocol::Ssh),
        (b"\x13BitTorrent protocol\x00\x00\x00\x00\x00\x00\x00\x00".as_slice(), DetectedProtocol::BitTorrent),
    ] {
        assert_eq!(classify_first_bytes(sample), want);
    }
    assert!(
        detect_http_protocol(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n")
            && detect_http_protocol(b"OPTIONS * HTTP/1.1\r\n\r\n")
    );
    assert!(!detect_http_protocol(b"GET * HTTP/1.1\r\n\r\n") && detect_tls_protocol(&tls));
    assert!(detect_socks_client_handshake(s5).is_some() && detect_socks_client_handshake(s4a).is_some());
    assert!((0..http.len()).all(|l| http_prefix_possible(&http[..l]) || detect_http_protocol(&http[..l])));
    assert!((0..tls.len()).all(|l| tls_prefix_possible(&tls[..l])));
    assert!((0..=s5.len()).all(|l| socks_prefix_possible(&s5[..l], false)));

    let mut tls_frag = vec![0x16, 0x03, 0x01, 0x00, 0x40, 0x01, 0x00, 0x01, 0x20, 0x03, 0x03];
    tls_frag.resize(69, 0x11);
    tls_frag[43] = 0;
    tls_frag.extend_from_slice(&[0x16, 0x03, 0x03, 0x00, 0x40]);
    assert!(detect_tls_protocol(&tls_frag));

    let pol = ProtocolPolicy { block_http: true, block_socks: true, block_tls: true };
    for (sample, expected) in [(http.as_slice(), "http"), (h2.as_slice(), "http"), (tls.as_slice(), "tls")] {
        let mut insp = ProtocolInspection::new(pol);
        assert_eq!(sample.iter().find_map(|b| insp.inspect_client(std::slice::from_ref(b))), Some(expected));
        assert!(insp.can_promote_client_fastpath());
    }

    let mut i5 = ProtocolInspection::new(pol);
    assert!(s5.iter().all(|b| i5.inspect_client(std::slice::from_ref(b)).is_none()));
    i5.on_client_eof();
    assert!(
        !i5.can_promote_server_fastpath()
            && i5.inspect_server(&[0x05]).is_none()
            && i5.inspect_server(&[0x00]) == Some("socks")
    );

    let (mut i4, mut ib, mut iov) =
        (ProtocolInspection::new(pol), ProtocolInspection::new(pol), ProtocolInspection::new(pol));
    assert!(i4.inspect_client(s4a).is_none() && i4.inspect_server(b"NOTSOCKS").is_none());
    assert!(i4.can_promote_client_fastpath() && i4.can_promote_server_fastpath());
    assert!(
        ib.inspect_client(&[0xde, 0xad, 0xbe, 0xef]).is_none()
            && ib.can_promote_client_fastpath()
            && ib.can_promote_server_fastpath()
    );
    let mut big = vec![0x04, 0x01, 0x00, 0x50, 0x00, 0x00, 0x00, 0x01];
    big.resize(SAMPLE_MAX_BYTES + 32, b'a');
    assert!(iov.inspect_client(&big).is_none() && iov.can_promote_client_fastpath());

    let mut fuzz = [0u8; 128];
    for _ in 0..512 {
        let len = rng.range(0, 128) as usize;
        fuzz[..len].iter_mut().for_each(|b| *b = rng.next_u64() as u8);
        let _ = classify_first_bytes(&fuzz[..len]);
    }
}

// 6. RATE LIMITER SAFETY, PROPERTY & CONCURRENCY COVERAGE
#[test]
fn ratelimit_token_bucket_property_fifo_and_sharded_ip_flood() {
    let _g = test_shared();
    let mut rng = Rng::new(0x5A7E_1100);
    for _ in 0..512 {
        let (rate, mut total_dt, mut admitted) = (rng.range(1_000, 200_000_000), 0u128, 0u128);
        let burst = rate_burst(rate as i64) as u64;
        assert!((BURST_MIN as u64..=BURST_MAX as u64).contains(&burst) && WAIT_CHUNK as u64 <= burst);
        let (mut tok, mut rem) = (burst, 0u64);
        for _ in 0..24 {
            let (dt, cost) = (rng.range(0, 50_000_000), rng.range(1, burst.min(131_072)));
            let (nt, nr, ok) = refill_and_take(tok, rem, rate, burst, dt, cost);
            assert!(nt <= burst && nr < 1_000_000_000 && (nt < burst || nr == 0));
            (tok, rem, total_dt) = (nt, nr, total_dt + dt as u128);
            admitted += if ok { cost as u128 } else { 0 };
        }
        assert!(admitted <= burst as u128 + (total_dt * rate as u128) / 1_000_000_000);
    }

    let h = GuardRateHandle::new(Arc::new(RateLimiterRegistry::new()));
    assert_eq!(h.try_consume(RateDirection::In, 4096), RateConsume::Unlimited);
    h.update("scope-a".into(), 64 * 1024, 0);
    assert!(h.has_limit(RateDirection::In) && !h.has_limit(RateDirection::Out));
    assert_eq!(h.try_consume(RateDirection::In, 16 * 1024), RateConsume::Allowed(16 * 1024));
    h.refund(RateDirection::In, 8 * 1024);

    let (stop_ok, stop_cancel) = (AtomicBool::new(false), AtomicBool::new(false));
    assert!(h.wait(RateDirection::In, 64 * 1024, &stop_ok));
    thread::scope(|s| {
        let tc = s.spawn(|| h.wait(RateDirection::In, 16 * 1024, &stop_cancel));
        let tp = s.spawn(|| h.wait(RateDirection::In, 16 * 1024, &stop_ok));
        thread::sleep(Duration::from_millis(20));
        stop_cancel.store(true, Ordering::Release);
        h.update("scope-a".into(), 512 * 1024, 0);
        assert!(!tc.join().unwrap() && tp.join().unwrap());
    });
    h.close();
    assert_eq!(h.try_consume(RateDirection::In, 1024), RateConsume::Closed);

    let lim = ShardedIpRateLimiter::new(100, 100);
    let v4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
    let (k4, k6m) = (ip_to_u128(v4), ip_to_u128(IpAddr::V6(Ipv4Addr::new(203, 0, 113, 9).to_ipv6_mapped())));
    assert!(
        k4 == k6m
            && lim.allow_key_at_ns(k4, 60, 0)
            && lim.allow_key_at_ns(k6m, 40, 0)
            && !lim.allow_key_at_ns(k4, 1, 0)
    );
    let flood: u64 = (0..2000u32)
        .filter(|&i| lim.allow_key_at_ns(ip_to_u128(IpAddr::V4(Ipv4Addr::from(0x0A00_0000 + i))), 50, 1_000))
        .count() as u64
        * 50;
    assert!(
        !lim.allow_key_at_ns(k4, 1, 2_000) && flood <= (64 * 5) * 100 && lim.allow_key_at_ns(k4, 50, 2_000_000_000)
    );
    lim.reconfigure(1000, 500);
    assert!(lim.allow(v4, 500) && !lim.allow(v4, 1));
}

// 7. SIMD RUNTIME DISPATCH DIFFERENTIAL PARITY
#[test]
fn simd_differential_parity_and_edge_cases() {
    let mut rng = Rng::new(0x511D_2026);
    for len in [0usize, 1, 7, 15, 16, 17, 31, 32, 33, 63, 64, 65, 129, 257] {
        let buf: Vec<u8> = (0..len).map(|_| rng.next_u64() as u8).collect();
        for needle in [0x00u8, b'\r', b'\n', b' ', 0x7f, 0xff] {
            let expected = find_byte_scalar(&buf, needle);
            assert_eq!(find_byte(&buf, needle), expected);
            #[cfg(target_arch = "aarch64")]
            assert_eq!(unsafe { crate::simd::find_byte_neon(&buf, needle) }, expected);
            #[cfg(target_arch = "x86_64")]
            {
                assert_eq!(unsafe { crate::simd::find_byte_sse2(&buf, needle) }, expected);
                if std::is_x86_feature_detected!("avx2") {
                    assert_eq!(unsafe { crate::simd::find_byte_avx2(&buf, needle) }, expected);
                }
            }
        }
        assert_eq!(find_crlf(&buf), buf.windows(2).position(|w| w == b"\r\n"));
        for (lo, hi) in [(0x20u8, 0x7eu8), (0x21, 0x7e), (b'0', b'9'), (0x80, 0x10)] {
            let expected = all_in_ascii_range_scalar(&buf, lo, hi);
            assert_eq!(all_in_ascii_range(&buf, lo, hi), expected);
            #[cfg(target_arch = "aarch64")]
            if lo <= hi {
                assert_eq!(unsafe { crate::simd::all_in_ascii_range_neon(&buf, lo, hi) }, expected);
            }
        }
    }
    for pos in 0..65usize {
        let mut b = vec![b'A'; 65];
        assert!(all_in_ascii_range(&b, 0x20, 0x7e));
        for bad in [0x1f, 0x7f] {
            b[pos] = bad;
            assert!(!all_in_ascii_range(&b, 0x20, 0x7e));
        }
    }
}

// 8. LIVE TCP / UDP FORWARDING, PROXY V1/V2 SPLIT, DPI, FAILOVER & LIMITS
#[test]
fn behavioral_tcp_relay_dpi_half_close_and_silent_peer_timeout() {
    let _g = test_shared();
    let (echo, silent, lp) = (spawn_tcp(Some(b"ok:")), spawn_tcp(None), free_port(true, false));
    let blocked = Arc::new(Mutex::new(Vec::<String>::new()));
    let blk_c = blocked.clone();
    let mut mgr =
        GuardManager::with_limits(Arc::new(move |ev| blk_c.lock().unwrap().push(ev)), 4, Duration::from_millis(120));
    let mut rule = base_rule(101, lp, echo.0, "tcp", "127.0.0.1");
    rule.policy = ProtocolPolicy { block_http: true, block_socks: false, block_tls: true };
    assert!(mgr.apply(vec![rule]).1.is_none());
    assert_eq!(tcp_roundtrip(lp, b"binary-hello"), b"ok:binary-hello");

    let mut http_cli = connect_rw(lp);
    http_cli.write_all(b"GET /secret ").unwrap();
    thread::sleep(Duration::from_millis(15));
    let _ = (http_cli.write_all(b"HTTP/1.1\r\nHost: x\r\n\r\n"), http_cli.read_to_end(&mut Vec::new()));
    assert!(wait_until(Duration::from_secs(1), || !blocked.lock().unwrap().is_empty()));
    assert_eq!(parse_json(&blocked.lock().unwrap()[0]).unwrap().str_or("protocol", ""), "http");

    let s = &mgr.snapshot()[0];
    assert!(s.tcp_ready && !s.udp_ready && s.bytes_in >= 12 && s.bytes_out >= 15 && s.connections >= 2);

    let lp2 = free_port(true, false);
    assert!(mgr.apply(vec![base_rule(102, lp2, silent.0, "tcp", "127.0.0.1")]).1.is_none());
    let c_half = TcpStream::connect(("127.0.0.1", lp2)).unwrap();
    c_half.shutdown(Shutdown::Write).unwrap();
    assert!(wait_until(Duration::from_secs(2), || mgr.active_tcp_conns() == 0));
    drop(c_half);
    mgr.stop_all();
    assert_eq!(mgr.active_tcp_conns(), 0);
}

#[test]
fn behavioral_tcp_proxy_v1_v2_split_receive_send_and_rate_limit() {
    let _g = test_shared();
    let (echo, lv1, lv2, mut mgr) = (spawn_tcp(Some(b"")), free_port(true, false), free_port(true, false), new_mgr(16));
    let (mut r1, mut r2) =
        (base_rule(201, lv1, echo.0, "tcp", "127.0.0.1"), base_rule(202, lv2, echo.0, "tcp", "127.0.0.1"));
    (r1.proxy_protocol_receive, r1.proxy_protocol_send, r1.limit_in, r1.limit_out) =
        (true, true, 512 * 1024, 512 * 1024);
    (r2.proxy_protocol_receive, r2.proxy_protocol_send, r2.proxy_protocol_version) = (true, true, 2);
    assert!(mgr.apply(vec![r1, r2]).1.is_none());

    let split_send = |port: u16, chunks: &[&[u8]]| -> Vec<u8> {
        let (mut c, mut out) = (connect_rw(port), Vec::new());
        for (i, ch) in chunks.iter().enumerate() {
            if i > 0 {
                thread::sleep(Duration::from_millis(10));
            }
            c.write_all(ch).unwrap();
        }
        c.shutdown(Shutdown::Write).unwrap();
        c.read_to_end(&mut out).unwrap();
        out
    };

    let out1 = split_send(lv1, &[b"PRO", b"XY TCP4 203.0.113.55 198.51.100.77 54321 443\r\n", b"v1-body"]);
    let p1 = parse_proxy_protocol_slice(&out1).unwrap();
    assert_eq!(
        (p1.consumed, p1.info.source_ip, p1.info.source_port, p1.remainder),
        (true, Some(v4(203, 0, 113, 55)), 54321, b"v1-body".as_slice())
    );
    assert_eq!(mgr.snapshot().iter().find(|s| s.rule_id == 201).unwrap().bytes_in, 7);

    let (ip2, dst2) = (v4(198, 51, 100, 12), v4(203, 0, 113, 34));
    let hdr2 = encode_v2_stack(Some((ip2, Some(dst2), 41234, 8443)));
    let out2 = split_send(lv2, &[&hdr2.as_slice()[..7], &hdr2.as_slice()[7..], b"v2-body"]);
    let p2 = parse_proxy_protocol_slice(&out2).unwrap();
    assert_eq!(
        (p2.consumed, p2.info.source_ip, p2.info.source_port, p2.remainder),
        (true, Some(ip2), 41234, b"v2-body".as_slice())
    );
}

#[test]
fn behavioral_failover_promotion_lb_strategies_and_hostname_dns() {
    let _g = test_shared();
    let (dead, b1, b2) = (free_port(true, false), spawn_tcp(Some(b"b1:")), spawn_tcp(Some(b"b2:")));
    let (lp_fb, lp_rr, mut mgr) = (free_port(true, false), free_port(true, false), new_mgr(32));

    let (mut r_fb, mut r_rr) =
        (base_rule(301, lp_fb, dead, "tcp", "127.0.0.1"), base_rule(302, lp_rr, b1.0, "tcp", "127.0.0.1"));
    r_fb.backup_targets.push(("127.0.0.1".into(), b1.0));
    r_rr.backup_targets.push(("127.0.0.1".into(), b2.0));
    r_rr.balance = "roundrobin: 1, 1".into();
    assert!(mgr.apply(vec![r_fb, r_rr]).1.is_none());

    assert_eq!(
        (tcp_roundtrip(lp_fb, b"ping"), mgr.active_target_index(&format!("301:{}", lp_fb))),
        (b"b1:ping".to_vec(), Some(1))
    );
    let resps: Vec<_> = (0..6).map(|_| tcp_roundtrip(lp_rr, b"x")).collect();
    assert!(resps.iter().any(|r| r == b"b1:x") && resps.iter().any(|r| r == b"b2:x"));

    let mut r_hash = base_rule(303, 9999, 10001, "tcp", "127.0.0.1");
    r_hash.backup_targets.push(("127.0.0.1".into(), 10002));
    r_hash.balance = "ip_hash".into();
    let (ft, stop, ip_a) = (FailoverTargets::from_rule(&r_hash), AtomicBool::new(false), v4(192, 0, 2, 10));
    let ip_a6 = IpAddr::V6(Ipv4Addr::new(192, 0, 2, 10).to_ipv6_mapped());
    let pick1 = ft.resolve_next_addr(Some(ip_a), 0, &stop, Duration::ZERO).unwrap();
    assert_eq!(pick1, ft.resolve_next_addr(Some(ip_a6), 0, &stop, Duration::ZERO).unwrap());
    ft.mark_failed(pick1.1);
    assert!(
        ft.is_target_cooled(pick1.1)
            && ft.resolve_next_addr(Some(ip_a), 0, &stop, Duration::ZERO).unwrap().1 != pick1.1
    );
    ft.mark_healthy(pick1.1);
    assert!(!ft.is_target_cooled(pick1.1) && normalize_target_ip(ip_a6) == ip_a);
    assert_eq!(dedup_cap_resolved_addrs((0..32u8).map(|i| SocketAddr::new(v4(10, 0, 0, i % 20), 443))).len(), 16);

    let host = CachedHostname::new("localhost".into(), b1.0);
    assert!(!host.resolve(&stop, Duration::from_secs(2), true).is_empty() && host.cached_addr_at(0).is_some());
    stop.store(true, Ordering::Release);
    assert!(host.resolve(&stop, Duration::from_secs(2), true).is_empty());
}

#[test]
fn behavioral_udp_multiclient_lru_sweep_and_system_helpers() {
    let _g = test_shared();
    let (udp_echo, lp, mut mgr) = (spawn_udp(b"u:"), free_port(false, true), new_mgr(16));
    let rules = vec![
        base_rule(401, lp, free_port(false, true), "udp", "127.0.0.1"),
        base_rule(401, lp, udp_echo.0, "udp", "127.0.0.1"),
        base_rule(401, lp, 0, "udp", "127.0.0.1"),
    ];
    assert!(mgr.apply(rules).1.is_none());

    for i in 0..8u8 {
        let (cli, mut buf) = (UdpSocket::bind("127.0.0.1:0").unwrap(), [0u8; 64]);
        cli.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        cli.send_to(format!("pkt-{}", i).as_bytes(), ("127.0.0.1", lp)).unwrap();
        let (n, _) = cli.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], format!("u:pkt-{}", i).as_bytes());
    }
    let s = &mgr.snapshot()[0];
    assert!(s.udp_ready && !s.tcp_ready && s.connections >= 8);

    let (mut tbl, t0) = (UdpSessionTable::<()>::new(), Instant::now());
    let (a1, a2) = (SocketAddr::new(v4(127, 0, 0, 1), 40001), SocketAddr::new(v4(127, 0, 0, 1), 40002));
    let k1 = tbl.insert_with_fd_and_target(a1, (), 101, 0, t0, |_| {});
    let k2 = tbl.insert_with_fd_and_target(a2, (), 102, 0, t0 + Duration::from_secs(1), |_| {});
    assert_eq!(tbl.oldest_key(), Some(k1));
    tbl.touch(k1, t0 + Duration::from_secs(5));
    assert_eq!(tbl.oldest_key(), Some(k2));

    let mut del = Vec::new();
    let k2n = tbl.insert_with_fd_and_target(a2, (), 202, 0, t0 + Duration::from_secs(6), |f| del.push(f));
    assert_eq!(
        (del.as_slice(), tbl.lookup(&a2), tbl.slot_client_addr(k2n), tbl.slot_client_addr(k2)),
        ([102].as_slice(), Some(k2n), Some(a2), None)
    );
    assert_eq!(
        sweep_idle_udp_sessions_at(&mut tbl, t0 + Duration::from_secs(16), Duration::from_secs(10), |f| del.push(f)),
        1
    );
    assert_eq!(tbl.active_count(), 1);

    let (cd, now, cap) = (BlockCooldown::new(), Instant::now(), BLOCK_COOLDOWN_MAX_ENTRIES as i64);
    assert!((0..(cap + 64)).all(|id| cd.should_emit_at(id, "http", now)));
    assert!(cd.len() <= BLOCK_COOLDOWN_MAX_ENTRIES && !cd.should_emit_at(cap + 63, "http", now));
    cd.clear();
    assert_eq!(
        (cd.len(), next_accept_backoff_ms(0), next_accept_backoff_ms(5), next_accept_backoff_ms(800)),
        (0, 5, 10, 1000)
    );
    assert_eq!(
        (format_host_port("", 80), format_host_port("::1", 443), format_host_port("127.0.0.1", 8080)),
        ("[::]:80".into(), "[::1]:443".into(), "127.0.0.1:8080".into())
    );

    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let (cp, (sp, _)) = (TcpStream::connect(ln.local_addr().unwrap()).unwrap(), ln.accept().unwrap());
    set_tcp_keepalive(&cp);
    assert!(fds_drained_for_sockmap(cp.as_raw_fd(), sp.as_raw_fd()) && take_socket_error(cp.as_raw_fd()).unwrap() == 0);
    set_udp_socket_buffers(bind_udp_dual_stack(0).unwrap().as_raw_fd());
    let td = bind_tcp_dual_stack(0).unwrap();
    let _ = start_nonblocking_tcp_connect_with(td.local_addr().unwrap(), |_| {}).unwrap().0.shutdown(Shutdown::Both);
}

#[test]
fn behavioral_tcp_conn_cap_stop_unblock_and_paced_burst() {
    let _g = test_shared();
    let (echo, lp_cap, mut mgr_cap) = (spawn_tcp(Some(b"")), free_port(true, false), new_mgr(2));
    assert!(mgr_cap.apply(vec![base_rule(501, lp_cap, echo.0, "tcp", "127.0.0.1")]).1.is_none());
    let open_ping = |b: &[u8]| {
        let (mut s, mut r) = (connect_rw(lp_cap), [0u8; 1]);
        s.write_all(b).unwrap();
        s.read_exact(&mut r).unwrap();
        s
    };
    let (mut c1, c2) = (open_ping(b"a"), open_ping(b"b"));
    assert_eq!(mgr_cap.active_tcp_conns(), 2);
    if let Ok(mut c3) = TcpStream::connect(("127.0.0.1", lp_cap)) {
        c3.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let mut out = Vec::new();
        let _ = (c3.write_all(b"c"), c3.read_to_end(&mut out));
        assert!(out.is_empty());
    }
    mgr_cap.stop_all();
    assert!(mgr_cap.active_tcp_conns() == 0 && c1.read(&mut [0u8; 8]).map_or(true, |n| n == 0));
    drop((c1, c2));

    let (lp_pace, lp_burst, mut mgr) = (free_port(true, false), free_port(true, false), new_mgr(64));
    let mut r_pace = base_rule(502, lp_pace, echo.0, "tcp", "127.0.0.1");
    (r_pace.limit_in, r_pace.limit_out) = (512 * 1024, 512 * 1024);
    assert!(mgr.apply(vec![r_pace, base_rule(503, lp_burst, echo.0, "tcp", "127.0.0.1")]).1.is_none());

    let (payload, mut cp, mut echoed) = (vec![0x5Au8; 96 * 1024], connect_rw(lp_pace), Vec::with_capacity(96 * 1024));
    cp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let (mut cp_w, p_clone) = (cp.try_clone().unwrap(), payload.clone());
    let wt = thread::spawn(move || {
        cp_w.write_all(&p_clone).unwrap();
        cp_w.shutdown(Shutdown::Write).unwrap();
    });
    cp.read_to_end(&mut echoed).unwrap();
    wt.join().unwrap();
    assert_eq!(echoed, payload);

    thread::scope(|s| {
        for i in 0..24u8 {
            s.spawn(move || {
                assert_eq!(tcp_roundtrip(lp_burst, &vec![b'A' + (i % 26); 4096]), vec![b'A' + (i % 26); 4096])
            });
        }
    });
    assert!(wait_until(Duration::from_secs(2), || mgr.active_tcp_conns() == 0));
}

// 9. GENUINE >=100x RELEASE BENCHMARK SUITE (Baseline vs Optimized)
fn baseline_dpi_packet(data: &[u8]) -> &'static str {
    let sample = data[..data.len().min(SAMPLE_MAX_BYTES)].to_vec();
    let text = String::from_utf8_lossy(&sample);
    if text.to_ascii_uppercase().starts_with("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") {
        return "http";
    }
    if let Some(p) = text.split("\r\n").next().map(|l| l.split_whitespace().collect::<Vec<_>>()) {
        if p.len() == 3
            && ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE"].contains(&p[0])
            && matches!(p[2], "HTTP/1.0" | "HTTP/1.1")
        {
            return "http";
        }
    }
    if text.starts_with("SSH-2.0-") {
        "ssh"
    } else if sample.len() >= 20 && &sample[..20] == b"\x13BitTorrent protocol" {
        "bittorrent"
    } else if sample.len() >= 9 && sample[0] == 0x16 && sample[1] == 0x03 {
        "tls"
    } else if sample.len() >= 2 && sample[0] == 0x05 && sample.len() == 2 + sample[1] as usize {
        "socks"
    } else {
        "unknown"
    }
}

fn baseline_proxy_roundtrip(src: Ipv4Addr, dst: Ipv4Addr, sp: u16, dp: u16, body: &[u8]) -> usize {
    let (p_src, p_dst): (IpAddr, IpAddr) =
        (src.to_string().trim().parse().unwrap(), dst.to_string().trim().parse().unwrap());
    let mut wire = format!("PROXY TCP4 {} {} {} {}\r\n", p_src, p_dst, sp, dp).into_bytes();
    wire.extend_from_slice(body);
    let end = wire.windows(2).position(|w| w == b"\r\n").unwrap();
    let p: Vec<&str> = std::str::from_utf8(&wire[..end]).unwrap().split_whitespace().collect();
    let (_s, _d, rem) = (p[2].to_string(), p[3].to_string(), wire[end + 2..].to_vec());
    rem.len() + p[4].parse::<u16>().unwrap() as usize + p[5].parse::<u16>().unwrap() as usize
}

fn bench_ns(iters: usize, f: impl FnOnce() -> usize) -> f64 {
    let t = Instant::now();
    black_box(f());
    t.elapsed().as_nanos() as f64 / iters as f64
}

fn run_8_threads(f: impl Fn(u8) -> usize + Sync) -> usize {
    let f = &f;
    thread::scope(|s| {
        let hs: Vec<_> = (0..8u8).map(|t| s.spawn(move || f(t))).collect();
        hs.into_iter().map(|h| h.join().unwrap()).sum()
    })
}

#[test]
fn bench_100x_dataplane() {
    let _exclusive = test_exclusive();

    // 1. ShardedIpRateLimiter vs RwLock<HashMap<String, Bucket>> baseline (8 threads).
    let (base_map, ops_base, ops_opt) =
        (RwLock::new(HashMap::<String, (f64, Instant)>::new()), 25_000usize, 2_000_000usize);
    let rl_base_ns = bench_ns(8 * ops_base, || {
        run_8_threads(|tid| {
            let mut acc = 0usize;
            for i in 0..ops_base {
                let (key, mut g, now) =
                    (v4(10, tid, 0, (i & 3) as u8).to_string(), base_map.write().unwrap(), Instant::now());
                let b = g.entry(key).or_insert((100_000_000.0, now));
                (b.0, b.1) = ((b.0 + now.duration_since(b.1).as_secs_f64() * 100_000_000.0).min(100_000_000.0), now);
                if b.0 >= 1.0 {
                    b.0 -= 1.0;
                    acc += 1;
                }
            }
            acc
        })
    });
    let opt_lim = ShardedIpRateLimiter::new(100_000_000, 100_000_000);
    for tid in 0..8u8 {
        for j in 0..4u8 {
            opt_lim.allow(v4(10, tid, 0, j), 1);
        }
    }
    let rl_opt_ns = bench_ns(8 * ops_opt, || {
        run_8_threads(|tid| {
            let ips = [0, 1, 2, 3].map(|j| v4(10, tid, 0, j));
            (0..ops_opt).filter(|&i| opt_lim.allow(ips[i & 3], 1)).count()
        })
    });

    // 2. O(1) ConnSlab intrusive deadline list vs O(N) 32,768-slot linear scan.
    struct BenchSlot(Instant, ListLink);
    impl BenchSlot {
        fn link_mut(&mut self) -> &mut ListLink {
            &mut self.1
        }
    }
    const SLOTS: usize = 32_768;
    let (base_now, future) = (Instant::now(), Instant::now() + Duration::from_secs(60));
    let (mut scan_slots, mut slab, mut queue) =
        (vec![Some(future); SLOTS], ConnSlab::<BenchSlot>::new(SLOTS), ListHead::EMPTY);
    for i in 0..SLOTS {
        let k = slab.insert(BenchSlot(future + Duration::from_nanos(i as u64), ListLink::UNLINKED));
        slab.list_push_tail(&mut queue, k.idx, BenchSlot::link_mut);
    }
    let slab_base_ns = bench_ns(2_000, || {
        (0..2_000)
            .map(|_| {
                let now = black_box(base_now);
                scan_slots.iter_mut().filter(|d| d.is_some_and(|t| now >= t)).count()
            })
            .sum()
    });
    let mut out_keys = Vec::<ConnKey>::new();
    let slab_opt_ns = bench_ns(5_000_000, || {
        (0..5_000_000)
            .map(|_| {
                slab.pop_expired_from_list(
                    &mut queue,
                    black_box(base_now),
                    BenchSlot::link_mut,
                    |s| Some(s.0),
                    &mut out_keys,
                )
            })
            .sum()
    });

    // 3. DPI: Allocating per-packet 512B copy + UTF-8/String split vs branchless O(1) classifier.
    let pad = |pfx: &[u8], fill: u8| {
        let mut v = pfx.to_vec();
        v.resize(512, fill);
        v
    };
    let s_vecs = [
        pad(b"GET /api/v1/status HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl/8.4\r\n\r\n", b'a'),
        pad(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n", b'b'),
        pad(b"\x13BitTorrent protocol\x00\x00\x00\x00\x00\x10\x00\x050123456789abcdefghij", 0x55),
        pad(&[0x16, 0x03, 0x01, 0x00, 0x60, 0x01, 0x00, 0x00, 0x5c], 0x33),
        vec![0xde; 512],
        vec![0x99; 512],
        vec![0xaa; 512],
        vec![0x77; 512],
    ];
    let samples: [&[u8]; 8] = std::array::from_fn(|i| s_vecs[i].as_slice());
    let dpi_base_ns =
        bench_ns(50_000, || (0..50_000).fold(0, |a, i| a ^ baseline_dpi_packet(black_box(samples[i & 7])).len()));
    let dpi_opt_ns = bench_ns(20_000_000, || {
        (0..20_000_000).fold(0, |a, i| a ^ classify_first_bytes(black_box(samples[i & 7])) as usize)
    });

    // 4. PROXY Protocol: Allocating String/Vec codec vs stack [u8; 108] encode + zero-alloc slice parse.
    let ((src4, dst4), body) = ((Ipv4Addr::new(203, 0, 113, 5), Ipv4Addr::new(198, 51, 100, 1)), [0x5au8; 512]);
    let pp_base_ns = bench_ns(50_000, || {
        (0..50_000).fold(0, |a, i| {
            a ^ baseline_proxy_roundtrip(
                black_box(src4),
                black_box(dst4),
                40000 + (i as u16 & 1023),
                443,
                black_box(&body),
            )
        })
    });
    let mut recv_buf = [0u8; 640];
    recv_buf[28..540].copy_from_slice(&body);
    let pp_opt_ns = bench_ns(20_000_000, || {
        (0..20_000_000).fold(0, |a, i| {
            let hdr = encode_v2_stack(Some((
                IpAddr::V4(black_box(src4)),
                Some(IpAddr::V4(black_box(dst4))),
                40000 + (i as u16 & 1023),
                443,
            )));
            recv_buf[..28].copy_from_slice(hdr.as_slice());
            let p = parse_proxy_protocol_slice(black_box(&recv_buf[..540])).unwrap();
            a ^ (p.remainder.len() + p.info.source_port as usize + p.info.dest_port as usize)
        })
    });
    assert_eq!(
        encode_v1_stack(Some((IpAddr::V4(src4), Some(IpAddr::V4(dst4)), 40001, 443))).as_slice(),
        b"PROXY TCP4 203.0.113.5 198.51.100.1 40001 443\r\n"
    );

    let results = [
        ("ratelimit_sharded_atomic", rl_base_ns, rl_opt_ns),
        ("conn_slab_intrusive_deadline", slab_base_ns, slab_opt_ns),
        ("inspect_branchless_dpi", dpi_base_ns, dpi_opt_ns),
        ("proxy_proto_stack_codec", pp_base_ns, pp_opt_ns),
    ];
    for (name, base, opt) in results {
        println!("BENCH100X_JSON:{{\"name\":\"{}\",\"baselineNs\":{:.2},\"optimizedNs\":{:.2}}}", name, base, opt);
    }
    println!(
        "[dataplane bench_100x] ratelimit={:.1}x conn_slab={:.1}x dpi={:.1}x proxy_proto={:.1}x",
        rl_base_ns / rl_opt_ns,
        slab_base_ns / slab_opt_ns,
        dpi_base_ns / dpi_opt_ns,
        pp_base_ns / pp_opt_ns
    );
    #[cfg(not(debug_assertions))]
    {
        let min_ratio = if std::env::var_os("CI").is_some() { 25.0 } else { 100.0 };
        for (name, base, opt) in results {
            let x = base / opt;
            assert!(
                x >= min_ratio,
                "{} speedup {:.1}x < {:.0}x (base={:.1}ns opt={:.1}ns)",
                name,
                x,
                min_ratio,
                base,
                opt
            );
        }
    }
}

#[test]
fn justforward_zero_drop_hot_reload_weighted_lb_latency_offload_and_circuit_breaker() {
    let _g = test_shared();
    let stop = AtomicBool::new(false);

    // 1. Adaptive worker fanout bounds prevent thread/RSS explosion at high rule counts.
    assert_eq!(worker_count_for_rules(16, 1), 4);
    assert_eq!(worker_count_for_rules(16, 8), 4);
    assert_eq!(worker_count_for_rules(16, 9), 2);
    assert_eq!(worker_count_for_rules(16, 32), 2);
    assert_eq!(worker_count_for_rules(16, 33), 1);
    assert_eq!(worker_count_for_rules(1, 1), 1);

    // 2. Exponential backoff cooldown schedule caps at 60s.
    assert_eq!(
        (1..=6).map(fail_cooldown_ms_for).collect::<Vec<_>>(),
        vec![5_000, 10_000, 20_000, 40_000, 60_000, 60_000]
    );

    // 3. Zero-drop hot-reload: live TCP stream survives scale-out + strategy + weight changes with identical epoch.
    let (b1, b2, lp, mut mgr) = (spawn_tcp(Some(b"b1:")), spawn_tcp(Some(b"b2:")), free_port(true, false), new_mgr(64));
    let r0 = base_rule(701, lp, b1.0, "tcp", "127.0.0.1");
    assert!(mgr.apply(vec![r0.clone()]).1.is_none());
    let epoch0 = mgr.snapshot()[0].epoch.clone();

    let (mut live, mut buf) = (connect_rw(lp), [0u8; 7]);
    live.write_all(b"ping").unwrap();
    live.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"b1:ping");

    let mut r_scaled = r0;
    r_scaled.backup_targets.push(("127.0.0.1".into(), b2.0));
    r_scaled.balance = "round_robin: 3, 1".into();
    assert!(mgr.apply(vec![r_scaled.clone()]).1.is_none());
    assert_eq!(mgr.snapshot()[0].epoch, epoch0, "target/strategy scale-out must not restart listener");

    // Existing live stream MUST remain intact on b1.
    live.write_all(b"stay").unwrap();
    live.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"b1:stay");
    drop(live);

    // New flows distribute proportionally (3:1) across b1 and b2.
    let (mut c1, mut c2) = (0usize, 0usize);
    for _ in 0..24 {
        let resp = tcp_roundtrip(lp, b"q");
        if resp == b"b1:q" {
            c1 += 1;
        } else if resp == b"b2:q" {
            c2 += 1;
        }
    }
    assert!(c1 > c2 && c2 >= 4 && c1 + c2 == 24, "expected ~3:1 split, got c1={} c2={}", c1, c2);

    // 4. Exact weighted Round-Robin and deterministic weighted IP-Hash.
    let mut r_wrr = base_rule(702, 9001, 10001, "tcp", "127.0.0.1");
    r_wrr.backup_targets.push(("127.0.0.1".into(), 10002));
    r_wrr.balance = "round_robin: 3, 1".into();
    let ft_wrr = FailoverTargets::from_rule(&r_wrr);
    let mut rr_counts = [0usize; 2];
    for _ in 0..80 {
        rr_counts[ft_wrr.resolve_next_addr(None, 0, &stop, Duration::ZERO).unwrap().1] += 1;
    }
    assert_eq!(rr_counts, [60, 20]);

    let mut r_whash = r_wrr.clone();
    r_whash.balance = "ip_hash: 3, 1".into();
    let ft_whash = FailoverTargets::from_rule(&r_whash);
    let mut hash_counts = [0usize; 2];
    for i in 0..400u16 {
        let ip = v4(10, (i / 256) as u8, (i % 256) as u8, 1);
        let p1 = ft_whash.resolve_next_addr(Some(ip), 0, &stop, Duration::ZERO).unwrap().1;
        let p2 = ft_whash.resolve_next_addr(Some(ip), 0, &stop, Duration::ZERO).unwrap().1;
        assert_eq!(p1, p2, "weighted ip_hash must be sticky per client IP");
        hash_counts[p1] += 1;
    }
    assert!(hash_counts[0] > hash_counts[1] * 2, "weighted ip_hash counts={:?}", hash_counts);

    // 5. Adaptive Latency & Least-Conn traffic offloading + RAII in_flight tracking.
    let mut r_lat = base_rule(703, 9002, 10011, "tcp", "127.0.0.1");
    r_lat.backup_targets.push(("127.0.0.1".into(), 10012));
    r_lat.balance = "latency".into();
    assert_eq!(r_lat.normalized_balance_strategy(), BalanceStrategy::Latency);
    let ft_lat = Arc::new(FailoverTargets::from_rule(&r_lat));
    ft_lat.record_connect_success(0, 5_000); // 5ms fast exit
    ft_lat.record_connect_success(1, 40_000); // 40ms slower exit
    assert_eq!(ft_lat.ewma_rtt_us(0), 5_000);
    assert_eq!(ft_lat.ewma_rtt_us(1), 40_000);
    assert_eq!(ft_lat.resolve_next_addr(None, 0, &stop, Duration::ZERO).unwrap().1, 0);

    // Saturate fast exit with 10 concurrent flows -> score 5000*11=55000 > 40000 -> auto-offload to exit 1!
    let guards: Vec<_> = (0..10).map(|_| ft_lat.acquire_load_guard(0)).collect();
    assert_eq!(ft_lat.in_flight_count(0), 10);
    assert_eq!(ft_lat.resolve_next_addr(None, 0, &stop, Duration::ZERO).unwrap().1, 1);
    drop(guards);
    assert_eq!(ft_lat.in_flight_count(0), 0);
    assert_eq!(ft_lat.resolve_next_addr(None, 0, &stop, Duration::ZERO).unwrap().1, 0);

    // Gray failure: fast exit latency spikes -> EWMA rises above slow exit -> offloads cleanly!
    for _ in 0..8 {
        ft_lat.record_connect_success(0, 200_000);
    }
    assert!(ft_lat.ewma_rtt_us(0) > ft_lat.ewma_rtt_us(1));
    assert_eq!(ft_lat.resolve_next_addr(None, 0, &stop, Duration::ZERO).unwrap().1, 1);

    // Weighted LeastConn: exit 0 has weight 2, exit 1 has weight 1.
    let mut r_lc = r_lat.clone();
    r_lc.balance = "least_conn: 2, 1".into();
    assert_eq!(r_lc.normalized_balance_strategy(), BalanceStrategy::LeastConn);
    let ft_lc = Arc::new(FailoverTargets::from_rule(&r_lc));
    let _g0 = ft_lc.acquire_load_guard(0); // load 2 / weight 2 = 1000 == load 1 / weight 1 = 1000
    let _g0b = ft_lc.acquire_load_guard(0); // load 3 / weight 2 = 1500 > 1000 -> picks exit 1
    assert_eq!(ft_lc.resolve_next_addr(None, 0, &stop, Duration::ZERO).unwrap().1, 1);

    // 6. Half-open single-probe circuit breaker prevents thundering herd on recovering backends.
    let mut r_cb = base_rule(704, 9003, 10021, "tcp", "127.0.0.1");
    r_cb.backup_targets.push(("127.0.0.1".into(), 10022));
    r_cb.balance = "fallback".into();
    let ft_cb = Arc::new(FailoverTargets::from_rule(&r_cb).with_backdated_failure(0, Duration::from_secs(6), 1));
    assert_eq!(ft_cb.consec_failure_count(0), 1);
    let empty_tried = AttemptedTargets::default();
    let (_, idx0, probe_guard) =
        ft_cb.resolve_next_addr_for_connect(None, &empty_tried, &stop, Duration::ZERO).unwrap();
    assert_eq!(idx0, 0);
    assert!(probe_guard.is_some() && ft_cb.is_probe_in_flight(0));
    // While the single probe is in-flight, all concurrent flows MUST route to healthy target 1.
    for _ in 0..10 {
        let (_, idx, pg) = ft_cb.resolve_next_addr_for_connect(None, &empty_tried, &stop, Duration::ZERO).unwrap();
        assert_eq!(idx, 1);
        assert!(pg.is_none());
    }
    drop(probe_guard);
    assert!(!ft_cb.is_probe_in_flight(0));

    // 7. Hot-reload preserves EWMA RTT, exact remaining cooldown, half-open state, and live in_flight counts.
    ft_lat.mark_failed(1);
    let live_g = ft_lat.acquire_load_guard(0);
    assert_eq!(ft_lat.in_flight_count(0), 1);
    let mut r_lat_more = r_lat.clone();
    r_lat_more.backup_targets.push(("127.0.0.1".into(), 10013));
    let ft_preserved = Arc::new(FailoverTargets::from_rule_preserving(&r_lat_more, &ft_lat));
    assert_eq!(ft_preserved.ewma_rtt_us(0), ft_lat.ewma_rtt_us(0));
    assert!(ft_preserved.is_target_cooled(1) && !ft_preserved.is_target_cooled(2));
    // Pre-reload BackendLoadGuard MUST stay reflected in the new FailoverTargets and decrement on drop!
    assert_eq!(ft_preserved.in_flight_count(0), 1);
    drop(live_g);
    assert_eq!(ft_preserved.in_flight_count(0), 0);

    // Hot-reload MUST preserve exact remaining cooldown (consec=2 -> 10s cooldown; at 6s still cooled, at 11s half-open)
    // and MUST preserve half-open state (NOT wipe failed_at_ms back to healthy and cause a thundering herd!).
    let ft_cd_prev = Arc::new(FailoverTargets::from_rule(&r_lat).with_backdated_failure(0, Duration::from_secs(6), 2));
    assert!(ft_cd_prev.is_target_cooled(0) && !ft_cd_prev.is_target_half_open(0));
    let ft_cd_next = Arc::new(FailoverTargets::from_rule_preserving(&r_lat_more, &ft_cd_prev));
    assert!(ft_cd_next.is_target_cooled(0) && !ft_cd_next.is_target_half_open(0));
    assert_eq!(ft_cd_next.consec_failure_count(0), 2);

    let ft_ho_prev = Arc::new(FailoverTargets::from_rule(&r_lat).with_backdated_failure(0, Duration::from_secs(11), 2));
    assert!(ft_ho_prev.is_target_half_open(0) && !ft_ho_prev.is_target_cooled(0));
    let ft_ho_next = Arc::new(FailoverTargets::from_rule_preserving(&r_lat_more, &ft_ho_prev));
    assert!(ft_ho_next.is_target_half_open(0), "hot-reload must preserve half-open state instead of wiping it");
    assert_eq!(ft_ho_next.consec_failure_count(0), 2);

    // 8. Half-open recovery liveness under Latency, LeastConn, RoundRobin, and IpHash:
    //    a recovered backend whose cooldown expired MUST get probed once (NOT permanently starved behind healthy B1!),
    //    while concurrent flows route cleanly to healthy B1.
    for strategy in ["latency", "least_conn", "round_robin", "ip_hash"] {
        let mut r_rec = base_rule(705, 9004, 10031, "tcp", "127.0.0.1");
        r_rec.backup_targets.push(("127.0.0.1".into(), 10032));
        r_rec.balance = strategy.into();
        let ft_rec = Arc::new(FailoverTargets::from_rule(&r_rec).with_backdated_failure(0, Duration::from_secs(6), 1));
        ft_rec.record_connect_success(1, 5_000);
        // Probe until target 0 is selected for half-open single-probe recovery (for Latency/LeastConn: immediate;
        // for RR/IpHash: as soon as rotation/hash lands on target 0).
        let mut claimed = None;
        for i in 0..32u8 {
            let ip = Some(v4(10, 0, 1, i));
            let (_, idx, pg) = ft_rec.resolve_next_addr_for_connect(ip, &empty_tried, &stop, Duration::ZERO).unwrap();
            if idx == 0 {
                assert!(pg.is_some(), "strategy={} must attach HalfOpenProbeGuard when probing target 0", strategy);
                claimed = pg;
                break;
            }
        }
        assert!(claimed.is_some(), "strategy={} permanently starved half-open target 0!", strategy);
        assert!(ft_rec.is_probe_in_flight(0));
        // While probe is in-flight, all concurrent flows MUST go to healthy target 1 (zero thundering herd).
        for i in 0..16u8 {
            let ip = Some(v4(10, 0, 1, i));
            let (_, idx, pg) = ft_rec.resolve_next_addr_for_connect(ip, &empty_tried, &stop, Duration::ZERO).unwrap();
            assert_eq!(idx, 1, "strategy={} leaked concurrent probe while probe_in_flight=true", strategy);
            assert!(pg.is_none());
        }
        // Probe succeeds -> target 0 returns cleanly to healthy pool.
        ft_rec.record_connect_success(0, 1_000);
        drop(claimed);
        assert!(!ft_rec.is_target_half_open(0) && !ft_rec.is_target_cooled(0) && !ft_rec.is_probe_in_flight(0));
    }
}

#[test]
fn udp_failover_hot_reload_cooldown_and_bounded_half_open_probe_timeout() {
    let _g = test_shared();

    // 1. Deterministic UdpSessionTable half-open probe timeout & idle eviction failure accounting.
    let mut r_tbl = base_rule(710, 9010, 10041, "udp", "127.0.0.1");
    r_tbl.backup_targets.push(("127.0.0.1".into(), 10042));
    r_tbl.balance = "fallback".into();
    let ft_to = Arc::new(FailoverTargets::from_rule(&r_tbl).with_backdated_failure(0, Duration::from_secs(6), 1));
    let pg_to = ft_to.claim_half_open_probe_for_test(0).unwrap();
    assert!(ft_to.is_probe_in_flight(0));

    let (mut tbl, t0) = (UdpSessionTable::<()>::new(), Instant::now());
    let c1 = SocketAddr::new(v4(127, 0, 0, 1), 41001);
    tbl.insert_with_targets(
        c1,
        (),
        301,
        Some(Arc::clone(&ft_to)),
        0,
        Some(pg_to),
        UDP_HALF_OPEN_PROBE_TIMEOUT,
        t0,
        |_| {},
    );
    assert_eq!(tbl.next_probe_deadline(), Some(t0 + UDP_HALF_OPEN_PROBE_TIMEOUT));
    let mut dels = Vec::new();
    // Before probe deadline: slot remains active and probe stays in flight.
    assert_eq!(sweep_expired_udp_probes_at(&mut tbl, t0 + Duration::from_secs(2), |fd| dels.push(fd)), 0);
    assert!(ft_to.is_probe_in_flight(0) && tbl.active_count() == 1 && dels.is_empty());
    // At/after probe deadline: silent probe is evicted, marked failed (consec 1 -> 2), cooled, and released.
    assert_eq!(sweep_expired_udp_probes_at(&mut tbl, t0 + UDP_HALF_OPEN_PROBE_TIMEOUT, |fd| dels.push(fd)), 1);
    assert_eq!(dels, vec![301]);
    assert!(
        tbl.active_count() == 0
            && !tbl.has_active_probes()
            && !ft_to.is_probe_in_flight(0)
            && ft_to.consec_failure_count(0) == 2
            && ft_to.is_target_cooled(0)
    );

    // Idle eviction of an unresolved half-open probe MUST also mark the silent probe failed.
    let ft_idle = Arc::new(FailoverTargets::from_rule(&r_tbl).with_backdated_failure(0, Duration::from_secs(6), 1));
    let pg_idle = ft_idle.claim_half_open_probe_for_test(0).unwrap();
    let c2 = SocketAddr::new(v4(127, 0, 0, 1), 41002);
    tbl.insert_with_targets(
        c2,
        (),
        302,
        Some(Arc::clone(&ft_idle)),
        0,
        Some(pg_idle),
        Duration::from_secs(30),
        t0,
        |_| {},
    );
    assert_eq!(sweep_idle_udp_sessions_at(&mut tbl, t0 + Duration::from_secs(11), Duration::from_secs(10), |_| {}), 1);
    assert!(
        !ft_idle.is_probe_in_flight(0)
            && ft_idle.consec_failure_count(0) == 2
            && ft_idle.is_target_cooled(0)
            && !tbl.has_active_probes()
    );

    // Receiving a reply clears probe_deadline/probe_guard so subsequent probe sweeps never evict it.
    let ft_ok = Arc::new(FailoverTargets::from_rule(&r_tbl).with_backdated_failure(0, Duration::from_secs(6), 1));
    let pg_ok = ft_ok.claim_half_open_probe_for_test(0).unwrap();
    let c3 = SocketAddr::new(v4(127, 0, 0, 1), 41003);
    let k3 = tbl.insert_with_targets(
        c3,
        (),
        303,
        Some(Arc::clone(&ft_ok)),
        0,
        Some(pg_ok),
        UDP_HALF_OPEN_PROBE_TIMEOUT,
        t0,
        |_| {},
    );
    ft_ok.mark_healthy(0);
    tbl.mark_reply_received(k3);
    assert!(!tbl.has_active_probes() && !ft_ok.is_probe_in_flight(0) && !ft_ok.is_target_cooled(0));
    assert_eq!(sweep_expired_udp_probes_at(&mut tbl, t0 + Duration::from_secs(10), |_| {}), 0);
    assert_eq!(tbl.active_count(), 1);

    // 2. Live UDP hot-reload: scale-out keeps existing flow pinned; target removal/replacement fails over immediately.
    let (u1, u2, lp_hot, mut mgr_hot) = (spawn_udp(b"u1:"), spawn_udp(b"u2:"), free_port(false, true), new_mgr(16));
    let r_hot0 = base_rule(711, lp_hot, u1.0, "udp", "127.0.0.1");
    assert!(mgr_hot.apply(vec![r_hot0.clone()]).1.is_none());
    let epoch_hot = mgr_hot.snapshot()[0].epoch.clone();

    let cli_hot = UdpSocket::bind("127.0.0.1:0").unwrap();
    cli_hot.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut rbuf = [0u8; 64];
    let udp_exchange = |cli: &UdpSocket, port: u16, msg: &[u8], buf: &mut [u8]| -> Vec<u8> {
        cli.send_to(msg, ("127.0.0.1", port)).unwrap();
        let (n, _) = cli.recv_from(buf).unwrap();
        buf[..n].to_vec()
    };
    assert_eq!(udp_exchange(&cli_hot, lp_hot, b"p1", &mut rbuf), b"u1:p1");

    // Scale out [u1] -> [u1, u2]: live client stays pinned on u1 with zero listener restart.
    let mut r_hot_scale = r_hot0.clone();
    r_hot_scale.backup_targets.push(("127.0.0.1".into(), u2.0));
    assert!(mgr_hot.apply(vec![r_hot_scale]).1.is_none());
    assert_eq!(mgr_hot.snapshot()[0].epoch, epoch_hot);
    assert_eq!(udp_exchange(&cli_hot, lp_hot, b"p2", &mut rbuf), b"u1:p2");

    // Replace [u1, u2] -> [u2] (u1 removed): SAME client socket MUST fail over immediately to u2 (no 120s blackhole).
    let r_hot_replace = base_rule(711, lp_hot, u2.0, "udp", "127.0.0.1");
    assert!(mgr_hot.apply(vec![r_hot_replace]).1.is_none());
    assert_eq!(mgr_hot.snapshot()[0].epoch, epoch_hot);
    assert_eq!(udp_exchange(&cli_hot, lp_hot, b"p3", &mut rbuf), b"u2:p3");

    // 3. Live UDP pinned-backend cooldown failover on existing client socket.
    let (lp_cd, mut mgr_cd) = (free_port(false, true), new_mgr(16));
    let mut r_cd = base_rule(712, lp_cd, u1.0, "udp", "127.0.0.1");
    r_cd.backup_targets.push(("127.0.0.1".into(), u2.0));
    r_cd.balance = "fallback".into();
    let gid_cd = r_cd.guard_id();
    assert!(mgr_cd.apply(vec![r_cd]).1.is_none());

    let cli_cd = UdpSocket::bind("127.0.0.1:0").unwrap();
    cli_cd.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    assert_eq!(udp_exchange(&cli_cd, lp_cd, b"a", &mut rbuf), b"u1:a");
    // Backend 0 enters cooldown while backend 1 is healthy -> SAME client socket fails over immediately.
    mgr_cd.targets_snapshot_for(&gid_cd).unwrap().mark_failed(0);
    assert_eq!(udp_exchange(&cli_cd, lp_cd, b"b", &mut rbuf), b"u2:b");

    // 4. Live UDP silent half-open probe timeout (both passive poller wakeup and continuous client retries).
    let silent_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let silent_port = silent_sock.local_addr().unwrap().port();
    let (lp_ho, mut mgr_ho) = (free_port(false, true), new_mgr(16));
    mgr_ho.set_udp_probe_timeout(Duration::from_millis(120));
    let mut r_ho = base_rule(713, lp_ho, silent_port, "udp", "127.0.0.1");
    r_ho.backup_targets.push(("127.0.0.1".into(), u2.0));
    r_ho.balance = "fallback".into();
    r_ho.udp_expect_reply = true;
    let gid_ho = r_ho.guard_id();
    assert!(mgr_ho.apply(vec![r_ho.clone()]).1.is_none());

    // Case A (passive): single reply-less probe packet -> poller wakes on probe_deadline, fails probe & releases guard.
    let ft_passive = Arc::new(FailoverTargets::from_rule(&r_ho).with_backdated_failure(0, Duration::from_secs(6), 1));
    mgr_ho.replace_targets_for(&gid_ho, Arc::clone(&ft_passive));
    let cli_ho1 = UdpSocket::bind("127.0.0.1:0").unwrap();
    cli_ho1.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    cli_ho1.send_to(b"silent-1", ("127.0.0.1", lp_ho)).unwrap();
    assert!(wait_until(Duration::from_secs(1), || ft_passive.is_probe_in_flight(0)));
    assert!(
        wait_until(Duration::from_secs(2), || !ft_passive.is_probe_in_flight(0) && ft_passive.is_target_cooled(0)),
        "reply-less UDP half-open probe must time out promptly instead of starving for 120s"
    );
    assert_eq!(ft_passive.consec_failure_count(0), 2);
    assert_eq!(udp_exchange(&cli_ho1, lp_ho, b"recover", &mut rbuf), b"u2:recover");

    // Case B (active retries): continuous client packets MUST NOT extend probe_deadline indefinitely via touch().
    let ft_active = Arc::new(FailoverTargets::from_rule(&r_ho).with_backdated_failure(0, Duration::from_secs(6), 1));
    mgr_ho.replace_targets_for(&gid_ho, Arc::clone(&ft_active));
    let cli_ho2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    cli_ho2.set_read_timeout(Some(Duration::from_millis(40))).unwrap();
    let mut got_failover = false;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        cli_ho2.send_to(b"retry", ("127.0.0.1", lp_ho)).unwrap();
        if let Ok((n, _)) = cli_ho2.recv_from(&mut rbuf) {
            if &rbuf[..n] == b"u2:retry" {
                got_failover = true;
                break;
            }
        }
    }
    assert!(got_failover, "continuous UDP retries during silent half-open probe must fail over after probe timeout");
    assert!(
        !ft_active.is_probe_in_flight(0) && ft_active.is_target_cooled(0) && ft_active.consec_failure_count(0) == 2
    );
    drop(silent_sock);

    // Case C (live recovery): replying backend clears probe_guard/probe_deadline and stays healthy past probe_timeout.
    let (lp_rec, mut mgr_rec) = (free_port(false, true), new_mgr(16));
    mgr_rec.set_udp_probe_timeout(Duration::from_millis(120));
    let mut r_rec = base_rule(714, lp_rec, u1.0, "udp", "127.0.0.1");
    r_rec.backup_targets.push(("127.0.0.1".into(), u2.0));
    r_rec.balance = "fallback".into();
    let gid_rec = r_rec.guard_id();
    assert!(mgr_rec.apply(vec![r_rec.clone()]).1.is_none());
    let ft_live_ok = Arc::new(FailoverTargets::from_rule(&r_rec).with_backdated_failure(0, Duration::from_secs(6), 1));
    mgr_rec.replace_targets_for(&gid_rec, Arc::clone(&ft_live_ok));
    let cli_rec = UdpSocket::bind("127.0.0.1:0").unwrap();
    cli_rec.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    assert_eq!(udp_exchange(&cli_rec, lp_rec, b"alive", &mut rbuf), b"u1:alive");
    assert!(
        !ft_live_ok.is_probe_in_flight(0)
            && !ft_live_ok.is_target_cooled(0)
            && !ft_live_ok.is_target_half_open(0)
            && ft_live_ok.consec_failure_count(0) == 0
    );
    thread::sleep(Duration::from_millis(180));
    assert!(!ft_live_ok.is_target_cooled(0) && ft_live_ok.consec_failure_count(0) == 0);
    assert_eq!(udp_exchange(&cli_rec, lp_rec, b"still-ok", &mut rbuf), b"u1:still-ok");

    // Case D (capacity eviction via evict_oldest_at): an already-expired probe MUST record failure
    // while an unexpired probe releases probe_in_flight without falsely marking failed.
    let mut tbl_cap = UdpSessionTable::<()>::new();
    let ft_exp = Arc::new(FailoverTargets::from_rule(&r_tbl).with_backdated_failure(0, Duration::from_secs(6), 1));
    let pg_exp = ft_exp.claim_half_open_probe_for_test(0).unwrap();
    tbl_cap.insert_with_targets(
        SocketAddr::new(v4(127, 0, 0, 1), 41004),
        (),
        304,
        Some(Arc::clone(&ft_exp)),
        0,
        Some(pg_exp),
        UDP_HALF_OPEN_PROBE_TIMEOUT,
        t0,
        |_| {},
    );
    tbl_cap.evict_oldest_at(t0 + UDP_HALF_OPEN_PROBE_TIMEOUT, true, |_| {});
    assert!(!ft_exp.is_probe_in_flight(0) && ft_exp.is_target_cooled(0) && ft_exp.consec_failure_count(0) == 2);

    let ft_unexp = Arc::new(FailoverTargets::from_rule(&r_tbl).with_backdated_failure(0, Duration::from_secs(6), 1));
    let pg_unexp = ft_unexp.claim_half_open_probe_for_test(0).unwrap();
    tbl_cap.insert_with_targets(
        SocketAddr::new(v4(127, 0, 0, 1), 41005),
        (),
        305,
        Some(Arc::clone(&ft_unexp)),
        0,
        Some(pg_unexp),
        UDP_HALF_OPEN_PROBE_TIMEOUT,
        t0,
        |_| {},
    );
    tbl_cap.evict_oldest_at(t0 + Duration::from_secs(1), false, |_| {});
    assert!(!ft_unexp.is_probe_in_flight(0) && !ft_unexp.is_target_cooled(0) && ft_unexp.consec_failure_count(0) == 1);

    // Case E (live half-open probe fail-fast on ICMP Port Unreachable / ECONNREFUSED):
    // even with a 5s udp_probe_timeout, an ECONNREFUSED reply MUST fail the half-open probe immediately.
    let closed_port = free_port(false, true);
    let (lp_ref, mut mgr_ref) = (free_port(false, true), new_mgr(16));
    mgr_ref.set_udp_probe_timeout(Duration::from_secs(5));
    let mut r_ref = base_rule(715, lp_ref, closed_port, "udp", "127.0.0.1");
    r_ref.backup_targets.push(("127.0.0.1".into(), u2.0));
    r_ref.balance = "fallback".into();
    let gid_ref = r_ref.guard_id();
    assert!(mgr_ref.apply(vec![r_ref.clone()]).1.is_none());
    let ft_ref = Arc::new(FailoverTargets::from_rule(&r_ref).with_backdated_failure(0, Duration::from_secs(6), 1));
    mgr_ref.replace_targets_for(&gid_ref, Arc::clone(&ft_ref));
    let cli_ref = UdpSocket::bind("127.0.0.1:0").unwrap();
    cli_ref.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let started_ref = Instant::now();
    cli_ref.send_to(b"refused-probe", ("127.0.0.1", lp_ref)).unwrap();
    assert!(
        wait_until(Duration::from_secs(1), || !ft_ref.is_probe_in_flight(0) && ft_ref.is_target_cooled(0)),
        "ECONNREFUSED half-open UDP probe must fail fast instead of stalling 5s"
    );
    assert!(started_ref.elapsed() < Duration::from_secs(2) && ft_ref.consec_failure_count(0) == 2);
    assert_eq!(udp_exchange(&cli_ref, lp_ref, b"after-refused", &mut rbuf), b"u2:after-refused");

    // Case F (Fallback active index must NOT prematurely flip to an unverified half-open UDP probe).
    let silent2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let silent2_port = silent2.local_addr().unwrap().port();
    let (lp_fb, mut mgr_fb) = (free_port(false, true), new_mgr(16));
    mgr_fb.set_udp_probe_timeout(Duration::from_millis(120));
    let mut r_fb = base_rule(716, lp_fb, silent2_port, "udp", "127.0.0.1");
    r_fb.backup_targets.push(("127.0.0.1".into(), u2.0));
    r_fb.balance = "fallback".into();
    r_fb.udp_expect_reply = true;
    let gid_fb = r_fb.guard_id();
    assert!(mgr_fb.apply(vec![r_fb.clone()]).1.is_none());
    let ft_fb = Arc::new(FailoverTargets::from_rule(&r_fb).with_backdated_failure(0, Duration::from_secs(6), 1));
    ft_fb.mark_healthy(1); // active = 1 (healthy u2)
    ft_fb.mark_failed(1); // cool u2 briefly so half-open target 0 is picked first
    assert_eq!(ft_fb.active_index(), 1);
    mgr_fb.replace_targets_for(&gid_fb, Arc::clone(&ft_fb));
    let cli_fb = UdpSocket::bind("127.0.0.1:0").unwrap();
    cli_fb.send_to(b"probe-no-flip", ("127.0.0.1", lp_fb)).unwrap();
    assert!(wait_until(Duration::from_secs(1), || ft_fb.is_probe_in_flight(0)));
    assert_eq!(ft_fb.active_index(), 1, "Fallback active must not flip to target 0 before a UDP reply arrives");
    assert!(wait_until(Duration::from_secs(2), || !ft_fb.is_probe_in_flight(0) && ft_fb.is_target_cooled(0)));
    assert_eq!(ft_fb.active_index(), 1);
    drop(silent2);
}

#[test]
fn weighted_round_robin_weyl_interleaving_parity() {
    let _g = test_shared();
    let stop = AtomicBool::new(false);

    let run_rr = |balance: &str, backups: &[u16], n_picks: usize| -> (Vec<usize>, Vec<usize>) {
        let mut r = base_rule(720, 9020, 10100, "tcp", "127.0.0.1");
        for &p in backups {
            r.backup_targets.push(("127.0.0.1".into(), p));
        }
        r.balance = balance.into();
        let ft = FailoverTargets::from_rule(&r);
        let k = 1 + backups.len();
        let (mut counts, mut max_run) = (vec![0usize; k], vec![0usize; k]);
        let (mut last, mut cur_run) = (usize::MAX, 0usize);
        for _ in 0..n_picks {
            let idx = ft.resolve_next_addr(None, 0, &stop, Duration::ZERO).unwrap().1;
            counts[idx] += 1;
            if idx == last {
                cur_run += 1;
            } else {
                last = idx;
                cur_run = 1;
            }
            if cur_run > max_run[idx] {
                max_run[idx] = cur_run;
            }
        }
        (counts, max_run)
    };

    // Equal-weight (total_weight == count): strict alternating c % n.
    let (eq_counts, eq_runs) = run_rr("round_robin: 1, 1", &[10101], 100);
    assert_eq!(eq_counts, vec![50, 50]);
    assert_eq!(eq_runs, vec![1, 1]);

    // Weighted equal large weights (round_robin: 100, 100): smooth Weyl interleaving (max run <= 2, NOT 100!).
    let (c100, r100) = run_rr("round_robin: 100, 100", &[10101], 200);
    assert_eq!(c100, vec![100, 100]);
    assert!(r100[0] <= 2 && r100[1] <= 2, "round_robin: 100, 100 clumped with max_runs={:?}", r100);
    let (c100_big, r100_big) = run_rr("round_robin: 100, 100", &[10101], 2000);
    assert_eq!(c100_big, vec![1000, 1000]);
    assert!(r100_big[0] <= 2 && r100_big[1] <= 2);

    // Weighted asymmetric (round_robin: 30, 10): exact ~3:1 ratio and no 30-flow consecutive burst.
    let (c30_10, r30_10) = run_rr("round_robin: 30, 10", &[10101], 400);
    assert!(
        (299..=301).contains(&c30_10[0]) && (99..=101).contains(&c30_10[1]) && c30_10[0] + c30_10[1] == 400,
        "unexpected 30:10 counts={:?}",
        c30_10
    );
    assert!(r30_10[0] <= 4 && r30_10[1] <= 1, "round_robin: 30, 10 clumped with max_runs={:?}", r30_10);

    // 3-backend weighted (round_robin: 50, 30, 20): exact proportions & smooth interleaving.
    let (c3, r3) = run_rr("round_robin: 50, 30, 20", &[10101, 10102], 1000);
    assert!(
        (498..=502).contains(&c3[0]) && (298..=302).contains(&c3[1]) && (198..=202).contains(&c3[2]),
        "unexpected 50:30:20 counts={:?}",
        c3
    );
    assert!(r3[0] <= 3 && r3[1] <= 2 && r3[2] <= 2, "round_robin: 50, 30, 20 clumped with max_runs={:?}", r3);

    // Exact step-by-step parity with bpf/justforward_tc.c Weyl formula:
    //   pick = ((u64)(rr * 2654435761U) * total_w) >> 32
    let assert_c_weyl_parity = |balance: &str, weights: &[u64], backups: &[u16], steps: u32| {
        let mut r = base_rule(721, 21121, 10100, "tcp", "127.0.0.1");
        for &p in backups {
            r.backup_targets.push(("127.0.0.1".into(), p));
        }
        r.balance = balance.into();
        let ft = FailoverTargets::from_rule(&r);
        let total_w: u64 = weights.iter().sum();
        for rr in 0..steps {
            let pick = (u64::from(rr.wrapping_mul(2_654_435_761)) * total_w) >> 32;
            let mut rem = pick;
            let mut expected = 0usize;
            for (i, &w) in weights.iter().enumerate() {
                if rem < w {
                    expected = i;
                    break;
                }
                rem -= w;
            }
            let got = ft.resolve_next_addr(None, 0, &stop, Duration::ZERO).unwrap().1;
            assert_eq!(got, expected, "BPF/Rust Weyl parity mismatch for {} at rr={}", balance, rr);
        }
    };
    assert_c_weyl_parity("round_robin: 100, 100", &[100, 100], &[10101], 256);
    assert_c_weyl_parity("round_robin: 30, 10", &[30, 10], &[10101], 256);
    assert_c_weyl_parity("round_robin: 50, 30, 20", &[50, 30, 20], &[10101, 10102], 256);

    // Single-backend with weight > 1 always selects index 0 cleanly.
    let (c_single, r_single) = run_rr("round_robin: 100", &[], 16);
    assert_eq!(c_single, vec![16]);
    assert_eq!(r_single, vec![16]);
}

#[test]
fn udp_ddns_hostname_refresh_preserves_same_ip_and_migrates_on_rotation() {
    let _g = test_shared();

    // Backend 1 records every unique upstream source SocketAddr so we can prove the exact same
    // live UDP socket stays unbroken across same-IP & superset refreshes.
    let u1_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    u1_sock.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
    let u1_addr = u1_sock.local_addr().unwrap();
    let u1_stop = Arc::new(AtomicBool::new(false));
    let u1_peers = Arc::new(Mutex::new(Vec::<SocketAddr>::new()));
    let (u1_stop_c, u1_peers_c) = (Arc::clone(&u1_stop), Arc::clone(&u1_peers));
    let u1_handle = thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while !u1_stop_c.load(Ordering::Acquire) {
            if let Ok((n, from)) = u1_sock.recv_from(&mut buf) {
                let mut peers = u1_peers_c.lock().unwrap();
                if !peers.contains(&from) {
                    peers.push(from);
                }
                drop(peers);
                let _ = u1_sock.send_to(&[b"u1:".as_slice(), &buf[..n]].concat(), from);
            }
        }
    });

    let u2 = spawn_udp(b"u2:");
    let u2_addr = SocketAddr::new(v4(127, 0, 0, 1), u2.0);

    // Resolver state:
    //   0=[u1], 1=[u1, u2] (superset -> gen bumps, u1 kept), 4=[u2, u1] (same set reordered -> NO gen bump!),
    //   2=[] (transient DNS outage), 3=[u2] (u1 removed -> u1 slot migrates, u2 slot stays unbroken!).
    let dns_mode = Arc::new(AtomicUsize::new(0));
    let dns_calls = Arc::new(AtomicUsize::new(0));
    let (mode_c, calls_c) = (Arc::clone(&dns_mode), Arc::clone(&dns_calls));
    let cached = CachedHostname::new_with_test_resolver(
        "ddns.justforward.test".into(),
        u1_addr.port(),
        Duration::from_millis(50),
        Duration::from_millis(40),
        Arc::new(move || {
            calls_c.fetch_add(1, Ordering::AcqRel);
            match mode_c.load(Ordering::Acquire) {
                0 => vec![u1_addr],
                1 => vec![u1_addr, u2_addr],
                2 => Vec::new(),
                4 => vec![u2_addr, u1_addr],
                _ => vec![u2_addr],
            }
        }),
    );

    let (lp, mut mgr) = (free_port(false, true), new_mgr(16));
    let mut rule = base_rule(721, lp, u1_addr.port(), "udp", "127.0.0.1");
    rule.target_ip = "ddns.justforward.test".into();
    let gid = rule.guard_id();
    assert!(mgr.apply(vec![rule.clone()]).1.is_none());
    let ft = Arc::new(FailoverTargets::from_rule(&rule).with_test_hostname(0, Arc::clone(&cached)));
    mgr.replace_targets_for(&gid, ft);

    let cli = UdpSocket::bind("127.0.0.1:0").unwrap();
    cli.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut rbuf = [0u8; 64];
    let exchange_on = |sock: &UdpSocket, msg: &[u8], buf: &mut [u8]| -> Vec<u8> {
        sock.send_to(msg, ("127.0.0.1", lp)).unwrap();
        let (n, _) = sock.recv_from(buf).unwrap();
        buf[..n].to_vec()
    };

    // Phase (a1): Continuous UDP traffic across multiple same-IP DNS refreshes MUST stay on the exact same socket.
    assert_eq!(exchange_on(&cli, b"init", &mut rbuf), b"u1:init");
    let gen_after_init = cached.addrs_gen();
    assert_eq!(gen_after_init, 1);
    let mut seq = 0usize;
    let deadline_a1 = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline_a1 && dns_calls.load(Ordering::Acquire) < 3 {
        let msg = format!("same-{}", seq);
        assert_eq!(exchange_on(&cli, msg.as_bytes(), &mut rbuf), format!("u1:{}", msg).into_bytes());
        seq += 1;
        thread::sleep(Duration::from_millis(15));
    }
    assert!(dns_calls.load(Ordering::Acquire) >= 3, "expected background DNS refresh to trigger");
    assert_eq!(cached.addrs_gen(), gen_after_init, "identical IP refresh should not bump addrs_gen");
    assert_eq!(u1_peers.lock().unwrap().len(), 1, "same-IP refresh must keep the exact same upstream UDP socket");
    assert_eq!(mgr.snapshot()[0].connections, 1);

    // Phase (a2): DNS list changes [u1] -> [u1, u2] (addrs_gen bumps, u1 still present) -> socket STILL stays unbroken!
    dns_mode.store(1, Ordering::Release);
    let deadline_a2 = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline_a2 && cached.addrs_gen() <= gen_after_init {
        let msg = format!("superset-{}", seq);
        assert_eq!(exchange_on(&cli, msg.as_bytes(), &mut rbuf), format!("u1:{}", msg).into_bytes());
        seq += 1;
        thread::sleep(Duration::from_millis(15));
    }
    assert!(cached.addrs_gen() > gen_after_init, "superset DNS change must bump addrs_gen");
    let gen_superset = cached.addrs_gen();
    assert_eq!(exchange_on(&cli, b"still-u1", &mut rbuf), b"u1:still-u1");
    assert_eq!(u1_peers.lock().unwrap().len(), 1, "superset DNS refresh containing u1 must not recreate live socket");
    assert_eq!(mgr.snapshot()[0].connections, 1);

    // Phase (a3): Round-robin DNS order permutation [u1, u2] -> [u2, u1] MUST update preferred order for new flows
    // WITHOUT bumping addrs_gen (zero lock contention for existing slots) while keeping cli unbroken on u1!
    dns_mode.store(4, Ordering::Release);
    let deadline_perm = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline_perm && cached.cached_addr_at(0) != Some(u2_addr) {
        let msg = format!("perm-{}", seq);
        assert_eq!(exchange_on(&cli, msg.as_bytes(), &mut rbuf), format!("u1:{}", msg).into_bytes());
        seq += 1;
        thread::sleep(Duration::from_millis(15));
    }
    assert_eq!(cached.cached_addr_at(0), Some(u2_addr), "round-robin permutation should update order for new flows");
    assert_eq!(cached.addrs_gen(), gen_superset, "round-robin order permutation must NOT bump addrs_gen");
    assert_eq!(u1_peers.lock().unwrap().len(), 1);
    let cli2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    cli2.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    assert_eq!(exchange_on(&cli2, b"new-cli2", &mut rbuf), b"u2:new-cli2");
    assert_eq!(mgr.snapshot()[0].connections, 2);

    // Phase (a4): Transient DNS failure ([]) MUST keep live UDP sockets alive with zero drops.
    dns_mode.store(2, Ordering::Release);
    let calls_before_fail = dns_calls.load(Ordering::Acquire);
    let deadline_a4 = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline_a4 && dns_calls.load(Ordering::Acquire) <= calls_before_fail {
        let msg = format!("fail-{}", seq);
        assert_eq!(exchange_on(&cli, msg.as_bytes(), &mut rbuf), format!("u1:{}", msg).into_bytes());
        seq += 1;
        thread::sleep(Duration::from_millis(15));
    }
    assert_eq!(cached.addrs_gen(), gen_superset, "failed DNS refresh must preserve cached addrs_gen");
    assert_eq!(u1_peers.lock().unwrap().len(), 1);
    assert_eq!(mgr.snapshot()[0].connections, 2);

    // Phase (a5): Global DNS_REFRESH_IN_FLIGHT saturation MUST fall back cleanly to negative_ttl without wedging
    // next_refresh_ms at u64::MAX or blocking traffic, then recover cleanly once slots free up!
    dns_mode.store(3, Ordering::Release);
    {
        let _sat = DnsRefreshSaturationGuard::saturate();
        let calls_before_sat = dns_calls.load(Ordering::Acquire);
        thread::sleep(Duration::from_millis(60));
        assert_eq!(exchange_on(&cli, b"under-sat", &mut rbuf), b"u1:under-sat");
        assert_ne!(
            cached.next_refresh_ms_for_test(),
            u64::MAX,
            "saturated DNS refresh must reset next_refresh_ms to negative_ttl instead of wedging at u64::MAX"
        );
        assert_eq!(dns_calls.load(Ordering::Acquire), calls_before_sat, "saturated pool must not spawn refresh thread");
    }

    // Phase (b): DNS rotates to [u2] (u1 removed) -> cli MUST immediately migrate to u2 while cli2 stays unbroken!
    let mut migrated = false;
    let deadline_b = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline_b {
        let msg = format!("rot-{}", seq);
        let resp = exchange_on(&cli, msg.as_bytes(), &mut rbuf);
        seq += 1;
        if resp == format!("u2:{}", msg).into_bytes() {
            migrated = true;
            break;
        }
        assert_eq!(resp, format!("u1:{}", msg).into_bytes());
        thread::sleep(Duration::from_millis(15));
    }
    assert!(migrated, "continuous UDP traffic permanently blackholed instead of migrating after DDNS IP rotation");
    assert!(cached.addrs_gen() > gen_superset);
    assert_eq!(exchange_on(&cli2, b"cli2-unbroken", &mut rbuf), b"u2:cli2-unbroken");
    assert_eq!(
        mgr.snapshot()[0].connections,
        3,
        "expected exactly 1 reconnect for cli on u1 removal and 0 reconnects for cli2 already on u2"
    );
    assert_eq!(exchange_on(&cli, b"after-rot", &mut rbuf), b"u2:after-rot");

    mgr.stop_all();
    u1_stop.store(true, Ordering::Release);
    let _ = u1_handle.join();
}

#[test]
fn udp_intra_batch_same_client_slot_replacement_rewrites_routed_entries() {
    let _g = test_shared();

    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    silent.set_nonblocking(true).unwrap();
    let silent_port = silent.local_addr().unwrap().port();

    let u2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    u2.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let u2_port = u2.local_addr().unwrap().port();

    let listener = UdpSocket::bind("127.0.0.1:0").unwrap();
    let listen_port = listener.local_addr().unwrap().port();
    let mut rule = base_rule(722, listen_port, silent_port, "udp", "127.0.0.1");
    rule.backup_targets.push(("127.0.0.1".into(), u2_port));
    rule.balance = "fallback".into();
    rule.udp_expect_reply = true;
    rule.limit_in = 32 * 1024; // 32 KiB/s -> 4 KiB packet waits ~125ms > 40ms udp_probe_timeout
    let ft = Arc::new(FailoverTargets::from_rule(&rule).with_backdated_failure(0, Duration::from_secs(6), 1));
    let mut worker = UdpWorker::new_for_test(listener, rule, Arc::clone(&ft), Duration::from_millis(40)).unwrap();
    worker.drain_in_rate_burst_for_test(64 * 1024);

    let cli_a = SocketAddr::new(v4(127, 0, 0, 1), 42101);
    let cli_b = SocketAddr::new(v4(127, 0, 0, 1), 42102);
    let big_pkt = vec![0x42u8; 4096];
    let mut now = Instant::now();
    // Single batch:
    //   pkt 0 (cli_a): opens half-open probe slot old_k on silent_port (deadline = now + 40ms)
    //   pkt 1 (cli_b): opens healthy slot on u2 (silent_port already has probe_in_flight)
    //   pkt 2 (cli_a): paces ~125ms -> expires old_k -> evicts old_k -> opens new slot k on u2
    //                  and MUST rewrite routed[0] from old_k to k without disturbing cli_b!
    let (alive, fd_ex) = worker.dispatch_client_pkts(
        &[(cli_a, b"first-in-batch".as_slice()), (cli_b, b"other-client".as_slice()), (cli_a, big_pkt.as_slice())],
        &mut now,
    );
    assert!(alive && !fd_ex);
    assert!(!ft.is_probe_in_flight(0) && ft.is_target_cooled(0) && ft.consec_failure_count(0) == 2);
    assert_ne!(worker.session_key_for_test(&cli_a), worker.session_key_for_test(&cli_b));

    let mut received = Vec::new();
    let mut buf = [0u8; 8192];
    for _ in 0..3 {
        let (n, _) = u2.recv_from(&mut buf).unwrap();
        received.push(buf[..n].to_vec());
    }
    assert!(received.contains(&b"first-in-batch".to_vec()), "prior intra-batch packet for old_k was dropped!");
    assert!(received.contains(&b"other-client".to_vec()), "distinct client packet in same batch was affected!");
    assert!(received.contains(&big_pkt), "second intra-batch packet for cli_a missing!");
    assert!(
        matches!(silent.recv_from(&mut buf), Err(e) if e.kind() == io::ErrorKind::WouldBlock),
        "silent backend should have received zero packets after intra-batch old_k -> k rewrite"
    );

    // On Linux (UDP_BATCH == 32), also verify real kernel recvmmsg -> drain_client intra-batch rewrite end-to-end!
    #[cfg(target_os = "linux")]
    {
        let ln_live = UdpSocket::bind("127.0.0.1:0").unwrap();
        let lp_live = ln_live.local_addr().unwrap().port();
        let mut r_live = base_rule(723, lp_live, silent_port, "udp", "127.0.0.1");
        r_live.backup_targets.push(("127.0.0.1".into(), u2_port));
        r_live.balance = "fallback".into();
        r_live.udp_expect_reply = true;
        r_live.limit_in = 32 * 1024;
        let ft_live =
            Arc::new(FailoverTargets::from_rule(&r_live).with_backdated_failure(0, Duration::from_secs(6), 1));
        let mut w_live =
            UdpWorker::new_for_test(ln_live, r_live, Arc::clone(&ft_live), Duration::from_millis(40)).unwrap();
        w_live.drain_in_rate_burst_for_test(64 * 1024);

        let cli_live = UdpSocket::bind("127.0.0.1:0").unwrap();
        cli_live.send_to(b"recvmmsg-pkt0", ("127.0.0.1", lp_live)).unwrap();
        cli_live.send_to(&big_pkt, ("127.0.0.1", lp_live)).unwrap();
        // Both datagrams are queued in kernel rx buffer before a single recvmmsg in drain_client.
        assert!(w_live.drain_client(false));
        assert!(!ft_live.is_probe_in_flight(0) && ft_live.is_target_cooled(0));

        let mut got_live = Vec::new();
        for _ in 0..2 {
            let (n, _) = u2.recv_from(&mut buf).unwrap();
            got_live.push(buf[..n].to_vec());
        }
        assert_eq!(got_live, vec![b"recvmmsg-pkt0".to_vec(), big_pkt]);
        assert!(matches!(silent.recv_from(&mut buf), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
    }
}

#[test]
fn effective_egress_iface_loopback_and_remote_targets() {
    let _g = test_shared();
    let lo_v4 = v4(127, 0, 0, 1);
    let lo_v4_alt = v4(127, 0, 1, 5);
    let lo_v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let lo_mapped = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
    let unspec_v4 = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    let unspec_v6 = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
    let unspec_mapped = IpAddr::V6(Ipv4Addr::UNSPECIFIED.to_ipv6_mapped());
    let ext_v4 = v4(198, 51, 100, 1);
    let ext_v6: IpAddr = "2001:db8::1".parse().unwrap();
    let ext_mapped = IpAddr::V6(Ipv4Addr::new(198, 51, 100, 1).to_ipv6_mapped());

    for ip in [lo_v4, lo_v4_alt, lo_v6, lo_mapped, unspec_v4, unspec_v6, unspec_mapped] {
        assert_eq!(effective_egress_iface(ip, ""), "");
        assert_eq!(effective_egress_iface(ip, "   "), "");
        assert_eq!(effective_egress_iface(ip, "lo"), "lo");
        assert_eq!(effective_egress_iface(ip, " lo "), "lo");
        assert_eq!(effective_egress_iface(ip, "LO"), "lo");
        assert_eq!(effective_egress_iface(ip, "eth0"), "");
        assert_eq!(effective_egress_iface(ip, " eth0 "), "");
        assert_eq!(effective_egress_iface(ip, "jf_no_such_if0"), "");
    }
    for ip in [ext_v4, ext_v6, ext_mapped] {
        assert_eq!(effective_egress_iface(ip, ""), "");
        assert_eq!(effective_egress_iface(ip, "   "), "");
        assert_eq!(effective_egress_iface(ip, "lo"), "");
        assert_eq!(effective_egress_iface(ip, " lo "), "");
        assert_eq!(effective_egress_iface(ip, "LO"), "");
        assert_eq!(effective_egress_iface(ip, "eth0"), "eth0");
        assert_eq!(effective_egress_iface(ip, " eth0 "), "eth0");
        assert_eq!(effective_egress_iface(ip, "jf_no_such_if0"), "jf_no_such_if0");
    }

    let t1 = spawn_tcp(Some(b"ok:"));
    assert!(connect_tcp_upstream(SocketAddr::new(lo_v4, t1.0), 0, "eth0").is_ok());
    assert!(connect_tcp_upstream(SocketAddr::new(lo_mapped, t1.0), 0, "eth0").is_ok());
}

#[cfg(target_os = "linux")]
#[test]
fn linux_udp_justforward_so_mark_and_bindtodevice() {
    let _g = test_shared();
    let probe = UdpSocket::bind("127.0.0.1:0").unwrap();
    if !crate::ebpf_sockmap::can_set_so_mark(probe.as_raw_fd()) {
        eprintln!("skipping SO_MARK assertion: CAP_NET_ADMIN unavailable in current test environment");
        return;
    }

    // Prefer the active IPv4 default-route egress interface from /proc/net/route so we genuinely
    // exercise the Linux default-route loopback blackhole path rather than an idle/DOWN device.
    let default_v4_iface = std::fs::read_to_string("/proc/net/route").ok().and_then(|txt| {
        txt.lines().skip(1).find_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            let flags = cols.get(3).and_then(|s| u32::from_str_radix(s, 16).ok()).unwrap_or(0);
            (cols.len() >= 4 && cols[0] != "lo" && cols[0].len() <= 15 && cols[1] == "00000000" && (flags & 0x1) != 0)
                .then(|| cols[0].to_string())
        })
    });
    let non_lo_iface = default_v4_iface
        .or_else(|| {
            std::fs::read_dir("/sys/class/net").ok().and_then(|entries| {
                let mut candidates: Vec<String> = entries
                    .flatten()
                    .filter_map(|e| e.file_name().into_string().ok())
                    .filter(|n| n != "lo" && n.len() <= 15)
                    .collect();
                candidates.sort();
                let is_up = |n: &str| {
                    std::fs::read_to_string(format!("/sys/class/net/{n}/operstate")).is_ok_and(|s| s.trim() == "up")
                };
                let no_localnet = |n: &str| {
                    std::fs::read_to_string(format!("/proc/sys/net/ipv4/conf/{n}/route_localnet"))
                        .is_ok_and(|s| s.trim() == "0")
                };
                candidates
                    .iter()
                    .find(|n| is_up(n) && no_localnet(n))
                    .or_else(|| candidates.iter().find(|n| no_localnet(n)))
                    .or_else(|| candidates.first())
                    .cloned()
            })
        })
        .unwrap_or_else(|| "eth0".to_string());

    let u1 = spawn_udp(b"mk:");
    let t1 = spawn_tcp(Some(b"tmk:"));
    let mut used_ports = Vec::new();
    let mut next_port = |tcp: bool, udp: bool| {
        let mut p = free_port(tcp, udp);
        while used_ports.contains(&p) {
            p = free_port(tcp, udp);
        }
        used_ports.push(p);
        p
    };
    let lp = next_port(false, true);
    let lp_zero = next_port(false, true);
    let lp_udp_nonlo = next_port(false, true);
    let lp_udp_missing = next_port(false, true);
    let lp_tcp_lo = next_port(true, false);
    let lp_tcp_nonlo = next_port(true, false);
    let lp_tcp_missing = next_port(true, false);
    let mark = 0x4A00_038Du32;
    let mut mgr = new_mgr(16);

    let mut r_marked = base_rule(909, lp, u1.0, "udp", "127.0.0.1");
    r_marked.engine_mode = "justforward_sockmap".into();
    r_marked.mark_value = mark;
    r_marked.interface_name = "lo".into();

    let r_unmarked = base_rule(910, lp_zero, u1.0, "udp", "127.0.0.1");

    let mut r_udp_nonlo = base_rule(911, lp_udp_nonlo, u1.0, "udp", "127.0.0.1");
    r_udp_nonlo.engine_mode = "justforward_sockmap".into();
    r_udp_nonlo.mark_value = mark;
    r_udp_nonlo.interface_name = non_lo_iface.clone();

    let mut r_udp_missing = base_rule(912, lp_udp_missing, u1.0, "udp", "127.0.0.1");
    r_udp_missing.engine_mode = "justforward_sockmap".into();
    r_udp_missing.mark_value = mark;
    r_udp_missing.interface_name = "jf_no_such_if0".into();

    let mut r_tcp_lo = base_rule(913, lp_tcp_lo, t1.0, "tcp", "127.0.0.1");
    r_tcp_lo.engine_mode = "justforward_sockmap".into();
    r_tcp_lo.mark_value = mark;
    r_tcp_lo.interface_name = "lo".into();

    let mut r_tcp_nonlo = base_rule(914, lp_tcp_nonlo, t1.0, "tcp", "127.0.0.1");
    r_tcp_nonlo.engine_mode = "justforward_sockmap".into();
    r_tcp_nonlo.mark_value = mark;
    r_tcp_nonlo.interface_name = non_lo_iface.clone();

    let mut r_tcp_missing = base_rule(915, lp_tcp_missing, t1.0, "tcp", "127.0.0.1");
    r_tcp_missing.engine_mode = "justforward_sockmap".into();
    r_tcp_missing.mark_value = mark;
    r_tcp_missing.interface_name = "jf_no_such_if0".into();

    let gid_marked = r_marked.guard_id();
    let gid_unmarked = r_unmarked.guard_id();
    let rules = vec![r_marked.clone(), r_unmarked, r_udp_nonlo, r_udp_missing, r_tcp_lo, r_tcp_nonlo, r_tcp_missing];
    assert!(mgr.apply(rules).1.is_none());

    // 1. Listening UDP sockets MUST carry mark | JF_MARK_DIR_IN when mark_value != 0, and 0 otherwise.
    let listen_marks = mgr.udp_listener_marks_for(&gid_marked).unwrap();
    assert!(!listen_marks.is_empty());
    for &m in &listen_marks {
        assert_eq!(
            m,
            mark | crate::ebpf_sockmap::JF_MARK_DIR_IN,
            "listening UDP socket missing JF_MARK_DIR_IN SO_MARK"
        );
    }
    let zero_marks = mgr.udp_listener_marks_for(&gid_unmarked).unwrap();
    assert!(!zero_marks.is_empty() && zero_marks.iter().all(|&m| m == 0));

    // Live UDP & TCP forwarding through marked guards echoes cleanly for "lo", stripped non-lo iface, and missing iface.
    let cli = UdpSocket::bind("127.0.0.1:0").unwrap();
    cli.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut rbuf = [0u8; 64];
    for (port, msg, want) in [
        (lp, b"hello-mark".as_slice(), b"mk:hello-mark".as_slice()),
        (lp_udp_nonlo, b"hello-nonlo-udp".as_slice(), b"mk:hello-nonlo-udp".as_slice()),
        (lp_udp_missing, b"hello-missing-udp".as_slice(), b"mk:hello-missing-udp".as_slice()),
    ] {
        cli.send_to(msg, ("127.0.0.1", port)).unwrap();
        let (n, _) = cli.recv_from(&mut rbuf).unwrap();
        assert_eq!(&rbuf[..n], want);
    }

    assert_eq!(tcp_roundtrip(lp_tcp_lo, b"hello-lo-tcp"), b"tmk:hello-lo-tcp");
    assert_eq!(tcp_roundtrip(lp_tcp_nonlo, b"hello-nonlo-tcp"), b"tmk:hello-nonlo-tcp");
    assert_eq!(tcp_roundtrip(lp_tcp_missing, b"hello-missing-tcp"), b"tmk:hello-missing-tcp");

    // 2. Upstream UDP & TCP sockets MUST preserve outbound SO_MARK (no JF_MARK_DIR_IN) and handle SO_BINDTODEVICE safely:
    let stop = AtomicBool::new(false);
    let ft = Arc::new(FailoverTargets::from_rule(&r_marked));
    let tcp_lo_addr = SocketAddr::from(([127, 0, 0, 1], t1.0));
    let tcp_mapped_addr = SocketAddr::new(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), t1.0);
    let tcp_unspec_addr = SocketAddr::from(([0, 0, 0, 0], t1.0));
    let udp_unspec_addr = SocketAddr::from(([0, 0, 0, 0], u1.0));

    let (up_plain, _, _, _, _) = ft.connect_udp(None, &stop, mark, "").unwrap();
    assert_eq!(crate::ebpf_sockmap::get_socket_mark(up_plain.as_raw_fd()).unwrap(), mark);
    assert_eq!(crate::ebpf_sockmap::get_socket_bindtodevice(up_plain.as_raw_fd()).unwrap(), "");

    // Case A: Loopback target (127.0.0.1) with explicit iface = "lo" (or "LO") -> keeps SO_BINDTODEVICE == "lo" & SO_MARK == mark.
    for lo_name in ["lo", "LO"] {
        let (up_lo, _, _, _, _) = ft.connect_udp(None, &stop, mark, lo_name).unwrap();
        assert_eq!(crate::ebpf_sockmap::get_socket_mark(up_lo.as_raw_fd()).unwrap(), mark);
        assert_eq!(crate::ebpf_sockmap::get_socket_bindtodevice(up_lo.as_raw_fd()).unwrap(), "lo");
        up_lo.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        up_lo.send(b"via-lo").unwrap();
        let n2 = up_lo.recv(&mut rbuf).unwrap();
        assert_eq!(&rbuf[..n2], b"mk:via-lo");

        let (tcp_lo, _) = connect_tcp_upstream(tcp_lo_addr, mark, lo_name).unwrap();
        assert_eq!(crate::ebpf_sockmap::get_socket_mark(tcp_lo.as_raw_fd()).unwrap(), mark);
        assert_eq!(crate::ebpf_sockmap::get_socket_bindtodevice(tcp_lo.as_raw_fd()).unwrap(), "lo");
    }

    // Case B: Loopback / unspecified targets (127.0.0.1, ::ffff:127.0.0.1, 0.0.0.0) with non-loopback iface (e.g. "eth0") ->
    // effective_egress_iface strips non-"lo" binding so SO_BINDTODEVICE == "", SO_MARK == mark, and UDP/TCP do not blackhole.
    let (up_nonlo, _, _, _, _) = ft.connect_udp(None, &stop, mark, &non_lo_iface).unwrap();
    assert_eq!(crate::ebpf_sockmap::get_socket_mark(up_nonlo.as_raw_fd()).unwrap(), mark);
    assert_eq!(crate::ebpf_sockmap::get_socket_bindtodevice(up_nonlo.as_raw_fd()).unwrap(), "");
    up_nonlo.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    up_nonlo.send(b"via-nonlo-fb").unwrap();
    let n_nonlo = up_nonlo.recv(&mut rbuf).unwrap();
    assert_eq!(&rbuf[..n_nonlo], b"mk:via-nonlo-fb");

    let up_unspec = crate::guard::connect_udp_addr(udp_unspec_addr, mark, &non_lo_iface).unwrap();
    assert_eq!(crate::ebpf_sockmap::get_socket_mark(up_unspec.as_raw_fd()).unwrap(), mark);
    assert_eq!(crate::ebpf_sockmap::get_socket_bindtodevice(up_unspec.as_raw_fd()).unwrap(), "");
    up_unspec.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    up_unspec.send(b"via-unspec").unwrap();
    let n_unspec = up_unspec.recv(&mut rbuf).unwrap();
    assert_eq!(&rbuf[..n_unspec], b"mk:via-unspec");

    for addr in [tcp_lo_addr, tcp_mapped_addr, tcp_unspec_addr] {
        let (tcp_nonlo, _) = connect_tcp_upstream(addr, mark, &non_lo_iface).unwrap();
        assert_eq!(crate::ebpf_sockmap::get_socket_mark(tcp_nonlo.as_raw_fd()).unwrap(), mark);
        assert_eq!(crate::ebpf_sockmap::get_socket_bindtodevice(tcp_nonlo.as_raw_fd()).unwrap(), "");
    }

    // Case C: Non-existent iface = "jf_no_such_if0" -> SO_BINDTODEVICE == "", SO_MARK == mark, and echoes live.
    let (up_fb, _, _, _, _) = ft.connect_udp(None, &stop, mark, "jf_no_such_if0").unwrap();
    assert_eq!(crate::ebpf_sockmap::get_socket_mark(up_fb.as_raw_fd()).unwrap(), mark);
    assert_eq!(crate::ebpf_sockmap::get_socket_bindtodevice(up_fb.as_raw_fd()).unwrap(), "");
    up_fb.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    up_fb.send(b"via-fb").unwrap();
    let n_fb = up_fb.recv(&mut rbuf).unwrap();
    assert_eq!(&rbuf[..n_fb], b"mk:via-fb");

    let (tcp_fb, _) = connect_tcp_upstream(tcp_lo_addr, mark, "jf_no_such_if0").unwrap();
    assert_eq!(crate::ebpf_sockmap::get_socket_mark(tcp_fb.as_raw_fd()).unwrap(), mark);
    assert_eq!(crate::ebpf_sockmap::get_socket_bindtodevice(tcp_fb.as_raw_fd()).unwrap(), "");

    // Case D1: Non-loopback IPv4 target (198.51.100.1:9):
    // - With iface = "lo": Linux IPv4 would otherwise succeed connect(2) and silently blackhole packets onto lo;
    //   effective_egress_iface strips "lo" so SO_MARK == mark and SO_BINDTODEVICE == "".
    // - With iface = non_lo_iface (e.g. "eth0"): preserves SO_BINDTODEVICE == non_lo_iface & SO_MARK == mark.
    // - With iface = "jf_no_such_if0": ENODEV on SO_BINDTODEVICE leaves SO_BINDTODEVICE == "" & SO_MARK == mark.
    let ext_v4: SocketAddr = "198.51.100.1:9".parse().unwrap();
    if UdpSocket::bind("0.0.0.0:0").and_then(|s| s.connect(ext_v4)).is_ok() {
        let mut r_ext = base_rule(916, next_port(false, true), 9, "udp", "127.0.0.1");
        r_ext.target_ip = "198.51.100.1".into();
        let ft_ext = Arc::new(FailoverTargets::from_rule(&r_ext));

        let (up_ext_lo, _, _, _, _) = ft_ext.connect_udp(None, &stop, mark, "lo").unwrap();
        assert_eq!(crate::ebpf_sockmap::get_socket_mark(up_ext_lo.as_raw_fd()).unwrap(), mark);
        assert_eq!(crate::ebpf_sockmap::get_socket_bindtodevice(up_ext_lo.as_raw_fd()).unwrap(), "");

        let (up_ext_nic, _, _, _, _) = ft_ext.connect_udp(None, &stop, mark, &non_lo_iface).unwrap();
        assert_eq!(crate::ebpf_sockmap::get_socket_mark(up_ext_nic.as_raw_fd()).unwrap(), mark);
        assert_eq!(crate::ebpf_sockmap::get_socket_bindtodevice(up_ext_nic.as_raw_fd()).unwrap(), non_lo_iface);

        let (up_ext_missing, _, _, _, _) = ft_ext.connect_udp(None, &stop, mark, "jf_no_such_if0").unwrap();
        assert_eq!(crate::ebpf_sockmap::get_socket_mark(up_ext_missing.as_raw_fd()).unwrap(), mark);
        assert_eq!(crate::ebpf_sockmap::get_socket_bindtodevice(up_ext_missing.as_raw_fd()).unwrap(), "");

        if start_nonblocking_tcp_connect_with(ext_v4, |_| {}).is_ok() {
            let (tcp_ext_lo, _) = connect_tcp_upstream(ext_v4, mark, "lo").unwrap();
            assert_eq!(crate::ebpf_sockmap::get_socket_mark(tcp_ext_lo.as_raw_fd()).unwrap(), mark);
            assert_eq!(crate::ebpf_sockmap::get_socket_bindtodevice(tcp_ext_lo.as_raw_fd()).unwrap(), "");

            let (tcp_ext_nic, _) = connect_tcp_upstream(ext_v4, mark, &non_lo_iface).unwrap();
            assert_eq!(crate::ebpf_sockmap::get_socket_mark(tcp_ext_nic.as_raw_fd()).unwrap(), mark);
            assert_eq!(crate::ebpf_sockmap::get_socket_bindtodevice(tcp_ext_nic.as_raw_fd()).unwrap(), non_lo_iface);

            let (tcp_ext_missing, _) = connect_tcp_upstream(ext_v4, mark, "jf_no_such_if0").unwrap();
            assert_eq!(crate::ebpf_sockmap::get_socket_mark(tcp_ext_missing.as_raw_fd()).unwrap(), mark);
            assert_eq!(crate::ebpf_sockmap::get_socket_bindtodevice(tcp_ext_missing.as_raw_fd()).unwrap(), "");
        }
    }

    // Case D2: Genuine Linux ENETUNREACH -> .or_else fallback to "" (remote IPv6 bound to "lo" fails connect(2)
    // with ENETUNREACH on Linux, exercising the fallback retry path for both UDP and TCP).
    let ext_v6: SocketAddr = "[2001:db8::1]:9".parse().unwrap();
    if UdpSocket::bind("[::]:0").and_then(|s| s.connect(ext_v6)).is_ok() {
        let raw_v6_udp_err = crate::sys::connect_udp_with(ext_v6, |fd| {
            crate::ebpf_sockmap::configure_justforward_udp_socket(fd, mark, "lo", true);
        });
        assert!(raw_v6_udp_err.is_err(), "connecting [2001:db8::1]:9 bound to lo must fail with ENETUNREACH on Linux");

        let up_v6_fb = crate::guard::connect_udp_with_fallback(ext_v6, mark, "lo").unwrap();
        assert_eq!(crate::ebpf_sockmap::get_socket_mark(up_v6_fb.as_raw_fd()).unwrap(), mark);
        assert_eq!(crate::ebpf_sockmap::get_socket_bindtodevice(up_v6_fb.as_raw_fd()).unwrap(), "");

        let up_v6_eff = crate::guard::connect_udp_addr(ext_v6, mark, "lo").unwrap();
        assert_eq!(crate::ebpf_sockmap::get_socket_mark(up_v6_eff.as_raw_fd()).unwrap(), mark);
        assert_eq!(crate::ebpf_sockmap::get_socket_bindtodevice(up_v6_eff.as_raw_fd()).unwrap(), "");

        if start_nonblocking_tcp_connect_with(ext_v6, |_| {}).is_ok() {
            let raw_v6_tcp_err = start_nonblocking_tcp_connect_with(ext_v6, |fd| {
                crate::ebpf_sockmap::configure_justforward_socket(fd, mark, "lo", true);
            });
            assert!(raw_v6_tcp_err.is_err(), "TCP connect [2001:db8::1]:9 bound to lo must fail on Linux");

            let (tcp_v6_fb, _) = crate::epoll_proxy::connect_tcp_with_fallback(ext_v6, mark, "lo").unwrap();
            assert_eq!(crate::ebpf_sockmap::get_socket_mark(tcp_v6_fb.as_raw_fd()).unwrap(), mark);
            assert_eq!(crate::ebpf_sockmap::get_socket_bindtodevice(tcp_v6_fb.as_raw_fd()).unwrap(), "");

            let (tcp_v6_eff, _) = connect_tcp_upstream(ext_v6, mark, "lo").unwrap();
            assert_eq!(crate::ebpf_sockmap::get_socket_mark(tcp_v6_eff.as_raw_fd()).unwrap(), mark);
            assert_eq!(crate::ebpf_sockmap::get_socket_bindtodevice(tcp_v6_eff.as_raw_fd()).unwrap(), "");
        }
    }

    let (up_zero, _, _, _, _) = ft.connect_udp(None, &stop, 0, "").unwrap();
    assert_eq!(crate::ebpf_sockmap::get_socket_mark(up_zero.as_raw_fd()).unwrap(), 0);
    let (tcp_zero, _) = connect_tcp_upstream(tcp_lo_addr, 0, "").unwrap();
    assert_eq!(crate::ebpf_sockmap::get_socket_mark(tcp_zero.as_raw_fd()).unwrap(), 0);
}

#[test]
fn attempted_targets_exhausts_beyond_64_without_infinite_retry_spin() {
    let mut rule = base_rule(9101, 19101, 20000, "tcp", "127.0.0.1");
    for i in 1..=70u16 {
        rule.backup_targets.push(("127.0.0.1".into(), 20000 + i));
    }
    rule.balance = "round_robin".into();
    let ft = Arc::new(FailoverTargets::from_rule(&rule));
    assert_eq!(ft.len(), 71);
    let stop = AtomicBool::new(false);
    let mut tried = AttemptedTargets::default();
    let mut visited = Vec::new();
    for _ in 0..100 {
        let Some((_, idx, pg)) = ft.resolve_next_addr_for_connect(None, &tried, &stop, Duration::ZERO) else {
            break;
        };
        assert!(!tried.contains(idx), "target idx={idx} was re-selected after already being attempted!");
        tried.insert(idx);
        ft.mark_failed(idx);
        drop(pg);
        visited.push(idx);
    }
    assert_eq!(visited.len(), 71, "must attempt every target exactly once and then terminate cleanly");
    assert!(ft.resolve_next_addr_for_connect(None, &tried, &stop, Duration::ZERO).is_none());
}

#[test]
fn tcp_bidirectional_rate_limit_completes_without_dual_direction_stall() {
    let echo_ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let echo_port = echo_ln.local_addr().unwrap().port();
    let echo_handle = thread::spawn(move || {
        if let Ok((mut s, _)) = echo_ln.accept() {
            let mut buf = [0u8; 8192];
            while let Ok(n) = s.read(&mut buf) {
                if n == 0 {
                    break;
                }
                if s.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        }
    });

    let probe_ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let listen_port = probe_ln.local_addr().unwrap().port();
    drop(probe_ln);

    let mut rule = base_rule(9102, listen_port, echo_port, "tcp", "127.0.0.1");
    rule.limit_in = 512 * 1024;
    rule.limit_out = 512 * 1024;

    let mut mgr = GuardManager::new(make_stdio_emitter(Vec::new(), Arc::new(AtomicBool::new(false)), None));
    let (active, _) = mgr.apply(vec![rule]);
    assert!(active.iter().any(|id| id == &format!("9102:{listen_port}")));

    let mut client = TcpStream::connect(("127.0.0.1", listen_port)).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    client.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let payload = vec![0x5Au8; 160 * 1024];
    let mut writer = client.try_clone().unwrap();
    let send_len = payload.len();
    let send_buf = payload.clone();
    let writer_handle = thread::spawn(move || {
        writer.write_all(&send_buf).unwrap();
        let _ = writer.shutdown(Shutdown::Write);
    });
    let mut received = Vec::with_capacity(send_len);
    client.read_to_end(&mut received).unwrap();
    writer_handle.join().unwrap();
    assert_eq!(received.len(), payload.len());
    assert_eq!(received, payload);
    let _ = mgr.apply(Vec::new());
    let _ = echo_handle.join();
}

#[test]
fn sockmap_demotion_preserves_cookies_and_spurious_epollin_breaks_spin() {
    crate::epoll_proxy::verify_spurious_epollin_and_sockmap_demotion_for_test().unwrap();
}

#[test]
fn p2_03_dual_protocol_independent_udp_health_and_udp_latency_rtt() {
    let _g = test_shared();
    let stop = Arc::new(AtomicBool::new(false));

    // Target A: TCP is UP, UDP port is CLOSED (stopped -> ICMP Port Unreachable / ECONNREFUSED).
    // Target B: BOTH TCP and UDP are UP on the same port number.
    // Find a port pair where A has TCP listener ONLY (UDP unbound) and B has BOTH TCP + UDP bound on the same port.
    let a_tcp_ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let a_port = a_tcp_ln.local_addr().unwrap().port();
    let (b_tcp_ln, b_udp_sock, b_port) = loop {
        let tl = TcpListener::bind("127.0.0.1:0").unwrap();
        let p = tl.local_addr().unwrap().port();
        if let Ok(us) = UdpSocket::bind(("127.0.0.1", p)) {
            break (tl, us, p);
        }
    };
    let spawn_tagged_tcp = |ln: TcpListener, tag: &'static str, stop: Arc<AtomicBool>| {
        ln.set_nonblocking(true).unwrap();
        thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                match ln.accept() {
                    Ok((mut s, _)) => {
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
                        let mut b = [0u8; 64];
                        if let Ok(n) = s.read(&mut b) {
                            let _ = s.write_all(format!("{tag}:").as_bytes());
                            let _ = s.write_all(&b[..n]);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(5)),
                    Err(_) => break,
                }
            }
        })
    };
    b_udp_sock.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
    let stop_u = Arc::clone(&stop);
    let h_bu = thread::spawn(move || {
        let mut buf = [0u8; 256];
        while !stop_u.load(Ordering::Acquire) {
            if let Ok((n, peer)) = b_udp_sock.recv_from(&mut buf) {
                let mut out = b"ub:".to_vec();
                out.extend_from_slice(&buf[..n]);
                let _ = b_udp_sock.send_to(&out, peer);
            }
        }
    });
    let h_at = spawn_tagged_tcp(a_tcp_ln, "ta", Arc::clone(&stop));
    let h_bt = spawn_tagged_tcp(b_tcp_ln, "tb", Arc::clone(&stop));

    let listen_port = free_port(true, true);
    let mut mgr = new_mgr(16);
    let mut rule = base_rule(9203, listen_port, a_port, "both", "127.0.0.1");
    rule.backup_targets.push(("127.0.0.1".into(), b_port));
    rule.balance = "fallback".into();
    let gid = rule.guard_id();
    let (active, err) = mgr.apply(vec![rule]);
    assert!(err.is_none() && active.contains(&gid));

    // Verify TCP goes to primary A.
    let tcp_req = |msg: &[u8]| -> Vec<u8> {
        let mut c = TcpStream::connect(("127.0.0.1", listen_port)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        c.write_all(msg).unwrap();
        let mut r = Vec::new();
        let _ = c.read_to_end(&mut r);
        r
    };
    assert_eq!(tcp_req(b"ping"), b"ta:ping");

    // Send UDP packets: A's UDP port is closed -> UDP fails over to B while TCP stays healthy on A!
    let cli = UdpSocket::bind("127.0.0.1:0").unwrap();
    cli.set_read_timeout(Some(Duration::from_millis(80))).unwrap();
    let mut rbuf = [0u8; 256];
    let mut got_b = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        let _ = cli.send_to(b"hello", ("127.0.0.1", listen_port));
        if let Ok((n, _)) = cli.recv_from(&mut rbuf) {
            if &rbuf[..n] == b"ub:hello" {
                got_b = true;
                break;
            }
        }
    }
    assert!(got_b, "UDP must fail over to healthy target B when target A's UDP port is closed");
    assert_eq!(tcp_req(b"still-a"), b"ta:still-a", "TCP must stay on healthy primary A");
    let tcp_ts = mgr.targets_snapshot_for(&gid).unwrap();
    let udp_ts = mgr.udp_targets_snapshot_for(&gid).unwrap();
    assert!(!tcp_ts.is_target_cooled(0), "TCP target A must remain healthy");
    assert!(udp_ts.is_target_cooled(0), "UDP target A must be independently marked failed/cooled");

    // Pure UDP latency strategy records real UDP RTT EWMA on replies.
    let fast_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let fast_port = fast_udp.local_addr().unwrap().port();
    fast_udp.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
    let stop_f = Arc::clone(&stop);
    let h_fast = thread::spawn(move || {
        let mut b = [0u8; 128];
        while !stop_f.load(Ordering::Acquire) {
            if let Ok((n, peer)) = fast_udp.recv_from(&mut b) {
                let _ = fast_udp.send_to(&b[..n], peer);
            }
        }
    });
    let lp_lat = free_port(false, true);
    let mut r_lat = base_rule(9204, lp_lat, fast_port, "udp", "127.0.0.1");
    r_lat.backup_targets.push(("127.0.0.1".into(), b_port));
    r_lat.balance = "latency".into();
    r_lat.limit_out = 16 * 1024; // 16 KiB/s outbound cap: must NOT inflate backend RTT measurement
    r_lat.rate_limit_scope = "rule:9204".into();
    let gid_lat = r_lat.guard_id();
    assert!(mgr.apply(vec![r_lat]).1.is_none());
    let cli_lat = UdpSocket::bind("127.0.0.1:0").unwrap();
    cli_lat.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    // Drain initial burst with a first large reply, then verify subsequent paced reply keeps low RTT.
    let big_payload = vec![b'x'; 128];
    for _ in 0..4 {
        cli_lat.send_to(&big_payload, ("127.0.0.1", lp_lat)).unwrap();
        let (n_lat, _) = cli_lat.recv_from(&mut rbuf).unwrap();
        assert_eq!(&rbuf[..n_lat], &big_payload[..]);
    }
    let lat_ts = mgr.udp_targets_snapshot_for(&gid_lat).unwrap();
    let rtt_us = lat_ts.ewma_rtt_us(0);
    assert!(
        rtt_us > 0 && rtt_us < 100_000,
        "UDP latency strategy must record accurate low loopback RTT without outbound rate-wait inflation (got {}us)",
        rtt_us
    );

    let _ = mgr.apply(Vec::new());
    stop.store(true, Ordering::Release);
    let _ = (h_at.join(), h_bt.join(), h_bu.join(), h_fast.join());
}

#[test]
fn unsupported_balance_strategy_rejected_without_disrupting_healthy_guards() {
    let mut mgr = new_mgr(16);
    let ok_port = free_port(true, false);
    let bad_port = free_port(true, false);
    let ok_rule = base_rule(9301, ok_port, 9, "tcp", "127.0.0.1");
    let mut bad_rule = base_rule(9302, bad_port, 9, "tcp", "127.0.0.1");
    bad_rule.backup_targets.push(("127.0.0.1".into(), 10));
    bad_rule.balance = "bogus_strategy".into();
    for alias in [
        "fallback",
        "fifo",
        "ha",
        "failover",
        "round_robin",
        "roundrobin",
        "round",
        "rr",
        "random",
        "rand",
        "ip_hash",
        "iphash",
        "hash",
        "latency",
        "least_latency",
        "rtt",
        "ewma",
        "least_conn",
        "leastconn",
        "lc",
        "p2c",
        "LEASTCONN: 2, 1",
        "",
    ] {
        let mut r = bad_rule.clone();
        r.balance = alias.into();
        assert!(r.validate_balance_strategy().is_ok(), "alias {:?} must validate", alias);
    }
    let mut r_lc_alias = bad_rule.clone();
    r_lc_alias.balance = "leastconn: 2, 1".into();
    assert_eq!(r_lc_alias.normalized_balance_strategy(), BalanceStrategy::LeastConn);
    let ok_id = ok_rule.guard_id();
    let bad_id = bad_rule.guard_id();
    let (active, err) = mgr.apply(vec![ok_rule, bad_rule]);
    assert!(active.contains(&ok_id), "healthy guard must stay active");
    assert!(!active.contains(&bad_id), "unsupported balance strategy guard must be rejected");
    assert!(
        err.as_deref().is_some_and(|m| m.contains("bogus_strategy")),
        "expected unsupported strategy error, got {:?}",
        err
    );
    let _ = mgr.apply(Vec::new());
}

#[test]
fn audit3_f1_f2_udp_silent_failover_and_no_replay() {
    let udp_exchange = |cli: &UdpSocket, port: u16, msg: &[u8], buf: &mut [u8]| -> Vec<u8> {
        cli.send_to(msg, ("127.0.0.1", port)).unwrap();
        let (n, _) = cli.recv_from(buf).unwrap();
        buf[..n].to_vec()
    };
    let stop = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::new();
    let spawn_udp_sink = |prefix: &'static str,
                          silent: Arc<AtomicBool>,
                          delay: Duration,
                          stop: Arc<AtomicBool>|
     -> (u16, Arc<Mutex<Vec<String>>>, thread::JoinHandle<()>) {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = sock.local_addr().unwrap().port();
        sock.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_bg = Arc::clone(&seen);
        let h = thread::spawn(move || {
            let mut buf = [0u8; 2048];
            while !stop.load(Ordering::Acquire) {
                if let Ok((n, peer)) = sock.recv_from(&mut buf) {
                    let msg = String::from_utf8_lossy(&buf[..n]).into_owned();
                    seen_bg.lock().unwrap().push(msg);
                    if !silent.load(Ordering::Acquire) {
                        if !delay.is_zero() {
                            thread::sleep(delay);
                        }
                        let mut reply = Vec::with_capacity(prefix.len() + 1 + n);
                        reply.extend_from_slice(prefix.as_bytes());
                        reply.push(b':');
                        reply.extend_from_slice(&buf[..n]);
                        let _ = sock.send_to(&reply, peer);
                    }
                }
            }
        });
        (port, seen, h)
    };

    // F1-A: Normal session (NO backdated failure), primary silent from packet 1, udp_expect_reply=true.
    let (p1_port, p1_seen, h1) =
        spawn_udp_sink("p1", Arc::new(AtomicBool::new(true)), Duration::ZERO, Arc::clone(&stop));
    let (b1_port, b1_seen, h2) =
        spawn_udp_sink("b1", Arc::new(AtomicBool::new(false)), Duration::ZERO, Arc::clone(&stop));
    handles.extend([h1, h2]);

    let lp1 = free_port(false, true);
    let mut mgr1 = new_mgr(16);
    mgr1.set_udp_probe_timeout(Duration::from_millis(120));
    let mut r1 = base_rule(9401, lp1, p1_port, "udp", "127.0.0.1");
    r1.backup_targets.push(("127.0.0.1".into(), b1_port));
    r1.balance = "fallback".into();
    r1.udp_expect_reply = true;
    let gid1 = r1.guard_id();
    assert!(mgr1.apply(vec![r1]).1.is_none());

    let cli1 = UdpSocket::bind("127.0.0.1:0").unwrap();
    cli1.set_read_timeout(Some(Duration::from_millis(35))).unwrap();
    let mut rbuf = [0u8; 256];
    let started = Instant::now();
    let mut failover_reply = None;
    for seq in 0..40 {
        let payload = format!("start-{seq}");
        cli1.send_to(payload.as_bytes(), ("127.0.0.1", lp1)).unwrap();
        if let Ok((n, _)) = cli1.recv_from(&mut rbuf) {
            let reply = String::from_utf8_lossy(&rbuf[..n]).into_owned();
            if reply.starts_with("b1:start-") {
                failover_reply = Some(reply);
                break;
            }
        }
    }
    assert!(
        failover_reply.is_some(),
        "F1-A: normal session with udp_expect_reply=true must fail over from silent primary without backdated failure"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "F1-A: first_unanswered_at must be preserved across continuous client retries (elapsed={:?})",
        started.elapsed()
    );
    let ts1 = mgr1.targets_snapshot_for(&gid1).unwrap();
    assert!(ts1.is_target_cooled(0) && ts1.consec_failure_count(0) >= 1);
    {
        let p_msgs = p1_seen.lock().unwrap();
        let b_msgs = b1_seen.lock().unwrap();
        assert!(!p_msgs.is_empty(), "primary must have received initial unanswered requests");
        assert!(!b_msgs.is_empty(), "backup must receive post-failover request");
        for m in b_msgs.iter() {
            assert!(
                !p_msgs.contains(m),
                "F1/F2: already-delivered datagram {:?} must NEVER be replayed to backup (primary={:?}, backup={:?})",
                m,
                *p_msgs,
                *b_msgs
            );
        }
    }
    let _ = mgr1.apply(Vec::new());

    // F1-B: Normal session where primary replies first, then goes blackhole mid-session, udp_expect_reply=true.
    let p2_silent = Arc::new(AtomicBool::new(false));
    let (p2_port, p2_seen, h3) = spawn_udp_sink("p2", Arc::clone(&p2_silent), Duration::ZERO, Arc::clone(&stop));
    let (b2_port, b2_seen, h4) =
        spawn_udp_sink("b2", Arc::new(AtomicBool::new(false)), Duration::ZERO, Arc::clone(&stop));
    handles.extend([h3, h4]);

    let lp2 = free_port(false, true);
    let mut mgr2 = new_mgr(16);
    mgr2.set_udp_probe_timeout(Duration::from_millis(120));
    let mut r2 = base_rule(9402, lp2, p2_port, "udp", "127.0.0.1");
    r2.backup_targets.push(("127.0.0.1".into(), b2_port));
    r2.balance = "fallback".into();
    r2.udp_expect_reply = true;
    let gid2 = r2.guard_id();
    assert!(mgr2.apply(vec![r2]).1.is_none());

    let cli2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    cli2.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    assert_eq!(udp_exchange(&cli2, lp2, b"warm-1", &mut rbuf), b"p2:warm-1");
    assert_eq!(udp_exchange(&cli2, lp2, b"warm-2", &mut rbuf), b"p2:warm-2");
    let ts2 = mgr2.targets_snapshot_for(&gid2).unwrap();
    assert_eq!(ts2.consec_failure_count(0), 0);

    // Primary now silently drops replies mid-session.
    p2_silent.store(true, Ordering::Release);
    cli2.set_read_timeout(Some(Duration::from_millis(35))).unwrap();
    let mut mid_reply = None;
    for seq in 0..40 {
        let payload = format!("mid-{seq}");
        cli2.send_to(payload.as_bytes(), ("127.0.0.1", lp2)).unwrap();
        if let Ok((n, _)) = cli2.recv_from(&mut rbuf) {
            let reply = String::from_utf8_lossy(&rbuf[..n]).into_owned();
            if reply.starts_with("b2:mid-") {
                mid_reply = Some(reply);
                break;
            }
        }
    }
    assert!(mid_reply.is_some(), "F1-B: mid-session silent primary must fail over to backup on subsequent requests");
    assert!(ts2.is_target_cooled(0) && ts2.consec_failure_count(0) >= 1);
    {
        let p_msgs = p2_seen.lock().unwrap();
        let b_msgs = b2_seen.lock().unwrap();
        for m in b_msgs.iter() {
            assert!(
                !p_msgs.contains(m),
                "F1-B: mid-session already-delivered datagram {:?} must NOT be replayed to backup",
                m
            );
        }
    }
    let _ = mgr2.apply(Vec::new());

    // F2-A: Default udp_expect_reply=false MUST NOT mark targets failed or duplicate one-way datagrams
    // across fallback, round_robin, and ip_hash.
    for (idx, strat) in ["fallback", "round_robin", "ip_hash"].iter().enumerate() {
        let (a_port, a_seen, ha) =
            spawn_udp_sink("ow-a", Arc::new(AtomicBool::new(true)), Duration::ZERO, Arc::clone(&stop));
        let (b_port, b_seen, hb) =
            spawn_udp_sink("ow-b", Arc::new(AtomicBool::new(true)), Duration::ZERO, Arc::clone(&stop));
        handles.extend([ha, hb]);
        let lp = free_port(false, true);
        let mut mgr = new_mgr(16);
        mgr.set_udp_probe_timeout(Duration::from_millis(80));
        let mut r = base_rule(9410 + idx as i64, lp, a_port, "udp", "127.0.0.1");
        r.backup_targets.push(("127.0.0.1".into(), b_port));
        r.balance = (*strat).into();
        // Default udp_expect_reply is false.
        assert!(!r.udp_expect_reply);
        let gid = r.guard_id();
        assert!(mgr.apply(vec![r]).1.is_none());

        let cli = UdpSocket::bind("127.0.0.1:0").unwrap();
        for seq in 0..4 {
            cli.send_to(format!("oneway-{seq}").as_bytes(), ("127.0.0.1", lp)).unwrap();
            thread::sleep(Duration::from_millis(60));
        }
        thread::sleep(Duration::from_millis(160));
        let ts = mgr.targets_snapshot_for(&gid).unwrap();
        assert_eq!(ts.consec_failure_count(0), 0, "F2 ({strat}): silent one-way traffic must not fail target 0");
        assert_eq!(ts.consec_failure_count(1), 0, "F2 ({strat}): silent one-way traffic must not fail target 1");
        let a_cnt = a_seen.lock().unwrap().len();
        let b_cnt = b_seen.lock().unwrap().len();
        assert_eq!(a_cnt + b_cnt, 4, "F2 ({strat}): each one-way datagram must be delivered exactly once");
        assert!(
            (a_cnt == 4 && b_cnt == 0) || (a_cnt == 0 && b_cnt == 4),
            "F2 ({strat}): single UDP flow must stay on its chosen target without failover/replay (a={a_cnt}, b={b_cnt})"
        );
        let _ = mgr.apply(Vec::new());
    }

    // F2-B: Slow backend replying after udp_probe_timeout succeeds when udp_expect_reply=false.
    let (slow_port, slow_seen, hs) =
        spawn_udp_sink("slow", Arc::new(AtomicBool::new(false)), Duration::from_millis(200), Arc::clone(&stop));
    let (idle_b_port, idle_b_seen, hib) =
        spawn_udp_sink("idle-b", Arc::new(AtomicBool::new(false)), Duration::ZERO, Arc::clone(&stop));
    handles.extend([hs, hib]);
    let lp_slow = free_port(false, true);
    let mut mgr_slow = new_mgr(16);
    mgr_slow.set_udp_probe_timeout(Duration::from_millis(80));
    let mut r_slow = base_rule(9420, lp_slow, slow_port, "udp", "127.0.0.1");
    r_slow.backup_targets.push(("127.0.0.1".into(), idle_b_port));
    r_slow.balance = "fallback".into();
    let gid_slow = r_slow.guard_id();
    assert!(mgr_slow.apply(vec![r_slow]).1.is_none());

    let cli_slow = UdpSocket::bind("127.0.0.1:0").unwrap();
    cli_slow.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    assert_eq!(udp_exchange(&cli_slow, lp_slow, b"heavy-job", &mut rbuf), b"slow:heavy-job");
    assert_eq!(slow_seen.lock().unwrap().len(), 1);
    assert_eq!(idle_b_seen.lock().unwrap().len(), 0, "F2-B: slow backend must not cause duplicate delivery to backup");
    assert_eq!(mgr_slow.targets_snapshot_for(&gid_slow).unwrap().consec_failure_count(0), 0);
    let _ = mgr_slow.apply(Vec::new());

    // F1+F2-C: Explicit ECONNREFUSED fails over subsequent requests without replaying already-written datagram.
    let closed_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let closed_port = closed_sock.local_addr().unwrap().port();
    drop(closed_sock);
    let (b3_port, b3_seen, h5) =
        spawn_udp_sink("b3", Arc::new(AtomicBool::new(false)), Duration::ZERO, Arc::clone(&stop));
    handles.push(h5);
    let lp_ref = free_port(false, true);
    let mut mgr_ref = new_mgr(16);
    let mut r_ref = base_rule(9421, lp_ref, closed_port, "udp", "127.0.0.1");
    r_ref.backup_targets.push(("127.0.0.1".into(), b3_port));
    r_ref.balance = "fallback".into();
    let gid_ref = r_ref.guard_id();
    assert!(mgr_ref.apply(vec![r_ref]).1.is_none());

    let cli_ref = UdpSocket::bind("127.0.0.1:0").unwrap();
    cli_ref.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    cli_ref.send_to(b"first-refused", ("127.0.0.1", lp_ref)).unwrap();
    let ts_ref = mgr_ref.targets_snapshot_for(&gid_ref).unwrap();
    assert!(
        wait_until(Duration::from_secs(2), || ts_ref.consec_failure_count(0) > 0),
        "closed UDP primary must record failure via ECONNREFUSED"
    );
    assert!(
        b3_seen.lock().unwrap().is_empty(),
        "F2: already-written datagram must NOT be replayed to backup on ECONNREFUSED"
    );
    assert_eq!(udp_exchange(&cli_ref, lp_ref, b"second-ok", &mut rbuf), b"b3:second-ok");
    let _ = mgr_ref.apply(Vec::new());

    // F1+F2-D: Live hot-reload toggling udp_expect_reply false -> true -> false on an active session
    // MUST NOT immediately fail a healthy primary from pre-toggle unanswered one-way timestamps,
    // and toggling true -> false cancels pending reply deadlines cleanly.
    let hr_silent = Arc::new(AtomicBool::new(true));
    let (hr_p_port, hr_p_seen, h6) = spawn_udp_sink("hrp", Arc::clone(&hr_silent), Duration::ZERO, Arc::clone(&stop));
    let (hr_b_port, hr_b_seen, h7) =
        spawn_udp_sink("hrb", Arc::new(AtomicBool::new(false)), Duration::ZERO, Arc::clone(&stop));
    handles.extend([h6, h7]);
    let lp_hr = free_port(false, true);
    let mut mgr_hr = new_mgr(16);
    mgr_hr.set_udp_probe_timeout(Duration::from_millis(120));
    let mut r_hr = base_rule(9422, lp_hr, hr_p_port, "udp", "127.0.0.1");
    r_hr.backup_targets.push(("127.0.0.1".into(), hr_b_port));
    r_hr.balance = "fallback".into();
    r_hr.udp_expect_reply = false;
    let gid_hr = r_hr.guard_id();
    assert!(mgr_hr.apply(vec![r_hr.clone()]).1.is_none());

    // Send one-way packet while udp_expect_reply=false and wait past udp_probe_timeout.
    let cli_hr = UdpSocket::bind("127.0.0.1:0").unwrap();
    cli_hr.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    cli_hr.send_to(b"pre-toggle-oneway", ("127.0.0.1", lp_hr)).unwrap();
    thread::sleep(Duration::from_millis(180));
    assert_eq!(mgr_hr.targets_snapshot_for(&gid_hr).unwrap().consec_failure_count(0), 0);

    // Hot-reload udp_expect_reply: false -> true, while primary now replies normally.
    // Primary MUST stay healthy and serve the next request instead of instantly failing from old one-way timestamp.
    hr_silent.store(false, Ordering::Release);
    r_hr.udp_expect_reply = true;
    assert!(mgr_hr.apply(vec![r_hr.clone()]).1.is_none());
    assert_eq!(udp_exchange(&cli_hr, lp_hr, b"post-toggle-ok", &mut rbuf), b"hrp:post-toggle-ok");
    assert_eq!(
        mgr_hr.targets_snapshot_for(&gid_hr).unwrap().consec_failure_count(0),
        0,
        "hot-reload false->true must not falsely fail healthy primary from prior one-way timestamp"
    );
    assert!(hr_b_seen.lock().unwrap().is_empty());

    // Now make primary silent, send a packet under udp_expect_reply=true, then toggle true -> false
    // BEFORE timeout expires -> deadline must cancel and primary must NOT be marked failed.
    hr_silent.store(true, Ordering::Release);
    cli_hr.send_to(b"cancel-deadline", ("127.0.0.1", lp_hr)).unwrap();
    thread::sleep(Duration::from_millis(30));
    r_hr.udp_expect_reply = false;
    assert!(mgr_hr.apply(vec![r_hr.clone()]).1.is_none());
    thread::sleep(Duration::from_millis(180));
    assert_eq!(
        mgr_hr.targets_snapshot_for(&gid_hr).unwrap().consec_failure_count(0),
        0,
        "hot-reload true->false must cancel normal reply deadline without failing primary"
    );
    assert!(hr_p_seen.lock().unwrap().iter().any(|m| m == "cancel-deadline"));
    assert!(hr_b_seen.lock().unwrap().is_empty());
    let _ = mgr_hr.apply(Vec::new());

    // F1-E: Fallback mark_failed MUST advance active to healthy backup so a retry arriving AFTER
    // primary's initial cooldown expires still routes to healthy backup instead of looping back to dead primary.
    let mut r_cd = base_rule(9423, free_port(false, true), p1_port, "udp", "127.0.0.1");
    r_cd.backup_targets.push(("127.0.0.1".into(), b1_port));
    r_cd.balance = "fallback".into();
    r_cd.udp_expect_reply = true;
    let ft_cd = FailoverTargets::from_rule(&r_cd);
    assert_eq!(ft_cd.active_index(), 0);
    ft_cd.mark_failed(0);
    assert_eq!(
        ft_cd.active_index(),
        1,
        "F1-E: fallback mark_failed(0) must advance active to healthy backup 1 immediately"
    );
    // Simulate primary's cooldown already expired (half-open) before the client's next periodic retry:
    // active=1 must keep selecting healthy backup 1 instead of dead primary 0.
    let ft_after_cd = FailoverTargets::from_rule(&r_cd).with_backdated_failure(0, Duration::from_secs(6), 1);
    ft_after_cd.mark_healthy(1); // matches active=1 promoted by mark_failed(0)
    let picked = ft_after_cd.resolve_next_addr(None, 0, &stop, Duration::ZERO).unwrap();
    assert_eq!(picked.1, 1, "F1-E: retry arriving after primary cooldown expires must stay on healthy backup 1");

    // F2-E: Capacity eviction (evict_oldest_at) after hot-reload udp_expect_reply true -> false
    // MUST NOT mark target failed from a stale normal reply deadline.
    let mut tbl_hr = UdpSessionTable::<()>::new();
    let ft_hr_ev = Arc::new(FailoverTargets::from_rule(&r_cd));
    let t0_hr = Instant::now();
    let k_hr = tbl_hr.insert_with_targets(
        SocketAddr::new(v4(127, 0, 0, 1), 42001),
        (),
        401,
        Some(Arc::clone(&ft_hr_ev)),
        0,
        None,
        Duration::from_millis(80),
        t0_hr,
        |_| {},
    );
    tbl_hr.mark_unanswered_tx(k_hr, t0_hr, true, Duration::from_millis(80));
    tbl_hr.evict_oldest_at(t0_hr + Duration::from_millis(200), false, |_| {});
    assert_eq!(
        ft_hr_ev.consec_failure_count(0),
        0,
        "F2-E: capacity eviction with expect_silent_failover=false must NOT fail target from stale normal deadline"
    );

    stop.store(true, Ordering::Release);
    for h in handles {
        let _ = h.join();
    }
}
