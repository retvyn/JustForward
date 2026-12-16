# JustForward Hardened Realm Patches

Applied by `scripts/build-realm.sh` and `scripts/patch-realm.sh` to a **private
build copy** of pinned `zhboner/realm` `v2.9.6` (`7e9f44c4b6414079fdd7ed27eea155066df80dd9`),
`kaminari` `v0.14.0`, and `lightws` `v0.6.14`. Shared Cargo caches are never
modified. Keep the original MIT license.

## Patch Set

### 1. Stable Rust Toolchain & Linux Zero-Copy over kTLS (`kaminari/`, `lightws/`, `realm_core/src/tcp/{ktls,transport}.rs`)

- Addresses upstream issue `#156` (*zero-copy over ktls*).
- Replaces `kaminari`'s nightly-only `#![feature(impl_trait_in_assoc_type)]` with
  stable Rust 1.75+ `async fn` in traits, replaces `lightws`'s nightly-only
  `#![feature(specialization)]` with compile-time `RoleHelper` associated
  constants (`AUTO_MASK` / `UPDATE_MASK_KEY`), and removes `rust-toolchain.toml`
  so the entire workspace builds cleanly on stable Rust.
- Enables `enable_secret_extraction` on `rustls 0.23` client/server configs
  (opt-in via `;ktls=true` or `;ktls`; defaults to proven userspace `tokio-rustls`
  to avoid Linux kernel `tls_sw` `splice(2)` quirks and TLS 1.3 `KeyUpdate` disconnects).
- Adds self-contained Linux `SOL_TLS` + `TCP_ULP` kernel offload (`ktls.rs`)
  with a one-time loopback `OnceLock<KernelKtlsSupport>` probe across TLS 1.2 /
  TLS 1.3 (`AES-128-GCM`, `AES-256-GCM`, `ChaCha20-Poly1305`), `CorkStream`
  record-boundary validation and draining, TLS 1.2 AES-GCM explicit-nonce
  disjoint-half initialization (eliminating GCM nonce reuse against handshake
  records), post-handshake `NewSessionTicket` discard and coalesced `KeyUpdate`
  detection, `WouldBlock`-safe `close_notify` half-close on `poll_shutdown`, and
  seamless lossless fallback to userspace `tokio-rustls` when kernel kTLS is
  unavailable.
- Runs `realm_io::bidi_zero_copy` (`splice(2)`) directly across `Plain <-> Tls`,
  `Tls <-> Plain`, and `Tls <-> Tls` Linux TCP relays, and fast-paths
  `(MixAccept::Plain, MixConnect::Plain)` directly to `plain::run_relay`
  (`splice(2)` without `MixStream` wrapper or userspace `CopyBuffer` overhead).

### 2. Memory-Safe Cancellable Core, Zero-Downtime Hot Reload, IPv6 Fallback & Control API (`realm_core/src/{tcp,udp}/`, `src/{manager,api,bin,conf}.rs`)

- Addresses upstream issue `#91` and re-engineers PR `#160` without heavy web
  frameworks or `Ref<T>` Use-After-Free hazards.
- Replaces `unsafe Ref<T>(*const T)` stack borrowing in TCP/UDP accept loops
  with `Arc`-shared targets behind `tokio::sync::watch` channels and
  non-panicking synchronous `bind_tcp` / `bind_udp` + deterministic shutdown
  signals so sockets close immediately on removal/rebind while in-flight TCP
  connections drain safely.
- Adds transparent IPv6-disabled Linux kernel (`ipv6.disable=1`) dual-stack
  wildcard fallback in both `tcp/socket.rs` and `udp/socket.rs`: binding
  `[::]:<port>` with `ipv6_only = false` automatically falls back to
  `0.0.0.0:<port>` on `EAFNOSUPPORT` / `EPROTONOSUPPORT` / `EADDRNOTAVAIL`, and
  `tcp/socket.rs::connect` continues to subsequent resolved IPs if `new_socket`
  or `bind_address` fails on an IPv6 candidate.
- Supports bind-preserving in-place updates (updating remote targets, balance
  weights, failover, or routes with **0 ms listen-socket downtime**), with
  canonical IPv4/IPv6 formatting parity in `derive_candidate_id`.
- Adds `SIGHUP` fail-safe config hot-reload when started with `-c <path>`, plus
  a zero-dependency HTTP/1.1 JSON Control API over private `0600` Unix domain
  socket (`--api-unix <path>`) and optional TCP (`--api <addr>` with
  `TCP_NODELAY`, coalesced HTTP responses, and `REALM_API_KEY` constant-time
  auth): `GET /health`, `GET /endpoints`, `POST /endpoints`, `PUT /endpoints`,
  `PUT /endpoints/{id}`, `DELETE /endpoints/{id}`, and `POST /reload`.

### 3. Hardened & High-Performance UDP Relay, Passive Failover & Lock-Free LB (`realm_lb/`, `realm_core/src/{tcp,udp}/`)

- Integrates and hardens upstream PR `#162` and issue `#169`.
- Adds `failover`, `max_fails`, and `fail_timeout` (ms) using a monotonic
  `Instant` clock, 256-bit visited bitmasks in `IpHash`, active-standby
  `ha`/`fifo` passive recovery, `Acquire`/`Release` + saturating failure counts
  with CAS-only cooldown expiry (eliminating ARM64 cooldown clobber races), and
  lock-free cache-line-friendly `on_success` fast-paths across `RoundRobin`,
  `IpHash`, and `Ha`.
- **UDP Batch Error Isolation**: Per-client DNS, `socket::associate`, and
  `batched::send_all` failures are isolated (`log::debug!`/`log::warn!` +
  `continue`) so one client's error never drops sibling clients' datagrams in
  the same `recvmmsg` batch or aborts `associate_and_relay_managed`.
- **UDP Passive Failover**: Wires `Token` and `Balancer` tracking into
  `UdpAssoc` with lazy per-attempt candidate selection (calling
  `balancer.next()` once per attempt, only re-invoking after
  `balancer.on_failure(token)`), retrying remaining failover candidates on
  `resolve_addr` / `socket::associate` errors, recording
  `on_success`/`on_failure`, and evicting dead associations on `ECONNREFUSED` /
  `EHOSTUNREACH` / `ENETUNREACH` during `send_all` or `send_back`.
- **Unidirectional UDP Stream Idle Keepalive**: Tracks bidirectional monotonic
  activity (`last_active_ns: AtomicU64`) on `UdpAssoc` (updated on both
  client->remote and remote->client traffic) so active one-way UDP flows
  (syslog, RTP, telemetry, heartbeats) are never torn down prematurely every
  `udp_timeout`.
- **Zero-Allocation 16-Shard Bounded `SockMap`**: Stores `Arc<UdpAssoc>` across
  16 cache-line-aligned (`#[repr(align(64))]`) `RwLock` shards strictly capped at
  `MAX_UDP_ASSOCIATIONS = 16384` via atomic slot reservation and O(1) rotating-shard
  sampled LRU eviction (2 shards x 64 buckets for tables `> 256`, exact global scan
  for small tables), eliminating per-batch `RemoteAddr`/`String` clones, false
  sharing, and O(N) UDP-flood eviction scans.
- **Non-Blocking Cold UDP DNS & Direct-IP Fast-Path**: `RemoteAddr::SocketAddr`
  associates synchronously with zero async DNS overhead; cold
  `RemoteAddr::DomainName` lookups run on bounded background tasks
  (`MAX_INFLIGHT_UDP_RESOLVES = 64`) with per-client packet coalescing so slow
  DNS never head-of-line blocks active UDP flows.
- **Zero-Idle-RAM 16-Shard Pooled `send_back` Buffers, Pinned Idle Timer & Listener Recovery**:
  `send_back` awaits `assoc.sock.readable()` before borrowing a packet batch from
  a 16-shard cache-line-aligned bounded pool (`MAX_POOLED_SEND_BACK_BUFS = 64`,
  16 packets on Linux `batched-udp` / 1 on single-datagram targets), eliminating
  ~150 KiB/association idle heap retention (~2.45 GiB at 16,384 UDP associations
  -> 0 bytes idle) and global mutex contention, replaces per-batch
  `tokio::time::timeout` wheel churn with a single pinned `tokio::time::sleep`
  re-armed only on expiry, coalesces `UdpAssoc::touch_at` atomic timestamp writes
  to 100 ms intervals, reuses the listener `Registry` across recoverable errors,
  and applies a cancellable 25 ms backoff on persistent listener errors.

### 4. Hardened TLS SNI Routing, PROXY Protocol v1/v2, Hook & WebSocket (`realm_core/src/tcp/`, `lightws/`, `kaminari/`)

- **TLS SNI Routing (`tcp/sni.rs`, `tcp/middle.rs`)**: Zero-allocation
  single-record fast-path with 2 KiB stack peek buffer, immediate exit on
  non-TLS traffic and non-handshake follow-up records, bounded 1500 ms timeout
  for server-speaks-first protocols, and non-failing `peer_addr()` logging so
  `ENOTCONN` never aborts established relays.
- **PROXY Protocol v1/v2 (`tcp/proxy.rs`)**: Fast-path single `peek` +
  `read_exact` for complete headers and direct bounded reads for fragmented
  v1/v2 headers (eliminating `MSG_PEEK` polling loops and guaranteeing immediate
  EOF detection even when `accept_proxy_timeout = 0`), oversize rejection,
  `LOCAL`/`UNSPEC` health-check handling, and IPv4-mapped IPv6 canonicalization.
- **Hardened & Coalesced WebSocket (`lightws/`, `kaminari/`)**: Fixes async
  handshake `offset` state preservation across `Poll::Pending` reads and removes
  aliasing UB from handshake slice decoding, preserves pipelined frames arriving
  after HTTP Upgrade / 101 responses, supports case-insensitive `Host` and
  multi-token `Connection: keep-alive, Upgrade` headers, bounds-checks
  `Request`/`Response` encoding, persists `WriteHead` before polling `write` so
  `Poll::Pending` never double-masks payloads under `unsafe_auto_mask_write`,
  guards zero-length writes against infinite loops / `WriteZero` wedges, fixes
  4-byte mask key phase rotation across fragmented masked frames, tolerates
  unsolicited `Pong` frames, automatically sends `Pong` replies to `Ping` frames
  (including on idle streams via `MixClientStream`/`MixServerStream`),
  propagates `Close` frame EOF, and coalesces small/non-vectored frame headers +
  payloads into a single write syscall while keeping zero-copy `writev(2)` for
  large frames.

- **Pooled Zero-Idle-FD Linux `splice(2)`, Atomic Buffer Sizing & Zero-Churn Half-Close Timers (`realm_io/src/{pool,mem_copy,bidi_copy,linux/zero_copy}.rs`, `realm_core/src/tcp/transport.rs`)**:
  Replaces eager per-connection pipes (`4` FDs + `128 KiB` kernel pipe pages per
  idle TCP/kTLS connection) with a 16-shard cache-line-aligned pipe pool
  (`16 x 16 = 256` pooled, `2048` max active), `O_NONBLOCK | O_CLOEXEC`, best-effort
  `256 KiB` `F_SETPIPE_SZ` capacity, lazy acquire on readable with clean release
  before `Poll::Pending`, dirty-pipe close on drop, and seamless userspace fallback
  under pipe/FD pressure; replaces unsynchronized `static mut` `PIPE_SIZE`/`BUF_SIZE`
  with `AtomicUsize` (defaulting userspace `BUF_SIZE` to `32 KiB`); and eliminates
  per-chunk `Instant::now()` + `timer.reset()` churn on half-closed streams in
  both `bidi_copy` and `BidiHybrid`.
- **Wave 4 Edge-Case & Contention Hardening (`tcp/{proxy,sni,mod}.rs`, `udp/{middle,sockmap}.rs`, `lightws/src/{handshake,endpoint,stream}/`, `realm_io/src/linux/zero_copy.rs`)**:
  Adds fail-fast PROXY v1 control-byte validation (`\0`, bare LF, bare CR + non-LF)
  across both peek and fragmented paths; rejects zero-length TLS Handshake records,
  invalid TLS minor versions, zero/odd cipher-suite lengths, overflowing SNI list
  lengths, and empty SNI hostnames; eliminates `.unwrap()` and `unsafe get_unchecked_mut`
  in `lightws` header filtering (safe under duplicate empty required headers), caps
  async WebSocket upgrade handshakes at 16 KiB against slow-loris re-parsing, and
  returns `InvalidInput` instead of panicking on `< 14`-byte read buffers; uses the
  latest hot-swapped `associate_timeout` in async UDP setups and adds cancellable
  10 ms backoff on `ENOMEM`/`ENOBUFS` in `send_back`; and adds adversarial 16-thread
  skewed-shard `SockMap` flood eviction, `EMFILE`/`ENFILE` accept classification, and
  Linux backpressure-cancel dirty-pipe drop tests.
- **Wave 5 Resilience & Remaining Surface Hardening (`realm_lb/src/{balancer,round_robin}.rs`, `lightws/src/stream/`, `realm_core/src/tcp/transport.rs`, `src/{api,manager,conf/endpoint}.rs`)**:
  Normalizes explicit `Balancer` weight lists to `total_peers` on hot-reload so
  excess/missing weights never emit out-of-range tokens or break failover; defers
  `RoundRobin` half-open probe lease CAS until after a recovering backend actually
  wins `best` so lower-weight backends are not starved across cooldown windows;
  honors `[network] max_fails`/`fail_timeout` on explicit `balance = "ha"` without
  requiring a redundant `failover = true` flag; tracks `write_shutdown` in
  `lightws::Stream` and preserves already-decoded payload bytes on `poll_flush_pong`
  errors so mixed WS -> Plain graceful half-close drains final client data + `Ping`
  frames cleanly without `BrokenPipe`; bounds Control API concurrent connections
  (`MAX_CONCURRENT_API_CONNS = 64`) and strictly enforces `MAX_HTTP_HEADER_BYTES`;
  and pre-binds cross-port endpoint rebinds in `EndpointManager` before stopping
  the live listener so a busy target port causes zero downtime.
- **Wave 6 Slow-Loris, Constant-Time Auth, TLS & TCP Connect Hardening (`src/api.rs`, `realm_core/src/tcp/{transport,socket,middle}.rs`)**:
  Hardens `src/api.rs` `constant_time_eq` to avoid early length-mismatch returns
  and LLVM short-circuiting (`std::hint::black_box`), rejects duplicate
  `X-Api-Key` headers with `401`, and adds regression coverage for
  `Content-Length` `usize` overflow (`400`), >16 MiB payloads (`413`), and
  slow-loris body trickle timeouts; bounds post-handshake kTLS drained-buffer
  flushes in `tcp/transport.rs` by `HANDSHAKE_TIMEOUT` while verifying
  slow-loris TLS handshakes time out cleanly with default opt-in `ktls=false`;
  bounds `resolve_addr` in `tcp/socket.rs::connect` by `connect_timeout`; and
  bounds `proxy::handle_send_proxy` in `tcp/middle.rs` against slow-loris /
  zero-window backends with end-to-end TCP failover retry coverage.
- **Wave 7 Zero Hot-Path `.unwrap()` & UDP DNS Timeout Parity (`realm_io/src/linux/{zero_copy,mmsg}.rs`, `realm_core/src/tcp/transport.rs`, `realm_core/src/udp/{sockmap,middle}.rs`, `lightws/src/handshake/{request,response}.rs`)**:
  Removes all 12 remaining hot-path production `.unwrap()` calls across
  `realm_io` (`zero_copy.rs`, `mmsg.rs`), `realm_core` (`tcp/transport.rs`,
  `udp/sockmap.rs`), and `lightws` (`handshake/{request,response}.rs`); bounds
  cold UDP `resolve_addr` lookups in `udp/middle.rs` via `timeoutfut`
  (`connect_timeout` or 10s default, matching TCP) so stalled upstream DNS
  cannot permanently exhaust `MAX_INFLIGHT_UDP_RESOLVES` permits; and checks
  pre-cancelled `shutdown_rx` before launching async UDP DNS setups.
- **Wave 8 Pre-Allocation Header Bounds & `kaminari` Fallible TLS Hardening (`realm_core/src/tcp/{proxy,sni}.rs`, `kaminari/src/tls.rs`)**:
  Tightens PROXY v2 max payload to 4096 bytes (`V2_MAX_PAYLOAD_LEN = 4096`) and
  validates signature, version, command (`<= 1`), address family, and minimum
  family address length *before* allocating `vec![0u8; total_len]` in both peek
  and fragmented paths; caps multi-record TLS `ClientHello` reassembly at
  `MAX_CLIENT_HELLO_LEN = 32_768`, rejects RFC 8446 `session_id_len > 32` and
  control-character/whitespace SNI hostnames; replaces `.unwrap()` on the
  `kaminari` `TlsConnect::try_new_shared` verifier path with fallible
  `try_new_verifier`, bounds `read_file_with_fingerprint` at `1 MiB` (`file.take`)
  against oversized cert/key/OCSP reads, and caps certificate resolver caches at
  256 entries (FIFO eviction) while preserving opt-in `ktls = false`.
- **Wave 9 Manager Reload Serialization, Fail-Safe Reconcile & Panic-Free CLI Convert (`src/manager.rs`, `src/cmd/sub.rs`)**:
  Serializes concurrent `reload_from_disk()` calls with a dedicated
  `reload_lock` and offloads config file reads to `spawn_blocking` so concurrent
  `SIGHUP`/`POST /reload` requests cannot overwrite newer state out-of-order or
  stall the Tokio reactor; detects duplicate endpoint IDs in
  `reconcile_full_conf`, protects existing live listeners sharing a listen
  address with a failed reload entry (even across `no_tcp`/`use_udp` auto-ID
  changes) and skips stale teardown when all requested endpoints fail
  validation; logs same-port rollback failures explicitly; and eliminates all 7
  `.unwrap()` calls plus the panicking `_ => unreachable!()` branch in
  `cmd/sub.rs` (`convert_legacy_bytes`), returning clean errors on malformed
  JSON or unsupported `-t` formats.
- **Wave 10 Graceful API/Daemon Teardown, Accept Recovery & Config Validation (`src/{bin,api}.rs`, `src/conf/{mod,endpoint}.rs`)**:
  Adds cooperative `watch` shutdown to `serve_unix_listener_with_shutdown` and
  `serve_tcp_listener_with_shutdown` (including cancellable resource-pressure
  backoff and Linux `EPERM` firewall accept-error classification) and stops
  control API & `SIGHUP` tasks before `manager.shutdown_all()` in `bin.rs`
  (removing startup panics on bad `-c` config / runtime init); sorts directory
  config loads deterministically and caps config file reads at `16 MiB` in
  `conf/mod.rs`; and validates remote port `!= 0`, whitespace/control-free
  remote hosts & SNI route patterns, non-empty protocol enablement
  (`!(no_tcp && !use_udp)`), and `send_proxy_version` (`1 | 2`) in
  `conf/endpoint.rs`.
- **Wave 11 kTLS Safety/Control-Record & Batched UDP Hardening (`realm_core/src/tcp/ktls.rs`, `realm_core/src/udp/batched.rs`)**:
  Documents every Linux `unsafe` syscall/cmsg block in `tcp/ktls.rs` with
  `// SAFETY:` invariants (zero prod `.unwrap()`/`.expect(` verified, opt-in
  `ktls = false` preserved), validates `cmsg_len >= CMSG_LEN(1)` before reading
  `CMSG_DATA`, checks `CMSG_SPACE(1)` against `AlignedCmsgBuf`, fixes coalesced
  TLS 1.3 `KeyUpdate` detection on chunk 1 even when `more_in_record` is true,
  replaces the per-control-record 16 KiB heap `vec!` with a stack buffer inside
  `#[inline(never)] drain_ktls_control_record`, caps multi-chunk handshake drains
  (`MAX_HANDSHAKE_CHUNKS = 8`), control-record loops per poll
  (`MAX_CONTROL_RECORDS_PER_POLL = 32`), and pre-kTLS `drain_rustls_buffer`
  (`256 KiB`), and bounds loopback `probe_single_cipher` with a 200 ms connect
  timeout; in `udp/batched.rs`, prevents release-mode empty-slice panics in
  `common::{recv_some,try_recv_some}` (`Ok(0)` parity with Linux), clamps
  `Packet::ref_with_addr` to `PACKET_SIZE`, and loops Linux `send_all` in
  `MAX_PACKETS` batches so callers passing `> 128` packets never suffer silent
  packet drops.
- **Wave 12 Manager Drop/Global-Net Safety, Watch Busy-Spin Elimination, Hook FFI Cap, SockMap Compaction & HA Empty Guard (`src/manager.rs`, `realm_core/src/tcp/{hook,mod}.rs`, `realm_core/src/udp/{mod,middle,sockmap}.rs`, `realm_lb/src/ha.rs`)**:
  Defers `state.global_net` updates in `EndpointManager::reconcile_full_conf`
  until reload validation succeeds, stops TCP+UDP handles concurrently under a
  single 2 s deadline, and adds `impl Drop for ManagedEndpoint` to abort leaked
  handles on drop; fixes 100% CPU `watch::Receiver::changed()` `Err(RecvError)`
  busy-spins when `shutdown_tx`/`target_tx`/`cancel_tx` drops across
  `tcp/mod.rs`, `udp/mod.rs`, and `udp/middle.rs`; caps `pre_connect_hook` FFI
  `first_pkt_len()` at `64 KiB` (`InvalidData` on oversize), guards empty peek
  buffers, avoids dangling pointers on 0-byte peeks, and uses checked
  `extra_raddrs.get(...)`; adds hysteresis `shrink_to_fit()` post-storm
  compaction to `SockMap::{clear,retain_remotes,remove_if_same}`; and returns
  `None` from `Ha::next` when constructed with 0 backends (while verifying
  `udp/socket.rs` clean and zero prod `.unwrap()`/`.expect(` across all audited
  files).
- **Wave 13 Zero-Unsafe `bidi_copy`, kTLS `// SAFETY:` & Fallible Endpoint/API Bounds (`realm_io/src/bidi_copy.rs`, `realm_core/src/tcp/transport.rs`, `src/conf/endpoint.rs`, `src/api.rs`)**:
  Eliminates both `unsafe { std::mem::transmute }` calls and `transfer2` in
  `realm_io/src/bidi_copy.rs` using exact associated-type trait bounds
  (`AsyncIOBuf<StreamR = ..., StreamW = ...>`), making `bidi_copy.rs` 100% safe
  Rust; adds `// SAFETY:` invariants to Linux `libc::splice` / `libc::read`,
  saturating `pipe_len` subtraction, and fallible `ErrorKind::Unsupported`
  branches in `tcp/transport.rs` (preserving opt-in `ktls = false`); replaces
  prod `panic!`/`.unwrap()`/`unreachable!()` in `src/conf/endpoint.rs` with
  fallible `Result<EndpointInfo, String>` `Config::build` and `.unwrap_or_default()`
  CLI parsing; and hardens `src/api.rs` with `res.is_err()` watch backoff exits,
  O(N) incremental `\r\n\r\n` header scanning, `MAX_HTTP_HEADERS = 128` (`431`),
  and strict HTTP/1.x request-line validation (`400`).
- **Wave 14 Fallible PROXY/Conf, Linux `zero_copy`/`mmsg` `// SAFETY:` & UB Fixes, and SNI Bounds (`realm_core/src/tcp/{proxy,sni}.rs`, `src/conf/mod.rs`, `realm_io/src/linux/{zero_copy,mmsg}.rs`)**:
  Eliminates prod `unreachable!()` in `tcp/proxy.rs` (`make_header*` returning
  `InvalidInput` on mismatched IP families) and prod `panic!` in `src/conf/mod.rs`
  (`from_conf_file` returning `Result<Self, String>`, rejecting non-file/non-dir
  paths, and fixing `WalkDir` depth-0 dot-prefixed root filtering); documents
  every `unsafe` block in `realm_io/src/linux/{zero_copy,mmsg}.rs` with
  `// SAFETY:`, clamps `splice_n` to `isize::MAX`, uses saturating remaining-byte
  math and seccomp `EINVAL`/`ENOSYS`/`EOPNOTSUPP` userspace fallback in
  `LazyPipe`, fixes Stacked Borrows UB (`as_mut_ptr()` in `sendmpkts` and
  `Mutable::with_addr`), null-dereference & `SockAddr` layout-cast UB in
  `MmsgHdrStore::{get_ref,get_mut}` (`Option<&[mut] SockAddrStorage>`), empty
  slice fast-returns, and missing `EINTR` retries in `try_recv_mul_pkts`; and
  tightens `tcp/sni.rs` ClientHello minimum length (`>= 41`), per-field
  `handshake_len` overflow bounds, partial multi-record immediate inspection,
  and non-empty wildcard suffix matching (`!suffix.is_empty()`).
- **Wave 15 Panic-Free LB/Logger, SIGHUP Watch Fix & Cross-Shard Pool Eviction (`realm_lb/src/{ip_hash,round_robin,ha}.rs`, `src/bin.rs`, `realm_io/src/{pool,mem_copy}.rs`)**:
  Replaces `assert!(weights.len() <= u8::MAX as usize)` panics across `IpHash`,
  `RoundRobin`, and `Ha` with safe clamping to `u8::MAX`, returns `None` on
  empty (`total == 0`) balancers, and guards `nodes.is_empty()` before modulo in
  `RoundRobin::next` (eliminating div-by-zero); replaces logger-setup `panic!`
  in `src/bin.rs` with stderr fallback and fixes `res.is_err()` watch busy-spin
  in the `SIGHUP` reload task; retries `try_reserve_active()` in
  `realm_io::ShardedPool::try_acquire` after cross-shard stale eviction frees
  slots at global cap (skipping mutex lock in `release` when `shard_cap == 0`);
  and clamps slice bounds in `mem_copy::poll_write_buf` (while auditing
  `realm_core/src/{endpoint.rs,udp/socket.rs}` clean).
- **Wave 16 TCP Keepalive Zero-Probe Guard, Legacy Port Expansion Cap & Build Script Hardening (`realm_core/src/tcp/socket.rs`, `src/conf/legacy/mod.rs`, `scripts/{build-realm,patch-realm}.sh`)**:
  Skips `TcpKeepalive::with_retries(0)` in `tcp/socket.rs::keepalive::build`
  when `tcp_keepalive_probe == 0` (avoiding `EINVAL` from `setsockopt(TCP_KEEPCNT)`
  that dropped keepalive setup on Linux/macOS); caps legacy config port range
  expansion at `MAX_LEGACY_PORTS = 65_536` in `src/conf/legacy/mod.rs` against
  repeated-range OOM; audits `realm_core/src/tcp/middle.rs` clean; and hardens
  `scripts/{build-realm,patch-realm}.sh` with relative tarball path resolution
  before `cd`, `REALM_VERSION` regex validation before `sed`, `SIGPIPE`-safe
  directory lookup under `pipefail`, atomic Docker tool-cache installs, unique
  `mktemp` build candidates, and `INT`/`TERM` trap cleanup for download/temp
  artifacts (preserving `Cargo.lock`, pins, and opt-in `ktls = false`).

## Verification & Release

- `scripts/patch-realm.sh` automatically runs unit & integration tests across
  `vendor/lightws`, `vendor/kaminari`, `realm_lb`, `realm_core`, `realm --lib`,
  and `realm --bin realm`.
- Run `bash scripts/build-realm.sh native` to run all unit tests and build
  `dist/agent/realm-native`.
- Run `bash scripts/build-realm.sh all` to build static musl Linux
  `dist/agent/realm-amd64` and `dist/agent/realm-arm64` binaries.
- `scripts/build-agent-release.sh` and `.github/workflows/build-release.yml`
  publish `realm-amd64` / `realm-arm64` alongside `gost-amd64` /
  `gost-arm64` in `SHA256SUMS`.
