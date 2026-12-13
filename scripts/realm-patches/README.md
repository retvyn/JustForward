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
  16 `RwLock` shards strictly capped at `MAX_UDP_ASSOCIATIONS = 16384` via
  atomic slot reservation and multi-candidate oldest-idle eviction (preventing
  concurrent DNS tasks from ratcheting past capacity), eliminating per-batch
  `RemoteAddr`/`String` clones and single-lock contention.
- **Non-Blocking Cold UDP DNS & Direct-IP Fast-Path**: `RemoteAddr::SocketAddr`
  associates synchronously with zero async DNS overhead; cold
  `RemoteAddr::DomainName` lookups run on bounded background tasks
  (`MAX_INFLIGHT_UDP_RESOLVES = 64`) with per-client packet coalescing so slow
  DNS never head-of-line blocks active UDP flows.
- **Right-Sized `send_back` Buffers & Listener Recovery**: Uses 16-packet
  `send_back` `Registry` batches (~26 KiB vs ~209 KiB per client — 8x lower
  per-association RAM while preserving `recvmmsg`/`sendmmsg` batching), reuses
  the listener `Registry` across recoverable errors, and applies a cancellable
  25 ms backoff on persistent listener errors.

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
