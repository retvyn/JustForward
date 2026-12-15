# JustForward GOST Runtime Patches

Applied by `scripts/build-runtime.sh` and `scripts/patch-runtime.sh` to a **private build copy** of pinned `go-gost/gost v3.3.3` and `github.com/go-gost/x v0.28.1` (never mutating the Go module cache). Keep MIT license.

## Patch Set

1. **Failover Node Selector (`selector/justforward_failover.go`)**: Passive recovery for `fifo`/`ha`; prefers unfailed alternatives, rotates when all failed, never returns `nil`.
2. **Required Chain Fail-Closed & Listener Cleanup (`01-required-chain-and-listener-close.patch`)**: `chain.strict: true` fails closed with `ErrEmptyRoute`; closes bound listeners on `ParseService` error.
3. **Linux Wildcard UDP Source-IP Preservation (`02-udp-preserve-destination.patch`, `overlay/internal/net/udp/packet*.go`)**: `IP_PKTINFO` / `IPV6_RECVPKTINFO` reply symmetry on dual-stack/multi-homed hosts.
4. **Graceful Multiplex Session Retirement (`03-sessionretire.patch`, `overlay/internal/util/sessionretire/`)**: Drains active `mtcp`/`mtls`/`mws` streams before close; atomic `registry.ReplaceChain`.
5. **Connector Handshake Failure Marking (`04-route-connect-marker.patch`)**: Marks failed nodes on `Transport.Connect`/`Bind` failure; resets on success.
6. **Lean Component Registry (`cmd/register*.go`, `overlay/**/redis.go`, `overlay/**/plugin/grpc.go`)**: Keeps the 36 JustForward/GOST-default components with `-tags nomsgpack` and fail-closed stubs (~47% smaller ELF binaries).
7. **Mux Stall Detection & Per-Address Builders (`05-mux-stall-and-per-addr-builder.patch`)**: Backports `gost#925` `GetConnContext`, `sessionStall`, and per-address `sessionBuilder`.
8. **`xnet.Pipe` 64 KiB Buffer (`06-pipe-halfclose-and-buffer.patch`)**: Uses 64 KiB pooled buffers in `pipeHalf` without arming `SetWriteDeadline` on `src` (preserving shared UDP listener sockets and long half-closed TCP transfers).
9. **Forward Failover Retry & HTTP/Sniffing Fixes (`07-forward-failover-and-http-fixes.patch`)**: `forward/local` `maxTries` failover retry, upstream close fixes, H2 flush, Redis RESP length cap.
10. **Security Backports (`08-security-auto-hop-bypass.patch`)**: `handler/auto` auth enforcement, `HopDefaults` inheritance, `bypass.resolved` destination re-check.
11. **Single-Write UDP Datagram Coalescing (`09-udp-datagram-coalesce.patch`)**: Single pooled write in `relay`/`socks` UDP datagrams.
12. **Selective Prometheus Gathering (`overlay/metrics/gather.go`)**: `metrics.GatherFamilies(names...)`.
13. **Opt-In MPTCP (`10-opt-in-mptcp.patch`, `overlay/internal/ctx/mptcp.go`)**: Default-off (`CVE-2026-98432`), opt-in `mptcp: true` metadata on TCP listeners/dialers.
14. **P0 Stream Stability (`11-p0-stream-stability.patch`, `smux-patches/01-halfclose-preserve-buffered-data.patch`)**: Refreshes `xnet.Pipe` half-close idle deadline (60s) per received chunk instead of killing active streams on a 10s wall-clock deadline; implements `CloseWrite()` on SMUX/yamux stream wrappers while patching `xtaci/smux` `tryHalfCloseCleanup` not to discard unread `bufferRing` bytes on simultaneous FIN; gracefully drains mux sessions via `sessionretire` on `GoAway`/`ErrOpenTimeout` and `DELETE /config/chains/{chain}`; bounds `relayConnector.Connect` by `ctx.Deadline()`.
15. **CPU Fast-Path (`12-cpu-fastpath-splice-stats-logging.patch`, `overlay/internal/net/splice*.go`)**: Adds Linux zero-copy `splice(2)` with bounded, lazily-acquired 64 KiB channel-pooled pipes (preventing `sync.Pool` GC FD leaks and idle pipe retention) and transparent `SpliceUnwrapper` byte accounting on stats/metrics/conn-limiter wrappers while preserving per-chunk half-close deadlines; adds lightweight `GET /config/service-stats` avoiding full config serialization & write-locks during traffic polling; defaults unconfigured logger level to `warn` with lazy `WithFields` materialization to eliminate per-connection JSON `Info` logging churn; reduces `mux` `sessionStall` atomic cache-line bouncing and pools `openAwaited` timers.

## Build & Release

Run `bash scripts/build-runtime.sh all` to build Linux `gost-amd64` and `gost-arm64` (installed as `/usr/local/bin/justforward-runtime`). Synchronize `JUSTFORWARD_RUNTIME_VERSION` between `shared/runtimeBuild.ts` and `scripts/install-agent.sh` when updating runtime patches.
