# Historical Bug-to-Property Verification Catalog (`v0.0.1`..`v0.0.7`)

Maps every historical bug family mined from `git log v0.0.1..v0.0.7`, legacy regression suites, and Z3 formal verification onto the permanent property-based, behavioral, safety, and formal verification suites across `shared`, `formal`, `server`, `client`, `agent`, and `dataplane`.

## 1. Shared Logic & Formal Arithmetic (`BUG-001`..`BUG-009`)

| Bug ID | Release | Historical Bug Family | Invariant / Property Enforced | Verification Suite |
|--------|---------|-----------------------|-------------------------------|--------------------|
| BUG-001 | v0.0.7+ | IEEE-754 53-bit overflow in `applyTrafficMultiplier` (`3.60 TB @ 49.99x`, `1x` non-identity) | Safe quotient-remainder + BigInt exactness, monotonicity, `1.0x` identity | `shared/verification.test.ts`, `formal/inv_02_traffic_conservation.smt2` |
| BUG-002 | v0.0.7 | ICMP-blocked hosts falsely marked offline on latency checks | Default TCP/connect probe selection; fresh probe overrides host status | `shared/verification.test.ts`, `server/verification/bugProperties.test.ts` |
| BUG-003 | v0.0.7 | UDP-only rules dispatched with ICMP/TCPing probes or wrong report method | UDP-only rules always pick `"connect"` and reject `tcping`/`tcp`/empty | `shared/verification.test.ts`, `server/verification/bugProperties.test.ts` |
| BUG-004 | v0.0.5 | Float truncation in multi-hop probe success ratio (`29/100` -> `28/100`) | `combineAgentProbeCounts` preserves exact ratio without float drop | `shared/verification.test.ts` |
| BUG-005 | v0.0.2 | Probe execution duration confused with measured network RTT | `networkTestSummary` parses explicit RTT & separates failed/timeout outputs | `shared/verification.test.ts`, `client/src/verification/bugProperties.test.ts` |
| BUG-006 | v0.0.3 | Retired `groups` table column wiped saved user list layouts | `normalizeRuleTableLayout` strips retired columns idempotently; protects required cols | `shared/verification.test.ts`, `client/src/verification/behavioral.test.tsx` |
| BUG-007 | v0.0.6 | Non-GitHub URLs wrongly rewritten by accelerator; shell injection in upgrade/install cmd | Only GitHub download URLs rewritten by normalized HTTP(S) accelerator; strict version regex + single-quoting | `shared/verification.test.ts`, `server/verification/bugProperties.test.ts` |
| BUG-008 | v0.0.2 | Browser/server clock skew & host reboots caused fake live network speed spikes | Server-calculated `networkSampleAgeMs` + receipt stamp; reboot/drop yields `null` | `shared/verification.test.ts`, `server/verification/behavioral.test.ts` |
| BUG-009 | v0.0.3 | `Shanxi`/`Shaanxi` collision, non-UTC+8 billing drift, unsafe avatar URLs | Explicit alias disambiguation; Beijing calendar roundtrip; strict avatar/logo validation | `shared/verification.test.ts`, `client/src/verification/safety.test.tsx` |

## 2. Server Control Plane, Security & Database (`BUG-010`..`BUG-024`)

| Bug ID | Release | Historical Bug Family | Invariant / Property Enforced | Verification Suite |
|--------|---------|-----------------------|-------------------------------|--------------------|
| BUG-010 | v0.0.1 | Dual-port surface bleed between Web (`54321`) and Agent (`54322`) listeners | `54321` returns 404 on `/api/agent/*`; `54322` returns 404 on `/api/trpc/*` & UI | `formal/inv_01_port_isolation.smt2`, `server/verification/safety.test.ts` |
| BUG-011 | v0.0.4 | Out-of-order agent status stuck new port-forward rules in `等待监听` | Monotonic `(configRevision, statusSeq, issuedAt)` ordering + new `bootId` recovery | `formal/inv_04_status_monotonicity.smt2`, `server/verification/bugProperties.test.ts` |
| BUG-012 | v0.0.4 | Panel restart regressed `configRevision` below agent pre-restart revision | `nextHostConfigRevision >= max(current, floor, reported)` & strictly increments on change | `formal/inv_04_status_monotonicity.smt2`, `server/verification/bugProperties.test.ts` |
| BUG-013 | v0.0.7+ | V2 auth challenge replay gap under `-1000ms` future clock tolerance | Consumed expiry `max(nowMs, issuedAt) + 600s + 1` makes replay impossible | `formal/inv_06_auth_crypto_window.smt2`, `server/verification/safety.test.ts` |
| BUG-014 | v0.0.1 | Traffic report retry double-billing & `chain` multi-hop over-billing / tie-break drift | Idempotency on `(hostId, producerId, reportId)`; unique first enabled `(priority, id)` hop billed | `formal/inv_02_traffic_conservation.smt2`, `server/verification/bugProperties.test.ts` |
| BUG-015 | v0.0.3 | Concurrent rule creation bypassing user rule/port quota or leaking port reservations | Serialized `withKeyedTaskLock` quota check (`db + pending <= max`) & guaranteed release | `formal/inv_03_port_quota_exclusion.smt2`, `server/verification/safety.test.ts` |
| BUG-016 | v0.0.3 | SQLite/MySQL/PostgreSQL transaction deadlocks & PG `SAVEPOINT`/`UPSERT` aborts | Conflict-retry transaction loop & multi-dialect schema/upsert compatibility | `server/verification/bugProperties.test.ts`, `server/verification/behavioral.test.ts` |
| BUG-017 | v0.0.4 | Agent panel URL update drifting agents onto unreachable URLs or missing `panelUrl` exclusion on upgrades | Verify-before-switch rollout state machine; rollback + backoff; never leak `panelUrl` in upgrade events | `formal/inv_09_panel_url_rollout.smt2`, `server/verification/bugProperties.test.ts` |
| BUG-018 | v0.0.5 | Chained tunnel/forward-group hop resolution infinite loops on cyclic references | Topological DAG acyclicity (`<= 19` hops) & visited-set bounded traversal (`<= |V|`) | `formal/inv_05_topology_dag.smt2`, `server/verification/bugProperties.test.ts` |
| BUG-019 | v0.0.3 | Disabled user accounts retaining active sessions; cross-tenant rule/template RBAC leak | Immediate session invalidation on disable; strict owner/admin checks across all routers | `server/verification/safety.test.ts` |
| BUG-020 | v0.0.2 | Tunnel exit port allocation collisions & orphaned self-tests on deleted rules | Exclusive exit-port reservation; orphan self-tests never claimed or dispatched | `server/verification/bugProperties.test.ts`, `server/verification/behavioral.test.ts` |
| BUG-021 | v0.0.3 | SSRF via DB host config, oversized JSON body DoS, unbounded replay/status caches | Private/loopback DB guard, strict body-size caps, bounded Map eviction under flood | `server/verification/safety.test.ts` |
| BUG-022 | v0.0.4 | Panel version update check stalling without GitHub accelerator/direct fallback | Accelerator-first download candidates with direct GitHub fallback & bounded metadata cache | `shared/verification.test.ts`, `server/verification/bugProperties.test.ts` |
| BUG-023 | v0.0.6 | High-frequency heartbeat JSON hashing & traffic batch 4ms floor bottlenecking ingest | O(1) `topologyEpoch` steady-state heartbeat cache & microtask-coalesced prepared-SQL ingest | `server/verification/perf100x.test.ts` |
| BUG-024 | v0.0.3 | Single-source installer drift & symlink traversal during Docker self-upgrade | Symlink/path-traversal rejection & single-source install script consistency | `server/verification/safety.test.ts`, `scripts/check-versions.test.mjs` |

## 3. Go Agent Runtime, Sync & Network Guard (`BUG-025`..`BUG-037`)

| Bug ID | Release | Historical Bug Family | Invariant / Property Enforced | Verification Suite |
|--------|---------|-----------------------|-------------------------------|--------------------|
| BUG-025 | v0.0.7 | Protocol narrowing (`tcp+udp -> tcp`) leaving orphaned Realm/GOST UDP listeners | `realmRemovalLanes` & `planGostDelta` remove stale `both`/obsolete lanes leaving zero orphans | `formal/inv_07_additive_sync.smt2`, `agent/bug_properties_test.go` |
| BUG-026 | v0.0.7 | Disjoint TCP & UDP rules sharing a port clobbering each other's kernel/Realm state | Disjoint protocol isolation preserves independent TCP/UDP listeners & iptables rules | `agent/bug_properties_test.go`, `agent/behavioral_test.go` |
| BUG-027 | v0.0.6 | Counter drop / process restart causing uint64 underflow or double-billed traffic | `trafficByteDeltas` resets baseline on new epoch/drop (`delta >= 0`); durable pending-report checkpoint | `formal/inv_08_counter_restart.smt2`, `agent/bug_properties_test.go` |
| BUG-028 | v0.0.4 | Clock-skew auth failures & unbounded retry loops or NTP step breaking envelope decrypt | V1/V2 proof window + monotonic clock anchor + dual-latch retry loop (`<= 2` retries) | `formal/inv_06_auth_crypto_window.smt2`, `agent/safety_test.go` |
| BUG-029 | v0.0.3 | Host firewall port reconciliation leaks & multi-instance slot interference | Firewall port lifecycle convergence & per-instance panel-key slot isolation | `agent/bug_properties_test.go`, `agent/behavioral_test.go` |
| BUG-030 | v0.0.7 | GOST additive sync rollback deleting other operators' listeners or failing on empty service name | Dependency-ordered delta (`services -> chains -> limiters`), scoped rollback & safe name inference | `agent/bug_properties_test.go`, `agent/behavioral_test.go` |
| BUG-031 | v0.0.7 | Dynamic Realm back-to-back crash missing rehydration after process restart | Generation-tracked rehydration converges all tracked dynamic endpoints | `agent/behavioral_test.go`, `agent/bug_properties_test.go` |
| BUG-032 | v0.0.5 | UDP reply source-address asymmetry breaking NAT/multi-homed clients | Sticky UDP reply source symmetry & session lock freedom during dial/close | `agent/bug_properties_test.go`, `agent/behavioral_test.go` |
| BUG-033 | v0.0.6 | Symlinked parent directory escape on managed config writes & unverified upgrade binaries | Reject symlink parents/path traversal; SHA-256 checksum verification + binary rollback | `agent/safety_test.go` |
| BUG-034 | v0.0.6 | Out-of-order action handoff races & stale readiness cache masking retry failures | Action handoff guard/finalizer serialization & readiness cache bypass on retry | `agent/bug_properties_test.go` |
| BUG-035 | v0.0.5 | Unbounded DNS watch cache growth & uncoalesced service-batcher storms | Bounded DNS cache + coalesced service batcher & tcping/heartbeat report gating | `agent/bug_properties_test.go`, `agent/safety_test.go` |
| BUG-036 | v0.0.6 | Container root / unprivileged container test & conntrack/connection-limit failures | Graceful empty skip when unprivileged; canonical/expanded IPv6 DNAT matching | `agent/behavioral_test.go`, `agent/bug_properties_test.go` |
| BUG-037 | v0.0.7 | Per-packet string IP map allocations & `/proc/net` `strings.Fields` GC churn | Zero-alloc `netip.Addr` + prefix table DPI/limiters & byte-cursor `/proc` scanner (`>=100x`) | `agent/bench_100x_test.go` |

## 4. Client UI, i18n, Delivery & Safety (`BUG-038`..`BUG-043`)

| Bug ID | Release | Historical Bug Family | Invariant / Property Enforced | Verification Suite |
|--------|---------|-----------------------|-------------------------------|--------------------|
| BUG-038 | v0.0.7 | Language switch reloading page and losing active form inputs / captcha state | Zero-refresh live `zh-CN <-> en` toggle preserves controlled inputs & captcha | `client/src/verification/behavioral.test.tsx` |
| BUG-039 | v0.0.3 | Orphaned / mismatched `zh` vs `en` i18n keys or `{var}` placeholder drift | 100% key parity & `{var}` placeholder bijection between active `zh` and `en` maps | `client/src/verification/bugProperties.test.ts` |
| BUG-040 | v0.0.2 | Port-range parser/expander edge failures, rule sort/filter instability & latency chart peak clipping | Port-range roundtrip bijection, deterministic sort stability, peak-preserving chart bucketing | `client/src/verification/bugProperties.test.ts` |
| BUG-041 | v0.0.7 | XSS via untrusted URL/download/clipboard targets & backend panel URL loopback drift | Reject `javascript:`/`data:` redirect vectors; warn on loopback/drift URLs; escape/focus traps | `client/src/verification/safety.test.tsx` |
| BUG-042 | v0.0.2 | Route chunk eager-bundling regressions breaking lazy startup delivery | Vite manifest keeps `Home`/`Login`/`Rules`/`Hosts`/`Settings`/`Operations` lazy | `scripts/check-client-delivery.mjs` |
| BUG-043 | v0.0.7 | O(N*M) per-row table `.find()`/`.filter()` & nested i18n split-path render lag | Pre-indexed `Map` view-model projection & flat i18n lookup (`>=100x` speedup) | `client/src/verification/bugProperties.test.ts` |

## 5. Rust Dataplane (`BUG-044`..`BUG-048`)

| Bug ID | Release | Historical Bug Family | Invariant / Property Enforced | Verification Suite |
|--------|---------|-----------------------|-------------------------------|--------------------|
| BUG-044 | v0.0.6 | Token-bucket underflow, burst overshoot, or `WAIT_CHUNK > burst` deadlock on `set_rate` | Saturating refill, `0 <= tokens <= burst`, `admitted(dt) <= burst + rate*dt`, `16 KiB <= burst` | `formal/inv_10_ratelimit_bounds.smt2`, `dataplane/src/ratelimit.rs` |
| BUG-045 | v0.0.7 | Partial `both` (TCP+UDP) bind failure leaking already-bound TCP socket or rate limiter refs | Atomic rollback releases TCP listener & rate-limiter handles on UDP bind error | `dataplane/src/main.rs` (`cargo test --release`) |
| BUG-046 | v0.0.7 | PROXY protocol v2 non-proxy prefix misparse & mixed IPv4-src/IPv6-dst encoding bug | Strict v2 header/length validation, deadline cap & IPv6-mapped encoding for mixed families | `dataplane/src/proxy_proto.rs` (`cargo test --release`) |
| BUG-047 | v0.0.7 | Guard stop racing UDP reply thread causing `EADDRINUSE` on immediate rebind; TCP half-close truncation | `stop()` joins UDP reply threads before returning; TCP half-close drains peer response | `dataplane/src/guard.rs` (`cargo test --release`) |
| BUG-048 | v0.0.7 | False-positive SOCKS5/HTTP/TLS DPI classification & non-fastpath overhead after inspection window | SOCKS5 confirmed only on server reply; fastpath promotion after window; `>=100x` throughput | `dataplane/src/inspect.rs`, `dataplane/src/protocol.rs` (`cargo test --release`) |
