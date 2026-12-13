# AGENTS.md — JustForward Engineering & Review Guide

This guide documents **architecture invariants, deterministic verification gates, and judgment-only review boundaries** for human engineers and coding agents working in this repository.

## 1. Repository Map

| Layer | Path | Toolchain | Role |
|---|---|---|---|
| Shared types & pure logic | `shared/` | TypeScript `7.x` (browser + Node safe) | Pure domain helpers, wire DTOs, `propCheck`, runtime version pins (`shared/runtimeBuild.ts`) |
| Panel backend | `server/`, `drizzle/` | Node `22+` / `26`, Express, tRPC, Drizzle | Control plane, SQLite/MySQL/PostgreSQL repositories, encrypted Agent transport (`/api/sync`, `/api/stream`), config builders |
| Panel frontend | `client/src/` | React 19, Vite, Tailwind, tRPC | Browser SPA (`tsconfig.client.json` — **zero** Node imports or runtime imports from `server/`) |
| Node Agent | `agent/` | Go `1.27.4` | Heartbeat/SSE client, desired-state reconciliation, GOST/Realm/iptables/nftables/socat management, protocol guard, failover proxy, self-upgrade |
| Optional Rust Dataplane | `dataplane/` | Rust `2021` (zero external crates) | High-speed NDJSON `--stdio` TCP/UDP guard/DPI/PROXY-proto/rate-limiter (`panic = "abort"` — **no prod `.unwrap()`**, `// SAFETY:` required on all `unsafe` blocks) |
| Patched Forwarding Runtimes | `scripts/runtime-patches/` (GOST `v3.3.3`), `scripts/realm-patches/` (Realm `v2.9.6`) | Go + Rust + pinned `Cargo.lock` | Local overlays/patches applied during `build-runtime.sh` and `build-realm.sh` |
| Formal Verification | `formal/` | Z3 (`inv_*.smt2`) + TLA+ (`formal/tla/*.tla`) | 10 non-vacuous Z3 SMT specs (40 theorems) + concurrent state-machine TLA+ specs |

## 2. Hard Invariants (Enforced by Deterministic Tooling)

Before proposing or merging any change, run the relevant deterministic gates:

```bash
pnpm typecheck              # 4 strict tsconfigs (root, server, browser-only client, load-test)
pnpm check:versions         # No hardcoded semver in source; placeholders intact
pnpm check:hygiene          # Import boundaries, Drizzle<->dbSchema parity, runtimeBuild<->install-agent pins, formal refs, Rust safety
pnpm test                   # Z3 formal proofs + repo hygiene + behavioral/safety/property/contract/formalInvariants/perf100x
pnpm build                  # Vite client + chunk delivery verification + esbuild server bundle
pnpm test:dataplane         # Rust dataplane release tests (--locked)
pnpm test:agent             # Go vet + go test -race ./... (includes live Go<->Rust contract E2E when dataplane is built)
```

When touching `scripts/runtime-patches/` or `scripts/realm-patches/`:
```bash
JUSTFORWARD_RUNTIME_OUT_DIR=/tmp/jf-rt bash scripts/build-runtime.sh arm64   # or amd64
JUSTFORWARD_REALM_OUT_DIR=/tmp/jf-rm bash scripts/build-realm.sh native
```
And whenever updating `JUSTFORWARD_RUNTIME_VERSION` or `JUSTFORWARD_REALM_VERSION`:
1. Update `shared/runtimeBuild.ts`, `scripts/install-agent.sh`, `docs/guide/env-vars.md`, and (for Realm) `scripts/realm-patches/Cargo.lock`.
2. `pnpm check:hygiene` will fail if any pin drifts.

## 3. Non-Obvious Tribal Contracts

- **Multi-dialect DB parity**: Every table/column in `drizzle/schema.ts` MUST stay 1:1 with the DDL mini-DSL in `server/dbSchema.ts` (enforced by `pnpm check:hygiene`). Keep `drizzle/schema.ts` builders strongly typed (`SQLite*BuilderInitial`) — never revert them to `: any`.
- **Dual-port isolation (`inv_01`)**: Web port (`54321`) must return `404` on `/api/agent/*`, `/api/sync`, `/api/stream`; Agent port (`54322`) must return `404` on `/api/trpc/*` and UI.
- **Cross-language wire contracts**:
  - `shared/testdata/agent_wire_contract.json` is verified identically by `server/verification/contract.test.ts` (TS) and `agent/contract_test.go` (Go).
  - `proxyProtocolVersion` defaults to `1` across Drizzle, TS (`agentActionCommands.ts`), Go (`protocol_guard.go`), and Rust (`protocol.rs`).
  - `scripts/install-agent.sh` is inlined into the server bundle at build time by `esbuild.config.mjs`.
- **Safe defaults on kernel features**:
  - Realm Linux kTLS (`;ktls`) is **opt-in** (`kaminari/src/opt.rs` defaults `false`) due to Linux `tls_sw` + `splice(2)` and TLS 1.3 `KeyUpdate` quirks across kernel versions.
  - GOST MPTCP (`mptcp: true`) is **opt-in** (`CVE-2026-98432`).
- **Benchmarks vs sanitizers**: Keep timing ratio assertions (`>=100x`) gated off under `go test -race` (`goRaceEnabled`) and Rust debug builds (`#[cfg(not(debug_assertions))]`) so race/debug runs never break.
- **Go style**: Prefer plain `if` statements over adding new micro-closure helpers; avoid new mutable package globals in `agent/`.

## 4. Judgment-Only Review Boundaries (Where Tools Cannot Decide)

Use human/agent judgment for these architectural decisions rather than deferring to automated checks:

1. **Security & kernel risk trade-offs**: dual-port vs reverse-proxy UX; private-target SSRF policy vs intranet forwarding UX; exposing opt-in kTLS/MPTCP toggles vs kernel stability risk; `challenge-v2` downgrade/replay trade-offs.
2. **Upstream patch strategy**: deciding whether to carry a local patch in `scripts/runtime-patches/` or `scripts/realm-patches/`, upstream it, or move functionality into `dataplane/`.
3. **Rollout & failure semantics**: fail-open vs fail-closed behavior during DB outages or overlay crash-loops, canary wave sizing, in-flight connection drain budgets, and zero-downtime SQLite ↔ MySQL/PostgreSQL cutover risk.
4. **Protocol & billing semantics**: multi-hop chain single-billing attribution, CDN mirror failover hysteresis, and backward compatibility with older deployed Agents.
