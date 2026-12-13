# ADR-002: Patched GOST/Realm Runtimes with Opt-In Kernel Features & Optional Rust Dataplane

- **Status**: Accepted
- **Context**: JustForward ships patched `justforward-runtime` (GOST `v3.3.3`) and `justforward-realm` (Realm `v2.9.6`) for multi-hop encrypted tunnels and zero-downtime Unix-API hot reload, plus an optional zero-dependency Rust `justforward-dataplane` for high-throughput protocol inspection, PROXY Protocol translation, and sharded rate limiting.
- **Decision**:
  1. Pin exact upstream commits, SHA-256 checksums (`shared/runtimeBuild.ts`), and a committed `scripts/realm-patches/Cargo.lock` built with `--locked`.
  2. Keep Linux kernel kTLS (`;ktls` in Realm) and MPTCP (`mptcp: true` in GOST) **opt-in** (default off) so default deployments match upstream stability across diverse Linux kernels.
  3. Verify `justforward-runtime`, `justforward-realm`, and `justforward-dataplane` (including live Go↔Rust NDJSON contract E2E) in PR CI rather than only on release tags.
- **Consequences**: Prevents kernel-specific stream drops and patch regressions from reaching release tags while keeping builds reproducible.
