## PR Checklist

- [ ] **Deterministic gates**: Ran relevant `pnpm typecheck`, `check:versions`, `check:hygiene`, `test`, `test:dataplane`, `test:agent`, and runtime/realm builds.
- [ ] **Security & kernel trade-offs**: Reviewed dual-port isolation, SSRF/auth invariants, and opt-in defaults (`kTLS=false`, `MPTCP=false`, `XDP=false`).
- [ ] **Rollout & failure semantics**: Verified canary gating, `.bak` / Docker overlay rollback, fail-closed behavior, and drain budgets.
- [ ] **Compatibility & contracts**: Preserved backward compatibility with older Agents and synced cross-language wire/schema/version pins.
