## Summary

<!-- Describe what changed and why. -->

## Verification

- [ ] `pnpm typecheck && pnpm check:versions && pnpm check:hygiene`
- [ ] `pnpm test` (with real Z3 solver)
- [ ] `pnpm test:dataplane` (if touching `dataplane/` or wire contracts)
- [ ] `pnpm test:agent` (`go vet` + `go test -race ./...`)
- [ ] `scripts/build-runtime.sh` / `scripts/build-realm.sh` (if touching runtime or realm patches)

## High-Blast-Radius Checklist (if applicable)

- [ ] **Cross-language contracts**: Updated TS, Go, Rust, and `shared/testdata/agent_wire_contract.json` together.
- [ ] **Schema parity**: Updated both `drizzle/schema.ts` and `server/dbSchema.ts` (SQLite, MySQL, PostgreSQL).
- [ ] **Rollout & rollback**: Verified canary gating, `.bak` / Docker overlay rollback, and backward compatibility with older Agents.
- [ ] **Docs & version pins**: Synced `shared/runtimeBuild.ts`, `scripts/install-agent.sh`, `scripts/realm-patches/Cargo.lock`, and `docs/guide/env-vars.md`.
