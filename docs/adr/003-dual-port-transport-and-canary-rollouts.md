# ADR-003: Dual-Port Agent Isolation, Challenge-V2 Transport & Canary-Gated Rollouts

- **Status**: Accepted
- **Context**: Control-plane traffic (Admin/User UI + tRPC) and Agent traffic (`/api/sync`, `/api/stream`, `/api/agent/*`) have distinct threat models, rate limits, and availability requirements.
- **Decision**:
  1. Isolate Web (`54321`) and Agent (`54322`) listeners (`inv_01`) with AES-256-CTR + HMAC-SHA256 envelopes and `challenge-v2` replay-proof authentication (`inv_06`), tested across TS and Go via shared golden vectors (`shared/testdata/agent_wire_contract.json`).
  2. Gate multi-host Agent upgrades with a Wave 0 canary health check (`server/agentUpgradeRollout.ts`), retain `.bak` binaries until post-restart registration succeeds (`agent/upgrade.go`), and retain the previous Docker overlay with automatic crash-loop rollback (`scripts/docker-entrypoint.sh`).
- **Consequences**: Limits blast radius of faulty upgrades and keeps Agent crypto/transport parity mechanically verified across languages.
