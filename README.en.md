<div align="center">
  <img src="./client/public/logo.svg" width="72" height="72" alt="JustForward" />
  <h1>JustForward</h1>
  <p>High-performance Linux native kernel forwarding & encrypted tunnel panel (JustForward Native Engine / GOST / Realm / iptables / nftables / socat)</p>
  <p>
    <a href="https://github.com/retvyn/JustForward/releases"><img src="https://img.shields.io/github/v/release/retvyn/JustForward?include_prereleases&label=Release&color=0ea5e9" alt="Release" /></a>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT" /></a>
    <a href="./Dockerfile"><img src="https://img.shields.io/badge/Docker-amd64%20%7C%20arm64-2496ED?logo=docker&logoColor=white" alt="Docker" /></a>
  </p>
  <p><a href="./README.md">简体中文</a> · <strong>English</strong> · <a href="./docs/guide/index.md">Docs</a> · <a href="https://github.com/retvyn/JustForward/releases">Releases</a></p>
</div>

## Key Capabilities

- **JustForward Native Kernel Forwarding Engine** (Linux `5.10+`, compatible with `6.x` including `6.12` and `7.x` kernels, covering both port forwarding and multi-entry × multi-exit tunnels):
  - **High-Throughput Kernel Fastpath**: Built on kernel TC FullNAT (5s FIB/MAC cache, kernel-route `prefsrc` SNAT matching, coalesced checksum updates, `BPF_F_NO_COMMON_LRU` contention avoidance, and pinned-map zero-drop `exec` self-upgrade rehydration), **Sockmap zero-copy TCP**, and opt-in **XDP UDP high-PPS direct forwarding** (`JUSTFORWARD_ENABLE_XDP=1`, off by default for cloud/VirtIO NIC safety).
  - **Native Load Balancing & Adaptive Latency Offloading**: Supports failover, round-robin, cumulative-weight Weyl scheduling, least-connections (`leastconn`), IP-hash, and **EWMA RTT adaptive latency traffic offloading (`latency`)** directly in the kernel and dataplane, featuring **independent TCP/UDP backend health pools**, **selective zero-drop backend failover** (existing connections on healthy backends stay uninterrupted), opt-in **reply-expected UDP failover** (`udpExpectReply`, disabled by default to avoid false failover or duplicate datagram replay on one-way UDP), and multi-hop relay failover.
  - **Automatic Transparent Fallback**: Automatically transitions per host between pure kernel passthrough and smart inspection based on protocol blocking, PROXY Protocol v1/v2, IPv4/IPv6 cross-family, and local/loopback landing targets, with dual-NIC/multi-IP policy-routed transparent forwarding, automatic host firewall port opening, 5-tuple FullNAT source-port reuse (compatible with small-port NAT VPS), lock-free Per-CPU + merged kernel/userspace accounting, and unified EDT rate pacing.
- **Out-of-the-Box Multi-Queue & High-BDP Kernel Tuning**: Installer and Agent runtime automatically preserve/configure `root mq` with independent lock-free per-queue `fq` children on multi-queue NICs (avoiding single global TX qdisc lock contention), and best-effort enable BBR, 32 MiB BDP socket/TCP windows, `tcp_slow_start_after_idle=0`, and `tcp_mtu_probing=1`. Unsupported older kernels or restricted containers gracefully disable the native engine in the UI without blocking Agent installation.
- **Zero-Dependency Rust High-Performance Dataplane (`justforward-dataplane`) & Go Fallback Parity**: Features Linux `SO_REUSEPORT` multi-core reactors, batched `recvmmsg`/`sendmmsg` UDP I/O, O(1) generation-indexed `ConnSlab`, zero-allocation direct-write fastpaths, runtime-dispatched SIMD (`AVX2`/`SSE2`, `NEON`) for first-packet HTTP/SOCKS/TLS inspection and PROXY Protocol v1/v2, directional `SO_MARK`/`SO_BINDTODEVICE` egress policy-routing isolation, zero-blackhole DDNS UDP failover, bounded half-open probe timeouts, and container-memory-tiered connection/buffer caps to prevent OOM; the Go fallback path maintains parity for weighted scheduling, `leastconn`, raw-byte IP-hash, and independent TCP/UDP health tracking.
- **Multi-Engine Tunnels & Forwarding Ecosystem**: Integrates hardened GOST (`justforward-runtime`), hardened Realm (`justforward-realm`), `iptables`, `nftables`, and `socat` alongside the JustForward native engine, supporting multi-entry/multi-exit topologies, chained multi-hop forwarding, failover/round-robin/weighted/random/least-conn/IP-hash/latency balancing, and active latency/speed tests; enforces **per-port readiness reporting** across engines (preventing false running status on partial bind conflicts or rollbacks), immediate global protocol master-switch enforcement, and per-rule/tunnel quarantine for legacy incompatible configs; hardened Realm adds `auto_failback` active-recovery/sticky failover, pure-UDP (`no_tcp=true`), `/health` bind-conflict detection, binary-replacement auto-restart, and unified Guard rate-limiting + split dual-protocol protection alongside GOST (preserving real client source IP for UDP `ip_hash`).
- **Dual-Port Isolation, Hardened Security & Online Operations**: Strictly separates Web management (`54321`) and encrypted Agent communication (`54322`) by default, with `challenge-v2` (AES-256-CTR + HMAC-SHA256) replay-resistant auth, `Origin`/`Sec-Fetch-Site` CSRF defense-in-depth, single-session lease revocation, end-to-end traffic & API idempotency, and Z3 SMT / TLA+ formal invariant verification; the installer and upgrader enforce strict SHA256 and version self-checks across Agent, Rust dataplane, hardened Realm, and hardened GOST (aborting and preserving existing binaries on error to prevent silent downgrade); includes built-in SQLite with zero-downtime online migration to MySQL / PostgreSQL, in-panel self-upgrade, zero-drop Agent `exec` upgrade, multi-panel slot isolation, and live English / Simplified Chinese UI.

## Panel Deployment (Docker Compose)

The JustForward panel is deployed purely via **Docker Compose** — no `.env` file and no panel installer script needed. Container-internal defaults are baked directly into the image with **dual-port listening enabled by default** (`NODE_ENV=production`, Web admin port `54321`, Agent API port `54322`, data directory `/data`, and SQLite `/data/justforward.db`), making it straightforward to apply separate WAF, firewall, and security-group policies to Web management vs. Agent node traffic.

### 1. Quick Start

Make sure Docker and the Docker Compose plugin are installed, then run:

```bash
mkdir -p justforward && cd justforward
curl -fsSLO https://raw.githubusercontent.com/retvyn/JustForward/main/docker-compose.yml
docker compose up -d
```

Or create `docker-compose.yml` directly with the following contents and run `docker compose up -d`:

```yaml
name: justforward

services:
  justforward:
    image: ghcr.io/retvyn/justforward:latest
    container_name: justforward-panel
    restart: unless-stopped
    extra_hosts:
      - "host.docker.internal:host-gateway"
    ports:
      - "54321:54321"  # Web panel UI & admin API (Agent endpoints return 404)
      - "54322:54322"  # Dedicated Agent communication API (Web UI & admin API return 404)
    volumes:
      - ./data:/data
    logging:
      driver: local
      options:
        max-size: "20m"
        max-file: "3"
```

### 2. Dual-Port Isolation & Persistence

- **Default dual-port separation (WAF & firewall friendly)**:
  - **`54321` (Web admin port)**: Serves ONLY the Web UI and `/api/trpc` admin API (returns `404` on `/api/agent/*`), so you can enforce strict WAF bot challenges, admin IP allowlists, or VPN-only rules without disrupting Agents.
  - **`54322` (Agent communication port)**: Serves ONLY the encrypted `/api/agent/*` protocol and health probe (returns `404` on Web UI and `/api/trpc`), so you can restrict firewall access to forwarding nodes or apply API-specific WAF policies without exposing the login surface.
- **Custom host ports**: Edit only the left-hand host port under `ports` (e.g. `"8080:54321"` / `"8081:54322"`), keep `:54321` and `:54322` unchanged, and re-run `docker compose up -d`. If you remap host port `54322` or terminate HTTPS on a reverse proxy, set **Settings → System → Panel Backend URL** to the reachable Agent URL (e.g. `http://SERVER_IP:8081` or `https://agent.example.com`).
- **Persistence & external databases**: All panel state is persisted in `./data` alongside `docker-compose.yml` (SQLite at `./data/justforward.db`, logs in `./data/logs/`, auto-generated session secret at `./data/jwt.secret`). To use external MySQL (8.0.13+) or PostgreSQL (12+), open **Settings → Backup & Restore → Database Online Switch** after login to test and migrate online (saved automatically to `./data/database.json`).
- **UI language**: Automatically matches your browser locale (English / Simplified Chinese) and can be switched anytime from the top bar.

### 3. Common Panel Operations

Run inside the directory containing `docker-compose.yml`:

```bash
# Check status and logs
docker compose ps
docker compose logs -f --tail 100

# Upgrade panel (or click Check for updates -> Upgrade directly in System Settings; back up ./data first: cp -a ./data ./data.bak)
docker compose pull && docker compose up -d

# Reset admin password / re-enable a disabled admin account
docker exec -u justforward:justforward -it justforward-panel node dist/reset-admin-password.js --enable-account

# Uninstall panel (ensure backups are saved first)
docker compose down && rm -rf ./data docker-compose.yml
```

> Panel images are published to `ghcr.io/retvyn/justforward` (`linux/amd64` and `linux/arm64`); Agent binaries (with embedded JustForward kernel bytecode), Rust dataplane (`justforward-dataplane-linux-amd64` / `arm64`), hardened GOST (`gost-amd64` / `arm64`), hardened Realm (`realm-amd64` / `arm64`), panel self-upgrade overlay (`justforward-panel-overlay.tar.gz`), and `SHA256SUMS` (10 release assets) are published on [GitHub Releases](https://github.com/retvyn/JustForward/releases). If hosts have slow or restricted access to GitHub, configure a proxy URL in **Settings → System → GitHub Download Accelerator** (or pass `--github-accelerator` to `install-agent.sh`); downloads automatically fall back to direct GitHub on failure.

## First Login & Agent Setup

Managed hosts require Linux (`linux/amd64` / `linux/arm64`) with root privileges:

1. Open `http://<SERVER_IP>:54321` and sign in with the default credentials **`JustForward`** / **`JustForward`**.
2. On first login, the panel **requires changing the default password** before accessing any feature (keeping the username `JustForward` is optional).
3. Configure the reachable panel backend URL under **Settings → System** (HTTPS reverse proxy via Nginx / Caddy / 1Panel recommended in production), and optionally configure **GitHub Download Accelerator** if managed hosts cannot access GitHub directly.
4. Run the zero-argument interactive management menu on the target host (guided install, multi-instance numbered selection for upgrade, forwarding runtime installation, start/stop/restart, status/logs, and uninstall):

```bash
curl -fsSL 'https://raw.githubusercontent.com/retvyn/JustForward/main/scripts/install-agent.sh' | sh
```

Non-interactive CLI flags (or copy the host-specific install command from **Host Monitoring → Add Host**; proxy config is saved as `proxyUrl` in `/etc/justforward/agent/config.json` for panel control traffic and binary downloads only — see [Agent Proxy Guide](docs/guide/agent-proxy-manager.md)):

```bash
# Direct install (add --version vX.Y.Z to pin a release)
curl -fsSL 'https://raw.githubusercontent.com/retvyn/JustForward/main/scripts/install-agent.sh' | \
  sh -s -- --panel 'https://panel.example.com' --token 'YOUR_AGENT_TOKEN'

# Install via GitHub accelerator mirror (falls back to direct GitHub on failure)
curl -fsSL 'https://mirror.example.com/https://raw.githubusercontent.com/retvyn/JustForward/main/scripts/install-agent.sh' | \
  sh -s -- --panel 'https://panel.example.com' --token 'YOUR_AGENT_TOKEN' --github-accelerator 'https://mirror.example.com'

# Install via proxy
curl --proxy 'socks5h://127.0.0.1:1080' -fsSL 'https://raw.githubusercontent.com/retvyn/JustForward/main/scripts/install-agent.sh' | \
  sh -s -- --panel 'https://panel.example.com' --token 'YOUR_AGENT_TOKEN' --proxy 'socks5h://127.0.0.1:1080'

# Upgrade / Install forwarding runtime (iptables|nftables|realm|socat|gost; JustForward native engine is built into Agent + Dataplane) / Uninstall (add --panel URL or --all on multi-panel hosts)
curl -fsSL 'https://raw.githubusercontent.com/retvyn/JustForward/main/scripts/install-agent.sh' | sh -s -- --upgrade
curl -fsSL 'https://raw.githubusercontent.com/retvyn/JustForward/main/scripts/install-agent.sh' | sh -s -- --install-tool gost
curl -fsSL 'https://raw.githubusercontent.com/retvyn/JustForward/main/scripts/install-agent.sh' | sh -s -- --uninstall
```

> Deleting a host from the panel can also trigger remote Agent self-uninstall, removing only that panel's slot without disturbing sibling panel instances on the same host.

## Configuration & Paths Reference

| Item | Default / Path | Notes |
| --- | --- | --- |
| Default admin login | `JustForward` / `JustForward` | Auto-seeded on fresh boot; forced password change on first login (username change optional) |
| Host data directory | `./data` (alongside `docker-compose.yml`) | Mounted to `/data`; stores SQLite (`./data/justforward.db`), external DB config (`./data/database.json`), logs (`./data/logs/`), and internal session secret (`./data/jwt.secret`) |
| Web admin port | `54321:54321` (container fixed `54321`) | Web UI & admin API only (`/api/agent/*` returns `404`); change only the left-hand host port |
| Agent API port | `54322:54322` (container fixed `54322`) | Enabled by default; encrypted Agent API only (Web UI returns `404`); direct HTTP auto-targets `:54322` |
| Database | `sqlite` (`./data/justforward.db`) | Supports `sqlite`, `mysql` (8.0.13+), `postgresql` (12+); migrate online in Settings → Backup & Restore → Database Online Switch |
| Agent config | `/etc/justforward/agent/config.json` (named slots: `/etc/justforward/instances/<key>/agent/config.json`) | Panel URL, node token, and optional `proxyUrl` |
| Backup & Restore | Settings → Backup & Restore | Passwordless export or AES-256-GCM encrypted backup |

See the [Documentation](docs/guide/index.md) and [Environment Variables Reference](docs/guide/env-vars.md) for advanced options.

## License

Released under the [MIT](./LICENSE) License.
