<div align="center">
  <img src="./client/public/logo.svg" width="72" height="72" alt="JustForward" />
  <h1>JustForward</h1>
  <p>Linux 高性能原生内核转发与加密隧道管理面板（JustForward 原生引擎 / GOST / Realm / iptables / nftables / socat）</p>
  <p>
    <a href="https://github.com/retvyn/JustForward/releases"><img src="https://img.shields.io/github/v/release/retvyn/JustForward?include_prereleases&label=Release&color=0ea5e9" alt="Release" /></a>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT" /></a>
    <a href="./Dockerfile"><img src="https://img.shields.io/badge/Docker-amd64%20%7C%20arm64-2496ED?logo=docker&logoColor=white" alt="Docker" /></a>
  </p>
  <p><strong>简体中文</strong> · <a href="./README.en.md">English</a> · <a href="./docs/guide/index.md">使用文档</a> · <a href="https://github.com/retvyn/JustForward/releases">Releases</a></p>
</div>

## 核心特性

- **JustForward 自研原生内核转发引擎**（支持 Linux `5.10+`，兼容 `6.x`（如 `6.12`）与 `7.x` 主流内核，覆盖端口转发与多入口 × 多出口专线隧道）：
  - **高性能内核直通**：基于内核 TC FullNAT（5 秒 FIB/MAC 缓存、内核路由 `prefsrc` 源地址匹配、安全校验和合并、`BPF_F_NO_COMMON_LRU` 抗锁争用与 pinned map `exec` 原地升级不断流重注）、**Sockmap 零拷贝 TCP** 与可选 **XDP UDP 高 PPS 直转**（`JUSTFORWARD_ENABLE_XDP=1` 按需开启，默认关闭以兼顾云服务器 VirtIO 网卡稳定性）。
  - **原生负载均衡与自适应延迟分载**：内核与数据面原生支持主备、轮询、累计权重 Weyl 调度、最小连接数（`leastconn`）、源 IP 哈希及基于 EWMA RTT 的**自适应延迟流量分载（`latency`）**；具备 **TCP / UDP 独立健康池**、后端健康变化时的**选择性零断流故障切换**（健康后端既有连接不断流）、按需开启的 **UDP 回包探测故障切换**（`udpExpectReply`，默认关闭以避免单向 UDP 误判与重复发包），并支持多跳中继容灾（`failover`）。
  - **智能透明兜底**：按主机协议屏蔽、PROXY Protocol v1/v2、跨 IPv4/IPv6 及本机回环落地需求全自动无感切换内核直通与智能分段，支持双网卡/多 IP 策略路由透明转发、宿主防火墙自动放行、五元组源端口复用（兼容小端口 NAT 机）、Per-CPU 无锁与核内外合并计费及统一 EDT 限速。
- **开箱即用的多核与高 BDP 网络调优**：Agent 安装与运行态自动为多队列网卡保留/配置 `root mq` + 每 TX 队列独立无锁 `fq` 子队列（避免全局单锁瓶颈），并按内核能力自动配置 BBR、32 MiB 高 BDP 缓冲窗口、`tcp_slow_start_after_idle=0` 与 `tcp_mtu_probing=1`；不支持的旧内核或受限容器仅在面板置灰禁用原生引擎，不阻断普通或落地主机安装 Agent。
- **零外部依赖 Rust 高性能数据面（`justforward-dataplane`）与 Go 兜底一致性**：支持 Linux `SO_REUSEPORT` 多核 Reactor、`recvmmsg`/`sendmmsg` 批量 UDP、O(1) 代际 `ConnSlab` 与零堆分配直写快路径、运行时 SIMD（`AVX2`/`SSE2`、`NEON`）加速首包 HTTP/SOCKS/TLS 协议识别与 PROXY Protocol v1/v2、`SO_MARK`/`SO_BINDTODEVICE` 定向出口策略路由隔离、DDNS UDP 零黑洞平滑切流与有界半开探测超时，内置容器内存分档连接/缓冲上限防 OOM；Go 兜底路径与数据面保持一致的加权调度、最小连接数、原始 IP 字节级哈希与独立 TCP/UDP 健康池行为。
- **多引擎隧道与转发生态**：除 JustForward 原生引擎外，完整集成加固 GOST（`justforward-runtime`）、加固 Realm（`justforward-realm`）、`iptables`、`nftables` 与 `socat`，支持多入口/多出口拓扑、链式多跳、主备/轮询/加权/随机/最小连接/源 IP 哈希/延迟均衡与实时延迟/测速；支持全引擎**按端口精准就绪校验**（杜绝部分端口冲突或回滚误报运行中）、全局协议总开关实时联动与单条异常规则/隧道隔离容错；加固 Realm 支持 `auto_failback` 主动恢复/粘性主备、纯 UDP（`no_tcp=true`）、`/health` 端口检查、二进制替换自动重启，并与 GOST 统一支持经由 Guard 的 TCP/UDP 限速及双协议拆分保护（保障 UDP `ip_hash` 真实源 IP 透传）。
- **双端口隔离、安全加固与在线运维**：默认严格隔离 Web 管理端口（`54321`）与 Agent 加密通信端口（`54322`），内置 `challenge-v2`（AES-256-CTR + HMAC-SHA256）抗重放认证、`Origin` / `Sec-Fetch-Site` 跨源 CSRF 纵深防护、单点会话租约、全链路流量/API 幂等性保障及 Z3 SMT / TLA+ 形式化不变量验证；安装/升级脚本对 Agent、Rust 数据面、加固 Realm 与加固 GOST 执行严格 SHA256 与版本自检（异常即中止并保留原二进制，防静默降级）；内置 SQLite 并支持在线无缝迁移至 MySQL / PostgreSQL、面板在线热升级、Agent 原地 `exec` 升级、多面板共存管理与中英双语界面。

## 面板安装（Docker Compose）

面板主控端统一使用 **Docker Compose** 部署，无需 `.env` 文件，也无需额外面板安装脚本。容器内部已固化运行参数并**默认启用双端口分离监听**（`NODE_ENV=production`、Web 管理端口 `54321`、Agent 通信端口 `54322`、数据目录 `/data` 及 SQLite 数据库 `/data/justforward.db`），便于在 WAF、防火墙与安全组上对管理后台和节点通信分别制定独立防护策略。

### 1. 快速启动

确保服务器已安装 Docker 与 Docker Compose 插件后执行：

```bash
mkdir -p justforward && cd justforward
curl -fsSLO https://raw.githubusercontent.com/retvyn/JustForward/main/docker-compose.yml
docker compose up -d
```

也可以直接在目录中新建 `docker-compose.yml` 并写入以下内容后执行 `docker compose up -d`：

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
      - "54321:54321"  # Web 管理面板（仅提供网页与后台 API，不暴露 Agent 接口）
      - "54322:54322"  # Agent 通信专用端口（仅提供加密节点 API，不暴露网页与后台）
    volumes:
      - ./data:/data
    logging:
      driver: local
      options:
        max-size: "20m"
        max-file: "3"
```

### 2. 双端口隔离与数据库说明

- **默认双端口严格隔离（推荐配合 WAF / 防火墙分别防护）**：
  - **`54321`（Web 管理端口）**：仅提供前端页面与管理后台 `/api/trpc`（访问 `/api/agent/*` 返回 `404`），可在 WAF / 防火墙安心配置严格人机质询、管理员 IP 白名单或仅内网访问，不影响节点通信。
  - **`54322`（Agent 通信端口）**：仅提供 HMAC+AES-256-CTR 加密签名的 `/api/agent/*` 接口与健康检查（访问网页与后台返回 `404`），可在防火墙仅放行节点 IP 或套用纯 API / 长连接防护规则，不暴露管理后台登录面。
- **自定义宿主机端口**：只需修改 `ports` 冒号左侧的宿主机端口（如 `"8080:54321"`、`"8081:54322"`），右侧 `:54321` / `:54322` 保持不变，保存后执行 `docker compose up -d`。如修改了 `54322` 的宿主机映射端口或使用了反向代理域名，请在「系统设置 → 面板后端地址」填写 Agent 实际可达的地址（如 `http://服务器IP:8081` 或 `https://agent.example.com`）。
- **数据持久化与外部数据库**：所有持久化文件保存在 `docker-compose.yml` 同级的 `./data` 目录（SQLite 数据库 `./data/justforward.db`、日志 `./data/logs/`、自动生成的会话密钥 `./data/jwt.secret`）。如需使用外部 MySQL（8.0.13+）或 PostgreSQL（12+），启动后直接进入面板「系统设置 → 备份恢复 → 数据库在线切换」在线测试并一键迁移（配置自动持久化到 `./data/database.json`）。
- **界面语言**：自动跟随浏览器语言切换（简体中文 / English），页面右上角可随时手动切换。

### 3. 面板常用维护命令

在 `docker-compose.yml` 所在目录执行：

```bash
# 查看状态与日志
docker compose ps
docker compose logs -f --tail 100

# 升级面板（也可在后台「系统设置 → 版本升级」直接点击检查更新并在线升级；建议先 cp -a ./data ./data.bak 备份）
docker compose pull && docker compose up -d

# 重置管理员密码 / 解封被禁用的管理员账号
docker exec -u justforward:justforward -it justforward-panel node dist/reset-admin-password.js --enable-account

# 卸载面板（先确认已备份数据）
docker compose down && rm -rf ./data docker-compose.yml
```

> 面板镜像发布在 `ghcr.io/retvyn/justforward`（支持 `linux/amd64` 与 `linux/arm64`）；节点 Agent（内置 JustForward 原生内核字节码）、Rust 数据面（`justforward-dataplane-linux-amd64` / `arm64`）、加固 GOST（`gost-amd64` / `arm64`）、加固 Realm（`realm-amd64` / `arm64`）、面板热升级包（`justforward-panel-overlay.tar.gz`）及 `SHA256SUMS` 校验文件（共 10 项发布资产）发布在 [GitHub Releases](https://github.com/retvyn/JustForward/releases)。如果部分主机访问 GitHub 较慢或受限，可在后台「系统设置 → GitHub 下载加速」配置加速站（或在安装脚本传入 `--github-accelerator`），下载异常时会自动回退直连 GitHub。

## 首次登录与节点接入（Agent）

被管理节点需为 Linux（`linux/amd64` / `linux/arm64`）并具备 root 权限：

1. 打开 `http://<服务器IP>:54321`，使用初始默认账号密码 **`JustForward`** / **`JustForward`** 登录。
2. 首次登录后系统会**强制要求修改默认密码**（账号名默认保持 `JustForward`，可按需修改），保存后即可进入后台。
3. 在「系统设置 → 系统配置」填写 Agent 可达的面板后端地址（生产环境建议通过 Nginx / Caddy / 1Panel 反代 HTTPS），如节点访问 GitHub 受限也可在此配置「GitHub 下载加速」。
4. 在目标节点执行零参数交互式管理菜单（引导接入面板、按编号选择多实例升级 / 补装转发组件 / 启停重启 / 查看状态与日志 / 卸载）：

```bash
curl -fsSL 'https://raw.githubusercontent.com/retvyn/JustForward/main/scripts/install-agent.sh' | sh
```

非交互 / 自动化参数示例（也可在面板「主机监控 → 添加主机」直接复制专属安装命令；代理配置保存在 `/etc/justforward/agent/config.json` 的 `proxyUrl`，仅用于面板通信与二进制下载，详见 [Agent 代理指南](docs/guide/agent-proxy-manager.md)）：

```bash
# 直接安装（可追加 --version vX.Y.Z 指定版本）
curl -fsSL 'https://raw.githubusercontent.com/retvyn/JustForward/main/scripts/install-agent.sh' | \
  sh -s -- --panel 'https://panel.example.com' --token 'YOUR_AGENT_TOKEN'

# 通过 GitHub 加速站安装（失败时自动回退直连 GitHub）
curl -fsSL 'https://mirror.example.com/https://raw.githubusercontent.com/retvyn/JustForward/main/scripts/install-agent.sh' | \
  sh -s -- --panel 'https://panel.example.com' --token 'YOUR_AGENT_TOKEN' --github-accelerator 'https://mirror.example.com'

# 通过代理安装
curl --proxy 'socks5h://127.0.0.1:1080' -fsSL 'https://raw.githubusercontent.com/retvyn/JustForward/main/scripts/install-agent.sh' | \
  sh -s -- --panel 'https://panel.example.com' --token 'YOUR_AGENT_TOKEN' --proxy 'socks5h://127.0.0.1:1080'

# 升级 / 补装转发组件（iptables|nftables|realm|socat|gost；JustForward 原生引擎随 Agent 与数据面内置）/ 卸载（多面板共存主机可追加 --panel URL 或 --all）
curl -fsSL 'https://raw.githubusercontent.com/retvyn/JustForward/main/scripts/install-agent.sh' | sh -s -- --upgrade
curl -fsSL 'https://raw.githubusercontent.com/retvyn/JustForward/main/scripts/install-agent.sh' | sh -s -- --install-tool gost
curl -fsSL 'https://raw.githubusercontent.com/retvyn/JustForward/main/scripts/install-agent.sh' | sh -s -- --uninstall
```

> 在面板「主机管理」删除节点时，也可直接下发远程 Agent 自卸载指令，自动清理对应面板槽位的服务、配置与运行态而不影响同机其他面板实例。

## 配置与路径速查

| 项目 | 默认值 / 路径 | 说明 |
| --- | --- | --- |
| 初始管理员账号 | `JustForward` / `JustForward` | 首次启动自动创建；登录后强制修改密码（账号名可改可不改） |
| 宿主机数据目录 | `./data`（`docker-compose.yml` 同级目录） | 挂载至容器 `/data`，保存 SQLite（`./data/justforward.db`）、外部库配置（`./data/database.json`）、日志（`./data/logs/`）与内部会话密钥（`./data/jwt.secret`） |
| Web 管理端口 | `54321:54321`（容器内固定 `54321`） | 仅提供 Web UI 与后台 API（屏蔽 `/api/agent/*`）；改对外端口只需改左侧宿主机端口 |
| Agent 通信端口 | `54322:54322`（容器内固定 `54322`） | 默认开启，仅提供 Agent 加密接口（屏蔽 Web UI 与后台 API）；直连默认自动生成 `:54322` |
| 数据库 | 默认 `sqlite`（`./data/justforward.db`） | 支持 `sqlite`、`mysql`（8.0.13+）、`postgresql`（12+）；可在后台「系统设置 → 备份恢复 → 数据库在线切换」在线迁移切换 |
| Agent 配置 | `/etc/justforward/agent/config.json`（多面板槽位：`/etc/justforward/instances/<key>/agent/config.json`） | 面板地址、节点令牌及可选 `proxyUrl` |
| 备份与恢复 | 系统设置 → 备份恢复 | 支持无密码导出与 AES-256-GCM 加密备份 |

更多说明与可选高级环境变量见 [使用文档](docs/guide/index.md) 与 [环境变量参考](docs/guide/env-vars.md)。

## 许可证

本项目基于 [MIT](./LICENSE) 许可证开源。
