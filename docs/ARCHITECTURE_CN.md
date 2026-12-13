# JustForward 架构说明

## 系统组成与数据流

- **Web 面板**：React + Vite（Cloudflare Kumo UI），按路由懒加载。
- **面板服务端**：Express + tRPC，双端口分离监听（`54321` 仅服务 Web UI 与 `/api/trpc`；`54322` 仅服务 HMAC+AES-256-CTR 加密 `/api/agent/*`、`/api/sync`、`/api/stream`）。
- **Go Agent**：运行在受控 Linux 主机上，负责 `iptables` / `nftables` / `realm` / `socat` / 加固 `gost` (`justforward-runtime`) 增量同步、指标采集、延迟探测、流量计数与自升级，零 SSH 托管。
- **Rust Dataplane**：零外部依赖单跳 TCP/UDP 转发器，提供无锁/分片限速、零分配协议识别、PROXY v1/v2 编解码及 Linux `splice` 零拷贝。

```text
Browser -> tRPC/HTTP (:54321) -> Panel Server -> SQLite / MySQL / PostgreSQL
Panel Server (:54322) <-> SSE + Encrypted Heartbeat/Reports <-> Go Agent -> iptables/nftables/realm/socat/gost/dataplane
```

## 数据库与加载策略

- `server/dbRuntime.ts`、`server/dbCompat.ts`、`server/dbSchema.ts` 统一支持 SQLite（默认 `./data/justforward.db`）、MySQL 与 PostgreSQL；空库自动建表并初始化 `JustForward / JustForward`（首次强制改密）。
- 时间以 Unix epoch 秒持久化、流量以字节计量；列表采用服务端 `COUNT + LIMIT/OFFSET` 分页与摘要缓存，选项接口仅返回轻量字段。

## 核心目录

| 路径 | 职责 |
| --- | --- |
| `client/src` | 前端页面、组件、i18n 与 tRPC Client |
| `server/index.ts` / `routers/*` / `repositories/*` | 双端口 Express 启动、tRPC 路由鉴权、多方言仓储与缓存 |
| `server/agent*` | 一次性 challenge-v2 认证、AES-256-CTR 信封、心跳期望状态、SSE 唤醒与上报 |
| `shared/*` | 前后端共享类型、分页、流量倍率与版本定义 |
| `agent/` | Linux Go Agent、内核/进程运行时同步、协议防护与自升级 |
| `dataplane/` | Rust 高性能协议识别、PROXY 协议与令牌桶限速数据面 |
| `scripts/` | 规范安装脚本 `install-agent.sh`、GOST/Realm 补丁构建与版本检查 |

## Agent 安全与发布边界

- Agent 使用无时钟依赖的 `challenge-v2` 认证与端到端加密信封；不提供远程 shell 执行通道。
- 安装脚本唯一源自 `scripts/install-agent.sh`（构建期内联）；Agent、`gost-*`、`realm-*` 及 `SHA256SUMS` 发布至 GitHub Releases（支持可选 GitHub 加速地址与直连回退）并 fail-closed 校验。
- 变更前参考 [本地开发](./guide/development.md) 与 [目录与日志](./guide/paths-logs.md)。
