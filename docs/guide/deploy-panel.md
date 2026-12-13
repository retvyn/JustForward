# 部署总览

JustForward 面板仅通过 **多架构 Debian Docker Compose** 部署（`linux/amd64` / `linux/arm64`），内置双端口分离监听：

- **`54321`（Web 管理口）**：仅提供前端页面、`/api/trpc`、`/api/locale` 与 `/api/database-health`（`/api/agent/*` 返回 `404`）。
- **`54322`（Agent 通信口）**：仅提供加密 `/api/agent/*`、`/api/sync`、`/api/stream` 与 `/api/database-health`（Web 与 `/api/trpc` 返回 `404`）。

推荐流程：[部署前准备](./preparation.md) → [Docker 部署](./deploy-docker.md) → [首次初始化](./first-setup.md) → [HTTPS 与反向代理](./reverse-proxy.md) → [安装 Agent](./agent.md)。外部数据库见 [数据库配置](./database.md)。
