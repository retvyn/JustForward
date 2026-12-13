# 部署前准备

| 项目 | 面板宿主机 | Agent 转发节点 |
| --- | --- | --- |
| 系统 | 支持 Docker Compose v2 的 Linux（`amd64` / `arm64`） | Linux（systemd / OpenRC / SysV / 容器，`amd64` / `arm64`），需 root |
| 端口 | `54321`（Web 管理）、`54322`（Agent 通信） | 需放行转发入口端口与隧道承载端口 |
| 数据库 | 默认内置 SQLite（`./data/justforward.db`），可后台切换 MySQL 8.0.13+ / PostgreSQL 12+ | 无需数据库 |
| 网络 | 可拉取 GHCR 镜像（或通过 `JUSTFORWARD_IMAGE` 指定镜像源） | 可访问面板地址与 GitHub Releases（支持 `--github-accelerator` 与 `--proxy`） |

> 宿主机建议启用 `systemd-timesyncd` 或 `chrony`；部署前确认安全组与系统防火墙放行对应端口。下一步：[Docker 部署](./deploy-docker.md)。
