# 文档目录

## 开始使用
- [快速开始](./quick-start.md) — 5 分钟完成面板部署与首条规则转发
- [部署前准备](./preparation.md) — 系统、端口、网络与数据库前置条件
- [首次初始化](./first-setup.md) — 默认登录 `JustForward / JustForward` 与基础配置
- [界面与常用操作](./interface.md) — 语言/主题、表格布局与批量操作

## 面板部署与配置
- [部署总览](./deploy-panel.md) — 双端口分离架构与部署入口
- [Docker 部署](./deploy-docker.md) — Docker Compose 多架构部署与持久化
- [数据库配置](./database.md) — SQLite / MySQL / PostgreSQL 在线切换
- [HTTPS 与反向代理](./reverse-proxy.md) — Nginx / Caddy 双端口反代与 SSE 配置
- [环境变量](./env-vars.md) — 面板、数据库、自动选源与 Agent 安装变量

## Agent、隧道与转发
- [安装 Agent](./agent.md) — 交互菜单、多实例隔离、升级与排障
- [Agent SOCKS / HTTP 代理](./agent-proxy-manager.md) — `--proxy` / `proxyUrl` 代理配置
- [主机监控](./hosts.md) — 节点状态、指标、端口策略与防火墙
- [隧道管理](./tunnels.md) — GOST / Realm 跨机隧道与多入口端口转发
- [转发规则与限额](./rules.md) — 规则创建、转发组、限速与倍率
- [流量和延迟](./traffic-latency.md) — 计费统计、链路探测与 Looking Glass
- [PROXY Protocol](./proxy-protocol.md) — v1/v2 透传客户端真实 IP

## 运维与开发
- [运维看板](./operations.md) · [目录与日志](./paths-logs.md) · [管理员账号恢复](./account-recovery.md)
- [升级与备份](./upgrade-backup.md) · [版本与文档更新](./releases.md) · [常见问题排查](./troubleshooting.md) · [卸载说明](./uninstall.md)
- [本地开发](./development.md) · [架构参考](../ARCHITECTURE_CN.md)
