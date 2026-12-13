# 数据库配置

JustForward 支持 **SQLite（默认）**、**MySQL 8.0.13+** 与 **PostgreSQL 12+**。

## 推荐方式：后台在线切换

1. 以默认 SQLite（`./data/justforward.db`）启动面板并登录。
2. 进入「系统设置 → 备份恢复 → 数据库在线切换」，填写目标 MySQL / PostgreSQL 连接参数，点击**测试连接**后执行一键迁移。
3. 面板自动将配置持久化至 `./data/database.json`（权限 `0600`），重启后自动生效；SQLite 路径变更也须保持在 `/data/` 内。

## 环境变量覆盖（首次启动直连外部库）

如需强制固定数据库类型，可在 `docker-compose.yml` 设置 `DATABASE_TYPE=mysql|postgresql` 及 `MYSQL_*` / `POSTGRES_*`（详见 [环境变量](./env-vars.md)）。注意：设置 `DATABASE_TYPE` 后会覆盖 `./data/database.json`；Docker 内访问宿主机数据库请使用 `host.docker.internal` 或内网 IP，勿填 `127.0.0.1`。

## 连接池与排障

- MySQL / PostgreSQL 连接池按主机规模自动调整（`16/24/32` 档位），支持启动健康检查与数据库不可用门控页。
- 连接失败排查：核对端口、账号权限、SSL 开关、容器网络连通性以及 `docker logs justforward-panel`。详见 [常见问题排查](./troubleshooting.md)。
