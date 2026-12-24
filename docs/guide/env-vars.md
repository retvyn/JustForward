# 环境变量

## 面板核心变量

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `PORT` / `AGENT_PORT` | `54321` / `54322` | Web 管理口与 Agent 通信口（非合法端口会自动回退默认值） |
| `JUSTFORWARD_PUBLIC_PORT` / `JUSTFORWARD_PUBLIC_BACKEND_PORT` | 自动探测 | 反向代理/容器映射后的对外展示端口 |
| `JUSTFORWARD_PORT_CONFIG_PATH` / `JUSTFORWARD_PORT_MANAGEMENT` | 空 | 自定义端口配置文件路径与端口管理模式（如 `docker`） |
| `SQLITE_PATH` / `DATABASE_CONFIG_PATH` | `/data/justforward.db` / `/data/database.json` | SQLite 与外部数据库配置路径 |
| `JUSTFORWARD_JWT_SECRET_PATH` | `/data/jwt.secret` | JWT 签名密钥持久化路径 |
| `JUSTFORWARD_LOG_DIR` | `/data/logs` | 面板日志目录（JSONL，附带 `requestId`） |
| `JUSTFORWARD_METRICS_ENABLED` / `JUSTFORWARD_METRICS_TOKEN` | `false` / 空 | 开启 `GET /metrics` Prometheus 指标（默认仅回环可访问，配置 Token 后支持 Bearer 鉴权） |
| `JUSTFORWARD_PANEL_RUNTIME_DIR` | `/data/.panel-runtime` | Docker 免 `docker.sock` 热升级覆盖目录（保留上一版本并支持启动崩溃自动回滚） |
| `JUSTFORWARD_UPGRADE_COMMAND` | 空 | 自定义后台升级命令（留空使用内置 OCI 热升级） |
| `JUSTFORWARD_ALLOW_PANEL_AGENT_INSTALL` | `false` | 是否允许从面板直接返回一键安装脚本端点 |
| `JUSTFORWARD_PANEL_TIME_SYNC` / `JUSTFORWARD_PANEL_TIME_SOURCES` | 启用 / 内置多源 | 面板校时开关与逗号分隔 HTTPS 校时来源；`JUSTFORWARD_PANEL_TIME_ALLOW_SINGLE_SOURCE=true` 允许单源 |

## 外部数据库与健康检查（可选，推荐优先后台在线切换）

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `DATABASE_TYPE` / `DB_TYPE` | 空 | 强制指定 `sqlite` / `mysql` / `postgresql`（会覆盖 `database.json`） |
| `MYSQL_URL` / `MYSQL_{HOST,PORT,USER,PASSWORD,DATABASE,SSL}` | `3306` / `false` | MySQL 连接串或分项参数 |
| `POSTGRES_URL` / `POSTGRES_{HOST,PORT,USER,PASSWORD,DATABASE,SSL}` | `5432` / `false` | PostgreSQL 连接串或分项参数 |
| `JUSTFORWARD_DB_HEALTH_{INTERVAL_MS,TIMEOUT_MS,FAILURE_THRESHOLD}` | `15000` / `6000` / `3` | 数据库健康探测间隔、超时与连续失败阈值 |

## GitHub 下载加速与镜像源

面板更新检查、Agent 安装脚本与 Agent 自升级均支持可选的 **GitHub 下载加速**（在「系统设置 → GitHub 下载加速」配置，或在安装脚本传入 `--github-accelerator URL` / `GITHUB_ACCELERATOR_ENABLED=true`、`GITHUB_ACCELERATOR_URL=...`），加速站不可用或校验失败时自动回退直连 GitHub：
- 官方面板镜像为 `ghcr.io/retvyn/justforward`；私有仓库或自定义镜像地址可通过 `JUSTFORWARD_IMAGE` 指定。

## Agent 安装、运行与调试变量

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `JUSTFORWARD_AGENT_RELEASE_VERSION` | 自动解析最新 | 等同 `--version vX.Y.Z` |
| `JUSTFORWARD_AGENT_PROXY` | 读取配置 | 安装/运行代理覆盖，见 [Agent 代理](./agent-proxy-manager.md) |
| `JUSTFORWARD_RUNTIME_VERSION` | `3.3.3-justforward.7` | 加固 GOST 运行时版本（与 `shared/runtimeBuild.ts` 同步校验） |
| `JUSTFORWARD_REALM_VERSION` / `JUSTFORWARD_REALM_SHA256` | `2.9.6-justforward.3` / 自动校验 | 加固 Realm 版本与可选 SHA-256 覆盖 |
| `JUSTFORWARD_DATAPLANE_BIN` | 自动探测同目录 / `/usr/local/bin` | 可选 Rust `justforward-dataplane` 路径；设为 `off`/`0`/`false`/`go` 强制使用 Go 协议守卫 |
| `JUSTFORWARD_DATAPLANE_MAX_TCP_CONNS` | 按宿主机内存自动分级（256–2048） | Rust `justforward-dataplane` 最大并发 TCP 连接上限（范围 `16`–`8192`，防止小内存节点线程/管道膨胀） |
| `JUSTFORWARD_ENABLE_XDP` | `false`（关闭） | 设为 `1`/`true` 在支持的物理网卡上按需启用原生 `XDP_DRV` UDP 直转快路径；默认关闭以避免部分云主机 VirtIO 网卡驱动重置队列或卸载异常 |
| `JUSTFORWARD_AGENT_PPROF_ADDR` | 空（关闭） | 可选 Go Agent `pprof` 诊断监听地址（默认仅允许回环地址，如 `127.0.0.1:6060`） |
| `JUSTFORWARD_AGENT_VERBOSE_LOG` | 空 | 开启 Agent 详细调试日志 |
| `JUSTFORWARD_INSTANCE_KEY` / `JUSTFORWARD_{ETC,STATE,LOG,RUN}_DIR` | 默认单实例路径 | 多面板实例隔离键与目录覆盖 |
| `JUSTFORWARD_CURL_{CONNECT_TIMEOUT,LOW_SPEED_LIMIT,LOW_SPEED_TIME}` | `15` / `1024` / `180` | 下载超时与低速判定 |
| `JUSTFORWARD_VERBOSE_AGENT_{EVENTS,REPORTS}` | 空 | 详细 Agent 事件/上报调试日志（排障后建议关闭） |
