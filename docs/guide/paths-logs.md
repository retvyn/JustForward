# 目录、数据与日志

## 面板（Docker）

| 路径（容器内 / 宿主机） | 用途 |
| --- | --- |
| `/data/justforward.db` (`./data/justforward.db`) | 默认 SQLite 数据库 |
| `/data/database.json` (`./data/database.json`) | 外部 MySQL / PostgreSQL 配置（`0600`） |
| `/data/jwt.secret` (`./data/jwt.secret`) | 自动生成的会话签名密钥（`0600`） |
| `/data/logs/panel.jsonl` (`./data/logs/panel.jsonl`) | 结构化面板日志（每日轮转，保留 3 天，优先读 `JUSTFORWARD_LOG_DIR`） |

## Agent（Linux 主机）

| 路径 | 用途 |
| --- | --- |
| `/usr/local/bin/justforward-agent`、`justforward-runtime`、`realm` | 主槽位可执行文件（多实例槽位位于 `/usr/local/lib/justforward/<key>/`） |
| `/etc/justforward/agent/config.json` | 面板地址、Token 与 `proxyUrl`（多实例位于 `/etc/justforward/instances/<key>/agent/`） |
| `/etc/justforward/{runtime,realm}/` | GOST 与 Realm 运行时配置 |
| `/var/lib/justforward-agent/` | 流量计数基线与端口状态 |
| `/var/log/justforward-agent/agent-go.log` | Agent 主日志（每日轮转，保留 3 天；亦可查 `journalctl -u justforward-agent`） |

排障详见 [常见问题排查](./troubleshooting.md)。
