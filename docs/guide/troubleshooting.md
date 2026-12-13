# 常见问题排查

> 先核对面板与 Agent 版本。部署见 [部署总览](./deploy-panel.md)、[目录与日志](./paths-logs.md)、[数据库配置](./database.md)。

## 快速定位表

| 现象 | 优先检查 |
| --- | --- |
| 面板打不开 | `docker ps`、`54321`/`54322` 监听、防火墙、反代、数据库日志 |
| Agent 离线 | Agent 服务、面板公开地址、DNS/TLS、`challenge-v2`、Token |
| 规则无监听 | Agent 在线状态、规则下发、端口冲突、运行时服务（内核 NAT 无用户态监听） |
| 监听但不通 | 安全组/防火墙、目标连通性、`tcpdump` 入口/出口抓包、协议匹配 |
| 通但流量不涨 | 发起真实流量后检查 `nft`/`iptables` 计数器与 Agent 日志 |
| 延迟/测速失败 | 从链路图首个失败跳开始逐跳检测目标端口 |
| CPU/内存异常 | 定位高占用进程、检查重启次数、DNS/TLS 重试与内核 `dmesg`/OOM |

## 常用排查命令

```bash
# 面板宿主机
docker ps --filter name=justforward-panel
docker logs --since 30m --timestamps justforward-panel | tail -n 200
ss -lntp | grep -E ':(54321|54322)\b'

# Agent 主机
systemctl status justforward-agent --no-pager -l
tail -n 200 /var/log/justforward-agent/agent-go.log
journalctl -u justforward-agent -u justforward-runtime -b -n 200 --no-pager
ss -H -lntup | grep -E ':(入口端口)\b'
nc -vz -w 3 目标地址 目标端口
tcpdump -ni any 'tcp port 入口端口 or udp port 入口端口'
```

## 日志与关键路径

| 组件 | 路径 / 命令 |
| --- | --- |
| 面板日志 | 系统设置 → 面板日志 / 容器 `/data/logs/panel.jsonl` / `docker logs justforward-panel` |
| Agent 日志 | `/var/log/justforward-agent/agent-go.log` / `journalctl -u justforward-agent` |
| 配置文件 | `/etc/justforward/agent/config.json`、`/etc/justforward/{runtime,realm}/`、`/var/lib/justforward-agent/` |
| Docker 数据 | `docker-compose.yml` 同级 `./data/`（须 `bind` 挂载到 `/data`，见 [Docker 部署](./deploy-docker.md)） |

> 面板与 Agent 日志每日轮转并保留 3 天。上报排障请附带时间、版本、主机/规则 ID 及脱敏日志，切勿泄露密码、Token 或私钥。

## 面板与 Docker 常见问题

- **面板升级后页面空白**：强制刷新浏览器缓存（`Ctrl+Shift+R`），检查控制台请求与面板日志。
- **`./data` 未持久化或 `docker-compose.yml` 被还原**：核对挂载为 `- ./data:/data`，排查宿主机遗留 `systemd`/cron，且勿用环境变量覆盖 `./data/database.json`，修改后执行 `docker compose up -d --force-recreate`。

## Agent 离线 / 401 / 抖动

1. 在 Agent 主机验证 `challenge-v2` 连通性（应返回 HTTP 200、JSON `"v":2` 与响应头 `X-JustForward-Agent-Auth: challenge-v2`）：
   ```bash
   curl -fsS -D - --connect-timeout 5 'https://panel.example.com/api/agent/auth-challenge?count=1'
   ```
2. 核对「系统设置 → 公开地址 / 面板后端地址」协议（HTTP/HTTPS）与反代一致；反代必须完整转发 `/api/*`，关闭 `/api/stream`、`/api/sync` 缓冲与缓存并放宽读超时，切勿缓存一次性 challenge。
3. Docker 升级后批量离线通常由公开地址变更引起：先修正面板公开地址，再重新执行 Agent 升级命令。
4. 当前 `challenge-v2` 不依赖两端时钟同步；仅旧版 v1 回退时需在宿主机检查 `date -u` 与 `systemd-timesyncd`/`chrony`。

## 转发、流量计数、IPv6 与隧道

- **界面状态区分**：「等待探测」无历史结果、「检测中」进行中、「部分可用」部分分支失败、「不可用」最近检测失败、「停用」未启用。
- **流量计数器检查**（勿直接 `iptables -F` 或 `nft flush ruleset`）：
  ```bash
  nft -a list table inet justforward
  nft -a list table inet justforward_traffic
  iptables -t mangle -nvxL | grep -E 'jf-stat-|JF_(IN|OUT)_'
  ```
  如转发正常但计数为零，在 Agent 日志检索 `traffic diag missing counters`。
- **IPv6 检查**：`ip -6 addr show scope global`、`ip -6 route`、`sysctl net.ipv6.conf.all.forwarding`、`tcpdump -ni any 'ip6 and port 入口端口'`。
- **GOST / Realm 隧道异常**：核对两端 Agent 在线、承载端口已放行、`justforward-runtime` / `realm` 已就绪并查看 `journalctl -u justforward-agent -u justforward-runtime`。
- **高负载排查**：先 `ps -eo pid,comm,%cpu,%mem --sort=-%cpu | head -n 15` 与 `journalctl -k -b | grep -Ei 'oom|conntrack|TCP:.*memory'`，排障后关闭 `JUSTFORWARD_AGENT_VERBOSE_LOG`。
