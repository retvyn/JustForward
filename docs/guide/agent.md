# 安装与维护 Agent

Agent 运行在受控 Linux 主机（`amd64` / `arm64`，需 root，不支持 Windows），从 GitHub Releases 下载 Agent、加固 GOST (`gost-*`) 与加固 Realm (`realm-*`) 并按 `SHA256SUMS` 校验（支持 `--github-accelerator` 加速地址与自动直连回退）。

## 交互式管理菜单与命令行安装

```bash
# 零参数进入交互菜单（支持安装/升级/补装组件/服务控制/日志/卸载与多实例隔离）
curl -fsSL 'https://raw.githubusercontent.com/retvyn/JustForward/main/scripts/install-agent.sh' | sh

# 非交互一键接入（也可在面板「主机监控 → 添加主机」直接复制专属命令）
curl -fsSL 'https://raw.githubusercontent.com/retvyn/JustForward/main/scripts/install-agent.sh' | \
  sh -s -- --panel 'https://panel.example.com' --token 'YOUR_AGENT_TOKEN'

# 使用 GitHub 下载加速站安装（失败时自动回退直连 GitHub）
curl -fsSL 'https://mirror.example.com/https://raw.githubusercontent.com/retvyn/JustForward/main/scripts/install-agent.sh' | \
  sh -s -- --panel 'https://panel.example.com' --token 'YOUR_AGENT_TOKEN' --github-accelerator 'https://mirror.example.com'
```

常用参数：`--panel URL`、`--token TOKEN`、`--version vX.Y.Z`、`--github-accelerator URL`、`--no-github-accelerator`、`--proxy URL`、`--no-proxy`、`--no-service`、`--upgrade`、`--install-tool <gost|realm|nftables|iptables|socat>`、`--uninstall`、`--all`。

## 覆盖重装、多面板隔离与升级

- **同面板同 Token 重装**：定位原槽位替换二进制并重启服务，不产生重复实例。
- **同面板更换 Token 重装**：停止并清理当前槽位转发进程、本地状态与对应防火墙规则，重新生成安装身份，不影响同机其他面板实例。
- **同机接入多个不同面板**：按 `SHA-256(canonicalPanelUrl)` 前 12 位隔离至 `/etc/justforward/instances/<key>/`、`/usr/local/lib/justforward/<key>/` 与独立服务 `justforward-agent-<key>`。
- **日常升级 (`--upgrade`)**：仅更新二进制并重启控制进程，保留配置与在途转发；多实例可加 `--panel URL` 或 `--all`。
- 代理设置见 [Agent 代理](./agent-proxy-manager.md)，排障见 [常见问题排查](./troubleshooting.md)。
