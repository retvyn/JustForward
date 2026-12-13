# Agent SOCKS / HTTP 代理

当转发节点无法直连面板或 GitHub Releases 时，可为 Agent 配置 HTTP / HTTPS / SOCKS5 代理（仅作用于 Agent 控制面与升级下载，不影响业务转发流量；如仅需加速 GitHub 下载，也可使用 `--github-accelerator` 或在面板配置 GitHub 下载加速）：

```bash
# 安装时指定代理（socks5:// 会自动规范化为 socks5h:// 以远程解析 DNS）
curl -fsSL 'https://raw.githubusercontent.com/retvyn/JustForward/main/scripts/install-agent.sh' | \
  sh -s -- --panel 'https://panel.example.com' --token 'YOUR_TOKEN' --proxy 'socks5h://127.0.0.1:1080'

# 升级默认沿用 config.json 中的 proxyUrl；切换直连加 --no-proxy
sh ./install-agent.sh --upgrade --no-proxy
```

配置保存在 `/etc/justforward/agent/config.json` 的 `proxyUrl` 字段，支持带鉴权 URL（`http://user:pass@host:port`）。详见 [安装 Agent](./agent.md)。
