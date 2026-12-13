# HTTPS 与反向代理

JustForward 采用双端口分离架构，建议为 Web 与 Agent 分别配置反代域名：
- **`127.0.0.1:54321`（Web 管理）**：仅转发页面与 `/api/trpc`（可套用 WAF / IP 白名单）。
- **`127.0.0.1:54322`（Agent 通信）**：仅转发 `/api/agent/*`、`/api/sync`、`/api/stream`（关闭缓存与响应缓冲，延长 SSE 读超时）。

> 面板默认信任来自 `loopback, linklocal, uniquelocal` 的反向代理转发头（`X-Forwarded-For` / `X-Forwarded-Proto`）。

## Nginx 示例

```nginx
# Web 面板 (panel.example.com -> 54321)
server {
  listen 443 ssl http2;
  server_name panel.example.com;
  location / {
    proxy_pass http://127.0.0.1:54321;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
  }
}

# Agent 通信 (agent.example.com -> 54322)
server {
  listen 443 ssl http2;
  server_name agent.example.com;
  location / {
    proxy_pass http://127.0.0.1:54322;
    proxy_http_version 1.1;
    proxy_buffering off;
    proxy_cache off;
    proxy_read_timeout 3600s;
    proxy_set_header Host $host;
    proxy_set_header Connection "";
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
  }
}
```

## Caddy 示例

```txt
panel.example.com {
  reverse_proxy 127.0.0.1:54321
}
agent.example.com {
  reverse_proxy 127.0.0.1:54322 {
    flush_interval -1
  }
}
```

配置完成后在面板「系统设置」将公开地址设为 `https://panel.example.com`，面板后端地址设为 `https://agent.example.com`（若使用 CDN，请勿缓存 `/api/agent/auth-challenge` 与 SSE 响应）。
