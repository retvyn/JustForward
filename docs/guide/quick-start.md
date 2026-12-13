# 快速开始

1. **部署面板**：在面板宿主机下载 `docker-compose.yml` 并启动（默认 `54321` 为 Web 端口，`54322` 为 Agent 通信端口，数据持久化于 `./data`）：
   ```bash
   mkdir -p justforward && cd justforward
   curl -fsSL https://raw.githubusercontent.com/retvyn/JustForward/main/docker-compose.yml -o docker-compose.yml
   docker compose up -d
   ```
   详见 [Docker 部署](./deploy-docker.md)。
2. **首次登录**：访问 `http://<面板IP>:54321`，使用默认账号 `JustForward`、密码 `JustForward` 登录并按提示强制修改密码，然后在「系统设置」配置公开地址与面板后端地址。详见 [首次初始化](./first-setup.md)。
3. **接入 Agent**：进入「主机监控 → 添加主机」复制专属安装命令，或在 Linux 节点直接运行交互菜单：
   ```bash
   curl -fsSL 'https://raw.githubusercontent.com/retvyn/JustForward/main/scripts/install-agent.sh' | sh
   ```
   详见 [安装 Agent](./agent.md)。
4. **创建转发**：在「隧道管理」创建端口转发或 GOST / Realm 隧道，再在「转发规则」添加规则并执行链路测试。详见 [隧道管理](./tunnels.md)、[转发规则](./rules.md)。
5. **生产加固**：配置域名与 [HTTPS 反向代理](./reverse-proxy.md)，并定期 [备份数据](./upgrade-backup.md)。
