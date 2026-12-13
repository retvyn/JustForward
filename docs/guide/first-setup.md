# 首次初始化

1. 访问 `http://<服务器IP>:54321`，使用默认管理员账号 `JustForward`、密码 `JustForward` 登录。
2. 系统受 `mustChangePassword` 约束，首次登录必须立即修改默认密码并重新建立会话（如忘记密码见 [管理员账号恢复](./account-recovery.md)）。
3. 进入「系统设置」完成基础配置：
   - **公开地址 / 面板后端地址**：填写 Agent 实际可访问的地址（直连 `http://IP:54322` 或反代 `https://agent.example.com`），确保与 [HTTPS 与反向代理](./reverse-proxy.md) 一致。
   - **安全与人机验证**：仅支持账号密码登录与单设备会话保护，可启用内置零依赖可视化验证或 Cloudflare Turnstile。
   - **数据库切换（可选）**：如需外部 MySQL / PostgreSQL，可在「系统设置 → 备份恢复 → 数据库在线切换」测试并迁移。
4. 前往「主机监控」添加首台 Linux 节点（见 [安装 Agent](./agent.md)）。
