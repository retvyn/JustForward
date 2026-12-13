# 管理员账号恢复

忘记管理员密码或账号被停用时，在面板宿主机执行容器内置恢复 CLI（同时重置密码并重新启用账号）：

```bash
# 查看可用参数
docker exec justforward-panel node /app/dist/reset-admin-password.js --help

# 重置指定管理员密码
docker exec -it justforward-panel node /app/dist/reset-admin-password.js --username JustForward --password 'NewStrongPassword123!'
```

重置后会立即吊销旧登录会话，请使用新密码登录。
