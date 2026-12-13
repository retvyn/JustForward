# 卸载与数据保留

## 卸载面板（Docker）

```bash
# 仅停止并移除容器（保留 ./data 中的数据库、密钥与日志）
docker compose down

# 如确认彻底清除全部持久化数据（不可恢复）
rm -rf ./data
```

## 卸载 Agent（Linux 主机）

```bash
# 单实例主机直接卸载；多实例主机通过 --panel 指定目标或 --all 全部卸载
curl -fsSL 'https://raw.githubusercontent.com/retvyn/JustForward/main/scripts/install-agent.sh' | \
  sh -s -- --uninstall [--panel 'https://panel.example.com' | --all]
```

卸载脚本会停止对应槽位 Agent 与托管转发进程，清理该槽位 systemd / OpenRC / SysV 服务、`nftables` / `iptables` 规则、配置与状态目录，多实例场景下不干扰其他面板槽位。详见 [安装 Agent](./agent.md)。
