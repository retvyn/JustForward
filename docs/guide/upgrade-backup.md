# 升级与备份

## 备份与恢复

- **面板导出**：进入「系统设置 → 备份恢复」，支持无密码或口令加密导出/导入配置备份。
- **宿主机文件备份**：定期备份 `./data`（SQLite 建议先停容器或使用 `.backup` 保证一致性；外部 MySQL / PostgreSQL 使用 `mysqldump` / `pg_dump`）。

## 面板升级

面板更新检查从 GitHub Releases 获取最新版本（可在「系统设置 → GitHub 下载加速」启用加速站，失败时自动回退直连），内置 OCI 热升级默认从 `ghcr.io/retvyn/justforward`（或自定义 `JUSTFORWARD_IMAGE`）拉取更新层：

- **后台一键热升级**：在「系统设置 → 系统更新」触发免 `docker.sock` OCI 应用层热升级（持久化于 `/data/.panel-runtime`）。
- **Docker Compose 标准升级**：
  ```bash
  docker compose pull && docker compose up -d
  ```

## Agent 升级

可在面板「主机监控」批量触发在线自升级，或在节点执行 `sh ./install-agent.sh --upgrade [--panel URL | --all]`（保留现有配置与在途转发）。详见 [安装 Agent](./agent.md)。
