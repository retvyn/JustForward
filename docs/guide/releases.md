# 版本与文档更新

- **查看版本**：面板版本显示在「系统设置 → 系统更新」及底部信息，文档构建信息见 `build-info.json`。
- **发布机制**：源码不硬编码发布版本号（`package.json` 固定 `0.0.0-dev`，`shared/versions.ts` 与 `agent/main.go` 默认 `dev`），推送 `v*` 标签或手动触发 `build-release.yml` 时由 CI 注入语义化版本，并通过 `gh release create --notes-file` 发布版本说明与 `SHA256SUMS`。
- **发布源与下载加速**：Docker 镜像发布至 GHCR (`ghcr.io/retvyn/justforward`)，Agent / Dataplane / GOST / Realm 二进制发布至 GitHub Releases；面板支持配置可选 GitHub 加速地址，异常时自动回退直连 GitHub。
- 升级步骤见 [升级与备份](./upgrade-backup.md)。
