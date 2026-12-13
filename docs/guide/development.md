# 本地开发

## 启动隔离开发环境

```bash
pnpm install
pnpm dev:panel   # 使用隔离 .dev 数据、本地自动登录与前后端热重载
```

`pnpm dev` 直接启动 `server/index.ts`（连接当前环境配置），勿直接连接生产数据库。端口冲突时可通过 `JUSTFORWARD_DEV_SERVER_PORT` / `JUSTFORWARD_DEV_CLIENT_PORT` 覆盖。

## 构建时版本注入与验证

源码不硬编码发布版本（`package.json` 固定 `0.0.0-dev`，`shared/versions.ts` 与 `agent/main.go` 默认 `dev`），构建时通过环境变量注入：

```bash
JUSTFORWARD_VERSION=0.1.0-rc.1 JUSTFORWARD_AGENT_VERSION=0.1.0-rc.1 pnpm check:versions
pnpm exec tsc --noEmit
pnpm build
pnpm docs:build
(cd agent && go vet ./... && go test ./...)
cargo test --release --manifest-path dataplane/Cargo.toml
```

更多说明见 [架构参考](../ARCHITECTURE_CN.md) 与 `package.json`。
