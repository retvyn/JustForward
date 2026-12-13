# 隧道管理

「隧道管理」包含 **隧道转发**（跨机加密隧道）与 **端口转发**（多入口直连转发）。管理员可创建与维护；普通用户可在「隧道管理」只读查看已分配资源。

```text
隧道转发：用户 -> 入口主机 -> 加密隧道（GOST / Realm）-> 出口主机 -> 目标地址
端口转发：用户 -> 入口主机（iptables / nftables / realm / socat / gost）-> 目标地址
```

## 隧道转发（多入口 / 多出口）

| 引擎 | 支持协议 | 特性 |
| --- | --- | --- |
| **GOST** | `TLS` / `WSS` / `TCP` / `MTLS` / `MWSS` / `MTCP` | 加固 `justforward-runtime`（v3.3.3）：复用出口承载端口、`mux` 保活与 `sessionretire` 无损排空、被动故障切换、`chain.strict` 严格路由与 Linux UDP `IP_PKTINFO` |
| **Realm** | `TLS` / `WSS` / `WS` / `TCP` | 加固 `justforward-realm`（v2.9.6）：Unix API 零中断热重载、被动故障切换、TLS SNI 与可选 Linux kTLS（默认使用用户态 `rustls` 以保证跨内核稳定性，可通过 `;ktls` 按需开启） |

## 端口转发与端口范围限制

- 支持 `iptables`、`nftables`、`realm`、`socat`、`gost` 五种模式，可多选入口主机。
- 隧道转发与端口转发均支持配置 **起始端口 - 结束端口**（`1-65535`，留空跟随主机限制），系统自动与所有入口主机端口范围取交集，统一约束手动/自动/随机端口及隧道出口承载端口。
- 列表实时展示 **已启用 / 运行中 / 可用** 状态，管理员可发起内置 TCP/UDP 端到端链路测速（自动清理临时端口）。排障见 [常见问题排查](./troubleshooting.md)。
