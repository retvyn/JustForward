---
layout: home

hero:
  name: JustForward
  text: 转发管理面板用户教程
  tagline: 部署、配置、升级和排障，按需查找。
  actions:
    - theme: brand
      text: 快速开始
      link: /guide/quick-start
    - theme: alt
      text: 部署面板
      link: /guide/deploy-panel
    - theme: alt
      text: 文档目录
      link: /guide/
    - theme: alt
      text: 本次更新
      link: /guide/releases

features:
  - title: 快速部署
    details: 提供多架构 Debian Docker 容器（`amd64` / `arm64`，默认双端口分离 54321 / 54322）Docker Compose 极简部署，内置 SQLite / MySQL / PostgreSQL 支持。
  - title: 主机监控
    details: 通过轻量 Go Agent 实时采集 CPU、内存、网络速率与累计流量，零 SSH 密钥托管。
  - title: 隧道与端口转发
    details: 隧道转发支持加固 GOST（v3.3.3）与加固 Realm（v2.9.6，支持零中断热重载与可选 Linux kTLS）多入口/多出口；端口转发支持 iptables / nftables / Realm / socat / GOST。
  - title: 转发规则
    details: 默认 TCP+UDP 双协议、支持多行目标地址、留空顺序分配端口与真随机端口、常显实时统计。
  - title: 安全与人机验证
    details: 仅支持账户密码登录与单设备登录会话保护，支持 Cloudflare Turnstile 及零依赖内置可视化人机验证。
  - title: 运维与维护
    details: 运维看板、网络测试（Looking Glass）、Agent 代理以及支持无密码/加密的备份恢复。
---
