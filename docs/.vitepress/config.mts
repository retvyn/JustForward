import { defineConfig } from "vitepress";
import { writeFileSync } from "node:fs";
import { join } from "node:path";

const rawBase = (process.env.VITEPRESS_BASE || "/").trim() || "/";
const base = rawBase === "/" || /^\/+$/.test(rawBase) ? "/" : `${rawBase.replace(/\/+$/, "")}/`;
const semverPattern = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const rawReleaseRef = (
  process.env.JUSTFORWARD_VERSION
  || (process.env.GITHUB_REF_TYPE === "tag" ? process.env.GITHUB_REF_NAME : "")
  || (process.env.GITHUB_REF?.startsWith("refs/tags/") ? process.env.GITHUB_REF.slice("refs/tags/".length) : "")
  || ""
).trim().replace(/^v/i, "");
const releaseVersion = semverPattern.test(rawReleaseRef) && !rawReleaseRef.includes("..") && rawReleaseRef !== "0.0.0-dev" ? rawReleaseRef : "";

export default defineConfig({
  base, lang: "zh-CN", title: "JustForward", description: "JustForward 转发管理面板用户教程", cleanUrls: true, lastUpdated: true,
  buildEnd(siteConfig) {
    writeFileSync(join(siteConfig.outDir, "build-info.json"), JSON.stringify({
      version: releaseVersion || "dev",
      commit: (process.env.JUSTFORWARD_COMMIT || process.env.GITHUB_SHA || "local").trim() || "local",
      builtAt: new Date().toISOString(),
    }) + "\n");
  },
  head: [
    ["meta", { name: "theme-color", content: "#1d4ed8" }],
    ["meta", { name: "referrer", content: "strict-origin-when-cross-origin" }],
  ],
  themeConfig: {
    siteTitle: releaseVersion ? `JustForward v${releaseVersion}` : "JustForward",
    editLink: { pattern: "https://github.com/retvyn/JustForward/edit/main/docs/:path", text: "在 GitHub 上改进此页" },
    nav: [
      { text: "快速开始", link: "/guide/quick-start" },
      { text: "部署面板", link: "/guide/deploy-panel" },
      { text: "文档目录", link: "/guide/" },
      { text: "常见问题", link: "/guide/troubleshooting" },
      { text: "GitHub", link: "https://github.com/retvyn/JustForward" },
    ],
    sidebar: [
      { text: "开始使用", items: [
        { text: "文档目录", link: "/guide/" },
        { text: "快速开始", link: "/guide/quick-start" },
        { text: "部署前准备", link: "/guide/preparation" },
        { text: "首次初始化", link: "/guide/first-setup" },
        { text: "界面与常用操作", link: "/guide/interface" },
      ] },
      { text: "面板部署与配置", items: [
        { text: "部署总览", link: "/guide/deploy-panel" },
        { text: "Docker 部署", link: "/guide/deploy-docker" },
        { text: "数据库配置", link: "/guide/database" },
        { text: "HTTPS 与反向代理", link: "/guide/reverse-proxy" },
        { text: "环境变量", link: "/guide/env-vars" },
      ] },
      { text: "Agent、隧道与转发", items: [
        { text: "安装 Agent", link: "/guide/agent" },
        { text: "Agent SOCKS / HTTP 代理", link: "/guide/agent-proxy-manager" },
        { text: "主机监控", link: "/guide/hosts" },
        { text: "隧道管理（GOST / Realm / 端口转发）", link: "/guide/tunnels" },
        { text: "转发规则与限额", link: "/guide/rules" },
        { text: "流量和延迟", link: "/guide/traffic-latency" },
        { text: "PROXY Protocol", link: "/guide/proxy-protocol" },
      ] },
      { text: "运维与排障", items: [
        { text: "运维看板", link: "/guide/operations" },
        { text: "目录、数据与日志", link: "/guide/paths-logs" },
        { text: "管理员账号恢复", link: "/guide/account-recovery" },
        { text: "升级与备份", link: "/guide/upgrade-backup" },
        { text: "版本与文档更新", link: "/guide/releases" },
        { text: "常见问题排查", link: "/guide/troubleshooting" },
        { text: "卸载与数据保留", link: "/guide/uninstall" },
      ] },
      { text: "开发参考", items: [
        { text: "本地开发", link: "/guide/development" },
        { text: "架构参考", link: "/ARCHITECTURE_CN" },
      ] },
    ],
    outline: { level: [2, 3], label: "本页目录" },
    docFooter: { prev: "上一页", next: "下一页" },
    lastUpdated: { text: "最后更新", formatOptions: { dateStyle: "medium", timeStyle: "short" } },
    search: {
      provider: "local",
      options: { translations: {
        button: { buttonText: "搜索文档", buttonAriaLabel: "搜索文档" },
        modal: {
          displayDetails: "显示详细列表", resetButtonTitle: "清除搜索", backButtonTitle: "关闭搜索", noResultsText: "没有找到结果",
          footer: { selectText: "选择", selectKeyAriaLabel: "回车", navigateText: "切换", navigateUpKeyAriaLabel: "上箭头", navigateDownKeyAriaLabel: "下箭头", closeText: "关闭", closeKeyAriaLabel: "ESC" },
        },
      } },
    },
    socialLinks: [{ icon: "github", link: "https://github.com/retvyn/JustForward" }],
  },
});
