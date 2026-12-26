import type { ReactNode } from "react";
import { Link } from "wouter";
import { formatVersionLabel } from "@shared/versions";
import { cn } from "@/lib/utils";
import { JustForwardLogo } from "./JustForwardLogo";
import { t } from "@/i18n";

const GITHUB_REPO_URL = "https://github.com/retvyn/JustForward";
const CROSSHAIR_CORNERS = ["top-0 left-0 -translate-x-1/2 -translate-y-1/2", "top-0 right-0 translate-x-1/2 -translate-y-1/2", "bottom-0 left-0 -translate-x-1/2 translate-y-1/2", "right-0 bottom-0 translate-x-1/2 translate-y-1/2"];
const GRID = [-180, -120, -60, 0, 60, 120, 180];
const iso = (u: number, v: number, z = 0) => `${(320 + (u - v) * 0.866).toFixed(1)},${(336 + (u + v) * 0.5 - z).toFixed(1)}`;
const prism = (u0: number, v0: number, du: number, dv: number, h: number) => ({
  top: `${iso(u0, v0, h)} ${iso(u0 + du, v0, h)} ${iso(u0 + du, v0 + dv, h)} ${iso(u0, v0 + dv, h)}`,
  left: `${iso(u0, v0 + dv, h)} ${iso(u0 + du, v0 + dv, h)} ${iso(u0 + du, v0 + dv, 0)} ${iso(u0, v0 + dv, 0)}`,
  right: `${iso(u0 + du, v0, h)} ${iso(u0 + du, v0 + dv, h)} ${iso(u0 + du, v0 + dv, 0)} ${iso(u0 + du, v0, 0)}`,
});
const TOPOLOGY_NODES = [
  { id: "01", tag: "ENTRY", sub: "TCP · UDP", box: prism(-165, 36, 76, 76, 36), pt: iso(-127, 74, 36), active: false },
  { id: "02", tag: "RELAY", sub: "TLS · WS · QUIC", box: prism(-42, -42, 88, 88, 56), pt: iso(2, 2, 56), active: true },
  { id: "03", tag: "ORIGIN", sub: "TARGET:443", box: prism(86, -138, 76, 76, 36), pt: iso(124, -100, 36), active: false },
];

export function LoginLayout({ siteTitle, logo, version, mode, title, subtitle, toolbar, children }: {
  siteTitle: string; logo?: string | null; version?: string; mode: "login" | "register"; title?: string; subtitle?: string; toolbar: ReactNode; children: ReactNode;
}) {
  const brandName = siteTitle || "JustForward", versionLabel = formatVersionLabel(version), trimmedSubtitle = subtitle?.trim() || "";
  return (
    <div data-theme-part="login" className="bg-paper-grid mobile-login-screen auth-shell auth-login-shell">
      <header data-theme-part="login-header" className="auth-login-header">
        <div className="auth-login-header-inner">
          <Link href="/" className="auth-login-brand -ml-1 min-h-8 rounded-[4px] px-1 transition-[opacity,box-shadow,transform] duration-150 ease-[cubic-bezier(0.2,0,0,1)] [text-box:trim-both_cap_alphabetic] focus-visible:outline-none focus-visible:[box-shadow:0_0_0_2px_var(--ring)] active:scale-[0.98] motion-reduce:transition-none motion-reduce:active:scale-100 [@media(hover:hover)_and_(pointer:fine)]:hover:opacity-80 [@media(pointer:coarse)]:min-h-11">
            <JustForwardLogo size={20} alt="" src={logo} /><span>{brandName}</span>
          </Link>
          <div className="auth-login-toolbar" data-hit-gap-row="sm">{toolbar}</div>
        </div>
      </header>
      <main className="auth-login-main">
        <div className="relative grid w-full grid-cols-1 border border-border bg-background/95 bg-clip-padding lg:grid-cols-12">
          {CROSSHAIR_CORNERS.map((pos) => <span key={pos} aria-hidden="true" className={cn("pointer-events-none absolute z-10 inline-block size-[9px] shrink-0 text-[#c9c9c9] dark:text-[#333333] before:absolute before:inset-y-0 before:left-1/2 before:w-px before:-translate-x-1/2 before:bg-current before:content-[''] after:absolute after:inset-x-0 after:top-1/2 after:h-px after:-translate-y-1/2 after:bg-current after:content-['']", pos)} />)}
          <section className="hidden flex-col items-center justify-center p-6 sm:p-10 lg:col-span-7 lg:flex lg:border-r lg:border-border">
            <svg viewBox="0 0 640 520" aria-hidden="true" className="block aspect-[16/13] w-full max-w-[440px] select-none xl:max-w-[500px]">
              <g stroke="var(--paper-grid-line)" strokeWidth="1" fill="none">
                {GRID.map((g) => <line key={`u${g}`} x1={320 + (g + 210) * 0.866} y1={336 + (g - 210) * 0.5} x2={320 + (g - 210) * 0.866} y2={336 + (g + 210) * 0.5} />)}
                {GRID.map((g) => <line key={`v${g}`} x1={320 + (-210 - g) * 0.866} y1={336 + (-210 + g) * 0.5} x2={320 + (210 - g) * 0.866} y2={336 + (210 + g) * 0.5} />)}
              </g>
              <path d={`M ${TOPOLOGY_NODES[0].pt} Q 250 180 ${TOPOLOGY_NODES[1].pt} T ${TOPOLOGY_NODES[2].pt}`} fill="none" stroke="var(--ink-terminal)" strokeWidth="1.5" strokeDasharray="4 4" />
              <path d={`M ${TOPOLOGY_NODES[0].pt} L ${TOPOLOGY_NODES[1].pt} L ${TOPOLOGY_NODES[2].pt}`} fill="none" stroke="var(--ink-faint)" strokeWidth="1" />
              {TOPOLOGY_NODES.map((n) => {
                const [cx, cy] = n.pt.split(",").map(Number);
                return (
                  <g key={n.id}>
                    <polygon points={n.box.left} fill="var(--secondary)" stroke="var(--border)" strokeWidth="1" />
                    <polygon points={n.box.right} fill="var(--muted)" stroke="var(--border)" strokeWidth="1" />
                    <polygon points={n.box.top} fill={n.active ? "var(--surface-inverted-surface)" : "var(--card)"} stroke={n.active ? "var(--foreground)" : "var(--border)"} strokeWidth="1.2" />
                    <circle cx={cx} cy={cy} r={n.active ? 4.5 : 3.5} fill={n.active ? "var(--ink-terminal)" : "var(--foreground)"} />
                    <text x={cx} y={cy + (n.active ? -36 : 44)} textAnchor="middle" className="fill-foreground font-mono text-[10px] tracking-[0.08em]">{n.id} · {n.tag}</text>
                    <text x={cx} y={cy + (n.active ? -22 : 58)} textAnchor="middle" className="fill-muted-foreground font-mono text-[9px] tracking-[0.04em]">{n.sub}</text>
                  </g>
                );
              })}
              <g className="fill-muted-foreground font-mono text-[10px] tracking-[0.06em]">
                <text x="28" y="34">JUSTFORWARD // RELAY TOPOLOGY</text>
                <text x="612" y="34" textAnchor="end" className="fill-[var(--ink-terminal)]">● L4 STREAM</text>
                <text x="28" y="494">ISO 30° · MULTIPLEX CONTROL PLANE</text>
                <text x="612" y="494" textAnchor="end">ZERO-COPY READY</text>
              </g>
            </svg>
          </section>
          <section className="flex flex-col justify-center p-6 sm:p-10 lg:col-span-5">
            <div data-theme-part="login-form" className="auth-login-console stagger-card rounded-[8px] bg-clip-padding [box-shadow:var(--geist-shadow-elevated)]" aria-labelledby="auth-login-title">
              <div className="auth-login-console-body">
                <div className="auth-login-form-heading">
                  <h1 id="auth-login-title" className="[text-wrap:balance] [text-box:trim-both_cap_alphabetic]">{title || (mode === "login" ? t("登录控制台") : t("创建账号"))}</h1>
                  {trimmedSubtitle ? <p className="[text-wrap:pretty]">{trimmedSubtitle}</p> : null}
                </div>
                <div className="auth-login-form-content">{children}</div>
              </div>
            </div>
          </section>
        </div>
      </main>
      <footer data-theme-part="login-footer" className="auth-login-footer">
        <a href={GITHUB_REPO_URL} target="_blank" rel="noopener noreferrer" className="inline-flex min-h-8 items-center rounded-[4px] px-2 text-foreground no-underline transition-[color,background-color,box-shadow,transform] duration-150 ease-[cubic-bezier(0.2,0,0,1)] [text-box:trim-both_cap_alphabetic] focus-visible:outline-none focus-visible:[box-shadow:0_0_0_2px_var(--ring)] active:scale-[0.98] motion-reduce:transition-none motion-reduce:active:scale-100 [@media(hover:hover)_and_(pointer:fine)]:hover:bg-foreground/[0.06] [@media(pointer:coarse)]:min-h-11">{brandName}</a>
        {versionLabel ? <><span aria-hidden="true">·</span><span className="tabular-nums [text-box:trim-both_cap_alphabetic]">{versionLabel}</span></> : null}
      </footer>
    </div>
  );
}
