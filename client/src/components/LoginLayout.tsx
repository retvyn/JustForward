import type { ReactNode } from "react";
import { Link } from "wouter";
import { formatVersionLabel } from "@shared/versions";
import { JustForwardLogo } from "./JustForwardLogo";
import { t } from "@/i18n";

export function LoginLayout({ siteTitle, logo, version, mode, title, subtitle, toolbar, children }: {
  siteTitle: string; logo?: string | null; version?: string; mode: "login" | "register"; title?: string; subtitle: string; toolbar: ReactNode; children: ReactNode;
}) {
  const brandName = siteTitle || "JustForward", versionLabel = formatVersionLabel(version);
  return <div data-theme-part="login" className="mobile-login-screen auth-shell auth-login-shell">
    <svg className="auth-login-backdrop" viewBox="0 0 1200 800" preserveAspectRatio="xMidYMid slice" aria-hidden="true">
      <g stroke="currentColor" strokeWidth="1" fill="none" opacity="0.06">{[200, 400, 600].map((y) => <line key={`h${y}`} x1="0" y1={y} x2="1200" y2={y} />)}{[300, 600, 900].map((x) => <line key={`v${x}`} x1={x} y1="0" x2={x} y2="800" />)}</g>
      <g stroke="var(--color-kumo-brand)" strokeWidth="1" fill="none" opacity="0.18"><path d="M0 400 H260 L300 360 H900 L940 400 H1200" /><circle cx="300" cy="360" r="3" fill="var(--color-kumo-brand)" /><circle cx="900" cy="360" r="3" fill="var(--color-kumo-brand)" /></g>
    </svg>
    <header data-theme-part="login-header" className="auth-login-header">
      <Link href="/" className="auth-login-brand"><JustForwardLogo size={30} alt="" src={logo} /><span>{brandName}</span></Link>
      <div className="auth-login-toolbar">{toolbar}</div>
    </header>
    <main className="auth-login-main">
      <section data-theme-part="login-form" className="auth-login-console" aria-labelledby="auth-login-title">
        <div className="auth-login-console-body">
          <div className="auth-login-form-heading"><h1 id="auth-login-title">{title || (mode === "login" ? t("登录控制台") : t("创建账号"))}</h1><p>{subtitle}</p></div>
          <div className="auth-login-form-content">{children}</div>
        </div>
      </section>
    </main>
    <footer data-theme-part="login-footer" className="auth-login-footer"><span>{brandName}</span>{versionLabel ? <span className="font-mono tabular-nums">{versionLabel}</span> : null}</footer>
  </div>;
}
