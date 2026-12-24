import type { ReactNode } from "react";
import { Link } from "wouter";
import { formatVersionLabel } from "@shared/versions";
import { CrosshairMark, ForwardTopologyPlate } from "@/components/geist/Primitives";
import { JustForwardLogo } from "./JustForwardLogo";
import { t } from "@/i18n";

const GITHUB_REPO_URL = "https://github.com/retvyn/JustForward";

export function LoginLayout({
  siteTitle,
  logo,
  version,
  mode,
  title,
  subtitle,
  toolbar,
  children,
}: {
  siteTitle: string;
  logo?: string | null;
  version?: string;
  mode: "login" | "register";
  title?: string;
  subtitle?: string;
  toolbar: ReactNode;
  children: ReactNode;
}) {
  const brandName = siteTitle || "JustForward";
  const versionLabel = formatVersionLabel(version);
  const trimmedSubtitle = subtitle?.trim() || "";

  return (
    <div data-theme-part="login" className="bg-paper-grid mobile-login-screen auth-shell auth-login-shell">
      <header data-theme-part="login-header" className="auth-login-header">
        <div className="auth-login-header-inner">
          <Link
            href="/"
            className="auth-login-brand -ml-1 min-h-8 rounded-[4px] px-1 transition-[opacity,box-shadow,transform] duration-150 ease-[cubic-bezier(0.2,0,0,1)] [text-box:trim-both_cap_alphabetic] focus-visible:outline-none focus-visible:[box-shadow:0_0_0_2px_var(--ring)] active:scale-[0.98] motion-reduce:transition-none motion-reduce:active:scale-100 [@media(hover:hover)_and_(pointer:fine)]:hover:opacity-80 [@media(pointer:coarse)]:min-h-11"
          >
            <JustForwardLogo size={20} alt="" src={logo} />
            <span>{brandName}</span>
          </Link>
          <div className="auth-login-toolbar" data-hit-gap-row="sm">
            {toolbar}
          </div>
        </div>
      </header>

      <main className="auth-login-main">
        <div className="relative grid w-full grid-cols-1 border border-border bg-background/95 bg-clip-padding lg:grid-cols-12">
          <CrosshairMark className="absolute top-0 left-0 z-10 -translate-x-1/2 -translate-y-1/2" />
          <CrosshairMark className="absolute top-0 right-0 z-10 translate-x-1/2 -translate-y-1/2" />
          <CrosshairMark className="absolute bottom-0 left-0 z-10 -translate-x-1/2 translate-y-1/2" />
          <CrosshairMark className="absolute right-0 bottom-0 z-10 translate-x-1/2 translate-y-1/2" />

          <section className="hidden flex-col items-center justify-center p-6 sm:p-10 lg:col-span-7 lg:flex lg:border-r lg:border-border">
            <ForwardTopologyPlate className="aspect-[16/13] w-full max-w-[440px] xl:max-w-[500px]" />
          </section>

          <section className="flex flex-col justify-center p-6 sm:p-10 lg:col-span-5">
            <div
              data-theme-part="login-form"
              className="auth-login-console stagger-card rounded-[8px] bg-clip-padding [box-shadow:var(--geist-shadow-elevated)]"
              aria-labelledby="auth-login-title"
            >
              <div className="auth-login-console-body">
                <div className="auth-login-form-heading">
                  <h1 id="auth-login-title" className="[text-wrap:balance] [text-box:trim-both_cap_alphabetic]">
                    {title || (mode === "login" ? t("登录控制台") : t("创建账号"))}
                  </h1>
                  {trimmedSubtitle ? <p className="[text-wrap:pretty]">{trimmedSubtitle}</p> : null}
                </div>
                <div className="auth-login-form-content">{children}</div>
              </div>
            </div>
          </section>
        </div>
      </main>

      <footer data-theme-part="login-footer" className="auth-login-footer">
        <a
          href={GITHUB_REPO_URL}
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex min-h-8 items-center rounded-[4px] px-2 text-foreground no-underline transition-[color,background-color,box-shadow,transform] duration-150 ease-[cubic-bezier(0.2,0,0,1)] [text-box:trim-both_cap_alphabetic] focus-visible:outline-none focus-visible:[box-shadow:0_0_0_2px_var(--ring)] active:scale-[0.98] motion-reduce:transition-none motion-reduce:active:scale-100 [@media(hover:hover)_and_(pointer:fine)]:hover:bg-foreground/[0.06] [@media(pointer:coarse)]:min-h-11"
        >
          {brandName}
        </a>
        {versionLabel ? (
          <>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums [text-box:trim-both_cap_alphabetic]">{versionLabel}</span>
          </>
        ) : null}
      </footer>
    </div>
  );
}
