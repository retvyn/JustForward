import { t as translateText } from "@/i18n";
import { Component, type ErrorInfo, type ReactNode } from "react";

interface Props { children: ReactNode }
interface State { hasError: boolean; error?: Error }

export default class ErrorBoundary extends Component<Props, State> {
  public override state: State = { hasError: false };
  public static getDerivedStateFromError(error: Error): State { return { hasError: true, error }; }
  public override componentDidCatch(error: Error, errorInfo: ErrorInfo) { console.error("Uncaught error:", error, errorInfo); }
  public override render() {
    if (!this.state.hasError) return this.props.children;
    return <div className="flex items-center justify-center min-h-screen bg-background"><div className="text-center p-8"><h1 className="font-heading text-2xl font-[450] tracking-[-0.03em] text-balance text-foreground mb-4">{translateText("出错了")}</h1><p className="text-muted-foreground mb-4">{this.state.error?.message || translateText("发生了未知错误")}</p><button type="button" onClick={() => window.location.reload()} className="pearl-button inline-flex h-9 items-center justify-center px-4 py-2 bg-primary text-primary-foreground rounded-[8px] hover:bg-primary/90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">{translateText("刷新页面")}</button></div></div>;
  }
}
