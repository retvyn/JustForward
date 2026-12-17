import { t as translateText } from "@/i18n";
import { useLocation } from "wouter";
import { Button } from "@/components/ui/button";

export default function NotFound() {
  const [, setLocation] = useLocation();

  return (
    <div className="bg-paper-grid flex min-h-screen items-center justify-center bg-background px-4">
      <div className="geist-card flex w-full max-w-md flex-col items-center gap-3 p-8 text-center">
        <span className="geist-eyebrow text-muted-foreground">HTTP 404</span>
        <h1 className="font-heading text-[28px] font-[450] leading-none tracking-[-0.04em] text-foreground">404</h1>
        <p className="text-[13px] text-muted-foreground">{translateText("页面未找到")}</p>
        <div className="pt-2">
          <Button size="sm" onClick={() => setLocation("/")}>
            {translateText("返回首页")}
          </Button>
        </div>
      </div>
    </div>
  );
}
