import { t as translateText } from "@/i18n";
import { useLocation } from "wouter";
import { Empty } from "@cloudflare/kumo/components/empty";
import { Button } from "@/components/ui/button";

export default function NotFound() {
  const [, setLocation] = useLocation();

  return (
    <div className="flex min-h-screen items-center justify-center bg-kumo-canvas px-4">
      <div className="w-full max-w-md rounded-xl border border-kumo-hairline bg-kumo-base">
        <Empty
          size="base"
          title="404"
          description={translateText("页面未找到")}
          contents={
            <Button onClick={() => setLocation("/")}>
              {translateText("返回首页")}
            </Button>
          }
        />
      </div>
    </div>
  );
}
