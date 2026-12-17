import { t } from "@/i18n";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { hostAddressOptions } from "@shared/hostAddresses";

export default function HostAddressSelectors({ host, preferredIpv4, preferredIpv6, onChange }: { host: any; preferredIpv4: string; preferredIpv6: string; onChange: (field: "preferredIpv4" | "preferredIpv6", value: string) => void }) {
  return (
    <div className="space-y-2 sm:col-span-2">
      <Label className="text-sm">{t("Agent 检测 IP")}</Label>
      <div className="grid min-w-0 gap-3 sm:grid-cols-2">
        {(["ipv4", "ipv6"] as const).map((family) => {
          const field = family === "ipv4" ? "preferredIpv4" : "preferredIpv6", preferred = family === "ipv4" ? preferredIpv4 : preferredIpv6, options = hostAddressOptions(host, family), unavailable = !!preferred && !options.includes(preferred);
          return <div className="min-w-0 space-y-2" key={family}><Label htmlFor={`host-primary-${family}`} className="text-xs text-muted-foreground">{family === "ipv4" ? t("IPv4 主 IP") : t("IPv6 主 IP")}</Label><Select value={preferred || "auto"} onValueChange={(v) => onChange(field, v === "auto" ? "" : v)} disabled={!host?.id || (!options.length && !preferred)}><SelectTrigger id={`host-primary-${family}`} className="h-9 min-w-0 font-mono tabular-nums"><SelectValue /></SelectTrigger><SelectContent><SelectItem value="auto">{t("自动（当前：{0}）", [host?.[family] || t("未检测到")])}</SelectItem>{options.map((ip) => <SelectItem key={ip} value={ip} className="font-mono tabular-nums">{ip}</SelectItem>)}{unavailable && <SelectItem value={preferred} disabled className="font-mono tabular-nums">{t("{0}（未检测到，已回退）", [preferred])}</SelectItem>}</SelectContent></Select></div>;
        })}
      </div>
    </div>
  );
}
