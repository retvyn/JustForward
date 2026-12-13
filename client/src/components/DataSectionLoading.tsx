import { Loader } from "@cloudflare/kumo/components/loader";
import { t as translateText } from "@/i18n";
import { cn } from "@/lib/utils";

type DataSectionLoadingProps = { label?: string; className?: string; minHeight?: string };

export default function DataSectionLoading({ label = translateText("数据加载中"), className, minHeight = "min-h-[180px]" }: DataSectionLoadingProps) {
  return <div className={cn("flex w-full items-center justify-center rounded-lg border border-kumo-hairline bg-kumo-base text-kumo-subtle", minHeight, className)}><div className="flex items-center gap-2 text-sm"><Loader size="sm" aria-label={label} className="text-kumo-brand" /><span>{label}</span></div></div>;
}
