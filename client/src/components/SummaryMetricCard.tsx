import type { Icon } from "@phosphor-icons/react";
import { Card, CardContent } from "@/components/ui/card";
import { MetricReadout } from "./MetricReadout";

export function SummaryMetricCard({ title, value, hint, icon, compact = false, direction }: { title: string; value: string; hint?: string; icon: Icon; direction?: "inbound" | "outbound"; compact?: boolean }) {
  return (
    <Card hoverable disableEnterAnimation className="h-full">
      <CardContent className="h-full p-4">
        <MetricReadout title={title} value={value} hint={hint} icon={icon} compact={compact} direction={direction} />
      </CardContent>
    </Card>
  );
}
