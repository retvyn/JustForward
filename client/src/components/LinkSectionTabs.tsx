import { ArrowsLeftRightIcon, GraphIcon } from "@phosphor-icons/react";
import { t } from "@/i18n";
import { SlidingTabsList } from "@/components/ui/sliding-tabs";
import { Tabs } from "@/components/ui/tabs";

export const LINK_SECTIONS = ["tunnels", "ports"] as const;
export type LinkSection = typeof LINK_SECTIONS[number];
const sections = [{ value: "tunnels", label: "隧道转发", icon: GraphIcon }, { value: "ports", label: "端口转发", icon: ArrowsLeftRightIcon }] as const;

export function LinkSectionTabs({ activeSection, onSectionChange, counts }: { activeSection: LinkSection; onSectionChange: (section: LinkSection) => void; counts?: Partial<Record<LinkSection, number>> }) {
  return <Tabs value={activeSection} onValueChange={(v) => onSectionChange(v as LinkSection)}><SlidingTabsList items={sections.map((item) => ({ ...item, label: t(item.label), badge: counts?.[item.value] ?? null }))} activeValue={activeSection} onValueChange={onSectionChange} ariaLabel={t("隧道管理")} minItemWidthRem={7.75} /></Tabs>;
}
