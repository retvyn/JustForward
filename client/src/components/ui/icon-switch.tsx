import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

export interface IconSwitchProps { active: boolean; activeIcon: ReactNode; inactiveIcon: ReactNode; className?: string; }
export interface IconMorphItem { key: string; icon: ReactNode; }
export interface IconMorphProps { activeKey: string; items: ReadonlyArray<IconMorphItem>; className?: string; }

export const IconMorph = ({ activeKey, items, className }: IconMorphProps) => (
  <span className={cn("pearl-icon-switch", className)} aria-hidden="true">
    {items.map((item) => <span key={item.key} className="pearl-icon-switch-slot" data-active={item.key === activeKey ? "true" : "false"}>{item.icon}</span>)}
  </span>
);

export const IconSwitch = ({ active, activeIcon, inactiveIcon, className }: IconSwitchProps) => (
  <IconMorph activeKey={active ? "1" : "0"} className={className} items={[{ key: "0", icon: inactiveIcon }, { key: "1", icon: activeIcon }]} />
);
