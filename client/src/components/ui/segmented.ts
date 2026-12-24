import { cn } from "@/lib/utils";

export const segmentedControlClassName = "pearl-segmented rounded-[8px] bg-secondary p-1";
export const segmentedOptionClassName = (active: boolean, disabled = false, className?: string) => cn(
  "group relative flex h-8 min-h-8 min-w-0 items-center justify-center gap-2 rounded-[4px] border-0 px-3 text-center text-[13px] font-[450] transition-[transform,background-color,color,box-shadow] duration-150 ease-[cubic-bezier(0.2,0,0,1)] active:scale-[0.98] [@media(pointer:coarse)]:h-11 motion-reduce:transition-none",
  active ? "bg-card text-foreground shadow-[0_1px_2px_rgba(0,0,0,0.06)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.06)]" : "text-muted-foreground hover:text-foreground",
  disabled && "cursor-not-allowed opacity-50 hover:text-muted-foreground active:scale-100", className,
);
