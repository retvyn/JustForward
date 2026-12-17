import { cn } from "@/lib/utils";

export const segmentedControlClassName = "pearl-segmented rounded-[7px] bg-secondary bg-clip-padding p-[3px] [box-shadow:var(--geist-shadow-subtle-2)]";
export const segmentedOptionClassName = (active: boolean, disabled = false, className?: string) => cn(
  "group relative flex h-7 min-w-0 items-center justify-center gap-2 rounded-[4px] border border-transparent px-3 text-center text-[13px] font-[450] transition-[background-color,color,box-shadow] duration-150",
  active ? "bg-card text-foreground [box-shadow:var(--geist-shadow-subtle-2)]" : "text-muted-foreground hover:text-foreground",
  disabled && "cursor-not-allowed opacity-50 hover:text-muted-foreground", className,
);
