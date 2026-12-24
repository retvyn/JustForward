import { getLanguage, t as translateText } from "@/i18n";
import { useRef, type ChangeEvent, type ReactNode } from "react";
import { ShuffleIcon, SpinnerGapIcon, UploadSimpleIcon } from "@phosphor-icons/react";
import { Button } from "@/components/ui/button";
import { IconSwitch } from "@/components/ui/icon-switch";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { UserAvatar } from "@/components/UserAvatar";
import { BUILTIN_AVATARS, builtinAvatarPath, builtinAvatarValue, fileToImageDataUrl, migrateLegacyAvatarValue, randomBuiltinAvatarValue } from "@/lib/avatar";
import { cn } from "@/lib/utils";

type AvatarPickerProps = {
  value: string; onChange: (value: string) => void; fallback?: string | number | null; disabled?: boolean; randomDisabled?: boolean; randomLoading?: boolean;
  onRandom?: () => void; actions?: ReactNode; className?: string; controlsClassName?: string; gridClassName?: string; previewClassName?: string; onError?: (message: string) => void;
};

export function AvatarPicker({ value, onChange, fallback, disabled, randomDisabled, randomLoading, onRandom, actions, className, controlsClassName, gridClassName, previewClassName, onError }: AvatarPickerProps) {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const handleUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    try { onChange(await fileToImageDataUrl(file)); } catch (err: any) { onError?.(err?.message || translateText("头像处理失败")); }
  };
  const normalized = migrateLegacyAvatarValue(value, fallback), isEn = getLanguage() === "en";
  return <div className={cn("space-y-3", className)}>
    <div className={cn("flex items-center gap-3", controlsClassName)}>
      <UserAvatar user={{ id: fallback, username: String(fallback || ""), avatar: value }} className={cn("h-14 w-14 rounded-[8px]", previewClassName)} />
      <div data-hit-gap-row="md" className="flex min-w-0 flex-wrap gap-2">
        <Button type="button" variant="outline" size="sm" className="gap-2" onClick={() => inputRef.current?.click()} disabled={disabled}><UploadSimpleIcon className="h-4 w-4" />{translateText("上传")}</Button>
        <Button type="button" variant="outline" size="sm" className="gap-2" onClick={() => (onRandom ? onRandom() : onChange(randomBuiltinAvatarValue(normalized)))} disabled={disabled || randomDisabled || randomLoading}><IconSwitch active={Boolean(randomLoading)} activeIcon={<SpinnerGapIcon className={`h-4 w-4 ${randomLoading ? "justforward-icon-spin" : ""}`} />} inactiveIcon={<ShuffleIcon className="h-4 w-4" />} />{randomLoading ? translateText("随机中...") : translateText("随机")}</Button>
        {actions}
      </div>
    </div>
    <input ref={inputRef} type="file" accept="image/png,image/jpeg,image/webp,image/gif" className="hidden" onChange={handleUpload} disabled={disabled} />
    <div className={cn("grid grid-cols-5 gap-2 sm:gap-3", gridClassName)}>
      {BUILTIN_AVATARS.map((avatar) => {
        const preset = builtinAvatarValue(avatar.id), selected = normalized === preset, label = isEn ? avatar.nameEn : avatar.name;
        return <Tooltip key={avatar.id}><TooltipTrigger asChild><button type="button" onClick={() => onChange(preset)} disabled={disabled} aria-label={label} aria-pressed={selected} className={cn("pearl-button flex aspect-square items-center justify-center overflow-hidden rounded-[8px] border bg-background bg-clip-padding focus:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50", selected ? "border-primary [box-shadow:0_0_0_2px_color-mix(in_srgb,var(--primary)_25%,transparent)]" : "border-border hover:border-primary/50")}><img src={builtinAvatarPath(preset)} alt="" className="h-full w-full object-cover dark:invert-[0.92]" loading="lazy" decoding="async" /></button></TooltipTrigger><TooltipContent>{label}</TooltipContent></Tooltip>;
      })}
    </div>
  </div>;
}
