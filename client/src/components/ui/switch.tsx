import * as React from "react"
import { Switch as SwitchPrimitive } from "@cloudflare/kumo/primitives/switch"
import { cn } from "@/lib/utils"

type SwitchProps = Omit<React.ComponentProps<typeof SwitchPrimitive.Root>, "onCheckedChange"> & { instant?: boolean; onCheckedChange?: (checked: boolean) => void }
type OptimisticSwitchProps = Omit<SwitchProps, "checked" | "defaultChecked" | "onCheckedChange"> & {
  checked: boolean; onCheckedChangeAsync: (checked: boolean) => Promise<unknown>; onToggleSuccess?: (checked: boolean) => void; onToggleError?: (error: unknown, checked: boolean) => void
}

export const Switch = ({ className, instant = false, onCheckedChange, ref, ...props }: SwitchProps) => (
  <SwitchPrimitive.Root
    nativeButton
    render={<button type="button" />}
    data-kumo-component="Switch"
    data-slot="switch"
    onCheckedChange={onCheckedChange ? (c) => onCheckedChange(c) : undefined}
    {...props}
    ref={ref as any}
    className={cn(
      "pearl-switch peer relative inline-flex h-[18px] w-[32px] shrink-0 cursor-pointer items-center rounded-full border border-transparent p-0 outline-none after:content-[''] after:absolute after:-inset-y-[8px] after:-inset-x-[1px] focus-visible:ring-2 focus-visible:ring-ring/30 disabled:cursor-not-allowed disabled:opacity-50 data-[checked]:bg-primary data-[unchecked]:bg-[var(--ink-faint)]",
      !instant && "transition-colors duration-150 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none",
      className,
    )}
  >
    <SwitchPrimitive.Thumb
      data-slot="switch-thumb"
      className={cn(
        "pointer-events-none block size-3.5 rounded-full bg-card ring-0 data-[checked]:translate-x-[15px] data-[unchecked]:translate-x-[1px] dark:data-[checked]:bg-primary-foreground",
        !instant && "transition-transform duration-150 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none",
      )}
    />
  </SwitchPrimitive.Root>
)

export function OptimisticSwitch({ checked, disabled, onCheckedChangeAsync, onToggleSuccess, onToggleError, ...props }: OptimisticSwitchProps) {
  const [visualChecked, setVisualChecked] = React.useState(checked), [isPending, setIsPending] = React.useState(false)
  const stateRef = React.useRef({ confirmed: checked, desired: checked, running: false, mounted: true, external: checked })
  const cbRef = React.useRef({ onCheckedChangeAsync, onToggleSuccess, onToggleError })
  stateRef.current.external = checked; cbRef.current = { onCheckedChangeAsync, onToggleSuccess, onToggleError }
  React.useEffect(() => { stateRef.current.mounted = true; return () => { stateRef.current.mounted = false } }, [])
  React.useEffect(() => {
    if (stateRef.current.running) return
    stateRef.current.confirmed = stateRef.current.desired = checked; setVisualChecked(checked)
  }, [checked])
  const runQueue = React.useCallback(async () => {
    const s = stateRef.current
    if (s.running) return
    s.running = true; if (s.mounted) setIsPending(true)
    try {
      while (s.desired !== s.confirmed) {
        const next = s.desired
        try { await cbRef.current.onCheckedChangeAsync(next) }
        catch (error) {
          if (s.desired === next) { s.desired = s.confirmed; if (s.mounted) setVisualChecked(s.confirmed) }
          cbRef.current.onToggleError?.(error, next); continue
        }
        s.confirmed = next
        if (s.desired === next) cbRef.current.onToggleSuccess?.(next)
      }
    } finally {
      s.running = false
      if (s.mounted) { setIsPending(false); if (s.external === s.confirmed) setVisualChecked(s.external) }
    }
  }, [])
  return <Switch {...props} checked={visualChecked} disabled={disabled} aria-busy={isPending || undefined} data-pending={isPending ? "true" : "false"} onCheckedChange={(next) => { stateRef.current.desired = next; setVisualChecked(next); void runQueue() }} />
}
