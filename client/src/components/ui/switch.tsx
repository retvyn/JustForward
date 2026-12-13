import * as React from "react"
import { Switch as SwitchPrimitive } from "@cloudflare/kumo/primitives/switch"
import { cn } from "@/lib/utils"

type SwitchProps = Omit<React.ComponentProps<typeof SwitchPrimitive.Root>, "onCheckedChange"> & { instant?: boolean; onCheckedChange?: (checked: boolean) => void }
type OptimisticSwitchProps = Omit<SwitchProps, "checked" | "defaultChecked" | "onCheckedChange"> & {
  checked: boolean; onCheckedChangeAsync: (checked: boolean) => Promise<unknown>; onToggleSuccess?: (checked: boolean) => void; onToggleError?: (error: unknown, checked: boolean) => void
}

export const Switch = ({ className, instant = false, onCheckedChange, ref, ...props }: SwitchProps) => (
  <SwitchPrimitive.Root nativeButton render={<button type="button" />} data-kumo-component="Switch" onCheckedChange={onCheckedChange ? (c) => onCheckedChange(c) : undefined} {...props} ref={ref as any} className={cn("pearl-switch peer inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-[6px] supports-[corner-shape:squircle]:rounded-[10px] [corner-shape:squircle] p-0.5 ring-1 ring-inset focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-50 data-[checked]:bg-kumo-brand data-[checked]:ring-kumo-brand data-[unchecked]:bg-kumo-fill data-[unchecked]:ring-kumo-line", !instant && "transition-colors duration-150 ease-out motion-reduce:transition-none", className)}>
    <SwitchPrimitive.Thumb className={cn("pointer-events-none block size-4 rounded-[4.5px] supports-[corner-shape:squircle]:rounded-[8px] [corner-shape:squircle] bg-white shadow-[0_0_1px_0.5px_var(--color-kumo-shadow-edge),0_1px_2px_var(--color-kumo-shadow-drop)] ring-0 data-[checked]:translate-x-4 data-[unchecked]:translate-x-0", !instant && "transition-transform duration-150 ease-out motion-reduce:transition-none")} />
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
