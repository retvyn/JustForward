/** UI animations are force-enabled by default regardless of any legacy user preference. */
export function areAnimationsEnabled(_user?: { animationsEnabled?: boolean | null } | null): true {
  return true;
}

export function canAnimate(enabled: boolean, hidden: boolean, reducedMotion: boolean) {
  return enabled && !hidden && !reducedMotion;
}

export function applyMotionPreference(root: HTMLElement) {
  root.removeAttribute("data-justforward-motion-disabled");
}
