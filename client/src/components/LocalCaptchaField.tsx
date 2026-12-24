import { t } from "@/i18n";
import { useCallback, useEffect, useRef, useState } from "react";
import { ArrowCounterClockwiseIcon, ArrowsClockwiseIcon, CheckIcon, DotsSixIcon, SpinnerGapIcon, XCircleIcon } from "@phosphor-icons/react";
import { IconMorph, IconSwitch } from "./ui/icon-switch";
import { Label } from "./ui/label";
import { Tooltip, TooltipContent, TooltipTrigger } from "./ui/tooltip";

export type LocalCaptchaChallenge =
  | { kind: "slider"; captchaId: string; width: number; height: number; pieceWidth: number; maxSlideX: number; bgDataUrl: string; pieceDataUrl: string; expiresAt: number }
  | { kind: "word_click"; captchaId: string; width: number; height: number; promptChars: string[]; bgDataUrl: string; expiresAt: number }
  | { kind: "rotate"; captchaId: string; size: number; initialAngle: number; imageDataUrl: string; expiresAt: number }
  | { kind: "concat"; captchaId: string; width: number; height: number; splitY: number; maxSlideX: number; bgDataUrl: string; topDataUrl: string; expiresAt: number };

export type LocalCaptchaAnswer = { captchaId: string; captchaType: LocalCaptchaChallenge["kind"]; sliderValue?: number; clickPoints?: Array<{ x: number; y: number }> };
export type LocalCaptchaStatus = "idle" | "verifying" | "verified" | "failed";

const TITLES: Record<LocalCaptchaChallenge["kind"], string> = { slider: "滑块验证码", word_click: "文字点选验证码", rotate: "旋转验证码", concat: "拼图验证码" };
const HINTS: Record<Exclude<LocalCaptchaChallenge["kind"], "word_click">, string> = {
  slider: "向右拖动滑块对齐缺口拼图",
  rotate: "拖动滑块将图形旋转至正向",
  concat: "拖动滑块对齐上下拼接图形",
};
const HANDLE_W = 44;
const HANDLE_INSET = 4;
const BTN_CLS =
  "relative inline-flex min-h-8 min-w-8 [@media(pointer:coarse)]:min-h-11 [@media(pointer:coarse)]:min-w-11 items-center justify-center gap-1 rounded-[4px] px-2 text-xs text-muted-foreground [text-box:trim-both_cap_alphabetic] touch-manipulation transition-[transform,background-color,color,box-shadow] duration-150 ease-[cubic-bezier(0.2,0,0,1)] hover:bg-accent hover:text-foreground focus-visible:outline-none focus-visible:[box-shadow:0_0_0_2px_var(--ring)] active:scale-[0.98] disabled:pointer-events-none disabled:opacity-50 motion-reduce:transition-none motion-reduce:active:scale-100";

export default function LocalCaptchaField(props: {
  challenge: LocalCaptchaChallenge | null; answer: LocalCaptchaAnswer | null; status?: LocalCaptchaStatus; loading: boolean; refreshDisabled: boolean; refreshTitle: string;
  disabled?: boolean; onChange: (answer: LocalCaptchaAnswer | null) => void; onRefresh: () => void;
}) {
  const trackRef = useRef<HTMLDivElement | null>(null);
  const handleRef = useRef<HTMLDivElement | null>(null);
  const fillRef = useRef<HTMLDivElement | null>(null);
  const pieceRef = useRef<HTMLImageElement | null>(null);
  const rotateRef = useRef<HTMLImageElement | null>(null);
  const concatRef = useRef<HTMLDivElement | null>(null);
  const dragRef = useRef({ active: false, startX: 0, startVal: 0, currentVal: 0 });
  const [sliderVal, setSliderVal] = useState(0);
  const [clickPoints, setClickPoints] = useState<Array<{ x: number; y: number }>>([]);
  const [isDragging, setIsDragging] = useState(false);

  const { challenge, status } = props;
  const challengeId = challenge?.captchaId || "";
  const isVerifying = status === "verifying";
  const isVerified = status === "verified";
  const isFailed = status === "failed";
  const interactionLocked = Boolean(props.disabled || props.loading || isVerifying || isVerified || isFailed);

  useEffect(() => {
    dragRef.current.currentVal = 0;
    setSliderVal(0);
    setClickPoints([]);
    setIsDragging(false);
  }, [challengeId]);

  const maxValue = challenge?.kind === "rotate" ? 360 : challenge?.kind === "slider" || challenge?.kind === "concat" ? challenge.maxSlideX : 100;
  const clampSlider = useCallback((v: number) => Math.max(0, Math.min(maxValue, Math.round(v))), [maxValue]);
  const getTravelWidth = useCallback(() => Math.max(120, (trackRef.current?.clientWidth || 280) - HANDLE_W - HANDLE_INSET * 2), []);
  const valFromX = (clientX: number) => clampSlider(dragRef.current.startVal + ((clientX - dragRef.current.startX) / getTravelWidth()) * maxValue);

  const applyTransforms = useCallback((nextVal: number) => {
    if (!challenge || challenge.kind === "word_click") return;
    const trackW = trackRef.current?.clientWidth || 280;
    const travelW = Math.max(120, trackW - HANDLE_W - HANDLE_INSET * 2);
    const handleX = (maxValue > 0 ? nextVal / maxValue : 0) * travelW;
    if (handleRef.current) {
      handleRef.current.style.transform = `translate3d(${handleX}px, 0, 0)`;
      handleRef.current.setAttribute("aria-valuenow", String(nextVal));
    }
    if (fillRef.current) {
      const fillRatio = nextVal > 0 ? Math.max(0, Math.min(1, (HANDLE_INSET + handleX + HANDLE_W / 2) / trackW)) : 0;
      fillRef.current.style.transform = `scaleX(${fillRatio})`;
    }
    if (challenge.kind === "slider" && pieceRef.current) {
      pieceRef.current.style.transform = `translate3d(${((nextVal - 6) / challenge.pieceWidth) * 100}%, 0, 0)`;
    } else if (challenge.kind === "rotate" && rotateRef.current) {
      rotateRef.current.style.transform = `rotate(${challenge.initialAngle + nextVal}deg)`;
    } else if (challenge.kind === "concat" && concatRef.current) {
      concatRef.current.style.transform = `translate3d(${((nextVal / challenge.width) - 1) * 50}%, 0, 0)`;
    }
  }, [challenge, maxValue]);

  useEffect(() => {
    dragRef.current.currentVal = sliderVal;
    applyTransforms(sliderVal);
  }, [sliderVal, challengeId, applyTransforms]);

  useEffect(() => {
    const el = trackRef.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const obs = new ResizeObserver(() => applyTransforms(dragRef.current.currentVal));
    obs.observe(el);
    return () => obs.disconnect();
  }, [challengeId, applyTransforms]);

  const onPointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    const el = trackRef.current;
    if (interactionLocked || !challenge || challenge.kind === "word_click" || !el) return;
    e.preventDefault();
    el.setPointerCapture(e.pointerId);
    const rect = el.getBoundingClientRect();
    const hitHandle = Boolean(handleRef.current?.contains(e.target as Node));
    const startVal = hitHandle
      ? dragRef.current.currentVal
      : clampSlider(((e.clientX - rect.left - HANDLE_INSET - HANDLE_W / 2) / getTravelWidth()) * maxValue);
    dragRef.current = { active: true, startX: e.clientX, startVal, currentVal: startVal };
    setIsDragging(true);
    if (!hitHandle) applyTransforms(startVal);
    handleRef.current?.focus({ preventScroll: true });
  };

  const onPointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    if (!dragRef.current.active || !challenge || challenge.kind === "word_click") return;
    const next = valFromX(e.clientX);
    if (next !== dragRef.current.currentVal) {
      dragRef.current.currentVal = next;
      applyTransforms(next);
    }
  };

  const finishDrag = (e: React.PointerEvent<HTMLDivElement>) => {
    if (!dragRef.current.active || !challenge || challenge.kind === "word_click") return;
    dragRef.current.active = false;
    setIsDragging(false);
    try { e.currentTarget.releasePointerCapture(e.pointerId); } catch {}
    const v = valFromX(e.clientX);
    dragRef.current.currentVal = v;
    applyTransforms(v);
    setSliderVal(v);
    props.onChange({ captchaId: challenge.captchaId, captchaType: challenge.kind, sliderValue: v });
  };

  const onSliderKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (interactionLocked || !challenge || challenge.kind === "word_click") return;
    if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
      e.preventDefault();
      const next = clampSlider(sliderVal + (e.key === "ArrowRight" ? 1 : -1) * (e.shiftKey ? 12 : 4));
      setSliderVal(next);
      if (status === undefined) props.onChange({ captchaId: challenge.captchaId, captchaType: challenge.kind, sliderValue: next });
      return;
    }
    if ((e.key === "Enter" || e.key === " ") && sliderVal > 0) {
      e.preventDefault();
      props.onChange({ captchaId: challenge.captchaId, captchaType: challenge.kind, sliderValue: sliderVal });
    }
  };

  const onWordClick = (e: React.MouseEvent<HTMLDivElement>) => {
    if (interactionLocked || !challenge || challenge.kind !== "word_click" || clickPoints.length >= challenge.promptChars.length) return;
    const rect = e.currentTarget.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;
    const next = [
      ...clickPoints,
      {
        x: Math.round(((e.clientX - rect.left) / rect.width) * challenge.width),
        y: Math.round(((e.clientY - rect.top) / rect.height) * challenge.height),
      },
    ];
    setClickPoints(next);
    props.onChange(next.length === challenge.promptChars.length ? { captchaId: challenge.captchaId, captchaType: "word_click", clickPoints: next } : null);
  };

  const titleText = t(challenge ? TITLES[challenge.kind] : "人机验证");
  const sliderRatio = maxValue > 0 ? Math.max(0, Math.min(1, sliderVal / maxValue)) : 0;
  const isAnswered = Boolean(props.answer && challenge && props.answer.captchaId === challenge.captchaId);
  const handleIconKey = isVerifying ? "verifying" : isVerified ? "verified" : isFailed ? "failed" : "idle";
  const sliderStatusText = isDragging
    ? t("松开确认位置")
    : isVerifying
      ? t("验证中...")
      : isVerified
        ? t("验证通过")
        : isFailed
          ? t("验证未通过，请重试")
          : isAnswered && status === undefined
            ? t("已记录验证位置，请点击登录")
            : challenge && challenge.kind !== "word_click"
              ? t(HINTS[challenge.kind])
              : "";
  const wordStatusText = isVerifying
    ? t("验证中...")
    : isVerified
      ? t("验证通过")
      : isFailed
        ? t("验证未通过，请重试")
        : isAnswered && status === undefined
          ? t("已记录验证位置，请点击登录")
          : t("请依次点击：");

  const isRefreshDisabled = Boolean(props.disabled || props.refreshDisabled || isVerifying);

  return (
    <div className="min-w-0 space-y-2" data-local-captcha-kind={challenge?.kind || "loading"} data-local-captcha-status={status || (isAnswered ? "answered" : "idle")}>
      <div className="flex items-center justify-between gap-2">
        <Label className="text-xs font-medium text-muted-foreground [text-box:trim-both_cap_alphabetic]">{titleText}</Label>
        <div className="flex items-center gap-1" data-hit-gap-row="sm">
          {challenge?.kind === "word_click" && clickPoints.length > 0 && !isVerifying && !isVerified && !isFailed && (
            <button
              type="button"
              onClick={() => { setClickPoints([]); props.onChange(null); }}
              disabled={props.disabled}
              className={BTN_CLS}
            >
              <ArrowCounterClockwiseIcon className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{t("重置")}</span>
            </button>
          )}
          <Tooltip>
            <TooltipTrigger asChild>
              <span
                className={`relative inline-flex ${isRefreshDisabled ? "cursor-not-allowed" : "[&:not(:first-child)]:before:absolute [&:not(:first-child)]:before:inset-y-0 [&:not(:first-child)]:before:right-full [&:not(:first-child)]:before:w-1 [&:not(:first-child)]:before:content-['']"}`}
              >
                <button
                  type="button"
                  onClick={props.onRefresh}
                  disabled={isRefreshDisabled}
                  aria-label={props.refreshTitle}
                  className={BTN_CLS}
                >
                  <IconSwitch
                    active={props.loading}
                    className="h-4 w-4"
                    activeIcon={<SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" />}
                    inactiveIcon={<ArrowsClockwiseIcon className="h-4 w-4 shrink-0" />}
                  />
                  <span>{t("换一张")}</span>
                </button>
              </span>
            </TooltipTrigger>
            <TooltipContent>{props.refreshTitle}</TooltipContent>
          </Tooltip>
        </div>
      </div>

      {/* Concentric outer frame: rounded-[8px] with p-1 (4px) -> inner stage rounded-[4px] (8 - 4 = 4) */}
      <div className="relative rounded-[8px] border-0 bg-secondary/45 bg-clip-padding p-1 select-none [box-shadow:var(--geist-shadow-subtle-2)]">
        {props.loading || !challenge ? (
          <div
            role="status"
            aria-live="polite"
            className="flex h-[156px] items-center justify-center gap-2 rounded-[4px] bg-background/60 bg-clip-padding text-xs text-muted-foreground [box-shadow:var(--geist-shadow-subtle-2)]"
          >
            <SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" aria-hidden="true" />
            <span className="[text-box:trim-both_cap_alphabetic]">{t("加载中...")}</span>
          </div>
        ) : challenge.kind === "slider" ? (
          <div
            className="relative mx-auto w-full overflow-hidden rounded-[4px] bg-background bg-clip-padding [box-shadow:var(--geist-shadow-subtle-2)]"
            style={{ aspectRatio: `${challenge.width} / ${challenge.height}` }}
          >
            <img src={challenge.bgDataUrl} alt={t("滑块背景图")} draggable={false} className="block h-full w-full object-cover" />
            <img
              ref={pieceRef}
              src={challenge.pieceDataUrl}
              alt={t("滑块拼图块")}
              draggable={false}
              className="pointer-events-none absolute top-0 left-0 h-full will-change-transform"
              style={{ width: `${(challenge.pieceWidth / challenge.width) * 100}%`, transform: `translate3d(${((sliderVal - 6) / challenge.pieceWidth) * 100}%, 0, 0)` }}
            />
          </div>
        ) : challenge.kind === "word_click" ? (
          <div>
            <div
              onClick={onWordClick}
              role="button"
              tabIndex={interactionLocked ? -1 : 0}
              aria-label={t("按顺序点击图中文字")}
              className={`relative mx-auto w-full overflow-hidden rounded-[4px] bg-background bg-clip-padding [box-shadow:var(--geist-shadow-subtle-2)] focus-visible:outline-none focus-visible:[box-shadow:0_0_0_2px_var(--ring)] ${interactionLocked ? "cursor-default" : "cursor-crosshair"}`}
              style={{ aspectRatio: `${challenge.width} / ${challenge.height}` }}
            >
              <img src={challenge.bgDataUrl} alt={t("文字点选图")} draggable={false} className="block h-full w-full object-cover" />
              {clickPoints.map((pt, idx) => (
                <span
                  key={idx}
                  className={`pointer-events-none absolute flex h-6 w-6 -translate-x-1/2 -translate-y-1/2 items-center justify-center rounded-full font-mono text-[11px] font-medium tabular-nums [text-box:trim-both_cap_alphabetic] [box-shadow:0_0_0_1px_var(--card),0_1px_3px_rgba(0,0,0,0.22)] ${
                    isFailed ? "bg-destructive text-destructive-foreground" : isVerified ? "bg-[var(--ink-terminal)] text-white dark:text-[#0a0a0a]" : "bg-foreground text-background"
                  }`}
                  style={{ left: `${(pt.x / challenge.width) * 100}%`, top: `${(pt.y / challenge.height) * 100}%` }}
                >
                  {idx + 1}
                </span>
              ))}
            </div>
            <div className="mt-1 flex items-center justify-between gap-2 rounded-[4px] bg-card bg-clip-padding px-3 py-2 text-xs [box-shadow:var(--geist-shadow-subtle-2)]">
              <span
                className={`inline-flex items-center gap-2 [text-box:trim-both_cap_alphabetic] transition-colors duration-150 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none ${
                  isVerified ? "text-[var(--ink-terminal)]" : isFailed ? "text-destructive" : "text-muted-foreground"
                }`}
              >
                <IconMorph
                  activeKey={handleIconKey}
                  className="h-4 w-4"
                  items={[
                    { key: "idle", icon: <span className="h-2 w-2 rounded-full bg-muted-foreground/45" /> },
                    { key: "verifying", icon: <SpinnerGapIcon className="justforward-icon-spin h-4 w-4 shrink-0" /> },
                    { key: "verified", icon: <CheckIcon className="h-4 w-4 shrink-0" /> },
                    { key: "failed", icon: <XCircleIcon className="h-4 w-4 shrink-0" /> },
                  ]}
                />
                <span>{wordStatusText}</span>
              </span>
              <div className="flex items-center gap-1">
                {challenge.promptChars.map((ch, idx) => {
                  const hit = idx < clickPoints.length;
                  return (
                    <span
                      key={`${ch}-${idx}`}
                      className={`inline-flex h-6 min-w-6 items-center justify-center rounded-[2px] bg-clip-padding px-2 font-mono text-xs tabular-nums [text-box:trim-both_cap_alphabetic] transition-[background-color,color,box-shadow] duration-150 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none ${
                        isFailed
                          ? "bg-destructive/10 text-destructive [box-shadow:inset_0_0_0_1px_color-mix(in_srgb,var(--destructive)_35%,transparent)]"
                          : isVerified
                            ? "bg-[#297a3a]/12 text-[var(--ink-terminal)] [box-shadow:inset_0_0_0_1px_rgba(41,122,58,0.4)] dark:bg-[#3dd68c]/15 dark:[box-shadow:inset_0_0_0_1px_rgba(61,214,140,0.4)]"
                            : hit
                              ? "bg-foreground/10 text-foreground [box-shadow:inset_0_0_0_1px_rgba(0,0,0,0.2)] dark:[box-shadow:inset_0_0_0_1px_rgba(255,255,255,0.22)]"
                              : "bg-secondary text-foreground [box-shadow:var(--geist-shadow-subtle-2)]"
                      }`}
                    >
                      {ch}
                    </span>
                  );
                })}
              </div>
            </div>
          </div>
        ) : challenge.kind === "rotate" ? (
          <div className="flex h-[168px] items-center justify-center rounded-[4px] bg-background/80 bg-clip-padding py-2 [box-shadow:var(--geist-shadow-subtle-2)]">
            <div
              className="relative flex items-center justify-center rounded-full border-0 bg-card bg-clip-padding p-1 [box-shadow:var(--geist-shadow-subtle)] dark:bg-[#0d0d0d]"
              style={{ width: challenge.size + 8, height: challenge.size + 8 }}
            >
              {/* Stationary 12-o'clock upright datum index and cardinal bezel ticks */}
              <span
                aria-hidden="true"
                className={`pointer-events-none absolute -top-1 left-1/2 h-0 w-0 -translate-x-1/2 border-x-[4px] border-t-[4px] border-x-transparent transition-colors duration-150 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none ${
                  isVerified ? "border-t-[var(--ink-terminal)]" : isFailed ? "border-t-destructive" : "border-t-foreground/75"
                }`}
              />
              <span aria-hidden="true" className="pointer-events-none absolute -bottom-1 left-1/2 h-1 w-px -translate-x-1/2 bg-foreground/25" />
              <span aria-hidden="true" className="pointer-events-none absolute top-1/2 -left-1 h-px w-1 -translate-y-1/2 bg-foreground/25" />
              <span aria-hidden="true" className="pointer-events-none absolute top-1/2 -right-1 h-px w-1 -translate-y-1/2 bg-foreground/25" />
              <img
                ref={rotateRef}
                src={challenge.imageDataUrl}
                alt={t("旋转验证图")}
                draggable={false}
                className="pointer-events-none block rounded-full will-change-transform"
                style={{ width: challenge.size, height: challenge.size, transform: `rotate(${challenge.initialAngle + sliderVal}deg)` }}
              />
            </div>
          </div>
        ) : (
          <div
            className="relative mx-auto w-full overflow-hidden rounded-[4px] bg-background bg-clip-padding [box-shadow:var(--geist-shadow-subtle-2)]"
            style={{ aspectRatio: `${challenge.width} / ${challenge.height}` }}
          >
            <img src={challenge.bgDataUrl} alt={t("拼接背景图")} draggable={false} className="block h-full w-full object-cover" />
            <div className="pointer-events-none absolute top-0 left-0 w-full overflow-hidden" style={{ height: `${(challenge.splitY / challenge.height) * 100}%` }}>
              <div
                ref={concatRef}
                className="flex h-full w-[200%] will-change-transform"
                style={{ transform: `translate3d(${((sliderVal / challenge.width) - 1) * 50}%, 0, 0)` }}
              >
                <img src={challenge.topDataUrl} alt="" draggable={false} className="block h-full w-1/2 object-cover" />
                <img src={challenge.topDataUrl} alt="" draggable={false} className="block h-full w-1/2 object-cover" />
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Concentric slider track: rounded-[8px] with inset 4px handle -> handle rounded-[4px] (8 - 4 = 4) */}
      {challenge && challenge.kind !== "word_click" && (
        <div
          ref={trackRef}
          onPointerDown={onPointerDown}
          onPointerMove={onPointerMove}
          onPointerUp={finishDrag}
          onPointerCancel={finishDrag}
          className={`relative h-10 [@media(pointer:coarse)]:h-12 w-full overflow-hidden rounded-[8px] bg-secondary/80 bg-clip-padding select-none touch-none [box-shadow:var(--geist-shadow-subtle-2)] ${interactionLocked ? "cursor-default" : "cursor-pointer"}`}
        >
          <div
            ref={fillRef}
            className={`pointer-events-none absolute inset-y-0 left-0 w-full origin-left transition-colors duration-150 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none ${
              isVerified ? "bg-[#297a3a]/12 dark:bg-[#3dd68c]/15" : isFailed ? "bg-destructive/12" : "bg-foreground/[0.08]"
            }`}
            style={{ transform: `scaleX(${sliderVal > 0 ? sliderRatio : 0})` }}
          />
          <div
            className={`pointer-events-none absolute inset-0 flex items-center justify-center px-12 text-center text-xs [text-box:trim-both_cap_alphabetic] transition-colors duration-150 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none ${
              isVerified && !isDragging ? "text-[var(--ink-terminal)]" : isFailed && !isDragging ? "text-destructive" : "text-muted-foreground"
            }`}
          >
            {sliderStatusText}
          </div>
          <div
            ref={handleRef}
            role="slider"
            tabIndex={interactionLocked ? -1 : 0}
            aria-label={titleText}
            aria-valuemin={0}
            aria-valuemax={maxValue}
            aria-valuenow={sliderVal}
            onKeyDown={onSliderKeyDown}
            className={`absolute inset-y-1 left-1 flex w-11 items-center justify-center rounded-[4px] bg-clip-padding transition-[background-color,color,box-shadow] duration-150 ease-[cubic-bezier(0.2,0,0,1)] focus-visible:outline-none focus-visible:[box-shadow:0_0_0_2px_var(--ring)] motion-reduce:transition-none ${
              interactionLocked ? "cursor-default" : "cursor-grab active:cursor-grabbing"
            } ${
              isVerified
                ? "bg-[#297a3a]/12 text-[var(--ink-terminal)] [box-shadow:inset_0_0_0_1px_rgba(41,122,58,0.42)] dark:bg-[#3dd68c]/15 dark:[box-shadow:inset_0_0_0_1px_rgba(61,214,140,0.42),inset_0_1px_0_rgba(61,214,140,0.12)]"
                : isFailed
                  ? "bg-destructive/12 text-destructive [box-shadow:inset_0_0_0_1px_color-mix(in_srgb,var(--destructive)_42%,transparent)]"
                  : "bg-card text-foreground [box-shadow:var(--geist-shadow-subtle)] hover:bg-background"
            }`}
            style={{ transform: "translate3d(0, 0, 0)" }}
          >
            <IconMorph
              activeKey={handleIconKey}
              className="h-4 w-4"
              items={[
                { key: "idle", icon: <DotsSixIcon className="h-4 w-4 shrink-0" /> },
                { key: "verifying", icon: <SpinnerGapIcon className="h-4 w-4 shrink-0 justforward-icon-spin" /> },
                { key: "verified", icon: <CheckIcon className="h-4 w-4 shrink-0" /> },
                { key: "failed", icon: <XCircleIcon className="h-4 w-4 shrink-0" /> },
              ]}
            />
          </div>
        </div>
      )}
    </div>
  );
}
