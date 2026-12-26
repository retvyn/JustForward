import { type ClassValue, clsx } from "clsx";
import { twMerge } from "tailwind-merge";

export const cn = (...inputs: ClassValue[]) => twMerge(clsx(inputs));
export const lsGet = (key: string): string | null => { if (typeof window === "undefined") return null; try { return window.localStorage.getItem(key); } catch { return null; } };
export const lsSet = (key: string, val: string) => { if (typeof window !== "undefined") try { window.localStorage.setItem(key, val); } catch {} };
