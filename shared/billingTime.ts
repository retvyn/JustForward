export const OPERATIONS_DAY_SECONDS = 86_400;
export const OPERATIONS_OFFSET_SECONDS = 8 * 3_600;
const UTC8_MS = OPERATIONS_OFFSET_SECONDS * 1_000;

export type BillingCalendarParts = { year: number; month: number; day: number; hour: number; minute: number; second: number };

const validDate = (value: Date | number | string): Date => {
  const d = value instanceof Date ? value : new Date(value);
  if (!Number.isFinite(d.getTime())) throw new RangeError("Invalid billing date");
  return d;
};
const shiftMonth = (y: number, m: number, delta: number) => {
  const idx = y * 12 + m - 1 + Math.trunc(delta), year = Math.floor(idx / 12);
  return { year, month: idx - year * 12 + 1 };
};

export function billingCalendarParts(value: Date | number | string): BillingCalendarParts {
  const d = new Date(validDate(value).getTime() + UTC8_MS);
  return { year: d.getUTCFullYear(), month: d.getUTCMonth() + 1, day: d.getUTCDate(), hour: d.getUTCHours(), minute: d.getUTCMinutes(), second: d.getUTCSeconds() };
}
export const billingDaysInMonth = (year: number, month: number) => new Date(Date.UTC(year, month, 0)).getUTCDate();
export function billingDateTime(year: number, month: number, day: number, hour = 0, minute = 0, second = 0, millisecond = 0) {
  if (![year, month, day, hour, minute, second, millisecond].every(Number.isInteger)) throw new RangeError("Invalid billing calendar date");
  if (month < 1 || month > 12 || day < 1 || day > billingDaysInMonth(year, month)) throw new RangeError("Billing calendar date is out of range");
  if (hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 59 || millisecond < 0 || millisecond > 999) throw new RangeError("Billing calendar time is out of range");
  return new Date(Date.UTC(year, month - 1, day, hour, minute, second, millisecond) - UTC8_MS);
}
export const billingStartOfCalendarDay = (value: Date | number | string) => { const p = billingCalendarParts(value); return billingDateTime(p.year, p.month, p.day); };
export const billingMonthStart = (reference: Date | number | string) => { const p = billingCalendarParts(reference); return billingDateTime(p.year, p.month, 1); };
export function billingAddMonthsClamped(value: Date | number | string, months: number) {
  const d = validDate(value), cur = billingCalendarParts(d), { year, month } = shiftMonth(cur.year, cur.month, months);
  return billingDateTime(year, month, Math.min(cur.day, billingDaysInMonth(year, month)), cur.hour, cur.minute, cur.second, d.getMilliseconds());
}
export function billingMonthlyBoundary(reference: Date | number | string, resetDay: unknown, monthOffset = 0, maximumResetDay = 28) {
  const cur = billingCalendarParts(reference), { year, month } = shiftMonth(cur.year, cur.month, monthOffset);
  const max = Math.max(1, Math.floor(Number(maximumResetDay) || 1)), req = Math.max(1, Math.floor(Number(resetDay) || 1));
  return billingDateTime(year, month, Math.min(req, max, billingDaysInMonth(year, month)));
}

export const operationsDay = (seconds: number) =>
  Math.floor((seconds + OPERATIONS_OFFSET_SECONDS) / OPERATIONS_DAY_SECONDS) * OPERATIONS_DAY_SECONDS - OPERATIONS_OFFSET_SECONDS;
export const operationsDate = (seconds = Date.now() / 1000) =>
  new Date((seconds + OPERATIONS_OFFSET_SECONDS) * 1000).toISOString().slice(0, 10);
export function operationsRange(from: string, to: string, now = Date.now() / 1000) {
  const parse = (v: string) => {
    const s = /^\d{4}-\d{2}-\d{2}$/.test(v) ? Date.parse(`${v}T00:00:00+08:00`) / 1000 : NaN;
    if (!Number.isFinite(s) || operationsDate(s) !== v) throw new Error("Invalid date");
    return s;
  };
  const start = parse(from), end = parse(to) + OPERATIONS_DAY_SECONDS, today = operationsDay(now);
  if (end <= start || end - start > 30 * OPERATIONS_DAY_SECONDS || start < today - 29 * OPERATIONS_DAY_SECONDS || end > today + OPERATIONS_DAY_SECONDS) {
    throw new Error("Select dates within the last 30 days");
  }
  return { start, end };
}
