export const BILLING_TIME_ZONE = "Asia/Shanghai";
export const BILLING_DATE_TIME_FORMAT_OPTIONS = { timeZone: BILLING_TIME_ZONE, hourCycle: "h23" } satisfies Intl.DateTimeFormatOptions;
export type BillingCalendarParts = { year: number; month: number; day: number; hour: number; minute: number; second: number };

const fmt = new Intl.DateTimeFormat("en-US-u-nu-latn", {
  timeZone: BILLING_TIME_ZONE, year: "numeric", month: "2-digit", day: "2-digit",
  hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23",
});

function validDate(value: Date | number | string) {
  const d = value instanceof Date ? value : new Date(value);
  if (!Number.isFinite(d.getTime())) throw new RangeError("Invalid billing date");
  return d;
}

export function billingCalendarParts(value: Date | number | string): BillingCalendarParts {
  const parts = fmt.formatToParts(validDate(value));
  const read = (type: Intl.DateTimeFormatPartTypes) => {
    const n = Number(parts.find((p) => p.type === type)?.value);
    if (!Number.isFinite(n)) throw new RangeError(`Missing billing date part: ${type}`);
    return n;
  };
  return { year: read("year"), month: read("month"), day: read("day"), hour: read("hour"), minute: read("minute"), second: read("second") };
}

export const billingDaysInMonth = (year: number, month: number) => new Date(Date.UTC(year, month, 0)).getUTCDate();

export function billingDateTime(year: number, month: number, day: number, hour = 0, minute = 0, second = 0, millisecond = 0) {
  if (![year, month, day, hour, minute, second, millisecond].every(Number.isInteger)) throw new RangeError("Invalid billing calendar date");
  if (month < 1 || month > 12 || day < 1 || day > billingDaysInMonth(year, month)) throw new RangeError("Billing calendar date is out of range");
  if (hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 59 || millisecond < 0 || millisecond > 999) throw new RangeError("Billing calendar time is out of range");
  const target = Date.UTC(year, month - 1, day, hour, minute, second, millisecond);
  let ms = target;
  for (let i = 0; i < 4; i++) {
    const p = billingCalendarParts(ms);
    const diff = target - Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second, millisecond);
    ms += diff;
    if (diff === 0) break;
  }
  return new Date(ms);
}

export const billingStartOfDay = (year: number, month: number, day: number) => billingDateTime(year, month, day);
export function billingStartOfCalendarDay(value: Date | number | string) {
  const { year, month, day } = billingCalendarParts(value);
  return billingStartOfDay(year, month, day);
}

export function billingAddMonthsClamped(value: Date | number | string, months: number) {
  const d = validDate(value), cur = billingCalendarParts(d);
  const idx = cur.year * 12 + cur.month - 1 + Math.trunc(months);
  const year = Math.floor(idx / 12), month = idx - year * 12 + 1;
  return billingDateTime(year, month, Math.min(cur.day, billingDaysInMonth(year, month)), cur.hour, cur.minute, cur.second, d.getMilliseconds());
}

export function billingMonthStart(reference: Date | number | string) {
  const { year, month } = billingCalendarParts(reference);
  return billingStartOfDay(year, month, 1);
}

export function billingMonthlyBoundary(reference: Date | number | string, resetDay: unknown, monthOffset = 0, maximumResetDay = 28) {
  const cur = billingCalendarParts(reference), idx = cur.year * 12 + cur.month - 1 + Math.trunc(monthOffset);
  const year = Math.floor(idx / 12), month = idx - year * 12 + 1;
  const max = Math.max(1, Math.floor(Number(maximumResetDay) || 1)), req = Math.max(1, Math.floor(Number(resetDay) || 1));
  return billingStartOfDay(year, month, Math.min(req, max, billingDaysInMonth(year, month)));
}
