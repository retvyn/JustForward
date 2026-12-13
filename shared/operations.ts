export const OPERATIONS_DAY_SECONDS = 86400;
export const OPERATIONS_OFFSET_SECONDS = 8 * 3600;
export const OPERATIONS_SOURCE_PAGE_SIZE = 10;
export const OPERATIONS_SOURCE_SORTS = ["traffic", "rules", "recent"] as const;
export type OperationsSourceSort = typeof OPERATIONS_SOURCE_SORTS[number];

export const operationsDay = (seconds: number) =>
  Math.floor((seconds + OPERATIONS_OFFSET_SECONDS) / OPERATIONS_DAY_SECONDS) * OPERATIONS_DAY_SECONDS - OPERATIONS_OFFSET_SECONDS;
export const operationsDate = (seconds = Date.now() / 1000) =>
  new Date((seconds + OPERATIONS_OFFSET_SECONDS) * 1000).toISOString().slice(0, 10);

export function operationsRange(from: string, to: string, now = Date.now() / 1000) {
  const parse = (value: string) => {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) throw new Error("Invalid date");
    const s = Date.parse(`${value}T00:00:00+08:00`) / 1000;
    if (!Number.isFinite(s) || operationsDate(s) !== value) throw new Error("Invalid date");
    return s;
  };
  const start = parse(from), end = parse(to) + OPERATIONS_DAY_SECONDS, today = operationsDay(now);
  if (end <= start || end - start > 30 * OPERATIONS_DAY_SECONDS || start < today - 29 * OPERATIONS_DAY_SECONDS || end > today + OPERATIONS_DAY_SECONDS) {
    throw new Error("Select dates within the last 30 days");
  }
  return { start, end };
}

const provinces: Record<string, string[]> = {
  北京: ["beijing"], 天津: ["tianjin"], 河北: ["hebei"], 山西: ["shanxi"], 内蒙古: ["inner mongolia", "nei mongol"],
  辽宁: ["liaoning"], 吉林: ["jilin"], 黑龙江: ["heilongjiang"], 上海: ["shanghai"], 江苏: ["jiangsu"], 浙江: ["zhejiang"],
  安徽: ["anhui"], 福建: ["fujian"], 江西: ["jiangxi"], 山东: ["shandong"], 河南: ["henan"], 湖北: ["hubei"], 湖南: ["hunan"],
  广东: ["guangdong"], 广西: ["guangxi"], 海南: ["hainan"], 重庆: ["chongqing"], 四川: ["sichuan"], 贵州: ["guizhou"],
  云南: ["yunnan"], 西藏: ["tibet", "xizang"], 陕西: ["shaanxi"], 甘肃: ["gansu"], 青海: ["qinghai"], 宁夏: ["ningxia"],
  新疆: ["xinjiang"], 香港: ["hong kong"], 澳门: ["macao", "macau"], 台湾: ["taiwan"],
};
export const CHINA_PROVINCES = Object.keys(provinces);
export function chinaProvince(country: string, region: string) {
  const code = String(country || "").toUpperCase();
  if (code === "HK") return "香港";
  if (code === "MO") return "澳门";
  if (code === "TW") return "台湾";
  if (code !== "CN") return null;
  const norm = String(region || "").trim().toLowerCase();
  for (const [name, aliases] of Object.entries(provinces)) {
    if (norm.startsWith(name) || aliases.some((a) => norm === a || norm.startsWith(`${a} `))) return name;
  }
  return null;
}
