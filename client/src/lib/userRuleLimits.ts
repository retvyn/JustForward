export type UserRuleLimitSubject = {
  maxRules?: number | string | null;
  maxPorts?: number | string | null;
  maxConnections?: number | string | null;
  maxIPs?: number | string | null;
  gostRateLimitIn?: number | string | null;
  gostRateLimitOut?: number | string | null;
};

type TranslateFn = (text: string, args?: Array<string | number>) => string;

export function buildUserRuleLimitBadges(
  user: UserRuleLimitSubject,
  translate: TranslateFn,
  formatRateLimit: (rateIn?: number | string | null, rateOut?: number | string | null) => string,
): string[] {
  const items: string[] = [];
  const maxRules = Number(user.maxRules) || 0;
  const maxPorts = Number(user.maxPorts) || 0;
  const maxConnections = Number(user.maxConnections) || 0;
  const maxIPs = Number(user.maxIPs) || 0;
  const rateIn = Number(user.gostRateLimitIn) || 0;
  const rateOut = Number(user.gostRateLimitOut) || 0;

  if (maxRules > 0) {
    items.push(`${translate("规则 ")}${translate("{0} 条", [maxRules])}`);
  }
  if (maxPorts > 0) {
    items.push(`${translate("端口 ")}${translate("{0} 个", [maxPorts])}`);
  }
  if (maxConnections > 0) {
    items.push(`${translate("连接 ")}${maxConnections}`);
  }
  if (maxIPs > 0) {
    items.push(`${translate("IP ")}${maxIPs}`);
  }
  if (rateIn > 0 || rateOut > 0) {
    items.push(`${translate("转发限速 ")}${formatRateLimit(user.gostRateLimitIn, user.gostRateLimitOut)}`);
  }
  return items;
}
