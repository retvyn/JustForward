import { t } from "./index";
import { isPaymentCryptoError } from "../../../shared/paymentErrors";

const messageAliases: Readonly<Record<string, string>> = {
  "User not found": "用户不存在",
  "renewal order requires a plan": "续费订单需要选择套餐",
  "subscription does not exist or is not owned by this user": "订阅不存在或不属于当前用户",
  "renewal plan does not match the target subscription": "续费套餐与当前订阅不一致",
  "cancelled subscriptions cannot be renewed": "已取消的订阅不能续费",
  "administrator-assigned subscriptions must be renewed by an administrator": "管理员分配的订阅需由管理员续费",
  "Database unavailable": "数据库暂时不可用，请稍后重试",
  "PASSWORD_CHANGE_REQUIRED": "请先修改初始默认密码后再继续操作",
  "SETUP_LOCKED": "检测到已有面板的初始化锁，无法直接重新初始化",
  "SETUP_MIGRATION_RUNNING": "当前有数据库迁移任务正在进行，请等待完成后重试",
  "Forward group does not exist": "转发组不存在",
  "Forward group entry port must be 1-65535": "转发组入口端口必须在 1-65535 之间",
  "Forward group has no members": "转发组没有成员",
  "Entry/exit groups cannot be used directly as forwarding rules": "入口组或出口组不能直接用于转发规则",
  "Port forwarding chain only supports host members": "转发链仅支持主机成员",
  "Host does not exist": "主机不存在",
  "Port forwarding chain entry host has no entry address": "转发链入口主机缺少入口地址",
  "Port forwarding chain host has no usable connect address": "转发链节点缺少可用连接地址",
  "Entry group host has no entry address": "入口组主机缺少入口地址",
  "Entry group host cannot also be used inside the port forwarding chain": "入口组主机不能同时出现在转发链成员中",
  "Forward group member has no valid entry agent": "转发组成员缺少有效入口主机",
};

const PATTERNS: ReadonlyArray<[RegExp, (m: RegExpExecArray) => string]> = [
  [/^LOGIN_RATE_LIMITED:(\d+)$/, (m) => t("登录尝试过于频繁，请 {0} 分钟后重试", [Math.max(1, Number(m[1]))])],
  [/^自测超时：Agent 未在(\d+)秒内上报结果，请检查 Agent 是否在线或已升级到最新版本$/, (m) => t("自测超时：Agent 未在 {0} 秒内上报结果，请检查 Agent 是否在线或已升级到最新版本", [m[1]])],
  [/^(最低|最高)支付金额为 (\d+(?:\.\d+)?)$/, (m) => t(m[1] === "最低" ? "最低支付金额为 {0}" : "最高支付金额为 {0}", [m[2]])],
  [/^Entry agent port (\d+) is already used$/, (m) => t("入口主机端口 {0} 已被占用", [m[1]])],
  [/^Port forwarding chain requires (\d+)-(\d+) enabled hosts$/, (m) => t("转发链需要配置 {0}-{1} 台已启用主机", [m[1], m[2]])],
  [/^入口主机 (.+) 的端口 (\d+) 已被主机上的其他服务或 Agent 占用$/, (m) => t("入口主机 {0} 的端口 {1} 已被主机上的其他服务或 Agent 占用", [m[1], m[2]])],
  [/^入口主机 (.+) 的端口 (\d+) 已被占用$/, (m) => t("入口主机 {0} 的端口 {1} 已被占用", [m[1], m[2]])],
  [/^端口 (\d+) 已被主机上的其他服务或 Agent 占用$/, (m) => t("端口 {0} 已被主机上的其他服务或 Agent 占用", [m[1]])],
  [/^(.+?)必须在允许范围内：(.+)$/, (m) => t("{0}必须在允许范围内：{1}", [t(m[1]), t(m[2])])],
  [/^所选入口缺少转发工具 (.+?)：(.+)$/, (m) => t("所选入口缺少转发工具 {0}：{1}", [m[1], m[2]])],
  [/^主机仍有关联配置，请先移除引用：(.+)$/, (m) => t("主机仍有关联配置，请先移除引用：{0}", [m[1]])],
  [/^此隧道仍有关联转发规则 (\d+) 条，请选择迁移目标隧道或确认连同规则一并删除$/, (m) => t("此隧道仍有关联转发规则 {0} 条，请选择迁移目标隧道或确认连同规则一并删除", [m[1]])],
  [/^当前 MySQL (\d+\.\d+\.\d+) 版本过低，请升级到 (\d+\.\d+\.\d+) 及以上。$/, (m) => t("当前 MySQL {0} 版本过低，请升级到 {1} 及以上。", [m[1], m[2]])],
  [/^无法识别当前 MySQL 版本，请确认使用 MySQL (\d+\.\d+\.\d+) 及以上版本。$/, (m) => t("无法识别当前 MySQL 版本，请确认使用 MySQL {0} 及以上版本。", [m[1]])],
  [/^无法解析数据库地址 (.+?)。如果面板通过 Docker\/1Panel 部署，请确认这个主机名在面板容器内部可解析，或改用数据库容器服务名、同网络容器名、宿主机内网 IP 或可访问的域名。$/, (m) => t("无法解析数据库地址 {0}。如果面板通过 Docker/1Panel 部署，请确认这个主机名在面板容器内部可解析，或改用数据库容器服务名、同网络容器名、宿主机内网 IP 或可访问的域名。", [m[1]])],
];

export function translateNotificationText(message: string): string {
  const source = Object.hasOwn(messageAliases, message) ? messageAliases[message] : message;
  for (const [re, fn] of PATTERNS) { const m = re.exec(source); if (m) return fn(m); }
  return t(source);
}

export function translateErrorNotificationText(message: string): string {
  if (isPaymentCryptoError(message)) return t("密钥或证书无法解析，请检查格式或联系管理员查看日志。");
  if (/^(?:fetch failed|Failed to fetch|NetworkError when attempting to fetch resource\.|Load failed)$/.test(message)) return t("网络请求失败，请检查连接后重试。");
  const gh = /^GitHub API 请求失败(?:：(.*))?$/.exec(message);
  if (gh) return gh[1]?.trim() ? t("GitHub API 请求失败：{0}", [gh[1].trim()]) : t("GitHub API 请求失败");
  if (/^(?:Unknown error|Internal server error|INTERNAL_SERVER_ERROR)$/i.test(message)) return t("操作失败，请稍后重试或联系管理员查看日志。");
  return translateNotificationText(message);
}
