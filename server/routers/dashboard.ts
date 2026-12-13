import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import { z } from "zod";
import * as db from "../db";
import { dashboardSummaries } from "../backgroundSummaryCache";
import { displayQueries } from "../displayQueryCache";

const hoursSchema = z.number().min(0.5).max(72).default(24);
const bucketSchema = (def: number) => z.object({ hours: hoursSchema, bucketMinutes: z.number().min(1).max(60).default(def) }).optional();

export const dashboardRouter = router({
  stats: protectedProcedure.query(({ ctx }) => dashboardSummaries.get(`${ctx.user.id}:stats`, async () => ({ ...await db.getDashboardStats(ctx.user.id, { includeTraffic: false }), summaryUpdatedAt: new Date() }))),
  quickStart: adminProcedure.query(({ ctx }) => displayQueries.get(ctx.user, "dashboard:quickStart", undefined, () => db.getAdminQuickStartStats())),
  trafficTotals: protectedProcedure.query(({ ctx }) => dashboardSummaries.get(`${ctx.user.id}:trafficTotals`, async () => {
    const t = await db.getTotalTraffic(ctx.user.id);
    return { totalTrafficIn: t.totalIn, totalTrafficOut: t.totalOut };
  })),
  trafficSeries: protectedProcedure.input(bucketSchema(60)).query(({ input, ctx }) => {
    const hours = input?.hours ?? 24, bucketMinutes = input?.bucketMinutes ?? 60;
    return dashboardSummaries.get(`${ctx.user.id}:trafficSeries:${hours}:${bucketMinutes}`, () => db.getGlobalTrafficSeries({ bucketMinutes, since: new Date(Date.now() - hours * 3600_000), userId: ctx.user.id }));
  }),
  trafficBreakdown: protectedProcedure.input(z.object({ hours: hoursSchema, limit: z.number().min(1).max(100).default(30) }).optional()).query(({ input, ctx }) => {
    const hours = input?.hours ?? 24, limit = input?.limit ?? 30;
    return dashboardSummaries.get(`${ctx.user.id}:trafficBreakdown:${hours}:${limit}`, () => db.getDashboardTrafficBreakdown({ userId: ctx.user.id, since: new Date(Date.now() - hours * 3600_000), limit }));
  }),
  tcpingSeries: protectedProcedure.input(bucketSchema(1)).query(({ input, ctx }) => {
    const hours = input?.hours ?? 24, bucketMinutes = input?.bucketMinutes ?? 1;
    return dashboardSummaries.get(`${ctx.user.id}:tcpingSeries:${hours}:${bucketMinutes}`, () => db.getGlobalTcpingSeries({ bucketMinutes, since: new Date(Date.now() - hours * 3600_000), userId: ctx.user.id }));
  }),
  userTraffic: protectedProcedure.query(({ ctx }) => {
    const u = ctx.user;
    return [{
      id: u.id, username: u.username, name: u.name, avatar: u.avatar, role: u.role, trafficLimit: u.trafficLimit, trafficUsed: u.trafficUsed,
      manualCanAddRules: u.manualCanAddRules, manualTrafficLimit: u.manualTrafficLimit, canAddRules: u.canAddRules,
      gostRateLimitIn: u.gostRateLimitIn, gostRateLimitOut: u.gostRateLimitOut, expiresAt: u.expiresAt, trafficAutoReset: u.trafficAutoReset, trafficResetDay: u.trafficResetDay,
    }];
  }),
});
