import { z } from "zod";
import { TRPCError } from "@trpc/server";
import { adminProcedure, router } from "../_core/trpc";
import { operationsRange } from "../../shared/operations";
import { getOperationsOverview } from "../repositories/operationsRepository";
import { operationsSummaries } from "../backgroundSummaryCache";

const dates = z.object({ from: z.string().length(10), to: z.string().length(10), userId: z.union([z.literal("self"), z.literal("all"), z.number().int().positive()]).default("self") });

export const operationsRouter = router({
  overview: adminProcedure.input(dates).query(({ input, ctx }) => {
    let start: number, end: number;
    try { ({ start, end } = operationsRange(input.from, input.to)); }
    catch (err) { throw new TRPCError({ code: "BAD_REQUEST", message: String((err as Error).message) }); }
    const userId = input.userId === "all" ? undefined : input.userId === "self" ? ctx.user.id : input.userId;
    return operationsSummaries.get(`${ctx.user.id}:overview:${start}:${end}:${userId ?? "all"}`, () => getOperationsOverview(start, end, userId));
  }),
});
