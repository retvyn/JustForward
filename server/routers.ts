import { systemRouter } from "./_core/systemRouter";
import { router } from "./_core/trpc";
import { authRouter } from "./routers/auth";
import { dashboardRouter } from "./routers/dashboard";
import { operationsRouter } from "./routers/operations";
import { forwardGroupsRouter } from "./routers/forwardGroups";
import { hostsRouter } from "./routers/hosts";
import { lookingGlassRouter } from "./routers/lookingGlass";
import { linkSpeedRouter } from "./routers/linkSpeed";
import { rulesRouter } from "./routers/rules";
import { tunnelsRouter } from "./routers/tunnels";
import { usersRouter } from "./routers/users";

export const appRouter = router({
  system: systemRouter,
  auth: authRouter,
  dashboard: dashboardRouter,
  operations: operationsRouter,
  users: usersRouter,
  hosts: hostsRouter,
  lookingGlass: lookingGlassRouter,
  linkSpeed: linkSpeedRouter,
  rules: rulesRouter,
  forwardGroups: forwardGroupsRouter,
  tunnels: tunnelsRouter,
});

export type AppRouter = typeof appRouter;
