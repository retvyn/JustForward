import fs from "node:fs";
import { ENV } from "./env";

export function portManagementMode(): string {
  return String(ENV.portManagement || process.env.JUSTFORWARD_PORT_MANAGEMENT || "").trim().toLowerCase();
}

export function isDockerRuntime(): boolean {
  if (portManagementMode() === "docker") return true;
  if (fs.existsSync("/.dockerenv")) return true;
  try {
    const cgroup = fs.readFileSync("/proc/1/cgroup", "utf8");
    return /docker|containerd|kubepods|libpod/i.test(cgroup);
  } catch {
    return false;
  }
}
