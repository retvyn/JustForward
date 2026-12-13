import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import path from "path";
import { clientDeliveryPlugin } from "./scripts/client-delivery-plugin.ts";

const appVersion = (
  process.env.JUSTFORWARD_APP_VERSION
  || process.env.JUSTFORWARD_VERSION
  || "dev"
).trim().replace(/^v/i, "") || "dev";

const agentVersion = (
  process.env.JUSTFORWARD_AGENT_VERSION
  || appVersion
).trim().replace(/^v/i, "") || appVersion;

export default defineConfig({
  define: {
    __JUSTFORWARD_APP_VERSION__: JSON.stringify(appVersion),
    __JUSTFORWARD_AGENT_VERSION__: JSON.stringify(agentVersion),
  },
  plugins: [react(), tailwindcss(), clientDeliveryPlugin()],
  resolve: {
    alias: {
      "@": path.resolve(import.meta.dirname, "./client/src"),
      "@shared": path.resolve(import.meta.dirname, "./shared"),
    },
  },
  publicDir: "client/public",
  build: {
    manifest: true,
    outDir: "client/dist",
    emptyOutDir: true,
  },
  server: {
    proxy: {
      "/api": "http://localhost:54321",
    },
  },
});
