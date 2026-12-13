import fs from "node:fs";
import path from "node:path";
import { build } from "esbuild";

const appVersion = (
  process.env.JUSTFORWARD_APP_VERSION
  || process.env.JUSTFORWARD_VERSION
  || "dev"
).trim().replace(/^v/i, "") || "dev";

const agentVersion = (
  process.env.JUSTFORWARD_AGENT_VERSION
  || appVersion
).trim().replace(/^v/i, "") || appVersion;

const distDir = path.resolve("dist");
if (fs.existsSync(distDir)) {
  for (const entry of fs.readdirSync(distDir, { withFileTypes: true })) {
    if (!entry.isFile()) continue;
    if (
      entry.name.endsWith(".js")
      || entry.name.endsWith(".js.map")
    ) {
      fs.rmSync(path.join(distDir, entry.name), { force: true });
    }
  }
}

const optionalExternals = ["pg-native", "pg-cloudflare", "cloudflare:sockets"];
const canonicalInstallAgentScript = fs
  .readFileSync(path.resolve(import.meta.dirname, "scripts/install-agent.sh"), "utf8")
  .replace(/\r\n/g, "\n");

// ESM code-split bundle (zero node_modules required at runtime)
await build({
  entryPoints: {
    index: "server/index.ts",
    "migrate-legacy": "server/legacyMigrationCli.ts",
    "reset-admin-password": "server/resetAdminPasswordCli.ts",
  },
  define: {
    __JUSTFORWARD_APP_VERSION__: JSON.stringify(appVersion),
    __JUSTFORWARD_AGENT_VERSION__: JSON.stringify(agentVersion),
    __JUSTFORWARD_INSTALL_AGENT_SH__: JSON.stringify(canonicalInstallAgentScript),
  },
  bundle: true,
  splitting: true,
  platform: "node",
  target: "node22",
  format: "esm",
  minify: true,
  sourcemap: process.env.JUSTFORWARD_SOURCEMAP === "1",
  outdir: "dist",
  external: optionalExternals,
  alias: {
    "@shared": "./shared",
  },
  banner: {
    // Required for ESM compatibility with bundled CJS dependencies (__dirname, __filename, require)
    js: [
      "import { createRequire as __jfCreateRequire } from 'node:module';",
      "import { fileURLToPath as __jfFileURLToPath } from 'node:url';",
      "import { dirname as __jfDirname } from 'node:path';",
      "const require = __jfCreateRequire(import.meta.url);",
      "const __filename = __jfFileURLToPath(import.meta.url);",
      "const __dirname = __jfDirname(__filename);",
    ].join("\n"),
  },
});

console.log("Server build complete: dist/index.js, dist/migrate-legacy.js, dist/reset-admin-password.js");
