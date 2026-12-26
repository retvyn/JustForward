import type { Plugin } from "vite";
import { brotliCompressSync, gzipSync, constants } from "node:zlib";
import { clientRoutes } from "../shared/clientRoutes.ts";

/** Preload shell & active route without evaluating before locale init; emit .gz/.br for static assets. */
export function clientDeliveryPlugin(): Plugin {
  return {
    name: "justforward-client-delivery", apply: "build", enforce: "post",
    generateBundle: {
      order: "post",
      handler(_options, bundle) {
        const findChunk = (suffix: string) => Object.values(bundle).find((it) =>
          it.type === "chunk" && [it.facadeModuleId, ...Object.keys(it.modules)].some((id) => id?.replace(/\\/g, "/").endsWith(suffix)));
        const collectDeps = (entryFile: string, cssOut?: Set<string>) => {
          const js = new Set<string>();
          const visit = (name: string) => {
            if (js.has(name)) return;
            js.add(name);
            const ch = bundle[name];
            if (ch?.type !== "chunk") return;
            if (cssOut) for (const css of (ch as typeof ch & { viteMetadata?: { importedCss?: Set<string> } }).viteMetadata?.importedCss || []) cssOut.add(css);
            ch.imports.forEach(visit);
          };
          visit(entryFile); return js;
        };

        const app = findChunk("/client/src/App.tsx"), html = bundle["index.html"];
        if (app?.type === "chunk" && html?.type === "asset") {
          const src = String(html.source);
          const links = [...collectDeps(app.fileName)].filter((n) => !src.includes(`href="/${n}"`) && !src.includes(`src="/${n}"`))
            .map((n) => `<link rel="modulepreload" crossorigin href="/${n}">`).join("\n    ");
          const files: Record<string, { js: string[]; css: string[] }> = {};
          for (const page of new Set(clientRoutes.map((r) => r.page))) {
            const entry = findChunk(`/client/src/pages/${page}.tsx`);
            if (entry?.type !== "chunk") continue;
            const css = new Set<string>(); files[page] = { js: [...collectDeps(entry.fileName, css)], css: [...css] };
          }
          const data = JSON.stringify({ routes: Object.fromEntries(clientRoutes.map((r) => [r.path, r.page])), files }).replace(/</g, "\\u003c");
          const preload = `<script data-justforward-route-preload>(()=>{const d=${data};const raw=location.pathname;const p=raw.length>1?raw.replace(/\\/+$/,"")||"/":raw;const f=d.files[d.routes[p]];if(!f)return;for(const [kind,files] of Object.entries(f))for(const file of files){const href="/"+file;if(document.querySelector('link[href="'+href+'"],script[src="'+href+'"]'))continue;const l=document.createElement("link");l.rel=kind==="js"?"modulepreload":"preload";if(kind==="css")l.as="style";l.crossOrigin="";l.href=href;document.head.appendChild(l)}})();</script>`;
          html.source = src.replace("</head>", `${links}\n    ${preload}\n  </head>`);
        }

        for (const it of Object.values(bundle)) {
          if (!/\.(js|css)$/.test(it.fileName)) continue;
          const data = Buffer.from(it.type === "chunk" ? it.code : it.source);
          if (data.length < 1024) continue;
          this.emitFile({ type: "asset", fileName: `${it.fileName}.gz`, source: gzipSync(data, { level: 9 }) });
          this.emitFile({ type: "asset", fileName: `${it.fileName}.br`, source: brotliCompressSync(data, { params: { [constants.BROTLI_PARAM_QUALITY]: 6 } }) });
        }
      },
    },
  };
}
