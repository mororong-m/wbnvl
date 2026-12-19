import { bindings, defineConfig } from "cf/config";
import * as entrypoint from "./src/index.js" with { type: "cf-worker" };

export default defineConfig({
  worker: {
    name: "wbnvl",
    entrypoint,
    compatibilityDate: "2026-12-19",
    compatibilityFlags: ["nodejs_compat"],
    observability: {
      enabled: true,
      logs: { enabled: true },
      traces: { enabled: true, headSamplingRate: 0.05 },
      issues: { enabled: true },
    },
    env: {
      DB: bindings.d1({
        id: "0bfbe08c-8900-4040-82d5-9296074adf88",
        name: "wbnvl-db",
      }),
      ASSETS: bindings.assets(),
    },
  },
});
