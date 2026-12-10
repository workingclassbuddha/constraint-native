import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";
import { resolveDevApiToken } from "./devToken";

export default defineConfig(({ command }) => {
  // Dev server only: inject the runtime's local API token so the console can authenticate.
  // Production builds never contain a token.
  const token = resolveDevApiToken({
    command,
    env: process.env,
    platform: process.platform,
    home: homedir(),
    readFile: (path) => readFileSync(path, "utf-8"),
  });
  return {
    plugins: [react()],
    define: token ? { "import.meta.env.VITE_CNA_LOCAL_API_TOKEN": JSON.stringify(token) } : {},
    test: {
      environment: "node",
      globals: true,
    },
  };
});
