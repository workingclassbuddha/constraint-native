// Dev-server only: lets `npm run dev` talk to `npm run runtime:dev`, which requires a local API token
// (Phase 1 item 7). The runtime writes the token to <state dir>/api-token with 0600 permissions; this mirrors
// runtime/state_paths.py. Lives outside src/ so it can never be bundled into the browser build.

type Env = Record<string, string | undefined>;

export function defaultStateDir(env: Env, platform: string, home: string): string {
  if (env.CNA_STATE_DIR) return env.CNA_STATE_DIR;
  if (platform === "darwin") return `${home}/Library/Application Support/ConstraintNative`;
  if (env.XDG_STATE_HOME) return `${env.XDG_STATE_HOME}/constraint-native`;
  return `${home}/.local/state/constraint-native`;
}

export interface ResolveDevApiTokenOptions {
  command: "serve" | "build";
  env: Env;
  platform: string;
  home: string;
  readFile: (path: string) => string;
}

export function resolveDevApiToken({ command, env, platform, home, readFile }: ResolveDevApiTokenOptions): string | undefined {
  if (command !== "serve") return undefined;
  if (env.VITE_CNA_LOCAL_API_TOKEN) return env.VITE_CNA_LOCAL_API_TOKEN;
  try {
    const token = readFile(`${defaultStateDir(env, platform, home)}/api-token`).trim();
    return token || undefined;
  } catch {
    return undefined;
  }
}
