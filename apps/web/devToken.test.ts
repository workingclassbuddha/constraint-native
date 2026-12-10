import { describe, expect, it } from "vitest";
import { defaultStateDir, resolveDevApiToken } from "./devToken";

describe("defaultStateDir", () => {
  it("matches the runtime's per-user state dir on each platform", () => {
    expect(defaultStateDir({}, "darwin", "/Users/a")).toBe("/Users/a/Library/Application Support/ConstraintNative");
    expect(defaultStateDir({ XDG_STATE_HOME: "/x" }, "linux", "/home/a")).toBe("/x/constraint-native");
    expect(defaultStateDir({}, "linux", "/home/a")).toBe("/home/a/.local/state/constraint-native");
    expect(defaultStateDir({ CNA_STATE_DIR: "/custom" }, "darwin", "/Users/a")).toBe("/custom");
  });
});

describe("resolveDevApiToken", () => {
  const files: Record<string, string> = { "/custom/api-token": "file-token\n" };
  const readFile = (path: string) => {
    if (!(path in files)) throw new Error("ENOENT");
    return files[path];
  };

  it("reads the runtime's token file for the dev server", () => {
    expect(resolveDevApiToken({ command: "serve", env: { CNA_STATE_DIR: "/custom" }, platform: "linux", home: "/h", readFile })).toBe("file-token");
  });

  it("never injects a token into a production build", () => {
    expect(resolveDevApiToken({ command: "build", env: { CNA_STATE_DIR: "/custom" }, platform: "linux", home: "/h", readFile })).toBeUndefined();
  });

  it("prefers an explicit VITE_CNA_LOCAL_API_TOKEN", () => {
    expect(
      resolveDevApiToken({ command: "serve", env: { CNA_STATE_DIR: "/custom", VITE_CNA_LOCAL_API_TOKEN: "explicit" }, platform: "linux", home: "/h", readFile }),
    ).toBe("explicit");
  });

  it("returns undefined when the runtime has not created a token yet", () => {
    expect(resolveDevApiToken({ command: "serve", env: { CNA_STATE_DIR: "/missing" }, platform: "linux", home: "/h", readFile })).toBeUndefined();
  });
});
