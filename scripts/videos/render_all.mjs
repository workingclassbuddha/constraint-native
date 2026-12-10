// Render every release video into docs/assets/videos/ (macOS: needs sips and ffmpeg). `npm run video:render`.
import { existsSync } from "node:fs";
import { join } from "node:path";
import { ROOT, render } from "./lib.mjs";

const names = ["explainer", "redteam-scorecard", "proof-tamper", "app-tour"];
const only = process.argv.slice(2);
for (const name of names) {
  if (only.length && !only.includes(name)) continue;
  if (name === "app-tour" && !existsSync(join(ROOT, "scripts/videos/data/app-tour/shots.json"))) {
    console.log("skip app-tour: no screenshots in scripts/videos/data/app-tour/");
    continue;
  }
  const { video } = await import(`./${name}.mjs`);
  await render(video);
}
