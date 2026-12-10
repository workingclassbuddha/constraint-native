// Render every release video into docs/assets/videos/ and the README cover (macOS: needs sips and ffmpeg).
// `npm run video:render`, or name some: `npm run video:render -- cover explainer`.
import { existsSync } from "node:fs";
import { join } from "node:path";
import { ROOT, render } from "./lib.mjs";

const names = ["cover", "explainer", "redteam-scorecard", "proof-tamper", "app-tour"];
const only = process.argv.slice(2);
for (const name of names) {
  if (only.length && !only.includes(name)) continue;
  if (name === "app-tour" && !existsSync(join(ROOT, "scripts/videos/data/app-tour/shots.json"))) {
    console.log("skip app-tour: no screenshots in scripts/videos/data/app-tour/");
    continue;
  }
  if (name === "cover") {
    const { renderCover } = await import("./cover.mjs");
    await renderCover();
    continue;
  }
  const { video } = await import(`./${name}.mjs`);
  const out = await render(video);
  if (name === "explainer") {
    const { addSoundtrack } = await import("./add_soundtrack.mjs");
    addSoundtrack(out);
    const { renderPoster } = await import("./poster.mjs");
    renderPoster();
  }
}
