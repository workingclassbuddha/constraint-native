// Clickable README poster for the explainer: a frame of the rendered video with a play button.
// GitHub doesn't play repo videos inline, so the README links this image to the video. Run after the explainer
// renders (render_all.mjs does); needs sips and ffmpeg.
import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { W, H, C, OUT_DIR, text, rect, onlyIfMain } from "./lib.mjs";

const VIDEO = join(OUT_DIR, "constraint-native-explainer.mp4");
const OUT = join(OUT_DIR, "explainer-poster.png");
const AT = "3.0"; // title card, fully faded in

export function renderPoster() {
  const work = join(tmpdir(), "cna-poster");
  rmSync(work, { recursive: true, force: true });
  mkdirSync(work, { recursive: true });
  const still = join(work, "still.png");
  execFileSync("ffmpeg", ["-y", "-loglevel", "error", "-ss", AT, "-i", VIDEO, "-frames:v", "1", still]);
  const data = readFileSync(still).toString("base64");
  const cx = W / 2;
  const cy = 800;
  const svg =
    `<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}">` +
    `<image href="data:image/png;base64,${data}" xlink:href="data:image/png;base64,${data}" x="0" y="0" width="${W}" height="${H}"/>` +
    `<circle cx="${cx}" cy="${cy}" r="62" fill="${C.bg}" opacity="0.85" stroke="${C.amber}" stroke-width="4"/>` +
    `<path d="M ${cx - 20} ${cy - 32} L ${cx + 34} ${cy} L ${cx - 20} ${cy + 32} Z" fill="${C.amber}"/>` +
    rect(cx - 210, cy + 92, 420, 52, C.bg, { rx: 26, opacity: 0.85 }) +
    text(cx, cy + 128, "Watch: what it does, in 60 seconds", { size: 26, fill: C.text, anchor: "middle", weight: 500 }) +
    `</svg>`;
  const svgPath = join(work, "poster.svg");
  writeFileSync(svgPath, svg);
  execFileSync("sips", ["-s", "format", "png", svgPath, "--out", join(work, "poster.png")], { stdio: "ignore" });
  execFileSync("sips", ["-Z", "1280", join(work, "poster.png"), "--out", OUT], { stdio: "ignore" });
  rmSync(work, { recursive: true, force: true });
  console.log(`wrote ${OUT}`);
  return OUT;
}

onlyIfMain(import.meta.url, async () => renderPoster());
