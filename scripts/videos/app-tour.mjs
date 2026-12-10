// "A tour of the macOS app": real screenshots of the app (scripts/videos/data/app-tour/), captured from a demo copy
// whose state, keys and workspace live under /tmp, composed with slow pans and captions.
// Shots are listed in scripts/videos/data/app-tour/shots.json: [{ "file", "title", "caption", "focus": [x, y] }],
// where focus is the point (0..1 of the image) the camera drifts towards.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { C, H, ROOT, W, background, chrome, clamp, endCard, fade, lerp, onlyIfMain, readJson, rect, render, show, smooth, text } from "./lib.mjs";

const DIR = "scripts/videos/data/app-tour";
const shots = readJson(`${DIR}/shots.json`).map((s) => ({
  ...s,
  data: readFileSync(join(ROOT, DIR, s.file)).toString("base64"),
  mime: s.file.endsWith(".jpg") ? "image/jpeg" : "image/png",
}));
const INTRO = 3.2;
const EACH = 6.0;
const XF = 0.7;
const END = INTRO + shots.length * EACH;

function shot(t, s, i) {
  const start = INTRO + i * EACH;
  const o = show(t, start - XF / 2, start + EACH + XF / 2, XF, XF);
  if (o <= 0.002) return "";
  const k = smooth(clamp((t - start) / EACH));
  // Window image fitted into a 1600x900 stage, drifting from 100% to 110% towards the focus point.
  const stageW = 1600;
  const stageH = 860;
  const ar = s.w / s.h;
  let w = stageW;
  let h = w / ar;
  if (h > stageH) {
    h = stageH;
    w = h * ar;
  }
  const z = lerp(1.0, 1.1, k);
  const [fx, fy] = s.focus ?? [0.5, 0.5];
  const zw = w * z;
  const zh = h * z;
  const cx = (W - w) / 2;
  const cy = 150;
  const x = cx - (zw - w) * fx;
  const y = cy - (zh - h) * fy;
  return (
    `<g opacity="${o.toFixed(3)}">` +
    `<defs><clipPath id="clip${i}"><rect x="${cx}" y="${cy}" width="${w}" height="${h}" rx="14"/></clipPath></defs>` +
    rect(cx - 2, cy - 2, w + 4, h + 4, C.line, { rx: 16 }) +
    `<image clip-path="url(#clip${i})" x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${zw.toFixed(1)}" height="${zh.toFixed(1)}" href="data:${s.mime};base64,${s.data}" xlink:href="data:${s.mime};base64,${s.data}"/>` +
    "</g>" +
    text(W / 2, cy + h + 70, s.title, { size: 40, weight: 600, anchor: "middle", opacity: o }) +
    text(W / 2, cy + h + 118, s.caption, { size: 28, fill: C.muted, anchor: "middle", opacity: o })
  );
}

export function frame(t) {
  const intro = show(t, 0, INTRO, 0.4, 0.5);
  let s = background(t) + chrome("macOS app", fade(t, INTRO - 0.4, INTRO + 0.2));
  s += text(W / 2, 490, "A tour of the macOS app", { size: 84, weight: 600, anchor: "middle", opacity: intro });
  s += text(W / 2, 570, "Real screens from a demo session. The app runs the same runtime as the CLI.", { size: 34, fill: C.muted, anchor: "middle", opacity: intro });
  shots.forEach((sh, i) => (s += shot(t, sh, i)));
  s += endCard(t, END, { title: "Constraint Native for macOS", sub: "Build from source today; a signed app download comes later." });
  return s;
}

export const video = { name: "app-tour", duration: END + 4.5, fps: 15, frame };
onlyIfMain(import.meta.url, () => render(video));
