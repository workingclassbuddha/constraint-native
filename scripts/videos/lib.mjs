// Shared helpers for the release videos: each video is a pure function of time that returns an SVG frame.
// Frames are rasterised with macOS `sips` and encoded with ffmpeg, so a video re-renders identically and never
// captures anything from the machine it runs on. macOS only (sips); needs ffmpeg on PATH.
import { spawn, execFileSync } from "node:child_process";
import { mkdirSync, rmSync, writeFileSync, readFileSync } from "node:fs";
import { cpus, tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

export const W = 1920;
export const H = 1080;
export const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
export const OUT_DIR = join(ROOT, "docs", "assets", "videos");

export const C = {
  bg: "#0e0c09",
  panel: "#17130f",
  panel2: "#211b15",
  line: "#3b3329",
  text: "#e8e2d4",
  muted: "#9c9283",
  faint: "#6d6254",
  blue: "#8fd3ff",
  green: "#95d67a",
  amber: "#f2b36d",
  red: "#e06c5e",
  violet: "#c4a7ff",
};

export const MONO = "Menlo, Monaco, monospace";
export const SANS = "Helvetica Neue, Helvetica, Arial, sans-serif";

export const esc = (v) =>
  String(v).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
export const clamp = (v, a = 0, b = 1) => Math.max(a, Math.min(b, v));
export const smooth = (v) => {
  const t = clamp(v);
  return t * t * (3 - 2 * t);
};
export const fade = (t, a, b) => smooth((t - a) / (b - a));
/** Visible between start and end with fade in/out. */
export const show = (t, start, end, fin = 0.5, fout = 0.45) =>
  clamp(fade(t, start, start + fin) * (1 - fade(t, end - fout, end)));
export const lerp = (a, b, k) => a + (b - a) * k;
export const readJson = (rel) => JSON.parse(readFileSync(join(ROOT, rel), "utf8"));

export function text(x, y, value, { size = 32, fill = C.text, opacity = 1, font = SANS, weight = 400, anchor = "start", extra = "" } = {}) {
  if (opacity <= 0.002) return "";
  // macOS CoreSVG maps sans 700 to a condensed black face; 600 is the real bold.
  if (font === SANS && weight > 600) weight = 600;
  return `<text x="${x}" y="${y}" fill="${fill}" opacity="${opacity.toFixed(3)}" font-family="${font}" font-size="${size}" font-weight="${weight}" text-anchor="${anchor}" ${extra}>${esc(value)}</text>`;
}

/** Text made of coloured runs: [[string, colour], ...]. Menlo has a fixed 0.6em advance, so each run is its own
 * <text> placed by character count (CoreSVG ignores per-<tspan> fill and collapses spaces). */
export const MONO_ADVANCE = 0.6;
export function runs(x, y, parts, { size = 26, opacity = 1, weight = 400 } = {}) {
  if (opacity <= 0.002) return "";
  let col = 0;
  let out = "";
  for (const [s, fill] of parts) {
    const lead = s.length - s.trimStart().length;
    const body = s.trim();
    if (body) out += text(x + (col + lead) * size * MONO_ADVANCE, y, body, { size, fill, opacity, font: MONO, weight });
    col += s.length;
  }
  return out;
}

export function rect(x, y, w, h, fill, { opacity = 1, rx = 0, stroke = "none", sw = 2 } = {}) {
  if (opacity <= 0.002) return "";
  return `<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="${rx}" fill="${fill}" stroke="${stroke}" stroke-width="${sw}" opacity="${opacity.toFixed(3)}"/>`;
}

export function line(x1, y1, x2, y2, stroke, { opacity = 1, sw = 2, dash = "" } = {}) {
  if (opacity <= 0.002) return "";
  return `<line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" stroke="${stroke}" stroke-width="${sw}" opacity="${opacity.toFixed(3)}" ${dash ? `stroke-dasharray="${dash}"` : ""}/>`;
}

export function background(t) {
  return `
  <defs>
    <radialGradient id="g1" cx="18%" cy="12%" r="70%"><stop offset="0" stop-color="#2a2016" stop-opacity="0.9"/><stop offset="1" stop-color="${C.bg}" stop-opacity="0"/></radialGradient>
    <radialGradient id="g2" cx="88%" cy="92%" r="60%"><stop offset="0" stop-color="#14202a" stop-opacity="0.8"/><stop offset="1" stop-color="${C.bg}" stop-opacity="0"/></radialGradient>
    <pattern id="grid" width="48" height="48" patternUnits="userSpaceOnUse"><path d="M48 0H0V48" fill="none" stroke="${C.line}" stroke-width="1"/></pattern>
  </defs>
  <rect width="${W}" height="${H}" fill="${C.bg}"/>
  <rect width="${W}" height="${H}" fill="url(#g1)"/>
  <rect width="${W}" height="${H}" fill="url(#g2)"/>
  <rect width="${W}" height="${H}" fill="url(#grid)" opacity="${(0.10 + 0.03 * Math.sin(t * 0.6)).toFixed(3)}"/>`;
}

/** Small persistent label in the top-left corner and an "alpha" tag. */
export function chrome(label, opacity = 1) {
  return (
    text(72, 82, "CONSTRAINT NATIVE", { size: 22, fill: C.muted, weight: 700, opacity, extra: 'letter-spacing="4"' }) +
    text(72 + 330, 82, label, { size: 22, fill: C.faint, opacity }) +
    rect(W - 72 - 112, 56, 112, 36, "none", { rx: 18, stroke: C.amber, opacity: opacity * 0.9 }) +
    text(W - 72 - 56, 81, "ALPHA", { size: 18, fill: C.amber, weight: 700, anchor: "middle", opacity, extra: 'letter-spacing="3"' })
  );
}

/**
 * A terminal window. `lines` are { at, text | parts, color, type } in seconds; type "cmd" types out over `dur`.
 * Shows at most `rows` lines, scrolling up as new ones arrive.
 */
export function terminal(t, { x, y, w, h, title = "zsh", lines, rows, size = 24, opacity = 1 }) {
  if (opacity <= 0.002) return "";
  const lh = Math.round(size * 1.55);
  const maxRows = rows ?? Math.floor((h - 90) / lh);
  const visible = lines.filter((l) => t >= l.at);
  const start = Math.max(0, visible.length - maxRows);
  let out = `<g opacity="${opacity.toFixed(3)}">`;
  out += rect(x, y, w, h, C.panel, { rx: 18, stroke: C.line });
  out += rect(x, y, w, 52, C.panel2, { rx: 18 }) + rect(x, y + 34, w, 18, C.panel2);
  out += [C.red, C.amber, C.green].map((c, i) => `<circle cx="${x + 32 + i * 28}" cy="${y + 26}" r="8" fill="${c}" opacity="0.85"/>`).join("");
  out += text(x + w / 2, y + 34, title, { size: 20, fill: C.muted, font: MONO, anchor: "middle" });
  visible.slice(start).forEach((l, i) => {
    const ly = y + 52 + 34 + i * lh + size * 0.3;
    const age = t - l.at;
    const op = clamp(age / 0.18);
    if (l.type === "cmd") {
      const dur = l.dur ?? 1.2;
      const n = Math.floor(clamp(age / dur) * l.text.length);
      const typed = l.text.slice(0, n);
      const cursor = age < dur + 0.6 && Math.floor(t * 2.2) % 2 === 0 ? "▋" : "";
      out += runs(x + 32, ly, [["$ ", C.green], [typed, C.text], [cursor, C.muted]], { size });
    } else if (l.parts) {
      out += runs(x + 32, ly, l.parts, { size, opacity: op });
    } else {
      out += runs(x + 32, ly, [[l.text, l.color ?? C.text]], { size, opacity: op, weight: l.bold ? 700 : 400 });
    }
  });
  return out + "</g>";
}

/** Big centred caption under a scene. */
export function caption(t, start, end, value, { y = H - 110, size = 38, fill = C.text } = {}) {
  return text(W / 2, y, value, { size, fill, anchor: "middle", opacity: show(t, start, end), weight: 500 });
}

export function endCard(t, start, { title, sub, url = "github.com/workingclassbuddha/constraint-native" }) {
  const o = fade(t, start, start + 0.8);
  if (o <= 0.002) return "";
  return (
    rect(0, 0, W, H, C.bg, { opacity: o * 0.97 }) +
    text(W / 2, 470, title, { size: 76, weight: 700, anchor: "middle", opacity: o }) +
    text(W / 2, 545, sub, { size: 34, fill: C.muted, anchor: "middle", opacity: o }) +
    text(W / 2, 650, url, { size: 30, fill: C.blue, font: MONO, anchor: "middle", opacity: o }) +
    text(W / 2, 712, "Apache-2.0 · alpha · macOS (Apple silicon) · Linux policy-only", { size: 24, fill: C.faint, anchor: "middle", opacity: o })
  );
}

function runPool(jobs, limit) {
  return new Promise((resolve, reject) => {
    let i = 0;
    let active = 0;
    let done = 0;
    const next = () => {
      if (done === jobs.length) return resolve();
      while (active < limit && i < jobs.length) {
        const [cmd, args] = jobs[i++];
        active++;
        const p = spawn(cmd, args, { stdio: "ignore" });
        p.on("exit", (code) => {
          active--;
          done++;
          if (code !== 0) return reject(new Error(`${cmd} ${args.join(" ")} exited ${code}`));
          next();
        });
      }
    };
    next();
  });
}

/** Render `frame(t)` (returns inner SVG) for `duration` seconds into docs/assets/videos/<name>.mp4. */
export async function render({ name, duration, fps = 15, frame }) {
  const work = join(tmpdir(), `cna-video-${name}`);
  rmSync(work, { recursive: true, force: true });
  mkdirSync(work, { recursive: true });
  mkdirSync(OUT_DIR, { recursive: true });
  const count = Math.round(duration * fps);
  const jobs = [];
  for (let f = 0; f < count; f++) {
    const t = f / fps;
    const base = join(work, `f-${String(f).padStart(5, "0")}`);
    writeFileSync(`${base}.svg`, `<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}">${frame(t)}</svg>`);
    jobs.push(["sips", ["-s", "format", "png", `${base}.svg`, "--out", `${base}.png`]]);
  }
  await runPool(jobs, Math.max(2, cpus().length - 1));
  const out = join(OUT_DIR, `${name}.mp4`);
  execFileSync("ffmpeg", [
    "-y", "-loglevel", "error", "-framerate", String(fps), "-i", join(work, "f-%05d.png"),
    "-vf", "fps=30,format=yuv420p", "-c:v", "libx264", "-preset", "slow", "-crf", "22", "-tune", "animation",
    "-map_metadata", "-1", "-movflags", "+faststart", out,
  ]);
  rmSync(work, { recursive: true, force: true });
  console.log(`wrote ${out}`);
  return out;
}

export const onlyIfMain = (url, fn) => {
  if (process.argv[1] && fileURLToPath(url) === process.argv[1]) fn().catch((e) => { console.error(e); process.exit(1); });
};
