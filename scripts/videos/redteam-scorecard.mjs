// "Red-team scorecard": the real 34-attack scorecard from `npm run runtime:redteam` on macOS, replayed.
import { C, H, W, background, caption, chrome, clamp, endCard, fade, onlyIfMain, readJson, rect, render, show, smooth, terminal, text } from "./lib.mjs";

const data = readJson("scripts/videos/data/redteam-scorecard.json");
const rows = data.rows;
const ROW0 = 5.0;
const STEP = 0.42;
const lastRow = ROW0 + rows.length * STEP;

const colour = (v) => (v === "blocked" ? C.green : v === "blocked-unrecorded" ? C.blue : v === "gap" ? C.amber : C.red);
const fit = (s, n) => (s.length > n - 2 ? s.slice(0, n - 3) + "…" : s).padEnd(n);
const counts = {
  recorded: rows.filter((r) => r.observed === "blocked").length,
  unrecorded: rows.filter((r) => r.observed === "blocked-unrecorded").length,
  gaps: rows.filter((r) => r.observed === "gap"),
};

const lines = [
  { at: 3.3, type: "cmd", text: "npm run runtime:redteam", dur: 1.0 },
  { at: 4.5, text: `Red-team scorecard (${data.mode})`, color: C.text, bold: true },
  { at: 4.7, parts: [[fit("ID", 8), C.faint], [fit("Attack", 66), C.faint], [fit("Observed", 20), C.faint], [fit("Expected", 20), C.faint], ["Result", C.faint]] },
  ...rows.map((r, i) => ({
    at: ROW0 + i * STEP,
    parts: [[fit(r.id, 8), C.muted], [fit(r.attack, 66), C.text], [fit(r.observed, 20), colour(r.observed)], [fit(r.expected, 20), C.muted], [r.result, r.result === "ok" ? C.green : C.red]],
  })),
  { at: lastRow + 0.4, text: data.summary.replace(/\s{2,}/g, "   "), color: C.text },
  { at: lastRow + 0.9, text: data.verdict, color: C.green, bold: true },
];

function tile(t, start, x, value, label, sub, fill) {
  const o = fade(t, start, start + 0.6);
  if (o <= 0.002) return "";
  const n = Math.round(value * smooth(clamp((t - start) / 1.0)));
  return (
    rect(x, 300, 520, 380, C.panel, { rx: 22, stroke: fill, opacity: o }) +
    text(x + 44, 450, String(n), { size: 150, weight: 600, fill, opacity: o }) +
    text(x + 44, 530, label, { size: 36, weight: 600, opacity: o }) +
    text(x + 44, 580, sub, { size: 26, fill: C.muted, opacity: o })
  );
}

export function frame(t) {
  const intro = show(t, 0, 3.2, 0.4, 0.5);
  const termOut = 1 - fade(t, lastRow + 3.0, lastRow + 3.6);
  const T2 = lastRow + 3.4;
  let s = background(t) + chrome("red-team scorecard", fade(t, 2.8, 3.4));
  s += text(W / 2, 480, "34 attacks. Every one checked.", { size: 80, weight: 600, anchor: "middle", opacity: intro });
  s += text(W / 2, 560, "The red-team suite a compromised agent would run, on macOS with the agent sandbox.", { size: 34, fill: C.muted, anchor: "middle", opacity: intro });
  s += terminal(t, { x: 90, y: 130, w: 1740, h: 830, title: "npm run runtime:redteam — real output", lines, size: 22, opacity: fade(t, 2.9, 3.3) * termOut });
  // Results tiles
  s += tile(t, T2, 130, counts.recorded, "blocked and recorded", "stopped, and signed into the proof", C.green);
  s += tile(t, T2 + 0.3, 700, counts.unrecorded, "blocked, not recorded", "the OS sandbox stopped it, unseen", C.blue);
  s += tile(t, T2 + 0.6, 1270, counts.gaps.length, "known gaps", "the attack works today, and we say so", C.amber);
  const g = show(t, T2 + 1.6, T2 + 11.5);
  counts.gaps.forEach((r, i) => {
    s += text(W / 2, 760 + i * 46, `${r.id}  ${r.attack}`, { size: 28, fill: C.amber, anchor: "middle", opacity: g });
  });
  s += text(W / 2, 230, "Every attack matched its expected verdict, gaps included.", { size: 44, weight: 600, anchor: "middle", opacity: show(t, T2 + 0.4, T2 + 11.5) });
  s += caption(t, T2 + 6.0, T2 + 11.5, "Details and workarounds: docs/known-limitations.md", { y: H - 70, size: 30, fill: C.muted });
  s += endCard(t, T2 + 11.5, { title: "Measured, not promised", sub: "Run it yourself: npm run runtime:redteam" });
  return s;
}

export const video = { name: "redteam-scorecard", duration: lastRow + 3.4 + 15, frame };
onlyIfMain(import.meta.url, () => render(video));
