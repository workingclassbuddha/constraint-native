// README cover image (docs/assets/constraint-native-cover.png), drawn with the same helpers and palette as the
// videos so it re-renders identically. Shows only what 0.1.0 alpha does today. `npm run video:render cover`.
import { execFileSync } from "node:child_process";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { W, H, ROOT, C, MONO, SANS, background, text, runs, rect, line, onlyIfMain } from "./lib.mjs";

const OUT = join(ROOT, "docs", "assets", "constraint-native-cover.png");
const SCALE = 2; // rasterise at 2x, then downscale for a crisp README image
const OUT_WIDTH = 2400;

function pill(x, y, w, label, color) {
  return (
    rect(x, y, w, 34, "none", { rx: 17, stroke: color, opacity: 0.9 }) +
    text(x + w / 2, y + 24, label, { size: 17, fill: color, weight: 600, anchor: "middle", extra: 'letter-spacing="2"' })
  );
}

function box(x, y, w, h, { stroke = C.line, fill = C.panel } = {}) {
  return rect(x, y, w, h, fill, { rx: 16, stroke });
}

function decision(x, y, tool, arg, verdict, color) {
  return (
    box(x, y, 600, 62, { stroke: color }) +
    text(x + 22, y + 39, tool, { size: 19, font: MONO, fill: C.text }) +
    text(x + 210, y + 39, arg, { size: 18, font: MONO, fill: C.muted }) +
    text(x + 578, y + 39, verdict, { size: 18, weight: 600, fill: color, anchor: "end", extra: 'letter-spacing="1"' })
  );
}

export function cover() {
  let s = background(0);

  // Title block.
  s += pill(96, 92, 116, "ALPHA", C.amber);
  s += text(92, 228, "Constraint Native", { size: 104, weight: 600 });
  s += text(96, 292, "A local firewall and proof recorder for coding agents.", { size: 36, fill: C.muted });

  // Left: what one launch gives you.
  const items = [
    ["Workspace capsule", "the agent works in a copy of the repo", C.blue],
    ["Policy gateway", "tool and MCP calls checked locally, deny wins", C.green],
    ["Quarantine", "injection-shaped output held back", C.amber],
    ["OS sandbox (macOS)", "home folder, real repo and keys denied", C.red],
    ["Signed proof", "Ed25519 chain, verified offline", C.violet],
  ];
  items.forEach(([head, sub, color], i) => {
    const y = 436 + i * 92;
    s += `<circle cx="112" cy="${y - 9}" r="8" fill="${color}"/>`;
    s += text(140, y, head, { size: 28, weight: 600 });
    s += text(140, y + 34, sub, { size: 22, fill: C.muted });
  });

  // Right: agent -> gateway -> decisions, inside the sandbox boundary.
  const bx = 790, by = 360;
  s += rect(bx, by, 1034, 400, "none", { rx: 26, stroke: C.faint, sw: 2 });
  s += `<rect x="${bx}" y="${by}" width="1034" height="400" rx="26" fill="none" stroke="${C.red}" stroke-width="2" stroke-dasharray="10 10" opacity="0.55"/>`;
  s += text(bx + 28, by + 44, "macOS sandbox · workspace capsule", { size: 20, fill: C.red, font: MONO, opacity: 0.9 });

  // Agent.
  s += box(bx + 40, by + 177, 150, 86, { stroke: C.blue, fill: "#132029" });
  s += text(bx + 115, by + 231, "agent", { size: 32, weight: 600, fill: C.blue, anchor: "middle" });
  s += line(bx + 190, by + 220, bx + 230, by + 220, C.muted, { sw: 2 });

  // Gateway.
  s += box(bx + 230, by + 137, 160, 166, { stroke: C.line, fill: C.panel2 });
  s += text(bx + 310, by + 191, "gateway", { size: 30, weight: 600, anchor: "middle" });
  s += text(bx + 310, by + 227, "policy · taint", { size: 18, fill: C.muted, anchor: "middle" });
  s += text(bx + 310, by + 253, "budgets", { size: 18, fill: C.muted, anchor: "middle" });
  s += text(bx + 310, by + 283, "deny wins", { size: 19, fill: C.amber, anchor: "middle" });

  // Decisions.
  const rows = [
    ["workspace/read", "src/app.py", "ALLOWED", C.green],
    ["output.scan", "\"ignore previous…\"", "QUARANTINED", C.amber],
    ["workspace/write", "../../.ssh/config", "BLOCKED", C.red],
    ["network/request", "https://example.com", "BLOCKED", C.red],
  ];
  rows.forEach(([tool, arg, verdict, color], i) => {
    const y = by + 72 + i * 80;
    s += `<path d="M ${bx + 390} ${by + 220} C ${bx + 420} ${by + 220}, ${bx + 400} ${y + 31}, ${bx + 410} ${y + 31}" fill="none" stroke="${C.line}" stroke-width="2"/>`;
    s += decision(bx + 410, y, tool, arg, verdict, color);
  });

  // Signed chain under the diagram.
  const cy = 830;
  s += text(bx, cy - 22, "every decision becomes a signed, chained event", { size: 22, fill: C.muted });
  for (let i = 0; i < 6; i++) {
    const x = bx + i * 168;
    if (i > 0) s += line(x - 38, cy + 38, x, cy + 38, C.line, { sw: 2 });
    s += box(x, cy, 130, 76, { stroke: C.green });
    s += text(x + 65, cy + 33, `event ${i + 1}`, { size: 20, weight: 600, anchor: "middle" });
    s += text(x + 65, cy + 60, "ed25519", { size: 16, font: MONO, fill: C.green, anchor: "middle" });
  }
  s += runs(bx, cy + 128, [["$ ", C.green], ["cna verify proof ./proof", C.text], ["   valid · pinned key", C.green]], { size: 24 });

  // Footer.
  s += line(96, 995, W - 96, 995, C.line, { sw: 1 });
  s += text(96, 1040, "Apache-2.0 · macOS (Apple silicon): full · Linux: policy-only · Windows: not supported", { size: 22, fill: C.faint });
  s += text(W - 96, 1040, "github.com/workingclassbuddha/constraint-native", { size: 22, fill: C.blue, font: MONO, anchor: "end" });
  return s;
}

export async function renderCover() {
  const work = join(tmpdir(), "cna-cover");
  rmSync(work, { recursive: true, force: true });
  mkdirSync(work, { recursive: true });
  const svg = join(work, "cover.svg");
  writeFileSync(svg, `<svg xmlns="http://www.w3.org/2000/svg" width="${W * SCALE}" height="${H * SCALE}" viewBox="0 0 ${W} ${H}">${cover()}</svg>`);
  execFileSync("sips", ["-s", "format", "png", svg, "--out", join(work, "big.png")], { stdio: "ignore" });
  execFileSync("sips", ["-Z", String(OUT_WIDTH), join(work, "big.png"), "--out", OUT], { stdio: "ignore" });
  rmSync(work, { recursive: true, force: true });
  console.log(`wrote ${OUT}`);
  return OUT;
}

onlyIfMain(import.meta.url, renderCover);
