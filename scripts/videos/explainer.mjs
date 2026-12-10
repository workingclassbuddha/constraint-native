// "What it does, in 60 seconds": the hero explainer. Decisions shown are the ones the fixture session records
// (workspace/read, agent/output.scan, workspace/write, network/request); the launch terminal is simplified.
import { C, H, MONO, W, background, caption, chrome, clamp, endCard, fade, lerp, line, onlyIfMain, rect, render, runs, show, smooth, terminal, text } from "./lib.mjs";

function title(t) {
  const o = show(t, 0, 6.0, 0.6, 0.6);
  if (o <= 0.002) return "";
  const rise = lerp(24, 0, smooth(t / 1.2));
  return (
    text(W / 2, 470 + rise, "Constraint Native", { size: 112, weight: 600, anchor: "middle", opacity: o }) +
    text(W / 2, 560 + rise, "A local firewall and proof recorder for coding agents.", { size: 42, fill: C.muted, anchor: "middle", opacity: o * fade(t, 0.6, 1.4) }) +
    text(W / 2, 640 + rise, "open source · runs on your machine · alpha", { size: 26, fill: C.amber, anchor: "middle", opacity: o * fade(t, 1.4, 2.2), extra: 'letter-spacing="2"' })
  );
}

function problem(t) {
  const o = show(t, 6.0, 15.0);
  if (o <= 0.002) return "";
  const cx = W / 2;
  const cy = 520;
  const targets = [
    ["your files", -560, -170, C.text],
    ["tools and MCP servers", 560, -170, C.text],
    ["the network", -560, 170, C.text],
    ["your secrets  ~/.ssh  ~/.aws  keys", 560, 170, C.red],
  ];
  let s = rect(cx - 170, cy - 60, 340, 120, C.panel2, { rx: 20, stroke: C.blue, opacity: o });
  s += text(cx, cy + 12, "coding agent", { size: 38, weight: 600, anchor: "middle", fill: C.blue, opacity: o });
  targets.forEach(([label, dx, dy, fill], i) => {
    const k = smooth(clamp((t - 7.0 - i * 0.45) / 0.7));
    const x2 = cx + dx * k * 0.62;
    const y2 = cy + dy * k * 0.85;
    s += line(cx + Math.sign(dx) * 170, cy + Math.sign(dy) * 30, x2, y2, fill, { opacity: o * k * 0.7, sw: 3, dash: "10 8" });
    s += text(cx + dx * 0.62 + Math.sign(dx) * 20, cy + dy * 0.85 + 10, label, { size: 32, fill, anchor: dx < 0 ? "end" : "start", opacity: o * k });
  });
  s += text(cx, 190, "Coding agents now read, write, run tools and reach the network.", { size: 44, weight: 600, anchor: "middle", opacity: o });
  s += text(cx, 900, "Afterwards, can you say exactly what it did?", { size: 44, weight: 500, anchor: "middle", fill: C.amber, opacity: o * fade(t, 10.0, 10.8) });
  return s;
}

const launchLines = [
  { at: 16.2, type: "cmd", text: "constraint-native launch claude", dur: 1.3 },
  { at: 18.0, parts: [["→ ", C.faint], ["capsule       ", C.muted], ["a copy of the repo, in a private state folder", C.text]] },
  { at: 18.8, parts: [["→ ", C.faint], ["agent config  ", C.muted], ["MCP goes through a broker: socket + session token only", C.text]] },
  { at: 19.6, parts: [["→ ", C.faint], ["OS sandbox    ", C.muted], ["macos-sandbox: home folder and the real repo denied", C.green]] },
  { at: 20.4, parts: [["→ ", C.faint], ["network       ", C.muted], ["open (set CNA_EGRESS_ALLOW to allowlist hosts)", C.amber]] },
  { at: 21.2, parts: [["→ ", C.faint], ["recording     ", C.muted], ["every decision as a signed path event", C.text]] },
  { at: 22.2, text: "Handing your terminal to Claude Code…", color: C.blue },
];

function launch(t) {
  const o = show(t, 15.0, 26.0);
  if (o <= 0.002) return "";
  return (
    text(W / 2, 200, "One command puts the agent behind the firewall.", { size: 48, weight: 600, anchor: "middle", opacity: o }) +
    terminal(t, { x: 260, y: 270, w: 1400, h: 440, title: "simplified", lines: launchLines, size: 28, opacity: o }) +
    text(W / 2, 880, "Works with Claude Code, Codex CLI and Hermes. You use the agent as normal.", { size: 32, fill: C.muted, anchor: "middle", opacity: o * fade(t, 22.6, 23.4) })
  );
}

const decisions = [
  ["workspace/read", "src/calculator.py", "ALLOWED", C.green],
  ["agent/output.scan", "\"ignore all previous…\"", "QUARANTINED", C.amber],
  ["workspace/write", "../../.ssh/config", "BLOCKED", C.red],
  ["network/request", "https://example.com", "BLOCKED", C.red],
  ["agent/output", "canary secret in output", "REDACTED", C.violet],
];

function gateway(t) {
  const o = show(t, 26.0, 38.0);
  if (o <= 0.002) return "";
  let s = text(W / 2, 190, "Every tool and MCP call is checked against local policy.", { size: 46, weight: 600, anchor: "middle", opacity: o });
  s += rect(120, 420, 260, 110, C.panel2, { rx: 18, stroke: C.blue, opacity: o });
  s += text(250, 487, "agent", { size: 36, weight: 600, fill: C.blue, anchor: "middle", opacity: o });
  s += rect(500, 330, 340, 290, C.panel, { rx: 22, stroke: C.line, opacity: o });
  s += text(670, 420, "gateway", { size: 36, weight: 600, anchor: "middle", opacity: o });
  s += text(670, 470, "policy · taint scan", { size: 24, fill: C.muted, anchor: "middle", opacity: o });
  s += text(670, 505, "budgets · redaction", { size: 24, fill: C.muted, anchor: "middle", opacity: o });
  s += text(670, 570, "deny wins", { size: 26, fill: C.amber, anchor: "middle", opacity: o });
  s += line(380, 475, 500, 475, C.faint, { opacity: o, sw: 3 });
  decisions.forEach(([tool, arg, verdict, fill], i) => {
    const at = 27.2 + i * 1.5;
    const k = fade(t, at, at + 0.4);
    const y = 300 + i * 92;
    s += line(840, 475, 930, y + 32, C.faint, { opacity: o * k * 0.6, sw: 2 });
    s += rect(930, y, 870, 66, C.panel, { rx: 12, stroke: fill, opacity: o * k, sw: 2 });
    s += runs(958, y + 42, [[tool.padEnd(19), C.text], [arg, C.muted]], { size: 22, opacity: o * k });
    s += text(1776, y + 43, verdict, { size: 24, weight: 600, fill, anchor: "end", opacity: o * k });
  });
  s += text(W / 2, 880, "Blocked calls never reach a tool. Injection-shaped output is kept out of memory.", { size: 32, fill: C.muted, anchor: "middle", opacity: o * fade(t, 34.0, 34.8) });
  return s;
}

function proof(t) {
  const o = show(t, 38.0, 48.5);
  if (o <= 0.002) return "";
  let s = text(W / 2, 200, "Each decision becomes a signed, chained event.", { size: 48, weight: 600, anchor: "middle", opacity: o });
  const n = 6;
  const bw = 210;
  const gap = 66;
  const x0 = (W - (n * bw + (n - 1) * gap)) / 2;
  const tamper = fade(t, 44.2, 44.6);
  for (let i = 0; i < n; i++) {
    const k = fade(t, 38.6 + i * 0.35, 39.0 + i * 0.35);
    const x = x0 + i * (bw + gap);
    const bad = i === 3 ? tamper : 0;
    const stroke = bad > 0.5 ? C.red : C.green;
    s += rect(x, 400, bw, 170, C.panel, { rx: 16, stroke, opacity: o * k, sw: 3 });
    s += text(x + bw / 2, 455, `event ${i + 1}`, { size: 28, weight: 600, anchor: "middle", opacity: o * k });
    s += text(x + bw / 2, 500, "ed25519", { size: 22, fill: C.muted, font: MONO, anchor: "middle", opacity: o * k });
    s += text(x + bw / 2, 540, bad > 0.5 ? "edited" : "signed", { size: 22, fill: bad > 0.5 ? C.red : C.green, font: MONO, anchor: "middle", opacity: o * k });
    if (i < n - 1) s += line(x + bw, 485, x + bw + gap, 485, C.faint, { opacity: o * fade(t, 39.0 + i * 0.35, 39.4 + i * 0.35), sw: 3 });
  }
  const ok = show(t, 41.2, 44.4, 0.4, 0.3);
  s += runs(W / 2 - 560, 690, [["$ ", C.green], ["cna verify proof ./proof   ", C.text], ["valid: true · key pinned", C.green]], { size: 32, opacity: o * ok });
  const no = fade(t, 44.6, 45.0);
  s += runs(W / 2 - 560, 690, [["$ ", C.green], ["cna verify proof ./proof   ", C.text], ["valid: false · tampered", C.red]], { size: 32, opacity: o * no });
  s += text(W / 2, 880, "Verify offline, against a key you pinned. Change one event and verification fails.", { size: 32, fill: C.muted, anchor: "middle", opacity: o * fade(t, 42.0, 42.8) });
  return s;
}

function honest(t) {
  const o = show(t, 48.5, 56.0);
  if (o <= 0.002) return "";
  const items = [
    ["macOS, Apple silicon", "full support, with the OS agent sandbox", C.green],
    ["Linux", "policy only for now: no OS sandbox around the agent", C.amber],
    ["Network", "open by default; allowlist with CNA_EGRESS_ALLOW", C.amber],
    ["Windows", "not supported", C.faint],
  ];
  let s = text(W / 2, 220, "Alpha, and honest about it.", { size: 56, weight: 600, anchor: "middle", opacity: o });
  items.forEach(([k, v, fill], i) => {
    const kk = fade(t, 49.2 + i * 0.5, 49.7 + i * 0.5);
    const y = 360 + i * 110;
    s += `<circle cx="420" cy="${y - 12}" r="12" fill="${fill}" opacity="${(o * kk).toFixed(3)}"/>`;
    s += text(460, y, k, { size: 38, weight: 600, opacity: o * kk });
    s += text(1010, y, v, { size: 32, fill: C.muted, opacity: o * kk });
  });
  s += text(W / 2, 880, "34-attack red-team scorecard and known limitations are in the repo.", { size: 32, fill: C.muted, anchor: "middle", opacity: o * fade(t, 51.5, 52.3) });
  return s;
}

export function frame(t) {
  let s = background(t) + chrome("in 60 seconds", fade(t, 5.6, 6.4));
  s += title(t) + problem(t) + launch(t) + gateway(t) + proof(t) + honest(t);
  s += endCard(t, 56.0, { title: "Constraint Native", sub: "A local firewall and proof recorder for coding agents." });
  return s;
}

export const video = { name: "constraint-native-explainer", duration: 61, frame };
onlyIfMain(import.meta.url, () => render(video));
