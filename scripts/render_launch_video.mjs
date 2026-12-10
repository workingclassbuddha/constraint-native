import { execFileSync } from "node:child_process";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

const width = 1920;
const height = 1080;
const fps = 12;
const duration = 26;
const frameCount = duration * fps;
const out = "docs/assets/constraint-native-demo.mp4";
const work = join(tmpdir(), "constraint-native-demo-frames");

const colors = {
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
};

rmSync(work, { recursive: true, force: true });
mkdirSync(work, { recursive: true });

const esc = (value) =>
  String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");

const clamp = (value, min = 0, max = 1) => Math.max(min, Math.min(max, value));
const smooth = (value) => {
  const t = clamp(value);
  return t * t * (3 - 2 * t);
};
const fade = (time, start, end) => smooth((time - start) / (end - start));
const fadeOut = (time, start, end) => 1 - fade(time, start, end);
const show = (time, start, end, inDur = 0.5, outDur = 0.45) =>
  clamp(fade(time, start, start + inDur) * fadeOut(time, end - outDur, end));
const lerp = (a, b, t) => a + (b - a) * t;

function text(x, y, value, size, fill = colors.text, opacity = 1, extra = "") {
  if (opacity <= 0.002) return "";
  return `<text x="${x}" y="${y}" fill="${fill}" opacity="${opacity.toFixed(
    3,
  )}" font-family="Monaco, Menlo, monospace" font-size="${size}" ${extra}>${esc(
    value,
  )}</text>`;
}

function rect(x, y, w, h, fill, opacity = 1, rx = 0, stroke = "none") {
  if (opacity <= 0.002) return "";
  return `<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="${rx}" fill="${fill}" opacity="${opacity.toFixed(
    3,
  )}" stroke="${stroke}"/>`;
}

function pill(x, y, label, fill, opacity = 1) {
  const w = 30 + label.length * 13;
  return [
    rect(x, y, w, 42, fill, opacity, 21),
    text(x + 20, y + 28, label, 18, colors.bg, opacity),
  ].join("");
}

function terminalLine(time, index, at, value, fill = colors.text) {
  const opacity = show(time, at, 16.2, 0.35, 0.45);
  const y = 330 + index * 56 + lerp(18, 0, fade(time, at, at + 0.5));
  return text(185, y, value, index === 0 ? 34 : 26, fill, opacity);
}

function sceneTitle(time) {
  const opacity = show(time, 0, 4.1);
  const y = lerp(575, 515, fade(time, 0, 1));
  return `
    ${text(180, y - 86, "Constraint Native", 92, colors.text, opacity, 'font-weight="700"')}
    ${text(184, y, "The open local firewall for AI coding agents", 42, colors.blue, opacity)}
    ${text(188, y + 66, "Launch an agent. Contain it. Govern every tool call. Export proof.", 28, colors.muted, opacity)}
    ${pill(184, y + 118, "Agent Firewall", colors.green, opacity)}
    ${pill(418, y + 118, "MCP Gateway", colors.blue, opacity)}
    ${pill(632, y + 118, "Proof Recorder", colors.amber, opacity)}
  `;
}

function sceneArchitecture(time) {
  const opacity = show(time, 3.6, 9.5);
  const baseY = 218;
  const layers = [
    ["Agent Firewall", "capsule workspace + managed agent home + governed TTY", colors.green],
    ["MCP Security Gateway", "proxied tools + taint scanning + budget enforcement", colors.blue],
    ["Proof Recorder", "signed path events + blast radius + offline bundle", colors.amber],
    ["Safety Kernel", "policy DSL + signing + recovery gates", colors.red],
  ];

  return `
    ${text(160, 152, "Four layers, one local boundary", 56, colors.text, opacity, 'font-weight="700"')}
    ${layers
      .map(([name, desc, color], index) => {
        const rowOpacity = opacity * show(time, 4.2 + index * 0.42, 9.1, 0.35, 0.35);
        const x = lerp(118, 160, fade(time, 4.2 + index * 0.42, 5.1 + index * 0.42));
        const y = baseY + index * 142;
        return `
          ${rect(x, y, 1180, 106, colors.panel2, rowOpacity, 12, color)}
          ${rect(x + 20, y + 20, 14, 66, color, rowOpacity, 7)}
          ${text(x + 60, y + 44, name, 34, colors.text, rowOpacity, 'font-weight="700"')}
          ${text(x + 60, y + 80, desc, 23, colors.muted, rowOpacity)}
        `;
      })
      .join("")}
  `;
}

function sceneTerminal(time) {
  const opacity = show(time, 8.8, 16.2);
  return `
    ${rect(140, 132, 1260, 722, colors.panel, opacity, 18)}
    ${rect(140, 132, 1260, 58, colors.panel2, opacity, 18)}
    <circle cx="178" cy="162" r="10" fill="${colors.red}" opacity="${opacity.toFixed(3)}"/>
    <circle cx="210" cy="162" r="10" fill="${colors.amber}" opacity="${opacity.toFixed(3)}"/>
    <circle cx="242" cy="162" r="10" fill="${colors.green}" opacity="${opacity.toFixed(3)}"/>
    ${text(624, 169, "you@mac - constraint-native", 22, colors.muted, opacity)}
    ${terminalLine(time, 0, 9.5, "$ constraint-native launch hermes", colors.blue)}
    ${terminalLine(time, 1, 10.6, "created .cna/agent-sessions/01J.../workspace")}
    ${terminalLine(time, 2, 11.7, "managed HERMES_HOME generated for this session")}
    ${terminalLine(time, 3, 12.8, "MCP traffic routed through Constraint Native")}
    ${terminalLine(time, 4, 13.9, "network request denied by default-deny policy", colors.amber)}
    ${terminalLine(time, 5, 15.0, "proof path signed: ed25519 chain verified", colors.green)}
  `;
}

function sceneProof(time) {
  const opacity = show(time, 15.4, 22.4);
  const cards = [
    ["Allowed", "workspace/read", colors.green],
    ["Blocked", "network/request", colors.amber],
    ["Quarantined", "prompt injection", colors.red],
    ["Verified", "offline proof bundle", colors.blue],
  ];

  return `
    ${text(150, 160, "The trust handshake is evidence", 56, colors.text, opacity, 'font-weight="700"')}
    ${text(154, 214, "Every decision is local, labeled, signed, and replayable.", 28, colors.muted, opacity)}
    ${cards
      .map(([label, detail, color], index) => {
        const row = Math.floor(index / 2);
        const col = index % 2;
        const at = 16.1 + index * 0.45;
        const cardOpacity = opacity * show(time, at, 21.8, 0.35, 0.4);
        const x = 150 + col * 640;
        const y = 310 + row * 205;
        return `
          ${rect(x, y, 560, 146, colors.panel2, cardOpacity, 14, color)}
          ${rect(x + 24, y + 26, 72, 72, color, cardOpacity, 16)}
          ${text(x + 122, y + 64, label, 36, colors.text, cardOpacity, 'font-weight="700"')}
          ${text(x + 122, y + 102, detail, 24, colors.muted, cardOpacity)}
        `;
      })
      .join("")}
    ${text(150, 794, "report.md + path.json + summary.json + policy-bundle.json + verification-key.json", 24, colors.faint, opacity)}
  `;
}

function sceneEnd(time) {
  const opacity = show(time, 21.8, 26, 0.7, 0.2);
  return `
    ${text(180, 410, "Constraint Native", 88, colors.text, opacity, 'font-weight="700"')}
    ${text(184, 500, "The open local firewall for AI coding agents.", 44, colors.blue, opacity)}
    ${text(188, 575, "Local-first. Deny-by-default. Proof you can verify.", 32, colors.muted, opacity)}
    ${text(188, 662, "constraint-native launch hermes", 34, colors.green, opacity)}
  `;
}

function frameSvg(index) {
  const time = index / fps;
  const pulse = 0.18 + 0.08 * Math.sin(time * 0.9);
  const gridOpacity = 0.16;
  const scanX = (time * 70) % width;

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}">
    <rect width="${width}" height="${height}" fill="${colors.bg}"/>
    <defs>
      <pattern id="grid" width="80" height="80" patternUnits="userSpaceOnUse">
        <path d="M 80 0 L 0 0 0 80" fill="none" stroke="${colors.line}" stroke-width="1"/>
      </pattern>
      <radialGradient id="glowA" cx="24%" cy="20%" r="70%">
        <stop offset="0%" stop-color="${colors.amber}" stop-opacity="${pulse}"/>
        <stop offset="70%" stop-color="${colors.bg}" stop-opacity="0"/>
      </radialGradient>
      <radialGradient id="glowB" cx="84%" cy="78%" r="70%">
        <stop offset="0%" stop-color="${colors.blue}" stop-opacity="${pulse * 0.8}"/>
        <stop offset="70%" stop-color="${colors.bg}" stop-opacity="0"/>
      </radialGradient>
    </defs>
    <rect width="${width}" height="${height}" fill="url(#glowA)"/>
    <rect width="${width}" height="${height}" fill="url(#glowB)"/>
    <rect width="${width}" height="${height}" fill="url(#grid)" opacity="${gridOpacity}"/>
    <rect x="${scanX.toFixed(1)}" y="0" width="2" height="${height}" fill="${colors.blue}" opacity="0.10"/>
    ${sceneTitle(time)}
    ${sceneArchitecture(time)}
    ${sceneTerminal(time)}
    ${sceneProof(time)}
    ${sceneEnd(time)}
  </svg>`;
}

for (let frame = 0; frame < frameCount; frame += 1) {
  const base = `frame-${String(frame).padStart(4, "0")}`;
  const svgPath = join(work, `${base}.svg`);
  const pngPath = join(work, `${base}.png`);
  writeFileSync(svgPath, frameSvg(frame), "utf8");
  execFileSync("sips", ["-s", "format", "png", svgPath, "--out", pngPath], {
    stdio: "ignore",
  });
}

execFileSync(
  "ffmpeg",
  [
    "-y",
    "-framerate",
    String(fps),
    "-i",
    join(work, "frame-%04d.png"),
    "-vf",
    "fps=30,format=yuv420p",
    "-c:v",
    "libx264",
    "-crf",
    "18",
    "-movflags",
    "+faststart",
    out,
  ],
  { stdio: "inherit" },
);

console.log(`Wrote ${out}`);
