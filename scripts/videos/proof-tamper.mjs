// "Tamper with a proof": real `cna verify proof` output (scripts/videos/data/proof-tamper.json), replayed.
import { C, W, background, caption, chrome, endCard, fade, onlyIfMain, readJson, render, show, terminal, text } from "./lib.mjs";

const data = readJson("scripts/videos/data/proof-tamper.json");
const ok = data.verifyOk;
const bad = data.verifyTampered;
const key = data.pathKey;
const ev = data.event;

const field = (name, value, color) => ({ parts: [["  " + name.padEnd(17), C.muted], [String(value), color]] });

const lines = [
  { at: 3.0, type: "cmd", text: "cna demo hermes-firewall --fixture --confirm", dur: 1.3 },
  { at: 4.7, text: `→ session ${key}: governed run recorded as signed path events`, color: C.muted },
  { at: 5.5, type: "cmd", text: `cna report proof ${key} --out ./proof`, dur: 1.4 },
  { at: 7.2, text: "→ ./proof: path.json  report.md  verification-key.json  manifest.json", color: C.muted },
  { at: 8.0, type: "cmd", text: "cna verify proof ./proof", dur: 0.9 },
  { at: 9.3, ...field("valid", ok.valid, C.green) },
  { at: 9.45, ...field("reason", ok.reason, C.text) },
  { at: 9.6, ...field("signature", `${ok.signatureAlgorithm} · key pinned: ${ok.keyPinned} · ${ok.trustedKeyFingerprints[0]}`, C.text) },
  { at: 9.75, ...field("tampered", ok.tampered, C.green) },
  { at: 11.2, text: `# edit event ${ev.sequence} in path.json: the blocked network call now says "allowed"`, color: C.amber },
  { at: 12.0, parts: [["-  ", C.red], [`"status": "${ev.before.status}",  "url": "${ev.before.url}"`, C.red]] },
  { at: 12.3, parts: [["+  ", C.green], [`"status": "${ev.after.status}",  "url": "${ev.after.url}"`, C.green]] },
  { at: 13.6, type: "cmd", text: "cna verify proof ./tampered", dur: 1.0 },
  { at: 15.0, ...field("valid", bad.valid, C.red) },
  { at: 15.15, ...field("reason", bad.reason, C.red) },
  { at: 15.3, ...field("publicVerifiable", bad.publicVerifiable, C.red) },
  { at: 15.45, ...field("tampered", bad.tampered, C.red) },
];

export function frame(t) {
  const intro = show(t, 0, 3.0, 0.4, 0.5);
  let s = background(t) + chrome("proof tamper", fade(t, 2.6, 3.2));
  s += text(W / 2, 500, "Tamper with a proof", { size: 84, weight: 700, anchor: "middle", opacity: intro });
  s += text(W / 2, 575, "Change one signed event. Watch verification fail.", { size: 36, fill: C.muted, anchor: "middle", opacity: intro });
  s += terminal(t, { x: 120, y: 140, w: 1680, h: 790, title: "cna — real output, paths shortened", lines, size: 25, opacity: fade(t, 2.7, 3.1) });
  s += caption(t, 17.0, 20.6, "Each event is signed with Ed25519 and chained to the one before it.");
  s += caption(t, 20.6, 24.0, "Verification trusts only pinned keys, never a key that ships inside the bundle.");
  s += endCard(t, 24.0, { title: "Proofs you can check", sub: "Signed, chained, verifiable offline." });
  return s;
}

export const video = { name: "proof-tamper", duration: 27, frame };
onlyIfMain(import.meta.url, () => render(video));
