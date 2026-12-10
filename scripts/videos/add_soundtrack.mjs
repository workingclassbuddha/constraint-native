// Mux the synthesised soundtrack (soundtrack.py, needs python3 with numpy) into the explainer video.
// Called by render_all.mjs after the explainer renders; `node scripts/videos/add_soundtrack.mjs` re-muxes the
// existing video without re-rendering the frames.
import { execFileSync } from "node:child_process";
import { renameSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { OUT_DIR, onlyIfMain } from "./lib.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));

export function addSoundtrack(video = join(OUT_DIR, "constraint-native-explainer.mp4")) {
  const wav = join(tmpdir(), "cna-explainer-soundtrack.wav");
  const tmp = video.replace(/\.mp4$/, ".with-audio.mp4");
  execFileSync("python3", [join(HERE, "soundtrack.py"), wav], { stdio: "inherit" });
  execFileSync("ffmpeg", [
    "-y", "-loglevel", "error", "-i", video, "-i", wav, "-map", "0:v:0", "-map", "1:a:0",
    "-c:v", "copy", "-c:a", "aac", "-b:a", "160k", "-shortest", "-map_metadata", "-1", "-movflags", "+faststart", tmp,
  ]);
  renameSync(tmp, video);
  rmSync(wav, { force: true });
  console.log(`added soundtrack to ${video}`);
}

onlyIfMain(import.meta.url, async () => addSoundtrack());
