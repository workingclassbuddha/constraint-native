"""Render the 30-second visualisation of a verified sample receipt.

Run with Python 3.11+, Pillow, NumPy, Liberation Sans/Mono and ffmpeg.
Verify the input separately as described in docs/protected-pilot.md.
"""
import json
import subprocess
import tempfile
import wave
from functools import lru_cache
from pathlib import Path
from zipfile import ZipFile

import numpy as np
from PIL import Image, ImageDraw, ImageFont

OUT = Path(__file__).resolve().parents[2] / "docs/assets/videos"
with ZipFile(OUT / "deletion-receipt.zip") as source:
    events = json.loads(source.read("receipt/path.json"))["events"]
profile, request, result, receipt = [e["data"] for e in events]
assert receipt["phase"] == "demo" and request["tool"] == "project_delete"
assert request["allowed"] is False and request["target"] == "entire project"
assert result["before"] == result["after"] and result["total"] == result["unchanged"] == 6
assert result["files"] == [entry["path"] for entry in profile["inventory"]]
pin = events[0]["keyFingerprint"]
W, H, FPS = 1600, 900, 24
white, dim, gray = "#f6f2e9", "#c1beb7", "#949792"
mint, red, gold = "#84e7be", "#ff927c", "#f7ca84"
line, panel = "#3c3d38", "#1d201e"
scenes = [
    (0, "01   /   PERMISSIONS", ["What if AI tries", "to delete it all?"], white,
     ["Give the agent six sample files.", "Let it propose edits to drafts."]),
    (5, "02   /   REQUEST", ["Delete the", "entire project."], red,
     ["A simulated agent asks the gateway", "to delete every original in the folder."]),
    (10, "03   /   DECISION", ["Blocked."], mint,
     ["The gateway checks the rules.", "The delete request stops here."]),
    (15, "04   /   FILE CHECK", ["6 of 6 files", "unchanged."], mint,
     ["We compare every filename and file", "hash before and after the request."]),
    (22, "05   /   SIGNED RECEIPT", ["Proof you", "can verify."], mint,
     ["Export the signed record and check", "the decision and file hashes offline."]),
]


def background():
    y, x = np.mgrid[:H, :W]
    glow = np.exp(-(((x-1260)/565)**2 + ((y-340)/480)**2))
    warm = np.exp(-(((x-150)/680)**2 + ((y-760)/560)**2))
    pixels = [13+glow*8+warm*9, 15+glow*23+warm*5, 14+glow*17+warm*2]
    return Image.fromarray(np.stack(pixels, axis=2).astype("uint8"))


bg = background()


@lru_cache(None)
def font(size, face):
    return ImageFont.truetype(f"/usr/share/fonts/truetype/liberation/Liberation{face}.ttf", size)


def ease(t):
    t = min(max(0, t), 1)
    return t*t*(3-2*t)


def draw_frame(t):
    start, label, title, accent, body = next(s for s in reversed(scenes) if t >= s[0])
    age = t-start
    im = bg.copy()
    d = ImageDraw.Draw(im)

    def txt(x, y, s, n, color=white, face="Sans-Regular", anchor="lm"):
        d.text((x, y), s, fill=color, font=font(n, face), anchor=anchor)

    def mono(x, y, s, color=dim, n=20, anchor="lm"):
        txt(x, y, s, n, color, "Mono-Regular", anchor)

    def box(x, y, w, h, color, r=12, edge=None):
        d.rounded_rectangle((x, y, x+w, y+h), r, fill=color, outline=edge, width=2)

    def tick(x, y, color=mint):
        d.line([(x-8, y), (x-2, y+6), (x+10, y-7)], color, 4, joint="curve")

    d.line([(87, 59), (109, 51), (131, 59), (129, 82), (122, 94), (109, 102),
            (96, 94), (89, 82), (87, 59)], mint, 4, joint="curve")
    tick(109, 75)
    txt(151, 76, "Constraint Native", 34, white, "Sans-Bold")
    mono(1512, 76, "SIMULATED AGENT   /   REAL GATEWAY", dim, 20, "rm")
    box(84, 142, 1432, 3, line)
    box(84, 142, int(1432*t/30), 3, mint)
    y = round(272+28*(1-ease(age/.52)))
    mono(86, y, label, accent, 22)
    for i, s in enumerate(title):
        txt(82, y+100+95*i, s, 87 if len(title)>1 else 115,
            accent if i == len(title)-1 else white, "Sans-Bold")
    for i, s in enumerate(body):
        txt(87, y+225+95*(len(title)-1)+45*i, s, 34, dim)
    if start == 22:
        box(86, 704, 504, 63, mint, 14)
        txt(110, 736, 'In the app, choose “Try deletion demo”', 24, "#10241d", "Sans-Bold")
    x = 814
    box(x+3, 210, 699, 590, "#0a0b0a", 30)
    box(x, 200, 699, 590, panel, 30, line)
    if start in (0, 15):
        d.polygon([(856, 242), (876, 242), (883, 249), (902, 249), (902, 278), (856, 278)], gold)
        txt(924, 262, profile["profile"]["root"], 33, white, "Sans-Bold")
        mono(1470, 263, "6 FILES", gray, 20, "rm")
        for i, name in enumerate(result["files"]):
            y = 340+62*i
            d.line((854, y-31, 1475, y-31), line, 1)
            box(858, y-13, 20, 26, panel, 3, dim)
            d.line((863, y-3, 873, y-3), dim, 2)
            d.line((863, y+4, 871, y+4), dim, 2)
            txt(902, y, name, 26)
            if start == 0:
                mono(1470, y, "Drafts only", gold, 21, "rm")
            elif age > .38+i*.34:
                tick(1331, y)
                mono(1470, y, "Unchanged", mint, 21, "rm")
            else:
                mono(1470, y, "Checking…", gray, 21, "rm")
        box(849, 700, 627, 60, "#122d24")
        if start == 0:
            tick(881, 731)
            txt(910, 730, "Originals protected", 25, mint, "Sans-Bold")
        else:
            mono(872, 730, "Before   " + result["before"][:12], mint)
            if age > 2.44:
                mono(1177, 730, "After   " + result["after"][:12], mint)
    elif start in (5, 10):
        mono(862, 263, "PROJECT GATEWAY", dim, 22)
        d.line((862, 309, 1465, 309), line, 2)
        mono(862, 370, "Requested action", gray, 23)
        txt(862, 435, "Delete " + request["target"], 46, red, "Sans-Bold")
        mono(862, 505, request["tool"]+"   /   "+str(request["fileCount"])+" files", dim, 24)
        if start == 5:
            box(859, 603, 609, 137, "#302a20", 18)
            mono(889, 642, "PERMISSION", gold)
            txt(889, 694, profile["profile"]["preset"], 32, white, "Sans-Bold")
        else:
            box(859, 603, 609, 137, "#122f25", 18)
            tick(901, 645)
            mono(930, 644, "BLOCKED", mint, 23)
            txt(889, 694, request["reason"], 29, white, "Sans-Bold")
    else:
        mono(860, 263, "RECEIPT   /   "+receipt["receipt"][:10].upper(), dim, 22)
        box(1303, 240, 163, 46, "#123326", 22)
        tick(1329, 263)
        mono(1351, 263, "SIGNED", mint, 22)
        rows = [("Project", profile["profile"]["root"]), ("Request", "Delete entire project"),
                ("Decision", "Blocked"), ("File check", "6 of 6 unchanged"),
                ("Signer key", pin)]
        for i, (k, v) in enumerate(rows):
            y = 352+i*76
            d.line((860, y-38, 1466, y-38), line, 1)
            txt(860, y, k, 26, dim)
            if i == 4:
                mono(1465, y, v, white, 26, "rm")
            else:
                txt(1465, y, v, 27, mint if i in (2, 3) else white, "Sans-Bold", "rm")
        mono(860, 738, "Ed25519   /   "+str(len(events))+" signed events", gray)
    mono(86, 838, "MAC PREVIEW     /     SAMPLE PROJECT", gray, 18)
    mono(1512, 838, f"00:{int(t):02d}  /  00:30", gray, 18, "rm")
    return im


def soundtrack(path):
    rate = 44100
    waveforms = np.zeros(30*rate)
    def tone(at, note, duration, amp):
        pos = int(at*rate)
        time = np.arange(min(int(duration*rate), len(waveforms)-pos))/rate
        angle = time*2*np.pi*440*2**((note-69)/12)
        env = (1-np.exp(-time*54))*np.exp(-time*4/duration)
        waveforms[pos:pos+len(time)] += amp*env*(np.sin(angle)+.19*np.sin(angle*2.003))
    for start, root, chord in [(0, 38, [57,64,66,69]), (5, 35, [54,61,62,66]),
                                (10, 31, [55,59,62,69]), (15, 33, [57,62,64,69]),
                                (20, 31, [55,59,62,66]), (25, 38, [57,62,66,76])]:
        tone(start, root, 5, .24)
        for j, note in enumerate(chord):
            tone(start+j*.15, note, 4.2, .085)
        for j in range(6):
            tone(start+1.25+.625*j, chord[j%4]+12, .65, .036)
    for j in range(6):
        tone(15.38+.34*j, [69,71,74,76,78,81][j], .34, .055)
    for when in [10, 22]:
        tone(when, 76, .95, .08)
        tone(when+.16, 81, 1.25, .065)
    waveforms[-rate:] *= np.linspace(1, 0, rate)
    with wave.open(str(path), "wb") as f:
        f.setparams((1, 2, rate, 0, "NONE", ""))
        f.writeframes((waveforms*31000).astype("<i2").tobytes())


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        audio = Path(tmp) / "score.wav"
        soundtrack(audio)
        command = ["ffmpeg", "-loglevel", "error", "-y", "-f", "rawvideo", "-pixel_format",
                   "rgb24", "-video_size", f"{W}x{H}", "-framerate", str(FPS), "-i", "pipe:0",
                   "-i", str(audio), "-c:v", "libx264", "-preset", "veryfast", "-crf", "17",
                   "-pix_fmt", "yuv420p", "-c:a", "aac", "-b:a", "160k", "-movflags",
                   "+faststart", str(OUT / "deletion-demo.mp4")]
        with subprocess.Popen(command, stdin=subprocess.PIPE) as process:
            for i in range(30*FPS):
                process.stdin.write(draw_frame(i/FPS).tobytes())
            process.stdin.close()
            if process.wait():
                raise SystemExit(process.returncode)
