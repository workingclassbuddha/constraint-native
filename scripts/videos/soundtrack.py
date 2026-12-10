"""Original soundtrack for the explainer video, synthesised from scratch (no samples, no third-party music).

Chords change with each scene of scripts/videos/explainer.mjs, a soft beat carries the middle, and small cues land
on what's on screen (typing, verdicts, the signed chain, the tamper). Deterministic: same input, same WAV.

Usage: python3 scripts/videos/soundtrack.py out.wav     (needs numpy)
"""
from __future__ import annotations

import sys
import wave

import numpy as np

SR = 48_000
DUR = 61.0
N = int(SR * DUR)
RNG = np.random.default_rng(7)

L = np.zeros(N)
R = np.zeros(N)
SEND_L = np.zeros(N)  # reverb send
SEND_R = np.zeros(N)
KICK = np.zeros(N)  # kick bus: not ducked


def hz(midi: float) -> float:
    return 440.0 * 2 ** ((midi - 69) / 12)


def tt(n: int) -> np.ndarray:
    return np.arange(n) / SR


def place(sig: np.ndarray, start: float, gain: float = 1.0, pan: float = 0.0, verb: float = 0.0) -> None:
    """Add a mono signal at `start` seconds with equal-power pan (-1 left .. 1 right) and a reverb send."""
    i = int(start * SR)
    if i >= N:
        return
    sig = sig[: N - i] * gain
    a = (pan + 1) * np.pi / 4
    gl, gr = np.cos(a), np.sin(a)
    L[i : i + len(sig)] += sig * gl
    R[i : i + len(sig)] += sig * gr
    if verb:
        SEND_L[i : i + len(sig)] += sig * gl * verb
        SEND_R[i : i + len(sig)] += sig * gr * verb


def adsr(n: int, a: float, r: float) -> np.ndarray:
    env = np.ones(n)
    na, nr = min(n, int(a * SR)), min(n, int(r * SR))
    if na:
        env[:na] = np.linspace(0, 1, na) ** 1.5
    if nr:
        env[n - nr :] *= np.linspace(1, 0, nr) ** 1.5
    return env


def warm(freq: float, n: int, harmonics: int = 6, detune_cents: float = 5.0) -> np.ndarray:
    """Two slightly detuned voices of a soft additive tone (1/n^1.4 harmonics)."""
    t = tt(n)
    out = np.zeros(n)
    for cents in (-detune_cents, detune_cents):
        f = freq * 2 ** (cents / 1200)
        phase = RNG.uniform(0, 2 * np.pi)
        for k in range(1, harmonics + 1):
            out += np.sin(2 * np.pi * f * k * t + phase * k) / k**1.4
    return out / 3.0


def pluck(freq: float, dur: float = 0.45, bright: float = 0.35) -> np.ndarray:
    t = tt(int(dur * SR))
    env = np.exp(-t / (dur / 4.5))
    return (np.sin(2 * np.pi * freq * t) + bright * np.sin(4 * np.pi * freq * t) * np.exp(-t / 0.05)) * env


def ping(freq: float, dur: float = 0.5) -> np.ndarray:
    t = tt(int(dur * SR))
    return (np.sin(2 * np.pi * freq * t) + 0.25 * np.sin(2 * np.pi * freq * 2.01 * t)) * np.exp(-t / (dur / 5))


def noise(dur: float) -> np.ndarray:
    return RNG.uniform(-1, 1, int(dur * SR))


def smooth_noise(dur: float, k: int) -> np.ndarray:
    """Crude low-passed noise (moving average of width k samples)."""
    x = noise(dur + k / SR)
    c = np.cumsum(x)
    return (c[k:] - c[:-k])[: int(dur * SR)] / np.sqrt(k)


def kick(gain: float = 1.0) -> np.ndarray:
    t = tt(int(0.42 * SR))
    f = 46 + 90 * np.exp(-t / 0.035)
    phase = 2 * np.pi * np.cumsum(f) / SR
    return np.sin(phase) * np.exp(-t / 0.13) * gain


def hat() -> np.ndarray:
    x = noise(0.06)
    x = x - np.convolve(x, np.ones(6) / 6, mode="same")  # crude high-pass
    return x * np.exp(-tt(len(x)) / 0.012)


def thud() -> np.ndarray:
    t = tt(int(0.5 * SR))
    f = 52 + 70 * np.exp(-t / 0.05)
    body = np.sin(2 * np.pi * np.cumsum(f) / SR) * np.exp(-t / 0.16)
    click = noise(0.5) * np.exp(-t / 0.006) * 0.4
    return body + click


def buzz(dur: float = 0.45) -> np.ndarray:
    t = tt(int(dur * SR))
    out = np.zeros_like(t)
    for f in (110, 116.5):
        for k in (1, 3, 5, 7):
            out += np.sin(2 * np.pi * f * k * t) / k
    return out * adsr(len(t), 0.01, 0.2) * 0.5


def glitch(dur: float = 0.4) -> np.ndarray:
    x = noise(dur)
    step = 40
    x = np.repeat(x[::step], step)[: int(dur * SR)]  # sample-and-hold "bitcrush"
    t = tt(len(x))
    gate = (np.sin(2 * np.pi * 23 * t) > -0.2).astype(float)
    sweep = np.sin(2 * np.pi * np.cumsum(900 * np.exp(-t / 0.08) + 60) / SR)
    return (0.55 * x * gate + 0.6 * sweep) * np.exp(-t / (dur / 3))


def whoosh(dur: float = 0.55) -> np.ndarray:
    x = smooth_noise(dur, 24)
    t = np.linspace(0, 1, len(x))
    return x * np.sin(np.pi * t) ** 2


# --- Pad: one chord per scene ------------------------------------------------------------------
CHORDS = [  # (start, end, midi notes)
    (0.0, 6.4, [45, 52, 55, 59, 60]),        # Am9: title
    (6.0, 15.4, [41, 48, 52, 57, 59]),       # Fmaj7#11: the problem
    (15.0, 26.4, [48, 55, 62, 64, 67]),      # Cadd9: launch
    (26.0, 38.4, [43, 50, 57, 59, 64]),      # G6/9: gateway decisions
    (38.0, 44.5, [45, 52, 59, 60, 64]),      # Am(add9): signed chain
    (44.2, 48.9, [41, 48, 56, 60, 63]),      # Fm(maj7)-ish: tamper, darker
    (48.5, 56.4, [50, 53, 57, 60, 64]),      # Dm9: honest limits
    (56.0, DUR, [48, 55, 59, 64, 71]),       # Cmaj7: resolve on the end card
]
for start, end, notes in CHORDS:
    n = int((end - start) * SR)
    env = adsr(n, 1.1 if start else 2.2, 1.4 if end < DUR else 4.0)
    for j, m in enumerate(notes):
        sig = warm(hz(m), n) * env
        sig *= 1 + 0.06 * np.sin(2 * np.pi * (0.13 + 0.03 * j) * tt(n))  # slow shimmer
        place(sig, start, gain=0.075 if start < 15 or start >= 56 else 0.055, pan=(j / (len(notes) - 1) - 0.5) * 0.8, verb=0.6)

# --- Beat (100 BPM): half-time in launch, full in gateway/chain, drops out on the tamper ---------
BEAT = 0.6
kick_times: list[float] = []
t0 = 15.0
while t0 < 56.0:
    in_full = 26.0 <= t0 < 44.2 or 45.4 <= t0 < 48.5
    half_ok = (15.0 <= t0 < 26.0 or 48.5 <= t0 < 56.0) and round((t0 - 15.0) / BEAT) % 2 == 0
    if in_full or half_ok:
        kick_times.append(t0)
        k_sig = kick(0.9 if in_full else 0.7) * 0.26
        i0 = int(t0 * SR)
        KICK[i0 : i0 + len(k_sig)] += k_sig[: N - i0]
    if 26.0 <= t0 < 44.2 or 45.4 <= t0 < 48.5:
        place(hat(), t0 + BEAT / 2, gain=0.16, pan=0.25)
    t0 = round(t0 + BEAT, 6)

# Sub bass on chord roots, ducked by the kick.
ROOTS = [(15.0, 26.0, 36), (26.0, 38.0, 31), (38.0, 44.2, 33), (44.2, 48.5, 29), (48.5, 56.0, 38)]
for start, end, m in ROOTS:
    n = int((end - start) * SR)
    t_sub = tt(n)
    sub = (np.sin(2 * np.pi * hz(m) * t_sub) + 0.6 * np.sin(4 * np.pi * hz(m) * t_sub)) * adsr(n, 0.6, 0.6)
    place(sub, start, gain=0.045)

# --- Arpeggio: chord tones an octave up, eighth notes --------------------------------------------
ARPS = [(15.0, 26.0, [60, 67, 74, 76]), (26.0, 38.0, [67, 71, 74, 76]), (38.0, 44.2, [69, 72, 76, 79]),
        (48.5, 56.0, [62, 65, 69, 72])]
for start, end, notes in ARPS:
    k = 0
    t1 = start
    while t1 < end - 0.05:
        place(pluck(hz(notes[k % len(notes)] + (12 if k % 8 == 7 else 0)), bright=0.6), t1, gain=0.06,
              pan=-0.45 if k % 2 else 0.45, verb=0.5)
        k += 1
        t1 = round(t1 + BEAT / 2, 6)

# --- Cues synced to the picture ----------------------------------------------------------------
place(whoosh(1.6), 0.0, gain=0.10, verb=0.6)                                     # title swell
for i in range(4):                                                               # agent reaches out
    place(whoosh(0.5), 6.85 + i * 0.45, gain=0.10, pan=[-0.6, 0.6, -0.6, 0.6][i], verb=0.3)
place(thud(), 10.0, gain=0.28, verb=0.4)                                         # "can you say what it did?"

for c in range(31):                                                              # typing the launch command
    tc = 16.2 + c * (1.3 / 31) + RNG.uniform(-0.008, 0.008)
    x = noise(0.012) * np.exp(-tt(int(0.012 * SR)) / 0.002)
    place(x, tc, gain=0.08, pan=RNG.uniform(-0.2, 0.2))
for i, tl in enumerate([18.0, 18.8, 19.6, 20.4, 21.2]):                          # launch lines appear
    place(ping(hz(81 + [0, 2, 4, 7, 9][i]), 0.25), tl, gain=0.045, pan=0.3, verb=0.4)
place(ping(hz(88), 0.6), 22.2, gain=0.05, verb=0.6)                              # handing over to the agent

D = 27.2                                                                         # verdicts
place(ping(hz(76), 0.35), D, gain=0.09, verb=0.4)                                # ALLOWED: up
place(ping(hz(81), 0.5), D + 0.09, gain=0.09, verb=0.4)
place(ping(hz(72), 0.3), D + 1.5, gain=0.08, verb=0.3)                           # QUARANTINED: wobble
place(ping(hz(70), 0.4), D + 1.62, gain=0.08, verb=0.3)
place(thud(), D + 3.0, gain=0.34, verb=0.2)                                      # BLOCKED
place(thud(), D + 4.5, gain=0.34, verb=0.2)                                      # BLOCKED

for i in range(6):                                                               # chain builds
    place(pluck(hz([69, 72, 74, 76, 79, 81][i]), 0.4, bright=0.6), 38.6 + i * 0.35, gain=0.08, verb=0.5)
for j, m in enumerate([81, 85, 88]):                                             # valid: true
    place(ping(hz(m), 0.9), 41.2 + j * 0.07, gain=0.06, verb=0.7)
place(glitch(0.45), 44.2, gain=0.22, verb=0.3)                                   # tamper
place(buzz(0.5), 44.6, gain=0.18)                                                # valid: false

for i in range(4):                                                               # limits list
    place(pluck(hz([62, 65, 69, 72][i]), 0.35), 49.2 + i * 0.5, gain=0.06, verb=0.4)
for j, m in enumerate([72, 76, 79, 83]):                                         # end card
    place(ping(hz(m), 1.6), 56.0 + j * 0.11, gain=0.05, verb=0.8)

# --- Sidechain duck on everything but the kick (applied to pad/arp via a gain envelope) ----------
duck = np.ones(N)
dn = int(0.32 * SR)
shape = 1 - 0.35 * np.exp(-tt(dn) / 0.08)
for tk in kick_times:
    i = int(tk * SR)
    duck[i : i + dn] = np.minimum(duck[i : i + dn], shape[: max(0, min(dn, N - i))])


# --- Reverb: FFT convolution with a decaying stereo noise tail --------------------------------
def fftconv(x: np.ndarray, h: np.ndarray) -> np.ndarray:
    size = 1 << int(np.ceil(np.log2(len(x) + len(h))))
    y = np.fft.irfft(np.fft.rfft(x, size) * np.fft.rfft(h, size), size)
    return y[: len(x)]


ir_len = int(2.6 * SR)
ir_t = tt(ir_len)
ir_env = np.exp(-ir_t / 0.55)
ir_l = smooth_noise(2.6, 3) * ir_env
ir_r = smooth_noise(2.6, 3) * ir_env
pre = int(0.025 * SR)
ir_l[:pre] = 0
ir_r[:pre] = 0
ir_l /= np.sqrt(np.sum(ir_l**2))
ir_r /= np.sqrt(np.sum(ir_r**2))
wet_l = fftconv(SEND_L, ir_l)
wet_r = fftconv(SEND_R, ir_r)

mix_l = (L + 0.55 * wet_l) * duck + KICK
mix_r = (R + 0.55 * wet_r) * duck + KICK

# --- Master: fade, soft clip, normalise --------------------------------------------------------
fade = np.ones(N)
fi, fo = int(0.8 * SR), int(3.5 * SR)
fade[:fi] = np.linspace(0, 1, fi)
fade[-fo:] = np.linspace(1, 0, fo) ** 1.3
mix = np.stack([mix_l, mix_r]) * fade
rms = np.sqrt(np.mean(mix**2))
mix *= 10 ** (-17 / 20) / max(rms, 1e-9)  # about -17 dBFS RMS
mix = np.tanh(mix * 1.1) / np.tanh(1.1)
mix *= 10 ** (-1.0 / 20) / max(np.max(np.abs(mix)), 1e-9)  # peak -1 dBFS

out = sys.argv[1] if len(sys.argv) > 1 else "soundtrack.wav"
pcm = (mix.T * 32767).astype("<i2")
with wave.open(out, "wb") as w:
    w.setnchannels(2)
    w.setsampwidth(2)
    w.setframerate(SR)
    w.writeframes(pcm.tobytes())
print(f"wrote {out}")
