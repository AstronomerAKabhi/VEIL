"""Generate a synthetic alarm sound (two-tone siren) as a WAV file.

Uses only the standard library (``wave``, ``math``, ``struct``) so the demo
needs no external audio assets. The result is a 2-second siren alternating
between 1000 Hz and 1500 Hz, saved as a mono 16-bit WAV.
"""

import math
import struct
import wave

DEFAULT_PATH = "alarm.wav"
SAMPLE_RATE = 44100
DURATION_S = 2.0
FREQS = (1000.0, 1500.0)  # Hz — alternate between these
TONE_S = 0.5              # seconds per tone


def generate_alarm(path=DEFAULT_PATH, duration=DURATION_S, sample_rate=SAMPLE_RATE):
    """Write a two-tone siren to ``path`` and return the path."""
    n_frames = int(duration * sample_rate)
    phase = 0.0
    frames = bytearray()

    for i in range(n_frames):
        t = i / sample_rate
        freq = FREQS[int(t / TONE_S) % len(FREQS)]
        phase += 2.0 * math.pi * freq / sample_rate
        if phase > 2.0 * math.pi:  # keep phase bounded, avoid float drift
            phase -= 2.0 * math.pi
        sample = int(32000.0 * math.sin(phase))
        frames += struct.pack("<h", sample)

    with wave.open(path, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)  # 16-bit PCM
        wf.setframerate(sample_rate)
        wf.writeframes(bytes(frames))

    return path


if __name__ == "__main__":
    out = generate_alarm()
    print(f"Wrote {out} ({DURATION_S}s, {SAMPLE_RATE}Hz, mono 16-bit)")
