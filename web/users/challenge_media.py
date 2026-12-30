"""Offline sign-in media. The caller owns challenge state and verification."""

import base64
import hashlib
import io
import secrets
import sys
import wave
from array import array
from functools import lru_cache
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

_CLIPS = Path(__file__).with_name("challenge_assets")
_DIGITS = "zero one two three four five six seven eight nine".split()
_OBJECTS = "apple bell boat car clock fish house key moon umbrella".split()
_INK, _PAPER = "#132326", "#f7faf9"
_RANDOM = secrets.SystemRandom()


@lru_cache(maxsize=1)
def _digests():
    hashes = {}
    for entry in (_CLIPS / "SHA256SUMS.txt").read_text(encoding="ascii").splitlines():
        digest, filename = entry.split()
        hashes[filename] = digest
    return hashes


@lru_cache(maxsize=20)
def _samples(word):
    # Only the twenty source words are cached. Never retain a rendered challenge.
    filename = word + ".wav"
    raw = (_CLIPS / filename).read_bytes()
    if hashlib.sha256(raw).hexdigest() != _digests()[filename]:
        raise ValueError("Invalid local speech resource")
    with wave.open(io.BytesIO(raw)) as audio:
        if (
            audio.getnchannels() != 1
            or audio.getframerate() != 16000
            or audio.getsampwidth() != 2
            or not 4000 <= audio.getnframes() <= 10000
        ):
            raise ValueError("Unsupported local speech resource")
        samples = array("h", audio.readframes(audio.getnframes()))
    if sys.byteorder != "little":
        samples.byteswap()
    return samples


def _speak(labels):
    # Use equal-length slots and vary voice pitch, gain and gaps on each render.
    # Replay is local to the page. No browser speech API or media URL is required.
    slot = 12200
    pcm = array("h", [0]) * (slot * len(labels))
    for pos, word in enumerate(labels):
        original = _samples(word)
        step = _RANDOM.uniform(0.96, 1.04)
        gain = _RANDOM.uniform(0.79, 1.03)
        start = pos * slot + _RANDOM.randint(300, 1400)
        for i in range(int((len(original) - 1) / step)):
            index = i * step
            left = int(index)
            a, b = original[left], original[left + 1]
            pcm[start + i] = int((a + (b - a) * (index - left)) * gain)
    if sys.byteorder != "little":
        pcm.byteswap()
    output = io.BytesIO()
    with wave.open(output, "wb") as audio:
        audio.setnchannels(1)
        audio.setframerate(16000)
        audio.setsampwidth(2)
        audio.writeframes(pcm.tobytes())
    return output.getvalue()


def _illustration(draw, name):
    """High contrast familiar objects on a 100 × 100 grid without text labels."""
    if name == "apple":
        draw.ellipse((14, 31, 62, 86), fill=_INK)
        draw.ellipse((38, 31, 86, 86), fill=_INK)
        draw.line((50, 40, 45, 16), fill=_INK, width=6)
        draw.ellipse((51, 12, 73, 26), fill=_INK)
    elif name == "bell":
        draw.ellipse((43, 10, 57, 28), fill=_INK)
        draw.ellipse((22, 18, 78, 72), fill=_INK)
        draw.polygon(((22, 43), (78, 43), (82, 62), (90, 72),
                      (90, 76), (10, 76), (10, 72), (18, 62)), fill=_INK)
        draw.pieslice((39, 67, 61, 89), 0, 180, fill=_INK)
    elif name == "boat":
        draw.polygon(((5, 65), (95, 65), (78, 85), (23, 85)), fill=_INK)
        draw.polygon(((45, 10), (45, 59), (10, 59)), fill=_INK)
        draw.polygon(((52, 18), (52, 59), (87, 59)), fill=_INK)
    elif name == "car":
        draw.polygon(((9, 47), (21, 43), (32, 23), (65, 23),
                      (78, 43), (92, 48), (92, 68), (9, 68)), fill=_INK)
        draw.polygon(((30, 43), (36, 30), (61, 30), (69, 43)), fill=_PAPER)
        for x in (28, 73):
            draw.ellipse((x - 11, 58, x + 11, 80), fill=_INK)
            draw.ellipse((x - 5, 64, x + 5, 74), fill=_PAPER)
    elif name == "clock":
        draw.ellipse((10, 10, 90, 90), outline=_INK, width=8)
        draw.line(((50, 26), (50, 51), (67, 61)), fill=_INK, width=7)
    elif name == "fish":
        draw.ellipse((8, 27, 73, 73), fill=_INK)
        draw.polygon(((59, 50), (91, 29), (91, 71)), fill=_INK)
        draw.ellipse((19, 40, 28, 49), fill=_PAPER)
        draw.polygon(((31, 30), (53, 14), (56, 32)), fill=_INK)
    elif name == "house":
        draw.polygon(((6, 48), (50, 10), (94, 48), (83, 48), (83, 85),
                      (17, 85), (17, 48)), fill=_INK)
        draw.rectangle((40, 55, 60, 85), fill=_PAPER)
    elif name == "key":
        draw.ellipse((7, 27, 51, 71), outline=_INK, width=10)
        draw.line((45, 49, 91, 49), fill=_INK, width=10)
        for x in (66, 85):
            draw.line((x, 49, x, 66), fill=_INK, width=9)
    elif name == "moon":
        draw.ellipse((10, 10, 89, 90), fill=_INK)
        draw.ellipse((32, -4, 97, 70), fill=_PAPER)
    elif name == "umbrella":
        draw.pieslice((7, 15, 93, 85), 180, 360, fill=_INK)
        draw.line((50, 9, 50, 75), fill=_INK, width=6)
        draw.arc((31, 64, 53, 86), 0, 180, fill=_INK, width=6)
    else:
        raise ValueError("Invalid illustration")


def _picture(items, objects):
    image = Image.new("RGB", (660, 144), _PAPER)
    background = ImageDraw.Draw(image)
    for position, item in enumerate(items):
        tile = Image.new("RGB", (100, 100), _PAPER)
        draw = ImageDraw.Draw(tile)
        if objects:
            _illustration(draw, item)
        else:
            font = ImageFont.load_default(size=_RANDOM.randint(80, 90))
            draw.text((50, 45), item, fill=_INK, font=font, anchor="mm", stroke_width=1)
        tile = tile.rotate(_RANDOM.randint(-8, 8), Image.Resampling.BICUBIC,
                           fillcolor=_PAPER)
        x = 5 + position * 110 + _RANDOM.randint(-3, 3)
        image.paste(tile, (x, _RANDOM.randint(14, 28)))
        if position:
            background.line((position * 110, 30, position * 110, 114),
                            fill="#d2dedb", width=2)
    if not objects:
        for _ in range(3):
            points = [(x, _RANDOM.randint(5, 138)) for x in range(0, 681, 85)]
            background.line(points, fill="#acc6bf", width=2, joint="curve")
    output = io.BytesIO()
    image.save(output, "PNG")
    return output.getvalue()


def render_challenge(answer, mode="image"):
    """Build bounded, in-memory media for one server-issued answer."""
    if (mode not in ("image", "objects") or len(answer) != 6
            or not answer.isascii() or not answer.isdigit()):
        raise ValueError("Invalid challenge request")
    objects = mode == "objects"
    labels = [(_OBJECTS if objects else _DIGITS)[int(c)] for c in answer]
    png = _picture(labels if objects else answer, objects)
    wav = _speak(labels)
    return {
        "mode": mode,
        "image": "data:image/png;base64," + base64.b64encode(png).decode("ascii"),
        "audio": "data:audio/wav;base64," + base64.b64encode(wav).decode("ascii"),
        "choices": tuple(enumerate(_OBJECTS)) if objects else (),
    }


def check_resources():
    """Exercise all bundled words and the renderers without issuing a grant."""
    for word in _DIGITS + _OBJECTS:
        _samples(word)
    render_challenge("123456")
    render_challenge("123456", mode="objects")
