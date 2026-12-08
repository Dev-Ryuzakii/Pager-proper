"""
Decoy image generator.

Produces an image that reads as something a real person would actually send —
a screenshot of a generic chat, a meme with a caption, a photographed
receipt, a whiteboard photo — not an obvious placeholder. Deliberately never
generates faces or people: nothing here should ever read as a fabricated
photo of a real individual.

Everything derives from a seed (pass the media_id): the same file must
always produce the same decoy — one that changes between openings is a tell.
"""

import hashlib
import io
import random
from datetime import datetime, timedelta
from typing import Any, Dict, Mapping, Optional, Tuple

from PIL import Image, ImageDraw, ImageFont

IMAGE_DECOY_KINDS = ("meme", "screenshot", "receipt", "whiteboard")

_CAPTIONS_TOP = ["WHEN YOU FINALLY", "ME AFTER", "NOBODY:", "THAT MOMENT WHEN", "EVERYONE ELSE:"]
_CAPTIONS_BOTTOM = [
    "FIX THE BUG", "THE MEETING GOT MOVED AGAIN", "ABSOLUTELY NOTHING",
    "IT WORKS ON MY MACHINE", "MONDAY MORNING", "FRIDAY AT 5PM",
]

_APP_NAMES = ["Notes", "Messages", "Reminders", "Weather", "Calendar"]
_CHAT_LINES = [
    "ok sounds good", "see you then", "thanks!", "np", "will do", "got it",
    "sure thing", "on my way", "let me check", "sounds fine to me",
]

_STORES = ["Lagoon Mart", "Northgate Store", "Riverside Grocers", "Crestview Pharmacy", "City Center Shop"]
_ITEMS = [
    ("Bread", 850), ("Milk 1L", 1200), ("Eggs (dozen)", 1800), ("Rice 5kg", 6500),
    ("Cooking oil 1L", 3200), ("Sugar 1kg", 1100), ("Soap", 650), ("Toothpaste", 900),
]

_WB_LABELS = ["Q3 Goals", "Action Items", "Timeline", "Budget", "Next Steps", "Ideas"]


def _rng(seed: Optional[str]) -> random.Random:
    if seed is None:
        return random.Random()
    return random.Random(int(hashlib.sha256(seed.encode()).hexdigest()[:16], 16))


def _font(size: int):
    for path in (
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/System/Library/Fonts/Helvetica.ttc",
        "/System/Library/Fonts/SFNSDisplay-Bold.otf",
        "C:\\Windows\\Fonts\\arialbd.ttf",
    ):
        try:
            return ImageFont.truetype(path, size)
        except (OSError, AttributeError, TypeError):
            continue
    return ImageFont.load_default()


def _draw_meme(rng: random.Random) -> Image.Image:
    w, h = 720, 720
    bg = rng.choice([(30, 30, 40), (20, 60, 90), (80, 30, 60), (40, 70, 40)])
    img = Image.new("RGB", (w, h), bg)
    draw = ImageDraw.Draw(img)
    font = _font(48)
    draw.text((w / 2, 60), rng.choice(_CAPTIONS_TOP), fill="white", font=font, anchor="mm", stroke_width=3, stroke_fill="black")
    draw.text((w / 2, h - 60), rng.choice(_CAPTIONS_BOTTOM), fill="white", font=font, anchor="mm", stroke_width=3, stroke_fill="black")
    accent = tuple(min(255, c + 50) for c in bg)
    for _ in range(4):
        x0, y0 = rng.randint(0, w), rng.randint(150, h - 150)
        size = rng.randint(60, 180)
        draw.ellipse([x0, y0, x0 + size, y0 + size], outline=accent, width=4)
    return img


def _draw_screenshot(rng: random.Random) -> Image.Image:
    w, h = 720, 1280
    img = Image.new("RGB", (w, h), (245, 245, 247))
    draw = ImageDraw.Draw(img)
    draw.rectangle([0, 0, w, 90], fill=(20, 20, 22))
    draw.text((w / 2, 45), rng.choice(_APP_NAMES), fill="white", font=_font(32), anchor="mm")
    y = 140
    for _ in range(rng.randint(6, 9)):
        mine = rng.random() > 0.5
        text = rng.choice(_CHAT_LINES)
        bw = 80 + len(text) * 12
        bh = 60
        x = w - 40 - bw if mine else 40
        color = (0, 122, 255) if mine else (230, 230, 232)
        text_color = "white" if mine else "black"
        draw.rounded_rectangle([x, y, x + bw, y + bh], radius=18, fill=color)
        draw.text((x + bw / 2, y + bh / 2), text, fill=text_color, font=_font(22), anchor="mm")
        y += bh + 24
    return img


def _draw_receipt(rng: random.Random) -> Image.Image:
    w = 480
    items = rng.sample(_ITEMS, k=rng.randint(4, 6))
    h = 260 + len(items) * 36
    img = Image.new("RGB", (w, h), (250, 248, 240))
    draw = ImageDraw.Draw(img)
    font_h = _font(28)
    font_b = _font(20)
    draw.text((w / 2, 40), rng.choice(_STORES), fill="black", font=font_h, anchor="mm")
    date = (datetime.now() - timedelta(days=rng.randint(0, 20))).strftime("%d/%m/%Y %H:%M")
    draw.text((w / 2, 75), date, fill=(80, 80, 80), font=_font(16), anchor="mm")
    draw.line([(30, 100), (w - 30, 100)], fill=(180, 180, 180), width=2)
    y = 130
    total = 0
    for name, price in items:
        qty = rng.randint(1, 3)
        line_total = price * qty
        total += line_total
        draw.text((30, y), f"{name} x{qty}", fill="black", font=font_b, anchor="lm")
        draw.text((w - 30, y), f"NGN {line_total:,}", fill="black", font=font_b, anchor="rm")
        y += 36
    draw.line([(30, y + 10), (w - 30, y + 10)], fill=(180, 180, 180), width=2)
    draw.text((30, y + 40), "TOTAL", fill="black", font=font_h, anchor="lm")
    draw.text((w - 30, y + 40), f"NGN {total:,}", fill="black", font=font_h, anchor="rm")
    return img


def _draw_whiteboard(rng: random.Random) -> Image.Image:
    w, h = 960, 720
    img = Image.new("RGB", (w, h), (250, 250, 250))
    draw = ImageDraw.Draw(img)
    ink_colors = [(30, 30, 160), (160, 30, 30), (20, 120, 60)]
    labels = rng.sample(_WB_LABELS, k=min(4, len(_WB_LABELS)))
    for i, label in enumerate(labels):
        x = 60 + (i % 2) * 460
        y = 60 + (i // 2) * 300
        color = rng.choice(ink_colors)
        draw.rectangle([x, y, x + 380, y + 220], outline=color, width=4)
        draw.text((x + 20, y + 20), label, fill=color, font=_font(30))
        for _ in range(rng.randint(2, 4)):
            lx0, ly0 = x + rng.randint(20, 300), y + rng.randint(70, 190)
            lx1, ly1 = lx0 + rng.randint(30, 120), ly0 + rng.randint(-20, 20)
            draw.line([(lx0, ly0), (lx1, ly1)], fill=color, width=3)
    return img


# ── Story versions: same looks, filled from the conversation's facts ledger ──

def _story_screenshot(rng: random.Random, facts: Mapping[str, Any]) -> Image.Image:
    lines = [str(l) for l in facts.get("chat_lines") or [] if l][-7:]
    if len(lines) < 3:
        return _draw_screenshot(rng)
    w, h = 720, 1280
    img = Image.new("RGB", (w, h), (245, 245, 247))
    draw = ImageDraw.Draw(img)
    draw.rectangle([0, 0, w, 90], fill=(20, 20, 22))
    draw.text((w / 2, 45), str(facts.get("vendor") or facts.get("project") or "Messages")[:28],
              fill="white", font=_font(30), anchor="mm")
    y = 140
    font = _font(22)
    for i, text in enumerate(lines):
        mine = (i % 2 == 1) if rng.random() > 0.2 else (i % 2 == 0)
        wrapped = _wrap(text, 34)
        bw = 60 + max(len(r) for r in wrapped) * 12
        bh = 24 + 30 * len(wrapped)
        x = w - 40 - bw if mine else 40
        draw.rounded_rectangle([x, y, x + bw, y + bh], radius=18, fill=(0, 122, 255) if mine else (230, 230, 232))
        for j, row in enumerate(wrapped):
            draw.text((x + 30, y + 14 + j * 30), row, fill="white" if mine else "black", font=font)
        y += bh + 22
        if y > h - 120:
            break
    return img


def _wrap(text: str, width: int):
    words, rows, cur = text.split(), [], ""
    for word in words:
        if len(cur) + len(word) + 1 > width and cur:
            rows.append(cur)
            cur = word
        else:
            cur = f"{cur} {word}".strip()
    if cur:
        rows.append(cur)
    return rows[:4] or [""]


def _story_receipt(rng: random.Random, facts: Mapping[str, Any]) -> Image.Image:
    items = [it for it in facts.get("items") or [] if int(it[2]) <= 100000] or list(facts.get("items") or [])
    if not items:
        return _draw_receipt(rng)
    items = items[:5]
    w = 520
    h = 300 + len(items) * 36
    img = Image.new("RGB", (w, h), (250, 248, 240))
    draw = ImageDraw.Draw(img)
    font_h, font_b = _font(26), _font(19)
    draw.text((w / 2, 40), str(facts.get("vendor") or "Receipt")[:30], fill="black", font=font_h, anchor="mm")
    when = str(facts.get("issued") or datetime.now().strftime("%Y-%m-%d"))
    try:
        when = datetime.strptime(when, "%Y-%m-%d").strftime("%d/%m/%Y") + f" {rng.randint(9, 16)}:{rng.randint(0, 59):02d}"
    except ValueError:
        pass
    draw.text((w / 2, 75), when, fill=(80, 80, 80), font=_font(16), anchor="mm")
    draw.line([(30, 100), (w - 30, 100)], fill=(180, 180, 180), width=2)
    y, total = 130, 0
    for name, _unit, price, qty in items:
        qty = max(1, min(int(qty), 3))
        line_total = int(price) * qty
        total += line_total
        draw.text((30, y), f"{str(name)[:24]} x{qty}", fill="black", font=font_b, anchor="lm")
        draw.text((w - 30, y), f"NGN {line_total:,}", fill="black", font=font_b, anchor="rm")
        y += 36
    draw.line([(30, y + 10), (w - 30, y + 10)], fill=(180, 180, 180), width=2)
    draw.text((30, y + 40), "TOTAL", fill="black", font=font_h, anchor="lm")
    draw.text((w - 30, y + 40), f"NGN {total:,}", fill="black", font=font_h, anchor="rm")
    if facts.get("ref"):
        draw.text((w / 2, y + 85), f"Ref: {facts['ref']}", fill=(90, 90, 90), font=_font(16), anchor="mm")
    return img


def _story_whiteboard(rng: random.Random, facts: Mapping[str, Any]) -> Image.Image:
    labels = [str(b) for b in facts.get("board") or []]
    if len(labels) < 4:
        return _draw_whiteboard(rng)
    w, h = 960, 720
    img = Image.new("RGB", (w, h), (250, 250, 250))
    draw = ImageDraw.Draw(img)
    ink_colors = [(30, 30, 160), (160, 30, 30), (20, 120, 60)]
    notes = [
        str(facts.get("vendor") or ""),
        f"{facts.get('count')} {facts.get('count_label') or ''}".strip() if facts.get("count") else "",
        f"due {str(facts.get('due_iso'))[8:10]}/{str(facts.get('due_iso'))[5:7]}" if facts.get("due_iso") else "",
        str(facts.get("ref") or ""),
        str(facts.get("contact") or ""),
    ] + [str(it[0]).lower() for it in facts.get("items") or []]
    notes = [n for n in notes if n]
    rng.shuffle(notes)
    picked = labels[:1] + rng.sample(labels[1:], k=3)
    for i, label in enumerate(picked):
        x = 60 + (i % 2) * 460
        y = 60 + (i // 2) * 300
        color = rng.choice(ink_colors)
        draw.rectangle([x, y, x + 380, y + 220], outline=color, width=4)
        draw.text((x + 20, y + 20), label, fill=color, font=_font(30))
        for j in range(2):
            if notes:
                draw.text((x + 30, y + 80 + j * 50), "- " + notes.pop()[:22], fill=color, font=_font(24))
        lx0, ly0 = x + rng.randint(30, 200), y + rng.randint(185, 200)
        draw.line([(lx0, ly0), (lx0 + rng.randint(40, 120), ly0 + rng.randint(-8, 8))], fill=color, width=3)
    return img


_STORY_GENERATORS = {
    "screenshot": _story_screenshot,
    "receipt": _story_receipt,
    "whiteboard": _story_whiteboard,
}


_GENERATORS = {
    "meme": _draw_meme,
    "screenshot": _draw_screenshot,
    "receipt": _draw_receipt,
    "whiteboard": _draw_whiteboard,
}


def generate_decoy_image(
    seed: Optional[str] = None,
    target_size: Optional[int] = None,
    kind: Optional[str] = None,
    facts: Optional[Mapping[str, Any]] = None,
) -> Tuple[bytes, str]:
    """
    Returns (jpeg_bytes, kind_used). `seed` (the media_id) makes the result
    reproducible. `target_size`, when given, nudges JPEG quality so the
    decoy's byte size doesn't give away that it isn't the real file.
    `facts` (the conversation's cover-story ledger, see decoy_story.py) fills
    the receipt, whiteboard and screenshot with the story's own vendor,
    items and lines; without it the output is exactly as before.
    """
    rng = _rng(seed)
    chosen_kind = kind if kind in _GENERATORS else rng.choice(list(_GENERATORS.keys()))
    if facts and chosen_kind in _STORY_GENERATORS:
        img = _STORY_GENERATORS[chosen_kind](rng, facts)
    else:
        img = _GENERATORS[chosen_kind](rng)

    quality = 85
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=quality)
    data = buf.getvalue()

    if target_size and target_size > 0:
        for _ in range(4):
            if abs(len(data) - target_size) < target_size * 0.15:
                break
            if len(data) < target_size and quality < 95:
                quality = min(95, quality + 5)
            elif len(data) > target_size and quality > 40:
                quality = max(40, quality - 10)
            else:
                break
            buf = io.BytesIO()
            img.save(buf, format="JPEG", quality=quality)
            data = buf.getvalue()

    return data, chosen_kind
