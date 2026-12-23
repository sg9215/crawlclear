#!/usr/bin/env python3
"""Generate the crawlclear banner (1600x420), matching the portfolio
banner design language of the skill family. Accent for this skill:
olive #6b8e23 (min-dist sampled against all 24 previously used accents;
text tint #b8d060). Motif: a shield over path segments — the permission
gate in front of the crawl path."""
import math
import os
import random

from PIL import Image, ImageDraw, ImageFont

W, H = 1600, 420
BG_TOP = (17, 17, 28)
BG_BOT = (10, 10, 19)
ACCENT = (107, 142, 35)          # olive #6b8e23
ACCENT_BRIGHT = (184, 208, 96)   # text tint #b8d060
WHITE_WORD = (230, 230, 245)
WHITE_TAG = (214, 214, 238)

FONT_DIR = '/usr/share/fonts/truetype/dejavu'
BOLD = os.path.join(FONT_DIR, 'DejaVuSans-Bold.ttf')
REG = os.path.join(FONT_DIR, 'DejaVuSans.ttf')

OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                   'assets', 'banner.png')


def fit(text, path, size, max_w):
    """Largest font size <= size whose rendered width fits max_w."""
    while size > 20:
        f = ImageFont.truetype(path, size)
        w = f.getbbox(text)[2] - f.getbbox(text)[0]
        if w <= max_w:
            return f, w
        size -= 3
    return ImageFont.truetype(path, size), size


def main():
    os.makedirs(os.path.dirname(OUT), exist_ok=True)

    # --- background: vertical gradient + fine noise ---
    base = Image.new('RGB', (W, H))
    px = base.load()
    random.seed(42)
    for y in range(H):
        t = y / (H - 1)
        r = int(BG_TOP[0] + (BG_BOT[0] - BG_TOP[0]) * t)
        g = int(BG_TOP[1] + (BG_BOT[1] - BG_TOP[1]) * t)
        b = int(BG_TOP[2] + (BG_BOT[2] - BG_TOP[2]) * t)
        for x in range(W):
            n = random.randint(-2, 2)
            px[x, y] = (max(0, r + n), max(0, g + n), max(0, b + n))

    overlay = Image.new('RGBA', (W, H), (0, 0, 0, 0))
    od = ImageDraw.Draw(overlay)

    # --- left vertical accent bar (matches family layout) ---
    od.rounded_rectangle([76, 118, 83, 340], radius=3, fill=ACCENT + (255,))

    # --- text stack ---
    word = 'CrawlClear'
    f_word, w_word = fit(word, BOLD, 92, 930)
    od.text((110, 122), word, font=f_word, fill=WHITE_WORD + (255,))

    tagline = 'Clear every URL before your agent fetches it.'
    f_tag, _ = fit(tagline, REG, 46, 880)
    od.text((110, 243), tagline, font=f_tag, fill=WHITE_TAG + (255,))

    stats = 'RFC 9309 exact · evidence-cited verdicts · zero deps'
    f_st, _ = fit(stats, BOLD, 33, 880)
    od.text((110, 306), stats, font=f_st, fill=ACCENT_BRIGHT + (255,))

    # --- right motif: shield gate over a crawl path ---
    cx, cy = 1250, 210

    # path line with segment nodes behind the shield
    path_y = 210
    od.line([cx - 190, path_y, cx + 170, path_y], fill=ACCENT + (90,), width=3)
    nodes = [(-170, 5), (-110, 4), (-40, 6), (60, 4), (120, 5)]
    for dx, rad in nodes:
        od.ellipse([cx + dx - rad, path_y - rad, cx + dx + rad, path_y + rad],
                   fill=ACCENT + (200,))
    # one blocked node behind the shield (solid bright)
    od.ellipse([cx - 40 - 7, path_y - 7, cx - 40 + 7, path_y + 7],
               fill=ACCENT_BRIGHT + (255,))

    # shield body (pointed bottom), centered slightly above path
    sw, sh = 130, 160
    sx, sy = cx, cy - 18
    shield = [(sx - sw // 2, sy - sh // 2 + 18),
              (sx + sw // 2, sy - sh // 2 + 18),
              (sx + sw // 2, sy + sh // 4 + 6),
              (sx, sy + sh // 2 + 10),
              (sx - sw // 2, sy + sh // 4 + 6)]
    # glow
    for g in (22, 14, 8):
        offs = [(p[0] - sx, p[1] - sy) for p in shield]
        grow = [(sx + o[0] * (1 + g / 60), sy + o[1] * (1 + g / 60)) for o in offs]
        od.polygon(grow, fill=ACCENT + (16,))
    od.polygon(shield, fill=(13, 13, 24, 235), outline=ACCENT + (255,))
    od.line(shield + [shield[0]], fill=ACCENT + (255,), width=4)

    # inner check mark (allowed) with a struck cross beneath (blocked)
    od.line([sx - 34, sy - 4, sx - 8, sy + 24], fill=ACCENT_BRIGHT + (255,), width=7)
    od.line([sx - 8, sy + 24, sx + 40, sy - 26], fill=ACCENT_BRIGHT + (255,), width=7)
    # blocked path glyph: short line with a slash, lower half
    od.line([sx - 30, sy + 44, sx + 30, sy + 44], fill=ACCENT + (180,), width=5)
    od.line([sx - 12, sy + 34, sx + 12, sy + 54], fill=ACCENT_BRIGHT + (230,), width=5)

    # tick ring around the shield (gate vibe)
    for deg in range(0, 360, 30):
        a = math.radians(deg)
        r1, r2 = 118, 126
        od.line([cx + r1 * math.cos(a), cy + r1 * math.sin(a),
                 cx + r2 * math.cos(a), cy + r2 * math.sin(a)],
                fill=ACCENT + (120,), width=2)
    od.ellipse([cx - 104, cy - 104, cx + 104, cy + 104],
               outline=ACCENT + (70,), width=2)

    img = Image.alpha_composite(base.convert('RGBA'), overlay).convert('RGB')
    img.save(OUT, 'PNG')

    # --- self-check: dimensions + not blank ---
    chk = Image.open(OUT)
    bright = 0
    p = chk.convert('RGB').load()
    for y in range(0, H, 3):
        for x in range(0, W, 3):
            r, g, b = p[x, y]
            if 0.299 * r + 0.587 * g + 0.114 * b > 120:
                bright += 1
    size_kb = os.path.getsize(OUT) // 1024
    print(f'banner: {chk.size} mode={chk.mode} {size_kb} KB bright-samples={bright}')
    assert bright > 1500, 'banner looks blank'
    print('wordmark width:', w_word, '-> OK' if w_word <= 930 else 'TOO WIDE')


if __name__ == '__main__':
    main()
