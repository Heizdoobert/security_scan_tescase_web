#!/usr/bin/env python3
"""Generate animated CVE Hunter flow diagram GIF — smooth packet flow animation."""
from PIL import Image, ImageDraw, ImageFont
import os

W, H = 900, 320
FRAMES = 60  # 2 seconds at 30fps
BG = (240, 244, 255)
DARK = (30, 41, 59)
GRAY = (107, 114, 128)
LIGHT = (203, 213, 225)

# Stage colors (base, lit)
TARGET_BASE = (219, 234, 254)
TARGET_LIT = (37, 99, 235)
DETECT_BASE = (209, 250, 229)
DETECT_LIT = (5, 150, 105)
ESCAL_BASE = (254, 243, 199)
ESCAL_LIT = (217, 119, 6)
REPORT_BASE = (237, 233, 254)
REPORT_LIT = (124, 58, 237)

# Stage positions (x, y, w, h)
STAGES = [
    ("TARGET", 40, 70, 140, 180),
    ("DETECTION", 230, 55, 200, 210),
    ("ESCALATION", 480, 70, 160, 180),
    ("REPORT", 690, 55, 180, 210),
]
STAGE_COLORS = [
    (TARGET_BASE, TARGET_LIT),
    (DETECT_BASE, DETECT_LIT),
    (ESCAL_BASE, ESCAL_LIT),
    (REPORT_BASE, REPORT_LIT),
]

# Sub-labels per stage
SUB_LABELS = [
    ["SAFE", "FULL"],
    ["SQLi", "XSS", "SSRF", "LFI", "IDOR"],
    ["Canary", "UNION SELECT"],
    ["CVSS 3.1", "Evidence", "Remediation"],
]

# Packet path: (start_x, start_y, end_x, end_y) for each segment
PATH = [
    (110, 160, 230, 160),  # Target → Detection
    (430, 160, 480, 160),  # Detection → Escalation
    (640, 160, 690, 160),  # Escalation → Report
]

def lerp(a, b, t):
    return tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))

def draw_frame(frame_idx):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    
    # Progress: 0.0 to 1.0 over all frames
    progress = frame_idx / FRAMES
    
    # Determine which segment we're in
    # Segment 0: 0.0-0.33, Segment 1: 0.33-0.66, Segment 2: 0.66-1.0
    if progress < 0.33:
        seg = 0
        seg_t = progress / 0.33
    elif progress < 0.66:
        seg = 1
        seg_t = (progress - 0.33) / 0.33
    else:
        seg = 2
        seg_t = (progress - 0.66) / 0.34
    
    # Packet position
    sx, sy, ex, ey = PATH[seg]
    px = sx + (ex - sx) * seg_t
    py = sy + (ey - sy) * seg_t
    
    # Determine which stages are "lit" (packet has passed them)
    lit = [False] * 4
    lit[0] = True  # Target always lit (start)
    if progress > 0.33:
        lit[1] = True
    if progress > 0.66:
        lit[2] = True
    if progress > 0.95:
        lit[3] = True
    
    # Draw stages
    for i, (label, x, y, w, h) in enumerate(STAGES):
        base_c, lit_c = STAGE_COLORS[i]
        fill = lit_c if lit[i] else base_c
        # Glow effect: draw slightly larger rect with lower opacity
        if lit[i]:
            d.rounded_rectangle([x-3, y-3, x+w+3, y+h+3], radius=14, fill=lerp(fill, BG, 0.7))
        d.rounded_rectangle([x, y, x+w, y+h], radius=12, fill=fill, outline=lit_c if lit[i] else LIGHT, width=2)
        
        # Label
        tx = x + w // 2
        d.text((tx, y + 15), label, fill=DARK, anchor="mm", font_size=13)
        
        # Sub-labels
        for j, sub in enumerate(SUB_LABELS[i]):
            sy2 = y + 40 + j * 28
            if sy2 > y + h - 10:
                break
            sw = len(sub) * 7 + 16
            sx2 = tx - sw // 2
            sub_fill = lit_c if lit[i] else GRAY
            d.rounded_rectangle([sx2, sy2, sx2 + sw, sy2 + 20], radius=4, 
                               fill=lerp(sub_fill, BG, 0.8) if lit[i] else lerp(GRAY, BG, 0.85))
            d.text((tx, sy2 + 10), sub, fill=sub_fill, anchor="mm", font_size=9)
    
    # Draw arrows between stages
    for i in range(3):
        x1, y1, x2, y2 = PATH[i]
        # Arrow line
        color = DARK if (i < seg or (i == seg and seg_t > 0.5)) else LIGHT
        d.line([(x1, y1), (x2, y2)], fill=color, width=2)
        # Arrow head
        d.polygon([(x2, y2), (x2-10, y2-5), (x2-10, y2+5)], fill=color)
    
    # Draw packet (glowing circle)
    # Glow
    for r in range(12, 0, -1):
        alpha = int(255 * (r / 12) * 0.3)
        glow_c = lerp((255, 200, 50), BG, 1 - alpha/255)
        d.ellipse([px-r, py-r, px+r, py+r], fill=glow_c)
    # Core
    d.ellipse([px-8, py-8, px+8, py+8], fill=(255, 180, 30), outline=(200, 120, 10), width=2)
    # Inner highlight
    d.ellipse([px-4, py-4, px+2, py+2], fill=(255, 230, 150))
    
    # Title
    d.text((W//2, 20), "CVE Hunter — Live Scan Flow", fill=DARK, anchor="mm", font_size=14)
    
    # Bottom bar
    d.rounded_rectangle([40, 290, 860, 312], radius=6, fill=lerp(DARK, BG, 0.9))
    d.text((W//2, 301), "Python 3.11+ stdlib only · 255 tests · 14 modules · Safe/full gate · Zero false Criticals", 
           fill=GRAY, anchor="mm", font_size=10)
    
    return img

def main():
    frames = []
    for i in range(FRAMES):
        frames.append(draw_frame(i))
    
    out = "docs/cve-hunter-flow.gif"
    frames[0].save(
        out,
        save_all=True,
        append_images=frames[1:],
        duration=33,  # ~30fps
        loop=0,
        optimize=True,
    )
    size = os.path.getsize(out)
    print(f"GIF: {out} ({size:,} bytes, {len(frames)} frames, {W}x{H})")

if __name__ == "__main__":
    main()
