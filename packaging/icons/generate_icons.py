#!/usr/bin/env python3
"""Generate SDF-anti-aliased Google Pixel Smartphone icons & Store graphics for Windows & Android."""

import math
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

REPO_ROOT = Path(__file__).resolve().parents[2]
TAURI_ICONS = REPO_ROOT / "desktop-ui" / "src-tauri" / "icons"
ANDROID_RES = REPO_ROOT / "android" / "app" / "src" / "main" / "res"
MSIX_ASSETS = REPO_ROOT / "packaging" / "windows" / "msix-assets"
STORE_ASSETS = REPO_ROOT / "packaging" / "store-assets"


def clamp(x: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return lo if x < lo else (hi if x > hi else x)


def smoothstep(e0: float, e1: float, x: float) -> float:
    t = clamp((x - e0) / (e1 - e0))
    return t * t * (3.0 - 2.0 * t)


def sd_round_box(px: float, py: float, bx: float, by: float, r: float) -> float:
    qx = abs(px) - bx + r
    qy = abs(py) - by + r
    out_d = math.hypot(max(qx, 0.0), max(qy, 0.0))
    in_d = min(max(qx, qy), 0.0)
    return out_d + in_d - r


def mix(
    c1: tuple[float, float, float], c2: tuple[float, float, float], t: float
) -> tuple[float, float, float]:
    return (
        c1[0] + (c2[0] - c1[0]) * t,
        c1[1] + (c2[1] - c1[1]) * t,
        c1[2] + (c2[2] - c1[2]) * t,
    )


def alpha_over(
    dst_rgb: tuple[float, float, float],
    dst_a: float,
    src_rgb: tuple[float, float, float],
    src_a: float,
) -> tuple[tuple[float, float, float], float]:
    if src_a <= 0.0:
        return dst_rgb, dst_a
    out_a = src_a + dst_a * (1.0 - src_a)
    if out_a <= 1e-6:
        return (0.0, 0.0, 0.0), 0.0
    return (
        (src_rgb[0] * src_a + dst_rgb[0] * dst_a * (1.0 - src_a)) / out_a,
        (src_rgb[1] * src_a + dst_rgb[1] * dst_a * (1.0 - src_a)) / out_a,
        (src_rgb[2] * src_a + dst_rgb[2] * dst_a * (1.0 - src_a)) / out_a,
    ), out_a


def render_smartphone_icon(
    size_px: int = 512,
    accent_rgb: tuple[int, int, int] = (66, 133, 244),
    circular: bool = False,
    full_bleed_opaque: bool = False,
) -> Image.Image:
    """Render the sleek thin-bezel Google Pixel Smartphone icon (matches Rust theme_sync.rs)."""
    acc = (accent_rgb[0] / 255.0, accent_rgb[1] / 255.0, accent_rgb[2] / 255.0)
    aa = 2.2 / size_px
    img = Image.new("RGB" if full_bleed_opaque else "RGBA", (size_px, size_px))
    px_access = img.load()

    dark_base = (0.075, 0.088, 0.118)
    white = (1.0, 1.0, 1.0)
    acc_bright = mix(acc, white, 0.50)
    acc_glow = mix(acc, white, 0.20)

    for y in range(size_px):
        v = ((y + 0.5) / size_px) * 2.0 - 1.0
        for x in range(size_px):
            u = ((x + 0.5) / size_px) * 2.0 - 1.0
            rgb = (0.0, 0.0, 0.0)
            a = 0.0

            if full_bleed_opaque:
                grad_t = clamp((v + 1.0) / 2.0)
                bg_top = mix(dark_base, acc, 0.46)
                bg_bot = mix(dark_base, acc, 0.16)
                bg_col = mix(bg_top, bg_bot, grad_t)
                rad = clamp(1.0 - math.hypot(u * 1.02, v * 0.86) / 1.02)
                bg_col = mix(bg_col, acc_glow, rad * 0.24)
                rgb, a = bg_col, 1.0
            else:
                # 1. Outer Tonal Glass Squircle Badge
                d_bg = (
                    (math.hypot(u, v) - 0.90)
                    if circular
                    else sd_round_box(u, v, 0.90, 0.90, 0.42)
                )
                bg_cov = 1.0 - smoothstep(-aa, aa, d_bg)
                if bg_cov > 0.0:
                    grad_t = clamp((v + 0.9) / 1.8)
                    bg_top = mix(dark_base, acc, 0.46)
                    bg_bot = mix(dark_base, acc, 0.18)
                    bg_col = mix(bg_top, bg_bot, grad_t)
                    rad = clamp(1.0 - math.hypot(u * 1.1, v * 0.88) / 0.86)
                    bg_col = mix(bg_col, acc_glow, rad * 0.24)

                    rim = 1.0 - smoothstep(0.0, aa * 2.2, abs(d_bg + aa * 1.05))
                    rim_col = mix(acc_bright, white, clamp(0.45 * (1.0 - grad_t)))
                    bg_col = mix(bg_col, rim_col, rim * 0.60)
                    rgb, a = alpha_over(rgb, a, bg_col, bg_cov)

            # 2. Right-Edge Hardware Buttons (Power + Volume Rocker)
            d_pwr = sd_round_box(u - 0.324, v + 0.19, 0.022, 0.052, 0.012)
            d_vol = sd_round_box(u - 0.324, v - 0.03, 0.022, 0.095, 0.012)
            btn_cov = 1.0 - smoothstep(-aa, aa, min(d_pwr, d_vol))
            if btn_cov > 0.0:
                btn_col = mix((0.84, 0.87, 0.93), acc_bright, 0.25)
                rgb, a = alpha_over(rgb, a, btn_col, btn_cov)

            # 3. Slim Google Pixel 10 Pro Metallic Frame
            d_phone = sd_round_box(u, v, 0.318, 0.635, 0.138)
            phone_cov = 1.0 - smoothstep(-aa, aa, d_phone)
            if phone_cov > 0.0:
                bezel_t = clamp((u + v + 1.0) / 2.0)
                bezel_col = mix(
                    (0.98, 0.99, 1.0), mix((0.80, 0.84, 0.91), acc_bright, 0.25), bezel_t
                )
                rgb, a = alpha_over(rgb, a, bezel_col, phone_cov)

            # 4. Edge-to-Edge Illuminated OLED Display
            d_scr = sd_round_box(u, v, 0.268, 0.582, 0.100)
            scr_cov = 1.0 - smoothstep(-aa, aa, d_scr)
            if scr_cov > 0.0:
                st = clamp(((u / 0.27) * 0.38 + (v / 0.58) * 0.62 + 1.0) * 0.5)
                scr_top = acc_bright
                scr_mid = acc_glow
                scr_bot = mix((0.055, 0.065, 0.10), acc, 0.48)
                scr_col = (
                    mix(scr_top, scr_mid, st / 0.52)
                    if st < 0.52
                    else mix(scr_mid, scr_bot, (st - 0.52) / 0.48)
                )

                aurora = math.exp(-(((v + 0.10 - 0.22 * math.sin(u * 4.5)) / 0.22) ** 2))
                scr_col = mix(scr_col, white, aurora * 0.22)
                rgb, a = alpha_over(rgb, a, scr_col, scr_cov)

                # 5. Front-Camera Punch-Hole Dot
                d_cam = math.hypot(u, v + 0.500) - 0.024
                cam_cov = (1.0 - smoothstep(-aa, aa, d_cam)) * scr_cov
                if cam_cov > 0.0:
                    rgb, a = alpha_over(rgb, a, (0.06, 0.07, 0.11), cam_cov * 0.92)

                # 6. Pixel Homescreen Top Clock/At-a-Glance Pill + Frosted Notification Card
                d_top_pill = sd_round_box(u - 0.035, v + 0.31, 0.135, 0.032, 0.032)
                d_sub_pill = sd_round_box(u, v + 0.18, 0.185, 0.052, 0.036)
                top_cov = (1.0 - smoothstep(-aa, aa, d_top_pill)) * scr_cov
                sub_cov = (1.0 - smoothstep(-aa, aa, d_sub_pill)) * scr_cov
                if top_cov > 0.0:
                    rgb, a = alpha_over(rgb, a, white, top_cov * 0.90)
                if sub_cov > 0.0:
                    rgb, a = alpha_over(rgb, a, white, sub_cov * 0.44)

                # 7. Bottom Android Gesture Home Bar
                d_bar = sd_round_box(u, v - 0.500, 0.105, 0.016, 0.016)
                bar_cov = (1.0 - smoothstep(-aa, aa, d_bar)) * scr_cov
                if bar_cov > 0.0:
                    rgb, a = alpha_over(rgb, a, white, bar_cov * 0.94)

            r8 = int(round(clamp(rgb[0]) * 255))
            g8 = int(round(clamp(rgb[1]) * 255))
            b8 = int(round(clamp(rgb[2]) * 255))
            if full_bleed_opaque:
                px_access[x, y] = (r8, g8, b8)
            else:
                px_access[x, y] = (r8, g8, b8, int(round(clamp(a) * 255)))
    return img


def render_play_store_feature_graphic(icon_rgba: Image.Image) -> Image.Image:
    """Render Google Play Console 1024x500 24-bit RGB Feature Graphic."""
    width, height = 1024, 500
    banner = Image.new("RGB", (width, height))
    px = banner.load()
    c_left = (17, 22, 33)
    c_right = (28, 55, 112)
    c_glow = (66, 133, 244)
    for y in range(height):
        vy = (y / height) - 0.5
        for x in range(width):
            tx = x / width
            base = (
                c_left[0] + (c_right[0] - c_left[0]) * tx,
                c_left[1] + (c_right[1] - c_left[1]) * tx,
                c_left[2] + (c_right[2] - c_left[2]) * tx,
            )
            glow = clamp(1.0 - math.hypot((tx - 0.24) * 1.6, vy * 1.4))
            px[x, y] = (
                int(round(base[0] + (c_glow[0] - base[0]) * glow * 0.34)),
                int(round(base[1] + (c_glow[1] - base[1]) * glow * 0.34)),
                int(round(base[2] + (c_glow[2] - base[2]) * glow * 0.34)),
            )

    badge = icon_rgba.resize((300, 300), Image.Resampling.LANCZOS)
    banner_rgba = banner.convert("RGBA")
    banner_rgba.alpha_composite(badge, (86, 100))
    out = banner_rgba.convert("RGB")
    draw = ImageDraw.Draw(out)

    font_paths = [
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
    ]
    sub_paths = [
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
    ]
    title_font = ImageFont.load_default()
    sub_font = ImageFont.load_default()
    for fp in font_paths:
        if Path(fp).is_file():
            title_font = ImageFont.truetype(fp, 66)
            break
    for fp in sub_paths:
        if Path(fp).is_file():
            sub_font = ImageFont.truetype(fp, 27)
            break

    draw.text((430, 152), "gbridge", fill=(243, 246, 252), font=title_font)
    draw.text(
        (432, 242),
        "0-Click Phone Apps, Copy & Paste",
        fill=(196, 214, 247),
        font=sub_font,
    )
    draw.text(
        (432, 282),
        "& Encrypted Pixel Drive on Windows 11",
        fill=(196, 214, 247),
        font=sub_font,
    )
    return out


def render_wide_msix_tile(icon_rgba: Image.Image) -> Image.Image:
    tile = Image.new("RGBA", (310, 150), (0, 0, 0, 0))
    badge = icon_rgba.resize((124, 124), Image.Resampling.LANCZOS)
    tile.alpha_composite(badge, (93, 13))
    return tile


def main() -> None:
    TAURI_ICONS.mkdir(parents=True, exist_ok=True)
    master = render_smartphone_icon(512, circular=False, full_bleed_opaque=False)

    for size, name in [(256, "icon.png"), (128, "128x128.png"), (32, "32x32.png")]:
        resized = master.resize((size, size), Image.Resampling.LANCZOS)
        resized.save(TAURI_ICONS / name, format="PNG", optimize=True)

    ico_sizes = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
    master.save(TAURI_ICONS / "icon.ico", format="ICO", sizes=ico_sizes)

    master_round = render_smartphone_icon(512, circular=True, full_bleed_opaque=False)
    for bucket, px in [
        ("mipmap-mdpi", 48),
        ("mipmap-hdpi", 72),
        ("mipmap-xhdpi", 96),
        ("mipmap-xxhdpi", 144),
        ("mipmap-xxxhdpi", 192),
    ]:
        out_dir = ANDROID_RES / bucket
        out_dir.mkdir(parents=True, exist_ok=True)
        master.resize((px, px), Image.Resampling.LANCZOS).save(
            out_dir / "ic_launcher.png", format="PNG", optimize=True
        )
        master_round.resize((px, px), Image.Resampling.LANCZOS).save(
            out_dir / "ic_launcher_round.png", format="PNG", optimize=True
        )

    # Full Microsoft Store MSIX Visual Assets
    MSIX_ASSETS.mkdir(parents=True, exist_ok=True)
    for size, name in [
        (44, "Square44x44Logo.png"),
        (71, "Square71x71Logo.png"),
        (150, "Square150x150Logo.png"),
        (310, "Square310x310Logo.png"),
        (50, "StoreLogo.png"),
    ]:
        master.resize((size, size), Image.Resampling.LANCZOS).save(
            MSIX_ASSETS / name, format="PNG", optimize=True
        )
    render_wide_msix_tile(master).save(
        MSIX_ASSETS / "Wide310x150Logo.png", format="PNG", optimize=True
    )

    # Google Play Console Hi-Res 512x512 App Icon (Opaque 24-bit full-bleed RGB PNG!)
    STORE_ASSETS.mkdir(parents=True, exist_ok=True)
    play_opaque_512 = render_smartphone_icon(512, circular=False, full_bleed_opaque=True)
    play_opaque_512.save(
        STORE_ASSETS / "play-store-icon-512.png", format="PNG", optimize=True
    )

    # Google Play Console 1024x500 Feature Graphic (Opaque 24-bit RGB PNG!)
    feature_graphic = render_play_store_feature_graphic(master)
    feature_graphic.save(
        STORE_ASSETS / "play-store-feature-graphic-1024x500.png",
        format="PNG",
        optimize=True,
    )

    print("Generated Windows, Android, MSIX, and Google Play 512x512 + 1024x500 Store assets.")


if __name__ == "__main__":
    main()
