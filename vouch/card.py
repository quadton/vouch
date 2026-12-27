"""CTA Verification identity card renderer.

Builds a polished black-and-silver PNG profile card with Pillow. The card is
privacy-safe by design: it never includes network addresses, private network
data, fingerprints, provider credentials or raw detection metadata.

Two views:
- user: the member's own card (no linked accounts, no moderation details)
- moderator: adds risk points and linked-account count
"""
from __future__ import annotations

import datetime as dt
import io
from pathlib import Path
from typing import Any

from PIL import Image, ImageDraw, ImageFont

BRAND = "CTA VERIFICATION"
CARD_W, CARD_H = 1000, 480
ASSET_DIR = Path(__file__).resolve().parent / "assets"
SCALE = 2  # rendered at 2x and downsampled for crisp edges

_SILVER = (203, 213, 225)
_SILVER_DIM = (148, 163, 184)
_WHITE = (248, 250, 252)
_INK = (9, 11, 16)
_PANEL = (18, 22, 30)
_PANEL_ALT = (24, 29, 39)
_LINE = (52, 61, 76)
_GOOD = (52, 211, 153)
_WARN = (251, 191, 36)
_BAD = (248, 113, 113)


def _font(size: int, bold: bool = False) -> ImageFont.ImageFont:
    bundled = ASSET_DIR / ("Roboto-Bold.ttf" if bold else "Roboto-Regular.ttf")
    candidates = (
        str(bundled),
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf" if bold else "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf" if bold else "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
    )
    for path in candidates:
        try:
            return ImageFont.truetype(path, size)
        except Exception:
            continue
    try:
        return ImageFont.load_default(size=size)
    except Exception:
        return ImageFont.load_default()


def _text(draw: ImageDraw.ImageDraw, xy: tuple[int, int], text: str, font: Any, fill: tuple[int, int, int], anchor: str = "la") -> None:
    draw.text(xy, str(text), font=font, fill=fill, anchor=anchor)


def _fit(draw: ImageDraw.ImageDraw, text: str, font: Any, max_width: int) -> str:
    original = str(text or "")
    if draw.textlength(original, font=font) <= max_width:
        return original
    text = original
    while text and draw.textlength(text + "…", font=font) > max_width:
        text = text[:-1]
    return text + "…" if text else ""


def _fmt_date(value: Any) -> str:
    if not value:
        return "Unknown"
    if isinstance(value, dt.datetime):
        return value.strftime("%d %b %Y")
    try:
        return dt.datetime.fromisoformat(str(value).replace("Z", "+00:00")).strftime("%d %b %Y")
    except Exception:
        return str(value)[:10]


def _age_text(days: Any) -> str:
    try:
        number = float(days or 0)
    except (TypeError, ValueError):
        number = 0.0
    if number >= 365:
        return f"{number / 365:.1f} years"
    if number >= 1:
        return f"{number:.0f} days"
    return f"{number * 24:.0f} hours"


def _badge_palette(verdict: str, status: str, enforced: bool) -> tuple[str, tuple[int, int, int], tuple[int, int, int]]:
    if status == "approved" or verdict == "pass":
        return "VERIFIED", _GOOD, (10, 40, 30)
    if verdict == "review" or status == "review":
        return "UNDER REVIEW", _WARN, (46, 34, 8)
    if enforced or status in ("blocked", "banned"):
        return "RESTRICTED", _BAD, (48, 14, 16)
    return "PENDING", _SILVER_DIM, (30, 35, 45)


def _security_label(card: dict[str, Any]) -> str:
    if card.get("enforced") or card.get("rejection_code") == "prohibited_connection":
        return "Restricted connection"
    if card.get("rejection_code") == "account_age":
        return "Account age restriction"
    verdict = card.get("verdict") or ""
    if verdict == "pass":
        return "Clean"
    if verdict == "review":
        return "Needs review"
    if verdict == "block":
        return "Blocked"
    return "Pending"


def render_profile_card(
    card: dict[str, Any],
    *,
    view: str = "user",
    avatar_bytes: bytes | None = None,
    guild_name: str = "",
    status: str = "",
    verified_at: Any = None,
    member_since: Any = None,
    is_moderator_view: bool | None = None,
) -> bytes:
    """Render the identity card to PNG bytes. `view` is 'user' or 'moderator'."""
    if is_moderator_view is not None:
        view = "moderator" if is_moderator_view else "user"
    moderator = view == "moderator"

    width, height = CARD_W * SCALE, CARD_H * SCALE
    img = Image.new("RGB", (width, height), _INK)
    draw = ImageDraw.Draw(img)

    for i in range(height):
        shade = 9 + int(9 * (1 - abs((i / height) - 0.35)))
        draw.line([(0, i), (width, i)], fill=(shade, shade + 2, shade + 6))
    draw.polygon(
        [(int(width * 0.58), 0), (width, 0), (width, int(height * 0.72)), (int(width * 0.78), height), (int(width * 0.42), height)],
        fill=(20, 24, 33),
    )

    def s(v: float) -> int:
        return int(v * SCALE)

    draw.rounded_rectangle([s(18), s(18), width - s(18), height - s(18)], radius=s(24), fill=_PANEL, outline=_LINE, width=s(2))
    draw.rounded_rectangle([s(28), s(28), width - s(28), height - s(28)], radius=s(18), outline=(70, 82, 102), width=s(1))
    draw.rectangle([s(56), s(56), s(230), s(60)], fill=_SILVER)

    f_brand = _font(s(15), bold=True)
    f_small = _font(s(13))
    f_label = _font(s(11), bold=True)
    f_name = _font(s(38), bold=True)
    f_handle = _font(s(18))
    f_value = _font(s(16), bold=True)
    f_badge = _font(s(13), bold=True)

    _text(draw, (s(56), s(72)), BRAND, f_brand, _SILVER)
    _text(draw, (width - s(56), s(72)), "SECURITY IDENTITY CARD", f_brand, _SILVER_DIM, anchor="ra")

    av_size = s(132)
    ax, ay = s(56), s(116)
    draw.ellipse([ax - s(5), ay - s(5), ax + av_size + s(5), ay + av_size + s(5)], fill=_SILVER)
    draw.ellipse([ax - s(2), ay - s(2), ax + av_size + s(2), ay + av_size + s(2)], fill=_INK)
    avatar = None
    if avatar_bytes:
        try:
            avatar = Image.open(io.BytesIO(avatar_bytes)).convert("RGB")
            avatar = _square_crop(avatar).resize((av_size, av_size), Image.Resampling.LANCZOS)
        except Exception:
            avatar = None
    if avatar is None:
        avatar = Image.new("RGB", (av_size, av_size), (31, 41, 55))
        ad = ImageDraw.Draw(avatar)
        initial = (str(card.get("username") or card.get("display_name") or "?")[:1] or "?").upper()
        ad.text((av_size / 2, av_size / 2), initial, font=_font(s(58), bold=True), fill=_SILVER, anchor="mm")
    mask = Image.new("L", (av_size, av_size), 0)
    ImageDraw.Draw(mask).ellipse([0, 0, av_size, av_size], fill=255)
    img.paste(avatar, (ax, ay), mask)

    nx = ax + av_size + s(32)
    max_name_w = width - nx - s(56)
    username = card.get("username") or "Unknown user"
    display = card.get("display_name") or username
    _text(draw, (nx, s(120)), _fit(draw, display, f_name, max_name_w), f_name, _WHITE)
    _text(draw, (nx, s(172)), _fit(draw, f"@{username}  ·  ID {card.get('discord_id', '—')}", f_handle, max_name_w), f_handle, _SILVER_DIM)

    pill_label, pill_fg, pill_bg = _badge_palette(str(card.get("verdict") or ""), status, bool(card.get("enforced")))
    pw = int(draw.textlength(pill_label, font=f_badge)) + s(34)
    px, py = nx, s(214)
    draw.rounded_rectangle([px, py, px + pw, py + s(34)], radius=s(17), fill=pill_bg, outline=pill_fg, width=s(1))
    _text(draw, (px + pw // 2, py + s(17)), pill_label, f_badge, pill_fg, anchor="mm")

    draw.line([(s(56), s(284)), (width - s(56), s(284))], fill=_LINE, width=s(1))

    security = _security_label(card)
    created = _fmt_date(card.get("account_created_at"))
    verified = _fmt_date(verified_at or (card.get("checked_at") if status == "approved" else None))
    joined = _fmt_date(member_since) if member_since else "Unknown"
    age_text = _age_text(card.get("account_age_days"))

    fields: list[tuple[str, str]] = [
        ("ACCOUNT CREATED", created),
        ("ACCOUNT AGE", age_text),
        ("SECURITY STATUS", security),
        ("VERIFICATION DATE", verified),
    ]
    if guild_name:
        fields.insert(3, ("SERVER", guild_name))
    if moderator:
        fields.append(("RISK SCORE", f"{card.get('points', 0)} points · {card.get('clean_pct', 100)}% clean"))

    col_w = (width - s(112)) // 3
    start_x, start_y = s(56), s(300)
    for index, (label, value) in enumerate(fields[:6]):
        row, col = divmod(index, 3)
        fx = start_x + col * col_w
        fy = start_y + row * s(58)
        _text(draw, (fx, fy), label, f_label, _SILVER_DIM)
        color = _WHITE
        if label == "SECURITY STATUS":
            color = _GOOD if security == "Clean" else _BAD if ("Restricted" in security or security == "Blocked") else _WARN if ("review" in security or "age" in security) else _SILVER
        _text(draw, (fx, fy + s(17)), _fit(draw, value, f_value, col_w - s(18)), f_value, color)

    badges = ["CTA VERIFIED"] if status == "approved" else []
    if str(card.get("avatar_status") or "") == "custom":
        badges.append("CUSTOM AVATAR")
    if float(card.get("account_age_days") or 0) >= 30:
        badges.append("ESTABLISHED ACCOUNT")
    if moderator:
        if card.get("signals"):
            badges.append(f"{len(card.get('signals') or [])} SIGNALS")
        if card.get("linked_accounts"):
            badges.append(f"{len(card.get('linked_accounts') or [])} LINKED")
    bx = s(56)
    by = height - s(68)
    for label in badges[:5]:
        bw = int(draw.textlength(label, font=f_badge)) + s(22)
        draw.rounded_rectangle([bx, by, bx + bw, by + s(26)], radius=s(6), fill=_PANEL_ALT, outline=_LINE, width=s(1))
        _text(draw, (bx + bw // 2, by + s(13)), label, f_badge, _SILVER, anchor="mm")
        bx += bw + s(10)

    _text(draw, (width - s(56), height - s(50)), "PRIVATE & CONFIDENTIAL" if moderator else "MEMBER COPY", f_small, _SILVER_DIM, anchor="ra")

    img = img.resize((CARD_W, CARD_H), Image.Resampling.LANCZOS)
    out = io.BytesIO()
    img.save(out, format="PNG", optimize=True)
    return out.getvalue()


def _square_crop(image: Image.Image) -> Image.Image:
    w, h = image.size
    side = min(w, h)
    left = (w - side) // 2
    top = (h - side) // 2
    return image.crop((left, top, left + side, top + side))
