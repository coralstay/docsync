# ---
# title: docsync_core-svg-badge
# description: L4 오프라인 결정론적 SVG 배지 생성기(NFC 정규화·내장 글리프 폭·다크모드 경계·WCAG 4.5:1·ElementTree 직렬화)
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] 외부 배지 서비스는 캐시 지연·가용성 의존이 생기고, 단순 문자 수 계산은 영문 W(11px)/i(3px) 편차와
#   macOS NFD 한글(+109% 오차)로 글자가 잘리며, #24292f는 GitHub 다크모드(1.03:1)에서 보이지 않는다.
# [동작] NFC 정규화와 최악 기준 내장 ASCII·한글 글리프 폭 표, WCAG 2.1 >= 4.5:1 대비 자동 잉크 선택,
#   다크모드 경계 헤어라인, ElementTree 직렬화 및 재파싱 자가 검증으로 안전한 SVG를 생성한다.
# [확인] tests/test_svg_badge.py에서 NFD/NFC·W/i·WCAG 대비·XML 인젝션 차단을 검증한다.
# [한계] 시스템 폰트 렌더러 미세 차이를 흡수하기 위해 좌우 12px 안전 여백을 고정 확보한다.

"""Offline deterministic pure-Python SVG badge renderer with WCAG & XML safety."""

from __future__ import annotations

import math
import re
import unicodedata
import xml.etree.ElementTree as ET

from docsync_core.io_guard import safe_parse_xml_bytes, sha256_bytes

BADGE_HEIGHT = 22
BADGE_PADDING_X = 12
FONT_FAMILY = "-apple-system,BlinkMacSystemFont,'Segoe UI','Apple SD Gothic Neo','Noto Sans KR',sans-serif"
ALLOWED_SVG_TAGS = frozenset({"svg", "title", "defs", "clipPath", "rect", "g", "text"})
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")

# Worst-case 11px Bold/SemiBold advance widths (Verdana Bold / DejaVu Sans Bold / SF Pro envelope).
ASCII_WIDTHS: dict[str, float] = {
    " ": 3.8, "!": 4.2, '"': 5.6, "#": 8.8, "$": 7.4, "%": 10.8, "&": 9.2, "'": 3.4,
    "(": 4.8, ")": 4.8, "*": 6.8, "+": 8.8, ",": 4.0, "-": 5.2, ".": 4.0, "/": 5.6,
    "0": 7.4, "1": 7.4, "2": 7.4, "3": 7.4, "4": 7.4, "5": 7.4, "6": 7.4, "7": 7.4,
    "8": 7.4, "9": 7.4, ":": 4.4, ";": 4.4, "<": 8.8, "=": 8.8, ">": 8.8, "?": 6.6,
    "@": 11.0, "A": 8.4, "B": 8.2, "C": 8.0, "D": 8.8, "E": 7.4, "F": 7.0, "G": 8.8,
    "H": 8.8, "I": 5.4, "J": 6.2, "K": 8.4, "L": 6.8, "M": 10.6, "N": 8.8, "O": 9.0,
    "P": 7.8, "Q": 9.0, "R": 8.4, "S": 7.8, "T": 7.6, "U": 8.6, "V": 8.2, "W": 11.4,
    "X": 8.2, "Y": 7.8, "Z": 7.8, "[": 5.2, "\\": 5.6, "]": 5.2, "^": 8.8, "_": 7.4,
    "`": 6.8, "a": 7.2, "b": 7.6, "c": 6.4, "d": 7.6, "e": 7.2, "f": 4.6, "g": 7.6,
    "h": 7.6, "i": 3.6, "j": 4.2, "k": 7.2, "l": 3.6, "m": 11.2, "n": 7.6, "o": 7.4,
    "p": 7.6, "q": 7.6, "r": 5.2, "s": 6.4, "t": 5.0, "u": 7.6, "v": 7.0, "w": 10.2,
    "x": 7.0, "y": 7.0, "z": 6.4, "{": 7.4, "|": 5.4, "}": 7.4, "~": 8.8,
}
SPECIAL_WIDTHS: dict[str, float] = {
    "·": 4.4, "→": 10.8, "₩": 11.4, "—": 11.0, "–": 7.4, "…": 11.0,
}


def sanitize_badge_text(text: str) -> str:
    """Normalize text to NFC and strip illegal XML control characters."""
    normalized = unicodedata.normalize("NFC", text)
    cleaned = CONTROL_RE.sub("", normalized).strip()
    if not cleaned:
        raise ValueError("Badge label and value must be non-empty after sanitization")
    if len(cleaned) > 80:
        raise ValueError(f"Badge text exceeds 80 characters: {len(cleaned)}")
    return cleaned


def estimate_text_width_px(text: str) -> int:
    """Estimate worst-case pixel width for mixed Hangul/ASCII text deterministically."""
    normalized = unicodedata.normalize("NFC", text)
    total = 0.0
    for character in normalized:
        category = unicodedata.category(character)
        if category in {"Mn", "Me", "Cf"}:
            continue
        if character in ASCII_WIDTHS:
            total += ASCII_WIDTHS[character]
        elif character in SPECIAL_WIDTHS:
            total += SPECIAL_WIDTHS[character]
        elif unicodedata.east_asian_width(character) in {"W", "F"}:
            total += 10.6
        else:
            total += 7.6
    return int(math.ceil(total))


def _srgb_channel_luminance(channel_8bit: int) -> float:
    scaled = channel_8bit / 255.0
    if scaled <= 0.03928:
        return scaled / 12.92
    return ((scaled + 0.055) / 1.055) ** 2.4


def relative_luminance(hex_color: str) -> float:
    """Compute WCAG 2.1 relative luminance for a #RRGGBB hex color."""
    cleaned = hex_color.lstrip("#")
    red = int(cleaned[0:2], 16)
    green = int(cleaned[2:4], 16)
    blue = int(cleaned[4:6], 16)
    return (
        0.2126 * _srgb_channel_luminance(red)
        + 0.7152 * _srgb_channel_luminance(green)
        + 0.0722 * _srgb_channel_luminance(blue)
    )


def contrast_ratio(color_a: str, color_b: str) -> float:
    """Compute WCAG 2.1 contrast ratio between two #RRGGBB colors."""
    lum_a = relative_luminance(color_a)
    lum_b = relative_luminance(color_b)
    lighter = max(lum_a, lum_b)
    darker = min(lum_a, lum_b)
    return (lighter + 0.05) / (darker + 0.05)


def select_wcag_ink(background_hex: str) -> str:
    """Select white or dark ink meeting WCAG 2.1 AA >= 4.5:1 contrast."""
    white_ratio = contrast_ratio(background_hex, "#ffffff")
    dark_ratio = contrast_ratio(background_hex, "#1f2328")
    if white_ratio >= 4.5 and white_ratio >= dark_ratio:
        return "#ffffff"
    if dark_ratio >= 4.5:
        return "#1f2328"
    if white_ratio >= 4.5:
        return "#ffffff"
    raise ValueError(
        f"Background color {background_hex} fails WCAG 4.5:1 contrast "
        f"(white={white_ratio:.2f}, dark={dark_ratio:.2f})"
    )


def _validate_rendered_svg(svg_text: str) -> None:
    root = safe_parse_xml_bytes(svg_text.encode("utf-8"))
    for element in root.iter():
        local_tag = element.tag.split("}", 1)[-1]
        if local_tag not in ALLOWED_SVG_TAGS:
            raise ValueError(f"Disallowed SVG element emitted: {local_tag}")
        for attr_name in element.attrib:
            if attr_name.lower().startswith("on") or "href" in attr_name.lower():
                raise ValueError(f"Disallowed SVG attribute emitted: {attr_name}")


def _append_badge_shapes(
    svg: ET.Element,
    clip_id: str,
    label_width: int,
    value_width: int,
    label_color: str,
    color: str,
) -> None:
    total_width = label_width + value_width
    defs = ET.SubElement(svg, "defs")
    clip = ET.SubElement(defs, "clipPath", {"id": clip_id})
    ET.SubElement(clip, "rect", {"width": str(total_width), "height": str(BADGE_HEIGHT), "rx": "4"})
    bg_group = ET.SubElement(svg, "g", {"clip-path": f"url(#{clip_id})"})
    ET.SubElement(
        bg_group, "rect", {"width": str(label_width), "height": str(BADGE_HEIGHT), "fill": label_color}
    )
    ET.SubElement(
        bg_group,
        "rect",
        {"x": str(label_width), "width": str(value_width), "height": str(BADGE_HEIGHT), "fill": color},
    )
    ET.SubElement(
        svg,
        "rect",
        {
            "x": "0.5",
            "y": "0.5",
            "width": str(total_width - 1),
            "height": str(BADGE_HEIGHT - 1),
            "rx": "3.5",
            "fill": "none",
            "stroke": "#6e7681",
            "stroke-opacity": "0.45",
            "stroke-width": "1",
        },
    )


def render_svg_badge(
    label: str,
    value: str,
    *,
    color: str,
    label_color: str = "#24292f",
) -> str:
    """Render an offline deterministic, WCAG-checked, XML-safe SVG badge."""
    clean_label = sanitize_badge_text(label)
    clean_value = sanitize_badge_text(value)
    label_ink = select_wcag_ink(label_color)
    value_ink = select_wcag_ink(color)
    label_width = estimate_text_width_px(clean_label) + (BADGE_PADDING_X * 2)
    value_width = estimate_text_width_px(clean_value) + (BADGE_PADDING_X * 2)
    total_width = label_width + value_width
    aria_text = f"{clean_label}: {clean_value}"
    clip_id = "clip-" + sha256_bytes(f"{aria_text}|{color}|{label_color}".encode())[:8]
    svg = ET.Element(
        "svg",
        {
            "xmlns": "http://www.w3.org/2000/svg",
            "width": str(total_width),
            "height": str(BADGE_HEIGHT),
            "viewBox": f"0 0 {total_width} {BADGE_HEIGHT}",
            "role": "img",
            "aria-label": aria_text,
        },
    )
    title_node = ET.SubElement(svg, "title")
    title_node.text = aria_text
    _append_badge_shapes(svg, clip_id, label_width, value_width, label_color, color)
    text_group = ET.SubElement(
        svg,
        "g",
        {
            "text-anchor": "middle",
            "font-family": FONT_FAMILY,
            "font-size": "11",
            "font-weight": "600",
            "text-rendering": "geometricPrecision",
        },
    )
    label_node = ET.SubElement(
        text_group, "text", {"x": str(round(label_width / 2.0, 1)), "y": "14.8", "fill": label_ink}
    )
    label_node.text = clean_label
    value_node = ET.SubElement(
        text_group,
        "text",
        {"x": str(round(label_width + value_width / 2.0, 1)), "y": "14.8", "fill": value_ink},
    )
    value_node.text = clean_value
    rendered = ET.tostring(svg, encoding="unicode") + "\n"
    _validate_rendered_svg(rendered)
    return rendered
