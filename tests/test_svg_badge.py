# ---
# title: test-svg-badge
# description: L4 오프라인 결정론적 SVG 배지 생성기(NFC/NFD 폭·비례 글꼴·WCAG 대비·XML 인젝션 차단) 테스트
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] macOS NFD 한글 폭 왜곡(+109%), 대문자 W 대 i 비례 폭 잘림, 다크모드 경계 실종,
#   노란색 배경 WCAG 미달, SVG XSS 인젝션을 단위 테스트로 검증해야 한다.
# [동작] render_svg_badge, estimate_text_width_px, select_wcag_ink의 경계 조건을 검증한다.
# [확인] /usr/bin/python3 -B -m unittest tests/test_svg_badge.py 통과로 확인한다.
# [한계] 실제 브라우저 폰트 래스터화 픽셀은 측정하지 않고 최악 기준 폭 테이블·XML 구조를 검증한다.

"""Unit tests for offline deterministic SVG badge rendering."""

from __future__ import annotations

import unicodedata
import unittest

from docsync_core.svg_badge import (
    contrast_ratio,
    estimate_text_width_px,
    render_svg_badge,
    select_wcag_ink,
)


class TestSvgBadge(unittest.TestCase):
    """Verify width estimation, WCAG contrast, and XML safety of SVG badges."""

    def test_nfc_and_nfd_hangul_produce_identical_width_and_svg(self) -> None:
        nfc = unicodedata.normalize("NFC", "검증 체계")
        nfd = unicodedata.normalize("NFD", "검증 체계")
        self.assertEqual(estimate_text_width_px(nfc), estimate_text_width_px(nfd))
        svg_nfc = render_svg_badge(nfc, "89/89 PASS", color="#1f883d")
        svg_nfd = render_svg_badge(nfd, "89/89 PASS", color="#1f883d")
        self.assertEqual(svg_nfc, svg_nfd)

    def test_proportional_width_respects_wide_and_narrow_glyphs(self) -> None:
        wide = estimate_text_width_px("WWWWWWWWWWWW")
        narrow = estimate_text_width_px("iiiiiiiiiiii")
        self.assertGreater(wide, narrow * 2.5)
        acronym_width = estimate_text_width_px("GCP HTTPS · OWASP · SLSA · SBOM")
        self.assertGreaterEqual(acronym_width, 215)

    def test_wcag_ink_selection_and_dark_mode_border(self) -> None:
        self.assertEqual(select_wcag_ink("#1f883d"), "#ffffff")
        self.assertEqual(select_wcag_ink("#dfb317"), "#1f2328")
        self.assertGreaterEqual(contrast_ratio("#dfb317", "#1f2328"), 4.5)
        svg = render_svg_badge("상태", "PASS <= $10 & OK", color="#1f883d")
        self.assertIn('viewBox="0 0 ', svg)
        self.assertIn('stroke="#6e7681"', svg)
        self.assertIn("&lt;= $10 &amp; OK", svg)

    def test_svg_xml_injection_is_safely_escaped(self) -> None:
        payload = '</text><script>alert("xss")</script>'
        svg = render_svg_badge("label", payload, color="#0969da")
        self.assertNotIn("<script>", svg)
        self.assertIn("&lt;script&gt;", svg)


if __name__ == "__main__":
    unittest.main()
