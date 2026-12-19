# ---
# title: test-slots-and-claim-lint
# description: L2/L3 마커 슬롯 상태 머신(펜스·인라인·YAML 머리말 불간섭) 및 한글 주장 대조 린터 테스트
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] 코드 펜스 예시 마커 보호, source-header B8(updated_date) 비충돌, 한글 단위(20개·23규칙) 탐지,
#   이력 문서(ADR/비교절/임계치) 오탐 방지를 회귀 테스트로 고정해야 한다.
# [동작] 블록/인라인 슬롯 주입과 주장 대조 린트를 정상·오탐·미탐·오류 케이스별로 검증한다.
# [확인] /usr/bin/python3 -B -m unittest tests/test_slots_and_claim_lint.py 통과로 확인한다.
# [한계] 자연어 추상 문장 의미 해석은 범위 밖이며 선언된 수치·링크·make 타깃·포맷 규칙을 검증한다.

"""Unit tests for CommonMark-aware marker slots and Korean-safe claim linting."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from docsync_core.claim_lint import lint_repository_claims
from docsync_core.manifest import load_manifest
from docsync_core.markdown_slots import apply_slots_to_text, check_slots_drift
from docsync_core.models import SlotBinding


class TestSlotsAndClaimLint(unittest.TestCase):
    """Verify slot injection invariants and claim-lint accuracy."""

    def test_preserves_fenced_examples_and_yaml_frontmatter_date(self) -> None:
        doc = (
            "---\n"
            "title: sample\n"
            "description: 'sample'\n"
            "authors: [coralstay]\n"
            "license: AGPL-3.0-only\n"
            "status: draft\n"
            "created_date: '2026-12-10'\n"
            "updated_date: '2026-12-10'\n"
            "---\n\n"
            "```markdown\n"
            '<!-- docsync:start id="summary" -->\n'
            "example only\n"
            '<!-- docsync:end id="summary" -->\n'
            "```\n\n"
            '<!-- docsync:start id="summary" -->\n'
            "stale\n"
            '<!-- docsync:end id="summary" -->\n\n'
            "- 규칙: <!-- ds:arch -->`16`<!-- /ds:arch --> · 코드예시 `<!-- ds:arch -->raw<!-- /ds:arch -->`\n"
        )
        bindings = (
            SlotBinding("summary", "block", "fresh `{live_code.arch}`"),
            SlotBinding("arch", "inline", "`{live_code.arch}`"),
        )
        facts = {"live_code": {"arch": 23}}
        synced, findings = apply_slots_to_text(doc, bindings, facts, "README.md")
        self.assertEqual(findings, [])
        self.assertIn("example only", synced)
        self.assertIn("fresh `23`", synced)
        self.assertIn("<!-- ds:arch -->`23`<!-- /ds:arch -->", synced)
        self.assertIn("`<!-- ds:arch -->raw<!-- /ds:arch -->`", synced)
        # Bumping updated_date in YAML frontmatter MUST NOT trigger slot drift!
        bumped = synced.replace("updated_date: '2026-12-10'", "updated_date: '2026-12-19'")
        self.assertEqual(check_slots_drift(bumped, bindings, facts, "README.md"), [])

    def test_rejects_nested_unclosed_and_conflict_markers(self) -> None:
        bad_doc = '<!-- docsync:start id="a" -->\n<!-- docsync:start id="b" -->\n'
        bindings = (SlotBinding("a", "block", "x"), SlotBinding("b", "block", "y"))
        _, findings = apply_slots_to_text(bad_doc, bindings, {}, "README.md")
        codes = {item.code for item in findings}
        self.assertIn("SLOT_NESTED", codes)
        self.assertIn("SLOT_UNCLOSED", codes)
        # Deleted declared slot must fail with SLOT_MISSING
        _, missing_findings = apply_slots_to_text("# clean doc\n", bindings, {}, "README.md")
        self.assertEqual({item.code for item in missing_findings}, {"SLOT_MISSING"})
        # Unclosed inline slot must fail with SLOT_UNCLOSED
        inline_bindings = (SlotBinding("ver", "inline", "1.0"),)
        _, unclosed_inline = apply_slots_to_text("Version <!-- ds:ver -->1.0\n", inline_bindings, {}, "README.md")
        self.assertIn("SLOT_UNCLOSED", {item.code for item in unclosed_inline})

    def test_korean_counters_historical_exemptions_links_and_make_targets(self) -> None:
        with tempfile.TemporaryDirectory() as sandbox:
            root = Path(sandbox)
            (root / "LICENSE").write_text("Apache License\nVersion 2.0\n", encoding="utf-8")
            (root / "docs").mkdir()
            (root / "docs/ok.md").write_text("# ok\n", encoding="utf-8")
            (root / "docs/adr").mkdir()
            (root / "docs/adr/0002.md").write_text("PostgreSQL 17 벤치마크\n", encoding="utf-8")
            readme = (
                "---\n"
                "title: demo\n"
                "description: 'demo'\n"
                "authors: [coralstay]\n"
                "license: Apache-2.0\n"
                "status: draft\n"
                "created_date: '2026-12-19'\n"
                "updated_date: '2026-12-19'\n"
                "---\n\n"
                "- **아키텍처**: `ArchUnit` (**20개 경계 규칙**)\n"
                "- **프론트엔드**: `TypeScript 5.8`\n"
                "- **기술 나열**: `Next.js 16 + React 19 + TypeScript + Tailwind CSS 4`\n"
                "- **영문 산문**: We make sure to run `make VAR=1 test` cleanly.\n"
                "- **과거 비교**: 기존 ArchUnit 16규칙 대비 개선\n"
                "- **무시 주석**: ArchUnit 12규칙 <!-- docsync:ignore claim=\"archunit\" reason=\"legacy quote\" -->\n"
                "- 링크: [정상](docs/ok.md) · [깨짐](docs/missing.md) · [![배지](docs/ok.md)](docs/missing-badge.md)\n"
                "- 실행: `make nonexistent-target`\n"
            )
            (root / "README.md").write_text(readme, encoding="utf-8")
            manifest_data = {
                "schema_version": 1,
                "repository": "coralstay/demo",
                "mode": "service",
                "claim_lint": {
                    "files": ["README.md", "docs/adr/0002.md"],
                    "check_relative_links": True,
                    "check_make_targets": True,
                    "check_format_spec": True,
                    "numeric_claims": [
                        {"id": "archunit", "subject": "ArchUnit", "fact_key": "live_code.archunit_rule_count", "mode": "exact"},
                        {"id": "typescript", "subject": "TypeScript", "fact_key": "live_code.npm.typescript", "mode": "version_major_minor"},
                    ],
                },
            }
            (root / ".docsync.json").write_text(json.dumps(manifest_data), encoding="utf-8")
            manifest = load_manifest(root)
            facts = {
                "live_code": {
                    "archunit_rule_count": 23,
                    "npm": {"typescript": "6.0.3"},
                    "makefile_targets": ["test", "check"],
                }
            }
            findings = lint_repository_claims(root, manifest, facts)
            codes = [item.code for item in findings]
            self.assertEqual(codes.count("CLAIM_NUMERIC_DRIFT"), 2)
            self.assertEqual(codes.count("DOC_BROKEN_LINK"), 2)
            self.assertEqual(codes.count("CLAIM_UNKNOWN_MAKE_TARGET"), 1)


if __name__ == "__main__":
    unittest.main()
