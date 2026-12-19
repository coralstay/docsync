# ---
# title: test-doc-matrix-and-format
# description: 마커 슬롯·프로젝트 유형별 필수 문서 매트릭스·스텁 차단·README 5단 요약·표·스캐폴딩 테스트
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] 프로젝트 유형별 필수 문서 누락·미작성 스텁·README 미연결·표 열 불일치·5단 요약 누락을
#   정규식 추측 없이 결정론적으로 잡아내고 scaffold가 기존 파일을 덮어쓰지 않는지 검증해야 한다.
# [동작] 슬롯 보호, 7개 유형 매트릭스, 스텁/미연결/표/링크 오류, v1 경고, scaffold 비덮어쓰기를 테스트한다.
# [확인] /usr/bin/python3 -B -m unittest tests/test_doc_matrix_and_format.py 통과로 확인한다.
# [한계] 문서 본문 서술의 기술적 정확성 검증은 범위 밖이며 구조·존재·연결만 검증한다.

"""Unit tests for slots, project-type document matrix, README format lint, and scaffold."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from docsync_core.doc_matrix import STUB_MARKER
from docsync_core.manifest import load_manifest
from docsync_core.markdown_slots import apply_slots_to_text, check_slots_drift
from docsync_core.models import SlotBinding
from docsync_core.readme_format import lint_repository_format, scaffold_repository_docs


def _write_doc(root: Path, rel_path: str, title: str) -> None:
    target = root / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        f"# {title}\n\n"
        f"이 문서는 {title}에 대한 구체적인 설계 배경과 입출력 구조, 검증 명령, 적용 한계를 충분히 기술하는 정식 문서입니다.\n",
        encoding="utf-8",
    )


class TestDocMatrixAndFormat(unittest.TestCase):
    """Verify marker slots, project-type document matrix, README format, and scaffolding."""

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
            "- 수치: <!-- ds:pass -->`10`<!-- /ds:pass --> · 코드예시 `<!-- ds:pass -->raw<!-- /ds:pass -->`\n"
        )
        bindings = (
            SlotBinding("summary", "block", "fresh `{snapshots.junit.metrics.passed}`"),
            SlotBinding("pass", "inline", "`{snapshots.junit.metrics.passed}`"),
        )
        facts = {"snapshots": [{"id": "junit", "metrics": {"passed": 23}}]}
        synced, findings = apply_slots_to_text(doc, bindings, facts, "README.md")
        self.assertEqual(findings, [])
        self.assertIn("example only", synced)
        self.assertIn("fresh `23`", synced)
        self.assertIn("<!-- ds:pass -->`23`<!-- /ds:pass -->", synced)
        self.assertIn("`<!-- ds:pass -->raw<!-- /ds:pass -->`", synced)
        bumped = synced.replace("updated_date: '2026-12-10'", "updated_date: '2026-12-19'")
        self.assertEqual(check_slots_drift(bumped, bindings, facts, "README.md"), [])

    def test_rejects_nested_unclosed_and_missing_slots(self) -> None:
        bad_doc = '<!-- docsync:start id="a" -->\n<!-- docsync:start id="b" -->\n'
        bindings = (SlotBinding("a", "block", "x"), SlotBinding("b", "block", "y"))
        _, findings = apply_slots_to_text(bad_doc, bindings, {}, "README.md")
        codes = {item.code for item in findings}
        self.assertIn("SLOT_NESTED", codes)
        self.assertIn("SLOT_UNCLOSED", codes)
        _, missing_findings = apply_slots_to_text("# clean doc\n", bindings, {}, "README.md")
        self.assertEqual({item.code for item in missing_findings}, {"SLOT_MISSING"})

    def test_v2_matrix_passes_when_complete_and_catches_missing_stub_unlinked_and_table(self) -> None:
        with tempfile.TemporaryDirectory() as sandbox:
            root = Path(sandbox)
            (root / "LICENSE").write_text("MIT License\n", encoding="utf-8")
            _write_doc(root, "docs/taxonomy.md", "체계 분류")
            _write_doc(root, "docs/audit.md", "감사 원장")
            _write_doc(root, "docs/README.md", "전체 문서 색인")
            _write_doc(root, "references/README.md", "참고 자료 목록")
            manifest_data = {
                "schema_version": 2,
                "repository": "coralstay/canon-demo",
                "project_type": "research_archive",
                "documents": {
                    "taxonomy": "docs/taxonomy.md",
                    "audit_ledger": "docs/audit.md",
                    "docs_index": "docs/README.md",
                    "references": "references/README.md",
                },
            }
            (root / ".docsync.json").write_text(json.dumps(manifest_data), encoding="utf-8")
            good_readme = (
                "# canon-demo\n\n"
                "- **소개**: 필독 문헌과 감사 원장을 관리하는 연구 아카이브입니다.\n"
                "- **실측 · 특징**: 핵심 문헌 48편과 감사 원장 42건을 유지합니다.\n"
                "- **핵심 정본 · 읽기 순서**: [체계 분류](docs/taxonomy.md)\n"
                "- **체계 · 문서 지도**: [체계 분류](docs/taxonomy.md) · [전체 문서](docs/README.md)\n"
                "- **감사 · 출처**: [감사 원장](https://github.com/coralstay/canon-demo/blob/main/docs/audit.md) · [참고 자료](./references/README.md)\n\n"
                "## 1. 핵심 구조\n\n| 항목 | 상태 |\n| :--- | :---: |\n| 정본 | 완료 |\n\n"
                "## 2. 저장소 구조\n\n```text\ndocs/\n```\n\n"
                "## 3. 빠른 시작\n\n```bash\ndocsync check --strict .\n```\n\n"
                "## 4. 문서 지도\n\n- [전체 문서](docs/README.md)\n\n"
                "## 5. 적용 경계 및 라이선스\n\nMIT\n"
            )
            (root / "README.md").write_text(good_readme, encoding="utf-8")
            manifest = load_manifest(root)
            self.assertEqual(lint_repository_format(root, manifest), [])

            # Inject stub marker, unlinked doc, malformed table, broken link, missing summary
            (root / "docs/audit.md").write_text(f"# 감사\n\n{STUB_MARKER}\n", encoding="utf-8")
            bad_readme = (
                "# canon-demo\n\n"
                "- **소개**: 설명\n"
                "- **실측 · 특징**: 수치\n"
                "- **핵심 정본 · 읽기 순서**: [체계 분류](docs/taxonomy.md)\n"
                "- **체계 · 문서 지도**: [깨진 링크](docs/missing.md)\n\n"
                "## 🚀 1. 핵심 구조\n\n"
                "| 열1 | 열2 |\n"
                "| :--- | :--- |\n"
                "| 값1 |\n"
            )
            (root / "README.md").write_text(bad_readme, encoding="utf-8")
            findings = lint_repository_format(root, manifest)
            codes = {item.code for item in findings}
            self.assertIn("DOC_STUB_OR_EMPTY", codes)
            self.assertIn("DOC_UNLINKED_IN_README", codes)
            self.assertIn("DOC_BROKEN_LINK", codes)
            self.assertIn("README_SUMMARY_MISSING", codes)
            self.assertIn("README_TABLE_MALFORMED", codes)
            self.assertIn("README_HEADING_EMOJI", codes)
            self.assertIn("README_SECTION_MISSING", codes)

    def test_scaffold_proposes_readme_and_never_overwrites_existing_docs(self) -> None:
        with tempfile.TemporaryDirectory() as sandbox:
            root = Path(sandbox)
            (root / "LICENSE").write_text("MIT License\n", encoding="utf-8")
            existing = root / "docs/security-boundary.md"
            existing.parent.mkdir(parents=True)
            existing.write_text("# 보안 경계\n\n기존에 수동 작성된 문서는 절대 덮어쓰지 않습니다.\n", encoding="utf-8")
            manifest_data = {
                "schema_version": 2,
                "repository": "coralstay/ops-demo",
                "project_type": "meta_ops",
                "documents": {
                    "security": "docs/security-boundary.md",
                    "docs_index": "docs/README.md",
                },
            }
            (root / ".docsync.json").write_text(json.dumps(manifest_data), encoding="utf-8")
            manifest = load_manifest(root)
            skeleton, items = scaffold_repository_docs(root, manifest, write_missing=True)
            self.assertIn("- **색인 · 설치**:", skeleton)
            self.assertIn("기존에 수동 작성된 문서는 절대 덮어쓰지 않습니다.", existing.read_text(encoding="utf-8"))
            created_index = root / "docs/README.md"
            self.assertTrue(created_index.is_file())
            self.assertIn(STUB_MARKER, created_index.read_text(encoding="utf-8"))
            by_role = {item["role"]: item for item in items}
            self.assertFalse(by_role["security"]["created"])
            self.assertTrue(by_role["docs_index"]["created"])

    def test_v1_manifest_emits_deprecation_warning_without_crashing(self) -> None:
        with tempfile.TemporaryDirectory() as sandbox:
            root = Path(sandbox)
            (root / "LICENSE").write_text("MIT License\n", encoding="utf-8")
            (root / "README.md").write_text("# legacy-demo\n\n기존 저장소 설명입니다.\n", encoding="utf-8")
            legacy = {
                "schema_version": 1,
                "repository": "coralstay/legacy-demo",
                "mode": "tool",
                "live_code": {"makefile_path": "Makefile"},
                "claim_lint": {"files": ["README.md"], "check_make_targets": True},
            }
            (root / ".docsync.json").write_text(json.dumps(legacy), encoding="utf-8")
            manifest = load_manifest(root)
            findings = lint_repository_format(root, manifest)
            self.assertEqual([item.code for item in findings], ["DEPRECATED_SCHEMA_V1"])
            self.assertEqual(findings[0].severity, "WARN")


if __name__ == "__main__":
    unittest.main()
