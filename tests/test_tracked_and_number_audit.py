# ---
# title: test_tracked_and_number_audit
# description: tracked_values_json·json_scalars 파서, 천 단위 포맷, 다중 문서 공용 슬롯, audit-numbers 감사기 단위 테스트
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-28'
# updated_date: '2026-12-28'
# ---
# [왜] docsync v2.2의 범용 수치 원장 파서, 다중 문서 공용 슬롯 재사용, 천 단위 포맷, 미추적 측정 수치 감사기가
#   오프라인 결정론과 보안 경계·오탐 억제 규칙을 만족하는지 회귀 테스트로 고정해야 한다.
# [동작] 임시 저장소에 tracked-values.v1.json, 일반 JSON 스냅샷, 다중 마크다운 문서, .docsync.json을 생성해
#   sync·check·audit-numbers 및 파서 실패 케이스를 검증한다.
# [확인] python3 -B -m unittest discover -s tests -v 및 /usr/bin/python3(3.9)에서 모두 통과한다.
# [한계] 실제 워크스페이스 코퍼스 오탐률 측정은 별도 CLI 실행으로 확인하며 본 스위트는 단위·통합 계약을 다룬다.

"""Unit and integration tests for tracked_values_json, json_scalars, shared slots, and audit-numbers."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from docsync_core.cli import main as cli_main
from docsync_core.commands import run_audit_numbers, run_check, run_sync
from docsync_core.facts import render_template_from_facts
from docsync_core.models import CollectorSpec
from docsync_core.number_audit import audit_markdown_numbers
from docsync_core.parsers_tracked import parse_json_scalars, parse_tracked_values_json


class TrackedParsersAndMultiDocSlotsTest(unittest.TestCase):
    def test_tracked_values_and_json_scalars_with_shared_multidoc_slots(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir_name:
            repo_root = Path(temp_dir_name)
            (repo_root / "LICENSE").write_text("Apache License\nVersion 2.0\n", encoding="utf-8")
            (repo_root / "docs" / "stats").mkdir(parents=True, exist_ok=True)
            (repo_root / "docs" / "stats" / "tracked-values.v1.json").write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "values": {
                            "tech_stack.items": {
                                "fields": {"count": 65},
                                "last_verified_date": "2026-12-28",
                            },
                            "prompts.total": {
                                "value": 5217,
                                "last_verified_date": "2026-12-28",
                            },
                        },
                    }
                ),
                encoding="utf-8",
            )
            (repo_root / "docs" / "stats" / "metrics.json").write_text(
                json.dumps(
                    {
                        "observed_date": "2026-12-28",
                        "repositories": {"public_total": 46, "items": [{"name": "a"}, {"name": "b"}]},
                        "contributions": {"commits": 4304},
                    }
                ),
                encoding="utf-8",
            )
            (repo_root / "docs" / "GUIDE.md").write_text(
                "# Guide\n\n이 문서는 공용 슬롯 바인딩 동작을 검증하는 상세 가이드 문서입니다. "
                "기술 스택은 <!-- ds:tech.count -->stale<!-- /ds:tech.count -->이며 커밋은 "
                "<!-- ds:commits.count -->stale<!-- /ds:commits.count -->다.\n",
                encoding="utf-8",
            )
            (repo_root / "README.md").write_text(
                "# Demo\n\n"
                "- **소개**: 테스트용 프로젝트다.\n"
                "- **실측**: <!-- ds:tech.count -->stale<!-- /ds:tech.count --> · "
                "<!-- ds:prompts.count -->stale<!-- /ds:prompts.count --> · "
                "<!-- ds:public.total -->stale<!-- /ds:public.total -->\n"
                "- **설치**: 없음\n"
                "- **설계**: [가이드](docs/GUIDE.md)\n"
                "- **근거**: [리포트](docs/docsync/VERIFICATION.md)\n\n"
                "## 1. 핵심 구조\n\n내용\n\n"
                "## 2. 저장소 구조\n\n내용\n\n"
                "## 3. 빠른 시작\n\n내용\n\n"
                "## 4. 문서 지도\n\n- [가이드](docs/GUIDE.md)\n\n"
                "## 5. 적용 경계 및 라이선스\n\nApache-2.0\n",
                encoding="utf-8",
            )
            manifest = {
                "schema_version": 2,
                "repository": "coralstay/demo-tracked",
                "project_type": "cli_engine",
                "documents": {
                    "docs_index": "docs/GUIDE.md",
                    "verification": "docs/docsync/VERIFICATION.md",
                },
                "not_applicable": {
                    "architecture": "단위 테스트 픽스처로 아키텍처 문서는 생략한다.",
                    "cli_contract": "단위 테스트 픽스처로 계약 문서는 생략한다.",
                    "cicd": "단위 테스트 픽스처로 지속적 통합 문서는 생략한다.",
                    "security": "단위 테스트 픽스처로 보안 문서는 생략한다.",
                    "references": "단위 테스트 픽스처로 참고 문서는 생략한다.",
                },
                "readme_format": {
                    "files": ["README.md"],
                    "check_summary_card": False,
                    "check_sections": True,
                },
                "raw_collectors": [
                    {
                        "id": "tracked",
                        "parser": "tracked_values_json",
                        "raw_path": "docs/stats/tracked-values.v1.json",
                        "title": "가변 추적 수치",
                    },
                    {
                        "id": "gh_metrics",
                        "parser": "json_scalars",
                        "raw_path": "docs/stats/metrics.json",
                        "title": "외부 지표 스냅샷",
                    },
                ],
                "shared_bindings": {
                    "tech.count": {
                        "kind": "inline",
                        "template": "`{snapshots.tracked.metrics.values.tech_stack.items.count}`종",
                    },
                    "prompts.count": {
                        "kind": "inline",
                        "template": "`{snapshots.tracked.metrics.values.prompts.total.value:,}`건",
                    },
                    "public.total": {
                        "kind": "inline",
                        "template": "`{snapshots.gh_metrics.metrics.data.repositories.public_total}`개",
                    },
                    "commits.count": {
                        "kind": "inline",
                        "template": "`{snapshots.gh_metrics.metrics.data.contributions.commits:,}`커밋",
                    },
                },
                "slots": [
                    {
                        "file": "README.md",
                        "use_shared": ["tech.count", "prompts.count", "public.total"],
                    },
                    {
                        "files": ["docs/GUIDE.md"],
                        "allow_shared_optional": True,
                    },
                ],
            }
            (repo_root / ".docsync.json").write_text(json.dumps(manifest), encoding="utf-8")

            verdict, _summary, items, exit_code = run_sync(repo_root)
            self.assertEqual(exit_code, 0, msg=str(items))
            self.assertEqual(verdict, "PASS")

            readme_text = (repo_root / "README.md").read_text(encoding="utf-8")
            guide_text = (repo_root / "docs" / "GUIDE.md").read_text(encoding="utf-8")
            self.assertIn("<!-- ds:tech.count -->`65`종<!-- /ds:tech.count -->", readme_text)
            self.assertIn("<!-- ds:prompts.count -->`5,217`건<!-- /ds:prompts.count -->", readme_text)
            self.assertIn("<!-- ds:public.total -->`46`개<!-- /ds:public.total -->", readme_text)
            self.assertIn("<!-- ds:tech.count -->`65`종<!-- /ds:tech.count -->", guide_text)
            self.assertIn("<!-- ds:commits.count -->`4,304`커밋<!-- /ds:commits.count -->", guide_text)

            check_verdict, _check_summary, check_items, check_code = run_check(repo_root, strict=True)
            self.assertEqual(check_code, 0, msg=str(check_items))
            self.assertEqual(check_verdict, "PASS")

            # Mutating one shared slot in GUIDE.md triggers drift failure on strict check
            (repo_root / "docs" / "GUIDE.md").write_text(
                guide_text.replace("`4,304`커밋", "`9,999`커밋"),
                encoding="utf-8",
            )
            drift_verdict, _drift_summary, drift_items, drift_code = run_check(repo_root, strict=True)
            self.assertEqual(drift_code, 1)
            self.assertEqual(drift_verdict, "FAIL")
            self.assertTrue(any(item["code"] == "SLOT_OUT_OF_SYNC" for item in drift_items))

    def test_tracked_parsers_reject_invalid_schema_and_non_int_grouping(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir_name:
            repo_root = Path(temp_dir_name)
            (repo_root / "bad.json").write_text(
                json.dumps({"schema_version": 2, "values": {}}), encoding="utf-8"
            )
            spec = CollectorSpec("bad", "tracked_values_json", "bad.json", "Bad")
            with self.assertRaises(ValueError):
                parse_tracked_values_json(repo_root, spec)

            (repo_root / "bad_date.json").write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "values": {"x": {"fields": {"count": 1}, "last_verified_date": "2026/12/28"}},
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                parse_tracked_values_json(
                    repo_root, CollectorSpec("bad_date", "tracked_values_json", "bad_date.json", "Bad")
                )

            (repo_root / "list_root.json").write_text(json.dumps([1, 2, 3]), encoding="utf-8")
            with self.assertRaises(ValueError):
                parse_json_scalars(
                    repo_root, CollectorSpec("list_root", "json_scalars", "list_root.json", "Bad")
                )

        with self.assertRaises(ValueError):
            render_template_from_facts("{name:,}", {"name": "text"})
        with self.assertRaises(ValueError):
            render_template_from_facts("{flag:,}", {"flag": True})
        self.assertEqual(render_template_from_facts("{count:,}", {"count": 8000}), "8,000")


class UntrackedNumberAuditTest(unittest.TestCase):
    def test_audit_detects_untracked_metrics_and_skips_safe_constructs(self) -> None:
        sample = "\n".join(
            [
                "---",
                "title: demo",
                "created_date: '2026-12-28'",
                "---",
                "## 1. 개요",
                "1. Java 25, PostgreSQL 18, HTTP/2, RFC 8259, ADR-0001, v2.0.4, 2026-12-28 기준이다.",
                "2. 이미 슬롯 처리됨: <!-- ds:tests -->`523/523`<!-- /ds:tests --> · <!-- tv:tools -->`60`종<!-- /tv:tools -->.",
                "3. 생짜 지표: `47`개 저장소, 커버리지 92.8%, 테스트 523/523, 최대 `8,000 RPS`.",
                "4. 무시 표식 줄: 99개 항목 <!-- ds-ignore:example -->",
                "5. 무시 토큰 줄: 64비트 3개.",
                "```text",
                "코드 펜스 내부 999/999 88.8% 123개는 무시된다.",
                "```",
                '<!-- docsync:start id="hub.summary" -->',
                "블록 슬롯 내부 12개 41/41 PASS는 무시된다.",
                '<!-- docsync:end id="hub.summary" -->',
                '<img src="./x.svg" width="49%"> [문서](docs/01-guide.md)',
            ]
        ) + "\n"
        findings, stats = audit_markdown_numbers(sample, "README.md", ignore_tokens=("3개",))
        tokens = [item.message for item in findings]
        self.assertEqual(len(findings), 4, msg=str(tokens))
        self.assertTrue(any("'47개'" in msg for msg in tokens))
        self.assertTrue(any("'92.8%'" in msg for msg in tokens))
        self.assertTrue(any("'523/523'" in msg for msg in tokens))
        self.assertTrue(any("'8,000RPS'" in msg for msg in tokens))
        self.assertEqual(stats["ignored_lines"], 1)
        self.assertEqual(stats["tracked_slots_seen"], 3)

    def test_audit_numbers_command_and_cli_strict_mode(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir_name:
            repo_root = Path(temp_dir_name)
            (repo_root / "README.md").write_text("# Demo\n\n테스트 `10/10` 통과, `5`개 도구.\n", encoding="utf-8")

            verdict, summary, items, exit_code = run_audit_numbers(repo_root, strict=False)
            self.assertEqual(verdict, "WARN")
            self.assertEqual(exit_code, 0)
            self.assertEqual(summary["files_scanned"], 1)
            self.assertEqual(summary["untracked_count"], 2)
            self.assertEqual(len(items), 2)

            strict_code = cli_main(["audit-numbers", str(repo_root), "--strict", "--json"])
            self.assertEqual(strict_code, 1)


if __name__ == "__main__":
    unittest.main()
