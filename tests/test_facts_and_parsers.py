# ---
# title: test-facts-and-parsers
# description: L1 2-평면 사실 원장·오프라인 XML/JSON 파서·live_code 추출기·원시 재파싱 위조 탐지 테스트
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] facts.v1.json의 결정론성, ArchUnit 동적 분모(하드코딩 /16 제거), Decimal 반올림, 그리고
#   summary/facts 수치 위조를 --check가 원시 파일 재파싱으로 반드시 잡아내는지 검증해야 한다.
# [동작] 임시 저장소에 JUnit/JaCoCo/PIT/Vitest/coverage/mut-audit/Trivy/live_code 픽스처를 생성해
#   수집·검증·위조 탐지를 테스트한다.
# [확인] /usr/bin/python3 -B -m unittest tests/test_facts_and_parsers.py 통과로 확인한다.
# [한계] 실제 외부 빌드 도구(Gradle/pytest) 실행은 포함하지 않고 원시 출력 파싱 계층만 검증한다.

"""Unit tests for facts ledger, XML/JSON parsers, live_code, and tamper detection."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from docsync_core.facts import (
    build_facts_and_evidence,
    render_template_from_facts,
    verify_facts_integrity,
    write_facts_and_evidence,
)
from docsync_core.manifest import load_manifest
from docsync_core.reports_render import write_or_check_verification_doc


def _seed_sample_repo(root: Path) -> None:
    (root / "LICENSE").write_text("Apache License\nVersion 2.0\n", encoding="utf-8")
    (root / "Makefile").write_text(".PHONY: test check\ntest:\n\techo ok\ncheck:\n\techo ok\n", encoding="utf-8")
    arch_file = root / "src/ArchitectureBoundaryTest.java"
    arch_file.parent.mkdir(parents=True)
    arch_file.write_text("@ArchTest\nrule1\n@ArchTest\nrule2\n@ArchTest\nrule3\n", encoding="utf-8")
    (root / "package.json").write_text(
        json.dumps({"devDependencies": {"typescript": "^6.0.3"}, "dependencies": {"next": "16.1.0"}}),
        encoding="utf-8",
    )
    junit_dir = root / "raw/junit"
    junit_dir.mkdir(parents=True)
    (junit_dir / "TEST-ArchitectureBoundaryTest.xml").write_text(
        '<testsuite name="com.demo.ArchitectureBoundaryTest" tests="23" failures="0" errors="0" skipped="0"/>',
        encoding="utf-8",
    )
    (root / "raw/jacoco.xml").write_text(
        '<report><counter type="LINE" missed="10" covered="90"/><counter type="BRANCH" missed="25" covered="75"/></report>',
        encoding="utf-8",
    )
    (root / "raw/pit.xml").write_text(
        '<mutations><mutation status="KILLED"/><mutation status="KILLED"/><mutation status="SURVIVED"/></mutations>',
        encoding="utf-8",
    )
    (root / "raw/vitest.json").write_text(
        json.dumps({"success": True, "numTotalTests": 12, "numPassedTests": 12, "numFailedTests": 0, "numTotalTestSuites": 4}),
        encoding="utf-8",
    )
    (root / "raw/trivy.json").write_text(
        json.dumps({"Results": [{"MisconfSummary": {"Successes": 42}, "Misconfigurations": []}]}),
        encoding="utf-8",
    )
    manifest = {
        "schema_version": 1,
        "repository": "coralstay/sample",
        "mode": "service",
        "live_code": {
            "archunit_files": ["src/ArchitectureBoundaryTest.java"],
            "package_json_files": ["package.json"],
            "makefile_path": "Makefile",
        },
        "raw_collectors": [
            {"id": "junit", "parser": "junit_dir", "raw_path": "raw/junit", "title": "JUnit"},
            {"id": "jacoco", "parser": "jacoco_xml", "raw_path": "raw/jacoco.xml", "title": "JaCoCo"},
            {"id": "pit", "parser": "pitest_xml", "raw_path": "raw/pit.xml", "title": "PIT", "min_score": 60.0},
            {"id": "vitest", "parser": "vitest_json", "raw_path": "raw/vitest.json", "title": "Vitest"},
            {"id": "trivy", "parser": "trivy_config_json", "raw_path": "raw/trivy.json", "title": "Trivy"},
        ],
    }
    (root / ".docsync.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


class TestFactsAndParsers(unittest.TestCase):
    """Verify deterministic fact collection, re-parse verification, and rendering."""

    def test_collect_write_verify_and_detect_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as sandbox:
            root = Path(sandbox)
            _seed_sample_repo(root)
            manifest = load_manifest(root)
            facts, evidence = build_facts_and_evidence(root, manifest)
            self.assertEqual(facts["license"], "Apache-2.0")
            self.assertEqual(facts["live_code"]["archunit_rule_count"], 3)
            self.assertEqual(facts["live_code"]["npm"]["typescript"], "6.0.3")
            junit_snap = [item for item in facts["snapshots"] if item["id"] == "junit"][0]
            self.assertEqual(junit_snap["metrics"]["archunit_passed"], 23)
            self.assertEqual(junit_snap["metrics"]["archunit_total"], 23)
            pit_snap = [item for item in facts["snapshots"] if item["id"] == "pit"][0]
            self.assertEqual(pit_snap["metrics"]["score_percent"], 66.67)

            write_facts_and_evidence(root, manifest, facts, evidence)
            self.assertEqual(verify_facts_integrity(root, manifest), [])
            self.assertEqual(write_or_check_verification_doc(root, manifest, facts, evidence, check_only=False), [])
            self.assertEqual(write_or_check_verification_doc(root, manifest, facts, evidence, check_only=True), [])

            # Tamper with committed facts.v1.json while keeping raw XML untouched -> MUST FAIL!
            tampered = dict(facts)
            tampered["overall_status"] = "FAIL"
            (root / manifest.facts_output).write_text(json.dumps(tampered, sort_keys=True), encoding="utf-8")
            findings = verify_facts_integrity(root, manifest)
            codes = {item.code for item in findings}
            self.assertIn("FACTS_DERIVATION_MISMATCH", codes)
            self.assertIn("FACTS_DIGEST_MISMATCH", codes)

    def test_template_rendering_from_facts(self) -> None:
        facts = {
            "live_code": {"archunit_rule_count": 23},
            "snapshots": [{"id": "junit", "metrics": {"passed": 89, "tests": 89}}],
            "repositories": [
                {
                    "slug": "media-orchestrator",
                    "passed_snapshots": 13,
                    "snapshot_count": 13,
                    "snapshots": [{"id": "pytest", "metrics": {"passed": 93, "tests": 93}}],
                }
            ],
        }
        rendered = render_template_from_facts(
            "JUnit {snapshots.junit.metrics.passed}/{snapshots.junit.metrics.tests} · "
            "ArchUnit {live_code.archunit_rule_count} · "
            "MO {repositories.media-orchestrator.snapshots.pytest.metrics.passed}/"
            "{repositories.media-orchestrator.snapshots.pytest.metrics.tests} "
            "({repositories.media-orchestrator.passed_snapshots}/{repositories.media-orchestrator.snapshot_count})",
            facts,
        )
        self.assertEqual(rendered, "JUnit 89/89 · ArchUnit 23 · MO 93/93 (13/13)")


if __name__ == "__main__":
    unittest.main()
